"""Measure upstream drift without writing a policy or trusting remote instructions."""
import argparse
import collections
import concurrent.futures
import fnmatch
import hashlib
import json
import os
import re
import sys
import urllib.request
import urllib.error
import time
from urllib.parse import urlsplit
from guard import ROOT, HISTORY, IDS, require, suffix_blocked, verify

MAX_BYTES = 6000000
ORIGINS = {"ruleset.skk.moe", "publicsuffix.org", "raw.githubusercontent.com", "cdn.jsdelivr.net"}
KINDS = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD", "DOMAIN-KEYWORD"}
OTHER = {"IP-CIDR", "IP-CIDR6", "IP-ASN", "PROCESS-NAME", "USER-AGENT", "URL-REGEX"}
SPECIAL = "AND,((PROTOCOL,UDP), (DOMAIN-SUFFIX,googlevideo.com))"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("redirect refused")


def registry():
    sources = json.loads((ROOT/HISTORY).read_text())
    require(len(sources) == 47 and {"psl", "ads", "ai", "global", "reject", "domestic"} <= sources.keys(),
            "incomplete registry")
    for k, s in sources.items():
        p = urlsplit(s["url"])
        require(re.fullmatch("[a-z0-9_-]+", k) and p.scheme == "https" and p.netloc in ORIGINS
                and s["reuse"] == "observe_only" and not p.query and not p.fragment and p.path.startswith("/")
                and s["format"] in {"surge", "domainset", "psl"}
                and s["role"] in {"hint", "protect"} and s["baseline"] > 0
                and re.fullmatch("[a-f0-9]{64}", s["sha256"]), "invalid registry entry")
    return sources


def fetch(s):
    for attempt in range(3):
        try:
            return fetch_once(s)
        except urllib.error.HTTPError as exc:
            if exc.code not in {500, 502, 503, 504} or attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)


def fetch_once(s):
    req = urllib.request.Request(s["url"], headers={"User-Agent": "Domain-Rules-monitor/1"})
    with urllib.request.build_opener(NoRedirect).open(req, timeout=20) as r:
        require(r.status == 200 and r.headers.get_content_type() not in
                {"text/html", "application/xhtml+xml"}, "unexpected response")
        b = r.read(MAX_BYTES + 1)
        length = r.headers.get("Content-Length")
        require(not length or int(length) == len(b), "short response")
        return b


def parse(s, body):
    require(0 < len(body) <= MAX_BYTES and b"\x00" not in body, "bad length")
    txt = body.decode("utf-8-sig")
    lines = [x.strip() for x in txt.splitlines() if x.strip() and not x.strip().startswith(("#", "//"))]
    require(0.8*s["baseline"] <= len(lines) <= 1.25*s["baseline"], "size drift")
    for number in re.findall(r"(?im)^#\s*(?:TOTAL|Size|TOTAL_LINES)\s*[:=]\s*(\d+)\s*$", txt):
        require(int(number) == len(lines), "declared size mismatch")
    rules = collections.defaultdict(set)
    for line in lines:
        if s["format"] == "psl":
            kind = "except" if line.startswith("!") else "wild" if line.startswith("*.") else "plain"
            item = line.removeprefix("!").removeprefix("*.")
            require(item and all(x and all(c.isalnum() or c == "-" or ord(c)>127 for c in x)
                                 for x in item.split(".")), "invalid PSL")
        elif s["format"] == "domainset":
            kind = "DOMAIN-SUFFIX" if line.startswith(".") else "DOMAIN"
            item = line.removeprefix(".")
            require(re.fullmatch(r"[a-zA-Z0-9_][-a-zA-Z0-9_.]*", item), "invalid domain set")
        else:
            kind, sep, item = line.partition(",")
            require(sep and item, "malformed rule")
            if line == SPECIAL:
                kind, item = "DOMAIN-SUFFIX", "googlevideo.com"
            elif kind in OTHER:
                rules["context"].add(line)
                continue
            require(kind in KINDS and "," not in item and not re.search(r"[\s<>]", item),
                    "unmodelled rule")
            if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
                require(re.fullmatch(r"[a-zA-Z0-9_][-a-zA-Z0-9_.]*", item), "invalid rule host")
        rules[kind].add(item.lower())
    return rules


def psl_match(h, rules):
    return h not in rules["except"] and (h in rules["plain"] or h.partition(".")[2] in rules["wild"])


def matches(h, rules):
    return (h in rules["DOMAIN"] or suffix_blocked(h, rules["DOMAIN-SUFFIX"])
            or any(t in h for t in rules["DOMAIN-KEYWORD"])
            or any(fnmatch.fnmatchcase(h, t) for t in rules["DOMAIN-WILDCARD"]))


def fingerprints(rules):
    return {hashlib.sha256((k + "," + h).encode()).hexdigest()[:24]
            for k in ("DOMAIN", "DOMAIN-SUFFIX") for h in rules[k]}


def inspect(k, s, body, hosts, lock):
    rules = parse(s, body)
    conflict = []
    if s["role"] == "protect":
        for h in hosts:
            hit = (psl_match(h, rules) if k == "psl" else
                   suffix_blocked(h, rules["DOMAIN"]) or matches(h, rules) if k == "ads" else matches(h, rules))
            if hit:
                conflict.append(h)
    result = {"changed": hashlib.sha256(body).hexdigest() != s["sha256"],
              "conflicts": len(conflict), "context": len(rules["context"])}
    if s["role"] == "hint":
        a, b = set(lock[k]), fingerprints(rules)
        require(result["changed"] or a == b, "baseline mismatch")
        result.update(added=len(b-a), removed=len(a-b))
    return result


def locks(sources):
    data = json.loads((ROOT/IDS).read_text())
    require(set(data) == {k for k in sources if sources[k]["role"] == "hint"}, "bad hint index")
    for v in data.values():
        require(v and v == sorted(set(v)) and all(re.fullmatch("[a-f0-9]{24}", x) for x in v),
                "invalid fingerprints")
    return data


def main():
    p = argparse.ArgumentParser()
    p.add_argument("task", choices=["offline", "daily", "weekly"])
    mode = p.parse_args().task
    verify()
    sources = registry()
    lock = locks(sources)
    if mode == "offline":
        print("Offline registry checks passed", len(sources))
        return
    # The bootstrap phase allows no live collection of user-supplied hosts.
    hosts = []
    jobs = sorted(k for k, s in sources.items() if mode == "weekly" or s["role"] == "protect")

    def check(k):
        s = sources[k]
        try:
            return inspect(k, s, fetch(s), hosts, lock)
        except Exception as exc:
            # Never reflect upstream bodies, exception text or private inputs into CI.
            return {"error": type(exc).__name__}

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = dict(zip(jobs, pool.map(check, jobs)))
    bad = [k for k, r in results.items() if r.get("error") or r.get("conflicts")]
    changed = [k for k, r in results.items() if r.get("changed")]
    lines = ["## Upstream review", "No active hosts. No publication. Counts relative to reviewed snapshots.",
             f"Sources {len(jobs)} / changed {len(changed)} / incomplete or conflicts {len(bad)}",
             "Source | State | Added hints | Removed hints | Non-host conditions",
             "---|---|---:|---:|---:"]
    for key, r in results.items():
        state = r.get("error") or ("conflict" if r["conflicts"] else "changed" if r["changed"] else "same")
        lines.append(f"{key} | {state} | {r.get('added','-')} | {r.get('removed','-')} | {r.get('context','-')}")
    report = "\n".join(lines)
    print(report)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as fp:
            print(report, file=fp)
    return int(bool(bad))


if __name__ == "__main__":
    sys.exit(main())
