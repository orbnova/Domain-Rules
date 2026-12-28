"""Read-only policy checks. No publish command, no automatic grants."""
from __future__ import annotations
import csv
import hashlib
import json
import datetime as dt
import re
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
HEADER = "host,service,purpose,domestic_basis,tenancy,device,extended,state,source_a,source_b,reviewed,expires,decision"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
RISK = re.compile(r"(^|[.-])(dns|doh|dot|stun|turn|httpdns|udns|telemetry|tracker|proxy)[0-9]*([.-]|$)")
HISTORY = "sources/registry.json"
IDS = "sources/hints.lock"
OUTPUT = "dist/CN-Exact.list"
MANIFEST = "dist/manifest.json"
PUBLIC = {OUTPUT, MANIFEST, ".gitignore", "README.md", "CHANGELOG.md", "policy/hosts.csv",
          "policy/exclusions.csv", HISTORY, IDS, "tools/guard.py", "tools/monitor.py",
          "tests/test_checks.py", ".github/workflows/guard.yml", ".github/workflows/watch.yml"}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def domain(h):
    labels = h.split(".")
    require(0 < len(h) <= 253 and len(labels) > 1
            and re.fullmatch("[a-z]{2,63}", labels[-1])
            and all(LABEL.fullmatch(x) and not x.startswith("xn--") for x in labels),
            "invalid exact hostname")
    return h


def ancestors(h):
    parts = h.split(".")
    return [".".join(parts[n:]) for n in range(len(parts))]


def suffix_blocked(h, suffixes):
    return any(x in suffixes for x in ancestors(h))


def check_host(h, exclusions):
    domain(h)
    require(not RISK.search(h), "protocol or privacy review required")
    require(not suffix_blocked(h, exclusions), "reserved suffix")


def records(path, header):
    b = path.read_bytes()
    require(b.endswith(b"\n") and b"\r" not in b and b"\x00" not in b, "noncanonical CSV")
    lines = b.decode("utf-8").split("\n")[:-1]
    require(lines and lines[0] == header, "unexpected CSV schema")
    out = []
    for line in lines[1:]:
        fields = next(csv.reader([line], strict=True))
        require(len(fields) == len(header.split(",")) and
                all(x and x == x.strip() and x.isprintable() for x in fields), "invalid fields")
        out.append(fields)
    names = [r[0] for r in out]
    require(names == sorted(set(names)), "duplicate or unsorted rows")
    return out


def evidence(url):
    p = urlsplit(url)
    require(p.scheme == "https" and p.netloc and p.netloc == p.hostname and
            not p.query and not p.fragment and p.path.startswith("/"), "bad evidence reference")
    return domain(p.hostname)


def review(rows, exclusions, today):
    hosts = []
    for h, service, purpose, basis, tenancy, device, extended, state, a, b, start, end, decision in rows:
        check_host(h, exclusions)
        tags = service.split("+")
        require(tags == sorted(set(tags)) and set(tags) <= {"chat", "video", "payment", "carrier", "cloud", "daily"},
                "unknown service")
        require(re.fullmatch("[a-z][a-z0-9_-]{1,47}", purpose), "bad purpose")
        require(re.fullmatch(r"[a-z0-9_-]{3,64}", basis) and tenancy == "exclusive" and
                device in {"checked", "not_required"} and extended == "no" and
                state == "reviewed", "policy requires separate review")
        require(evidence(a) != evidence(b), "separate evidence required")
        first, last = map(dt.date.fromisoformat, (start, end))
        days = 30 if set(tags) & {"video", "payment", "carrier", "cloud"} else 90
        require(days != 30 or device == "checked", "missing device check")
        require(first <= today < last and (last-first).days <= days, "review due or invalid")
        require(re.fullmatch(r"pr-[1-9][0-9]*", decision), "review reference required")
        hosts.append(h)
    return hosts


def preview(hosts):
    require(hosts == sorted(set(hosts)), "unordered or duplicate")
    return "".join(domain(h) + "\n" for h in hosts).encode("ascii")


def delta(before, after):
    old, new = set(before), set(after)
    changes = len(old ^ new)
    return {"added": len(new-old), "removed": len(old-new),
            "extra_review": changes > 10 or (changes > 0 and changes * 20 > len(old))}


def verify(root=ROOT):
    # A new file type or release path requires an explicit review of this boundary.
    actual = set()
    for p in root.rglob("*"):
        rel = p.relative_to(root)
        if rel.parts[0] == ".git":
            continue
        require(not p.is_symlink(), "symlink not allowed")
        if p.is_file() and not ("__pycache__" in rel.parts and p.suffix == ".pyc"):
            actual.add(rel.as_posix())
    require(actual == PUBLIC, "missing or unexpected file, including any release artifact")
    for name in PUBLIC:
        data = (root/name).read_bytes()
        require(len(data) <= 250000 and not re.search(
            rb"(?im)(?:^\s*\[(?:General|Proxy|Rule|Host)\]|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
            rb"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}|(?:token|password|api[-_]?key)\s*[=:]\s*[^\s]{8,})", data),
            "private data or oversized file")
    exclusions = records(root/"policy/exclusions.csv", "suffix,reason")
    excluded = {domain(h) for h, reason in exclusions
                if reason in {"shared", "cross_border", "protected"}}
    require(len(excluded) == len(exclusions) and
            {"openai.com", "snssdk.com", "myqcloud.com", "facebook.com"} <= excluded,
            "exclusion coverage missing")
    hosts = review(records(root/"policy/hosts.csv", HEADER), excluded, dt.datetime.now(dt.timezone.utc).date())
    require(hosts, "empty release")
    payload = preview(hosts)
    require((root/OUTPUT).read_bytes() == payload, "release drift")
    require((root/MANIFEST).read_bytes() == manifest(payload), "manifest drift")
    print("Exact records verified", len(hosts))
    return hosts


def manifest(payload):
    metadata = {"format": "DOMAIN-SET", "extended": False, "match": "exact",
                "count": len(payload.splitlines()), "sha256": hashlib.sha256(payload).hexdigest()}
    return (json.dumps(metadata, sort_keys=True, indent=2) + "\n").encode("ascii")


if __name__ == "__main__":
    verify()
