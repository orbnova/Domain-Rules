import collections
import datetime
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"tools"))
import guard as g
import monitor as m


class Policy(unittest.TestCase):
    def setUp(self):
        self.row = ["api.example.org", "chat", "login", "service_doc", "exclusive", "checked",
                    "no", "reviewed", "https://example.org/a", "https://example.net/b",
                    "2026-01-01", "2026-01-30", "pr-1"]
        self.today = datetime.date(2026, 1, 2)

    def test_exact(self):
        for h in ["x.y", ".site.org", "*.site.org", "site.org.", "A.org", "127.0.0.1",
                  "a.net:443", "x.net/a", "a.org,allow", "☃.com", "xn--a.org",
                  " a.net", "a..net", "-a.org", "a-.net", "a"*64+".org", "a.net\n"]:
            with self.subTest(h=h), self.assertRaises(ValueError):
                g.domain(h)

    def test_edges(self):
        g.check_host("notbad.org", {"bad.org"})
        for host in ("bad.org", "x.bad.org", "stun2.example.com", "httpdns.site.net"):
            self.assertRaises(ValueError, g.check_host, host, {"bad.org"})

    def test_review(self):
        self.assertEqual(g.review([self.row], set(), self.today), [self.row[0]])
        for index, val in [(1, "other"), (4, "shared"), (6, "yes"), (7, "pending"),
                           (8, self.row[9]), (8, "https://example.org/a?param=x"),
                           (10, "2026-01-03"), (11, "2026-01-02"), (12, "draft")]:
            row = self.row.copy()
            row[index] = val
            self.assertRaises(ValueError, g.review, [row], set(), self.today)

    def test_risk(self):
        self.row[1] = "chat+payment"
        self.row[5] = "not_required"
        self.assertRaises(ValueError, g.review, [self.row], set(), self.today)
        self.row[5], self.row[11] = "checked", "2026-02-01"
        self.assertRaises(ValueError, g.review, [self.row], set(), self.today)

    def test_preserve_separate_destinations(self):
        excluded = {s for s, _ in g.records(g.ROOT / "policy/exclusions.csv", "suffix,reason")}
        for h in ("api.minimax.io", "api.qoder.com", "pikpakdrive.com", "www.bilibili.tv",
                  "api.biliintl.com", "www.meta.com", "sub.workers.dev", "cdn.whatsapp.com",
                  "www.youtube.com", "api.anthropic.com", "p.bstarstatic.com"):
            self.assertRaises(ValueError, g.check_host, h, excluded)

    def test_build(self):
        hosts = ["a.example.org", "b.example.org"]
        self.assertEqual(g.preview(hosts), b"a.example.org\nb.example.org\n")
        self.assertEqual(g.preview(hosts), g.preview(hosts.copy()))
        for bad in (hosts[::-1], hosts*2):
            self.assertRaises(ValueError, g.preview, bad)

    def test_diff(self):
        self.assertFalse(g.delta(range(20), range(21))["extra_review"])
        self.assertTrue(g.delta(range(19), range(20))["extra_review"])
        self.assertTrue(g.delta(range(500), range(511))["extra_review"])

    def test_csv(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)/"data"
            for b in [b'a,b\nx,y\nx,y\n', b'a,b\nz,y\nx,y\n', b'a,b\r\n',
                      b'a,b\nx,y', b'a,b\nx,y,other\n', b'a,b\nx, y\n']:
                f.write_bytes(b)
                self.assertRaises(ValueError, g.records, f, "a,b")

    def test_reject_unknown_output(self):
        with tempfile.TemporaryDirectory() as d:
            for name in g.PUBLIC:
                p = Path(d)/name
                p.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(g.ROOT/name, p)
            g.verify(Path(d))
            (Path(d)/"dist").mkdir(exist_ok=True)
            extra = Path(d)/"dist/sample.list"
            extra.touch()
            self.assertRaises(ValueError, g.verify, Path(d))
            extra.unlink()
            (Path(d)/"README.md").write_text("[General]\n")
            self.assertRaises(ValueError, g.verify, Path(d))

    def test_unauthorized_drift(self):
        from unittest.mock import patch
        with patch.object(g, "review", return_value=["a.example.org"]):
            self.assertRaises(ValueError, g.verify)


    def test_release_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name in g.PUBLIC:
                p = root/name
                p.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(g.ROOT/name, p)
            output = root/g.OUTPUT
            original = output.read_bytes()
            for value in (b"", b".example.net\n", original + b"example.org\n",
                          original.upper(), original.replace(b"\n", b"\r\n")):
                output.write_bytes(value)
                self.assertRaises(ValueError, g.verify, root)
            output.write_bytes(original)
            (root/g.MANIFEST).write_bytes(b"{}")
            self.assertRaises(ValueError, g.verify, root)

    def test_empty_review(self):
        from unittest.mock import patch
        with patch.object(g, "review", return_value=[]):
            self.assertRaises(ValueError, g.verify)

    def test_watch_passes_reviewed_hosts(self):
        from unittest.mock import patch
        with patch.object(m, "fetch", return_value=b"example.org"), \
             patch.object(m, "inspect", return_value={"conflicts": 1}) as inspect, \
             patch.object(m, "verify", return_value=["example.org"]), \
             patch.object(sys, "argv", ["monitor.py", "daily"]), \
             patch.dict(m.os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            with patch("builtins.print"):
                self.assertEqual(m.main(), 1)
            self.assertEqual(inspect.call_count, 32)
            for call in inspect.call_args_list:
                self.assertEqual(call.args[3], ["example.org"])


class Watch(unittest.TestCase):
    def test_temporary_error(self):
        from unittest.mock import patch
        with patch.object(m, "fetch_once", side_effect=[TimeoutError(), b"data"]), patch.object(m.time, "sleep"):
            self.assertEqual(m.fetch({}), b"data")
        with patch.object(m, "fetch_once", side_effect=ValueError()) as once:
            self.assertRaises(ValueError, m.fetch, {})
            once.assert_called_once()

    def test_metadata(self):
        s = m.registry()
        self.assertEqual(len(m.locks(s)), 15)
        self.assertEqual(collections.Counter(x["role"] for x in s.values()), {"hint":15, "protect":32})

    def test_parse(self):
        for b in [b'', b'\xff', b'\x00', b'<html>', b'# TOTAL: 2\nDOMAIN,x.org',
                  b'OR,(bad)', b'NEW,x.org', b'DOMAIN,x.org,foo', b'# comment', b'X'*6000001]:
            self.assertRaises(ValueError, m.parse, {"baseline":1, "format":"surge"}, b)

    def test_public_suffix(self):
        r = m.parse({"format":"psl", "baseline":3}, b'org\n*.example.org\n!www.example.org')
        self.assertTrue(m.psl_match("org", r))
        self.assertTrue(m.psl_match("x.example.org", r))
        self.assertFalse(m.psl_match("www.example.org", r))

    def test_domain_set(self):
        r = m.parse({"format":"domainset", "baseline":2}, b'a.org\n.b.org')
        self.assertTrue(m.matches("a.org", r))
        self.assertTrue(m.matches("sub.b.org", r))
        self.assertFalse(m.matches("sub.a.org", r))

    def test_keyword_and_wildcard(self):
        r = m.parse({"format":"surge", "baseline":3},
                    b'DOMAIN-KEYWORD,test\nDOMAIN-WILDCARD,a?.org\n'+m.SPECIAL.encode())
        for h in ("a1.org", "test1.org", "video.googlevideo.com"):
            self.assertTrue(m.matches(h, r))
        self.assertFalse(m.matches("a123.org", r))

    def test_drift(self):
        s = {"role":"hint", "baseline":1, "format":"domainset", "sha256":"0"*64}
        r = m.inspect("demo", s, b"example.org", [], {"demo":["f"*24]})
        self.assertEqual((r["added"], r["removed"], r["changed"]), (1,1,True))
        s["role"] = "protect"
        self.assertEqual(m.inspect("ads", s, b"example.org", ["a.example.org"], {})["conflicts"], 1)
        s["baseline"] = 10
        self.assertRaises(ValueError, m.parse, s, b"example.org")


if __name__ == "__main__":
    unittest.main()
