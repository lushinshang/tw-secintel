"""Red Hat 來源與三家資安新聞的 CVE 摘錄。資料全部是人工合成，不連網。"""
import datetime as dt
import email.utils
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build  # noqa: E402
import collect  # noqa: E402
from test_pipeline import put, read, run, sandbox  # noqa: E402

NEWS_HOSTS = {"bleeping": "bleepingcomputer.com", "thn": "feedburner.com", "csn": "cybersecuritynews.com"}
SEED_ZW, SEED_KEV, SEED_NEWS = "CVE-2026-10001", "CVE-2026-10002", "CVE-2026-157840"
FORBIDDEN = "SECRET-BODY"


def day(ago):
    return (dt.datetime.now(collect.TPE).date() - dt.timedelta(days=ago)).isoformat()


def rss(title, body):
    now = email.utils.format_datetime(dt.datetime.now(collect.TPE))
    return (f"<rss><channel><item><title>{title}</title><link>https://example.com/{title}</link>"
            f"<pubDate>{now}</pubDate><description>{body}</description></item></channel></rss>")


def item(n, severity="critical", date=None, title="pkg: short title", **extra):
    return {"CVE": n if isinstance(n, str) else f"CVE-2026-{n}", "severity": severity,
            "public_date": date or day(1) + "T02:00:00Z", "bugzilla_description": title,
            "details": FORBIDDEN, "cvss3_score": "9.8", **extra}


def http_error(url, code):
    return urllib.error.HTTPError(url, code, "x", {}, None)


class RedHatCase(unittest.TestCase):
    def patched(self, pages, broken=()):
        """pages：每頁是清單（轉成 JSON）、字串（原樣回傳）或例外；broken：要失敗的主機。"""
        self.calls, self.sleeps = [], []

        def fake(url, *a, **kw):
            for host in broken:
                if host in url:
                    raise http_error(url, 403)
            if url.startswith(collect.REDHAT_API):
                self.calls.append((url, kw))
                page = pages[len(self.calls) - 1]
                if isinstance(page, Exception):
                    raise page
                return page if isinstance(page, str) else json.dumps(page)
            if url == collect.ZEROWIRE_RSS:
                return rss("zw", SEED_ZW)
            if "known_exploited" in url:
                return json.dumps({"vulnerabilities": [
                    {"cveID": SEED_KEV, "dateAdded": day(3), "vulnerabilityName": "k", "vendorProject": "v", "product": "p"},
                    {"cveID": "CVE-2026-10003", "dateAdded": day(91), "vulnerabilityName": "old", "vendorProject": "v", "product": "p"}]})
            return rss("ConfusedTCP", SEED_NEWS if "feedburner" in url else "none")

        p = mock.patch.multiple(collect, get=fake, REDHAT_PER_PAGE=2, REDHAT_MAX_PAGES=4)
        s = mock.patch.object(collect.time, "sleep", self.sleeps.append)
        for m in (p, s):
            m.start()
            self.addCleanup(m.stop)

    def fetch(self, pages, **kw):
        self.patched(pages, **kw)
        rows, parsed = collect.SOURCES["redhat"][1](None)
        return {r["cves"][0]: r for r in rows}, parsed


class Paging(RedHatCase):
    def test_single_short_page(self):
        rows, parsed = self.fetch([[item(20001)]])
        self.assertEqual((list(rows), parsed, self.sleeps), (["CVE-2026-20001"], 1, []))
        url, kw = self.calls[0]
        self.assertEqual(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)),
                         {"severity": "critical,important", "after": day(90), "per_page": "2", "page": "1"})
        self.assertEqual(kw, {"tries": 1})  # get() 內部重試會短於 Crawl-delay

    def test_many_pages_wait_ten_seconds_between_requests(self):
        rows, parsed = self.fetch([[item(20001), item(20002)], [item(20003), item(20004)], [item(20005)]])
        self.assertEqual((len(rows), parsed), (5, 5))
        self.assertEqual([urllib.parse.parse_qs(u)["page"] for u, _ in self.calls], [["1"], ["2"], ["3"]])
        self.assertEqual(self.sleeps, [10, 10])

    def test_exactly_full_page_ends_on_empty_page(self):
        rows, parsed = self.fetch([[item(20001), item(20002)], []])
        self.assertEqual((len(rows), parsed, len(self.calls)), (2, 2, 2))

    def test_same_cve_across_pages_is_kept_once(self):
        rows, parsed = self.fetch([[item(20001), item(20002)], [item(20002)]])
        self.assertEqual((sorted(rows), parsed), (["CVE-2026-20001", "CVE-2026-20002"], 3))

    def test_repeated_page_and_endless_pages_fail(self):
        same = [item(20001), item(20002)]
        with self.assertRaisesRegex(ValueError, "重複"):
            self.fetch([same, same])
        with self.assertRaisesRegex(ValueError, "仍未結束"):
            self.fetch([[item(20000 + 2 * i), item(20001 + 2 * i)] for i in range(5)])

    def test_html_error_object_or_renamed_field_fails(self):
        renamed = {k: v for k, v in item(20001).items() if k != "severity"}
        for bad in ("<html>Just a moment...</html>", {"message": "error"}, ["x"], [renamed], []):
            with self.subTest(bad=bad), self.assertRaises((ValueError, KeyError)):
                self.fetch([bad])

    def test_second_page_failure_writes_no_partial_file(self):
        out = tempfile.mkdtemp()
        full = [item(20001), item(20002)]
        for bad in (http_error("u", 500), TimeoutError("t"), "<html></html>"):
            self.patched([full, bad])
            with self.subTest(bad=bad), mock.patch.object(sys, "argv", ["collect.py", "--out", out, "--only", "redhat,thn"]), \
                    mock.patch("builtins.print"):
                self.assertEqual(collect.main(), 0)  # 其他來源照常
            status = json.loads(read(os.path.join(out, "status.json")))
            self.assertEqual((status["redhat"]["ok"], status["thn"]["ok"]), (False, True))
            self.assertFalse(os.path.exists(os.path.join(out, "redhat.jsonl")))


class Selection(RedHatCase):
    def test_important_needs_a_seed_or_kernel_and_lower_severities_are_dropped(self):
        rows, parsed = self.fetch([[item(20001), item(20002, "important")],
                                   [item(SEED_ZW, "important"), item(SEED_KEV, "important")],
                                   [item(SEED_NEWS, "important"), item("CVE-2026-10003", "important")],
                                   [item(20004, "important", title="kernel: improper ICMP error handling")]])
        self.assertEqual(set(rows), {"CVE-2026-20001", "CVE-2026-20004", SEED_ZW, SEED_KEV, SEED_NEWS})
        self.assertEqual(parsed, 7)

    def test_low_and_moderate_are_dropped_even_when_seeded(self):
        rows, _ = self.fetch([[item(SEED_ZW, "low"), item(SEED_KEV, "moderate")], [item(20001)]])
        self.assertEqual(list(rows), ["CVE-2026-20001"])

    def test_no_seed_hit_is_not_an_error_but_nothing_valid_is(self):
        self.assertEqual(self.fetch([[item(20002, "important")]]), ({}, 1))
        with self.assertRaisesRegex(ValueError, "欄位可能改了"):
            self.fetch([[item(20001, "low")]])

    def test_news_seed_failure_is_tolerated_but_zerowire_failure_is_not(self):
        with mock.patch("builtins.print"):
            rows, _ = self.fetch([[item(20001), item(SEED_NEWS, "important")], []], broken=tuple(NEWS_HOSTS.values()))
        self.assertEqual(list(rows), ["CVE-2026-20001"])
        with self.assertRaises(urllib.error.HTTPError):
            self.fetch([[item(20001)]], broken=("radar.cloudflare.com",))

    def test_dates_use_taipei_and_out_of_range_rows_are_dropped(self):
        rows, _ = self.fetch([
            [item(20001, date=day(1) + "T15:59:59Z"), item(20002, date=day(1) + "T16:00:00Z")],
            [item(20003, date=day(0) + "T16:00:00Z"), item(20004, date=day(91) + "T15:00:00Z")],
            [item(20005, date=day(90)), item(20006, date="unknown")],
            [item("CVE-2026-1x")]])
        self.assertEqual({c: r["date"] for c, r in rows.items()},
                         {"CVE-2026-20001": day(1), "CVE-2026-20002": day(0), "CVE-2026-20005": day(90)})

    def test_title_falls_back_to_cve_and_nothing_else_is_written(self):
        long = "x" * (collect.REDHAT_TITLE_MAX + 1)
        rows, _ = self.fetch([[item(20001, title=None), item(20002, title="  ")],
                              [item(20003, title=long), item(20004, title="pkg:\n a <b> c")]] + [[]])
        self.assertEqual([r["title"] for r in rows.values()],
                         ["CVE-2026-20001", "CVE-2026-20002", "CVE-2026-20003", "pkg: a <b> c"])
        for cve, r in rows.items():
            self.assertEqual(set(r), {"id", "date", "source", "title", "url", "cves"})
            self.assertEqual((r["source"], r["id"], r["url"]), ("Red Hat", *["https://access.redhat.com/security/cve/" + cve] * 2))
        text = json.dumps(rows)
        self.assertNotIn(FORBIDDEN, text)
        self.assertNotIn("x" * 50, text)


class NewsCves(unittest.TestCase):
    def test_three_news_sources_extract_cves_without_body(self):
        body = f"{FORBIDDEN} {SEED_NEWS} {SEED_NEWS.lower()}"
        for name, host in NEWS_HOSTS.items():
            urls = []
            with self.subTest(name=name), mock.patch.object(collect, "get", lambda u, *a, **k: urls.append(u) or rss("ConfusedTCP", body)):
                rows, _ = collect.SOURCES[name][1](None)
                self.assertIn(host, urls[0])
                self.assertEqual((rows[0]["title"], rows[0]["cves"]), ("ConfusedTCP", [SEED_NEWS]))
                self.assertNotIn(FORBIDDEN, json.dumps(rows))


class Site(unittest.TestCase):
    def stored(self, d):
        return {os.path.join(k, n): read(os.path.join(d, "data", k, n)) for k in ("official", "news")
                if os.path.isdir(os.path.join(d, "data", k)) for n in os.listdir(os.path.join(d, "data", k))}

    def build(self, rows):
        d = sandbox()
        with open(os.path.join(d, "watchlist.csv"), "w", encoding="utf-8-sig") as f:
            f.write("類別,vendorProject,product,別名\nOS,Red Hat,*,紅帽\n")
        put(d, rows)
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        before = self.stored(d)
        put(d, [{k: v for k, v in r.items() if k != "cves" or r["kind"] != "news"} for r in rows])  # 新聞重收時沒帶 CVE
        again = run(d, "export.py", "incoming")
        self.assertIn("新增 0 筆", again.stdout)
        self.assertEqual(self.stored(d), before)  # 重跑結果相同，舊 CVE 仍在
        r = run(d, "check.py")
        self.assertEqual(r.returncode, 0, r.stdout)
        r = run(d, "build.py")
        self.assertEqual(r.returncode, 0, r.stderr)
        page = read(os.path.join(d, "_site", "index.html"))
        line = next(x for x in page.splitlines() if x.startswith("const D = "))
        return json.loads(line[len("const D = "):-1]), page, read(os.path.join(d, "_site", "docs.html"))

    def row(self, kind, source, cve, ago=1, n=1):
        u = f"https://example.com/{source}/{cve}/{n}".replace(" ", "")
        return {"kind": kind, "id": u, "url": u, "date": day(ago), "source": source, "title": f"{source} {n}", "cves": [cve]}

    def test_red_hat_routes_to_vulns_and_xref_needs_two_sources(self):
        both, alone = "CVE-2026-157840", "CVE-2026-20001"
        data, *_ = self.build([
            self.row("official", "Red Hat", alone), self.row("official", "Red Hat", both),
            self.row("news", "BleepingComputer", both, ago=3, n=1), self.row("news", "BleepingComputer", both, ago=2, n=2)])
        self.assertEqual(data["official"], [])
        self.assertEqual({(x["s"], x["c"][0], x.get("w")) for x in data["tw"]}, {("Red Hat", alone, True), ("Red Hat", both, True)})
        self.assertEqual([(x["c"], x["k"]) for x in data["xref"]], [(both, False)])
        self.assertEqual([(r["s"], r["t"]) for r in data["xref"][0]["r"]],
                         [("Red Hat", "Red Hat 1"), ("BleepingComputer", "BleepingComputer 2")])

    def test_registered_as_international_api_source(self):
        self.assertEqual((build.NAMES["redhat"], build.SOURCE_INFO["redhat"]), ("Red Hat", (build._GL, build._API)))
        self.assertIn("Red Hat", build.INTL)
        self.assertIn("Red Hat", build.VULN_ADVISORIES)
        self.assertEqual(collect.SOURCES["redhat"][0], "official")
        self.assertFalse({"ubuntu", "securityweek"} & set(collect.SOURCES))

    def test_attribution_is_on_both_pages(self):
        _, *pages = self.build([self.row("official", "Red Hat", "CVE-2026-20001")])
        for page in pages:
            for text in ("https://access.redhat.com/security/data", "https://creativecommons.org/licenses/by/4.0/",
                         "This product uses the NVD API but is not endorsed or certified by the NVD.", "https://www.first.org/epss/"):
                self.assertIn(text, page)


if __name__ == "__main__":
    unittest.main()
