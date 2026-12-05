import datetime as dt
import email.utils
import json
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import collect  # noqa: E402
from test_pipeline import put, read, run, sandbox  # noqa: E402

KEV = {"kind": "kev", "id": "CVE-2026-1", "date": "2026-12-01", "source": "CISA KEV", "title": "t",
       "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1", "vendor": "v", "product": "p", "ransomware": False}
SCORE = {"id": "CVE-2026-1", "date": "2026-12-01", "title": "CVE-2026-1"}
NVD_ROW = {**SCORE, "kind": "nvd", "source": "NVD", "url": KEV["url"],
           "cvss": ["3.1 NVD 8.8", "3.1 第三方 9.8"], "automatable": "yes", "impact": "total"}
EPSS_ROW = {**SCORE, "kind": "epss", "source": "FIRST EPSS", "url": "https://api.first.org/data/v1/epss?cve=CVE-2026-1",
            "epss": "0.153850000", "percentile": "0.968810000", "scored": "2026-12-04"}


class ScoreData(unittest.TestCase):
    def test_scores_survive_a_run_where_only_kev_succeeded(self):
        d = sandbox()
        put(d, [KEV, NVD_ROW, EPSS_ROW])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        put(d, [KEV])
        run(d, "export.py", "incoming")
        nvd = json.loads(read(os.path.join(d, "data", "nvd", "2026-12.jsonl")))
        epss = json.loads(read(os.path.join(d, "data", "epss", "2026-12.jsonl")))
        self.assertEqual((nvd["cvss"], epss["epss"]), (NVD_ROW["cvss"], EPSS_ROW["epss"]))
        r = run(d, "check.py")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_extra_score_field_is_rejected(self):
        d = sandbox()
        put(d, [NVD_ROW])
        run(d, "export.py", "incoming")
        path = os.path.join(d, "data", "nvd", "2026-12.jsonl")
        row = {**json.loads(read(path)), "description": "x"}
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        self.assertEqual(run(d, "check.py").returncode, 1)


class TechOrange(unittest.TestCase):
    def test_only_security_or_ai_titles_are_kept(self):
        today = email.utils.format_datetime(dt.datetime.now(collect.TPE))
        titles = ["駭客仿冒 App 竊取憑證", "算力需求推升 AI 投資", "超商推出新口味霜淇淋"]
        xml = "".join(f"<item><title>{t}</title><link>https://techorange.com/{i}</link><pubDate>{today}</pubDate></item>"
                      for i, t in enumerate(titles))
        with mock.patch.object(collect, "get", lambda *a, **k: xml):
            rows, parsed = collect.SOURCES["techorange"][1](None)
        self.assertEqual(parsed, 3)
        self.assertEqual([(r["source"], r["title"]) for r in rows], [("科技報橘", t) for t in titles[:2]])


ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"


def metric(source, version, score):
    return {"source": source, "type": "Primary" if source == "nvd@nist.gov" else "Secondary",
            "cvssData": {"version": version, "baseScore": score}}


def ssvc(source, automatable, impact):
    return {"source": source, "ssvcData": {"role": "CISA Coordinator", "options": [
        {"exploitation": "active"}, {"automatable": automatable}, {"technicalImpact": impact}]}}


def cve(name, added, metrics):
    return {"cve": {"id": name, "cisaExploitAdd": added, "metrics": metrics}}


def day(ago):
    return (dt.datetime.now(collect.TPE).date() - dt.timedelta(days=ago)).isoformat()


class Nvd(unittest.TestCase):
    def fetch(self, pages):
        calls = []

        def fake(url, **kw):
            calls.append((url, kw.get("headers", {})))
            return json.dumps(pages[len(calls) - 1])

        with mock.patch.object(collect, "get", fake), mock.patch.object(collect, "NVD_PAUSE", 0):
            return collect.SOURCES["nvd"][1](None), calls

    def test_scores_and_scorer_labels(self):
        full = {"cvssMetricV40": [metric("a@b", "4.0", 9.0)],
                "cvssMetricV31": [metric("a@b", "3.1", 9.8), metric(ADP, "3.1", 7.5), metric("nvd@nist.gov", "3.1", 8.8)],
                "ssvcV203": [ssvc("someone-else", "no", "partial"), ssvc(ADP, "yes", "total")]}
        only4 = {"cvssMetricV40": [metric("a@b", "4.0", 6.9)], "ssvcV203": [ssvc("someone-else", "no", "partial")]}
        page = {"totalResults": 3, "vulnerabilities": [
            cve("CVE-2026-1", day(1), full), cve("CVE-2026-2", day(90), only4), cve("CVE-2020-3", day(91), full)]}
        (rows, parsed), calls = self.fetch([page])
        self.assertEqual((parsed, [r["id"] for r in rows]), (3, ["CVE-2026-1", "CVE-2026-2"]))
        self.assertEqual(rows[0]["cvss"], ["3.1 NVD 8.8", "3.1 CISA-ADP 7.5", "3.1 第三方 9.8"])
        self.assertEqual((rows[0]["automatable"], rows[0]["impact"], rows[0]["date"]), ("yes", "total", day(1)))
        self.assertEqual(rows[1]["cvss"], ["4.0 第三方 6.9"])
        self.assertNotIn("automatable", rows[1])
        self.assertNotIn("a@b", json.dumps(rows, ensure_ascii=False))
        self.assertEqual(len(calls), 1)
        self.assertIn("hasKev&resultsPerPage=2000", calls[0][0])
        self.assertEqual(calls[0][1], {"Accept-Encoding": "gzip"})

    def test_pages_are_followed(self):
        good = {"cvssMetricV31": [metric("a@b", "3.1", 5.0)], "ssvcV203": [ssvc(ADP, "no", "partial")]}
        pages = [{"totalResults": 2, "vulnerabilities": [cve("CVE-2026-1", day(1), good)]},
                 {"totalResults": 2, "vulnerabilities": [cve("CVE-2026-2", day(1), good)]}]
        (rows, _), calls = self.fetch(pages)
        self.assertEqual(len(rows), 2)
        self.assertIn("startIndex=1", calls[1][0])

    def test_incomplete_or_renamed_response_fails(self):
        good = {"cvssMetricV31": [metric("a@b", "3.1", 5.0)], "ssvcV203": [ssvc(ADP, "no", "partial")]}
        short = [{"totalResults": 2, "vulnerabilities": [cve("CVE-2026-1", day(1), good)]},
                 {"totalResults": 2, "vulnerabilities": []}]
        for pages in (short, [{"totalResults": 1, "vulnerabilities": [cve("CVE-2026-1", day(1), {})]}],
                      [{"totalResults": 0, "vulnerabilities": []}]):
            with self.assertRaises(ValueError):
                self.fetch(pages)


class Epss(unittest.TestCase):
    def fetch(self, count, truncate=False):
        kev_json = {"vulnerabilities": [
            {"cveID": f"CVE-2026-{i}", "dateAdded": day(1 if i < count else 91), "vulnerabilityName": "n",
             "vendorProject": "v", "product": "p"} for i in range(count + 1)]}
        batches = []

        def fake(url, **kw):
            if "cisa.gov" in url:
                return json.dumps(kev_json)
            ids = url.split("cve=")[1].split(",")
            batches.append(ids)
            data = [{"cve": i, "epss": "0.153850000", "percentile": "0.968810000", "date": "2026-12-04"} for i in ids]
            return json.dumps({"total": len(data) + truncate, "data": data})

        with mock.patch.object(collect, "get", fake):
            return collect.SOURCES["epss"][1](None), batches

    def test_recent_kev_only_in_batches_dated_by_kev(self):
        (rows, parsed), batches = self.fetch(150)
        self.assertEqual(([len(b) for b in batches], len(rows), parsed), ([100, 50], 150, 150))
        self.assertEqual((rows[0]["date"], rows[0]["scored"], rows[0]["epss"], rows[0]["title"]),
                         (day(1), "2026-12-04", "0.153850000", rows[0]["id"]))
        self.assertTrue(rows[0]["url"].startswith("https://api.first.org/data/v1/epss?cve=CVE-"))

    def test_truncated_answer_fails(self):
        with self.assertRaises(ValueError):
            self.fetch(3, truncate=True)


class Page(unittest.TestCase):
    def kev_entries(self, rows):
        d = sandbox()
        put(d, rows)
        run(d, "export.py", "incoming")
        r = run(d, "build.py", "--out", os.path.join(d, "o"))
        self.assertEqual(r.returncode, 0, r.stderr)
        page = read(os.path.join(d, "o", "index.html"))
        return {x["c"]: x for x in json.loads(re.search(r"const D = (\{.*\});\n", page)[1])["kev"]}

    def test_scores_are_attached_by_cve_and_missing_ones_are_omitted(self):
        today = day(0)
        kev = {**KEV, "date": today}
        got = self.kev_entries([kev, {**kev, "id": "CVE-2026-2"}, {**NVD_ROW, "date": today}, {**EPSS_ROW, "date": today}])
        one = got["CVE-2026-1"]
        self.assertEqual((one["cv"], one["au"], one["im"], one["ep"], one["ed"]),
                         (NVD_ROW["cvss"], "yes", "total", "0.153850000", "2026-12-04"))
        self.assertFalse({"cv", "au", "im", "ep", "ed"} & set(got["CVE-2026-2"]))

    def test_nvd_without_ssvc_or_cvss_adds_no_empty_values(self):
        today = day(0)
        bare = {k: v for k, v in NVD_ROW.items() if k not in ("automatable", "impact")}
        got = self.kev_entries([{**KEV, "date": today}, {**bare, "date": today, "cvss": []}])
        self.assertFalse({"cv", "au", "im", "ep"} & set(got["CVE-2026-1"]))


class Incomplete(unittest.TestCase):
    def test_epss_without_score_date_is_not_shown(self):
        today = day(0)
        row = {k: v for k, v in EPSS_ROW.items() if k != "scored"}
        got = Page().kev_entries([{**KEV, "date": today}, {**row, "date": today}])
        self.assertFalse({"ep", "ed"} & set(got["CVE-2026-1"]))


class Notices(unittest.TestCase):
    def test_required_attribution_is_on_both_pages(self):
        d = sandbox()
        os.mkdir(os.path.join(d, "data"))
        self.assertEqual(run(d, "build.py", "--out", os.path.join(d, "o")).returncode, 0)
        for name in ("index.html", "docs.html"):
            page = read(os.path.join(d, "o", name))
            self.assertIn("This product uses the NVD API but is not endorsed or certified by the NVD.", page, name)
            self.assertIn("https://www.first.org/epss/", page, name)


class UntrustedValues(unittest.TestCase):
    """外部 API 的值會原樣公開：格式不符就整個來源算失敗。"""

    def nvd(self, version="3.1", score=5.0, automatable="no", impact="partial", name="CVE-2026-1", pages=None):
        metrics = {"cvssMetricV31": [metric("a@b", version, score)], "ssvcV203": [ssvc(ADP, automatable, impact)]}
        return Nvd().fetch(pages or [{"totalResults": 1, "vulnerabilities": [cve(name, day(1), metrics)]}])

    def test_nvd_rejects_unexpected_values(self):
        self.nvd()
        for bad in ({"version": "x a@b"}, {"score": "9.8"}, {"score": 11}, {"score": True},
                    {"automatable": {"contact": "a@b"}}, {"impact": ""}, {"name": "someone"}):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.nvd(**bad)

    def test_nvd_shrinking_total_or_repeated_rows_fail(self):
        good = {"cvssMetricV31": [metric("a@b", "3.1", 5.0)], "ssvcV203": [ssvc(ADP, "no", "partial")]}
        one = cve("CVE-2026-1", day(1), good)
        shrink = [{"totalResults": 3, "vulnerabilities": [one]},
                  {"totalResults": 2, "vulnerabilities": [cve("CVE-2026-2", day(1), good)]},
                  {"totalResults": 2, "vulnerabilities": []}]
        repeat = [{"totalResults": 2, "vulnerabilities": [one]}, {"totalResults": 2, "vulnerabilities": [one]},
                  {"totalResults": 2, "vulnerabilities": []}]
        for pages in (shrink, repeat):
            with self.assertRaises(ValueError):
                self.nvd(pages=pages)

    def epss(self, count=3, drop=0, **override):
        kev_json = {"vulnerabilities": [{"cveID": f"CVE-2026-{i}", "dateAdded": day(1), "vulnerabilityName": "n",
                                         "vendorProject": "v", "product": "p"} for i in range(count)]}

        def fake(url, **kw):
            if "cisa.gov" in url:
                return json.dumps(kev_json)
            ids = url.split("cve=")[1].split(",")
            data = [{"cve": i, "epss": "0.5", "percentile": "1.000000000", "date": "2026-12-04", **override} for i in ids]
            if len(ids) < 100 and drop:
                data = data[drop:]
            return json.dumps({"total": len(data), "data": data})

        with mock.patch.object(collect, "get", fake):
            return collect.SOURCES["epss"][1](None)

    def test_epss_rejects_unexpected_values(self):
        self.epss()
        for bad in ({"epss": ""}, {"epss": 0.5}, {"epss": "1.5"}, {"percentile": "nan"}, {"date": 20261204}, {"date": "a@b"}, {"date": ""}, {"date": None}, {"date": "2026-02-30"}):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.epss(**bad)

    def test_epss_missing_a_whole_batch_fails_but_a_few_gaps_are_ok(self):
        self.assertEqual(len(self.epss(count=119, drop=3)[0]), 116)
        with self.assertRaises(ValueError):
            self.epss(count=119, drop=19)


if __name__ == "__main__":
    unittest.main()
