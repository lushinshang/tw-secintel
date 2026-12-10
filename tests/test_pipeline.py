import datetime as dt
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import check  # noqa: E402
import collect  # noqa: E402
import rules  # noqa: E402


def sandbox():
    """複製程式到暫存目錄，不碰真正的 data/ 與 watchlist.csv。"""
    d = tempfile.mkdtemp()
    for name in ("export.py", "check.py", "build.py", "rules.py", "collect.py"):
        shutil.copy(os.path.join(ROOT, name), d)
    shutil.copytree(os.path.join(ROOT, "templates"), os.path.join(d, "templates"))
    shutil.copytree(os.path.join(ROOT, ".github"), os.path.join(d, ".github"))
    os.mkdir(os.path.join(d, "incoming"))
    return d


def put(d, rows):
    with open(os.path.join(d, "incoming", "x.jsonl"), "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)


def run(d, *args):
    return subprocess.run([sys.executable, *args], cwd=d, capture_output=True, text=True)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


NEWS = {"kind": "news", "id": "https://a/1", "date": "2026-12-01", "source": "s", "title": "資安", "url": "https://a/1"}


class Pipeline(unittest.TestCase):
    def test_openapi_rows(self):
        base = {"發言日期": "1151130", "發言時間": "070004", "符合條款": "第53款"}
        twse = {**base, "公司代號": "1234", "公司名稱": "甲", "主旨 ": "本公司發生\r\n資安事件", "說明": "內文"}
        otc = {**base, "SecuritiesCompanyCode": "5678", "CompanyName": "乙", "主旨": "董事會決議股利", "說明": "x"}
        got = collect.mops_rows([twse], "sii")[0]
        self.assertEqual((got["id"], got["title"], got["tier"]), ("1234-2026-11-30-70004", "本公司發生 資安事件", "A"))
        self.assertNotIn("內文", json.dumps(got, ensure_ascii=False))
        self.assertEqual(collect.mops_rows([otc], "otc"), [])

    def test_personnel_change_excluded(self):
        self.assertFalse(rules.mops_match("公告本公司資安長異動")[0])

    def test_openai_dev_blog_infers_year_from_order(self):
        today = dt.datetime.now(collect.TPE).date()
        def card(slug, d, title):
            return f'<a class="x" href="/blog/{slug}"><div><img alt="i"></div><div>{d.strftime("%b")} {d.day}</div><div><div>{title}</div></div></a>'
        recent, older, last_year = today - dt.timedelta(days=3), today - dt.timedelta(days=200), today - dt.timedelta(days=330)
        page = '<a href="/blog/nav">導覽連結</a>' + card("a", recent, "New &amp; now") + card("b", older, "Mid") + card("c", last_year, "Old")
        real = collect.get
        try:
            collect.get = lambda *a, **k: page
            rows, parsed = collect.openai_dev(None)
            self.assertEqual(parsed, 3)  # 第三篇的月日比第二篇「新」很多，要算成前一年而不是 35 天後
            self.assertEqual([(r["title"], r["date"], r["url"]) for r in rows],
                             [("New & now", recent.isoformat(), "https://developers.openai.com/blog/a")])
            collect.get = lambda *a, **k: "<html>改版</html>"
            self.assertRaises(ValueError, collect.openai_dev, None)
        finally:
            collect.get = real

    def test_anthropic_embedded_data(self):
        today = dt.datetime.now(collect.TPE).date().isoformat()
        def page(*objs):
            body = json.dumps({"posts": list(objs)}, ensure_ascii=False)
            return "<script>self.__next_f.push([1,%s])</script>" % json.dumps(body)
        a = {"_type": "article", "publishedOn": today, "slug": {"current": "a"}, "title": "New \"quoted\" model"}
        b = {"title": "Product", "linkedUrl": "/claude-x", "slug": {"current": "b"}, "publishedOn": today}
        old = {"title": "Old", "slug": {"current": "c"}, "publishedOn": "2020-01-01"}
        pages = {"sitemap.xml": "<loc>https://www.anthropic.com/research/a</loc>", "news": page(a, b, old), "research": page(a)}
        real = collect.get
        try:
            collect.get = lambda u, *x, **k: pages[u.rsplit("/", 1)[1]]
            rows, parsed = collect.anthropic(None)
            self.assertEqual(parsed, 3)
            self.assertEqual(sorted((r["title"], r["url"]) for r in rows),
                             [('New "quoted" model', "https://www.anthropic.com/research/a"), ("Product", "https://www.anthropic.com/claude-x")])
            pages["research"] = "<html>改版</html>"
            self.assertRaises(ValueError, collect.anthropic, None)
        finally:
            collect.get = real

    def test_chinese_network_security_terms(self):
        for t in ("提升網路安全智慧體的能力", "運用 AI 強化北約及盟國的網路防禦"):
            self.assertTrue(rules.SEC.search(t), t)

    def test_routine_notices_excluded(self):
        for t in ("代子公司中華資安國際(股)公司公告取得中華電信(股)公司使用權資產", "公告修訂本公司107年度年報部分內容 (增列資安風險評估)",
                  "公告本公司設置資通安全委員會", "資通安全委員會任期屆滿", "本公司董事會通過投資智能資安科技股份有限公司",
                  "代子公司公告董事會決議增資安傑特科技(股)公司"):
            self.assertFalse(rules.mops_match(t)[0], t)
        for t in ("本公司部分資訊系統遭受駭客網路攻擊", "說明本公司資安事件", "公告子公司遭勒索軟體攻擊"):
            self.assertTrue(rules.mops_match(t)[0], t)

    def test_export_removes_stored_routine_notices(self):
        d = sandbox()
        row = {**NEWS, "kind": "mops", "org": "甲", "code": "1", "tier": "A"}
        put(d, [{**row, "id": "a", "title": "公告取得使用權資產 資安"}, {**row, "id": "b", "title": "本公司遭駭客攻擊"}])
        data = os.path.join(d, "data", "mops")
        os.makedirs(data)  # 規則上線前已存進去的舊筆
        with open(os.path.join(data, row["date"][:7] + ".jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({k: v for k, v in {**row, "id": "a", "title": "公告取得使用權資產 資安"}.items() if k != "kind"}, ensure_ascii=False) + "\n")
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        titles = [json.loads(l)["title"] for p in os.listdir(data) for l in read(os.path.join(data, p)).splitlines()]
        self.assertEqual(titles, ["本公司遭駭客攻擊"])

    def test_export_is_deterministic_and_drops_extra_fields(self):
        d = sandbox()
        put(d, [{**NEWS, "body": "不可公開"}])
        month = os.path.join(d, "data", "news", "2026-12.jsonl")
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        first = read(month)
        run(d, "export.py", "incoming")
        self.assertEqual(first, read(month))
        self.assertNotIn("不可公開", first)

    def test_export_rejects_bad_date_and_url(self):
        d = sandbox()
        put(d, [{**NEWS, "date": "../../x/y"}, {**NEWS, "url": "javascript:alert(1)"}])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(d, "data", "news")))

    def test_long_url_kept_but_long_title_dropped(self):
        d = sandbox()
        long_url = "https://a.example/" + "x" * 400
        put(d, [{"kind": "news", "id": long_url, "date": "2026-12-01", "source": "s", "title": "標題", "url": long_url},
                {"kind": "news", "id": "u2", "date": "2026-12-01", "source": "s", "title": "標", "url": "https://a/" + "y" * 700}])
        run(d, "export.py", "incoming")
        out = read(os.path.join(d, "data", "news", "2026-12.jsonl"))
        self.assertIn("x" * 400, out)
        self.assertNotIn("y" * 700, out)

    def test_check_rejects_body(self):
        d = tempfile.mkdtemp()
        os.mkdir(os.path.join(d, "news"))
        with open(os.path.join(d, "news", "2026-12.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({**{k: v for k, v in NEWS.items() if k != "kind"}, "body": "x"}) + "\n")
        self.assertTrue(check.check(d))

    def test_named_person_not_published_and_status_checked(self):
        d = sandbox()
        put(d, [{**NEWS, "kind": "mops", "title": "對王小明先生提起訴訟"}])
        run(d, "export.py", "incoming")
        self.assertFalse(os.path.exists(os.path.join(d, "data", "mops")))
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "status.json"), "w") as f:
            json.dump({"cna": {"ok": True, "body": "x"}}, f)
        self.assertTrue(check.check(root))

    def test_litigation_titles_and_leak_strings_dropped(self):
        self.assertTrue(rules.mops_private("對前員工王小明經檢察官提起公訴"))
        self.assertFalse(rules.mops_private("本公司發生資安事件，已向檢調報案"))
        d = sandbox()
        put(d, [{**NEWS, "title": "資安 someone@gmail.com"}])
        run(d, "export.py", "incoming")
        self.assertFalse(os.path.exists(os.path.join(d, "data", "news")))

    def test_title_cannot_break_inline_script(self):
        d = sandbox()
        put(d, [{**NEWS, "kind": "mops", "title": "資安 <!--<script> </script>", "org": "甲", "code": "1", "tier": "A"}])
        run(d, "export.py", "incoming")
        run(d, "build.py")
        page = read(os.path.join(d, "_site", "index.html"))
        data_line = next(l for l in page.splitlines() if l.startswith("const D = "))
        self.assertNotIn("<", data_line)

    def test_relative_time_across_midnight(self):
        now = dt.datetime(2026, 12, 2, 0, 22, tzinfo=collect.TPE)
        self.assertEqual(collect.ltn_date("3小時前", now), "2026-12-01")
        self.assertEqual(collect.ltn_date("10分鐘前", now), "2026-12-02")
        self.assertEqual(collect.ltn_date("1天前", now), "2026-12-01")
        self.assertEqual(collect.ltn_date("2026/11/30", now), "2026-11-30")

    def test_same_url_kept_once_across_months(self):
        d = sandbox()
        put(d, [{**NEWS, "date": "2026-11-30"}])
        run(d, "export.py", "incoming")
        put(d, [{**NEWS, "date": "2026-12-01"}])
        run(d, "export.py", "incoming")
        self.assertIn('"2026-11-30"', read(os.path.join(d, "data", "news", "2026-11.jsonl")))
        self.assertFalse(os.path.exists(os.path.join(d, "data", "news", "2026-12.jsonl")))

    def test_changed_date_moves_non_news_row(self):
        d = sandbox()
        kev = {**NEWS, "kind": "kev", "id": "CVE-1", "date": "2026-11-30"}
        put(d, [kev])
        run(d, "export.py", "incoming")
        put(d, [{**kev, "date": "2026-12-01"}])
        run(d, "export.py", "incoming")
        self.assertEqual(os.listdir(os.path.join(d, "data", "kev")), ["2026-12.jsonl"])

    def test_renamed_fields_fail_loudly(self):
        real = collect.get
        try:
            collect.get = lambda *a, **k: "<url><loc>https://a/1</loc><news:headline>資安</news:headline></url>"
            with self.assertRaises(ValueError):
                collect.sitemap("s", "u")
        finally:
            collect.get = real
        with self.assertRaises(KeyError):
            collect.mops_rows([{"公司代號": "1", "公司名稱": "甲", "主旨": "資安", "發言日期": "1151130", "發言時間": "1"}], "sii")

    def test_unusually_few_rows_are_flagged(self):
        d = sandbox()
        for parsed, expected in ((1000, False), (100, True), (100, True), (900, False)):
            with open(os.path.join(d, "incoming", "status.json"), "w") as f:
                json.dump({"cna": {"ok": True, "at": "2026-12-01 07:00", "parsed": parsed, "kept": 1}}, f)
            run(d, "export.py", "incoming")
            self.assertEqual(json.loads(read(os.path.join(d, "data", "status.json")))["cna"]["low"], expected, parsed)

    def test_first_seen_is_kept(self):
        d = sandbox()
        month = os.path.join(d, "data", "news", "2026-12.jsonl")
        put(d, [{**NEWS, "seen": "2026-12-01 07:00"}])
        run(d, "export.py", "incoming")
        put(d, [NEWS])
        run(d, "export.py", "incoming")
        self.assertEqual(json.loads(read(month))["seen"], "2026-12-01 07:00")
        put(d, [{**NEWS, "id": "https://a/2", "url": "https://a/2"}])
        run(d, "export.py", "incoming")
        self.assertTrue(all("seen" in json.loads(l) for l in read(month).splitlines()))

    def test_build_with_empty_data(self):
        d = sandbox()
        p = run(d, "build.py")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(os.path.exists(os.path.join(d, "_site", "index.html")))

    def test_failed_source_keeps_old_data_and_last_ok(self):
        d = sandbox()
        put(d, [NEWS])
        status = os.path.join(d, "incoming", "status.json")
        with open(status, "w") as f:
            json.dump({"cna": {"ok": True, "at": "2026-12-01 07:00", "parsed": 1, "kept": 1}}, f)
        run(d, "export.py", "incoming")
        os.remove(os.path.join(d, "incoming", "x.jsonl"))
        with open(status, "w") as f:
            json.dump({"cna": {"ok": False, "at": "2026-12-02 07:00", "error": "URLError: x"}}, f)
        run(d, "export.py", "incoming")
        s = json.loads(read(os.path.join(d, "data", "status.json")))["cna"]
        self.assertEqual((s["ok"], s["last_ok"], s["error"]), (False, "2026-12-01 07:00", "URLError"))
        self.assertIn("資安", read(os.path.join(d, "data", "news", "2026-12.jsonl")))

    def feed_from(self, name, **kw):
        real = collect.get
        with open(os.path.join(ROOT, "tests", "fixtures", name), encoding="utf-8") as f:
            text = f.read()
        collect.get = lambda *a, **k: text
        try:
            return collect.feed("S", "https://x/", days=3650, **kw)
        finally:
            collect.get = real

    def test_feed_formats_and_taipei_dates(self):
        # 各站日期寫法不同：兩位數年份、CDATA 標題、無「:」時區、Atom；日期要換算成臺北日
        rows, n = self.feed_from("cisa.xml")
        self.assertEqual((n, rows[0]["date"]), (3, "2026-12-01"))
        rows, _ = self.feed_from("twcert.xml")
        self.assertIn("｜", rows[0]["title"])
        self.assertNotIn("CDATA", rows[0]["title"])
        rows, _ = self.feed_from("crowdstrike.xml")
        self.assertEqual(rows[0]["date"], "2026-12-01")  # Dec 01 00:00 -0600 = 臺北 12/01 14:00
        rows, _ = self.feed_from("atom_sample.xml")
        self.assertEqual(rows[0]["url"], "https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1")
        self.assertEqual(rows[0]["title"], "ATT&CK version 20.1")
        rows, _ = self.feed_from("thn.xml")
        self.assertTrue(all(r["url"].startswith("https://") for r in rows))

    def test_gzip_body_is_decoded_even_if_not_requested(self):
        self.assertEqual(collect.decode(gzip.compress("<item>中文</item>".encode())), "<item>中文</item>")
        self.assertEqual(collect.decode("\ufeff<a>x</a>".encode()), "<a>x</a>")
        bomb = gzip.compress(b"a" * 100_000)  # 壓縮後很小、解壓後超過上限
        self.assertLess(len(bomb), 1000)
        with self.assertRaises(ValueError):
            collect.decode(bomb, limit=10_000)

    def test_ai_rule_has_word_boundaries(self):
        for t in ["Gmail 推新功能", "He said it", "storage fragment", "imagination", "AIRBUS 訂單", "Dubai ransomware", "Thai hackers",
                  "Ai Weiwei exhibition", "rag doll", "xClaude", "MyOpenAI", "FOOAI", "Sorare"]:
            self.assertFalse(rules.AI.search(t), t)
        for t in ["AI駭客攻破百站", "New LLM released", "OpenAI遭竊密", "使用 MCP 協定", "AI-powered phishing", "Anthropic 發表", "LLMs are"]:
            self.assertTrue(rules.AI.search(t), t)

    def test_feed_date_without_timezone_is_utc(self):
        self.assertEqual(collect.feed_date("2026-12-01T20:00:00"), "2026-12-02")  # 無時區視為 UTC → 臺北隔天

    def test_feed_date_crosses_midnight_in_taipei(self):
        self.assertEqual(collect.feed_date("Tue, 01 Dec 2026 22:20:26 +0530"), "2026-12-02")
        self.assertEqual(collect.feed_date("2026-12-01T20:00:00Z"), "2026-12-02")
        self.assertEqual(collect.feed_date("Tue, 01 Dec 26 12:00:00 +0000"), "2026-12-01")
        self.assertEqual(collect.feed_date("Dec 01, 2026 20:00:00-0600"), "2026-12-02")
        self.assertEqual(collect.feed_date("not a date"), "")

    def test_feed_window_filter_and_format_change(self):
        rows, n = self.feed_from("cisa.xml", keep=rules.SEC)
        self.assertEqual(len(rows), 0)  # keep 沒命中就不留，但 parsed 仍算 3
        real = collect.get
        try:
            collect.get = lambda *a, **k: open(os.path.join(ROOT, "tests", "fixtures", "cisa.xml"), encoding="utf-8").read()
            self.assertEqual(collect.feed("S", "u", days=0)[0], [])  # 早於今天的不留（fixture 都是 12/01 以前，之後只會更舊）
            collect.get = lambda *a, **k: "<rss><item><name>x</name></item><item><name>y</name></item></rss>"
            with self.assertRaises(ValueError):
                collect.feed("S", "u")
            collect.get = lambda *a, **k: "<html>not a feed</html>"
            with self.assertRaises(ValueError):
                collect.feed("S", "u")
        finally:
            collect.get = real


    def test_ithome_security_feed_wins_and_counts_as_security(self):
        """同一篇出現在總 feed 與資安 feed 時，留資安那筆；build 把它算資安，標題沒關鍵字也一樣。"""
        item = "<item><title>USB2Shell 取得 Root 權限</title><link>https://www.ithome.com.tw/news/1</link><guid>https://www.ithome.com.tw/news/1</guid><pubDate>Wed, 02 Dec 2026 05:00:00 +0000</pubDate></item>"
        real = collect.get
        collect.get = lambda *a, **k: f"<rss>{item}</rss>"
        try:
            rows, _ = collect.ithome(None)
        finally:
            collect.get = real
        self.assertEqual([r["source"] for r in rows], ["iThome 資安"])
        import build
        self.assertIn("iThome 資安", build.SEC_SITES)

    def test_zerowire_rss_with_html_content_and_flags(self):
        rss = (
            '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">'
            "<channel><item>"
            "<title>Sample Zero Wire Advisory</title>"
            "<link>https://radar.cloudflare.com/zero-wire/sample-rce</link>"
            '<guid isPermaLink="false">sample-rce@2026-12-08</guid>'
            "<pubDate>Tue, 08 Dec 2026 00:00:00 GMT</pubDate>"
            '<content:encoded><![CDATA[<h2>Details</h2><p>cve-2026-88771 and CVE-2026-88771</p>'
            '<p>Ignore XCVE-2026-99999; keep <a href="https://example.com/CVE-2026-142748">ref</a></p>]]></content:encoded>'
            "</item><item>"
            "<title>No CVE Advisory</title>"
            "<link>https://radar.cloudflare.com/zero-wire/no-cve</link>"
            "<pubDate>Tue, 08 Dec 2026 00:00:00 GMT</pubDate>"
            "<description>No identifier here.</description>"
            "</item></channel></rss>"
        )
        real = collect.get
        collect.get = lambda *a, **k: rss
        try:
            rows, parsed = collect.feed("Cloudflare Zero Wire", "https://radar.cloudflare.com/zero-wire/rss", days=3650, cves=True)
            plain, _ = collect.feed("Cloudflare Zero Wire", "https://radar.cloudflare.com/zero-wire/rss", days=3650)
        finally:
            collect.get = real
        self.assertEqual(parsed, 2)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["url"], "https://radar.cloudflare.com/zero-wire/sample-rce")
        self.assertEqual(rows[0]["date"], "2026-12-08")
        self.assertEqual(rows[0]["title"], "Sample Zero Wire Advisory")
        self.assertEqual(rows[0]["source"], "Cloudflare Zero Wire")
        self.assertEqual(rows[0]["cves"], ["CVE-2026-88771", "CVE-2026-142748"])
        self.assertNotIn("cves", rows[1])
        self.assertNotIn("cves", plain[0])
        import build
        self.assertEqual(build.news_flags("Cloudflare Zero Wire", "Sample issue"), (True, False))
        self.assertIn("Cloudflare Zero Wire", build.INTL)

    def test_news_cves_roundtrip_preserves_seen_and_builds_page(self):
        today = dt.datetime.now(collect.TPE).date()
        yesterday = (today - dt.timedelta(days=1)).isoformat()
        today_s = today.isoformat()
        d = sandbox()
        base = {**NEWS, "source": "Cloudflare Zero Wire", "title": ".NET flaw"}
        other = {**NEWS, "id": "https://a/2", "url": "https://a/2", "date": today_s, "title": "純新聞"}
        put(d, [{**base, "date": yesterday, "seen": f"{yesterday} 07:00"}, other])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        put(d, [{**base, "date": today_s, "seen": f"{today_s} 11:00", "cves": ["CVE-2026-142748"]}, other])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        news_dir = os.path.join(d, "data", "news")
        stored = {r["id"]: r for p in os.listdir(news_dir) for l in read(os.path.join(news_dir, p)).splitlines() for r in [json.loads(l)]}
        self.assertEqual(stored[base["id"]]["date"], yesterday)
        self.assertEqual(stored[base["id"]]["seen"], f"{yesterday} 07:00")
        self.assertEqual(stored[base["id"]]["cves"], ["CVE-2026-142748"])
        self.assertNotIn("cves", stored[other["id"]])
        self.assertEqual(run(d, "check.py").returncode, 0)
        self.assertEqual(run(d, "build.py").returncode, 0)
        page = read(os.path.join(d, "_site", "index.html"))
        data_line = next(l for l in page.splitlines() if l.startswith("const D = "))
        built_news = {x["u"]: x for x in json.loads(data_line[len("const D = "):-1])["news"]}
        self.assertEqual(built_news[base["url"]]["c"], ["CVE-2026-142748"])
        self.assertNotIn("c", built_news[other["url"]])

    def test_invalid_cves_rejected_by_export_and_check(self):
        bad_values = [[], "CVE-2026-1", ["not-a-cve"], ["CVE-2026-1", 123]]
        d = sandbox()
        put(d, [{**NEWS, "id": f"https://a/{i}", "url": f"https://a/{i}", "cves": val} for i, val in enumerate(bad_values)])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(d, "data", "news")))
        for val in bad_values:
            root = tempfile.mkdtemp()
            os.mkdir(os.path.join(root, "news"))
            with open(os.path.join(root, "news", "2026-12.jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({k: v for k, v in NEWS.items() if k != "kind"} | {"cves": val}) + "\n")
            self.assertTrue(check.check(root), f"should reject {val!r}")

    def test_msrc_matches_seeds_dedups_revisions_and_checks_format(self):
        import email.utils
        today = dt.datetime.now(collect.TPE).date()
        rfc = lambda d: email.utils.format_datetime(dt.datetime.combine(d, dt.time(12, 0), tzinfo=collect.TPE))
        d_new, d_mid, d_rev, d_old = today, today - dt.timedelta(days=10), today - dt.timedelta(days=20), today - dt.timedelta(days=100)
        zw_rss = (f"<rss><channel><item><title>ZW</title><link>https://radar.cloudflare.com/zero-wire/x</link>"
                  f"<pubDate>{rfc(d_new)}</pubDate><description>CVE-2026-142748 and CVE-2026-111497</description></item></channel></rss>")
        kev_json = json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2026-139934", "dateAdded": d_mid.isoformat(), "vulnerabilityName": "Recent", "vendorProject": "Microsoft", "product": "Azure"},
            {"cveID": "CVE-2025-99999", "dateAdded": d_old.isoformat(), "vulnerabilityName": "Old", "vendorProject": "Microsoft", "product": "Win"},
        ]})
        item = lambda cve, d, rev="1.0": (f'<item\n  Revision="{rev}"><title>{cve} Advisory</title>'
                                          f'<link>https://msrc.microsoft.com/update-guide/vulnerability/{cve}</link>'
                                          f'<pubDate>{rfc(d)}</pubDate><description>{cve}</description></item>')
        msrc_rss = "<rss><channel>" + "".join([
            item("CVE-2026-142748", d_new, "2.0"),
            item("CVE-2026-142748", d_rev, "1.0"),  # 舊修訂排在後面，不能蓋掉較新日
            item("CVE-2026-139934", d_rev, "1.0"),
            item("CVE-2026-139934", d_mid, "2.0"),  # 新修訂排在後面，要蓋過較舊日
            item("CVE-2025-99999", d_new),           # 過舊 KEV 不在種子裡
            item("CVE-2026-77777", d_new),           # 未命中種子
            item("CVE-2026-111497", d_old),          # 超過 90 天不收
        ]) + "</channel></rss>"
        real = collect.get
        def fake(url, *a, **k):
            if url == collect.ZEROWIRE_RSS:
                return zw_rss
            if "known_exploited_vulnerabilities" in url:
                return kev_json
            return msrc_rss
        collect.get = fake
        try:
            rows, parsed = collect.msrc(None)
            self.assertEqual(parsed, 7)
            got = {r["id"]: r for r in rows}
            self.assertEqual(set(got), {
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
                "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-139934",
            })
            self.assertEqual(got["https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748"]["date"], d_new.isoformat())
            self.assertEqual(got["https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-139934"]["date"], d_mid.isoformat())
            self.assertEqual(got["https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748"]["cves"], ["CVE-2026-142748"])
            msrc_rss = "<html>broken</html>"
            self.assertRaises(ValueError, collect.msrc, None)
        finally:
            collect.get = real

    def test_cisco_strips_tracking_query_and_extracts_cves(self):
        today = dt.datetime.now(collect.TPE).date()
        older = today - dt.timedelta(days=5)
        rss = (
            "<rss><channel>"
            "<item><title>Cisco nginx</title>"
            "<link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-nginx?vs_f=a&amp;vs_p=Old&amp;vs_k=1</link>"
            f"<pubDate>{older.isoformat()} 10:00:00.0</pubDate>"
            "<description>CVE-2026-123007</description></item>"
            "<item><title>Cisco nginx</title>"
            "<link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-nginx?vs_f=b&amp;vs_p=New&amp;vs_k=1</link>"
            f"<pubDate>{today.isoformat()} 12:00:00.0</pubDate>"
            "<description>CVE-2026-123007 CVE-2026-113425</description></item>"
            "</channel></rss>"
        )
        real = collect.get
        collect.get = lambda *a, **k: rss
        try:
            rows, parsed = collect.cisco(None)
        finally:
            collect.get = real
        clean_u = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-nginx"
        self.assertEqual(parsed, 2)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["id"], rows[0]["url"], rows[0]["date"]), (clean_u, clean_u, today.isoformat()))
        self.assertEqual(rows[0]["cves"], ["CVE-2026-123007", "CVE-2026-113425"])

    def test_vendor_advisories_export_check_and_route_to_vulns_page(self):
        today = dt.datetime.now(collect.TPE).date()
        today_s = today.isoformat()
        d = sandbox()
        with open(os.path.join(d, "watchlist.csv"), "w", encoding="utf-8-sig") as f:
            f.write("類別,vendorProject,product,常見產品,加入原因,KEV累計,KEV2026,最近加入日,別名,原廠公告源\n"
                    "OS,Microsoft,*,Win,常用,1,1,2026-12-01,微軟,\n"
                    "NAS,Synology,*,DSM,常用,1,1,2026-12-01,群暉,\n")
        put(d, [
            {"kind": "official", "id": "https://msrc.microsoft.com/1", "date": today_s, "source": "Microsoft MSRC",
             "title": "CVE-2026-142748 .NET flaw", "url": "https://msrc.microsoft.com/1", "cves": ["CVE-2026-142748"]},
            {"kind": "official", "id": "https://www.synology.com/1", "date": today_s, "source": "Synology",
             "title": "Synology-SA-26:20", "url": "https://www.synology.com/1", "cves": ["CVE-2026-123007"]},
            {"kind": "official", "id": "https://www.twcert.org.tw/1", "date": today_s, "source": "TWCERT/CC 漏洞通告",
             "title": "國內廠商漏洞", "url": "https://www.twcert.org.tw/1"},
            {"kind": "official", "id": "https://moda.gov.tw/1", "date": today_s, "source": "資通安全署",
             "title": "資通安全網路月報", "url": "https://moda.gov.tw/1"},
        ])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        self.assertEqual(run(d, "check.py").returncode, 0)
        self.assertEqual(run(d, "build.py").returncode, 0)
        page = read(os.path.join(d, "_site", "index.html"))
        data_line = next(l for l in page.splitlines() if l.startswith("const D = "))
        built = json.loads(data_line[len("const D = "):-1])
        self.assertEqual([x["s"] for x in built["official"]], ["資通安全署"])
        tw = {x["s"]: x for x in built["tw"]}
        self.assertEqual(set(tw), {"Microsoft MSRC", "Synology", "TWCERT/CC 漏洞通告"})
        self.assertEqual((tw["Microsoft MSRC"]["c"], tw["Microsoft MSRC"].get("w")), (["CVE-2026-142748"], True))
        self.assertEqual((tw["Synology"]["c"], tw["Synology"].get("w")), (["CVE-2026-123007"], True))
        self.assertFalse(tw["TWCERT/CC 漏洞通告"].get("w"))
        import build
        src_regions = {n: r for n, r, _ in build.story(os.path.join(d, "data"), today)["sources"]}
        self.assertEqual((src_regions["Microsoft MSRC"], src_regions["Synology"]), ("國際", "臺灣"))

    def test_build_outputs_kev_monthly_watchlist_counts(self):
        today = dt.datetime.now(collect.TPE).date()
        today_s = today.isoformat()
        prev_day = (today.replace(day=1) - dt.timedelta(days=1)).isoformat()
        this_m, prev_m = today_s[:7], prev_day[:7]
        d = sandbox()
        with open(os.path.join(d, "watchlist.csv"), "w", encoding="utf-8-sig") as f:
            f.write("類別,vendorProject,product,常見產品,加入原因,KEV累計,KEV2026,最近加入日,別名,原廠公告源\n"
                    "OS,Microsoft,*,Win,常用,1,1,2026-12-01,微軟,\n"
                    "Net,Cisco,*,IOS,常用,1,1,2026-12-01,思科,\n")
        kev_base = {"kind": "kev", "source": "CISA KEV", "title": "t", "product": "p", "ransomware": False}
        put(d, [
            {**kev_base, "id": "CVE-2026-1", "date": today_s, "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1", "vendor": "Microsoft"},
            {**kev_base, "id": "CVE-2026-2", "date": today_s, "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-2", "vendor": "OtherVendor"},
            {**kev_base, "id": "CVE-2026-3", "date": prev_day, "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-3", "vendor": "Cisco"},
        ])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        self.assertEqual(run(d, "build.py").returncode, 0)
        page = read(os.path.join(d, "_site", "index.html"))
        data_line = next(l for l in page.splitlines() if l.startswith("const D = "))
        built = json.loads(data_line[len("const D = "):-1])
        self.assertEqual(built["wcnt"], 2)
        self.assertEqual(len(built["kevm"]), 24)
        self.assertEqual(len(built["kevmw"]), 24)
        self.assertEqual([m for m, _ in built["kevm"]], [m for m, _ in built["kevmw"]])
        self.assertEqual(dict(built["kevm"])[this_m], 2)
        self.assertEqual(dict(built["kevmw"])[this_m], 1)
        self.assertEqual(dict(built["kevm"])[prev_m], 1)
        self.assertEqual(dict(built["kevmw"])[prev_m], 1)

    def test_build_outputs_cross_source_cve_xref(self):
        today = dt.datetime.now(collect.TPE).date()
        ago = lambda n: (today - dt.timedelta(days=n)).isoformat()
        d = sandbox()
        put(d, [
            {"kind": "kev", "id": "CVE-2026-111497", "date": ago(20), "source": "CISA KEV", "title": "KEV Title",
             "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-111497", "vendor": "Google", "product": "Brotli", "ransomware": False},
            {"kind": "news", "id": "https://zw/1", "date": ago(25), "source": "Cloudflare Zero Wire", "title": "ZW Title",
             "url": "https://zw/1", "cves": ["CVE-2026-111497", "CVE-2026-123007"]},
            {"kind": "official", "id": "https://cisco/1", "date": ago(10), "source": "Cisco PSIRT", "title": "Old Cisco",
             "url": "https://cisco/1", "cves": ["CVE-2026-123007"]},
            {"kind": "official", "id": "https://cisco/2", "date": ago(2), "source": "Cisco PSIRT", "title": "New Cisco",
             "url": "https://cisco/2", "cves": ["CVE-2026-123007"]},
            {"kind": "official", "id": "https://syn/1", "date": ago(1), "source": "Synology", "title": "Single source",
             "url": "https://syn/1", "cves": ["CVE-2026-99999"]},
            {"kind": "kev", "id": "CVE-2026-88888", "date": ago(95), "source": "CISA KEV", "title": "Expired KEV",
             "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-88888", "vendor": "Synology", "product": "DSM", "ransomware": False},
            {"kind": "official", "id": "https://syn/old", "date": ago(95), "source": "Synology", "title": "Expired Synology",
             "url": "https://syn/old", "cves": ["CVE-2026-88888"]},
        ])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        self.assertEqual(run(d, "check.py").returncode, 0)
        self.assertEqual(run(d, "build.py").returncode, 0)
        page = read(os.path.join(d, "_site", "index.html"))
        data_line = next(l for l in page.splitlines() if l.startswith("const D = "))
        built = json.loads(data_line[len("const D = "):-1])
        self.assertEqual([x["c"] for x in built["xref"]], ["CVE-2026-123007", "CVE-2026-111497"])
        xref = {x["c"]: x for x in built["xref"]}
        self.assertEqual((xref["CVE-2026-111497"]["k"], xref["CVE-2026-111497"]["t"]), (True, "KEV Title"))
        self.assertEqual([r["s"] for r in xref["CVE-2026-111497"]["r"]], ["CISA KEV", "Cloudflare Zero Wire"])
        self.assertEqual((xref["CVE-2026-123007"]["k"], xref["CVE-2026-123007"]["t"], xref["CVE-2026-123007"]["d"]),
                         (False, "ZW Title", ago(2)))
        self.assertEqual([(r["s"], r["d"], r["t"]) for r in xref["CVE-2026-123007"]["r"]],
                         [("Cisco PSIRT", ago(2), "New Cisco"), ("Cloudflare Zero Wire", ago(25), "ZW Title")])

    def test_udn_same_article_id_dedup_across_months_and_distinct_ids_kept(self):
        d = sandbox()
        u1 = "https://udn.com/news/story/7266/9925115"
        u2 = "https://udn.com/news/story/7239/9925115"
        put(d, [{"kind": "news", "id": u1, "date": "2026-11-30", "source": "聯合新聞網", "title": "測試同稿號", "url": u1, "seen": "2026-11-30 18:14"}])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        put(d, [{"kind": "news", "id": u2, "date": "2026-12-01", "source": "聯合新聞網", "title": "測試同稿號", "url": u2, "seen": "2026-12-01 04:24"}])
        p2 = run(d, "export.py", "incoming")
        self.assertEqual(p2.returncode, 0)
        self.assertIn("新增 0 筆", p2.stdout)
        nov = os.path.join(d, "data", "news", "2026-11.jsonl")
        before_rerun = read(nov)
        self.assertFalse(os.path.exists(os.path.join(d, "data", "news", "2026-12.jsonl")))
        row_nov = json.loads(before_rerun.strip())
        self.assertEqual((row_nov["id"], row_nov["url"], row_nov["date"], row_nov["seen"]), (u1, u1, "2026-11-30", "2026-11-30 18:14"))
        p3 = run(d, "export.py", "incoming")
        self.assertEqual(p3.returncode, 0)
        self.assertEqual(before_rerun, read(nov))
        # 不同文章編號即便同日同標題仍保留兩筆
        u3 = "https://udn.com/news/story/7240/9925077"
        u4 = "https://udn.com/news/story/7241/9925163"
        put(d, [
            {"kind": "news", "id": u3, "date": "2026-12-07", "source": "聯合新聞網", "title": "同日同標異稿號", "url": u3},
            {"kind": "news", "id": u4, "date": "2026-12-07", "source": "聯合新聞網", "title": "同日同標異稿號", "url": u4},
        ])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        dec_rows = [json.loads(l) for l in read(os.path.join(d, "data", "news", "2026-12.jsonl")).splitlines()]
        self.assertEqual({r["id"] for r in dec_rows}, {u3, u4})
        self.assertEqual(run(d, "check.py").returncode, 0)

    def test_udn_historical_duplicate_without_seen_does_not_backfill_seen(self):
        d = sandbox()
        news_dir = os.path.join(d, "data", "news")
        os.makedirs(news_dir)
        u_late = "https://udn.com/news/story/7239/9925115"
        u_early = "https://udn.com/news/story/7266/9925115"
        with open(os.path.join(news_dir, "2026-12.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": u_late, "date": "2026-12-07", "source": "聯合新聞網", "title": "舊重複", "url": u_late, "seen": "2026-12-08 04:24"}, ensure_ascii=False) + "\n")
            f.write(json.dumps({"id": u_early, "date": "2026-12-07", "source": "聯合新聞網", "title": "舊重複", "url": u_early, "seen": "2026-12-07 18:14"}, ensure_ascii=False) + "\n")
        u_no_seen_a = "https://udn.com/news/story/7266/9900001"
        u_no_seen_b = "https://udn.com/news/story/7239/9900001"
        with open(os.path.join(news_dir, "2026-09.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": u_no_seen_a, "date": "2026-09-15", "source": "聯合新聞網", "title": "缺seen舊資料", "url": u_no_seen_a}, ensure_ascii=False) + "\n")
        put(d, [{"kind": "news", "id": u_no_seen_b, "date": "2026-12-10", "source": "聯合新聞網", "title": "缺seen舊資料", "url": u_no_seen_b, "seen": "2026-12-10 09:00"}])
        p = run(d, "export.py", "incoming")
        self.assertEqual(p.returncode, 0)
        self.assertIn("新增 0 筆", p.stdout)
        dec = [json.loads(l) for l in read(os.path.join(news_dir, "2026-12.jsonl")).splitlines()]
        self.assertEqual(len(dec), 1)
        self.assertEqual((dec[0]["id"], dec[0]["seen"]), (u_early, "2026-12-07 18:14"))
        sep = [json.loads(l) for l in read(os.path.join(news_dir, "2026-09.jsonl")).splitlines()]
        self.assertEqual(len(sep), 1)
        self.assertEqual((sep[0]["id"], sep[0]["date"]), (u_no_seen_a, "2026-09-15"))
        self.assertNotIn("seen", sep[0])
        self.assertEqual(run(d, "check.py").returncode, 0)

    def test_technews_cross_subdomain_upgrades_ai_and_never_downgrades(self):
        d = sandbox()
        u_main = "https://technews.tw/2026/12/07/sample-ai/"
        u_fin = "https://finance.technews.tw/2026/12/07/sample-ai/"
        u_sec = "https://infosecu.technews.tw/2026/12/07/sample-ai/"
        put(d, [{"kind": "news", "id": u_main, "date": "2026-12-07", "source": "科技新報", "title": "IBM 前執行長談治理", "url": u_main, "seen": "2026-12-07 10:28"}])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        put(d, [{"kind": "news", "id": u_fin, "date": "2026-12-07", "source": "科技新報 AI", "title": "IBM 前執行長談治理", "url": u_fin, "seen": "2026-12-07 12:02"}])
        p2 = run(d, "export.py", "incoming")
        self.assertEqual(p2.returncode, 0)
        self.assertIn("新增 0 筆", p2.stdout)
        month = os.path.join(d, "data", "news", "2026-12.jsonl")
        rows = [json.loads(l) for l in read(month).splitlines()]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["id"], rows[0]["url"], rows[0]["source"], rows[0]["seen"]), (u_main, u_main, "科技新報 AI", "2026-12-07 10:28"))
        # 之後只收到一般 feed 不得降回「科技新報」；不同子網域或不同標題不合併
        put(d, [
            {"kind": "news", "id": u_main, "date": "2026-12-07", "source": "科技新報", "title": "IBM 前執行長談治理", "url": u_main},
            {"kind": "news", "id": u_sec, "date": "2026-12-07", "source": "科技新報", "title": "IBM 前執行長談治理", "url": u_sec},
            {"kind": "news", "id": u_fin, "date": "2026-12-07", "source": "科技新報 AI", "title": "不同標題", "url": u_fin},
        ])
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        rows2 = {r["id"] + "|" + r["title"]: r for r in map(json.loads, read(month).splitlines())}
        self.assertEqual(len(rows2), 3)
        self.assertEqual(rows2[u_main + "|IBM 前執行長談治理"]["source"], "科技新報 AI")
        self.assertEqual(rows2[u_main + "|IBM 前執行長談治理"]["seen"], "2026-12-07 10:28")
        self.assertEqual(run(d, "check.py").returncode, 0)

    def test_index_news_fold_toggle_behavior(self):
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("沒有 node")
        now_tpe = dt.datetime.now(collect.TPE)
        today = now_tpe.date()
        today_s = today.isoformat()
        yday_s = (today - dt.timedelta(days=1)).isoformat()
        fresh_seen = now_tpe.strftime("%Y-%m-%d %H:%M")
        d = sandbox()
        rows = []
        # 65 組同日、原標題完全相同、2 家來源（最新排列第 0 筆 i=64 的其中一筆帶 fresh_seen）
        for i in range(65):
            title = f"跨媒體資安測試標題 {i:02d}"
            seen_a = fresh_seen if i == 64 else "2020-01-01 00:00"
            rows.append({"kind": "news", "id": f"https://cna.example/{i}", "date": today_s, "source": "中央社",
                         "title": title, "url": f"https://cna.example/{i}", "seen": seen_a})
            rows.append({"kind": "news", "id": f"https://udn.com/news/story/1/{1000+i}", "date": today_s, "source": "聯合新聞網",
                         "title": title, "url": f"https://udn.com/news/story/1/{1000+i}", "seen": "2020-01-01 00:00"})
        # 單一來源（聯合新聞網異稿號同日同標題）：不折疊
        rows.append({"kind": "news", "id": "https://udn.com/news/story/7240/9925077", "date": today_s, "source": "聯合新聞網",
                     "title": "單一來源資安同日同標", "url": "https://udn.com/news/story/7240/9925077", "seen": "2020-01-01 00:00"})
        rows.append({"kind": "news", "id": "https://udn.com/news/story/7241/9925163", "date": today_s, "source": "聯合新聞網",
                     "title": "單一來源資安同日同標", "url": "https://udn.com/news/story/7241/9925163", "seen": "2020-01-01 00:00"})
        # 不同日、同標題、2 家來源：不折疊
        rows.append({"kind": "news", "id": "https://cna.example/diffday", "date": today_s, "source": "中央社",
                     "title": "跨日同標題資安新聞", "url": "https://cna.example/diffday", "seen": "2020-01-01 00:00"})
        rows.append({"kind": "news", "id": "https://udn.com/news/story/1/2001", "date": yday_s, "source": "聯合新聞網",
                     "title": "跨日同標題資安新聞", "url": "https://udn.com/news/story/1/2001", "seen": "2020-01-01 00:00"})
        # 保留標點不誤併（.NET 與逗號差異）
        rows.append({"kind": "news", "id": "https://cna.example/dotnet1", "date": today_s, "source": "中央社",
                     "title": ".NET 漏洞修補公告", "url": "https://cna.example/dotnet1", "seen": "2020-01-01 00:00"})
        rows.append({"kind": "news", "id": "https://udn.com/news/story/1/2002", "date": today_s, "source": "聯合新聞網",
                     "title": "NET 漏洞修補公告", "url": "https://udn.com/news/story/1/2002", "seen": "2020-01-01 00:00"})
        rows.append({"kind": "news", "id": "https://cna.example/comma1", "date": today_s, "source": "中央社",
                     "title": "AI 晶片，大漲", "url": "https://cna.example/comma1", "seen": "2020-01-01 00:00"})
        rows.append({"kind": "news", "id": "https://udn.com/news/story/1/2003", "date": today_s, "source": "聯合新聞網",
                     "title": "AI 晶片 大漲", "url": "https://udn.com/news/story/1/2003", "seen": "2020-01-01 00:00"})
        put(d, rows)
        self.assertEqual(run(d, "export.py", "incoming").returncode, 0)
        self.assertEqual(run(d, "build.py").returncode, 0)
        r = subprocess.run([node, os.path.join(ROOT, "tests", "smoke_index_fold.js"), os.path.join(d, "_site", "index.html"), "--verify"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("ok", r.stdout)


if __name__ == "__main__":
    unittest.main()
