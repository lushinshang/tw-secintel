import datetime as dt
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import build  # noqa: E402

TODAY = dt.date(2026, 12, 2)


def write(d, kind, month, rows):
    os.makedirs(os.path.join(d, kind), exist_ok=True)
    with open(os.path.join(d, kind, month + ".jsonl"), "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)


def row(i, date, source, title="t", **extra):
    return {"id": i, "date": date, "source": source, "title": title, "url": "https://example.com/" + i, **extra}


def sample():
    d = tempfile.mkdtemp()
    write(d, "kev", "2021-11", [row("CVE-1", "2021-11-03", "CISA KEV", vendor="Microsoft", product="A", ransomware=True),
                                 row("CVE-2", "2021-11-03", "CISA KEV", vendor="Cisco", product="B", ransomware=False),
                                 row("CVE-4", "2021-11-10", "CISA KEV", vendor="Microsoft", product="D")])  # 首月還有非首日的一筆
    write(d, "kev", "2022-01", [row("CVE-3", "2022-01-05", "CISA KEV", vendor="Microsoft", product="C")])
    write(d, "mops", "2016-02", [row("m1", "2016-02-03", "公開資訊觀測站", org="甲", code="1")])
    write(d, "mops", "2026-11", [row("m2", "2026-11-02", "公開資訊觀測站", org="乙", code="2"), row("m3", "2026-11-09", "公開資訊觀測站", org="丙", code="3")])
    write(d, "stats", "2026-10", [row("2026-10", "2026-10-01", "資通安全署", count=100)])
    write(d, "news", "2026-12", [
        row("n1", "2026-12-01", "自由時報", "駭客入侵銀行"),            # 僅資安
        row("n2", "2026-12-01", "OpenAI", "New model"),               # 僅 AI（AI 站）
        row("n3", "2026-12-01", "科技新報 AI", "AI 駭客用 LLM 發動攻擊"),  # 兩者
        row("n4", "2026-12-01", "TVBS", "天氣晴朗"),                   # 都不是，不計
        row("n5", "2026-12-03", "自由時報", "駭客"),                    # 未來日期，不計
        row("n6", "2026-12-01", "iThome 資安", "USB2Shell 取得 Root"),  # 資安站，標題無關鍵字
    ])
    return d


class StoryTest(unittest.TestCase):
    def test_numbers_come_straight_from_data(self):
        s = build.story(sample(), TODAY)
        self.assertEqual(len(s["kev"]), 4)
        self.assertEqual(s["vendors"], ["Microsoft", "Cisco"])  # 依筆數排序
        by_id = {r[4]: s["vendors"][r[1]] for r in s["kev"]}
        self.assertEqual(by_id, {"CVE-1": "Microsoft", "CVE-2": "Cisco", "CVE-3": "Microsoft", "CVE-4": "Microsoft"})
        self.assertEqual(sum(r[5] for r in s["kev"]), 1)
        self.assertEqual(s["mops"], [("2016-02", 1), ("2026-11", 2)])
        self.assertEqual(s["stats"], [["2026-10", 100]])
        self.assertEqual(s["news"], [["2026-12-01", 2, 1, 1]])  # 僅資安 2（含 iThome 資安）、僅 AI 1、兩者 1

    def test_sources_fold_and_region(self):
        s = build.story(sample(), TODAY)
        names = {n: (r, c) for n, r, c in s["sources"]}
        self.assertEqual(names["iThome"], ("臺灣", 1))
        self.assertEqual(names["科技新報"], ("臺灣", 1))
        self.assertEqual(names["OpenAI"], ("國際", 1))
        self.assertEqual(names["CISA KEV"], ("國際", 4))
        self.assertNotIn("iThome 資安", names)

    def test_facts_match_the_data(self):
        """頁面上出現的數字都由 facts 而來，這裡逐項對照合成資料的手算結果。"""
        f = build.story(sample(), TODAY)["facts"]
        self.assertEqual((f["n"], f["first"], f["last"], f["firstDay"]), (4, "2021-11-03", "2022-01-05", 2))
        self.assertEqual(f["monthsAfter"], 2)          # 首日以外有 2021-11（另一筆）與 2022-01 兩個月；「全部月份 - 1」的舊算式會得 1
        self.assertEqual((f["ransom"], f["vendorCount"], f["topShare"]), (1, [3, 1], 4))
        self.assertEqual((f["mopsTotal"], f["newsSec"], f["newsAi"], f["newsBoth"]), (3, 3, 2, 1))
        self.assertEqual((f["srcN"], f["srcTw"], f["srcIntl"]), (7, 5, 2))  # 臺灣：重訊、自由時報、科技新報、TVBS、iThome；國際：CISA KEV、OpenAI
        self.assertEqual(f["srcTotal"], 4 + 3 + 1 + 1 + 1 + 1 + 1)  # KEV 4、重訊 3、自由時報 1、OpenAI 1、科技新報 1、TVBS 1、iThome 1
        self.assertEqual((f["newsStartFirst"], f["newsStartLast"]), ("2026-12-01", "2026-12-01"))

    def test_kev_row_order_is_chronological(self):
        dates = [r[0] for r in build.story(sample(), TODAY)["kev"]]
        self.assertEqual(dates, sorted(dates))


class PageTest(unittest.TestCase):
    """敘事頁的文字與來源規則（專案不下判斷、不連外）。"""

    @classmethod
    def setUpClass(cls):
        cls.html = open(os.path.join(ROOT, "templates", "index2.html"), encoding="utf-8").read()

    def test_no_judgement_words(self):
        text = self.html
        for ok in ("資安事件通報件數", "是不是資安事件", "是否為資安事件"):
            text = text.replace(ok, "")
        for bad in ("風險", "嚴重", "威脅", "高危", "事件"):
            self.assertNotIn(bad, text, f"頁面不該出現「{bad}」（專案只呈現數量與來源）")

    def test_inline_script_runs_without_errors(self):
        """用假 DOM 跑一遍內嵌腳本，抓改版後遺留的未定義變數等執行期錯誤（需要 node，沒有就略過）。"""
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("沒有 node")
        d = tempfile.mkdtemp()
        out = os.path.join(d, "o")
        subprocess.run([sys.executable, os.path.join(ROOT, "build.py"), "--data", sample(), "--out", out], check=True, capture_output=True)
        r = subprocess.run([node, os.path.join(ROOT, "tests", "smoke_index2.js"), os.path.join(out, "index2.html")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-500:])
        self.assertIn("ok", r.stdout)

    def test_no_hardcoded_dates_or_counts(self):
        """日期與數量不寫死在模板裡（資料變了文案不能失真）。"""
        import re
        body = self.html.split("<script>\nconst S")[1]
        self.assertEqual(re.findall(r"20\d\d-\d\d-\d\d", body), [])
        self.assertNotIn("1,810", body)

    def test_no_external_requests(self):
        import re
        urls = [u for u in re.findall(r"https?://[^\s'\"<>)]+", self.html) if "www.w3.org/2000/svg" not in u]
        self.assertEqual(urls, [])
        self.assertNotIn("@import", self.html)

    def test_built_page_has_no_leak_and_ships_font(self):
        import rules
        d = tempfile.mkdtemp()
        out = os.path.join(d, "o")
        import subprocess
        subprocess.run([sys.executable, os.path.join(ROOT, "build.py"), "--data", sample(), "--out", out], check=True, capture_output=True)
        page = open(os.path.join(out, "index2.html"), encoding="utf-8").read()
        self.assertIsNone(rules.LEAK.search(page))
        self.assertTrue(os.path.exists(os.path.join(out, "fonts", "display.woff2")))
        self.assertTrue(os.path.exists(os.path.join(out, "fonts", "OFL.txt")))
        self.assertNotIn("/*DATA*/", page)


if __name__ == "__main__":
    unittest.main()
