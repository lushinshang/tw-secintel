"""由 data/ 產生靜態網站到 _site/。資料目錄是空的也能產生。

用法：python3 build.py [--data data] [--out _site] [--repo owner/name]
"""
import argparse
import csv
import datetime as dt
import glob
import json
import os
import re
import shutil
from zoneinfo import ZoneInfo

import rules

ROOT = os.path.dirname(os.path.abspath(__file__))
TPE = ZoneInfo("Asia/Taipei")
NAMES = {"mops_sii": "重大訊息（上市）", "mops_otc": "重大訊息（上櫃）", "acs": "資安署月報", "acs_stats": "資安署通報統計",
         "nics": "資安院週報", "tacert": "TACERT", "fsc": "金管會裁罰 RSS", "kev": "CISA KEV", "cna": "中央社",
         "udn": "聯合新聞網", "tvbs": "TVBS", "nownews": "NOWnews", "ithome": "iThome", "ltn": "自由時報",
         "cisa": "CISA 公告", "twcert": "TWCERT/CC 漏洞通告", "mitre": "MITRE ATT&CK 版本", "unit42": "Unit 42", "talos": "Cisco Talos",
         "crowdstrike": "CrowdStrike", "trendtw": "趨勢科技部落格", "bleeping": "BleepingComputer", "thn": "The Hacker News",
         "csn": "Cybersecurity News", "isec": "資安人", "technews": "科技新報", "owasp_genai": "OWASP GenAI", "openai": "OpenAI",
         "deepmind": "Google DeepMind", "googleai": "Google AI", "huggingface": "Hugging Face", "mittr": "MIT Technology Review",
         "nist": "NIST"}
TWCERT = "TWCERT/CC 漏洞通告"  # 漏洞警示頁與 KEV 並列
# 國際來源（供前端「臺灣／國際」切換）
INTL = {"Unit 42", "Cisco Talos", "CrowdStrike", "BleepingComputer", "The Hacker News", "Cybersecurity News", "OWASP GenAI",
        "OpenAI", "Google DeepMind", "Google AI", "Hugging Face", "MIT Technology Review", "NIST"}
# 整站都談資安／AI 的來源：不再逐則比對關鍵字（英文標題也不適用中文關鍵字）
SEC_SITES = {"Unit 42", "Cisco Talos", "CrowdStrike", "趨勢科技", "BleepingComputer", "The Hacker News", "Cybersecurity News",
             "資安人", "OWASP GenAI"}
AI_SITES = {"OWASP GenAI", "OpenAI", "Google DeepMind", "Google AI", "Hugging Face", "MIT Technology Review"}


def load(data, kind, since=""):
    rows = []
    for path in sorted(glob.glob(os.path.join(data, kind, "*.jsonl"))):
        if os.path.basename(path)[:7] < since[:7]:
            continue
        with open(path, encoding="utf-8") as f:
            rows += [r for r in map(json.loads, f) if r["date"] >= since]
    return sorted(rows, key=lambda r: (r["date"], r["id"]), reverse=True)


def read_watchlist():
    """常用廠商：KEV 用的廠商字串，以及比對新聞標題用的別名。"""
    path = os.path.join(ROOT, "watchlist.csv")
    vendors, aliases = set(), []
    if not os.path.exists(path):
        return vendors, aliases
    with open(path, encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            if r["product"] != "*":
                continue
            names = [x.strip() for x in r["vendorProject"].split(";")]
            vendors.update(names)
            words = [x.strip() for x in (r["別名"] or "").split(";") if x.strip()] + names
            parts = [re.escape(w) if re.search(r"[一-鿿]", w) else rf"(?<![A-Za-z0-9]){re.escape(w)}(?![A-Za-z0-9])"
                     for w in dict.fromkeys(words)]
            aliases.append((names[0], re.compile("|".join(parts))))
    return vendors, aliases


def status_rows(data):
    path = os.path.join(data, "status.json")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        status = json.load(f)
    out = []
    for key, name in NAMES.items():
        s = status.get(key)
        if not s:
            continue
        out.append({"s": name, "ok": s["ok"], "last": s.get("last_ok", ""), "kept": s.get("kept"),
                    "error": s.get("error", ""), "low": s.get("low", False)})
    return out


def monthly(rows, today, count=24):
    """近 count 個月的每月筆數；沒有資料就回空清單。"""
    if not rows:
        return []
    months, y, m = [], today.year, today.month
    for _ in range(count):
        months.insert(0, f"{y}-{m:02d}")
        y, m = (y - 1, 12) if m == 1 else (y, m - 1)
    return [[x, sum(r["date"].startswith(x) for r in rows)] for x in months]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(ROOT, "data"))
    ap.add_argument("--out", default=os.path.join(ROOT, "_site"))
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    a = ap.parse_args()
    now = dt.datetime.now(TPE)
    today = now.date()
    ago = lambda n: (today - dt.timedelta(days=n)).isoformat()
    vendors, aliases = read_watchlist()

    news = []
    for r in load(a.data, "news", ago(14)):
        if r["date"] > today.isoformat():
            continue
        t, src = r["title"], r["source"]
        sec = src in SEC_SITES or bool(rules.SEC.search(t) or (src in INTL and rules.SEC_EN.search(t)))
        news.append({"d": r["date"], "s": src, "t": t, "u": r["url"], "sec": sec, "ai": src in AI_SITES or bool(rules.AI.search(t)),
                     "intl": src in INTL, "v": [n for n, rx in aliases if rx.search(r["title"])], "n": r.get("seen", "")})
    official = load(a.data, "official", ago(90))
    data = {
        "built": now.strftime("%Y-%m-%d %H:%M"),
        "repo": a.repo,
        "mops": [{"d": r["date"], "o": r["org"], "c": r["code"], "t": r["title"], "u": r["url"], "w": r.get("terms", []),
                  "a": r.get("tier") == "A", "link": "mopsov" in r["url"], "n": r.get("seen", "")} for r in load(a.data, "mops")],
        "official": [{"d": r["date"], "s": r["source"], "t": r["title"], "u": r["url"], "n": r.get("seen", "")} for r in official if r["source"] != TWCERT],
        "tw": [{"d": r["date"], "s": r["source"], "t": r["title"], "u": r["url"], "n": r.get("seen", "")} for r in official if r["source"] == TWCERT],
        "news": news,
        "kev": [{"d": r["date"], "s": r["vendor"], "p": r["product"], "t": r["title"], "u": r["url"], "c": r["id"],
                 "r": r.get("ransomware", False), "w": r["vendor"] in vendors, "n": r.get("seen", "")} for r in load(a.data, "kev", ago(90))],
        "kevm": monthly(load(a.data, "kev"), today),
        "stats": sorted(([r["id"], r["count"]] for r in load(a.data, "stats")))[-24:],
        "status": status_rows(a.data),
    }
    blob = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(ROOT, "templates", "style.css"), encoding="utf-8") as f:
        style = f.read()
    for page in ("index.html", "history.html"):
        with open(os.path.join(ROOT, "templates", page), encoding="utf-8") as f:
            text = f.read().replace("/*STYLE*/", style).replace("/*DATA*/null", blob if page == "index.html" else json.dumps({"repo": a.repo}))
        with open(os.path.join(a.out, page), "w", encoding="utf-8") as f:
            f.write(text)
    # 歷史查詢頁依月份讀取
    shutil.rmtree(os.path.join(a.out, "data"), ignore_errors=True)
    if os.path.isdir(a.data):
        shutil.copytree(a.data, os.path.join(a.out, "data"))
    print(" ".join(f"{k}={len(data[k])}" for k in ("mops", "official", "tw", "news", "kev", "stats", "status")))


if __name__ == "__main__":
    main()
