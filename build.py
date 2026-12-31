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

import collect
import rules

ROOT = os.path.dirname(os.path.abspath(__file__))
TPE = ZoneInfo("Asia/Taipei")
NAMES = {"mops_sii": "重大訊息（上市）", "mops_otc": "重大訊息（上櫃）", "acs": "資安署月報", "acs_stats": "資安署通報統計",
         "nics": "資安院週報", "tacert": "TACERT", "fsc": "金管會裁罰 RSS", "kev": "CISA KEV", "nvd": "NVD（CVSS、SSVC）", "epss": "FIRST EPSS", "cna": "中央社",
         "udn": "聯合新聞網", "tvbs": "TVBS", "nownews": "NOWnews", "ithome": "iThome", "ltn": "自由時報",
         "cisa": "CISA 公告", "twcert": "TWCERT/CC 漏洞通告", "msrc": "Microsoft MSRC", "cisco": "Cisco PSIRT",
         "fortinet": "Fortinet PSIRT", "synology": "Synology", "qnap": "QNAP", "redhat": "Red Hat",
         "unit42": "Unit 42", "talos": "Cisco Talos",
         "crowdstrike": "CrowdStrike", "zerowire": "Cloudflare Zero Wire", "trendtw": "趨勢科技部落格", "bleeping": "BleepingComputer", "thn": "The Hacker News",
         "csn": "Cybersecurity News", "isec": "資安人", "technews": "科技新報", "techorange": "科技報橘", "owasp_genai": "OWASP GenAI", "openai": "OpenAI", "anthropic": "Anthropic",
         "openai_dev": "OpenAI 開發者部落格",
         "deepmind": "Google DeepMind", "googleai": "Google AI", "huggingface": "Hugging Face", "mittr": "MIT Technology Review",
         "nist": "NIST"}
# 說明頁用：來源代號 → (地區, 取得方式)。新增來源要同時登記 NAMES 與這張表，測試會比對 collect.SOURCES
_TW, _GL = "臺灣", "國際"
_RSS, _MAP, _API, _WEB = "RSS／Atom", "網站地圖", "開放資料／API", "解析網頁"
SOURCE_INFO = {
    "mops_sii": (_TW, _API), "mops_otc": (_TW, _API), "acs": (_TW, _WEB), "acs_stats": (_TW, _API), "nics": (_TW, _API),
    "tacert": (_TW, _WEB), "fsc": (_TW, _RSS), "kev": (_GL, _API), "nvd": (_GL, _API), "epss": (_GL, _API), "cna": (_TW, _MAP), "udn": (_TW, _MAP), "tvbs": (_TW, _MAP),
    "nownews": (_TW, _MAP), "ithome": (_TW, _RSS), "ltn": (_TW, _WEB), "cisa": (_GL, _RSS), "twcert": (_TW, _RSS),
    "msrc": (_GL, _RSS), "cisco": (_GL, _RSS), "fortinet": (_GL, _RSS), "synology": (_TW, _RSS), "qnap": (_TW, _RSS), "redhat": (_GL, _API),
    "unit42": (_GL, _RSS), "talos": (_GL, _RSS), "crowdstrike": (_GL, _RSS), "zerowire": (_GL, _RSS), "trendtw": (_TW, _RSS), "bleeping": (_GL, _RSS),
    "thn": (_GL, _RSS), "csn": (_GL, _RSS), "isec": (_TW, _WEB), "technews": (_TW, _RSS), "techorange": (_TW, _RSS), "owasp_genai": (_GL, _RSS),
    "openai": (_GL, _RSS), "openai_dev": (_GL, _WEB), "anthropic": (_GL, _WEB), "deepmind": (_GL, _RSS),
    "googleai": (_GL, _RSS), "huggingface": (_GL, _RSS), "mittr": (_GL, _RSS), "nist": (_GL, _RSS),
}
KIND_NAMES = {"mops": "公司重訊", "official": "官方資訊", "stats": "官方統計", "kev": "漏洞", "nvd": "漏洞分數", "epss": "漏洞分數", "news": "新聞"}
ADVISORY_VENDORS = {"Microsoft MSRC": "Microsoft", "Cisco PSIRT": "Cisco", "Fortinet PSIRT": "Fortinet",
                    "Synology": "Synology", "QNAP": "QNAP", "Red Hat": "Red Hat"}
VULN_ADVISORIES = {"TWCERT/CC 漏洞通告", *ADVISORY_VENDORS}  # 漏洞警示頁與 KEV 並列
# 國際來源（供前端「臺灣／國際」切換，以及敘事頁地區統計）
INTL = {"Unit 42", "Cisco Talos", "CrowdStrike", "Cloudflare Zero Wire", "BleepingComputer", "The Hacker News", "Cybersecurity News", "OWASP GenAI",
        "OpenAI", "OpenAI Developers", "Anthropic", "Google DeepMind", "Google AI", "Hugging Face", "MIT Technology Review", "NIST",
        "Microsoft MSRC", "Cisco PSIRT", "Fortinet PSIRT", "Red Hat"}
# 整站都談資安／AI 的來源：不再逐則比對關鍵字（英文標題也不適用中文關鍵字）
SEC_SITES = {"Unit 42", "Cisco Talos", "CrowdStrike", "Cloudflare Zero Wire", "趨勢科技", "BleepingComputer", "The Hacker News", "Cybersecurity News",
             "資安人", "OWASP GenAI", "iThome 資安"}
AI_SITES = {"科技新報 AI", "OWASP GenAI", "OpenAI", "OpenAI Developers", "Anthropic", "Google DeepMind", "Google AI", "Hugging Face", "MIT Technology Review"}


def news_flags(src, title):
    """新聞標題屬資安、AI 與否（主頁與敘事頁共用同一套規則）。"""
    sec = src in SEC_SITES or bool(rules.SEC.search(title) or (src in INTL and rules.SEC_EN.search(title)))
    return sec, src in AI_SITES or bool(rules.AI.search(title))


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


def vuln_scores(data, since):
    """CVE → 頁面上的分數欄位。沒有的值就不給欄位，前端不顯示空標籤。"""
    out = {}
    for kind, keys in (("nvd", {"cv": "cvss", "au": "automatable", "im": "impact"}),
                       ("epss", {"ep": "epss", "ed": "scored"})):
        for r in load(data, kind, since):
            got = {short: r[name] for short, name in keys.items() if r.get(name)}
            if kind == "epss" and len(got) < len(keys):  # 標籤要帶分數日期，缺一個就整組不顯示
                continue
            out.setdefault(r["id"], {}).update(got)
    return out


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


STORY_FOLD = {"iThome 資安": "iThome", "科技新報 AI": "科技新報"}
NVD = "https://nvd.nist.gov/vuln/detail/"
TOP_VENDORS = 12


def story(data, today):
    """敘事頁用的聚合資料。每個數字都從 data/ 直接計算；只有計數，不做任何判斷。"""
    kev = sorted(load(data, "kev"), key=lambda r: (r["date"], r["id"]))
    vendors = [v for v, _ in sorted(__import__("collections").Counter(r["vendor"] for r in kev).items(), key=lambda x: (-x[1], x[0]))]
    vi = {v: i for i, v in enumerate(vendors)}
    kev_rows = [[r["date"], vi[r["vendor"]], r["product"], r["title"], r["id"], int(bool(r.get("ransomware")))] for r in kev]
    mops = load(data, "mops")
    stats = sorted(([r["id"], r["count"]] for r in load(data, "stats")))
    days = {}
    for r in load(data, "news"):
        if r["date"] > today.isoformat():
            continue
        sec, ai = news_flags(r["source"], r["title"])
        if sec or ai:
            d = days.setdefault(r["date"], [0, 0, 0])  # 僅資安、僅 AI、兩者
            d[2 if sec and ai else (0 if sec else 1)] += 1
    news_days = [[d, *v] for d, v in sorted(days.items())]
    counts = {}
    for kind in ("news", "official", "kev", "mops"):
        for r in load(data, kind):
            if r["date"] > today.isoformat():
                continue
            name = STORY_FOLD.get(r["source"], r["source"])
            counts[name] = counts.get(name, 0) + 1
    sources = [[n, "國際" if n in INTL or n in ("CISA", "CISA KEV") else "臺灣", c] for n, c in sorted(counts.items(), key=lambda x: (-x[1], x[0]))]
    starts = {}
    for r in load(data, "news"):
        if r["date"] <= today.isoformat():
            n = STORY_FOLD.get(r["source"], r["source"])
            starts[n] = min(starts.get(n, r["date"]), r["date"])
    first = kev[0]["date"] if kev else ""
    vc = [sum(1 for r in kev if r["vendor"] == v) for v in vendors]
    mops_m = monthly_all(mops)
    facts = {
        "n": len(kev), "first": first, "last": kev[-1]["date"] if kev else "",
        "firstDay": sum(1 for r in kev if r["date"] == first),
        "monthsAfter": len({r["date"][:7] for r in kev if r["date"] != first}),
        "ransom": sum(1 for r in kev if r.get("ransomware")),
        "top": TOP_VENDORS, "topShare": sum(vc[:TOP_VENDORS]), "vendorCount": vc[:2],
        "mopsTotal": len(mops), "newsSec": sum(r[1] + r[3] for r in news_days), "newsAi": sum(r[2] + r[3] for r in news_days),
        "newsBoth": sum(r[3] for r in news_days), "srcN": len(sources), "srcTw": sum(s[1] == "臺灣" for s in sources),
        "srcIntl": sum(s[1] == "國際" for s in sources), "srcTotal": sum(s[2] for s in sources),
        "newsStartFirst": min(starts.values()) if starts else "", "newsStartLast": max(starts.values()) if starts else "",
    }
    return {"built": today.isoformat(), "nvd": NVD, "vendors": vendors, "kev": kev_rows, "facts": facts,
            "mops": mops_m, "stats": stats, "news": news_days, "sources": sources,
            "starts": sorted(starts.items(), key=lambda x: (x[1], x[0]))}


def monthly_all(rows):
    """每月筆數（只列有資料的月份，依時間排序）。"""
    out = {}
    for r in rows:
        out[r["date"][:7]] = out.get(r["date"][:7], 0) + 1
    return sorted(out.items())


def schedule_times(workflow_text):
    """update.yml 的每日 cron（UTC）→ 臺北時間清單。有看不懂的 cron 寫法就丟例外，避免說明頁漏列。"""
    lines = re.findall(r"cron:\s*'([^']+)'", workflow_text)
    out = []
    for line in lines:
        m = re.fullmatch(r"(\d+) (\d+) \* \* \*", line)
        if not m:
            raise ValueError(f"看不懂的 cron：{line}")
        out.append(f"{(int(m[2]) + 8) % 24:02d}:{int(m[1]):02d}")
    return sorted(out)


def source_table(data_dir):
    """說明頁的來源清單：清單以 collect.SOURCES 為準，健康狀態取自 status.json。"""
    try:
        with open(os.path.join(data_dir, "status.json"), encoding="utf-8") as f:
            status = json.load(f)
    except FileNotFoundError:
        status = {}
    rows = []
    for key, (kind, _) in collect.SOURCES.items():
        region, method = SOURCE_INFO[key]
        s = status.get(key, {})
        rows.append({"key": key, "name": NAMES[key], "kind": KIND_NAMES[kind], "region": region, "method": method,
                     "ok": s.get("ok"), "last": s.get("last_ok", ""), "kept": s.get("kept")})
    return rows


def advisory_row(r, vendors):
    """將 TWCERT/CC 與原廠漏洞通告轉為首頁漏洞警示頁格式。"""
    item = {"d": r["date"], "s": r["source"], "t": r["title"], "u": r["url"], "n": r.get("seen", "")}
    if r.get("cves"):
        item["c"] = r["cves"]
    if ADVISORY_VENDORS.get(r["source"]) in vendors:
        item["w"] = True
    return item


def cve_xref(data, since, today):
    """跨近 90 天 kev、official、news 聚合同一 CVE 的公開來源；每來源留最新一則，只留跨 2 個以上來源者。"""
    today_s = today.isoformat()
    by_cve = {}
    for kind in ("kev", "official", "news"):
        for r in load(data, kind, since):
            if r["date"] > today_s:
                continue
            cves = [r["id"]] if kind == "kev" and collect.is_cve(r["id"]) else (r.get("cves") or [])
            for c in cves:
                if not collect.is_cve(c):
                    continue
                bucket = by_cve.setdefault(c, {})
                prev = bucket.get(r["source"])
                if not prev or r["date"] > prev["d"]:
                    bucket[r["source"]] = {"s": r["source"], "d": r["date"], "t": r["title"], "u": r["url"]}
    out = []
    for c, srcs in by_cve.items():
        if len(srcs) < 2:
            continue
        refs = sorted(srcs.values(), key=lambda x: (x["d"], x["s"]), reverse=True)
        pick = srcs.get("CISA KEV") or srcs.get("Cloudflare Zero Wire") or refs[0]
        out.append({"c": c, "d": refs[0]["d"], "t": pick["t"], "k": "CISA KEV" in srcs, "r": refs})
    return sorted(out, key=lambda x: (x["d"], len(x["r"]), x["c"]), reverse=True)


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
        sec, ai = news_flags(src, t)
        item = {"d": r["date"], "s": src, "t": t, "u": r["url"], "sec": sec, "ai": ai,
                "intl": src in INTL, "v": [n for n, rx in aliases if rx.search(r["title"])], "n": r.get("seen", "")}
        if r.get("cves"):
            item["c"] = r["cves"]
        news.append(item)
    official = load(a.data, "official", ago(90))
    scores = vuln_scores(a.data, ago(90))
    kev_all = load(a.data, "kev")
    kevm = monthly(kev_all, today)
    kevmw = [[m, sum(r["date"].startswith(m) and r["vendor"] in vendors for r in kev_all)] for m, _ in kevm]
    data = {
        "built": now.strftime("%Y-%m-%d %H:%M"),
        "repo": a.repo,
        "mops": [{"d": r["date"], "o": r["org"], "c": r["code"], "t": r["title"], "u": r["url"], "w": r.get("terms", []),
                  "a": r.get("tier") == "A", "link": "mopsov" in r["url"], "n": r.get("seen", "")} for r in load(a.data, "mops")],
        "official": [{"d": r["date"], "s": r["source"], "t": r["title"], "u": r["url"], "n": r.get("seen", "")}
                     for r in official if r["source"] not in VULN_ADVISORIES],
        "tw": [advisory_row(r, vendors) for r in official if r["source"] in VULN_ADVISORIES],
        "news": news,
        "kev": [{"d": r["date"], "s": r["vendor"], "p": r["product"], "t": r["title"], "u": r["url"], "c": r["id"],
                 "r": r.get("ransomware", False), "w": r["vendor"] in vendors, "n": r.get("seen", ""),
                 **scores.get(r["id"], {})} for r in load(a.data, "kev", ago(90))],
        "xref": cve_xref(a.data, ago(90), today),
        "kevm": kevm,
        "kevmw": kevmw,
        "wcnt": len(aliases),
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
    with open(os.path.join(ROOT, "templates", "index2.html"), encoding="utf-8") as f:
        page2 = f.read().replace("/*DATA*/null", json.dumps(story(a.data, today), ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c"))
    with open(os.path.join(a.out, "index2.html"), "w", encoding="utf-8") as f:
        f.write(page2)
    with open(os.path.join(ROOT, ".github", "workflows", "update.yml"), encoding="utf-8") as f:
        times = schedule_times(f.read())
    docs = {"built": data["built"], "repo": a.repo, "times": times, "sources": [{k: s[k] for k in ("name", "kind", "region", "ok", "last", "kept")} for s in source_table(a.data)]}
    with open(os.path.join(ROOT, "templates", "docs.html"), encoding="utf-8") as f:
        page3 = f.read().replace("/*STYLE*/", style).replace("/*DATA*/null", json.dumps(docs, ensure_ascii=False).replace("<", "\\u003c"))
    with open(os.path.join(a.out, "docs.html"), "w", encoding="utf-8") as f:
        f.write(page3)
    shutil.rmtree(os.path.join(a.out, "fonts"), ignore_errors=True)
    if os.path.isdir(os.path.join(ROOT, "templates", "fonts")):
        shutil.copytree(os.path.join(ROOT, "templates", "fonts"), os.path.join(a.out, "fonts"))
    # 歷史查詢頁依月份讀取
    shutil.rmtree(os.path.join(a.out, "data"), ignore_errors=True)
    if os.path.isdir(a.data):
        shutil.copytree(a.data, os.path.join(a.out, "data"))
    print(" ".join(f"{k}={len(data[k])}" for k in ("mops", "official", "tw", "news", "kev", "stats", "status")))


if __name__ == "__main__":
    main()
