"""收集公開資訊的「日期、標題、連結」。不抓任何文章內頁。

每個來源獨立執行：一個失敗只記在 status.json，其他照跑。
重大訊息與金管會 RSS 附帶的全文只在記憶體裡比對關鍵字，不寫出。

用法：python3 collect.py --out incoming [--only cna,kev] [--ltn-days 3]
"""
import argparse
import csv
import datetime as dt
import email.utils
import html
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from zoneinfo import ZoneInfo

import rules

UA = "intel-link-collector/1.0"  # 誠實標示為自動程式；不放個人或專案資訊
DELAY = 1.5
TIMEOUT = 40
TPE = ZoneInfo("Asia/Taipei")
_last = [0.0]


MAX_BYTES = 50_000_000  # 單一回應（解壓後）上限；目前最大的 KEV JSON 約 1 MB


def decode(raw, limit=MAX_BYTES):
    """有些站（deepmind.google）不管我們有沒有要求都回 gzip；不解壓會讀到亂碼。解壓後超過上限就拒絕，避免壓縮炸彈。"""
    if len(raw) > limit:
        raise ValueError("回應過大")
    if raw[:2] == b"\x1f\x8b":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = d.decompress(raw, limit)
        if d.unconsumed_tail:
            raise ValueError("解壓後回應過大")
    return raw.decode("utf-8-sig", "replace")


def get(url, data=None, headers=None, tries=2):
    """失敗一律丟例外，由 main 記到該來源的狀態。"""
    for i in range(tries):
        wait = DELAY - (time.time() - _last[0])
        if wait > 0:
            time.sleep(wait)
        _last[0] = time.time()
        try:
            req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return decode(r.read(MAX_BYTES + 1))
        except urllib.error.HTTPError as e:
            if i == tries - 1 or e.code not in (429, 500, 502, 503, 504):
                raise
            time.sleep(15)
        except OSError:
            if i == tries - 1:
                raise
            time.sleep(5)


def clean(s):
    return " ".join(html.unescape(re.sub(r"<!\[CDATA\[|\]\]>|<[^>]+>", "", s)).split())


def tag(block, name):
    m = re.search(rf"<{name}[^>]*>(.*?)</{name}>", block, re.S)
    return clean(m.group(1)) if m else ""


def rec(source, date, title, url, **extra):
    return {"id": extra.pop("id", url), "date": date, "source": source, "title": title, "url": url, **extra}


def openai_dev(_, days=60):
    """OpenAI 開發者部落格：RSS 不含部落格文章，只能解析列表頁。列表日期多半沒有年份，依「由新到舊」的順序推算。"""
    text = get("https://developers.openai.com/blog")
    today = dt.datetime.now(TPE).date()
    since = today - dt.timedelta(days=days)
    out, prev = {}, today + dt.timedelta(days=1)
    for m in re.finditer(r'<a\b[^>]*?href="(/blog/[a-z0-9-]+)/?"[^>]*>(.*?)</a>', text, re.S):
        chunks = [c for c in (html.unescape(x).strip() for x in re.split(r"<[^>]+>", m[2])) if c]
        for i, c in enumerate(chunks[:-1]):
            hit = re.fullmatch(r"([A-Z][a-z]{2} \d{1,2})(?:, (20\d\d))?", c)
            if hit:
                break
        else:
            continue  # 導覽列的連結沒有日期
        year = int(hit[2] or prev.year)
        d = dt.datetime.strptime(f"{hit[1]} {year}", "%b %d %Y").date()
        if not hit[2] and d > prev + dt.timedelta(days=31):  # 往下讀日期反而大幅變新＝跨到前一年（小幅亂序不算）
            d = d.replace(year=year - 1)
        prev = d
        u = "https://developers.openai.com" + m[1]
        out.setdefault(u, rec("OpenAI Developers", d.isoformat(), " ".join(chunks[i + 1].split()), u))
    if not out:
        raise ValueError("開發者部落格讀不到任何文章，版面可能改了")
    return [r for r in out.values() if r["date"] >= since.isoformat()], len(out)


def anthropic(_, days=60):
    """Anthropic 的 news 與 research 列表頁（沒有 RSS）：讀頁面內嵌資料的標題、日期、網址。"""
    base = "https://www.anthropic.com"
    paths = {u.rsplit("/", 1)[1]: u for u in re.findall(r"<loc>(%s/(?:news|research)/[^<]+?)/?</loc>" % base, get(base + "/sitemap.xml"))}
    since = (dt.datetime.now(TPE).date() - dt.timedelta(days=days)).isoformat()
    dec, out, parsed = json.JSONDecoder(), {}, set()
    for section in ("news", "research"):
        chunks = re.findall(r'self\.__next_f\.push\(\[1,"((?:[^"\\]|\\.)*)"\]\)', get(f"{base}/{section}"))
        text = "".join(json.loads(f'"{c}"') for c in chunks)
        count = 0
        for m in re.finditer(r'"publishedOn":', text):
            i = m.start()
            for _try in range(40):  # 往前找包住這個欄位的最近一層物件
                i = text.rfind("{", 0, i)
                if i < 0:
                    break
                try:
                    o, end = dec.raw_decode(text, i)
                except ValueError:
                    continue
                if end > m.start() and "publishedOn" in o:
                    slug = o.get("slug")
                    slug = slug.get("current") if isinstance(slug, dict) else slug
                    d, title = str(o["publishedOn"])[:10], o.get("title")
                    if slug and isinstance(title, str) and title.strip() and re.fullmatch(r"\d{4}-\d\d-\d\d", d):
                        count += 1
                        parsed.add(slug)
                        link = o.get("directoryUrl") or o.get("linkedUrl")
                        u = urllib.parse.urljoin(base, link) if link else paths.get(slug, f"{base}/{section}/{slug}")
                        if d >= since:
                            out.setdefault(slug, rec("Anthropic", d, " ".join(title.split()), u))
                    break
        if not count:
            raise ValueError(f"{section} 頁讀不到任何文章，版面可能改了")
    return list(out.values()), len(parsed)


def sitemap(source, url):
    blocks = re.findall(r"<url>(.*?)</url>", get(url), re.S)
    if not blocks:
        raise ValueError("sitemap 沒有任何 <url>")
    out, valid = [], 0
    for b in blocks:
        u, t, d = tag(b, "loc"), tag(b, "news:title"), tag(b, "news:publication_date")[:10]
        if u and t and d:
            valid += 1
            if rules.IT.search(t):
                out.append(rec(source, d, t, u))
    if valid < len(blocks) / 2:  # 欄位改名時會整批讀不到，要算失敗而不是「0 筆」
        raise ValueError(f"sitemap 格式可能改了：{len(blocks)} 項只讀得到 {valid} 項")
    return out, valid


def feed_date(s):
    """RSS／Atom 的各種日期寫法 → 臺北日期字串；讀不懂回空字串。"""
    s = s.strip()
    d = None
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError):
        pass
    if d is None:
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            try:
                d = dt.datetime.strptime(s, "%b %d, %Y %H:%M:%S%z")  # CrowdStrike
            except ValueError:
                return ""
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(TPE).date().isoformat()


ZEROWIRE_RSS = "https://radar.cloudflare.com/zero-wire/rss"
MSRC_RSS = "https://api.msrc.microsoft.com/update-guide/rss"
CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,}(?![A-Za-z0-9])", re.ASCII | re.I)


def extract_cves(text):
    """從 RSS 項目原文抽出不重複的 CVE 編號（大寫，保留出現順序）；不存內文。"""
    return list(dict.fromkeys(m.upper() for m in CVE_RE.findall(text)))


def _parse_feed(url):
    """抓取並解析 RSS／Atom 項目，回傳 ([(item_xml, url, title, date), ...], 總項數)；格式異常丟 ValueError。"""
    text = get(url)
    items = re.findall(r"<item\b[^>]*>.*?</item>|<entry\b[^>]*>.*?</entry>", text, re.S)
    if not items:
        raise ValueError("feed 沒有任何 <item>／<entry>")
    rows = []
    for it in items:
        m = re.search(r"<link[^>]*\bhref=\"([^\"]+)\"", it)  # Atom
        u = html.unescape(m.group(1)) if m else (tag(it, "link") or tag(it, "guid"))
        t = tag(it, "title")
        d = ""
        for name in ("pubDate", "published", "updated", "dc:date"):
            d = feed_date(tag(it, name)) if tag(it, name) else ""
            if d:
                break
        if u.startswith("http") and t and d:
            rows.append((it, u, t, d))
    if len(rows) < len(items) / 2:  # 欄位改名時整批讀不到，要算失敗而不是「0 筆」
        raise ValueError(f"feed 格式可能改了：{len(items)} 項只讀得到 {len(rows)} 項")
    return rows, len(items)


def feed(source, url, keep=None, days=14, cves=False):
    """通用 RSS／Atom：只取近 days 天，標題符合 keep（正規表示式）才留。格式變了就丟例外。"""
    rows, total = _parse_feed(url)
    since = (dt.datetime.now(TPE).date() - dt.timedelta(days=days)).isoformat()
    out = {}
    for it, u, t, d in rows:
        if d >= since and (keep is None or keep.search(t)):
            found = extract_cves(it) if cves else []
            out[u] = rec(source, d, t, u, **({"cves": found} if found else {}))
    return list(out.values()), total


def ithome(_):
    out, n = [], 0
    # 資安 feed 放後面：同一篇兩邊都有時留資安那筆（標題沒有關鍵字也算資安）
    for name, feed in (("iThome", "https://www.ithome.com.tw/rss"), ("iThome 資安", "https://www.ithome.com.tw/rss/security")):
        items = re.findall(r"<item>(.*?)</item>", get(feed), re.S)
        n += len(items)
        for it in items:
            u = tag(it, "guid") or tag(it, "link")
            pub = tag(it, "pubDate")
            d = pub[:10] if re.match(r"\d{4}-", pub) else email.utils.parsedate_to_datetime(pub).date().isoformat()
            out.append(rec(name, d, tag(it, "title"), u))
    if not n:
        raise ValueError("RSS 沒有任何 <item>")
    if sum(bool(r["id"] and r["title"]) for r in out) < len(out) / 2:
        raise ValueError("RSS 格式可能改了：多數項目缺標題或連結")
    return list({r["id"]: r for r in out}.values()), n


LTN_KEYWORDS = ["資安", "駭客", "駭", "個資外洩", "個資", "勒索", "網攻", "網路攻擊", "DDoS", "當機", "故障", "斷線",
                "系統異常", "中斷", "外洩", "盜用", "盜轉", "釣魚", "漏洞", "入侵", "癱瘓", "停擺", "資安事件", "遭駭",
                "勒索軟體", "資料外洩", "網銀", "服務中斷", "資訊系統", "異常存取", "未經授權存取", "惡意程式", "暫停服務",
                "系統 當機", "系統 故障", "網站 異常", "委外 資安", "電商 個資", "資訊安全", "停電 系統", "斷網"]


def ltn_date(t, now):
    """搜尋結果的時間可能是日期或「幾小時前」；相對時間要從抓取當下往回推。"""
    m = re.match(r"(\d{4})/(\d\d)/(\d\d)", t)
    if m:
        return "-".join(m.groups())
    m = re.match(r"(\d+)\s*天前", t)
    if m:
        return (now - dt.timedelta(days=int(m.group(1)))).date().isoformat()
    m = re.match(r"(\d+)\s*(分鐘|小時|秒)前", t)
    if m:
        unit = {"分鐘": "minutes", "小時": "hours", "秒": "seconds"}[m.group(2)]
        return (now - dt.timedelta(**{unit: int(m.group(1))})).date().isoformat()
    if t in ("剛剛", "今天"):
        return now.date().isoformat()
    return ""


def ltn(args):
    """只用資安關鍵字搜尋，不進文章內頁。"""
    today = dt.datetime.now(TPE).date()
    start = today - dt.timedelta(days=args.ltn_days)
    found, n, dated, fails = {}, 0, 0, 0
    for kw in LTN_KEYWORDS:
        for page in range(1, 11):
            q = urllib.parse.urlencode({"keyword": kw, "start_time": f"{start:%Y%m%d}", "end_time": f"{today:%Y%m%d}",
                                        "sort": "date", "type": "all", "page": page})
            try:
                h = get("https://search.ltn.com.tw/list?" + q)
            except urllib.error.HTTPError as e:
                if e.code == 404:  # 超過最後一頁
                    break
                raise
            except OSError:
                fails += 1
                if fails > 3:
                    raise
                break
            rows = 0
            for li in re.findall(r"<li[^>]*>(.*?)</li>", h, re.S):
                m = re.search(r'<a href="([^"]+)" class="tit"[^>]*title="([^"]*)"', li)
                if not m:
                    continue
                rows += 1
                tm = re.search(r'<span class="time">([^<]*)<', li)
                d = ltn_date(tm.group(1).strip(), dt.datetime.now(TPE)) if tm else ""
                dated += bool(d)
                u, t = m.group(1).split("?")[0], clean(m.group(2))
                if d and start.isoformat() <= d <= today.isoformat() and rules.IT.search(t):
                    found[u] = rec("自由時報", d, t, u)
            n += rows
            if not rows:
                break
    if not n or dated < n / 2:
        raise ValueError(f"搜尋結果格式可能改了：{n} 項只讀得到 {dated} 個日期")
    return list(found.values()), n


def acs(_):
    body = {"Lang": "zh-tw", "MainSN": 670, "StartDate": "", "EndDate": "", "SearchString": "", "Condition4": "",
            "Condition5": "", "Condition6": "", "CustomizeTagSN": "", "SysZipCode": "", "Condition7": "",
            "Regulations": "0", "P": 1, "DisplayCount": 30, "Dep": [], "hashtag": ""}
    h = get("https://www-api.moda.gov.tw/WebsiteList/NewsList", json.dumps(body).encode(),
            {"Content-Type": "application/json", "Origin": "https://moda.gov.tw", "Referer": "https://moda.gov.tw/"})
    items = re.findall(r'<a href="(/ACS/press/report/\d+)"[^>]*title="([^"]*)".*?listDate[^>]*>(\d{4}-\d\d-\d\d)<', h, re.S)
    if not items:
        raise ValueError("資安署列表解析不到任何項目")
    return [rec("資通安全署", d, clean(t).removeprefix("移至"), "https://moda.gov.tw" + u) for u, t, d in items], len(items)


def acs_stats(_):
    """政府資料開放平台 163766：資安事件通報件數（每月）。"""
    rows = list(csv.DictReader(io.StringIO(get("https://www-api.moda.gov.tw/OpenData/Files/6275"))))
    out = []
    for r in rows:
        month = f"{int(r['年份'])}-{int(r['月份']):02d}"
        out.append({"id": month, "date": month + "-01", "source": "資通安全署", "title": "資安事件通報件數",
                    "url": "https://data.gov.tw/dataset/163766", "count": int(r["資安事件通報件數"])})
    if not out:
        raise ValueError("統計 CSV 是空的")
    return out, len(rows)


NICS = "https://www.nics.nat.gov.tw/core_business/information_security_information_sharing/cybersecuritynews/"


def nics(_):
    m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', get(NICS), re.S)
    if not m:
        raise ValueError("找不到 __NEXT_DATA__")
    found = {}

    def walk(o):
        if isinstance(o, dict):
            link = o.get("link") or ""
            if "date" in o and "label" in o and "/cybersecuritynews/" in link:
                uid = link.rstrip("/").split("/")[-1]
                d = "%04d-%02d-%02d" % tuple(int(x) for x in o["date"].split()[0].split("/"))
                found[uid] = rec("國家資通安全研究院", d, clean(o["label"]), NICS + uid + "/")
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(json.loads(m.group(1))["props"]["pageProps"]["data"])
    if not found:
        raise ValueError("資安院週報解析不到任何項目")
    return list(found.values()), len(found)


def tacert(_):
    base = "https://cert.tanet.edu.tw/prog/Document.php"
    first = get(base + "?adodb_next_page=1")
    m = re.search(r"Page\s+\d+/(\d+)", first)
    last = int(m.group(1)) if m else 1
    pages = [first] + [get(f"{base}?adodb_next_page={p}") for p in (last - 1, last) if p > 1]
    found = {}
    for h in pages:
        for fid, title in re.findall(r"opendoc\.php\?id=([0-9]+\.pdf)'>(.*?)</a>", h):
            u = "https://portal.cert.tanet.edu.tw/docs/pdf/" + fid
            found[u] = rec("臺灣學術網路危機處理中心", f"{fid[:4]}-{fid[4:6]}-{fid[6:8]}", clean(title), u)
    if not found:
        raise ValueError("TACERT 列表解析不到任何項目")
    return list(found.values()), len(found)


def fsc(_):
    """金管會重大裁罰 RSS；只列內文提到資訊或個資的案件。"""
    items = re.findall(r"<item>(.*?)</item>",
                       get("https://www.fsc.gov.tw/RSS/Messages?serno=201202290003&language=chinese"), re.S)
    if not items:
        raise ValueError("金管會 RSS 沒有任何 <item>")
    out = []
    for it in items:
        title, u = tag(it, "title"), tag(it, "link")
        raw = re.search(r"<description>(.*?)</description>", it, re.S)
        if not rules.FSC_BODY.search(title + (clean(raw.group(1)) if raw else "")):
            continue
        ds = re.search(r"dataserno=(\d+)", u)
        d = email.utils.parsedate_to_datetime(tag(it, "pubDate")).date().isoformat()
        out.append(rec("金管會", d, title, u, id="fsc:" + (ds.group(1) if ds else u)))
    return out, len(items)


def roc(s):
    s = s.strip()
    return f"{int(s[:-4]) + 1911}-{s[-4:-2]}-{s[-2:]}"


MOPS_PAGE = "https://mops.twse.com.tw/"  # OpenAPI 沒有序號，組不出單則連結；頁面上另顯示代號與日期


def mops_rows(rows, market):
    """把 OpenAPI 的一列轉成公開欄位；說明全文只用來比對。"""
    out = []
    for raw in rows:
        r = {k.strip(): str(v) for k, v in raw.items()}
        code = r.get("公司代號") or r.get("SecuritiesCompanyCode")
        name = r.get("公司名稱") or r.get("CompanyName")
        subject, body = " ".join(r["主旨"].split()), r["說明"]  # 欄位改名就要失敗，不能默默比對空字串
        keep, terms, tier = rules.mops_match(subject, body)
        if not keep:
            continue
        d, tm = roc(r["發言日期"]), r["發言時間"].strip().lstrip("0") or "0"
        out.append(rec("上市" if market == "sii" else "上櫃", d, subject, MOPS_PAGE,
                       id=f"{code}-{d}-{tm}", org=name.strip(), code=code.strip(), terms=terms, tier=tier))
    return out


def mops_api(url, market):
    rows = json.loads(get(url))
    if not isinstance(rows, list):
        raise ValueError("OpenAPI 回傳的不是清單")
    return mops_rows(rows, market), len(rows)  # 假日可能是 0 列，不當失敗


def kev(_):
    d = json.loads(get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
    out = [rec("CISA KEV", v["dateAdded"], v["vulnerabilityName"].strip(),
               "https://nvd.nist.gov/vuln/detail/" + v["cveID"], id=v["cveID"], vendor=v["vendorProject"].strip(),
               product=v["product"].strip(), ransomware=v.get("knownRansomwareCampaignUse") == "Known")
           for v in d["vulnerabilities"]]
    if not out:
        raise ValueError("KEV 清單是空的")
    return out, len(out)


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000"
NVD_PAUSE = 6  # 秒；匿名呼叫限 30 秒 5 次
CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
SCORERS = {"nvd@nist.gov": "NVD", CISA_ADP: "CISA-ADP"}  # 其他一律標「第三方」；來源字串可能是 email，不存
SCORE_DAYS = 90  # 分數只收頁面上會顯示的範圍


def expect(ok, what):
    """分數欄位會原樣公開：不是預期的格式就讓整個來源失敗（訊息不帶原值）。"""
    if not ok:
        raise ValueError(f"{what} 格式不符")


def is_cve(s):
    return isinstance(s, str) and re.fullmatch(r"CVE-\d{4}-\d+", s, re.ASCII) is not None


def cvss_text(who, data):
    version, score = data["version"], data["baseScore"]
    expect(version in ("3.0", "3.1", "4.0"), "CVSS 版本")
    expect(type(score) in (int, float) and 0 <= score <= 10, "CVSS 分數")
    return f"{version} {who} {score}"


def score_since():
    return (dt.datetime.now(TPE).date() - dt.timedelta(days=SCORE_DAYS)).isoformat()


def cvss_scores(metrics):
    """v3.x 的每個出處都留，沒有 v3.x 才留 v4.0；分數照原值。格式：「版本 出處 分數」。"""
    for keys in (("cvssMetricV31", "cvssMetricV30"), ("cvssMetricV40",)):
        found = [(SCORERS.get(e["source"], "第三方"), e["cvssData"]) for k in keys for e in metrics.get(k, [])]
        if found:
            order = ["NVD", "CISA-ADP", "第三方"]
            found.sort(key=lambda x: order.index(x[0]))
            return list(dict.fromkeys(cvss_text(who, c) for who, c in found))
    return []


def nvd(_):
    """NVD 的 CVSS 與 CISA-ADP 的 SSVC，只取近 90 天列入 KEV 的 CVE。不收描述內文。"""
    cves, start, total = {}, 0, 0
    while True:
        d = json.loads(get(f"{NVD_API}&startIndex={start}", headers={"Accept-Encoding": "gzip"}))
        page, total = d["vulnerabilities"], max(total, d["totalResults"])  # 抓到一半總數變小也不能算齊
        cves.update((x["cve"]["id"], x["cve"]) for x in page)  # 分頁重疊時不能靠重複筆湊數
        start += len(page)
        if start >= total or not page:
            break
        time.sleep(NVD_PAUSE)
    if len(cves) < total:
        raise ValueError(f"NVD 只回 {len(cves)}/{total} 筆")
    since, out = score_since(), []
    for c in cves.values():
        added = c.get("cisaExploitAdd", "")
        if added < since:
            continue
        extra = {"cvss": cvss_scores(c.get("metrics", {}))}
        for e in c.get("metrics", {}).get("ssvcV203", []):
            if e["source"] == CISA_ADP:
                opts = {k: v for o in e["ssvcData"]["options"] for k, v in o.items()}
                expect(opts["automatable"] in ("yes", "no"), "SSVC automatable")
                expect(opts["technicalImpact"] in ("partial", "total"), "SSVC technicalImpact")
                extra.update(automatable=opts["automatable"], impact=opts["technicalImpact"])
        expect(is_cve(c["id"]), "CVE 編號")
        out.append(rec("NVD", added, c["id"], "https://nvd.nist.gov/vuln/detail/" + c["id"], id=c["id"], **extra))
    # 欄位改名時會整批讀不到，要算失敗而不是寫出空分數
    if not any(r["cvss"] for r in out) or not any("automatable" in r for r in out):
        raise ValueError(f"近 {SCORE_DAYS} 天的 {len(out)} 筆讀不到 CVSS 或 SSVC，格式可能改了")
    return out, total


EPSS_API = "https://api.first.org/data/v1/epss"
EPSS_BATCH = 100  # API 一次最多回 100 筆
EPSS_MIN = 0.9  # 剛列入的 CVE 可能還沒有分數；回得比這個比例少就當作漏收


def epss_row(x, added):
    cve = x["cve"]
    for k in ("epss", "percentile"):
        expect(isinstance(x[k], str) and re.fullmatch(r"0(\.\d+)?|1(\.0+)?", x[k], re.ASCII), f"EPSS {k}")
    expect(isinstance(x["date"], str) and re.fullmatch(r"\d{4}-\d\d-\d\d", x["date"], re.ASCII), "EPSS 分數日期")
    dt.date.fromisoformat(x["date"])  # 不存在的日期（例如 2 月 30 日）會丟 ValueError
    return rec("FIRST EPSS", added[cve], cve, f"{EPSS_API}?cve={cve}", id=cve,
               epss=x["epss"], percentile=x["percentile"], scored=x["date"])


def epss(_):
    """FIRST EPSS（未來 30 天被利用的機率）。自己抓一次 KEV 清單取近 90 天的 CVE，不靠 repo 裡的舊資料。"""
    since = score_since()
    added = {r["id"]: r["date"] for r in kev(None)[0] if r["date"] >= since}
    ids, out = sorted(i for i in added if is_cve(i)), []
    for i in range(0, len(ids), EPSS_BATCH):
        d = json.loads(get(f"{EPSS_API}?cve={','.join(ids[i:i + EPSS_BATCH])}"))
        if d["total"] > len(d["data"]):
            raise ValueError(f"EPSS 只回 {len(d['data'])}/{d['total']} 筆")
        out += [epss_row(x, added) for x in d["data"]]
    got = len({r["id"] for r in out})
    if not out or got < len(ids) * EPSS_MIN:
        raise ValueError(f"EPSS 只回 {got}/{len(ids)} 筆")
    return out, len(out)


def cisa(_):
    """CISA 公告。ICS 公告的標題沒有編號，從網址補上（例：ICSA-26-335-01）。"""
    rows, n = feed("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml")
    for r in rows:
        m = re.search(r"/(icsm?a-\d+-\d+-\d+)$", r["url"])
        if m:
            r["title"] = f"{m.group(1).upper()}｜{r['title']}"
    return rows, n


def seed_cves(since):
    """近 120 天 Zero Wire 簡報與 since 起列入 KEV 的 CVE；自己抓一次，不靠 repo 裡的舊資料。"""
    return ({c for r in feed("Cloudflare Zero Wire", ZEROWIRE_RSS, days=120, cves=True)[0] for c in r.get("cves", [])}
            | {r["id"] for r in kev(None)[0] if r["date"] >= since and is_cve(r["id"])})


def msrc(_):
    """Microsoft MSRC RSS：只留近 90 天內命中 Zero Wire 簡報或近 90 天 KEV 的 CVE；同公告保留最新修訂日。"""
    since = score_since()
    seeds = seed_cves(since)
    rows, total = _parse_feed(MSRC_RSS)
    out = {}
    for it, u, t, d in rows:
        if d < since:
            continue
        found = extract_cves(it)
        if any(c in seeds for c in found):
            prev = out.get(u)
            if not prev or d > prev["date"]:
                out[u] = rec("Microsoft MSRC", d, t, u, cves=found)
    return list(out.values()), total


REDHAT_API = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
REDHAT_PAUSE = 10  # 秒；robots.txt 的 Crawl-delay
REDHAT_PER_PAGE = 1000
REDHAT_MAX_PAGES = 20  # 近 90 天約 4 頁；超過代表分頁不正常
REDHAT_TITLE_MAX = 200  # 超過就不像短標題，改用 CVE 編號（不截斷）
REDHAT_NEWS_SEEDS = ("bleeping", "thn", "csn")
REDHAT_KERNEL = re.compile(r"\bkernel\b", re.I)  # 補上未進 KEV 的 Linux 核心重大漏洞（如 CVE-2026-157840）


def redhat_rows(since):
    """Red Hat Security Data API 的完整分頁；任何一頁不正常就丟例外，不回傳部分資料。"""
    out, seen = [], set()
    for page in range(1, REDHAT_MAX_PAGES + 1):
        if page > 1:
            time.sleep(REDHAT_PAUSE)
        q = urllib.parse.urlencode({"severity": "critical,important", "after": since,
                                    "per_page": REDHAT_PER_PAGE, "page": page}, safe=",")
        rows = json.loads(get(f"{REDHAT_API}?{q}", tries=1))  # get() 的重試間隔可能短於 10 秒，失敗就等下一輪
        if not isinstance(rows, list) or not all(isinstance(x, dict) for x in rows):
            raise ValueError(f"Red Hat API 第 {page} 頁回傳的不是清單")
        if not rows:
            return out
        sign = tuple(x["CVE"] for x in rows)
        if sign in seen:
            raise ValueError(f"Red Hat API 第 {page} 頁與前面重複")
        seen.add(sign)
        out += rows
        if len(rows) < REDHAT_PER_PAGE:
            return out
    raise ValueError(f"Red Hat API 超過 {REDHAT_MAX_PAGES} 頁仍未結束")


def redhat(_):
    """Red Hat CVE：critical 全收；important 收標題含 kernel 或命中 Zero Wire、近 90 天 KEV、三家資安新聞 RSS 的 CVE。

    API 的 bugzilla_description 當標題；嚴重度只用來篩選，不寫出。
    """
    since, today = score_since(), dt.datetime.now(TPE).date().isoformat()
    seeds = seed_cves(since)
    for name in REDHAT_NEWS_SEEDS:
        try:
            seeds |= {c for r in SOURCES[name][1](None)[0] for c in r.get("cves", [])}
        except (OSError, ValueError) as e:  # 新聞只是補充；失敗會記在該來源自己的狀態
            print(f"[redhat] 略過 {name} 的 CVE：{type(e).__name__}", flush=True)
    rows = redhat_rows(since)
    valid = {}
    for x in rows:
        cve, d = x["CVE"], feed_date(str(x["public_date"]))
        if x["severity"] in ("critical", "important") and is_cve(cve) and since <= d <= today:
            valid.setdefault(cve, (x, d))
    if not valid:
        raise ValueError(f"Red Hat API 的 {len(rows)} 筆沒有一筆符合格式與日期，欄位可能改了")
    out = []
    for cve, (x, d) in valid.items():
        title = " ".join((x["bugzilla_description"] or "").split())
        if x["severity"] == "critical" or cve in seeds or REDHAT_KERNEL.search(title):
            u = "https://access.redhat.com/security/cve/" + cve
            out.append(rec("Red Hat", d, title if 0 < len(title) <= REDHAT_TITLE_MAX else cve, u, cves=[cve]))
    return out, len(rows)


def cisco(_):
    """Cisco PSIRT：去掉追蹤查詢參數以維持 id 穩定，同公告保留較新日期。"""
    rows, total = feed("Cisco PSIRT", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
                       days=90, cves=True)
    out = {}
    for r in rows:
        u = r["url"].split("?", 1)[0]
        prev = out.get(u)
        if not prev or r["date"] > prev["date"]:
            out[u] = {**r, "id": u, "url": u}
    return list(out.values()), total


TOPIC = re.compile(rules.SEC.pattern + "|" + rules.AI.pattern, re.I)  # 綜合科技媒體只留資安或 AI 標題


def technews(_):
    """科技新報：全站 feed 只留資安或 AI 標題；AI 分類整個收。"""
    a, n1 = feed("科技新報", "https://technews.tw/feed/", TOPIC)
    b, n2 = feed("科技新報 AI", "https://technews.tw/category/ai/feed/")
    return list({r["id"]: r for r in a + b}.values()), n1 + n2  # 同一篇兩邊都有時以 AI 分類為準


def informationsecurity(_):
    """資安人：沒有 RSS 也沒有日期。只讀首頁一頁（robots 未禁止），不碰任何文章頁；日期用首次收到的日子。"""
    page = "https://www.informationsecurity.com.tw/main/index.aspx"
    today = dt.datetime.now(TPE).date().isoformat()
    out = {}
    for aid, t in re.findall(r'href="[^"]*article_detail\.aspx\?aid=(\d+)[^"]*"[^>]*>(.*?)</a>', get(page), re.S):
        t = clean(t)
        if t:
            u = f"https://www.informationsecurity.com.tw/article/article_detail.aspx?aid={aid}"
            out[u] = rec("資安人", today, t, u)
    if len(out) < 3:
        raise ValueError(f"首頁只讀到 {len(out)} 則文章連結，版面可能改了")
    return list(out.values()), len(out)


# 名稱 -> (類別, 函式)
SOURCES = {
    "mops_sii": ("mops", lambda a: mops_api("https://openapi.twse.com.tw/v1/opendata/t187ap04_L", "sii")),
    "mops_otc": ("mops", lambda a: mops_api("https://www.tpex.org.tw/openapi/v1/mopsfin_t187ap04_O", "otc")),
    "acs": ("official", acs),
    "acs_stats": ("stats", acs_stats),
    "nics": ("official", nics),
    "tacert": ("official", tacert),
    "fsc": ("official", fsc),
    "kev": ("kev", kev),
    "nvd": ("nvd", nvd),
    "epss": ("epss", epss),
    "cna": ("news", lambda a: sitemap("中央社", "https://www.cna.com.tw/googlenewssitemap_fromremote_cfp.xml")),
    "udn": ("news", lambda a: sitemap("聯合新聞網", "https://udn.com/sitemap/gnews_contents/2/1")),
    "tvbs": ("news", lambda a: sitemap("TVBS", "https://news.tvbs.com.tw/sitemap/news-sitemap")),
    "nownews": ("news", lambda a: sitemap("NOWnews", "https://www.nownews.com/newsSitemap-daily.xml")),
    "ithome": ("news", ithome),
    "ltn": ("news", ltn),
    # 國內外資安
    "cisa": ("official", cisa),
    "twcert": ("official", lambda a: feed("TWCERT/CC 漏洞通告", "https://www.twcert.org.tw/tw/rss-132-1.xml")),
    "msrc": ("official", msrc),
    "cisco": ("official", cisco),
    "fortinet": ("official", lambda a: feed("Fortinet PSIRT", "https://www.fortiguard.com/rss/ir.xml", days=90, cves=True)),
    "synology": ("official", lambda a: feed("Synology", "https://www.synology.com/api/rssfeed/security/en-global", days=90, cves=True)),
    "qnap": ("official", lambda a: feed("QNAP", "https://www.qnap.com/en/security-advisory/feed", days=90, cves=True)),
    "redhat": ("official", redhat),
    "unit42": ("news", lambda a: feed("Unit 42", "https://unit42.paloaltonetworks.com/feed/")),
    "talos": ("news", lambda a: feed("Cisco Talos", "https://blog.talosintelligence.com/rss/")),
    "crowdstrike": ("news", lambda a: feed("CrowdStrike", "https://www.crowdstrike.com/en-us/blog/feed")),
    "zerowire": ("news", lambda a: feed("Cloudflare Zero Wire", ZEROWIRE_RSS, days=120, cves=True)),
    "trendtw": ("news", lambda a: feed("趨勢科技", "https://blog.trendmicro.com.tw/?feed=rss2", days=60)),
    "bleeping": ("news", lambda a: feed("BleepingComputer", "https://www.bleepingcomputer.com/feed/", cves=True)),
    "thn": ("news", lambda a: feed("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", cves=True)),
    "csn": ("news", lambda a: feed("Cybersecurity News", "https://cybersecuritynews.com/feed/", cves=True)),
    "isec": ("news", informationsecurity),
    "technews": ("news", technews),
    "techorange": ("news", lambda a: feed("科技報橘", "https://techorange.com/feed/", TOPIC)),
    # AI
    "owasp_genai": ("news", lambda a: feed("OWASP GenAI", "https://genai.owasp.org/feed/", days=120)),
    "openai": ("news", lambda a: feed("OpenAI", "https://openai.com/news/rss.xml")),
    "openai_dev": ("news", openai_dev),
    "anthropic": ("news", anthropic),
    "deepmind": ("news", lambda a: feed("Google DeepMind", "https://deepmind.google/blog/rss.xml")),
    "googleai": ("news", lambda a: feed("Google AI", "https://blog.google/technology/ai/rss/")),
    "huggingface": ("news", lambda a: feed("Hugging Face", "https://huggingface.co/blog/feed.xml")),
    "mittr": ("news", lambda a: feed("MIT Technology Review", "https://www.technologyreview.com/topic/artificial-intelligence/feed")),
    "nist": ("news", lambda a: feed("NIST", "https://www.nist.gov/news-events/news/rss.xml", re.compile(rules.SEC_EN.pattern + "|" + rules.AI.pattern, re.I), days=60)),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="", help="逗號分隔的來源名稱")
    ap.add_argument("--ltn-days", type=int, default=2)
    a = ap.parse_args()
    names = [n for n in a.only.split(",") if n] or list(SOURCES)
    os.makedirs(a.out, exist_ok=True)
    status, ok = {}, 0
    for name in names:
        kind, fn = SOURCES[name]
        t0 = time.time()
        now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
        try:
            rows, parsed = fn(a)
            tmp = os.path.join(a.out, name + ".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(json.dumps({"kind": kind, **r}, ensure_ascii=False) + "\n" for r in rows)
            os.replace(tmp, os.path.join(a.out, name + ".jsonl"))
            status[name] = {"ok": True, "at": now, "parsed": parsed, "kept": len(rows)}
            ok += 1
        except Exception as e:  # noqa: BLE001 — 一個來源壞掉不能拖垮其他來源；錯誤寫進狀態檔
            code = f"HTTP {e.code}" if isinstance(e, urllib.error.HTTPError) else type(e).__name__
            status[name] = {"ok": False, "at": now, "error": f"{code}: {e}"[:200]}
        s = status[name]
        s["seconds"] = round(time.time() - t0, 1)
        print(f"[{name}] " + (f"OK 解析 {s['parsed']} 保留 {s['kept']}" if s["ok"] else f"失敗 {s['error']}")
              + f"（{s['seconds']}s）", flush=True)
    with open(os.path.join(a.out, "status.json"), "w", encoding="utf-8") as f:
        json.dump(status, f, ensure_ascii=False, indent=1)
    print(f"完成 {ok}/{len(names)}")
    return 0 if ok else 1  # 全部失敗才算整次失敗


if __name__ == "__main__":
    sys.exit(main())
