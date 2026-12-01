"""把 collect.py 的輸出併進公開資料：data/<類別>/<YYYY-MM>.jsonl，只留白名單欄位。

只新增與更新、不刪除；某來源本次失敗就沿用舊資料。同一輸入跑兩次，月檔內容相同。
KEV 出現清單裡沒有的廠商／產品時，附加到 watchlist.csv 並標日期。

用法：python3 export.py incoming
"""
import csv
import glob
import json
import os
import re
import sys

import rules

BASE = ("id", "date", "source", "title", "url")
FIELDS = {
    "mops": BASE + ("org", "code", "terms", "tier"),
    "official": BASE,
    "news": BASE,
    "kev": BASE + ("vendor", "product", "ransomware"),
    "stats": BASE + ("count",),
}
ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(ROOT, "data")
DATE = re.compile(r"\d{4}-\d\d-\d\d", re.ASCII)
WATCHLIST = os.path.join(ROOT, "watchlist.csv")


def load(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def dump(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows)
    os.replace(path + ".tmp", path)


def put(rows, kind, row):
    """寫入或更新一筆。已有單則連結的重訊（舊資料），不要被觀測站首頁蓋掉。"""
    if kind == "mops" and row["id"] in rows and "mopsov" in rows[row["id"]]["url"] and "mopsov" not in row["url"]:
        return
    rows[row["id"]] = row


def merge(incoming):
    groups = {}
    for path in sorted(glob.glob(os.path.join(incoming, "*.jsonl"))):
        for r in load(path):
            kind = r["kind"]
            row = {k: r[k] for k in FIELDS[kind] if k in r}
            row["title"] = " ".join(row["title"].split())[:300]
            # 日期會拿來組檔名、網址會放進頁面：外部來源給的值，格式不符就丟掉
            values = [x for v in row.values() for x in (v if isinstance(v, list) else [v])]
            if (not DATE.fullmatch(str(row["date"])) or not str(row["url"]).startswith(("https://", "http://"))
                    or any(isinstance(x, str) and len(x) > 300 for x in values)
                    or rules.LEAK.search(json.dumps(row, ensure_ascii=False))):
                print(f"[warn] 丟掉格式不符的一筆：{r['source']} date={str(row['date'])[:20]!r}")
                continue
            if kind == "mops" and rules.mops_private(row["title"]):
                continue
            put(groups.setdefault((kind, row["date"][:7]), {}), kind, row)
    added = 0
    for (kind, month), rows in sorted(groups.items()):
        path = os.path.join(DATA, kind, month + ".jsonl")
        old = {r["id"]: r for r in load(path)}
        for i, row in rows.items():
            added += i not in old
            put(old, kind, row)
        dump(path, sorted(old.values(), key=lambda r: (r["date"], r["id"])))
    return added


def update_status(incoming):
    path = os.path.join(incoming, "status.json")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        new = json.load(f)
    out = os.path.join(DATA, "status.json")
    status = {}
    if os.path.exists(out):
        with open(out, encoding="utf-8") as f:
            status = json.load(f)
    for name, s in new.items():
        cur = status.get(name, {})
        cur.update({"ok": s["ok"], "at": s["at"]})
        if s["ok"]:
            cur.update({"last_ok": s["at"], "parsed": s["parsed"], "kept": s["kept"]})
            cur.pop("error", None)
        else:
            cur["error"] = s["error"].split(":")[0]  # 公開頁只放錯誤類型
        status[name] = cur
    os.makedirs(DATA, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(status, f, ensure_ascii=False, indent=1, sort_keys=True)


def update_watchlist():
    """KEV 2026 起出現、清單裡沒有的廠商－產品，附加在最後。"""
    if not os.path.exists(WATCHLIST):
        return 0
    with open(WATCHLIST, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        header, rows = reader.fieldnames, list(reader)
    known = {(r["vendorProject"], r["product"]) for r in rows}
    kev = [r for p in sorted(glob.glob(os.path.join(DATA, "kev", "*.jsonl"))) for r in load(p)]
    pairs = {}
    for r in kev:
        pairs.setdefault((r["vendor"], r["product"]), []).append(r["date"])
    new = []
    for (vendor, product), dates in sorted(pairs.items()):
        recent = sorted(d for d in dates if d >= "2026-01-01")
        if recent and (vendor, product) not in known and ("'" + vendor, product) not in known:
            safe = lambda s: "'" + s if s[:1] in ("=", "+", "-", "@") else s  # 用試算表開啟時不當公式
            new.append({"類別": "KEV 2026 出現的產品", "vendorProject": safe(vendor), "product": safe(product),
                        "加入原因": f"KEV 自動加入 {recent[0]}", "KEV累計": len(dates), "KEV2026": len(recent),
                        "最近加入日": recent[-1]})
    if new:
        with open(WATCHLIST, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.DictWriter(f, header, restval="")
            w.writeheader()
            w.writerows(rows + new)
    return len(new)


def manifest():
    out = {}
    for kind in FIELDS:
        out[kind] = sorted(os.path.basename(p)[:-6] for p in glob.glob(os.path.join(DATA, kind, "*.jsonl")))
    os.makedirs(DATA, exist_ok=True)
    with open(os.path.join(DATA, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)


def main():
    incoming = sys.argv[1]
    added = merge(incoming)
    update_status(incoming)
    watch = update_watchlist()
    manifest()
    print(f"新增 {added} 筆，watchlist 新增 {watch} 列")


if __name__ == "__main__":
    main()
