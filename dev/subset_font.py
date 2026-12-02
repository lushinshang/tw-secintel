"""把標題用字做成子集 woff2（OFL 字型，自架）。需要 fonttools 與 brotli，只在更新標題文字時手動執行一次。

用法：python3 dev/subset_font.py <NotoSansCJKtc-Black.otf> [templates/fonts/display.woff2]
掃描 templates/index2.html 裡 class="d" 的元素文字，加上 ASCII，輸出子集。
"""
import os
import re
import string
import sys

from fontTools import subset

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = sys.argv[1]
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "templates", "fonts", "display.woff2")
html = open(os.path.join(ROOT, "templates", "index2.html"), encoding="utf-8").read()
text = "".join(re.sub(r"<[^>]+>", "", m[1]) for m in re.findall(r'<(\w+)[^>]*class="d[ "][^>]*>(.*?)</\1>', html, re.S))
chars = "".join(sorted(set(text + string.printable + "，。、：；「」（）—")))
opts = subset.Options()
opts.flavor = "woff2"
opts.layout_features = ["*"]
opts.notdef_outline = True
font = subset.load_font(src, opts)
sub = subset.Subsetter(opts)
sub.populate(text=chars)
sub.subset(font)
os.makedirs(os.path.dirname(out), exist_ok=True)
subset.save_font(font, out, opts)
print(f"{len(chars)} 字 → {out}（{os.path.getsize(out)} bytes）")
