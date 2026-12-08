import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
import build  # noqa: E402
import collect  # noqa: E402
import rules  # noqa: E402
from test_pipeline import read, run, sandbox  # noqa: E402

TOKEN = re.compile(r"github_pat_|gh[pousr]_[A-Za-z0-9]{20}")


class Docs(unittest.TestCase):
    def test_every_source_is_registered(self):
        self.assertEqual(set(collect.SOURCES), set(build.NAMES))
        self.assertEqual(set(collect.SOURCES), set(build.SOURCE_INFO))

    def test_schedule_times_from_cron(self):
        self.assertEqual(build.schedule_times("- cron: '0 23 * * *' # x\n- cron: '30 3 * * *'"), ["07:00", "11:30"])
        self.assertRaises(ValueError, build.schedule_times, "- cron: '*/5 * * * *'")

    def test_public_page_is_generated_and_has_no_private_content(self):
        d = sandbox()
        os.mkdir(os.path.join(d, "data"))
        r = run(d, "build.py", "--repo", "a/b", "--out", os.path.join(d, "o"))
        self.assertEqual(r.returncode, 0, r.stderr)
        page = read(os.path.join(d, "o", "docs.html"))
        docs = json.loads(re.search(r"const D = (\{.*\});\n", page)[1])
        self.assertEqual(len(docs["sources"]), len(collect.SOURCES))
        with open(os.path.join(ROOT, ".github", "workflows", "update.yml"), encoding="utf-8") as f:
            self.assertEqual(docs["times"], build.schedule_times(f.read()))
        self.assertIsNone(TOKEN.search(page))
        self.assertNotIn("method", docs["sources"][0])
        self.assertIsNone(rules.LEAK.search(page))
        self.assertIn('href="docs.html"', read(os.path.join(d, "o", "index.html")))

    def test_docs_is_indexable_while_data_pages_stay_noindex(self):
        d = sandbox()
        os.mkdir(os.path.join(d, "data"))
        r = run(d, "build.py", "--repo", "a/b", "--out", os.path.join(d, "o"))
        self.assertEqual(r.returncode, 0, r.stderr)
        docs_page = read(os.path.join(d, "o", "docs.html"))
        self.assertIn('<meta name="robots" content="index, nofollow">', docs_page)
        self.assertNotIn("noindex", docs_page)
        for name in ("index.html", "index2.html", "history.html"):
            self.assertIn('<meta name="robots" content="noindex, nofollow">', read(os.path.join(d, "o", name)), name)

    def test_readme_has_no_private_or_leak_content_and_keeps_notices(self):
        path = os.path.join(ROOT, "README.md")
        self.assertTrue(os.path.exists(path), "缺少 site/README.md")
        text = read(path)
        self.assertIsNone(TOKEN.search(text))
        self.assertIsNone(rules.LEAK.search(text))
        self.assertIn("This product uses the NVD API but is not endorsed or certified by the NVD.", text)
        self.assertIn("https://www.first.org/epss/", text)
        self.assertIn("不研判", text)
        self.assertTrue(os.path.exists(os.path.join(ROOT, "assets", "preview-dark.png")))
        self.assertTrue(os.path.exists(os.path.join(ROOT, "assets", "preview-light.png")))


if __name__ == "__main__":
    unittest.main()
