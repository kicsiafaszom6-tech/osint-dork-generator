"""Tests for dork.py — stdlib unittest only, no browser or clipboard is touched.

Run:  python -m unittest discover -s tests -v
"""
import io
import os
import subprocess
import sys
import unittest
import urllib.parse
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "dork.py")
sys.path.insert(0, ROOT)

import dork  # noqa: E402

ENV = dict(os.environ, NO_COLOR="1", PYTHONIOENCODING="utf-8",
           # never launch a real browser from the subprocess tests
           BROWSER="true" if os.name != "nt" else "rem")


def run(args, stdin=""):
    return subprocess.run([sys.executable, SCRIPT] + args, input=stdin.encode("utf-8"),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=ENV, timeout=30)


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
        self.assertEqual(dork.find_category("Dokumentumok")[0], "Document")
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
        self.assertIn("Üres lekérdezés", out)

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
        self.assertGreaterEqual(out.count("Érvénytelen"), 4)
        cp.assert_not_called()

    def test_tools_open(self):
        out, cp, og = self.drive(dork.action_tools, ["1", ""])
        cp.assert_called_once_with("https://www.shodan.io")
        og.assert_called_once_with("https://www.shodan.io")

    def test_tools_invalid(self):
        out, cp, og = self.drive(dork.action_tools, ["99", ""])
        self.assertIn("Érvénytelen", out)
        og.assert_not_called()

    def test_paper_open(self):
        _, _, og = self.drive(dork.action_paper, ["i", ""])
        og.assert_called_once_with(dork.PAPER_URL)

    def test_every_main_menu_entry(self):
        for key, _, label, _ in [m for m in dork.MENU if m]:
            with self.subTest(menu=key):
                with mock.patch("sys.argv", ["dork.py"]):
                    out, _, _ = self.drive(dork.main, [key])  # then EOF -> back/exit
                self.assertIn("nyomozás, nem találgatás", out)

    def test_main_invalid_then_exit(self):
        with mock.patch("sys.argv", ["dork.py"]):
            out, _, _ = self.drive(dork.main, ["99", "", "0"])
        self.assertIn("Érvénytelen választás", out)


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
        for f in ("--category", "--build", "--search", "--copy", "--open"):
            self.assertIn(f, out)

    def test_category(self):
        for arg in ("Exposure", "exposure", "4", "Kitettség / Kiszivárgás"):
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
        self.assertIn("nyomozás, nem találgatás", r.stdout.decode("utf-8"))

    def test_interactive_eof(self):
        r = run([], "")
        self.assertEqual(r.returncode, 0)

    def test_interactive_walk_all(self):
        # visit every menu item, leaving each with 0 / Enter
        script = "".join(f"{k}\n0\n\n0\n" for k in [m[0] for m in dork.MENU if m]) + "0\n"
        r = run([], script)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
