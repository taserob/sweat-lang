#!/usr/bin/env python3
"""smd Markdown renderer tests: block/inline constructs in html/ansi/plain
modes, --toc, XSS and terminal-escape safety, wrapping, stdin/multi-file/
error handling, and rendering real README files.

Builds apps/smd with the prescribed command into build/smd when the
binary is missing. Python standard library only.
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, LC_ALL="C")
BIN = ROOT / "build" / "smd"
COMPILER = ROOT / "build" / "sweat-stage2"

ESC = "\x1b"


def setUpModule():
    if not BIN.exists():
        if not COMPILER.exists():
            raise unittest.SkipTest("build/sweat-stage2 not available")
        subprocess.run(
            [
                str(COMPILER),
                "build",
                "apps/smd",
                "--release",
                "--strip",
                "--no-cache",
                "--human",
                "-o",
                "build/smd",
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            timeout=600,
            env=ENV,
        )


def run(args, data=b"", cwd=None):
    return subprocess.run(
        [str(BIN), *args],
        input=data,
        capture_output=True,
        timeout=30,
        env=ENV,
        cwd=cwd,
    )


def md(text, *args):
    proc = run(list(args), text.encode())
    assert proc.returncode == 0, (proc.returncode, proc.stderr)
    return proc.stdout.decode()


class TestCli(unittest.TestCase):
    def test_help(self):
        p = run(["--help"])
        self.assertEqual(p.returncode, 0)
        out = p.stdout.decode()
        self.assertIn("Usage: smd", out)
        self.assertIn("--html", out)
        self.assertIn("--toc", out)

    def test_version(self):
        p = run(["--version"])
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.decode().strip(), "smd 0.1.0")

    def test_unknown_option_exit2(self):
        p = run(["--frobnicate"])
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"--frobnicate", p.stderr)

    def test_bad_width_exit2(self):
        for args in (["--width", "abc"], ["--width=xyz"], ["-w", "0"], ["--width"]):
            p = run(args, b"text\n")
            self.assertEqual(p.returncode, 2, args)

    def test_bad_color_exit2(self):
        p = run(["--color=banana"], b"text\n")
        self.assertEqual(p.returncode, 2)

    def test_missing_file_exit1(self):
        p = run([str(ROOT / "does-not-exist-12345.md")])
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"does-not-exist-12345.md", p.stderr)

    def test_stdin_implicit_and_dash(self):
        for args in ([], ["-"]):
            p = run(["--plain", *args], b"# Hi\n\nbody\n")
            self.assertEqual(p.returncode, 0)
            self.assertIn("Hi", p.stdout.decode())
            self.assertIn("body", p.stdout.decode())

    def test_multi_file_and_mixed_error(self):
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "a.md"
            b = Path(td) / "b.md"
            a.write_text("# A\n")
            b.write_text("# B\n")
            p = run(["--plain", str(a), str(b)])
            self.assertEqual(p.returncode, 0)
            out = p.stdout.decode()
            self.assertIn("A", out)
            self.assertIn("B", out)
            p2 = run(["--plain", str(a), str(Path(td) / "nope.md"), str(b)])
            self.assertEqual(p2.returncode, 1)
            self.assertIn("B", p2.stdout.decode())

    def test_dashdash_terminator(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "-odd.md"
            f.write_text("# Odd\n")
            p = run(["--plain", "--", "-odd.md"], cwd=td)
            self.assertEqual(p.returncode, 0)
            self.assertIn("Odd", p.stdout.decode())

    def test_empty_input(self):
        p = run(["--html"], b"")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, b"")
        self.assertEqual(md("", "--plain"), "")

    def test_color_never_equals_plain(self):
        text = "# T\n\n**b** word\n"
        self.assertEqual(md(text, "--plain"), md(text, "--color=never"))
        self.assertNotIn(ESC, md(text, "--color=never"))


class TestBlocksHtml(unittest.TestCase):
    def test_atx_all_levels(self):
        src = "# h1\n\n## h2\n\n### h3\n\n#### h4\n\n##### h5\n\n###### h6\n"
        out = md(src, "--html")
        for lvl in range(1, 7):
            self.assertIn(f"<h{lvl}>h{lvl}</h{lvl}>", out)

    def test_atx_requires_space_and_max6(self):
        out = md("#nope\n\n####### seven\n", "--html")
        self.assertIn("<p>#nope</p>", out)
        self.assertNotIn("<h7", out)
        self.assertIn("####### seven", out)

    def test_atx_closing_hashes(self):
        out = md("## Title ##\n", "--html")
        self.assertIn("<h2>Title</h2>", out)

    def test_setext(self):
        out = md("Big\n===\n\nSmall\n---\n", "--html")
        self.assertIn("<h1>Big</h1>", out)
        self.assertIn("<h2>Small</h2>", out)

    def test_paragraph_join(self):
        out = md("line one\nline two\n\nnext para\n", "--html")
        self.assertIn("<p>line one line two</p>", out)
        self.assertIn("<p>next para</p>", out)

    def test_fenced_code_with_language_escapes(self):
        src = "```python\n<script>alert(1)</script>\nx < y\n```\n"
        out = md(src, "--html")
        self.assertIn('<pre><code class="language-python">', out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", out)
        self.assertIn("x &lt; y", out)
        self.assertNotIn("<script>alert", out)

    def test_tilde_fence_and_unclosed(self):
        out = md("~~~\ncode here\n", "--html")
        self.assertIn("<pre><code>code here\n</code></pre>", out)

    def test_indented_code(self):
        out = md("    indented <x>\n    line2\n\npara\n", "--html")
        self.assertIn("<pre><code>indented &lt;x&gt;\nline2\n</code></pre>", out)
        self.assertIn("<p>para</p>", out)

    def test_blockquote(self):
        out = md("> quoted **b**\n> more\n", "--html")
        self.assertIn("<blockquote>", out)
        self.assertIn("quoted <strong>b</strong> more", out)
        self.assertIn("</blockquote>", out)

    def test_unordered_and_task_list(self):
        src = "- one\n- two\n- [x] done\n- [ ] open\n"
        out = md(src, "--html")
        self.assertIn("<ul>", out)
        self.assertIn("<li>one</li>", out)
        self.assertIn('type="checkbox" disabled checked', out)
        self.assertIn('type="checkbox" disabled>', out)
        self.assertIn("done", out)
        self.assertIn("open", out)

    def test_ordered_list_and_start(self):
        out = md("1. first\n2. second\n", "--html")
        self.assertIn("<ol>", out)
        self.assertIn("<li>first</li>", out)
        out2 = md("3. third\n4. fourth\n", "--html")
        self.assertIn('<ol start="3">', out2)
        plain = md("3. third\n4. fourth\n", "--plain")
        self.assertIn("3. third", plain)
        self.assertIn("4. fourth", plain)

    def test_nested_list(self):
        src = "- outer\n  - inner\n- sibling\n"
        out = md(src, "--html")
        self.assertIn("outer", out)
        self.assertIn("<li>inner</li>", out)
        self.assertIn("<li>sibling</li>", out)
        plain = md(src, "--plain")
        self.assertIn("inner", plain)

    def test_hr(self):
        out = md("above\n\n---\n\nbelow\n", "--html")
        self.assertIn("<hr>", out)
        plain = md("above\n\n***\n\nbelow\n", "--plain")
        self.assertIn("---", plain)

    def test_table_alignments(self):
        src = "| L | C | R | N |\n|:--|:--:|--:|---|\n| a | b | c | d |\n"
        out = md(src, "--html")
        self.assertIn("<table>", out)
        self.assertIn('<th align="left">L</th>', out)
        self.assertIn('<th align="center">C</th>', out)
        self.assertIn('<th align="right">R</th>', out)
        self.assertIn("<th>N</th>", out)
        self.assertIn('<td align="center">b</td>', out)
        plain = md(src, "--plain")
        self.assertIn("L", plain)
        self.assertIn("---", plain)  # separator row
        self.assertIn("d", plain)

    def test_table_needs_matching_header(self):
        src = "| a | b |\n| --- |\nnot a table row\n"
        out = md(src, "--html")
        self.assertNotIn("<table>", out)


class TestInlineHtml(unittest.TestCase):
    def test_bold_italic_strike_code(self):
        out = md("**b** __B__ *i* _I_ ~~s~~ `c`\n", "--html")
        self.assertIn("<strong>b</strong>", out)
        self.assertIn("<strong>B</strong>", out)
        self.assertIn("<em>i</em>", out)
        self.assertIn("<em>I</em>", out)
        self.assertIn("<s>s</s>", out)
        self.assertIn("<code>c</code>", out)

    def test_nested_emphasis(self):
        out = md("**bold and *italic* inside**\n", "--html")
        self.assertIn("<strong>bold and <em>italic</em> inside</strong>", out)

    def test_intraword_underscore_not_emphasis(self):
        out = md("foo_bar_baz and snake_case_name\n", "--html")
        self.assertNotIn("<em>", out)
        self.assertIn("foo_bar_baz", out)

    def test_link_and_title(self):
        out = md("[text](https://example.com/path)\n", "--html")
        self.assertIn('<a href="https://example.com/path">text</a>', out)
        out2 = md('[text](https://example.com "the title")\n', "--html")
        self.assertIn('<a href="https://example.com">text</a>', out2)

    def test_image(self):
        out = md("![alt text](pic.png)\n", "--html")
        self.assertIn('<img src="pic.png" alt="alt text">', out)

    def test_autolinks(self):
        out = md("see <https://example.com/x> and <me@example.com>\n", "--html")
        self.assertIn('<a href="https://example.com/x">https://example.com/x</a>', out)
        self.assertIn('<a href="mailto:me@example.com">me@example.com</a>', out)

    def test_backslash_escapes(self):
        out = md("\\*not italic\\* \\\\ backslash\n", "--html")
        self.assertIn("*not italic*", out)
        self.assertNotIn("<em>", out)
        self.assertIn("\\ backslash", out)

    def test_code_span_content_literal(self):
        out = md("`*not italic* <b>`\n", "--html")
        self.assertIn("<code>*not italic* &lt;b&gt;</code>", out)

    def test_entity_passthrough_html_decoded_plain(self):
        out = md("fish &amp; chips &lt;3\n", "--html")
        self.assertIn("fish &amp; chips &lt;3", out)
        plain = md("fish &amp; chips\n", "--plain")
        self.assertIn("fish & chips", plain)

    def test_plain_strips_markup_keeps_text(self):
        plain = md("**bold** *it* `code` [txt](https://x.co)\n", "--plain")
        self.assertIn("bold", plain)
        self.assertNotIn("**", plain)
        self.assertNotIn("[txt]", plain)


class TestSecurity(unittest.TestCase):
    def test_raw_html_escaped(self):
        out = md('<script>alert(1)</script> <img src=x onerror=alert(1)>\n', "--html")
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertNotIn("<img src=x", out)

    def test_text_escaping_all_entities(self):
        out = md("""a & b < c > d "e" 'f'\n""", "--html")
        self.assertIn("&amp;", out)
        self.assertIn("&lt;", out)
        self.assertIn("&gt;", out)
        self.assertIn("&quot;", out)
        self.assertIn("&#39;", out)

    def test_dangerous_link_schemes_blocked(self):
        for url in (
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "vbscript:msgbox(1)",
            "data:text/html,<script>alert(1)</script>",
            "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        ):
            out = md(f"[click]({url})\n", "--html")
            self.assertNotIn("href=", out, url)
            self.assertIn("click", out)

    def test_dangerous_image_scheme_blocked(self):
        out = md("![pic](javascript:alert(1))\n", "--html")
        self.assertNotIn("<img", out)
        self.assertIn("pic", out)

    def test_safe_urls_allowed(self):
        out = md("[ok](https://example.com) [rel](/path/page.md) [a](#anchor)\n", "--html")
        self.assertIn('href="https://example.com"', out)
        self.assertIn('href="/path/page.md"', out)
        self.assertIn('href="#anchor"', out)

    def test_ansi_sanitizes_input_escapes(self):
        payload = "before \x1b[31mRED\x1b[0m \x1b]0;evil\x07 after\n".encode()
        p = run(["--ansi"], payload)
        self.assertEqual(p.returncode, 0)
        out = p.stdout.decode("utf-8", "replace")
        self.assertNotIn("\x1b[31m", out)
        self.assertNotIn("\x1b]0;", out)
        self.assertIn("RED", out)
        self.assertIn("after", out)

    def test_plain_has_no_escape_bytes(self):
        payload = b"a \x1b[31mb\x1b[0m c\x01\x02 d\n"
        p = run(["--plain"], payload)
        self.assertEqual(p.returncode, 0)
        self.assertNotIn(b"\x1b", p.stdout)
        self.assertNotIn(b"\x01", p.stdout)
        self.assertIn(b"after" if b"after" in payload else b"c", p.stdout)

    def test_html_mode_drops_control_spoof_in_url(self):
        out = md("[x](java\tscript:alert(1))\n", "--html")
        self.assertNotIn("href=", out)


class TestAnsiPlain(unittest.TestCase):
    def test_ansi_styles_present(self):
        out = md("# Head\n\n**b** *i* `c` ~~s~~\n", "--ansi")
        self.assertIn(f"{ESC}[1m", out)  # bold / h1
        self.assertIn(f"{ESC}[3m", out)  # italic
        self.assertIn(f"{ESC}[36m", out)  # code cyan
        self.assertIn(f"{ESC}[9m", out)  # strikethrough
        self.assertIn("Head", out)
        self.assertIn("b", out)

    def test_ansi_is_default(self):
        text = "**b**\n"
        self.assertEqual(md(text), md(text, "--ansi"))

    def test_plain_heading_underlines(self):
        plain = md("# Title\n\n## Sub\n\nbody\n", "--plain")
        lines = plain.splitlines()
        self.assertEqual(lines[0], "Title")
        self.assertEqual(lines[1], "=" * 5)
        self.assertIn("Sub", lines)
        idx = lines.index("Sub")
        self.assertEqual(lines[idx + 1], "-" * 3)

    def test_wrapping_plain(self):
        text = " ".join(["word"] * 40) + "\n"
        plain = md(text, "--plain", "-w", "20")
        for line in plain.splitlines():
            self.assertLessEqual(len(line), 20, line)
        self.assertIn("word", plain)
        # more lines than the unwrapped single line
        self.assertGreater(len(plain.splitlines()), 3)

    def test_wrapping_width_option_forms(self):
        text = " ".join(["word"] * 40) + "\n"
        base = md(text, "--plain", "--width", "20")
        self.assertEqual(base, md(text, "--plain", "--width=20"))
        self.assertEqual(base, md(text, "--plain", "-w", "20"))
        self.assertEqual(base, md(text, "--plain", "-w20"))

    def test_ansi_wrap_visible_width(self):
        text = "**" + " ".join(["word"] * 40) + "**\n"
        out = md(text, "--ansi", "-w", "24")
        for line in out.splitlines():
            visible = line
            # strip our ANSI colour sequences for measurement
            import re

            visible = re.sub(r"\x1b\[[0-9;]*m", "", visible)
            self.assertLessEqual(len(visible), 24, visible)

    def test_blockquote_prefix_plain(self):
        plain = md("> quoted line\n> second\n", "--plain")
        self.assertTrue(plain.startswith("> quoted line second"), plain)

    def test_list_markers_plain(self):
        plain = md("- a\n- [x] done\n- [ ] open\n\n1. one\n2. two\n", "--plain")
        self.assertIn("- a", plain)
        self.assertIn("- [x] done", plain)
        self.assertIn("- [ ] open", plain)
        self.assertIn("1. one", plain)
        self.assertIn("2. two", plain)

    def test_code_block_plain_raw(self):
        plain = md("```\nraw <x> **not bold**\n```\n", "--plain")
        self.assertIn("raw <x> **not bold**", plain)


class TestToc(unittest.TestCase):
    def test_toc_numbering_and_indent(self):
        src = "# One\n\n## A\n\n## B\n\n### Deep\n\n# Two\n"
        toc = md(src, "--toc")
        self.assertIn("1. One", toc)
        self.assertIn("1.1. A", toc)
        self.assertIn("1.2. B", toc)
        self.assertIn("1.2.1. Deep", toc)
        self.assertIn("2. Two", toc)
        lines = toc.splitlines()
        self.assertLess(lines.index("1. One"), lines.index("2. Two"))

    def test_toc_only_outline(self):
        toc = md("# T\n\nbody text here\n", "--toc")
        self.assertNotIn("body text here", toc)
        self.assertIn("T", toc)

    def test_toc_setext_and_markup_heading(self):
        toc = md("# **Bold** Title\n\nSub\n---\n", "--toc")
        self.assertIn("Bold Title", toc)
        self.assertIn("1.1. Sub", toc)

    def test_toc_no_headings(self):
        toc = md("just a paragraph\n", "--toc")
        self.assertEqual(toc.strip(), "")


class TestReadmeRendering(unittest.TestCase):
    def test_smd_readme_html(self):
        p = run(["--html", str(ROOT / "apps/smd/README.md")])
        self.assertEqual(p.returncode, 0)
        out = p.stdout.decode()
        self.assertIn("<h1>smd</h1>", out)
        self.assertIn("<code>smd</code>", out)
        self.assertIn("<ul>", out)

    def test_smd_readme_ansi_and_toc(self):
        p = run([str(ROOT / "apps/smd/README.md")])
        self.assertEqual(p.returncode, 0)
        self.assertIn(ESC, p.stdout.decode())
        toc = md((ROOT / "apps/smd/README.md").read_text(), "--toc")
        self.assertIn("smd", toc)

    def test_repo_readme_renders(self):
        readme = ROOT / "README.md"
        if not readme.exists():
            self.skipTest("no root README.md")
        p = run(["--html", str(readme)])
        self.assertEqual(p.returncode, 0)
        self.assertTrue(p.stdout)
        p2 = run(["--plain", str(readme)])
        self.assertEqual(p2.returncode, 0)
        self.assertTrue(p2.stdout)


if __name__ == "__main__":
    unittest.main()
