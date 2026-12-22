"""Offline generator integration and asset dependency regressions."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("SWEAT_BIN", ROOT / "build/sweat-stage2")).resolve()
DDL = "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT, age INTEGER);"
QUERY = "SELECT id, name, email, age FROM users WHERE id = :id;"
CARD = "<h1>{{name: String}}</h1> {{count: Int}}"
MAIN = """module demo.main
use demo.card (render)
use demo.user (query)
use std.sqlite (Db)
use std.io (println)
fn main() io {
  let db = Db.open_memory() else panic("db")
  db.exec(@embed_str("schema.sql")) else panic("schema")
  db.exec("INSERT INTO users (id,name) VALUES (1,'<&>')") else panic("insert")
  let rows = query(db, 1) else panic("query")
  assert rows.len() == 1usize
  assert rows[0usize].email.is_none()
  println(render(rows[0usize].name, rows[0usize].id))
  db.close()
}
"""
ASSET = """module demo.main
use std.io (println)
use std.compress (gzip_decompress)
const TEXT: String = @embed_str("words")
const RAW: Bytes = @embed_bytes("asset.bin")
const UNUSED: String = @embed_str("unused")
fn main() io {
  println(TEXT)
  println(@embed_str("words"))
  let compressed = @embed_bytes("asset.bin", "gzip")
  assert compressed.len() < RAW.len()
  let orig = gzip_decompress(compressed, 65536usize) else panic("gzip")
  assert orig.as_string() == RAW.as_string()
  let more = @embed_bytes("asset.bin")
  assert more.as_string() == orig.as_string()
  assert more[0usize] == 255u8
}
test "asset" { assert @embed_str("words").len() > 0usize }
"""


class Inputs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root / "src"
        self.src.mkdir()
        self.main = self.src / "main.swt"
        self.meta = self.root / "sweat.json"
        self.meta.write_text('{"name":"demo","src":"src","version":"0.0.0"}')

    def invoke(self, *cmd, reject=False):
        result = subprocess.run([BIN, *cmd, "--human"] if cmd[0] != "generate" else [BIN, *cmd],
                                cwd=self.root, text=True, capture_output=True, timeout=40)
        self.assertGreaterEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.returncode != 0, reject, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_generate(self):
        (self.src / "schema.sql").write_text(DDL)
        (self.root / "card.html").write_text(CARD)
        (self.root / "find.sql").write_text(QUERY)
        sql = ("generate", "sql", "find.sql", "--schema", "src/schema.sql")
        html = ("generate", "html", "card.html", "--module", "demo.card", "-o", "src/card.swt")
        self.invoke(*sql, "--module", "demo.user", "-o", "src/user.swt")
        self.invoke(*html)
        self.invoke(*html, "--check")
        self.main.write_text(MAIN)
        self.assertEqual(self.invoke("run", ".").strip(), "<h1>&lt;&amp;&gt;</h1> 1")
        for source in [MAIN.replace("query(db, 1)", 'query(db, "one")'),
                       MAIN.replace("rows[0usize].name,", "rows[0usize].email,"),
                       MAIN.replace(", rows[0usize].id", ""),
                       MAIN.replace("rows[0usize].id", "false")]:
            self.main.write_text(source)
            self.invoke("check", ".", reject=True)
        self.main.write_text(MAIN)
        self.meta.write_text(json.dumps(dict(name="demo", src="src", version="0.0.0",
                                            dependencies={"postgres": {"path": str(ROOT / "packages/postgres")}})))
        self.invoke(*sql, "--postgres", "--module", "demo.pg", "-o", "src/pg.swt")
        self.invoke("check", ".")
        for invalid in ("select id from absent", "select absent from users",
                        "select id from users where typo=:id", QUERY + "DROP TABLE users"):
            (self.root / "find.sql").write_text(invalid)
            self.invoke(*sql, reject=True)
        (self.root / "card.html").write_text("changed")
        self.assertIn("out of date", self.invoke(*html, "--check", reject=True))
        for invalid in ("{{name: String", "{{name: String}}{{name: Int}}",
                        '<a href="{{href: String}}">', "<script>{{js: String}}</script>"):
            (self.root / "card.html").write_text(invalid)
            self.invoke(*html, reject=True)

    def test_asset_scan(self):
        # Exercise every alignment of the only intrinsic after false candidates.
        asset = self.src / "words"
        for padding in range(32):
            with self.subTest(padding=padding):
                name = "embed_str" if padding % 2 else "embed_bytes"
                self.main.write_text("module demo.main\n// emxxx_ embed_not_an_asset\n"
                                     "fn main() { let _ = @ /* gap */ " + " " * padding
                                     + name + '("words") }')
                asset.write_text("present")
                self.invoke("check", ".", "--incremental")
                asset.unlink()
                self.assertIn("words", self.invoke("check", ".", "--incremental", reject=True))

    def test_eager_token_lifetimes(self):
        # The dense list outgrows the initial token estimate and overwrites
        # the first module's slots. The macro body has to survive both that
        # growth and the shorter files that follow it.
        macro = self.src / "aa.swt"
        macro.write_text("module demo.aa\nmacro increase(x) { $x + 7 }\n")
        dense = self.src / "cc.swt"
        dense.write_text("module demo.cc\npub fn dense() -> Int { let a = [" +
                         "1," * 2047 + "6]\n a[2047] }\n")
        words = self.src / "words"
        words.write_text("first")
        (self.src / "file.swt").write_text(
            'module demo.file\npub fn word() -> String { @embed_str("words") }\n')
        self.main.write_text("""module demo.main
use demo.cc (dense)
use demo.file (word)
use std.io (println)
fn main() io {
  let value = increase!(dense())
  println("{word()}: {value}")
}
""")
        self.assertEqual(self.invoke("run", ".").strip(), "first: 13")
        self.invoke("check", ".", "--incremental")
        words.write_text("second")
        macro.write_text(macro.read_text().replace("+ 7", "+ 9"))
        self.assertEqual(self.invoke("run", ".").strip(), "second: 15")
        self.invoke("check", ".", "--incremental")
        # A malformed file must not leave stale tokens in a later stream,
        # or change the source location of either diagnostic.
        dense.write_bytes(b"module demo.cc\n\xff\n")
        self.main.write_text("module demo.main\n\nfn main() { let = 42 }\n")
        errors = self.invoke("check", ".", "--incremental", reject=True)
        self.assertIn("cc.swt:2:1", errors)
        self.assertIn("main.swt:3:", errors)

    def test_assets(self):
        text = self.src / "words"
        text.write_text("first {literal} ✓")
        payload = b"\xff\0embedded_payload!" * 128
        (self.src / "asset.bin").write_bytes(payload)
        (self.src / "unused").write_text("unused_asset_sentinel")
        self.main.write_text(ASSET)
        for target in ("x86_64-linux", "aarch64-linux", "wasm32", "macos-aarch64", "windows-x64"):
            binary = self.root / target
            args = ["--desktop-runtime"] if target.startswith(("macos", "windows")) else []
            self.invoke("build", ".", "--release", "--strip", "--target", target, "-o", binary, *args)
            data = binary.read_bytes()
            self.assertEqual(data.count(payload), 1, target)
            self.assertEqual(data.count(text.read_bytes()), 1, target)
            self.assertNotIn(b"unused_asset_sentinel", data)
            if target == "x86_64-linux":
                cmd = [binary]
            elif target == "aarch64-linux" and (qemu := shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")):
                cmd = [qemu, binary]
            elif target == "wasm32" and shutil.which("node"):
                cmd = ["node", "--no-warnings", "-e", """
                    const wasi = new (require('node:wasi').WASI)({version:'preview1'});
                    WebAssembly.instantiate(require('node:fs').readFileSync(process.argv[1]),
                      {wasi_snapshot_preview1:wasi.wasiImport}).then(r => wasi.start(r.instance));
                """, binary]
            else:
                continue
            self.assertEqual(subprocess.check_output(cmd, timeout=15).decode().splitlines(), [text.read_text()] * 2)
        self.invoke("check", ".", "--incremental")
        self.invoke("test", ".", "--affected")
        text.write_text("other {literal} ✓")
        native = self.root / "x86_64-linux"
        self.invoke("build", ".", "--release", "--strip", "--target", "x86_64-linux", "-o", native)
        self.assertEqual(subprocess.check_output([native]).decode().splitlines(), [text.read_text()] * 2)
        text.write_bytes(b"")
        self.invoke("test", ".", "--affected", reject=True)
        text.write_bytes(b"\xff")
        self.assertIn("UTF-8", self.invoke("check", ".", "--incremental", reject=True))
        text.unlink()
        text.symlink_to(self.meta)
        self.assertIn("symlink", self.invoke("build", ".", reject=True))
        self.main.write_text(ASSET.replace('"words"', '"../sweat.json"'))
        self.assertIn("source directory", self.invoke("check", ".", reject=True))


if __name__ == "__main__":
    unittest.main()
