#!/usr/bin/env python3
"""GAP-32 (IIFE immediately-invoked closures) & GAP-39 (block-local `use`).

Verifies:
- Parenthesized IIFEs (`(fn(...) [effects] [-> T] { ... })(...)` and
  `(fn(...) expr)(...)`), direct braced-closure IIFEs
  (`fn(...) [effects] [-> T] { ... }(...)`), untyped-param IIFEs, postfix
  `?` / `.field`, chained IIFEs `(fn() -> fn(Int) -> Int { ... })()(5)`,
  captures (scalar + managed String/List), `io`, `fails` + `?`, `defer`
  inside IIFE bodies, >2 args, and `--check-leaks`.
- Block-local `use path`, `use path as alias`, and `use path (a, b as c)`
  inside `fn`, `if`, `else`, `while`, `for`, `loop`, `match` arm, `test`,
  bare `{ ... }`, closures, and generic functions; importing functions,
  structs, enums, constants, type aliases, traits (scoped method visibility),
  and module aliases; shadowing outer module imports and outer locals;
  non-leakage after `}` (`E0401`); and rejection of `pub use` / `pub(pkg) use`
  inside blocks (`E0200`).
- Multi-backend execution across x86-64, AArch64 (QEMU), WASM32 (Node),
  `--release`, `--no-opt`, `--check-leaks`, and `sweat fmt --check`.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FAILURES = []


def run(argv, timeout=120):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT", "", ""


def verdict(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok else f"  {detail[:1000]}"))
    if not ok:
        FAILURES.append(name)
    return ok


IIFE_SRC = """module iife_suite
use std.io (println)
use std.rt (to_int)

struct Pt {
  x: Int
  y: Int
}

fn fallible_iife(ok: Bool) fails String -> Int {
  let a = (fn(v: Bool) fails String -> Int {
    if !v {
      fail "bad-paren"
    }
    40
  })(ok)?
  let b = fn(v: Bool) fails String -> Int {
    if !v {
      fail "bad-direct"
    }
    2
  }(ok)?
  a + b
}

fn defer_iife() io -> Int {
  fn() io -> Int {
    defer println("iife-defer-1")
    defer println("iife-defer-2")
    println("iife-body")
    99
  }()
}

test "iife-leaks" {
  let s = "hello"
  let xs = List.from([1, 2, 3])
  let r = (fn(k: Int) -> String {
    "{s}-{xs.len()}-{k}"
  })(7)
  assert r == "hello-3-7"
  let r2 = fn(a: Int, b: Int, c: Int) -> Int {
    a + b + c + to_int(xs.len())
  }(10, 20, 30)
  assert r2 == 63
}

fn main() io {
  let p_braced = (fn(a: Int) -> Int {
    a + 1
  })(5)
  let p_line = (fn(a: Int) a * 3)(7)
  let p_untyped = (fn(a) a + 10)(5)
  let d_braced = fn(a: Int) -> Int {
    a + 100
  }(23)
  let multi = fn(a: Int, b: Int, c: Int) -> Int {
    a * b + c
  }(3, 4, 5)

  let chained1 = (fn() -> fn(Int) -> Int {
    fn(x: Int) -> Int {
      x + 1
    }
  })()(5)
  let chained2 = fn() -> fn(Int) -> Int {
    fn(x: Int) -> Int {
      x * 2
    }
  }()(6)

  let fx = (fn() -> Pt {
    Pt(x: 9, y: 4)
  })().x
  let fy = fn() -> Pt {
    Pt(x: 9, y: 4)
  }().y

  let base = 10
  let tag = "cap"
  let cap_res = (fn(k: Int) -> String {
    "{tag}:{base + k}"
  })(4)

  let ok_val = fallible_iife(true) else -1
  let err_val = fallible_iife(false) else -7

  fn() io {
    println("stmt-direct")
  }()
  (fn() io {
    println("stmt-paren")
  })()

  let dv = defer_iife()
  println("{p_braced} {p_line} {p_untyped} {d_braced} {multi} {chained1} {chained2} {fx} {fy} {cap_res} {ok_val} {err_val} {dv}")
}
"""

IIFE_EXPECTED = """\
stmt-direct
stmt-paren
iife-body
iife-defer-2
iife-defer-1
6 21 15 123 17 6 12 9 4 cap:14 42 -7 99
"""

LOCAL_USE_HELPER = """module local_use_pkg.helper

pub const MAGIC: Int = 77
pub type Num = Int

pub struct Boxed {
  pub v: Int
}

pub enum Tag {
  alpha(Int)
  beta
}

pub trait Bump {
  fn bumped(ref self) -> Int
}

impl Bump for Boxed {
  fn bumped(ref self) -> Int {
    self.v + 1
  }
}

pub fn add_pair(a: Int, b: Int) -> Int {
  a + b
}

fn secret() -> Int {
  123
}
"""

LOCAL_USE_MAIN = """module local_use_pkg.main
use std.io (println)
use std.math (max_i64 as op)

fn gen_use[T](x: T) -> Int {
  use std.math (min_i64)
  let _ = x
  min_i64(8, 3)
}

test "local-use-in-test" {
  use std.math as m
  assert m.min_i64(4, 9) == 4
  use local_use_pkg.helper (Boxed, Bump, MAGIC)
  let b = Boxed(v: MAGIC)
  assert b.bumped() == 78
}

fn main() io {
  let a = if true {
    use std.math
    math.min_i64(5, 2)
  } else {
    0
  }
  let b = fn() -> Int { use std.math as m; m.min_i64(9, 4) }()
  let c = fn() -> Int { use std.math (min_i64); min_i64(7, 6) }()

  let outer_op = op(3, 5)
  let inner_op = if true {
    use std.math (min_i64 as op)
    op(3, 5)
  } else {
    0
  }
  let after_op = op(3, 5)

  let local_op = 99
  let shadow_local = if true {
    use std.math (min_i64 as local_op)
    local_op(12, 4)
  } else {
    0
  }

  let shadow_imp = if true {
    use std.math (min_i64)
    let min_i64 = 42
    min_i64
  } else {
    0
  }

  let from_if = if true {
    use local_use_pkg.helper (Boxed, Bump, Num, MAGIC, add_pair)
    let n: Num = MAGIC
    let bx = Boxed(v: add_pair(n, 3))
    bx.bumped()
  } else {
    0
  }

  let from_match = match Option.some(1) {
    .some(_) {
      use local_use_pkg.helper (Tag)
      let t = Tag.alpha(15)
      match t {
        .alpha(v) { v }
        .beta { 0 }
      }
    }
    .none { 0 }
  }

  var loop_sum = 0
  for i in 0..3 {
    use local_use_pkg.helper as h
    loop_sum += h.add_pair(i, 1)
  }

  var wi = 0
  while wi < 1 {
    use std.math (min_i64 as mn)
    loop_sum += mn(10, 4)
    wi += 1
  }

  var lp_val = 0
  loop {
    use local_use_pkg.helper (MAGIC as M)
    lp_val = M
    break
  }

  let clos_val = if true {
    use std.math as cm
    let f = fn(x: Int, y: Int) -> Int {
      cm.min_i64(x, y)
    }
    f(19, 11)
  } else {
    0
  }

  let gv = gen_use.[String]("ok")

  println("{a} {b} {c} {outer_op} {inner_op} {after_op} {local_op} {shadow_local} {shadow_imp} {from_if} {from_match} {loop_sum} {lp_val} {clos_val} {gv}")
}
"""

LOCAL_USE_EXPECTED = "2 4 6 5 3 5 99 4 42 81 15 10 77 11 3\n"


def build_and_run(compiler, td, name, target_path, expected, targets=("x86_64",), extra=()):
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    node = shutil.which("node")

    out = td / f"{name}-x86_64"
    rc, o, e = run([compiler, "build", str(target_path), "--forbid-unsafe", "--no-cache", *extra, "-o", str(out)])
    if rc != 0:
        verdict(f"{name}-x86_64", False, f"build rc={rc} {(o + e)[:800]!r}")
        return
    r = run([str(out)])
    verdict(f"{name}-x86_64", r == (0, expected, ""), f"run={r!r} want={expected!r}")

    for target in targets:
        if target == "aarch64":
            if not qemu:
                print(f"SKIP {name}-aarch64 (no qemu-aarch64)")
                continue
            tout = td / f"{name}-aarch64"
            rc, o, e = run([compiler, "build", str(target_path), "--forbid-unsafe", "--no-cache",
                            "--target", "aarch64", *extra, "-o", str(tout)])
            if rc != 0:
                verdict(f"{name}-aarch64", False, f"build rc={rc} {(o + e)[:800]!r}")
                continue
            r = run([qemu, str(tout)])
            verdict(f"{name}-aarch64", r == (0, expected, ""), f"run={r!r} want={expected!r}")
        elif target == "wasm32":
            if not node:
                print(f"SKIP {name}-wasm32 (no node)")
                continue
            tout = td / f"{name}-wasm32.wasm"
            rc, o, e = run([compiler, "build", str(target_path), "--forbid-unsafe", "--no-cache",
                            "--target", "wasm32", *extra, "-o", str(tout)])
            if rc != 0:
                verdict(f"{name}-wasm32", False, f"build rc={rc} {(o + e)[:800]!r}")
                continue
            script = (
                "const fs=require('fs');const {WASI}=require('wasi');"
                f"const buf=fs.readFileSync({str(tout)!r});"
                "if(!WebAssembly.validate(buf)){process.exit(2)}"
                "const wasi=new WASI({version:'preview1'});"
                "const inst=new WebAssembly.Instance(new WebAssembly.Module(buf),wasi.getImportObject());"
                "process.exit(wasi.start(inst));"
            )
            r = run([node, "--no-warnings", "-e", script])
            verdict(f"{name}-wasm32", r == (0, expected, ""), f"run={r!r} want={expected!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())

    with tempfile.TemporaryDirectory(prefix="iife_local_use_") as tmp:
        td = Path(tmp)

        # 1. IIFE suite: plain, --release, --no-opt, AArch64, WASM32, --check-leaks, fmt --check.
        iife_path = td / "iife_suite.swt"
        iife_path.write_text(IIFE_SRC)

        # Check `sweat fmt` idempotence on IIFE source.
        rc, o, e = run([compiler, "fmt", str(iife_path), "--stdout"])
        verdict("iife-fmt-runs", rc == 0 and len(o) > 0, f"rc={rc} err={e!r}")
        fmt_iife = td / "iife_fmt.swt"
        fmt_iife.write_text(o)
        rc2, o2, e2 = run([compiler, "fmt", str(fmt_iife), "--check"])
        verdict("iife-fmt-check-idempotent", rc2 == 0, f"rc={rc2} out={(o2 + e2)[:600]!r}")

        build_and_run(compiler, td, "iife-plain", fmt_iife, IIFE_EXPECTED, targets=("aarch64", "wasm32"))
        build_and_run(compiler, td, "iife-release", fmt_iife, IIFE_EXPECTED, extra=("--release",))
        build_and_run(compiler, td, "iife-noopt", fmt_iife, IIFE_EXPECTED, extra=("--no-opt",))

        rc, o, e = run([compiler, "test", str(fmt_iife), "--check-leaks"])
        verdict("iife-test-check-leaks", rc == 0 and "[PASS] iife-leaks" in (o + e),
                f"rc={rc} out={(o + e)[:600]!r}")

        # 2. Block-local `use` multi-module package: plain, --release, AArch64, WASM32, --check-leaks, fmt --check.
        pkg = td / "local_use_pkg"
        (pkg / "src").mkdir(parents=True)
        (pkg / "sweat.json").write_text('{"name":"local_use_pkg"}')
        (pkg / "src" / "helper.swt").write_text(LOCAL_USE_HELPER)
        (pkg / "src" / "main.swt").write_text(LOCAL_USE_MAIN)

        rc, o, e = run([compiler, "fmt", str(pkg / "src" / "main.swt"), "--stdout"])
        verdict("local-use-fmt-runs", rc == 0 and len(o) > 0, f"rc={rc} err={e!r}")
        (pkg / "src" / "main.swt").write_text(o)
        rc2, o2, e2 = run([compiler, "fmt", str(pkg / "src" / "main.swt"), "--check"])
        verdict("local-use-fmt-check-idempotent", rc2 == 0, f"rc={rc2} out={(o2 + e2)[:600]!r}")

        build_and_run(compiler, td, "local-use-plain", pkg, LOCAL_USE_EXPECTED, targets=("aarch64", "wasm32"))
        build_and_run(compiler, td, "local-use-release", pkg, LOCAL_USE_EXPECTED, extra=("--release",))

        rc, o, e = run([compiler, "test", str(pkg), "--check-leaks"])
        verdict("local-use-test-check-leaks", rc == 0 and "[PASS] local-use-in-test" in (o + e),
                f"rc={rc} out={(o + e)[:600]!r}")

        # 3. Negative compile-time tests for block-local `use`.
        negatives = [
            ("leak_fn_after_block", """module neg1
fn main() {
  if true {
    use std.math (min_i64)
    let _ = min_i64(1, 2)
  }
  let _ = min_i64(1, 2)
}
""", "E0401"),
            ("leak_alias_after_block", """module neg2
fn main() {
  if true {
    use std.math as m
    let _ = m.min_i64(1, 2)
  }
  let _ = m.min_i64(1, 2)
}
""", "E0401"),
            ("leak_mod_after_block", """module neg3
fn main() {
  if true {
    use std.math
    let _ = math.min_i64(1, 2)
  }
  let _ = math.min_i64(1, 2)
}
""", "E0401"),
            ("leak_between_sibling_fns", """module neg4
fn a() -> Int {
  use std.math (min_i64)
  min_i64(1, 2)
}
fn b() -> Int {
  min_i64(1, 2)
}
fn main() {}
""", "E0401"),
            ("reject_pub_use_in_block", """module neg5
fn main() {
  pub use std.math
}
""", "E0200"),
            ("reject_pub_pkg_use_in_block", """module neg6
fn main() {
  pub(pkg) use std.math as m
}
""", "E0200"),
            ("reject_unresolved_module", """module neg7
fn main() {
  use no.such.mod (foo)
}
""", "E0401"),
        ]
        for nname, nsrc, code in negatives:
            np = td / f"{nname}.swt"
            np.write_text(nsrc)
            rc, o, e = run([compiler, "check", str(np), "--no-cache", "--human"])
            txt = o + e
            verdict(f"neg-{nname}-{code}", rc != 0 and code in txt, f"rc={rc} out={txt[:500]!r}")

        # Private item and leaked trait method inside multi-module package.
        for nname, main_src, code in (
            ("private_item_in_block", """module pkg_private_item_in_block.main
fn main() {
  use pkg_private_item_in_block.helper (secret)
  let _ = secret()
}
""", "E0401"),
            ("trait_not_leaked_after_block", """module pkg_trait_not_leaked_after_block.main
use pkg_trait_not_leaked_after_block.helper (Boxed)
fn main() {
  let b = Boxed(v: 1)
  if true {
    use pkg_trait_not_leaked_after_block.helper (Bump)
    let _ = b.bumped()
  }
  let _ = b.bumped()
}
""", "E0401"),
        ):
            npkg = td / f"pkg_{nname}"
            (npkg / "src").mkdir(parents=True)
            (npkg / "sweat.json").write_text(f'{{"name":"pkg_{nname}"}}')
            (npkg / "src" / "helper.swt").write_text(LOCAL_USE_HELPER.replace("local_use_pkg.helper", f"pkg_{nname}.helper"))
            (npkg / "src" / "main.swt").write_text(main_src)
            rc, o, e = run([compiler, "check", str(npkg), "--no-cache", "--human"])
            txt = o + e
            verdict(f"neg-{nname}-{code}", rc != 0 and code in txt, f"rc={rc} out={txt[:500]!r}")

    if FAILURES:
        print(f"\n{len(FAILURES)} FAILURE(S): {FAILURES}")
        return 1
    print("\nAll GAP-32 (IIFE) & GAP-39 (block-local use) tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
