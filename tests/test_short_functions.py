"""Regression checks for short functions, local bindings and integer-count `for`."""

import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

import test_tooling_lsp as lsp
from test_backends import run_wasm_wasi


FUNCTIONAL = """@forbid(unsafe)
module short_count.main
use std.io (println)
use std.rt (to_int, heap_live_count)

// Explicit/default signatures and attributes
defaults(x, y: U16) -> Int = z := x + to_int(y) z * 2
pub scale(x) = x * 3
@inline(always) attr(x) = x + 1
@realtime pure_sum(n: Int) -> Int = s := 0 for i in n { s += i } s
inout_bump(inout x) -> Unit = x += 1
ref_read(ref x) -> Int = x * 2
answer x = if x>0 return 41 23
negative_first x = if x>0 return 32 17
length x -> USize = x.len()
fn through[T](x: T) -> USize { length(x) }
from_value x = if x>0 return 61 28

// Whitespace and assignment boundaries
compact(x)=y:=x y+1
fold_update(x) = h:=x if x!=0 h*=2 +=h %=7 h
fold_ratio(x) = h:=x h*=x+3 /=x-1 h
advance(inout i) = i++ i-1
fold_cell(x) = var a[2],i a[0]=x if x!=0 a[advance(inout i)]*=3 +=a[0] %=11 a[0]+i*100
fn update_at_original_index() -> Int {
  var a[2], i
  a[0] = 5
  a[1] = 3
  a[i] += advance(inout i) *= a[i]
  a[0] * 100 + a[1] + i
}
multi(x) = a := x b := a * 2 c := b + 1 a + b + c
semi(x) = y := x; y += 1 y
destructure(x) = let (a, b) = (x, 2) a + b
typed_var(x) = var a: Int = x a += 1 a
shadow(x) -> Int = x := x + 1 x * 2
zeros n = var total var count for i in n {var step step+=i total+=step count++} total+count
zero_neg n = var v; -n+v
zero_paren n = var v; (n+v)*2
zero_array n = var v; [n,v][1]
fn reset(n: Int) -> Int {
  var total
  for i in n {
    var amount; amount += i
    total += amount
  }
  if n > 0 { var total; assert total == 0 }
  total
}

// Control flow, closures, interpolation, loops
nested(x) = if x > 0 { y := x y * 2 } else { y := -x y * 3 }
matchy(x) = match x { 0 { 10 } _ { x } }
whiley(n) -> Int = i := 0 s := 0 while i < n { i += 1 s += i } s
loopy(n) -> Int = s := 0 for i in n { s += i } s
steps(n) = v:=0 for i in n v+=i; while v>4 v--; if v==4 v++ else if v>0 v*=2 else v--; v
pair_count(n) = v:=0 for i in n for j in i if j%2==0 v++; v
early(n) = if n<0 return -1; if n==0 return 0 else return 1
minus(x, y) = x--y
closure(x) = f := fn(y: Int) { z := y z + 1 } f(x)
fmtstr(x) -> String = a := x "a={a}"

// Errors and fallbacks
error Boom
fn parse_count(n: Int) fails Boom -> Int {
  if n < 0 { fail Boom }
  n
}
fallback(n) -> Int = parse_count(n) else { 2 }
fn collect_fallback(n: Int) fails Boom -> Int {
  m := parse_count(n)?
  s := 0
  for i in m { s += i }
  s
}
fn io_count() io -> Int {
  n := 4
  s := 0
  for i in n { s += i }
  s
}
fn get_n() io -> Int { 4 }
identity x = x /* trailing
  comment */

// Count evaluation once and snapshots
fn tick(inout log: List[Int], n: Int) -> Int {
  log.push(n)
  n + 1
}
fn update_across_growth() -> Int {
  var xs: List[Int] = List.filled(1usize, 3)
  let snapshot = xs
  xs[0] *= tick(inout xs, 4) += xs[0]
  assert snapshot.len() == 1usize && snapshot[0] == 3
  assert xs.len() == 2usize && xs[1] == 4
  xs[0]
}
fn count_once() -> Int {
  var log: List[Int] = List.empty()
  var s: Int = 0
  for i in tick(inout log, 3) { s += i }
  assert log.len() == 1usize && log[0] == 3
  s
}
fn count_snapshot() -> Int {
  var n: Int = 4
  var s: Int = 0
  for i in n { s += i; n += 10 }
  assert n == 44
  s
}
fn count_inout(inout n: Int) -> Int {
  var s: Int = 0
  for i in n { s += i; n += 1 }
  s
}
fn count_list_len() -> Int {
  var xs: List[Int] = List.filled(3usize, 1)
  var s: Int = 0
  for i in xs.len() { s += xs[i]; xs.push(9) }
  assert xs.len() == 6usize
  s
}

// Widths and generics
fn sum_count[T](n: T) -> Int {
  s := 0
  for i in n { s += to_int(i) }
  s
}
fn sum_range[T](n: T) -> Int {
  s := 0
  for i in 0..n { s += to_int(i) }
  s
}
last_u8(n: U8) -> U8 = last := 0u8 for i in n { last = i } last
fn fill_u8_sum() -> Int {
  var arr: [U8; 255] = [0u8; 255]
  for i in 255u8 { arr[i] = i }
  var s: Int = 0
  for k in 255usize { s += to_int(arr[k]) }
  s
}

// Ownership and drops
var drops: Int = 0
resource struct Ticket { v: Int }
impl Drop for Ticket { fn drop(inout self) { drops += 1 } }
fn make_ticket(v: Int) -> Ticket { Ticket(v: v) }
consume(t: Ticket) -> Int = t.v
short_owned(v: Int) -> Int = t := Ticket(v: v) t.v
fn count_drops() -> Int {
  var s: Int = 0
  for i in 3 {
    t := Ticket(v: i)
    s += t.v
  }
  s
}
short_list(n: USize) -> Int = xs := List.filled(n, 0) to_int(xs.len())

// Macro hygiene, explicit substitution, named args
macro bump(x) { y := $x y += 1 y }
hygiene(y) = z := bump!(y) z + y
struct Pair { x: Int, y: Int }
macro point(v) { x := $v p := Pair(y: 2, x: x) p.x + p.y }
mkpoint(a) = point!(a)
macro mkinc(name, val) { $name(x) = x + $val }
mkinc!(inc, 1)
macro mktail(p, body) { f($p) = $body }
mktail!(x, (x + 1))
macro choose(c, a, b) { if $c $a else $b }
macro increment(place) { $place++ }
macro subtract(x, y) { $x--$y }
macro evens(limit, total) { for i in $limit if i % 2 == 0 $total += i }
const OFFSET: Int = 5
macro totals(n) { var count for i in $n count+=i; count+OFFSET }
macro make_total(name) { $name(n) = var v for i in n v+=i; v+OFFSET }
make_total!(built_total)
counted n = totals!(n)

fn updates() {
  t := 0
  if true t++ /* completed
    statement */ else t--
  if false t-- /* completed
    statement */; t++
  assert identity(t) == 2
  for i in 3 if i == 1 t-- /* inner
    statement */ else t++
  assert t == 3
  while t > 0 if t == 1 break else t--
  assert t == 1
  while let v = Option.some(t) if v == 1 {
    t += v
    break
  }
  for i in 2 for j in 2 if i != j continue else t++
  assert t == 4
  evens!(5, t)
  assert t == 10
  assert pair_count(0) == 0 && pair_count(5) == 6
  var log: List[Int] = List.empty()
  values := [3, 4, 5]
  if true values[tick(inout log, 0)]++
  assert log.len() == 1usize && values[1] == 5
  increment!(values[2])
  choose!(false, values[1]--;, values[0]++;)
  assert values[0] == 4 && values[1] == 5 && values[2] == 6
  p := Pair(x: 0, y: 0)
  for i in 10 {
    if i == 6 break
    if i % 2 == 1 continue
    p.x++
    p.y += i
  }
  assert p.x == 3 && p.y == 6
  if p.x == 3 p.y = (parse_count(-1) else 7)
  assert p.y == 7 && subtract!(8, 3) == 11 && minus(8, 3) == 11
  if p.y == 7 return
  assert false
}

fn main() io -> Unit {
  updates()
  assert fold_update(0) == 0 && fold_update(-4) == -5 && fold_update(3) == 2
  assert fold_ratio(4) == 9
  assert fold_cell(0) == 0 && fold_cell(4) == 105 && fold_cell(-4) == 95
  assert update_at_original_index() == 1504
  assert update_across_growth() == 18
  assert answer(5) == 41 && answer(0u64) == 23
  assert negative_first(2u32) == 32 && negative_first(-1) == 17
  assert through("abc") == 3usize
  let as_int: fn(Int) -> Int = from_value
  assert from_value(0u8) == 28 && as_int(2) == 61
  assert zeros(0) == 0 && zeros(5) == 15 && reset(5) == 10
  assert zero_neg(2) == -2 && zero_paren(3) == 6 && zero_array(6) == 0
  assert counted(4) == 11 && built_total(4) == 11
  assert steps(0) == -1 && steps(3) == 6 && steps(4) == 5
  assert early(-4) == -1 && early(0) == 0 && early(9) == 1
  assert defaults(3, 4u16) == 14
  assert scale(4) == 12 && attr(4) == 5 && pure_sum(5) == 10
  var bump_me: Int = 4
  inout_bump(inout bump_me)
  assert bump_me == 5 && ref_read(bump_me) == 10
  assert compact(3) == 4 && multi(3) == 3 + 6 + 7
  assert semi(3) == 4 && destructure(3) == 5 && typed_var(3) == 4 && shadow(3) == 8
  assert nested(2) == 4 && nested(-2) == 6 && matchy(0) == 10 && matchy(4) == 4
  assert whiley(5) == 15 && loopy(5) == 10 && closure(3) == 4 && fmtstr(7) == "a=7"
  assert fallback(-1) == 2 && fallback(3) == 3
  let cf_bad = collect_fallback(-1) else -1
  let cf_ok = collect_fallback(4) else -1
  assert cf_bad == -1 && cf_ok == 6
  assert io_count() == 6
  var io_sum: Int = 0
  for i in get_n() { io_sum += i }
  assert io_sum == 6
  assert count_once() == 6 && count_snapshot() == 6
  var m: Int = 4
  assert count_inout(inout m) == 6 && m == 8
  assert count_list_len() == 3
  assert sum_count(4) == 6 && sum_count(5u8) == 10 && sum_count(6u16) == 15
  assert sum_count(7u32) == 21 && sum_count(8u64) == 28 && sum_count(4usize) == 6
  assert sum_count(3i8) == 3 && sum_count(4i16) == 6 && sum_count(5i32) == 10 && sum_count(6i64) == 15 && sum_count(3isize) == 3
  assert sum_range(4) == 6 && sum_range(5u8) == 10 && sum_range(6u16) == 15 && sum_range(7u32) == 21
  assert sum_range(3i8) == 3 && sum_range(4i16) == 6
  assert sum_count(-3) == 0 && sum_range(-3) == 0
  let neg: I8 = -1i8
  assert sum_count(neg) == 0 && sum_range(neg) == 0
  assert sum_count(255u8) == 32385 && sum_count(127i8) == 8001
  assert last_u8(5u8) == 4u8 && fill_u8_sum() == 32385
  assert short_owned(7) == 7 && consume(make_ticket(5)) == 5 && count_drops() == 3
  assert drops == 5
  let live = heap_live_count()
  assert short_list(4usize) == 4 && heap_live_count() == live
  assert hygiene(5) == 11 && mkpoint(5) == 7 && inc(3) == 4 && f(3) == 4
  println("ok")
}
"""

FORMAT_SOURCE = """module fmt_reg
// note := keep
// leading comment
f(x: U64,y: U64)->U64=(x+y)*2u64
g(x,y:Int)->Bool=x!=0&&!false||y>=1
h(x)->Bool=a:=1u8 b:=2u16 a==1u8&&b==2u16
s(x)->Bool=t:="a := b + c" t.len()>0
r(x)->Bool=t:=r"a := b" t.len()>0
u(x)->Int=a:=-1 a+x
n(x)->U8=a:=0x10u8 a+1u8
c(x)->Int=/*mid*/ x+1 // tail
m(x)->Int=a:=1 /*c*/ a+1
sum n=var total for i in n total += i; total
fn empty() -> Int { var x; x }
"""

LSP_SOURCE = """module lsp_reg
/// Adds and doubles.
pub add(x, y: Int) -> Int = z := x + y z * 2

count_sum(n: Int) -> Int = s := 0 for i in n { s += i } s

fn main() -> Unit {
  let a = add(1, 2)
  let b = count_sum(4)
  let _ = a + b
}
zero n = var total for i in n total+=i; total
"""


def run(compiler, *args, timeout=60):
    return subprocess.run([str(compiler), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout)


def diagnostics(compiler, path, cmd="check"):
    p = run(compiler, cmd, path, "--no-cache", "--json")
    assert p.returncode >= 0, (p.returncode, p.stderr)
    items = []
    for line in (p.stdout + p.stderr).splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return p, items


def expect_reject(compiler, temp, name, source, code=None, line=None, contains=None):
    path = temp / f"{name}.swt"
    path.write_text(source)
    p, items = diagnostics(compiler, path)
    assert p.returncode > 0, (name, p.returncode, p.stdout, p.stderr)
    matched = [
        d for d in items
        if (code is None or d.get("code") == code)
        and (line is None or d.get("primary", {}).get("start", {}).get("line") == line)
        and (contains is None or contains in d.get("message", ""))
    ]
    assert matched, (name, code, line, contains, items)


def check_ok(compiler, path):
    p, items = diagnostics(compiler, path)
    assert p.returncode == 0, (path.name, items, p.stderr)


def test_functional(compiler, temp):
    path, out = temp / "short_count.swt", temp / "short_count"
    path.write_text(FUNCTIONAL)
    targets = [([], [])]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() == "x86_64" and qemu:
        targets.append((["--target", "aarch64-linux"], [qemu]))
    if shutil.which("node"):
        targets.append((["--target", "wasm32"], None))
    for flags, runner in targets:
        for mode in (["--release", "--strip"], ["--no-opt"]):
            p = run(compiler, "build", path, "--no-cache", "--human", *mode, *flags, "-o", out)
            assert p.returncode == 0, (flags, mode, p.stdout, p.stderr)
            if runner is None:
                r = run_wasm_wasi(str(out))
            else:
                r = subprocess.run([*runner, str(out)], capture_output=True, text=True, timeout=30)
            assert r.returncode == 0 and r.stdout == "ok\n", (flags, mode, r)


def test_numeric_predicate(compiler, temp):
    src, out = temp / "flags.swt", temp / "flags"
    src.write_text("""module flags
fn flag(n: Int) -> Int { n+3 }
fn visit(inout log: Int, n: Int) -> Bool {
  log=log*10+n
  n!=2
}
record n = var log hits:=(sum i=n:flag visit(inout log, i+1)&&visit(inout log, 4)) log*10+hits
safe n = flag n==0||10/n>1
guard n = flag n>0&&all i=n:i<3
call n = flag(n)
sub flag = flag-1
local flag = v:=flag v
clamp n = var flag flag max=n flag
word(flag: Bool) -> Bool = flag and true
dispatch check(k, n) -> v {
  each i = n
  0 flag all:any j=n:i!=j
  1 flag n==0||all:i<n&&10/n>0
  2 v=n flag v==0
  _ 0
}
fn main() {
  assert record(3)==142342
  assert safe(0)==1&&safe(20)==0
  assert guard(0)==0&&guard(3)==1&&guard(4)==0
  assert call(1)==4&&sub(2)==1&&local(9)==9&&clamp(-1)==0&&word(true)
  assert check(0,0)==1&&check(0,1)==0&&check(0,2)==1
  assert check(1,0)==1&&check(1,20)==0&&check(2,0)==1
}
""")
    for mode in ("--no-opt", "--release"):
        p = run(compiler, "build", src, mode, "--no-cache", "-o", out)
        assert p.returncode == 0, p.stderr
        r = run(out)
        assert r.returncode == 0, r.stderr
        p = run(compiler, "fmt", src)
        assert p.returncode == 0, p.stderr
        assert run(compiler, "fmt", src, "--check").returncode == 0
    for i, decl in enumerate(("f(n: Int) = flag n", "f(n: Int) -> U8 = flag n>0",
                              "f(n: Int) -> Bool = flag n>0", "f(n: Int) = n>0")):
        expect_reject(compiler, temp, f"bad_flag{i}", f"module m\n{decl}\n", "E0601")
    expect_reject(compiler, temp, "flag_boundary", "module m\nf n = flag n>0 n\n", "E0200")
    src.write_text("""module flags
macro flag(n) { $n + 5 }
macro divides(n) { $n * 2 }
twice n = x:=n divides!(x)
apply n = flag!(n)
normal n = flag n!=0
fn main() { assert apply(3)==8 && normal(3)==1 && twice(4)==8 }
""")
    p = run(compiler, "build", src, "--release", "--no-cache", "-o", out)
    assert p.returncode == 0, p.stderr
    assert run(out).returncode == 0
    src.write_text("module flags\ntrap n = flag n<0||n+1>0\nfn main() { assert trap(Int.max)==1 }\n")
    for mode in ("--no-opt", "--release"):
        p = run(compiler, "build", src, mode, "--no-cache", "-o", out)
        assert p.returncode == 0, p.stderr
        r = run(out)
        assert r.returncode == 101 and "integer overflow" in r.stderr, r


def test_named_result_growth(compiler, temp):
    # Each named result adds an initializer, declaration, tail, statement
    # list and a separate read at every bare return during body checking.
    path = temp / "many_results.swt"
    path.write_text("module many_results\n" + "".join(
        f"fn count{i}(n: Int) -> v: Int {{ if n<0 {{ return }} v+=n }}\n"
        for i in range(2304)
    ) + "fn main() { assert count0(-1)==0 && count2303(3)==3 }\n")
    check_ok(compiler, path)
    exe = temp / "many_results"
    p = run(compiler, "build", path, "--no-cache", "--release", "--strip", "-o", exe)
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert run(exe).returncode == 0


def test_rejections(compiler, temp):
    count_cases = [
        ("count_float", "module m.main\nfn main() -> Unit {\n  for i in 1.5 { let _ = i }\n}\n",
         "E0601", 3, "`for` loop requires an integer"),
        ("count_bool", "module m.main\nfn main() -> Unit {\n  for i in true { let _ = i }\n}\n",
         "E0601", 3, "`for` loop requires an integer"),
        ("count_string", 'module m.main\nfn main() -> Unit {\n  for i in "3" { let _ = i }\n}\n',
         "E0601", 3, "`for` loop requires an integer"),
        ("count_missing", "module m.main\nfn main() -> Unit {\n  for i in missing_name { let _ = i }\n}\n",
         "E0401", 3, "unresolved name"),
        ("count_inout", "module m.main\nfn main() -> Unit {\n  var n: Int = 3\n  for i in inout n { let _ = i }\n}\n",
         "E0601", 4, "`for` loop requires an integer"),
        ("count_over", "module m.main\nfn main() -> Unit {\n  for i in 256u8 { let _ = i }\n}\n",
         "E0601", 3, "integer literal out of range"),
        ("count_neg_u8", "module m.main\nfn main() -> Unit {\n  for i in -1u8 { let _ = i }\n}\n",
         "E0601", 3, "unary `-` requires a signed integer"),
        ("count_assign", "module m.main\nfn main() -> Unit {\n  for i in 3 { i = 5 }\n}\n",
         "E0660", 3, "assignment target is not a mutable place"),
        ("count_refutable", "module m.main\nfn main() -> Unit {\n  for 0 in 3 {}\n}\n",
         "E0902", 3, "refutable pattern in `for` loop"),
        ("count_body", "module m.main\nfn main() -> Unit {\n  for i in 3 { i + 1 }\n}\n",
         "E0650", 3, "unused non-`Unit` value"),
    ]
    for name, src, code, line, msg in count_cases:
        expect_reject(compiler, temp, name, src, code, line, msg)

    bound_body = """module m.main
use std.io (println)
fn main() -> Unit {
  for i in missing_name {
    println("x")
  }
}
"""
    path = temp / "count_bound_body.swt"
    path.write_text(bound_body)
    p, items = diagnostics(compiler, path)
    assert p.returncode > 0
    assert any(d.get("code") == "E0401" and d["primary"]["start"]["line"] == 4 for d in items), items
    assert any(d.get("code") == "E0801" and d["primary"]["start"]["line"] == 5 for d in items), items
    assert not any(d.get("code") == "E0601" and d["primary"]["start"]["line"] == 4 for d in items), items

    short_cases = [
        ("short_empty", "module m\nf(x) =", "E0200", 2, "short function body after `=`"),
        ("short_semi", "module m\nf(x) = ;", "E0200", 2, None),
        ("short_multiline", "module m\nf(x) = if x > 0 {\n  return 1\n} else {\n  return 2\n}",
         "E0200", 2, "short functions must fit on one line"),
        ("short_cont", "module m\nf(x) = x\n  + 1", "E0200", None, None),
        ("short_break", "module m\nf(x) = x y", "E0200", 2, "expected newline after expression statement"),
        ("short_typed_bind", "module m\nf(x) = x: Int := 1 x", "E0200", 2, None),
        ("short_let_bind", "module m\nfn g() -> Int { let x := 1 x }", "E0200", 2, "expected `=` in `let` binding"),
        ("short_top_bind", "module m\nx := 1", "E0200", 2, "expected top-level item"),
        ("short_missing_eq", "module m\nf(x) 1", "E0200", 2, "expected `=` after short function signature"),
        ("short_missing_rpar", "module m\nf(x = 1", "E0204", 2, "unclosed bracket or brace"),
        ("short_no_body", "module m\nf(x) = }", "E0204", 2, "unmatched closing brace"),
        ("short_ret_type", 'module m\nf() -> Int = "hi"', "E0601", 2, "function return type mismatch"),
        ("short_param_type", "module m\nf(x: String) = x", "E0601", 2, "function return type mismatch"),
        ("short_multiline_comment", "module m\nf(x) = x /* a\nb */ + 1",
         "E0200", 2, "short functions must fit on one line"),
        ("short_io_effect", 'module m\nuse std.io (println)\nf() -> Unit = println("hi")',
         "E0801", 3, "io"),
        ("short_user_effect", "module m\neffect Tick { fn tick() -> Int }\nf() -> Int = perform Tick.tick()",
         "E0801", 3, "unhandled effect `Tick`"),
    ]
    for name, src, code, line, msg in short_cases:
        expect_reject(compiler, temp, name, src, code, line, msg)

    for name, calls in (("uncalled", ""), ("mixed", 'let _ = length("ok"); let _ = length(7)')):
        expect_reject(compiler, temp, f"invalid_default_{name}",
                      f"length x -> USize = x.len()\nfn main() {{ {calls} }}\n", "E0401", line=1)
    # Both call-created and unused specializations can grow the worklist.
    many = "".join(f"add{i} x = x+{i}\n" for i in range(640))
    many += "fn main() {\n" + "".join(f"  assert add{i}(1) == {i+1}\n" for i in range(300)) + "}\n"
    path = temp / "many_short.swt"
    path.write_text(many)
    check_ok(compiler, path)
    expect_reject(compiler, temp, "last_short", many + "bad x = unknown(x)\n", "E0401")

    # The cached caller is the only indication that length uses String.
    # Removing the last call must restore the uncalled Int diagnostic.
    path = temp / "cached_short.swt"
    source = """length x -> USize = x.len()
fn main() { assert length("abc") == 3usize }
fn other() -> Int { 1 }
"""
    for text, status in ((source, 0), (source.replace("{ 1 }", "{ 2 }"), 0),
                         (source.replace('assert length("abc") == 3usize', ''), 1)):
        path.write_text(text)
        result = run(compiler, "check", path, "--incremental", "--cache-dir", temp / "short_inc")
        assert result.returncode == status, result

    for i, decl in enumerate((
        "fn f() { var v: Int }", "fn f() { let v }", "fn f() -> Int { var v v }", "var x",
        "f n = var v -n", "f n = var v (n)", "f n = var v [n]", "f n = var v: Int v",
        "f n = var v:=n v", "f n = var v!false", "f n = var v += n v",
    )):
        expect_reject(compiler, temp, f"bad_zero{i}", f"module m\n{decl}\n", "E0200")

    for i, body in enumerate((
        "x+=1 =2", "x=1 +=2", "x+=2 %=", "x[0][0]+=1 %=2", "x.y*=2 +=3",
        "x + +", "x-/*split*/-", "++x", "return x++", "x = x--", "let y = x++",
        "g(x++)", "x++ x++", "if c x++ x--", "if c x = 1 else x = 2 x++",
        "if c x = g() else 2", "if c x := 1", "if c f()", "if c if c x++",
        "if c (x)++", "if c g() = 0", "while c break 5", "while c x++ x = 0",
        "for i in x x = i x++", "if c /* across\nlines */ return", "if c return '\n'",
        "if c x++ /* across\nlines */ x--", "if c x = 1 /* across\nlines */ + 2",
        "if c x++ else /* across\nlines */ x--",
        "if c if c x++ else x--", "if c for i in x x++", "if c x++ else while c x--",
        "for i in x if c while c x--", "for i in x if c x++ x--", "for i in x if c x++ else x-- else x++",
        "for i in x\nif c x++", "while c /* across\nlines */ if c x++",
        "for i in x if c /* across\nlines */ x++", "for i in x if c break 1",
    )):
        src = f"module m\nfn f(c: Bool, inout x: Int) {{ {body} }}\n"
        expect_reject(compiler, temp, f"bad_body{i}", src, "E0200")
    # In 1.1.5, unambiguous semicolon-free short bodies accept `x++ x`,
    # `if true x = 1 x`, and `if true x++ else x-- x`, while multi-line
    # continuations, nested bare `if`, and expression-position `++` stay E0200.
    for i, body in enumerate(("x++\nx", "return x++", "if c if c x++ else x--")):
        src = f"module m\nf(c: Bool, inout x: Int) = {body}\n"
        expect_reject(compiler, temp, f"bad_short_body{i}", src, "E0200")
    expect_reject(compiler, temp, "immutable_update", "module m\nfn f() { let x = 1; x++ }\n", "E0660")


def test_update_traps(compiler, temp):
    src, out = temp / "shrink.swt", temp / "shrink"
    src.write_text("""module m
fn shrink(inout xs: List[Int]) -> Int {
  xs.truncate(0usize)
  4
}
fn main() {
  var xs: List[Int] = List.filled(1usize, 3)
  xs[0] += shrink(inout xs) %= 5
}
""")
    for mode in ("--release", "--no-opt"):
        p = run(compiler, "build", src, "--no-cache", mode, "-o", out)
        assert p.returncode == 0, p.stderr
        p = run(out)
        assert p.returncode == 101 and "index out of bounds" in p.stderr and f"{src}:8" in p.stderr, p
    for index, update, reason in (
        ("1", "+=1/zero %=7", "index out of bounds"),
        ("0", "+=1 %=zero", "integer overflow"),
    ):
        src, out = temp / "cell.swt", temp / "cell"
        src.write_text("module m\nfn main() {\n  var a[1], zero\n"
                       "  a[0] = 9223372036854775807\n"
                       f"  a[{index}]{update}\n}}\n")
        for mode in ("--release", "--no-opt"):
            p = run(compiler, "build", src, "--no-cache", mode, "-o", out)
            assert p.returncode == 0, p.stderr
            p = run(out)
            assert p.returncode == 101 and reason in p.stderr and f"{src}:5" in p.stderr, p
    for initial, update in (("255u8", "++"), ("-128i8", "--"),
                            ("9223372036854775807", "*=2 %=x-x"),
                            ("-9223372036854775808", "-=1 +=1")):
        src, out = temp / "overflow.swt", temp / "overflow"
        src.write_text(f"module m\nfn main() {{\n  x := {initial}\n  if true x{update}\n}}\n")
        for mode in ("--release", "--no-opt"):
            p = run(compiler, "build", src, "--no-cache", mode, "-o", out)
            assert p.returncode == 0, p.stderr
            p = run(out)
            assert p.returncode == 101 and "integer overflow" in p.stderr and f"{src}:4" in p.stderr, p


def test_macro_substituted_tail(compiler, temp):
    capture = """module macro_capture
macro mk(stmt) { f(x) = a := 1 $stmt }
mk!(x + 1)
"""
    expect_reject(compiler, temp, "macro_capture", capture, "E0401", None, "unresolved")

    explicit = """module macro_tail
use std.io (println)
macro mk(name, x, stmt) { $name($x) = _a := 1 $stmt }
macro twice(name, x, val) { $name($x) = 2 * $val }
mk!(f, x, (x + 1))
mk!(g, x, return x + 1)
mk!(h, x, y := x * 5 y + 3)
mk!(p, x, x + 2)
twice!(mul, x, x + 1)
fn main() io -> Unit {
  assert g(2) == 3 && h(2) == 13 && p(2) == 4 && mul(2) == 6
  println("{f(2)}")
}
"""
    path, out = temp / "macro_tail.swt", temp / "macro_tail"
    path.write_text(explicit)
    # A substituted tail must stay separate from the preceding initializer.
    # Its grouping must still bind inside an arithmetic expression.
    expansion = run(compiler, "expand", path)
    assert expansion.returncode == 0, expansion
    expanded = temp / "expanded.swt"
    expanded.write_text(expansion.stdout)
    for src in (path, expanded):
        check_ok(compiler, src)
        p = run(compiler, "build", src, "--no-cache", "--human", "--release", "-o", out)
        assert p.returncode == 0, (p.stdout, p.stderr)
        r = run(out)
        assert r.returncode == 0 and r.stdout == "3\n", r


def test_expanded_updates(compiler, temp):
    # A template is parsed on its logical line. When `expand` emits direct
    # source it must preserve both the actual updates and the arithmetic.
    source = """module expand_updates
fn tick(inout calls: Int) -> Int { calls++; 0 }
once n = xs:=[(n,0)] var calls; ((xs[tick(inout calls)]).0)-- calls*10+xs[0].0
macro make(name) { $name(n) = x:=(n,0); (x).0-- x.0 }
macro item(name, body) { $name() = $body }
make!(diff)
item!(sub, x:=4 x--x)
item!(post, x:=4 x--; x)
item!(index, x:=4 x++ [x][0])
item!(neg, x:=4 x++ -x)
item!(group, x:=4 x++ (x))
item!(predicate, x:=4 x++ !false?x:1)
item!(decrement, var by for i=4 by-- by)
item!(order, var v if true and [true][0] v max=4 v min=3 v)
item!(bound, var scope[2] for i=1 to [2][0] scope[0]+=i scope[0])
fn main() {
  assert once(4)==13 && diff(4)==8 && sub()==8 && post()==3
  assert index()==5 && neg()== -5 && group()==5 && predicate()==5
  assert decrement()== -4 && order()==3 && bound()==3
}
"""
    path, exe = temp / "updates.swt", temp / "updates"
    path.write_text(source)
    formatted = run(compiler, "fmt", path, "--stdout", "--width", "40")
    assert formatted.returncode == 0, formatted
    for text in (source, formatted.stdout):
        path.write_text(text)
        expanded = run(compiler, "expand", path)
        assert expanded.returncode == 0, (expanded, text)
        for variant in (text, expanded.stdout):
            path.write_text(variant)
            for mode in ("--release", "--no-opt"):
                p = run(compiler, "build", path, mode, "--human", "--no-cache", "-o", exe)
                assert p.returncode == 0, (p, variant)
                result = run(exe)
                assert result.returncode == 0, (result, variant)


def test_expanded_bindings(compiler, temp):
    # A parameter or zero local in a template must not capture an argument
    # from the caller, even when a real identifier looks like a generated one.
    source = r'''module expand_bindings
use std.io (println)
const x: Int = 100
const x__m1: Int = 6
const s: Int = 77
struct Cell { x: Int }
fn echo(v: String) -> String { v }
macro param_fn(name, v) { $name x = x + $v }
macro normal(name, v) { fn $name(x: Int) -> Int { x + $v } }
macro zero(name, v) { $name() = var s $v }
macro outer(name, v) { zero!($name, $v) }
macro format(name, v) { $name x -> String = c:=Cell(x: $v) "{{x}} {x}\t{c.x} {x+c.x} {echo(\"{x}\")}" }
macro literal(name, v) { $name x -> String = _n:=x $v }
param_fn!(suffix, x__m1)
param_fn!(short, x)
normal!(long, x)
zero!(local, s)
zero!(grouped, 1 + 2)
outer!(nested, s + 3)
format!(show, x)
literal!(raw, r"{x}")
literal!(caller, "{x}")
fn main() io {
  println("{suffix(2)} {short(x: 2)} {long(2)} {local()} {grouped()} {nested()}")
  println(show(2))
  println(raw(2))
  println(caller(2))
}
'''
    path, exe = temp / "bindings.swt", temp / "bindings"
    path.write_text(source)
    expansion = run(compiler, "expand", path)
    assert expansion.returncode == 0, expansion
    expanded = temp / "bindings_expanded.swt"
    expanded.write_text(expansion.stdout)
    for src in (path, expanded):
        for mode in ("--release", "--no-opt"):
            p = run(compiler, "build", src, mode, "--human", "--no-cache", "-o", exe)
            assert p.returncode == 0, (p, src.read_text())
            result = run(exe)
            assert result.returncode == 0, result
            assert result.stdout == "8 102 102 77 3 80\n{x} 2\t100 102 2\n{x}\n100\n", (result, src.read_text())

    def hashes():
        p = run(compiler, "query", "hash", path, "short")
        assert p.returncode == 0, p
        entry, = json.loads(p.stdout)["hashes"]
        return entry["interface_hash"], entry["body_hash"]

    # The public interface keeps the declared name even though the executable
    # expansion must distinguish the argument x from the local parameter x.
    interface, body = hashes()
    path.write_text(source.replace("x + $v", "x + x"))
    new_interface, new_body = hashes()
    assert interface == new_interface and body != new_body


def test_trailing_comment(compiler, temp):
    source = """module trailing_comment
f x = x+1 /* trailing
comment */;
g(inout x) -> Unit = x++ /* trailing
comment */;
h x = if x>0 {x} else {0}; /* trailing
comment */
k(c: Bool, inout x) -> Unit = if c x++ /* trailing
comment */;
fn main() {
  var x
  g(inout x)
  k(true, inout x)
  assert x == 2 && f(x) == 3 && h(-1) == 0
}
"""
    path, exe = temp / "trailing.swt", temp / "trailing"
    for newline in ("\n", "\r\n"):
        path.write_bytes(source.replace("\n", newline).encode())
        p = run(compiler, "build", path, "--human", "--no-cache", "-o", exe)
        assert p.returncode == 0 and run(exe).returncode == 0, p
    expect_reject(compiler, temp, "intervening", "module m\nf x = var y /* a\nb */; y+x\n", "E0200")


def test_macro_arguments(compiler, temp):
    # Item lookahead must see the declaration's `=`, not `=` in an argument.
    # In expressions the two existing call spellings still select the macro.
    source = """module macro_arguments
macro inc(x) { $x + 1 }
macro dec(x) { $x - 1 }
inc(x) = x + 2
macro define(n, v) { $n(x) -> Int = x - $v }
define!(dec, 2,)
macro set(s) { value() = 7 }
set(x = 7)
macro add(a, b) { $a + $b }
macro twice(stmt) { $stmt; $stmt }
fn pair(x: Int, y: Int) -> Int { x * 10 + y }
fn main() {
  let f: fn(Int) -> Int = inc
  let g: fn(Int) -> Int = dec
  assert f(3) == 5 && inc(3) == 4 && inc!(3) == 4
  assert g(4) == 2 && dec(4) == 3 && dec!(4) == 3
  var x = 0
  twice!(x += 1,)
  assert add!(pair(1, 2,), 3,) == 15 && add(x, 5,) == value()
}
"""
    path, exe = temp / "macro_arguments.swt", temp / "macro_arguments"
    path.write_text(source)
    p = run(compiler, "build", path, "--no-cache", "--human", "-o", exe)
    assert p.returncode == 0, p.stderr
    assert run(exe).returncode == 0

    # Check empty arguments even when a template ignores the missing value.
    for i, args in enumerate(("1", "1,", ",2", "1,,", "1,,2", "1,2,3", "1,2,3,")):
        text = f"module m\nmacro pick(a, b) {{ 1 }}\nfn main() {{ assert pick!({args}) == 1 }}\n"
        expect_reject(compiler, temp, f"missing_or_extra{i}", text, "E0605")
    expect_reject(compiler, temp, "empty_comma", "module m\nmacro noop() {}\nnoop!(,)\n", "E0605")
    # The argument list used to be silently truncated at 64 entries.
    names = ", ".join(f"x{i}" for i in range(65))
    values = ", ".join(str(i) for i in range(65))
    path.write_text(f"module m\nmacro last({names}) {{ $x64 }}\nfn main() {{ assert last!({values},) == 64 }}\n")
    check_ok(compiler, path)
    expect_reject(compiler, temp, "extra65", path.read_text().replace(", x64)", ")").replace("$x64", "$x63"), "E0605")


def test_formatter(compiler, temp):
    path = temp / "fmt_reg.swt"
    path.write_text(FORMAT_SOURCE)
    p = run(compiler, "query", "format", path)
    assert p.returncode == 0, p.stderr
    formatted = p.stdout
    assert ": =" not in formatted and ":=" in formatted, formatted
    for needle in ('"a := b + c"', 'r"a := b"', "// note := keep", "/*mid*/",
                   "// tail", "0x10u8", "2u64", "!false", "-1"):
        assert needle in formatted, (needle, formatted)
    path1 = temp / "fmt_reg.1.swt"
    path1.write_text(formatted)
    p2 = run(compiler, "query", "format", path1)
    assert p2.returncode == 0 and p2.stdout == formatted, p2.stderr
    check_ok(compiler, path1)

    original = path.read_text()
    p3 = run(compiler, "fmt", path, "--check")
    assert p3.returncode > 0, (p3.stdout, p3.stderr)
    assert path.read_text() == original
    p4 = run(compiler, "fmt", path1, "--check")
    assert p4.returncode == 0, (p4.stdout, p4.stderr)

    path.write_text("""module fmt_edges
mix x = v:=x v*=2+=x%=7 x+=v v+x
f(x: Int) -> Int = x + 1; // tail
g(c: Bool, inout x) -> Unit = if c {x++} ; x++
h(x: [U8; 4]) -> [U8; 4] = _a := [1u8; 4] x; /* tail */
""")
    p = run(compiler, "fmt", "--stdout", path)
    assert p.returncode == 0, p
    assert "mix x = v:=x v*=2 +=x %=7 x+=v v+x\n" in p.stdout, p
    assert "f(x: Int) -> Int = x+1 // tail\n" in p.stdout, p
    assert "g(c: Bool, inout x) -> Unit = if c {x++}; x++\n" in p.stdout, p
    assert "h(x: [U8;4]) -> [U8;4] = _a:=[1u8;4] x /* tail */\n" in p.stdout, p
    path1.write_text(p.stdout)
    assert run(compiler, "fmt", path1, "--check").returncode == 0
    check_ok(compiler, path1)

    path.write_text("""module attrs
pub @inline(always) f(a, b) = a + b + a + b + a + b + a + b
pub(pkg) @inline(never) g(a, b) = a + b + a + b + a + b + a + b
@attr("label {") h(a, b) = a + b + a + b + a + b + a + b
fn main() { assert f(1, 2) == 12 && g(2, 3) == 20 && h(-1, 1) == 0 }
""")
    fmt = ("fmt", "--stdout", "--width", "40")
    p = run(compiler, *fmt, path)
    assert p.returncode == 0 and p.stdout.count("(a, b) = a+b+a+b+a+b+a+b\n") == 3, p
    path1.write_text(p.stdout)
    again = run(compiler, *fmt, path1)
    assert again.returncode == 0 and again.stdout == p.stdout, again
    out = temp / "fmt_attrs"
    built = run(compiler, "build", path1, "--no-cache", "--human", "-o", out)
    assert built.returncode == 0 and run(out).returncode == 0, built

    # A minus followed by negation can straddle a block comment or a
    # newline in parentheses. Formatting must preserve it as arithmetic.
    source = """module updates
macro when(c, s) { if $c $s }
step(x) = v := x if v>2 v -- else v ++; v
count(n)=x:=0 for i in n for j in i if j==0 x++; x
fn main() {
  v:=3
  v ++ // tail
  when!(true, v--;)
  assert v==3 && step(v)==2
  for i in v if i==0 { v++ } else v--
  assert v==2 && count(4)==3
  v++
  assert v--1==4 && v---1==2 && --v==3
  assert (v - - /* first
  second */ 1) == 4
  assert (v--
    1) == 4
}
"""
    for newline in ("\n", "\r\n"):
        path.write_bytes(source.replace("\n", newline).encode())
        check_ok(compiler, path)
        formatted = run(compiler, "query", "format", path)
        assert formatted.returncode == 0 and "v++" in formatted.stdout and "v--" in formatted.stdout
        path1.write_text(formatted.stdout)
        p = run(compiler, "fmt", path1, "--check")
        assert p.returncode == 0, (p, formatted.stdout)
        out = temp / "fmt_updates"
        p = run(compiler, "build", path1, "--no-cache", "-o", out)
        assert p.returncode == 0, (p, formatted.stdout)
        assert run(out).returncode == 0, formatted.stdout


def test_fmt_nested_heads(compiler, temp):
    # The reduction in the index, its seed, and the outer loop each own
    # their colon. Only binding pairs get tight commas, never a body swap.
    path = temp / "nested_heads.swt"
    path.write_text('''module nested_heads
use std.rt (to_int)

sum(x) = x
pub @inline(never) max(x,y) = x+y
count(x) = x
lookup n = a:=[7,11,13] a[count i,x=a : x>n && i>0]
seed n = max((sum i=n : i)) j=2 : j
inside n = a:=[7,11,13] sum i=n: a[(sum j=i: j)]
tuples n = max(-20) (a,b)=[(1,n),(2,7)] : a-b
length n = n+to_int(# "abc")+to_int(# #"raw"#)
both n = n>0 and [true,false][0] or [false,true][0] ? 1 : 0
at_index n = and:=[1,2] and[n]
factor n = var max if 2 divides n max  =  8 max
limit n = var min if n in 0..n+1 min = 2 min
context n = scope:=3 dyn:=4 pkg:=7 default:=8 effect:=9 n>3 ? scope : n>2 ? dyn : n>1 ? pkg : n>0 ? default : effect
prefix n = simd:=23 par:=42 n>0 ? simd : par
names n = a:=[3,6,9] sum scope,effect=a : to_int(scope)+effect+n
level n->v=for i=n : if i>0 : for j=i : v+=j>1 ? 2 : 1
nested n = n>0 ? (n>1 ? 3 : 5) : 2
deep n = DEEP_CONDITION
guard(n: Option[Int]) -> Option[Int] = a:=n? b:=a>0 ? a : 1 Option.some(b)
assign(n: Option[Int]) -> Option[Int] = var b a:=n? b=a>0 ? a : 1 Option.some(b)
fn regular(n: Int) -> Int {
  var max
  if 2 divides n max  = 8
  var best = max
  best min= 6
  best + to_int(# "abc")
}

dispatch pick(k,n) -> value {
  var a, b
  var t[4]
  each i = n
  0 t[0]=3 t[1]=4 t[count : i>0]
  1 b=1 for:value,b=b,value+b
  2 b=1 for:if i>0:value,b=b,value+b
  3 b=1 for ..n:value,b=b,value+b
  4 t[1]=5 t[max((count : i>0)) ..2 : i]
  5 b=1 steps cursor while cursor<n:a,b=b,a+b
  _ -1
}

fn main() {
  assert sum(2)==2 && max(1,3)==4 && count(5)==5
  assert lookup(11)==11 && seed(2)==1 && inside(3)==25 && tuples(3)==-2
  assert length(1)==7 && both(1)==1 && both(0)==0 && at_index(1)==2
  assert factor(4)==8 && limit(5)==2 && regular(2)==9
  assert context(4)==3 && context(2)==7 && context(0)==9
  assert prefix(0)==42 && names(1)==24 && level(4)==7
  assert nested(1)==5 && nested(2)==3 && deep(0)==2 && deep(2)==1
  assert guard(Option.some(0)).unwrap_or(7)==1 && guard(Option.none).unwrap_or(7)==7
  assert assign(Option.some(4)).unwrap_or(7)==4 && assign(Option.none).unwrap_or(7)==7
  assert pick(0,2)==4 && pick(1,4)==3 && pick(2,4)==2
  assert pick(3,4)==3 && pick(4,2)==5 && pick(5,4)==4
}
'''.replace("DEEP_CONDITION", "(" * 64 + "n>0 ? 1 : 2" + ")" * 64))
    check_ok(compiler, path)
    fmt = ("fmt", "--stdout", "--width", "40", "--no-cache")
    first = run(compiler, *fmt, path)
    assert first.returncode == 0, first
    for expected in (
            "sum(x) = x", "max(x, y) = x+y", "count(x) = x",
            "a[count i,x=a:x>n&&i>0]", "max((sum i=n:i)) j=2:j",
            "sum i=n:a[(sum j=i:j)]", "max(-20) (a, b)=[(1, n), (2, 7)]:a-b",
            '# "abc"', '# #"raw"#', "and [true, false]", "or [false, true]",
            "and[n]", "divides n max = 8 max", "min = 2 min",
            "n>3?scope:n>2?dyn:n>1?pkg:n>0?default:effect", "n>0?simd:par",
            "sum scope,effect=a:to_int(scope)+effect+n", "for i=n:if i>0:for j=i:v+=j>1?2:1",
            "n>0?(n>1?3:5):2", "(" * 64 + "n>0?1:2" + ")" * 64,
            "a:=n? b:=a>0?a:1", "a:=n? b=a>0?a:1",
            "if 2 divides n max = 8", "best min= 6",
            "t[count:i>0]", "for:value, b=b, value+b", "for:if i>0:value, b=b, value+b",
            "for ..n:value, b=b, value+b", "t[max((count:i>0)) ..2:i]",
            "steps cursor while cursor<n:a, b=b, a+b"):
        assert expected in first.stdout, (expected, first.stdout)
    path.write_text(first.stdout)
    again = run(compiler, *fmt, path)
    assert again.returncode == 0 and again.stdout == first.stdout, again
    for mode in ("--no-opt", "--release"):
        out = temp / "nested_heads"
        built = run(compiler, "build", path, mode, "--forbid-unsafe", "--no-cache", "--human", "-o", out)
        assert built.returncode == 0, (built, first.stdout)
        result = run(out)
        assert result.returncode == 0 and not result.stderr, result


def test_fmt_width_bare_control(compiler, temp):
    # Wrapping anywhere between the header and the last body token is
    # illegal. Ordinary braced headers and argument lists can still wrap.
    path = temp / "width_bare.swt"
    path.write_text("""module width_bare
fn pair(a: Int, b: Int) -> Int { a + b }
macro add_four(first_argument, second_argument, third_argument, fourth_argument) { $first_argument + $second_argument + $third_argument + $fourth_argument }
fn nested(a: Int, b: Int, c: Int, d: Int) -> Int { pair(a, pick!(true, b, c)) + d }
fn longer(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int) -> Int { a + b + c + d + e + f }
macro emit(name, expr) { $name() -> Int = $expr }
emit!(first, pair(111111111111, 222222222222) + 1)
emit(second, pair(333333333333, 444444444444) + 2)
f(c: Bool, inout x: Int) -> Unit = if c x = pair(111111111111, 222222222222) else x = pair(333333333333, 444444444444)
fn ternary(c: Bool) -> Int {
  var min = 0
  min = c ? pair(111111111111, 222222222222) : pair(3, 4)
  min = c ? pair(pair(111111111110, 1), pair(222222222220, 2)) : pair(pair(111111111110, 3), pair(222222222220, 4)) - 333333333330
  min
}
fn choose(c: Bool) -> Int {
  var x = 0
  if c { x = 1 } else x = pair(111111111111, 222222222222)
  if c return pair(333333333333, 444444444444)
  while pair(555555555555, 666666666666) < x x--
  for i in 3 if c x = pair(777777777777, 888888888888) else x = pair(999999999999, 123456789012)
  if pair(111111111111, 222222222222) > x { return x }
  pair(pair(111111111111, 222222222222), 3) + pair(111111111111, 222222222222) + pair(333333333333, 444444444444)
}
fn main() {
  assert add_four(1, 2, 3, 4) == 10 && nested(1, 2, 3, 4) == 7
  assert longer(111111111111, 222222222222, 333333333333, 444444444444, 555555555555, true ? 666666666666 : 777777777777) == 2333333333331
  assert longer(111111111111, 222222222222, 333333333333, 444444444444, 555555555555, pick(true, 666666666666, 777777777777)) == 2333333333331
  assert longer(111111111111, 222222222222, 333333333333, 444444444444, 555555555555, pick!(true, 666666666666, 777777777777)) == 2333333333331
  assert pick!(true, 111111111111, 222222222222) == 111111111111
  assert pick(false, 111111111111, 222222222222) == 222222222222
  assert pick(true, pair(111111111111, 222222222222), pair(333333333333, 444444444444)) == pair(111111111111, 222222222222)
  assert ternary(true) == 333333333333 && ternary(false) == 7
  assert first() == 333333333334 && second() == 777777777779
  assert choose(true) == 777777777777
  assert choose(false) == 1444444444446
}
macro pick(c, a, b) { $c ? $a : $b }
""")
    check_ok(compiler, path)
    original = path.read_text()
    for width in ("40", "120"):
        path.write_text(original)
        fmt = ("fmt", "--stdout", "--width", width, "--no-cache")
        p = run(compiler, *fmt, path)
        assert p.returncode == 0, p
        if width == "40":
            assert "if pair(\n" in p.stdout, p
            assert "fn nested(\n" in p.stdout, p
        assert "macro add_four(\n" in p.stdout, p
        assert p.stdout.count("assert longer(\n") == 3, p
        assert "true ? 666666666666 : 777777777777" in p.stdout, p
        assert "pick(true, 666666666666, 777777777777)" in p.stdout, p
        assert "pick!(true, 666666666666, 777777777777)" in p.stdout, p
        assert "if c return pair(333333333333, 444444444444)" in p.stdout
        assert "min = c ? pair(111111111111, 222222222222) : pair(3, 4)" in p.stdout, p
        assert "pick!(true, 111111111111, 222222222222)" in p.stdout, p
        assert "pick(false, 111111111111, 222222222222)" in p.stdout, p
        path.write_text(p.stdout)
        again = run(compiler, *fmt, path)
        assert again.returncode == 0 and again.stdout == p.stdout, (p, again)
        exe = temp / "width_bare"
        built = run(compiler, "build", path, "--no-cache", "--human", "-o", exe)
        assert built.returncode == 0 and run(exe).returncode == 0, (p.stdout, built)


def test_doc_and_fix(compiler, temp):
    doc_src = """module doc_reg
/// Adds two numbers.
pub add(x, y: Int) -> Int = x + y
/// Scales.
pub scale(x) = x * 2
"""
    path = temp / "doc_reg.swt"
    path.write_text(doc_src)
    outdir = temp / "doc_out"
    p = run(compiler, "doc", path, "--out", outdir)
    assert p.returncode == 0, (p.stdout, p.stderr)
    md = (outdir / "doc_reg.md").read_text()
    assert "pub fn add(x: Int, y: Int) -> Int" in md and "Adds two numbers." in md, md
    assert "pub fn scale(x: Int) -> Int" in md and "Scales." in md, md
    explanation = run(compiler, "explain", "L2214")
    assert explanation.returncode == 0 and "let name = 0" in explanation.stdout, explanation

    fix_src = """module fix_reg
use std.io (println)
fn bump(inout x: Int) -> Unit { x += 1 }
f() -> Unit = println("hi")
g(x) -> Unit = y := x bump(y)
h() -> Unit = let a = 1 a = 2
"""
    path = temp / "fix_reg.swt"
    path.write_text(fix_src)
    p = run(compiler, "fix", path, "--plan", "--json")
    assert p.returncode == 0, (p.stdout, p.stderr)
    plan = json.loads(p.stdout)
    assert {x["code"] for x in plan["plan"]} == {"E1049", "E0660"}, plan
    assert path.read_text() == fix_src
    p = run(compiler, "fix", path, "--apply", "--json")
    assert p.returncode > 0, (p.stdout, p.stderr)
    applied = json.loads(p.stdout)
    assert {x["code"] for x in applied["applied"]} == {"E1049", "E0660"}, applied
    fixed = path.read_text()
    assert 'f() -> Unit = println("hi")' in fixed
    assert "bump(inout y)" in fixed and "var a = 1 a = 2" in fixed, fixed
    _, items = diagnostics(compiler, path)
    assert any(d.get("code") == "E0801" and d["primary"]["start"]["line"] == 4 for d in items), items
    assert not any(d.get("code") in {"E0200", "E1049", "E0660"} for d in items), items

    path.write_text("""module unused
fn f() -> Int {
  var spare
  var /* α */ other = 42
  temp := 3
  var result
  result
}
""")
    p, items = diagnostics(compiler, path, "lint")
    assert p.returncode == 0, p.stderr
    immutable, = [d for d in items if d["code"] == "L2214"]
    assert not immutable["fixes"] and "zero" in immutable["message"], immutable
    unused = [d for d in items if d["code"] == "L2211"]
    assert len(unused) == 3, unused
    data = path.read_bytes()
    for diag in sorted(unused, key=lambda d: d["primary"]["start"]["byte"], reverse=True):
        edit, = diag["fixes"][0]["edits"]
        assert edit["start"] == edit["end"] == diag["primary"]["start"]
        start = edit["start"]["byte"]
        assert edit["start"]["col"] == len(data[:start].decode().splitlines()[-1]) + 1
        data = data[:start] + edit["new_text"].encode() + data[start:]
    assert "var _spare\n  var /* α */ _other = 42\n  _temp := 3" in data.decode()
    path.write_bytes(data)
    check_ok(compiler, path)


def lsp_exchange(compiler, path, text, requests):
    lsp.SWEAT = str(compiler)
    uri = path.resolve().as_uri()
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {"uri": uri, "version": 1, "text": text}}},
    ]
    for i, (_, method, params) in enumerate(requests, 2):
        messages.append({"jsonrpc": "2.0", "id": i, "method": f"textDocument/{method}",
                         "params": {"textDocument": {"uri": uri}, **params}})
    proc, responses = lsp.lsp_run(messages)
    assert proc.returncode == 0, proc.stderr
    assert [m["params"]["diagnostics"] for m in responses
            if m.get("method") == "textDocument/publishDiagnostics"] == [[]], responses
    results = {m["id"]: m["result"] for m in responses if "id" in m}
    return {name: results[i] for i, (name, _, _) in enumerate(requests, 2)}


def test_editor(compiler, temp):
    chain_path = temp / "update_chain.swt"
    chain = "module editor\nfn f(n: Int) -> Int {\n  var h = n\n  h *= 3 += h %= 9\n  h\n}\n"
    chain_path.write_text(chain)
    pos = {"position": {"line": 3, "character": 2}}
    results = lsp_exchange(compiler, chain_path, chain, [
        ("rename", "rename", {**pos, "newName": "acc"}),
        ("uses", "references", {**pos, "context": {"includeDeclaration": True}})])
    for uses in (results["rename"]["changes"][chain_path.as_uri()], results["uses"]):
        # The implicit read and explicit store share a single source span.
        assert [(x["range"]["start"]["line"], x["range"]["start"]["character"]) for x in uses] == [
            (2, 6), (3, 2), (3, 12), (4, 2)], uses
    path = temp / "lsp_reg.swt"
    path.write_text(LSP_SOURCE)
    requests = [
        ("hover", "hover", {"position": {"line": 2, "character": 5}}),
        ("definition", "definition", {"position": {"line": 7, "character": 11}}),
        ("references", "references", {"position": {"line": 2, "character": 5},
                                      "context": {"includeDeclaration": True}}),
        ("rename_fn", "rename", {"position": {"line": 2, "character": 5}, "newName": "plus"}),
        ("rename_local", "rename", {"position": {"line": 2, "character": 28}, "newName": "tmp"}),
        ("rename_zero", "rename", {"position": {"line": 11, "character": 14}, "newName": "sum"}),
        ("inlayHint", "inlayHint", {"range": {"start": {"line": 0, "character": 0},
                                               "end": {"line": 12, "character": 0}}}),
        ("signatureHelp", "signatureHelp", {"position": {"line": 7, "character": 17}}),
        ("tokens", "semanticTokens/full", {}),
    ]
    res = lsp_exchange(compiler, path, LSP_SOURCE, requests)
    uri = path.resolve().as_uri()
    hover = res["hover"]["contents"]["value"]
    assert "add(x: Int, y: Int) -> Int" in hover and "Adds and doubles." in hover, hover
    definition = res["definition"]["range"]
    assert definition == {"start": {"line": 2, "character": 4},
                          "end": {"line": 2, "character": 7}}, definition
    refs = {(r["range"]["start"]["line"], r["range"]["start"]["character"],
             r["range"]["end"]["character"]) for r in res["references"]}
    assert refs == {(2, 4, 7), (7, 10, 13)}, refs
    fn_edits = res["rename_fn"]["changes"][uri]
    assert [(e["range"]["start"]["line"], e["range"]["start"]["character"], e["newText"])
            for e in fn_edits] == [(2, 4, "plus"), (7, 10, "plus")], fn_edits
    local_edits = res["rename_local"]["changes"][uri]
    assert [(e["range"]["start"]["line"], e["range"]["start"]["character"], e["newText"])
            for e in local_edits] == [(2, 28, "tmp"), (2, 39, "tmp")], local_edits
    zero_edits = res["rename_zero"]["changes"][uri]
    assert [(e["range"]["start"]["character"], e["range"]["end"]["character"], e["newText"])
            for e in zero_edits] == [(13, 18, "sum"), (30, 35, "sum"), (40, 45, "sum")], zero_edits
    hints = {(h["position"]["line"], h["position"]["character"], h["label"])
             for h in res["inlayHint"]}
    assert (2, 29, ": Int") in hints and (4, 39, ": Int") in hints, hints
    sig = res["signatureHelp"]["signatures"][0]
    assert sig["label"] == "fn add(x: Int, y: Int) -> Int"
    assert sig["activeParameter"] == 1, sig
    tokens = res["tokens"]["data"]
    assert tokens and len(tokens) % 5 == 0, tokens


def test_macro_param_names(compiler, temp):
    # Keep a real suffix, while hiding only the gensym introduced by expansion.
    source = """module macro_names
macro make_total(name) { $name(n) = var v for i in n v+=i; v+1 }
macro make_typed(name) { fn $name(k__m7: Int) -> Int { k__m7 + 1 } }
make_total!(total)
make_typed!(typed)
fn main() { assert total(4) == typed(6) }
"""
    path = temp / "macro_names.swt"
    path.write_text(source)
    doc = temp / "macro_doc"
    p = run(compiler, "doc", path, "--out", doc, "--document-private-items")
    assert p.returncode == 0, p
    inspect = run(compiler, "inspect", path, "--json")
    assert inspect.returncode == 0, inspect
    for text in ((doc / "macro_names.md").read_text(), inspect.stdout):
        assert "fn total(n: Int) -> Int" in text and "fn typed(k__m7: Int) -> Int" in text, text
    line = source.splitlines()[-1]
    res = lsp_exchange(compiler, path, source, [
        ("hover", "hover", {"position": {"line": 5, "character": line.index("total")}}),
        ("sig", "signatureHelp", {"position": {"line": 5, "character": line.index("4")}}),
    ])
    assert "fn total(n: Int) -> Int" in res["hover"]["contents"]["value"], res
    sig = res["sig"]["signatures"][0]
    assert sig["label"] == "fn total(n: Int) -> Int" and sig["parameters"][0]["label"] == "n: Int", sig


def test_fmt_forward_macro(compiler, temp):
    # Splitting a call in the true arm moves the colon onto another
    # logical line. The same restriction applies after macro expansion.
    source = """module forward
fn add(a: Int, b: Int) -> Int { a + b }
fn add_many(a: Int, b: Int, c: Int, d: Int) -> Int { a + b + c + choose!(true, d, 0) }
fn select_number(c: Bool) -> Int {
  let result = c ? add(111111111111, 222222222222) : add(3, 4)
  result
}
fn main() {
  let a = choose!(true, add(111111111111, 222222222222), add(3, 4))
  let b = choose(false, add(111111111111, 222222222222), add(3, 4))
  let c = choose(true, add(add(111111111110, 1), add(222222222220, 2)), add(add(111111111110, 3), add(222222222220, 4)))
  let d = plus(
    add(add(111111111110, 1), add(222222222220, 2)),
    0
  )
  let e = add_many(111111111111, 222222222222, true ? add(333333333333, 444444444444) : 5, choose(true, 555555555555, 666666666666))
  assert a == select_number(true) && b == select_number(false)
  assert a == 333333333333 && b == 7 && c == a && d == c
  assert e == 1666666666665
}
macro choose(condition, yes, no) { $condition ? $yes : $no }
macro plus(x, y) { ($x) + ($y) }
"""
    path = temp / "forward.swt"
    for width in ("40", "120"):
        path.write_text(source)
        check_ok(compiler, path)
        fmt = ("fmt", "--stdout", "--no-cache", "--width", width, path)
        first = run(compiler, *fmt)
        assert first.returncode == 0, first
        assert "c ? add(111111111111, 222222222222) : add(3, 4)" in first.stdout, first
        assert "let a = choose!(true, add(" in first.stdout, first
        assert "let b = choose(false, add(" in first.stdout, first
        assert first.stdout.count("add(add(111111111110, 1), add(222222222220, 2))") == 2, first
        assert "let e = add_many(\n" in first.stdout, first
        assert "true ? add(333333333333, 444444444444) : 5," in first.stdout, first
        assert "choose(true, 555555555555, 666666666666)" in first.stdout, first
        if width == "40":
            assert "fn add_many(\n" in first.stdout and "macro choose(\n" in first.stdout, first
        path.write_text(first.stdout)
        again = run(compiler, *fmt)
        assert again.returncode == 0 and again.stdout == first.stdout, (first, again)
        built = run(compiler, "run", path, "--no-cache", "--human")
        assert built.returncode == 0, (first, built)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="build/sweat-stage2")
    compiler = Path(ap.parse_args().compiler).resolve()
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        test_functional(compiler, temp)
        test_numeric_predicate(compiler, temp)
        test_named_result_growth(compiler, temp)
        test_rejections(compiler, temp)
        test_update_traps(compiler, temp)
        test_macro_substituted_tail(compiler, temp)
        test_expanded_updates(compiler, temp)
        test_expanded_bindings(compiler, temp)
        test_trailing_comment(compiler, temp)
        test_macro_arguments(compiler, temp)
        test_formatter(compiler, temp)
        test_fmt_nested_heads(compiler, temp)
        test_fmt_width_bare_control(compiler, temp)
        test_doc_and_fix(compiler, temp)
        test_editor(compiler, temp)
        test_macro_param_names(compiler, temp)
        test_fmt_forward_macro(compiler, temp)
    print("Short functions, bindings, count loops, bare bodies and checked updates passed")


if __name__ == "__main__":
    main()
