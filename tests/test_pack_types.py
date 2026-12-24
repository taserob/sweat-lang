"""Phase 1 pack types (...Ts), template-element splices, inference, drop order, and adversarial diagnostics."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from sweat_cases import Cases

ROOT = Path(__file__).resolve().parents[1]


def check_json_diag(compiler: Path, tmp: Path, name: str, source: str, code: str) -> dict:
    path = tmp / f"{name}.swt"
    path.write_text(source, encoding="utf-8")
    res = subprocess.run(
        [str(compiler), "check", str(path), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 1, f"{name}: expected exit 1, got {res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}"
    lines = [ln for ln in (res.stdout + "\n" + res.stderr).splitlines() if ln.strip().startswith("{")]
    diags = [json.loads(ln) for ln in lines]
    matches = [d for d in diags if d.get("code") == code]
    assert matches, f"{name}: expected {code}, got {diags}"
    return matches[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        cases = Cases(compiler, directory)

        # 1. 0, 1, 2, 5, 8, 12-element packs (breaking the 4-param cliff!)
        cases.run(cases.source("pack_arities", """
struct Pack[...Ts] {
  pub items: (...Ts)
}

fn id_pack[...Ts](x: (...Ts)) -> (...Ts) {
  x
}

fn head_and_rest[A, ...Ts](x: (A, ...Ts)) -> (A, (...Ts)) {
  x
}

fn main() {
  let p0 = Pack.[](items: ())
  let _ = p0

  let p1 = Pack.[Int](items: (42,))
  assert p1.items.0 == 42

  let p2 = Pack.[Int, Bool](items: (7, true))
  assert p2.items.0 == 7 && p2.items.1

  let p5 = Pack.[Int, I32, U16, Bool, Char](items: (1, 2i32, 3u16, true, 'z'))
  assert p5.items.0 == 1 && p5.items.1 == 2i32 && p5.items.2 == 3u16 && p5.items.3 && p5.items.4 == 'z'

  let p8 = Pack.[Int, Int, Int, Int, Int, Int, Int, Int](items: (1, 2, 3, 4, 5, 6, 7, 8))
  assert p8.items.0 + p8.items.7 == 9

  let p12 = Pack.[Int, Int, Int, Int, Int, Int, Int, Int, Int, Int, Int, Int](items: (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12))
  assert p12.items.0 + p12.items.5 + p12.items.11 == 19

  let r5 = id_pack((10, 20, 30, 40, 50))
  assert r5.0 == 10 && r5.4 == 50

  let r12 = id_pack((1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12))
  assert r12.11 == 12
  let r0 = id_pack(())
  let _ = r0
}
"""))

        # 2. ECS shape with template-element splice (Column[Ts]...) and 0/1/5 components
        cases.run(cases.source("pack_ecs", """
trait Component {
  fn tag(ref self) -> Int
}

struct Column[T] {
  pub len: Int
  pub sample: T
}

struct Query[...Ts: Component] {
  pub cols: (Column[Ts]...)
}

struct Pos { x: Int }
struct Vel { dx: Int }
struct Hp { val: Int }
struct Armor { def: Int }
struct Team { id: Int }

impl Component for Pos { fn tag(ref self) -> Int { 1 } }
impl Component for Vel { fn tag(ref self) -> Int { 2 } }
impl Component for Hp { fn tag(ref self) -> Int { 3 } }
impl Component for Armor { fn tag(ref self) -> Int { 4 } }
impl Component for Team { fn tag(ref self) -> Int { 5 } }

fn query_tags_5(q: Query[Pos, Vel, Hp, Armor, Team]) -> Int {
  q.cols.0.sample.tag() + q.cols.1.sample.tag() + q.cols.2.sample.tag() + q.cols.3.sample.tag() + q.cols.4.sample.tag()
}

fn forward_query[A: Component, ...Ts: Component](q: Query[A, ...Ts]) -> Query[A, ...Ts] {
  q
}

fn main() {
  let q0 = Query.[](cols: ())
  let _ = q0

  let q1 = Query.[Pos](cols: (Column.[Pos](len: 10, sample: Pos(x: 3)),))
  assert q1.cols.0.len == 10 && q1.cols.0.sample.x == 3

  let q5 = Query.[Pos, Vel, Hp, Armor, Team](cols: (
    Column.[Pos](len: 1, sample: Pos(x: 1)),
    Column.[Vel](len: 2, sample: Vel(dx: 2)),
    Column.[Hp](len: 3, sample: Hp(val: 100)),
    Column.[Armor](len: 4, sample: Armor(def: 5)),
    Column.[Team](len: 5, sample: Team(id: 9)),
  ))
  assert query_tags_5(q5) == 15
  let q5b = forward_query(q5)
  assert q5b.cols.0.len == 1 && q5b.cols.4.sample.id == 9
}
"""))

        # 3. Tuple splice, generic-arg splice, fn-type splice, and template splice in args/fn
        cases.run(cases.source("pack_splices", """
struct Pair[A, B] {
  pub first: A
  pub second: B
}

fn make_prefixed[...Ts](x: (Int, ...Ts)) -> (Int, ...Ts) {
  x
}

fn wrap_pair[...Ts](p: Pair[Int, ...Ts]) -> Pair[Int, ...Ts] {
  p
}

fn apply_cb[...Ts](f: fn(Int, ...Ts) -> Int, base: Int, args: (...Ts)) -> Int {
  0
}

fn take_cb[...Ts](f: fn(Int, ...Ts) -> Int) -> fn(Int, ...Ts) -> Int {
  f
}

struct ListCols[...Ts] {
  pub cols: (List[Ts]...)
}

fn cb3(a: Int, b: Bool, c: Int) -> Int {
  if b { a + c } else { a - c }
}

fn main() {
  let t = make_prefixed((10, 20, true, 30i32))
  assert t.0 == 10 && t.1 == 20 && t.2 && t.3 == 30i32

  let t1 = make_prefixed((99,))
  assert t1.0 == 99

  let p = wrap_pair(Pair.[Int, Bool](first: 7, second: true))
  assert p.first == 7 && p.second

  let f = take_cb(cb3)
  assert f(10, true, 5) == 15
  assert f(10, false, 5) == 5

  let lc = ListCols.[Int, Bool, Int](cols: (List.from([1, 2]), List.from([true]), List.from([9])))
  assert lc.cols.0.len == 2 && lc.cols.1.len == 1 && lc.cols.2.len == 1
  let _ = apply_cb.[Bool, Int](cb3, 1, (true, 2))
}
"""))

        # 4. Type inference from tuple, struct, template tuple, and fn arguments
        cases.run(cases.source("pack_infer", """
struct Wrap[...Ts] {
  pub val: (...Ts)
}

struct Col[T] {
  pub v: T
}

struct Multi[...Ts] {
  pub cols: (Col[Ts]...)
}

fn unbox_wrap[...Ts](w: Wrap[...Ts]) -> (...Ts) {
  w.val
}

fn tail_after_first[A, ...Ts](x: (A, ...Ts)) -> (...Ts) {
  (x.1, x.2, x.3)
}

fn infer_cols[...Ts](c: (Col[Ts]...)) -> (...Ts) {
  (c.0.v, c.1.v, c.2.v, c.3.v, c.4.v)
}

fn main() {
  let w = Wrap.[Int, Bool, I32, U8, Char](val: (1, true, 3i32, 4u8, 'a'))
  let u = unbox_wrap(w)
  assert u.0 == 1 && u.1 && u.2 == 3i32 && u.3 == 4u8 && u.4 == 'a'

  let m = Multi(cols: (
    Col.[Int](v: 1),
    Col.[Int](v: 2),
    Col.[Int](v: 3),
    Col.[Int](v: 4),
    Col.[Int](v: 5),
  ))
  assert m.cols.0.v + m.cols.4.v == 6

  let vals = infer_cols((
    Col.[Int](v: 10),
    Col.[Bool](v: true),
    Col.[Int](v: 20),
    Col.[Int](v: 30),
    Col.[Int](v: 40),
  ))
  assert vals.0 + vals.2 + vals.3 + vals.4 == 100 && vals.1
}
"""))

        # 5. Reverse-order deterministic Drop for resource packs
        cases.run(cases.source("pack_drop_order", """
var drop_order: Int = 0

resource struct R1 { pub id: Int }
resource struct R2 { pub id: Int }
resource struct R3 { pub id: Int }
resource struct R4 { pub id: Int }
resource struct R5 { pub id: Int }

impl Drop for R1 { fn drop(inout self) { drop_order = drop_order * 10 + self.id } }
impl Drop for R2 { fn drop(inout self) { drop_order = drop_order * 10 + self.id } }
impl Drop for R3 { fn drop(inout self) { drop_order = drop_order * 10 + self.id } }
impl Drop for R4 { fn drop(inout self) { drop_order = drop_order * 10 + self.id } }
impl Drop for R5 { fn drop(inout self) { drop_order = drop_order * 10 + self.id } }

struct Bundle[...Ts] {
  pub items: (...Ts)
}

fn drop_bundle() {
  let b = Bundle.[R1, R2, R3, R4, R5](items: (
    R1(id: 1),
    R2(id: 2),
    R3(id: 3),
    R4(id: 4),
    R5(id: 5),
  ))
  let _ = b.items.0.id
}

fn main() {
  drop_order = 0
  drop_bundle()
  assert drop_order == 54321
}
"""))

        # 6. Non-regression for `..`, `..=`, and `..base` struct update
        cases.run(cases.source("range_and_update_nonreg", """
struct Point {
  pub x: Int
  pub y: Int
}

fn main() {
  var sum = 0
  for i in 1..4 { sum += i }
  assert sum == 6
  var sum2 = 0
  let n = 4
  for j in 0..=n { sum2 += j }
  assert sum2 == 10
  let p = Point(x: 1, y: 2)
  let q = Point(..p, y: 9)
  assert q.x == 1 && q.y == 9
}
"""))

        # 7. Exact 32-element pack succeeds
        t32 = ", ".join(["Int"] * 32)
        v32 = ", ".join(str(i) for i in range(32))
        cases.run(cases.source("pack_len_32", f"""
struct Pack[...Ts] {{
  pub items: (...Ts)
}}
fn main() {{
  let p = Pack.[{t32}](items: ({v32}))
  assert p.items.0 == 0 && p.items.31 == 31
}}
"""))

        # 8. Adversarial diagnostics
        # 8a. Element 3 of 5 fails inline pack trait bound
        d_inline = check_json_diag(compiler, tmp, "bound_inline_elem3", """
trait Component {}
struct A {}
struct B {}
struct Bad {}
struct D {}
struct E {}
impl Component for A {}
impl Component for B {}
impl Component for D {}
impl Component for E {}
struct Query[...Ts: Component] {
  pub items: (...Ts)
}
fn main() {
  let q = Query.[A, B, Bad, D, E](items: (A(), B(), Bad(), D(), E()))
  let _ = q
}
""", "E0610")
        assert "tuple element 3 (`Bad`) of pack `Ts` does not satisfy trait bound `Component`" in d_inline["message"], d_inline
        assert any("pack `Ts` has length 5" in n["message"] for n in d_inline.get("notes", [])), d_inline

        # 8b. Element 3 of 5 fails `where ...Ts: Component` bound
        d_where = check_json_diag(compiler, tmp, "bound_where_elem3", """
trait Component {}
struct A {}
struct B {}
struct Bad {}
struct D {}
struct E {}
impl Component for A {}
impl Component for B {}
impl Component for D {}
impl Component for E {}
struct Query[...Ts] where ...Ts: Component {
  pub items: (...Ts)
}
fn main() {
  let q = Query.[A, B, Bad, D, E](items: (A(), B(), Bad(), D(), E()))
  let _ = q
}
""", "E0610")
        assert "tuple element 3 (`Bad`) of pack `Ts` does not satisfy trait bound `Component`" in d_where["message"], d_where
        assert any("pack `Ts` has length 5" in n["message"] for n in d_where.get("notes", [])), d_where

        # 8c. Length cap: 33 elements rejected naming cap 32 (explicit & inferred)
        t33 = ", ".join(["Int"] * 33)
        v33 = ", ".join(str(i) for i in range(33))
        d_cap_exp = check_json_diag(compiler, tmp, "pack_cap_33_exp", f"""
struct Pack[...Ts] {{
  pub items: (...Ts)
}}
fn main() {{
  let p = Pack.[{t33}](items: ({v33}))
  let _ = p
}}
""", "E0601")
        assert "32" in d_cap_exp["message"], d_cap_exp

        d_cap_inf = check_json_diag(compiler, tmp, "pack_cap_33_inf", f"""
fn take[...Ts](x: (...Ts)) {{}}
fn main() {{
  take(({v33}))
}}
""", "E0601")
        assert "32" in d_cap_inf["message"], d_cap_inf

        # 8d. E0630 pack hint when unconstrained
        d_e0630_fn = check_json_diag(compiler, tmp, "pack_e0630_fn", """
fn empty_pack[...Ts]() -> Int { 0 }
fn main() {
  let _ = empty_pack()
}
""", "E0630")
        assert ".[T1, T2]" in d_e0630_fn["message"], d_e0630_fn

        d_e0630_ctor = check_json_diag(compiler, tmp, "pack_e0630_ctor", """
struct BoxP[...Ts] {
  pub items: (...Ts)
}
fn main() {
  let _ = BoxP()
}
""", "E0630")
        assert ".[T1, T2]" in d_e0630_ctor["message"], d_e0630_ctor

        # 8e. Forbidden forms
        forbidden = [
            ("effect_pack", "fn f[effect ...E]() {}\n", "E0601"),
            ("pack_effect", "fn f[...effect E]() {}\n", "E0601"),
            ("mid_list_pack", "struct Bad[...Ts, A] { x: A }\n", "E0601"),
            ("two_packs", "struct Bad[...As, ...Bs] { x: Int }\n", "E0601"),
            ("trait_impl_pack_tuple", "trait T {}\nimpl[...Ts] T for (...Ts) {}\n", "E0601"),
            ("trait_impl_pack_struct", "trait T {}\nstruct Q[...Ts] { x: (...Ts) }\nimpl[...Ts] T for Q[...Ts] {}\n", "E0601"),
            ("type_alias_pack", "type Bad[...Ts] = (...Ts)\nfn main() { let _ = 0 }\n", "E0601"),
            ("dyn_trait_pack", "trait T {}\nfn f[...Ts](x: dyn T[...Ts]) {}\n", "E0601"),
            ("dyn_fn_pack", "fn f[...Ts](x: dyn fn(...Ts) -> Int) {}\n", "E0601"),
            ("bare_pack_field", "struct Bad[...Ts] { x: Ts }\nfn main() { let _ = Bad.[Int](x: 1) }\n", "E0601"),
            ("bare_splice_param", "fn bad[...Ts](x: ...Ts) {}\nfn main() { bad.[Int](1) }\n", "E0601"),
            ("template_no_pack", "struct Bad[...Ts] { x: (List[Int]...) }\nfn main() { let _ = Bad.[Int](x: (List.empty.[Int](),)) }\n", "E0601"),
            ("splice_non_pack", "fn bad[T](x: (...T)) {}\nfn main() { bad.[Int]((1,)) }\n", "E0601"),
            ("double_ellipsis", "fn bad[...Ts](x: (...Ts...)) {}\n", "E0601"),
            ("where_ellipsis_non_pack", "trait C {}\nfn bad[T](x: T) where ...T: C {}\nfn main() { bad.[Int](1) }\n", "E0601"),
            ("comptime_fn_pack", "comptime fn Bad(...Ts: type) -> type { Int }\n", "E0601"),
        ]
        for name, src, code in forbidden:
            check_json_diag(compiler, tmp, name, src, code)

        # 9. sweat fmt round-trip check
        fmt_src = (
            "module fmt_pack\n\n"
            "trait Component {}\n\n"
            "struct Column[T] {\n  pub val: T\n}\n\n"
            "struct Query[...Ts: Component] where ...Ts: Component {\n  pub cols: (Column[Ts]...)\n  pub extra: (Int, ...Ts)\n}\n\n"
            "fn take[...Ts](f: fn(Int, ...Ts) -> Int) -> Int {\n  0\n}\n"
        )
        fmt_path = tmp / "fmt_pack.swt"
        fmt_path.write_text(fmt_src, encoding="utf-8")
        fmt_res = subprocess.run([str(compiler), "fmt", str(fmt_path), "--check"], capture_output=True, text=True, timeout=30)
        assert fmt_res.returncode == 0, f"fmt --check failed:\n{fmt_res.stdout}\n{fmt_res.stderr}"

        print("All Phase 1 pack type tests passed")


if __name__ == "__main__":
    main()
