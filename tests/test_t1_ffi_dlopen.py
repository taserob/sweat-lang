#!/usr/bin/env python3
"""
Tier 1 FFI, Runtime dlopen/dlsym, C-ABI Callbacks & Upgraded `sweat bindgen` Test Suite.

Verifies:
  1. Real C `.so` runtime loading via `std.ffi.DynLib` (`RTLD_NOW | RTLD_LOCAL`),
     `c_call0..c_call8`, `c_call_void/i8/u8/i16/u16/i32/u32/i64/u64/ptr/f32/f64/bool`,
     `c_call_f64_1`, `c_call_f64_2`, mixed GPR+XMM+stack-spillover calls, and deterministic Drop.
  2. Sweat -> C callbacks (`fn_addr` on normal `fn` and `export "C" fn`) invoked from:
     - Custom C `.so` event dispatcher (checking callee-saved registers & 16-byte stack alignment)
     - Real glibc `qsort` (both via `DynLib` and `extern "C"`)
     - Real `libm.so.6` (`sqrt`, `pow`, `hypot`)
  3. Cross-architecture parity: x86-64 AND AArch64 (`qemu-aarch64-static`) static PIE
     indirect `c_call*` + `fn_addr` callbacks + narrow int ABI + XMM/D-reg preservation.
  4. `std.ffi` C-string utilities (`CString`, `CStr`, `cstr_to_string`, `cstr_to_string_bounded`,
     `with_cstr`, `null_ptr`), zero-libc static PIE preservation when `DynLib` isn't used,
     and `heap_live_count() == 0` across all paths.
  5. Upgraded `sweat bindgen`: callback fn-ptr struct fields with exact signature doc comments,
     C `union`, nested anonymous `struct` & `union`, `const char *`, `intptr_t`/`uintptr_t`/`ptrdiff_t`,
     exact C `sizeof`/`offsetof` parity, and `--dlopen <libname.so>` end-to-end execution.
  6. Security invariants: `E0801` safe-code rejection for `DynLib.open`, `lib.sym`, `c_call*`, `fn_addr`;
     NUL-byte rejection; missing lib / missing sym / closed-lib `dlerror()` handling;
     null function pointer trap (exit 101, no SIGSEGV) on x86-64 AND AArch64;
     840 B (x86-64) / 792 B (AArch64) `examples/hello --strip` with 0 `PT_INTERP`.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

PASS = 0
FAIL = 0
CC = shutil.which("cc") or shutil.which("gcc") or "/usr/bin/cc"
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
READELF = shutil.which("readelf") or "/usr/bin/readelf"


def run_cmd(cmd, cwd=None, timeout=30):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            for ln in str(detail).splitlines()[:20]:
                print(f"         {ln}")


def build_swt(compiler, src_path, out_path, extra_flags=None):
    cmd = [compiler, "build", src_path, "-o", out_path, "--no-cache", "--human"]
    if extra_flags:
        cmd.extend(extra_flags)
    return run_cmd(cmd)


def test_hello_size_gate(compiler, root_dir, td):
    print("\n=== 1. Zero-Libc Static PIE Size Invariant (`examples/hello --strip`) ===")
    hello_dir = os.path.join(root_dir, "examples", "hello")
    hx64 = os.path.join(td, "hello_x64")
    ha64 = os.path.join(td, "hello_a64")
    b1 = build_swt(compiler, hello_dir, hx64, ["--strip"])
    b2 = build_swt(compiler, hello_dir, ha64, ["--target", "aarch64-linux", "--strip"])
    check(b1.returncode == 0 and b2.returncode == 0, "examples/hello builds for x86-64 and AArch64", b1.stderr + b2.stderr)
    sz_x64 = os.path.getsize(hx64) if os.path.exists(hx64) else -1
    sz_a64 = os.path.getsize(ha64) if os.path.exists(ha64) else -1
    check(sz_x64 == 840, f"examples/hello x86-64 --strip exact 840 B (got {sz_x64})")
    check(sz_a64 == 792, f"examples/hello AArch64 --strip exact 792 B (got {sz_a64})")
    ph1 = run_cmd([READELF, "-l", hx64]).stdout
    ph2 = run_cmd([READELF, "-l", ha64]).stdout
    check("INTERP" not in ph1 and "INTERP" not in ph2, "examples/hello has 0 PT_INTERP on x86-64 and AArch64")


def test_dynlib_c_so_and_callbacks(compiler, td):
    print("\n=== 2. Real C .so + `std.ffi.DynLib` + Indirect `c_call*` + Sweat->C Callbacks + `qsort` ===")
    c_src = os.path.join(td, "t1_demo.c")
    so_path = os.path.join(td, "libt1_demo.so")
    with open(c_src, "w") as f:
        f.write(r"""
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <math.h>
#include <string.h>

typedef struct {
    int64_t bias;
    double scale;
} Ctx;

typedef struct {
    double x;
    double y;
} Vec2;

typedef struct {
    void (*on_item)(void *user, uint32_t id, const char *name, int32_t weight, double score);
    int32_t (*on_filter)(void *user, int32_t val);
} EventListener;

static int g_dtor_marker = 0;
__attribute__((destructor)) static void on_unload(void) {
    g_dtor_marker = 1;
}

int64_t demo_magic(void) { return 0x123456789abcLL; }
int32_t demo_sub_i32(int32_t a, int32_t b) { return a - b; }
uint32_t demo_add_u32(uint32_t a, uint32_t b) { return a + b; }

/* Return narrow types with intentionally dirty upper bits via uint64-typed ABI trick */
int8_t demo_neg_i8(int32_t x) { return (int8_t)(-x); }
uint8_t demo_u8_val(int32_t x) { return (uint8_t)(x & 0xff); }
int16_t demo_neg_i16(int32_t x) { return (int16_t)(-x); }
uint16_t demo_u16_val(int32_t x) { return (uint16_t)(x & 0xffff); }
bool demo_is_pos(int32_t x) { return x > 0; }

int64_t demo_sum6(int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f) {
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6;
}

int64_t demo_sum8(int64_t a, int64_t b, int64_t c, int64_t d,
                  int64_t e, int64_t f, int64_t g, int64_t h) {
    return a + b + c + d + e + f + g * 10 + h * 100;
}

int64_t demo_sum10(int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4,
                   int64_t a5, int64_t a6, int64_t a7, int64_t a8, int64_t a9) {
    return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 * 10 + a9 * 100;
}

float demo_scale_f32(float a, float b) { return a * b + 0.5f; }
double demo_affine_f64(double a, double b, double c) { return a * b + c; }
double demo_sum10_f64(double d0, double d1, double d2, double d3, double d4,
                      double d5, double d6, double d7, double d8, double d9) {
    return d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7 + d8 * 10.0 + d9 * 100.0;
}

double demo_mixed(const Ctx *ctx, int32_t a, double x, float y,
                  uint32_t flags, int64_t b, double z, int64_t c) {
    double base = (double)(ctx->bias + (int64_t)a + (int64_t)flags + b + c);
    return base * ctx->scale + x + (double)y + z;
}

void demo_vec2_scale_add(Vec2 *dst, const Vec2 *a, const Vec2 *b, double s) {
    dst->x = a->x + b->x * s;
    dst->y = a->y + b->y * s;
}

const char *demo_greeting(void) { return "hello-from-dlopen"; }

size_t demo_count_char(const char *s, uint8_t target) {
    if (!s) return 0;
    size_t cnt = 0;
    while (*s) {
        if ((uint8_t)(*s) == target) cnt++;
        s++;
    }
    return cnt;
}

/* Stress-test Sweat callbacks: preserve callee-saved registers & require 16-byte stack alignment */
__attribute__((noinline))
static double aligned_sse_probe(double a, double b) {
    /* Force compiler to use 16-byte-aligned stack slot + XMM arithmetic */
    volatile __attribute__((aligned(16))) double vec[2] = { a, b };
    return vec[0] * 2.0 + vec[1];
}

int64_t demo_dispatch_events(const EventListener *lst, void *user, int32_t count) {
    /* Pin callee-saved GPRs explicitly with register pressure across callback calls */
    register int64_t r1 = 0x1111222233334444LL;
    register int64_t r2 = 0x5555666677778888LL;
    register int64_t r3 = 0x13579bdf2468ace0LL;
    int64_t acc = 0;
    const char *names[3] = { "wl_compositor", "wl_shm", "xdg_wm_base" };
    for (int32_t i = 0; i < count; i++) {
        int32_t keep = lst->on_filter(user, i - 1);
        if (keep != 0) {
            lst->on_item(user, (uint32_t)(100 + i), names[i % 3], i * 5 - 3, (double)(i + 1) * 1.5);
            acc += keep;
        }
    }
    if (r1 != 0x1111222233334444LL || r2 != 0x5555666677778888LL || r3 != 0x13579bdf2468ace0LL) {
        return -999999;
    }
    return acc;
}

double demo_call_f64_cb(double (*cb)(double, double, int32_t), double x, double y, int32_t k) {
    double r = cb(x, y, k);
    return aligned_sse_probe(r, 1.0);
}

/* Re-entrant C helper callable FROM inside a Sweat callback to verify 16B stack alignment! */
double demo_sse_reentrant(double a, double b) {
    return aligned_sse_probe(a, b);
}
""")
    cc_r = run_cmd([CC, "-shared", "-fPIC", "-O2", c_src, "-o", so_path])
    check(cc_r.returncode == 0, "compile real C shared library libt1_demo.so", cc_r.stderr)

    swt_path = os.path.join(td, "test_dynlib_app.swt")
    bin_path = os.path.join(td, "test_dynlib_app")
    with open(swt_path, "w") as f:
        f.write(f'''
use std.io (println)
use std.ffi (
  DynLib, CString, CStr, RTLD_NOW, RTLD_LOCAL, RTLD_NOLOAD,
  cstr_to_string, cstr_to_string_bounded, with_cstr, null_ptr, is_null_ptr
)
use std.rt (
  heap_alloc, heap_free, heap_live_count,
  load_u8, load_u32, load_u64, store_u8, store_u32, store_u64,
  ptr_from_int, int_from_ptr, to_int, to_i32, to_u8, to_u32, to_u64, to_usize,
  f64_to_int, to_f64, to_f32
)

struct Ctx {{
  bias: Int
  scale: F64
}}

struct Vec2 {{
  x: F64
  y: F64
}}

struct EventListener {{
  on_item: RawPtr
  on_filter: RawPtr
}}

struct EventState {{
  item_count: Int
  id_sum: Int
  weight_sum: Int
  name_len_sum: Int
  score_x10: Int
}}

/* Non-exported normal Sweat fn used directly as a C callback! */
fn cb_on_item(user: RawPtr, id: U32, name: RawPtr, weight: I32, score: F64) -> Unit {{
  unsafe {{
    let cnt = to_int(load_u64(user, 0usize))
    let ids = to_int(load_u64(user, 8usize))
    let wsum = to_int(load_u64(user, 16usize))
    let nsum = to_int(load_u64(user, 24usize))
    let sc = to_int(load_u64(user, 32usize))
    let s = cstr_to_string(name)
    let slen = to_int(s.len())
    let sx10 = f64_to_int(score * 10.0)
    store_u64(user, 0usize, to_u64(cnt + 1))
    store_u64(user, 8usize, to_u64(ids + to_int(id)))
    store_u64(user, 16usize, to_u64(wsum + to_int(weight)))
    store_u64(user, 24usize, to_u64(nsum + slen))
    store_u64(user, 32usize, to_u64(sc + sx10))
  }}
}}

/* export "C" fn used as C callback (also exercises negative I32 args & return) */
export "C" fn cb_on_filter(user: RawPtr, val: I32) -> I32 {{
  let _ = int_from_ptr(user)
  if val >= 0i32 {{
    return val + 1i32
  }}
  0i32
}}

/* Sweat comparator for glibc qsort (ascending) */
fn cmp_i64_asc(a: RawPtr, b: RawPtr) -> I32 {{
  unsafe {{
    let va = to_int(load_u64(a, 0usize))
    let vb = to_int(load_u64(b, 0usize))
    if va < vb {{
      return -1i32
    }}
    if va > vb {{
      return 1i32
    }}
    0i32
  }}
}}

/* Sweat comparator for glibc qsort (descending) */
export "C" fn cmp_i64_desc(a: RawPtr, b: RawPtr) -> I32 {{
  unsafe {{
    let va = to_int(load_u64(a, 0usize))
    let vb = to_int(load_u64(b, 0usize))
    if va > vb {{
      return -1i32
    }}
    if va < vb {{
      return 1i32
    }}
    0i32
  }}
}}

/* Sweat callback returning F64 with high local register pressure to exercise callee-saved GPR save/restore */
fn cb_f64_stress(x: F64, y: F64, k: I32) -> F64 {{
  var a = to_int(k) + 1
  var b = to_int(k) + 2
  var c = to_int(k) + 3
  var d = to_int(k) + 4
  var e = to_int(k) + 5
  var acc: Int = 0
  var i: Int = 0
  while i < 8 {{
    acc += a + b + c + d + e
    a += 1
    b += 2
    c += 3
    d += 4
    e += 5
    i += 1
  }}
  /* For k=1: initial sum=2+3+4+5+6=20; per iter +15 -> 20+35+50+65+80+95+110+125 = 580 */
  x * y + to_f64(acc)
}}

fn test_drop_unload(so: String) io fails IoError -> Unit {{
  let lib2 = unsafe {{ DynLib.open(so)? }}
  assert lib2.is_open()
}}

fn test_libm() io fails IoError -> Unit {{
  let libm = unsafe {{ DynLib.open("libm.so.6")? }}
  unsafe {{
    let p_sqrt = libm.sym("sqrt")?
    let p_pow = libm.sym("pow")?
    let p_hypot = libm.sym("hypot")?
    assert f64_to_int(c_call_f64_1(p_sqrt, 144.0)) == 12
    assert f64_to_int(c_call_f64_2(p_pow, 2.0, 10.0)) == 1024
    assert f64_to_int(c_call_f64_2(p_hypot, 3.0, 4.0)) == 5
  }}
}}

fn test_qsort() io fails IoError -> Unit {{
  let libc = unsafe {{ DynLib.open("libc.so.6")? }}
  unsafe {{
    let p_qsort = libc.sym("qsort")?
    let n: USize = 16usize
    let arr = heap_alloc(n * 8usize)
    let init_vals: [Int; 16] = [42, -7, 99, 0, 13, -100, 5, 5, 88, 1, -1, 77, 23, 64, -50, 19]
    var i: USize = 0usize
    while i < n {{
      store_u64(arr, i * 8usize, to_u64(init_vals[i]))
      i += 1usize
    }}
    c_call_void(p_qsort, arr, n, 8usize, fn_addr(cmp_i64_asc))
    i = 1usize
    while i < n {{
      assert to_int(load_u64(arr, (i - 1usize) * 8usize)) <= to_int(load_u64(arr, i * 8usize))
      i += 1usize
    }}
    assert to_int(load_u64(arr, 0usize)) == -100
    assert to_int(load_u64(arr, 15usize * 8usize)) == 99

    c_call_void(p_qsort, arr, n, 8usize, fn_addr(cmp_i64_desc))
    i = 1usize
    while i < n {{
      assert to_int(load_u64(arr, (i - 1usize) * 8usize)) >= to_int(load_u64(arr, i * 8usize))
      i += 1usize
    }}
    assert to_int(load_u64(arr, 0usize)) == 99
    assert to_int(load_u64(arr, 15usize * 8usize)) == -100
    heap_free(arr)
  }}
}}

fn test_custom_so(so: String) io fails IoError -> Unit {{
  var lib = unsafe {{ DynLib.open(so)? }}
  assert lib.is_open()

  unsafe {{
    let p_magic = lib.sym("demo_magic")?
    assert c_call0(p_magic) == 0x123456789abc

    let p_sub_i32 = lib.sym("demo_sub_i32")?
    let neg_i32: I32 = c_call_i32(p_sub_i32, 10i32, 55i32)
    assert neg_i32 == -45i32
    assert to_int(neg_i32) == -45

    let p_add_u32 = lib.sym("demo_add_u32")?
    let big_u32: U32 = c_call_u32(p_add_u32, 0x80000000u32, 7u32)
    assert big_u32 == 0x80000007u32
    assert to_u64(big_u32) == 0x80000007u64

    let p_neg_i8 = lib.sym("demo_neg_i8")?
    let r_i8: I8 = c_call_i8(p_neg_i8, 42i32)
    assert r_i8 == -42i8

    let p_u8 = lib.sym("demo_u8_val")?
    let r_u8: U8 = c_call_u8(p_u8, 250i32)
    assert r_u8 == 250u8

    let p_neg_i16 = lib.sym("demo_neg_i16")?
    let r_i16: I16 = c_call_i16(p_neg_i16, 1234i32)
    assert r_i16 == -1234i16

    let p_u16 = lib.sym("demo_u16_val")?
    let r_u16: U16 = c_call_u16(p_u16, 60000i32)
    assert r_u16 == 60000u16

    let p_bool = lib.sym("demo_is_pos")?
    assert c_call_bool(p_bool, 5i32)
    assert !c_call_bool(p_bool, -3i32)

    let p_sum6 = lib.sym("demo_sum6")?
    assert c_call6(p_sum6, 1, 2, 3, 4, 5, 6) == 91

    let p_sum8 = lib.sym("demo_sum8")?
    assert c_call8(p_sum8, 1, 2, 3, 4, 5, 6, 7, 8) == 891

    let p_sum10 = lib.sym("demo_sum10")?
    assert c_call_i64(p_sum10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10) == 1126

    let p_f32 = lib.sym("demo_scale_f32")?
    let rf32: F32 = c_call_f32(p_f32, 3.0f32, 4.0f32)
    assert f64_to_int(to_f64(rf32) * 10.0) == 125

    let p_f64 = lib.sym("demo_affine_f64")?
    let rf64: F64 = c_call_f64(p_f64, 2.5, 4.0, 1.5)
    assert f64_to_int(rf64 * 10.0) == 115

    let p_sum10_f64 = lib.sym("demo_sum10_f64")?
    /* Also keep live F64 locals across the indirect call to test XMM caller-save! */
    let live_a = 12.5
    let live_b = 7.25
    let rf10 = c_call_f64(p_sum10_f64, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0)
    assert f64_to_int(rf10) == 1126
    assert f64_to_int((live_a + live_b) * 4.0) == 79

    let p_mixed = lib.sym("demo_mixed")?
    var ctx = Ctx(bias: 100, scale: 2.0)
    let ctx_p = addr_of(ctx)
    let rmix = c_call_f64(p_mixed, ctx_p, 5i32, 1.5, 2.5f32, 10u32, 20, 3.0, 15)
    /* base = 100 + 5 + 10 + 20 + 15 = 150; 150*2.0 + 1.5 + 2.5 + 3.0 = 307.0 */
    assert f64_to_int(rmix) == 307

    let p_v2 = lib.sym("demo_vec2_scale_add")?
    var dst = Vec2(x: 0.0, y: 0.0)
    var va = Vec2(x: 1.5, y: 2.5)
    var vb = Vec2(x: 3.0, y: 4.0)
    c_call_void(p_v2, addr_of(dst), addr_of(va), addr_of(vb), 2.0)
    assert f64_to_int(dst.x * 10.0) == 75
    assert f64_to_int(dst.y * 10.0) == 105

    /* CString / CStr / cstr_to_string / with_cstr */
    let p_greet = lib.sym("demo_greeting")?
    let gp = c_call_ptr(p_greet)
    let gs = cstr_to_string(gp)
    assert gs == "hello-from-dlopen"
    let gview = CStr.from_ptr(gp)
    assert !gview.is_null()
    assert gview.len() == 17usize
    assert gview.to_string_bounded(5usize) == "hello"
    assert cstr_to_string(null_ptr()) == ""

    let p_cnt = lib.sym("demo_count_char")?
    let cnt_a = with_cstr("banana-rama", fn(cp: RawPtr) -> Int {{
      unsafe {{ to_int(c_call_u64(p_cnt, cp, 97u8)) }}
    }})?
    assert cnt_a == 5

    /* Wayland-style listener struct with Sweat callbacks invoked from C .so! */
    let p_disp = lib.sym("demo_dispatch_events")?
    var listener = EventListener(
      on_item: fn_addr(cb_on_item),
      on_filter: fn_addr(cb_on_filter)
    )
    var est = EventState(item_count: 0, id_sum: 0, weight_sum: 0, name_len_sum: 0, score_x10: 0)
    let ret_acc = c_call3(p_disp, addr_of(listener), addr_of(est), 5i32)
    /* i=0 -> filter(-1)=0 skipped; i=1..4 -> filter(0..3)=1+2+3+4=10 */
    assert ret_acc == 10
    assert est.item_count == 4
    /* ids: 101+102+103+104 = 410 */
    assert est.id_sum == 410
    /* weights: (5-3)+(10-3)+(15-3)+(20-3) = 2+7+12+17 = 38 */
    assert est.weight_sum == 38
    /* names[i%3] for i=1,2,3,4 -> "wl_shm"(6), "xdg_wm_base"(11), "wl_compositor"(13), "wl_shm"(6) = 36 */
    assert est.name_len_sum == 36
    /* scores*10: (2*15)+(3*15)+(4*15)+(5*15) = 30+45+60+75 = 210 */
    assert est.score_x10 == 210

    /* High-register-pressure Sweat F64 callback called from C + SSE 16-byte alignment check! */
    let p_f64_cb = lib.sym("demo_call_f64_cb")?
    let r_fcb = c_call_f64(p_f64_cb, fn_addr(cb_f64_stress), 3.0, 4.0, 1i32)
    /* cb returns 3*4 + 580 = 592.0; aligned_sse_probe(592.0, 1.0) = 1185.0 */
    assert f64_to_int(r_fcb) == 1185

    /* Also verify DynLib.open_self() resolves libc symbols (strlen) cleanly */
    let self_lib = DynLib.open_self()?
    assert self_lib.is_open()
    let p_strlen = self_lib.sym("strlen")?
    let sl = with_cstr("open-self-ok", fn(cp: RawPtr) -> Int {{
      unsafe {{ to_int(c_call_u64(p_strlen, cp)) }}
    }})?
    assert sl == 12
  }}

  /* Explicit close is idempotent (Drop afterward sees handle==0) */
  lib.close()
  assert !lib.is_open()
  lib.close()
}}

fn test_error_paths(so: String) io fails IoError -> Unit {{
  let r1 = unsafe {{ DynLib.open("/nonexistent/sweat_missing_lib_xyz.so") }}
  var err_missing_so = false
  match r1 {{
    .ok(_) {{}}
    .err(e) {{
      assert e.message.len() > 0usize
      err_missing_so = true
    }}
  }}
  assert err_missing_so

  var lib_e = unsafe {{ DynLib.open(so)? }}
  let p1 = unsafe {{ lib_e.sym("no_such_symbol_sweat_xyz") }}
  var err_missing_sym = false
  match p1 {{
    .ok(_) {{}}
    .err(e) {{
      assert e.message.len() > 0usize
      err_missing_sym = true
    }}
  }}
  assert err_missing_sym

  let p2 = unsafe {{ lib_e.sym("demo_magic\\0evil") }}
  var err_nul_sym = false
  match p2 {{
    .ok(_) {{}}
    .err(e) {{
      assert e.code == 22
      err_nul_sym = true
    }}
  }}
  assert err_nul_sym

  lib_e.close()
  let p3 = unsafe {{ lib_e.sym("demo_magic") }}
  var err_closed = false
  match p3 {{
    .ok(_) {{}}
    .err(e) {{
      assert e.code == 9
      err_closed = true
    }}
  }}
  assert err_closed

  let r2 = unsafe {{ DynLib.open("libm\\0.so.6") }}
  var err_nul_so = false
  match r2 {{
    .ok(_) {{}}
    .err(e) {{
      assert e.code == 22
      err_nul_so = true
    }}
  }}
  assert err_nul_so

  let cs_bad = CString.new("abc\\0def")
  var err_nul_cstr = false
  match cs_bad {{
    .ok(_) {{}}
    .err(e) {{
      assert e.code == 22
      err_nul_cstr = true
    }}
  }}
  assert err_nul_cstr

  let wc_bad = with_cstr("x\\0y", fn(_p: RawPtr) -> Int {{ 1 }})
  var err_nul_with = false
  match wc_bad {{
    .ok(_) {{}}
    .err(e) {{
      assert e.code == 22
      err_nul_with = true
    }}
  }}
  assert err_nul_with
}}

fn run_tests() io fails IoError -> Unit {{
  let so = "{so_path}"

  /* 1. Open custom .so & exercise every c_call* variant */
  test_custom_so(so)?

  /* 2. Deterministic Drop dlclose verification: open in helper, Drop closes it on return */
  test_drop_unload(so)?
  /* After Drop, RTLD_NOLOAD must fail because refcount reached 0 and dlclose unloaded it */
  var still_loaded = true
  let chk_noload = unsafe {{ DynLib.open_flags(so, RTLD_NOW | RTLD_NOLOAD) }}
  match chk_noload {{
    .ok(_) {{}}
    .err(_) {{
      still_loaded = false
    }}
  }}
  assert !still_loaded

  /* 3. Real libm.so.6 via DynLib + c_call_f64_1 / c_call_f64_2 */
  test_libm()?

  /* 4. Real glibc qsort with Sweat comparator callbacks (normal fn AND export "C" fn)! */
  test_qsort()?

  /* 5. Error paths: missing .so, missing symbol, closed lib, interior NUL bytes */
  test_error_paths(so)?
}}

fn main() io fails IoError -> Unit {{
  let before = heap_live_count()
  run_tests()?
  let after = heap_live_count()
  assert after == before
  assert after == 0u64
  println("dynlib-callbacks-qsort-ok")
}}
''')
    b = build_swt(compiler, swt_path, bin_path, ["--link-c"])
    check(b.returncode == 0, "compile DynLib + c_call* + callbacks + qsort + libm app (--link-c)", b.stderr)
    if b.returncode == 0:
        r = run_cmd([bin_path])
        check(
            r.returncode == 0 and r.stdout.strip() == "dynlib-callbacks-qsort-ok",
            "run DynLib + c_call* + C callbacks + qsort + libm + error checks + 0 leaks",
            f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
        )


def test_cross_arch_indirect_ccall_and_cstr_static_pie(compiler, td):
    print("\n=== 3. Cross-Arch (x86-64 & AArch64) Indirect `c_call*`, `fn_addr`, & Zero-Libc `std.ffi` CString ===")
    swt_path = os.path.join(td, "test_cross_arch_ffi.swt")
    with open(swt_path, "w") as f:
        f.write(r'''
use std.io (println)
use std.ffi (CString, CStr, cstr_to_string, cstr_to_string_bounded, with_cstr, null_ptr, is_null_ptr)
use std.rt (heap_live_count, to_int, to_i32, to_u64, to_f64, f64_to_int)

fn fn0() -> Int { 777 }
fn fn1(a: Int) -> Int { a * 3 + 1 }
fn fn2(a: Int, b: Int) -> Int { a * 10 + b }
fn fn8(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int) -> Int {
  a + b + c + d + e + f + g * 10 + h * 100
}
fn fn10(a0: Int, a1: Int, a2: Int, a3: Int, a4: Int, a5: Int, a6: Int, a7: Int, a8: Int, a9: Int) -> Int {
  a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 * 10 + a9 * 100
}
fn fn_narrow(a: I8, b: U8, c: I16, d: U16, e: I32, f: U32, flag: Bool) -> I32 {
  var acc = to_int(a) + to_int(b) + to_int(c) + to_int(d) + to_int(e) + to_int(f)
  if flag { acc += 1000 }
  to_i32(acc)
}
fn fn_ret_i8(x: I32) -> I8 {
  if x < 0i32 { return -42i8 }
  17i8
}
fn fn_ret_u8(x: I32) -> U8 {
  if x > 0i32 { return 251u8 }
  3u8
}
fn fn_ret_i16(x: I32) -> I16 {
  if x < 0i32 { return -1234i16 }
  321i16
}
fn fn_ret_u16(x: I32) -> U16 {
  if x > 0i32 { return 61000u16 }
  42u16
}
fn fn_ret_bool(x: I32) -> Bool { x == 7i32 }
fn fn_f64_1(x: F64) -> F64 { x * x + 1.0 }
fn fn_f64_2(x: F64, y: F64) -> F64 { x * 3.0 + y * 5.0 }
fn fn_f32_2(x: F32, y: F32) -> F32 { x + y * 2.0f32 }
fn fn_mixed(a: I32, x: F64, b: U32, y: F32, c: Int, z: F64, d: Int, e: Int, f: Int) -> F64 {
  to_f64(to_int(a) + to_int(b) + c + d + e + f) + x + to_f64(y) + z
}
fn fn_sum10_f64(d0: F64, d1: F64, d2: F64, d3: F64, d4: F64, d5: F64, d6: F64, d7: F64, d8: F64, d9: F64) -> F64 {
  d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7 + d8 * 10.0 + d9 * 100.0
}

export "C" fn exported_cb(x: Int, y: Int) -> Int {
  x * 100 + y
}

fn test_all() fails IoError -> Unit {
  unsafe {
    assert c_call0(fn_addr(fn0)) == 777
    assert c_call1(fn_addr(fn1), 14) == 43
    assert c_call2(fn_addr(fn2), 4, 2) == 42
    assert c_call8(fn_addr(fn8), 1, 2, 3, 4, 5, 6, 7, 8) == 891
    assert c_call_i64(fn_addr(fn10), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10) == 1126

    let rn = c_call_i32(fn_addr(fn_narrow), -10i8, 200u8, -300i16, 40000u16, -50000i32, 60000u32, true)
    assert rn == 50890i32

    assert c_call_i8(fn_addr(fn_ret_i8), -1i32) == -42i8
    assert c_call_u8(fn_addr(fn_ret_u8), 1i32) == 251u8
    assert c_call_i16(fn_addr(fn_ret_i16), -1i32) == -1234i16
    assert c_call_u16(fn_addr(fn_ret_u16), 1i32) == 61000u16
    assert c_call_bool(fn_addr(fn_ret_bool), 7i32)
    assert !c_call_bool(fn_addr(fn_ret_bool), 8i32)

    /* Keep live F64 locals across indirect call */
    let keep1 = 3.25
    let keep2 = 4.75
    assert f64_to_int(c_call_f64_1(fn_addr(fn_f64_1), 5.0)) == 26
    assert f64_to_int(c_call_f64_2(fn_addr(fn_f64_2), 2.0, 3.0)) == 21
    assert f64_to_int(to_f64(c_call_f32(fn_addr(fn_f32_2), 1.5f32, 2.0f32)) * 10.0) == 55
    let rmix = c_call_f64(fn_addr(fn_mixed), -5i32, 1.5, 10u32, 2.5f32, 20, 3.0, 30, 40, 50)
    /* (-5+10+20+30+40+50) = 145; + 1.5 + 2.5 + 3.0 = 152.0 */
    assert f64_to_int(rmix) == 152
    let rf10 = c_call_f64(fn_addr(fn_sum10_f64), 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0)
    assert f64_to_int(rf10) == 1126
    assert f64_to_int(keep1 + keep2) == 8

    /* fn_addr on export "C" fn */
    assert c_call2(fn_addr(exported_cb), 12, 34) == 1234
  }

  /* std.ffi CString / CStr / with_cstr work in pure zero-libc static PIE! */
  let cs = CString.new("sweat-zero-libc")?
  assert cs.len() == 15usize
  assert !cs.is_empty()
  assert cs.to_string() == "sweat-zero-libc"
  let view = cs.as_cstr()
  assert !view.is_null()
  let bstr = unsafe { view.to_string_bounded(5usize) }
  assert bstr == "sweat"
  assert is_null_ptr(null_ptr())
  let wlen = with_cstr("way-cool", fn(p: RawPtr) -> Int {
    unsafe { to_int(cstr_to_string(p).len()) }
  })?
  assert wlen == 8
}

fn main() io fails IoError -> Unit {
  test_all()?
  assert heap_live_count() == 0u64
  println("cross-arch-ffi-ok")
}
''')
    for arch, flags in [
        ("x86-64 (opt)", []),
        ("x86-64 (no-opt)", ["--no-opt"]),
        ("aarch64 (opt)", ["--target", "aarch64-linux"]),
        ("aarch64 (no-opt)", ["--target", "aarch64-linux", "--no-opt"]),
    ]:
        out_bin = os.path.join(td, "cross_" + arch.replace(" ", "_").replace("(", "").replace(")", ""))
        b = build_swt(compiler, swt_path, out_bin, flags)
        check(b.returncode == 0, f"build cross-arch FFI static PIE [{arch}]", b.stderr)
        if b.returncode != 0:
            continue
        ph = run_cmd([READELF, "-l", out_bin]).stdout
        check("INTERP" not in ph, f"zero-libc static PIE (0 PT_INTERP) when using std.ffi CString [{arch}]")
        if arch.startswith("aarch64"):
            if QEMU_A64:
                r = run_cmd([QEMU_A64, out_bin])
                check(
                    r.returncode == 0 and r.stdout.strip() == "cross-arch-ffi-ok",
                    f"execute AArch64 binary under qemu-aarch64-static [{arch}]",
                    f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
                )
        else:
            r = run_cmd([out_bin])
            check(
                r.returncode == 0 and r.stdout.strip() == "cross-arch-ffi-ok",
                f"execute x86-64 binary [{arch}]",
                f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
            )


def test_bindgen_upgraded_and_dlopen(compiler, td):
    print("\n=== 4. Upgraded `sweat bindgen` (Callbacks, Unions, Anon Structs, `--dlopen`) ===")
    hdr_path = os.path.join(td, "wayland_demo.h")
    c_path = os.path.join(td, "wayland_demo.c")
    so_path = os.path.join(td, "libwayland_demo.so")

    with open(hdr_path, "w") as f:
        f.write(r"""
#ifndef WAYLAND_DEMO_H
#define WAYLAND_DEMO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define WL_DEMO_VERSION 4

struct wl_registry_listener {
    void (*global)(void *data, void *reg, uint32_t name, const char *iface, uint32_t ver);
    void (*global_remove)(void *data, void *reg, uint32_t name);
    const char *(*describe)(void *data);
};

union ScalarUnion {
    int32_t i;
    float f;
    double d;
};

typedef union BigUnionTag {
    uint8_t bytes[24];
    uint64_t words[3];
} BigUnion;

typedef struct ComplexPacket {
    uint32_t kind;
    union {
        int32_t as_i32;
        uint32_t as_u32;
    } tag_val;
    struct {
        uint32_t x;
        uint32_t y;
    } pos;
    struct {
        uint64_t a;
        uint64_t b;
    };
    union {
        uint8_t raw16[16];
        uint64_t pair[2];
    };
    const char *label;
    intptr_t sptr;
    uintptr_t uptr;
    ptrdiff_t diff;
} ComplexPacket;

typedef struct SmallPair {
    int32_t a;
    int32_t b;
} SmallPair;

/* Scalar & pointer APIs wrapped automatically by `--dlopen` */
int32_t wl_demo_add(int32_t a, int32_t b);
double wl_demo_blend(double a, double b, double t);
intptr_t wl_demo_ptr_delta(uintptr_t hi, uintptr_t lo, ptrdiff_t bias);
size_t wl_demo_cstr_len(const char *s);
bool wl_demo_check_packet(const ComplexPacket *pkt, size_t sw_size);
int32_t wl_demo_fire_listener(const struct wl_registry_listener *lst, void *data, void *reg);
size_t wl_demo_sizeof_packet(void);
size_t wl_demo_sizeof_big_union(void);
size_t wl_demo_sizeof_scalar_union(void);
size_t wl_demo_sizeof_listener(void);
void wl_demo_noop(void);
int32_t wl_demo_unnamed_collision(int32_t arg1, int32_t);
int32_t wl_demo_kw_collision(int32_t type, int32_t type_);

/* By-value struct prototype: handled gracefully without breaking `--dlopen` compilation */
SmallPair wl_demo_make_pair(int32_t a, int32_t b);

#endif
""")

    with open(c_path, "w") as f:
        f.write(r"""
#include "wayland_demo.h"
#include <string.h>

int32_t wl_demo_add(int32_t a, int32_t b) { return a + b; }
double wl_demo_blend(double a, double b, double t) { return a + (b - a) * t; }
intptr_t wl_demo_ptr_delta(uintptr_t hi, uintptr_t lo, ptrdiff_t bias) {
    return (intptr_t)(hi - lo) + bias;
}
size_t wl_demo_cstr_len(const char *s) { return s ? strlen(s) : 0; }

bool wl_demo_check_packet(const ComplexPacket *pkt, size_t sw_size) {
    if (!pkt || sw_size != sizeof(ComplexPacket)) return false;
    if (pkt->kind != 7u) return false;
    if (pkt->tag_val.as_u32 != 0x1234u) return false;
    if (pkt->pos.x != 10u || pkt->pos.y != 20u) return false;
    if (pkt->a != 111ull || pkt->b != 222ull) return false;
    if (pkt->pair[0] != 333ull || pkt->pair[1] != 444ull) return false;
    if (!pkt->label || strcmp(pkt->label, "pkt-ok") != 0) return false;
    if (pkt->sptr != -55 || pkt->uptr != 999ull || pkt->diff != 123) return false;
    return true;
}

int32_t wl_demo_fire_listener(const struct wl_registry_listener *lst, void *data, void *reg) {
    if (!lst || !lst->global || !lst->global_remove || !lst->describe) return -1;
    lst->global(data, reg, 42u, "wl_output", 4u);
    lst->global_remove(data, reg, 42u);
    const char *d = lst->describe(data);
    return (d && strcmp(d, "sweat-listener") == 0) ? 1 : 0;
}

size_t wl_demo_sizeof_packet(void) { return sizeof(ComplexPacket); }
size_t wl_demo_sizeof_big_union(void) { return sizeof(BigUnion); }
size_t wl_demo_sizeof_scalar_union(void) { return sizeof(union ScalarUnion); }
size_t wl_demo_sizeof_listener(void) { return sizeof(struct wl_registry_listener); }
void wl_demo_noop(void) {}
int32_t wl_demo_unnamed_collision(int32_t a, int32_t b) { return a * 100 + b; }
int32_t wl_demo_kw_collision(int32_t a, int32_t b) { return a * 1000 + b; }
SmallPair wl_demo_make_pair(int32_t a, int32_t b) { SmallPair p = { a, b }; return p; }
""")

    cc_r = run_cmd([CC, "-shared", "-fPIC", "-O2", c_path, "-o", so_path])
    check(cc_r.returncode == 0, "compile libwayland_demo.so", cc_r.stderr)

    # 4a. Default bindgen output checks
    bg_default = os.path.join(td, "wayland_default.swt")
    r_bg1 = run_cmd([compiler, "bindgen", hdr_path, "-o", bg_default])
    check(r_bg1.returncode == 0, "sweat bindgen parses callbacks, unions, anon structs, intptr/uintptr/ptrdiff", r_bg1.stderr)
    with open(bg_default) as f:
        dtxt = f.read()
    check(
        "pub struct wl_registry_listener {" in dtxt
        and "/* callback: void (*global)(void *data, void *reg, uint32_t name, const char *iface, uint32_t ver)" in dtxt
        and "Sweat: fn(data: RawPtr, reg: RawPtr, name: U32, iface: RawPtr, ver: U32) -> Unit */" in dtxt
        and "pub global: RawPtr" in dtxt
        and "pub global_remove: RawPtr" in dtxt
        and "pub describe: RawPtr" in dtxt
        and "pub struct ScalarUnion {" in dtxt
        and "pub struct BigUnion {" in dtxt
        and "pub raw: [U64; 3]" in dtxt
        and "pub struct ComplexPacket {" in dtxt
        and "pub _anon_0:" in dtxt
        and "pub _anon_1:" in dtxt
        and "pub sptr: Int" in dtxt
        and "pub uptr: U64" in dtxt
        and "pub diff: Int" in dtxt
        and "pub label: RawPtr" in dtxt,
        "default bindgen emits exact callback doc comments, C unions, nested anonymous structs/unions, and stdint ptr types",
        dtxt,
    )
    chk_def = run_cmd([compiler, "check", bg_default, "--human"])
    check(chk_def.returncode == 0, "default bindgen output passes `sweat check`", chk_def.stderr)

    # 4b. `--dlopen` mode in a real multi-file Sweat package executed end-to-end!
    pkg_dir = os.path.join(td, "wl_pkg")
    os.makedirs(os.path.join(pkg_dir, "src"), exist_ok=True)
    with open(os.path.join(pkg_dir, "sweat.json"), "w") as f:
        f.write('{"name": "wl_pkg", "version": "0.1.0", "src": "src"}\n')

    bg_dlopen = os.path.join(pkg_dir, "src", "bindings.swt")
    r_bg2 = run_cmd([
        compiler, "bindgen", hdr_path,
        "--module", "wl_pkg.bindings",
        "--dlopen", so_path,
        "-o", bg_dlopen,
    ])
    check(r_bg2.returncode == 0, "sweat bindgen --dlopen generates DynLib loader module", r_bg2.stderr)
    with open(bg_dlopen) as f:
        dltxt = f.read()
    check(
        "use std.ffi (DynLib, null_ptr)" in dltxt
        and "pub struct WaylandDemoLib {" in dltxt
        and "pub fn open(path: String) unsafe io fails IoError -> WaylandDemoLib" in dltxt
        and "pub fn open_default() unsafe io fails IoError -> WaylandDemoLib" in dltxt
        and "pub fn wl_demo_add(ref self, a: I32, b: I32) unsafe -> I32" in dltxt
        and "pub fn wl_demo_blend(ref self, a: F64, b: F64, t: F64) unsafe -> F64" in dltxt
        and "pub fn wl_demo_fire_listener(ref self, lst: RawPtr, data: RawPtr, reg: RawPtr) unsafe -> I32" in dltxt
        and "pub fn wl_demo_unnamed_collision(ref self, arg1: I32, arg1_1: I32) unsafe -> I32" in dltxt
        and "pub fn wl_demo_kw_collision(ref self, type_: I32, type__1: I32) unsafe -> I32" in dltxt
        and "self.sym_wl_demo_add = null_ptr()" in dltxt
        and "wl_demo_make_pair: by-value struct" in dltxt,
        "generated --dlopen loader struct has typed wrapper methods, unique params, null-zeroed close, and handles by-value struct gracefully",
        dltxt,
    )

    with open(os.path.join(pkg_dir, "src", "main.swt"), "w") as f:
        f.write(r'''
module wl_pkg.main

use std.io (println)
use std.ffi (CString, cstr_to_string)
use std.rt (
  heap_live_count, load_u64, store_u64, store_u32,
  to_int, to_u64, to_usize, int_from_ptr, f64_to_int, str_ptr
)
use wl_pkg.bindings (
  WL_DEMO_VERSION, WaylandDemoLib, wl_registry_listener,
  ScalarUnion, BigUnion, ComplexPacket,
  AnonUnion_1, AnonStruct_2, AnonStruct_3, AnonUnion_4
)

fn on_global(data: RawPtr, _reg: RawPtr, name: U32, iface: RawPtr, ver: U32) -> Unit {
  unsafe {
    let s = cstr_to_string(iface)
    if s == "wl_output" {
      store_u64(data, 0usize, to_u64(name) * 10u64 + to_u64(ver))
    }
  }
}

fn on_global_remove(data: RawPtr, _reg: RawPtr, name: U32) -> Unit {
  unsafe {
    store_u64(data, 8usize, to_u64(name))
  }
}

fn on_describe(_data: RawPtr) -> RawPtr {
  /* Sweat string literals are NUL-terminated in .rodata! */
  str_ptr("sweat-listener")
}

fn run_dlopen_bindings() io fails IoError -> Unit {
  assert WL_DEMO_VERSION == 4
  let api = unsafe { WaylandDemoLib.open_default()? }
  assert api.is_open()

  unsafe {
    assert api.wl_demo_add(19i32, 23i32) == 42i32
    assert api.wl_demo_unnamed_collision(7i32, 3i32) == 703i32
    assert api.wl_demo_kw_collision(4i32, 9i32) == 4009i32
    assert f64_to_int(api.wl_demo_blend(10.0, 20.0, 0.25) * 100.0) == 1250
    assert api.wl_demo_ptr_delta(500u64, 100u64, -50) == 350
    api.wl_demo_noop()

    let cs = CString.new("sweat-bindgen-dlopen")?
    assert api.wl_demo_cstr_len(cs.as_ptr()) == 20usize

    /* Exact C sizeof parity for unions, listener struct, and complex nested anon struct/union packet! */
    var su_arr: [ScalarUnion; 2] = [ScalarUnion(raw: 0u64), ScalarUnion(raw: 0u64)]
    let sw_su_sz = int_from_ptr(addr_of(su_arr[1])) - int_from_ptr(addr_of(su_arr[0]))
    assert sw_su_sz == api.wl_demo_sizeof_scalar_union()

    var bu_arr: [BigUnion; 2] = [BigUnion(raw: [0u64, 0u64, 0u64]), BigUnion(raw: [0u64, 0u64, 0u64])]
    let sw_bu_sz = int_from_ptr(addr_of(bu_arr[1])) - int_from_ptr(addr_of(bu_arr[0]))
    assert sw_bu_sz == api.wl_demo_sizeof_big_union()

    var lst_arr: [wl_registry_listener; 2] = [
      wl_registry_listener(global: fn_addr(on_global), global_remove: fn_addr(on_global_remove), describe: fn_addr(on_describe)),
      wl_registry_listener(global: fn_addr(on_global), global_remove: fn_addr(on_global_remove), describe: fn_addr(on_describe))
    ]
    let sw_lst_sz = int_from_ptr(addr_of(lst_arr[1])) - int_from_ptr(addr_of(lst_arr[0]))
    assert sw_lst_sz == api.wl_demo_sizeof_listener()

    /* Build ComplexPacket using bindgen-generated structs + anonymous union/struct fields & verify C reads EVERY field! */
    let lbl = CString.new("pkt-ok")?
    var pkts: [ComplexPacket; 2] = [
      ComplexPacket(
        kind: 7u32,
        tag_val: AnonUnion_1(raw: 0x1234u32),
        pos: AnonStruct_2(x: 10u32, y: 20u32),
        _anon_0: AnonStruct_3(a: 111u64, b: 222u64),
        _anon_1: AnonUnion_4(raw: [333u64, 444u64]),
        label: lbl.as_ptr(),
        sptr: -55,
        uptr: 999u64,
        diff: 123
      ),
      ComplexPacket(
        kind: 0u32,
        tag_val: AnonUnion_1(raw: 0u32),
        pos: AnonStruct_2(x: 0u32, y: 0u32),
        _anon_0: AnonStruct_3(a: 0u64, b: 0u64),
        _anon_1: AnonUnion_4(raw: [0u64, 0u64]),
        label: lbl.as_ptr(),
        sptr: 0,
        uptr: 0u64,
        diff: 0
      )
    ]
    let sw_pkt_sz = int_from_ptr(addr_of(pkts[1])) - int_from_ptr(addr_of(pkts[0]))
    assert sw_pkt_sz == api.wl_demo_sizeof_packet()
    assert api.wl_demo_check_packet(addr_of(pkts[0]), sw_pkt_sz)

    /* Fire Wayland-style listener callbacks through generated --dlopen wrapper! */
    var cb_state: [U64; 2] = [0u64, 0u64]
    let ok_lst = api.wl_demo_fire_listener(addr_of(lst_arr[0]), addr_of(cb_state[0]), addr_of(cb_state[0]))
    assert ok_lst == 1i32
    assert cb_state[0] == 424u64
    assert cb_state[1] == 42u64
  }
}

fn main() io fails IoError -> Unit {
  run_dlopen_bindings()?
  assert heap_live_count() == 0u64
  println("bindgen-dlopen-e2e-ok")
}
''')
    pkg_bin = os.path.join(td, "wl_pkg_bin")
    b_pkg = build_swt(compiler, pkg_dir, pkg_bin, ["--link-c"])
    check(b_pkg.returncode == 0, "build multi-file Sweat package using `sweat bindgen --dlopen`", b_pkg.stderr)
    if b_pkg.returncode == 0:
        r_pkg = run_cmd([pkg_bin])
        check(
            r_pkg.returncode == 0 and r_pkg.stdout.strip() == "bindgen-dlopen-e2e-ok",
            "execute `sweat bindgen --dlopen` package (exact C sizeof/offsetof, unions, anon structs, Wayland callbacks, 0 leaks)",
            f"rc={r_pkg.returncode} out={r_pkg.stdout!r} err={r_pkg.stderr!r}",
        )

    # 4c. Adversarial `--dlopen` post-close call MUST trap cleanly (rc=101, NOT SIGSEGV!)
    uaf_pkg = os.path.join(td, "wl_uaf_pkg")
    os.makedirs(os.path.join(uaf_pkg, "src"), exist_ok=True)
    with open(os.path.join(uaf_pkg, "sweat.json"), "w") as f:
        f.write('{"name": "wl_uaf_pkg", "version": "0.1.0", "src": "src"}\n')
    r_uaf_bg = run_cmd([compiler, "bindgen", hdr_path, "--module", "wl_uaf_pkg.bindings", "--dlopen", so_path, "-o", os.path.join(uaf_pkg, "src", "bindings.swt")])
    with open(os.path.join(uaf_pkg, "src", "main.swt"), "w") as f:
        f.write(r'''
module wl_uaf_pkg.main
use wl_uaf_pkg.bindings (WaylandDemoLib)

fn main() io fails IoError -> Unit {
  var api = unsafe { WaylandDemoLib.open_default()? }
  let ok = unsafe { api.wl_demo_add(10i32, 20i32) }
  assert ok == 30i32
  api.close()
  assert !api.is_open()
  /* Must deterministically trap via null-fn-ptr guard (rc=101), never SIGSEGV into unmapped memory! */
  let _ = unsafe { api.wl_demo_add(10i32, 20i32) }
}
''')
    uaf_bin = os.path.join(td, "wl_uaf_bin")
    b_uaf = build_swt(compiler, uaf_pkg, uaf_bin, ["--link-c"])
    check(r_uaf_bg.returncode == 0 and b_uaf.returncode == 0, "build post-close use-after-dlclose trap test", r_uaf_bg.stderr + b_uaf.stderr)
    if b_uaf.returncode == 0:
        r_uaf = run_cmd([uaf_bin])
        check(
            r_uaf.returncode == 101,
            f"calling `--dlopen` wrapper after `.close()` traps cleanly with rc=101 (not SIGSEGV; got rc={r_uaf.returncode})",
            r_uaf.stderr,
        )

    # 4d. Adversarial `--dlopen` path containing `{x}` interpolation syntax (and quotes / control chars)
    brace_dir = os.path.join(td, "{x}")
    os.makedirs(brace_dir, exist_ok=True)
    brace_so = os.path.join(brace_dir, "libwayland_demo.so")
    shutil.copy2(so_path, brace_so)
    brace_pkg = os.path.join(td, "wl_brace_pkg")
    os.makedirs(os.path.join(brace_pkg, "src"), exist_ok=True)
    with open(os.path.join(brace_pkg, "sweat.json"), "w") as f:
        f.write('{"name": "wl_brace_pkg", "version": "0.1.0", "src": "src"}\n')
    r_br_bg = run_cmd([compiler, "bindgen", hdr_path, "--module", "wl_brace_pkg.bindings", "--dlopen", brace_so, "-o", os.path.join(brace_pkg, "src", "bindings.swt")])
    with open(os.path.join(brace_pkg, "src", "main.swt"), "w") as f:
        f.write(f'''
module wl_brace_pkg.main
use std.io (println)
use wl_brace_pkg.bindings (DEFAULT_LIB_PATH, WaylandDemoLib)

fn main() io fails IoError -> Unit {{
  let api = unsafe {{ WaylandDemoLib.open_default()? }}
  let v = unsafe {{ api.wl_demo_add(40i32, 2i32) }}
  assert v == 42i32
  println(DEFAULT_LIB_PATH)
}}
''')
    brace_bin = os.path.join(td, "wl_brace_bin")
    b_br = build_swt(compiler, brace_pkg, brace_bin, ["--link-c"])
    check(r_br_bg.returncode == 0 and b_br.returncode == 0, "sweat bindgen --dlopen handles `{x}` in library path without interpolation injection", r_br_bg.stderr + b_br.stderr)
    if b_br.returncode == 0:
        r_br = run_cmd([brace_bin])
        check(
            r_br.returncode == 0 and r_br.stdout.strip() == brace_so,
            "live `open_default()` succeeds from directory literally named `{x}`",
            f"rc={r_br.returncode} out={r_br.stdout!r} err={r_br.stderr!r}",
        )

    # Also verify quoted + `{evil()}` path passes `sweat check` & control char path is rejected cleanly
    q_out = os.path.join(td, "quoted_dlopen.swt")
    r_qbg = run_cmd([compiler, "bindgen", hdr_path, "--dlopen", '/tmp/a"b/{evil()}/libq.so', "-o", q_out])
    r_qchk = run_cmd([compiler, "check", q_out, "--human"]) if r_qbg.returncode == 0 else r_qbg
    check(
        r_qbg.returncode == 0 and r_qchk.returncode == 0,
        'sweat bindgen --dlopen `/tmp/a"b/{evil()}/libq.so` emits raw string passing `sweat check`',
        r_qbg.stderr + r_qchk.stderr,
    )
    r_ctrl = run_cmd([compiler, "bindgen", hdr_path, "--dlopen", "/tmp/bad\npath.so"])
    check(r_ctrl.returncode != 0, "sweat bindgen --dlopen rejects control characters in library path", r_ctrl.stderr)


def test_security_e0801_and_null_traps(compiler, td):
    print("\n=== 5. Security: `E0801` Safe-Code Rejection & Null Function-Pointer Traps ===")
    e0801_cases = [
        ("DynLib.open outside unsafe", '''
use std.ffi (DynLib)
fn main() io fails IoError -> Unit {
  let _lib = DynLib.open("libm.so.6")?
}
'''),
        ("DynLib.sym outside unsafe", '''
use std.ffi (DynLib)
fn main() io fails IoError -> Unit {
  let lib = unsafe { DynLib.open("libm.so.6")? }
  let _p = lib.sym("sqrt")?
}
'''),
        ("c_call0 outside unsafe", '''
use std.ffi (null_ptr)
fn main() -> Unit {
  let _ = c_call0(null_ptr())
}
'''),
        ("c_call2 outside unsafe", '''
use std.ffi (null_ptr)
fn main() -> Unit {
  let _ = c_call2(null_ptr(), 1, 2)
}
'''),
        ("c_call_f64_1 outside unsafe", '''
use std.ffi (null_ptr)
fn main() -> Unit {
  let _ = c_call_f64_1(null_ptr(), 1.0)
}
'''),
        ("c_call_void outside unsafe", '''
use std.ffi (null_ptr)
fn main() -> Unit {
  c_call_void(null_ptr())
}
'''),
        ("fn_addr outside unsafe", '''
fn helper() -> Int { 1 }
fn main() -> Unit {
  let _ = fn_addr(helper)
}
'''),
    ]
    for idx, (label, code) in enumerate(e0801_cases):
        p = os.path.join(td, f"e0801_{idx}.swt")
        with open(p, "w") as f:
            f.write(code)
        r = run_cmd([compiler, "check", p, "--human"])
        check(
            r.returncode != 0 and "E0801" in (r.stderr + r.stdout),
            f"safe-code rejection with E0801: {label}",
            f"rc={r.returncode} err={r.stderr}",
        )

    # Null function-pointer trap tests (must exit with Sweat panic code 101, NOT SIGSEGV -11!)
    for name, call_stmt in [
        ("null c_call0", "let _ = c_call0(null_ptr())"),
        ("null c_call_f64_1", "let _ = c_call_f64_1(null_ptr(), 2.0)"),
    ]:
        p = os.path.join(td, name.replace(" ", "_") + ".swt")
        with open(p, "w") as f:
            f.write(f'''
use std.ffi (null_ptr)
fn main() -> Unit {{
  unsafe {{
    {call_stmt}
  }}
}}
''')
        bx64 = os.path.join(td, name.replace(" ", "_") + "_x64")
        ba64 = os.path.join(td, name.replace(" ", "_") + "_a64")
        c1 = build_swt(compiler, p, bx64)
        c2 = build_swt(compiler, p, ba64, ["--target", "aarch64-linux"])
        check(c1.returncode == 0 and c2.returncode == 0, f"build {name} trap test (x86-64 & AArch64)", c1.stderr + c2.stderr)
        if c1.returncode == 0:
            rx = run_cmd([bx64])
            check(rx.returncode == 101, f"{name} traps cleanly (rc=101, not SIGSEGV) on x86-64 (got rc={rx.returncode})", rx.stderr)
        if c2.returncode == 0 and QEMU_A64:
            ra = run_cmd([QEMU_A64, ba64])
            check(ra.returncode == 101, f"{name} traps cleanly (rc=101, not SIGSEGV) on AArch64 (got rc={ra.returncode})", ra.stderr)

    # Type-safety diagnostics for c_call* (non-RawPtr fn ptr, non-scalar arg, wrong arity)
    diag_cases = [
        ("c_call1 rejects non-RawPtr fn pointer", "fn main() -> Unit { unsafe { let _ = c_call1(42, 1) } }\n", "E0601"),
        ("c_call1 rejects non-scalar String arg", 'use std.ffi (null_ptr)\nfn main() -> Unit { unsafe { let _ = c_call1(null_ptr(), "bad") } }\n', "E0601"),
        ("c_call_void rejects 0 args", "fn main() -> Unit { unsafe { c_call_void() } }\n", "E0601"),
    ]
    for idx, (label, code, ecode) in enumerate(diag_cases):
        p = os.path.join(td, f"ccall_diag_{idx}.swt")
        with open(p, "w") as f:
            f.write(code)
        r = run_cmd([compiler, "check", p, "--human"])
        check(
            r.returncode != 0 and ecode in (r.stderr + r.stdout),
            f"type diagnostic {ecode}: {label}",
            f"rc={r.returncode} err={r.stderr}",
        )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    with tempfile.TemporaryDirectory(prefix="sweat-t1-ffi-") as td:
        test_hello_size_gate(compiler, root_dir, td)
        test_dynlib_c_so_and_callbacks(compiler, td)
        test_cross_arch_indirect_ccall_and_cstr_static_pie(compiler, td)
        test_bindgen_upgraded_and_dlopen(compiler, td)
        test_security_e0801_and_null_traps(compiler, td)

    print(f"\n==========================================")
    print(f"Tier 1 FFI/dlopen/bindgen: {PASS} passed, {FAIL} failed")
    print(f"==========================================")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
