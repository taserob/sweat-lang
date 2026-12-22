#!/usr/bin/env python3
"""x86-64 System V AMD64 classification for aggregates at C boundaries.

Exported/extern functions taking or returning aggregates of <= 16 bytes
pass one eightbyte per register of its class: SSE eightbytes (all-F32/F64
leaves, incl. nested structs/arrays and mixed F32/F64) in successive XMM
registers, INTEGER eightbytes in successive GPRs. Split aggregates
(SSE,INTEGER) and (INTEGER,SSE) therefore use one XMM and one GPR (SSE
returns in xmm0 in both orders; INTEGER returns in rax/rdi in argument
order), and the whole aggregate spills to the stack when either class
has too few registers left. Integer-only aggregates use the GPR pair under
the same whole-aggregate spill rule, packed layouts with naturally aligned
leaves classify normally, packed layouts with an unaligned leaf use the
SysV MEMORY class (stack arguments, sret returns) at C boundaries while
remaining on the unified convention internally, and aggregates aligned up
to 16 bytes classify in registers with type-aligned stack slots when they
spill. Verified by disassembly, by linking the exported object with real C
callers (gcc/clang), and by calling real C callees back from Sweat.

Run with a Sweat compiler:
  python3 test_x64_hfa_abi.py --compiler /abs/path/to/sweat
"""
import argparse
import platform
import re
import shutil
import tempfile
from pathlib import Path

from test_native_layout import ROOT, build, execute, run, write_source

FIXTURES = ROOT / "tests" / "fixtures"
OBJDUMP = shutil.which("llvm-objdump") or shutil.which("objdump") or "/usr/bin/objdump"
LINUX_FLAGS = ["--target", "x86_64-linux", "--emit-obj", "--no-cache"]

C_CALLER = r"""
#include <stdio.h>
struct D2 { double x, y; };
struct F2 { float x, y; };
struct F4 { float a, b, c, d; };
struct F3 { float a, b, c; };
struct DF { double a; float b; };
struct FD { float a; double b; };
struct Nest { struct F2 inner; float z; };
struct Arr3 { float v[3]; };
struct D4 { double a, b, c, d; };
struct Big3 { double v[3]; };
double sw_xhfa_sum_d2(struct D2 p);
float sw_xhfa_sum_f2(struct F2 p);
struct D2 sw_xhfa_make_d2(double x, double y);
struct F2 sw_xhfa_make_f2(float x, float y);
float sw_xhfa_sum_f4(struct F4 p);
float sw_xhfa_sum_f3(struct F3 p);
double sw_xhfa_sum_df(struct DF p);
double sw_xhfa_sum_fd(struct FD p);
struct DF sw_xhfa_make_df(double x, float y);
float sw_xhfa_sum_nest(struct Nest p);
float sw_xhfa_sum_arr3(struct Arr3 p);
double sw_xhfa_sum_big3(struct Big3 p);
struct Big3 sw_xhfa_make_big3(double x);
double sw_xhfa_seven_d2(double a,double b,double c,double d,double e,double f,double g, struct D2 p, double tail);
double sw_xhfa_six_d2(double a,double b,double c,double d,double e,double f, struct D2 p, double tail);
double sw_xhfa_seven_f2(double a,double b,double c,double d,double e,double f,double g, struct F2 p, double tail);
struct D4 sw_xhfa_make_d4(double x);
double sw_xhfa_sum_d4(struct D4 p);
struct F4 sw_xhfa_mix(struct D2 d, long x, long y, float f, struct F4 g);
struct MxFI { float x; long y; };
struct MxIF { long x; float y; };
struct MxDI { double x; long y; };
struct MxID { long x; double y; };
struct MxF3I { float a, b, c; int d; };
struct MxIFF { long a; float b, c; };
struct MxNestFI { struct F2 inner; long y; };
struct MxNestIS { long k; struct F2 inner; };
struct MxArr { float v[2]; long w; };
struct MxBox8 { float a; int b; };
double sw_mx_sum_fi(struct MxFI p);
double sw_mx_sum_if(struct MxIF p);
double sw_mx_sum_di(struct MxDI p);
double sw_mx_sum_id(struct MxID p);
struct MxFI sw_mx_make_fi(void);
struct MxIF sw_mx_make_if(void);
struct MxDI sw_mx_make_di(void);
struct MxID sw_mx_make_id(void);
double sw_mx_sum_f3i(struct MxF3I p);
struct MxF3I sw_mx_make_f3i(void);
double sw_mx_sum_iff(struct MxIFF p);
double sw_mx_sum_nestfi(struct MxNestFI p);
double sw_mx_sum_nestis(struct MxNestIS p);
double sw_mx_sum_arr(struct MxArr p);
double sw_mx_sum_box8(struct MxBox8 p);
struct MxBox8 sw_mx_make_box8(void);
double sw_mx_seven_di(double,double,double,double,double,double,double,struct MxDI,double);
double sw_mx_seven_id(double,double,double,double,double,double,double,struct MxID,double);
double sw_mx_sixl_di(long,long,long,long,long,long,struct MxDI,long);
double sw_mx_eightd_id(double,double,double,double,double,double,double,double,struct MxID,long);
struct MxID sw_mx_mix(struct MxDI d, long x, double dd, struct MxID q, float f);
struct II { long a, b; };
struct I3 { int a, b, c; };
struct F2I { float a, b; int c; };
struct __attribute__((packed)) PctDI { double x; long y; };
struct __attribute__((packed)) PF2 { float a, b; };
struct __attribute__((aligned(16))) A16 { double x, y; };
long sw_ii_sum(struct II p);
struct II sw_ii_make(void);
double sw_ii_sum_i3(struct I3 p);
struct I3 sw_ii_make_i3(void);
double sw_ii_sum_f2i(struct F2I p);
struct F2I sw_ii_make_f2i(void);
long sw_ii_five(long,long,long,long,long,struct II,long);
long sw_ii_six(long,long,long,long,long,long,struct II,long);
double sw_ii_five_i3(long,long,long,long,long,struct I3,long);
double sw_pct_sum_di(struct PctDI p);
struct PctDI sw_pct_make_di(void);
float sw_pct_sum_f2(struct PF2 p);
struct PF2 sw_pct_make_f2(void);
double sw_a16_sum(struct A16 p);
struct A16 sw_a16_make(void);
struct __attribute__((packed)) PFI { unsigned char c; double d; };
struct __attribute__((packed)) PF { unsigned char c; float f; };
struct __attribute__((packed)) PII { unsigned char c; long y; };
struct __attribute__((packed)) PID { int a; double d; };
struct __attribute__((aligned(16))) A16M { double x; long y; };
struct __attribute__((packed)) PW1 { float a, b; unsigned char c; };
struct __attribute__((packed)) PW2 { float a, b; unsigned short c; };
struct __attribute__((packed)) PW3 { float a, b; unsigned short c; unsigned char d; };
struct __attribute__((packed)) PW5 { float a, b; unsigned char c[5]; };
struct __attribute__((packed)) PW6 { float a, b; unsigned char c[6]; };
struct __attribute__((packed)) PW7 { float a, b; unsigned char c[7]; };
double sw_sum_pfi(struct PFI p);
struct PFI sw_make_pfi(void);
float sw_sum_pf(struct PF p);
struct PF sw_make_pf(void);
long sw_sum_pii(struct PII p);
struct PII sw_make_pii(void);
double sw_sum_pid(struct PID p);
struct PID sw_make_pid(void);
double sw_pfi_spill(long,long,long,long,long,long,long,struct PFI,long);
struct PFI sw_op_add_pfi(struct PFI a, struct PFI b);
double sw_a16m_sum(struct A16M p);
struct A16M sw_a16m_make(void);
double sw_a16m_spill(long,long,long,long,long,long,long,struct A16M,long);
double sw_a16_spill(long,long,long,long,long,long,long,double,double,double,double,double,double,double,double,struct A16,long);
double sw_pw1_sum(struct PW1 p);
struct PW1 sw_pw1_make(void);
double sw_pw2_sum(struct PW2 p);
struct PW2 sw_pw2_make(void);
double sw_pw3_sum(struct PW3 p);
struct PW3 sw_pw3_make(void);
double sw_pw5_sum(struct PW5 p);
struct PW5 sw_pw5_make(void);
double sw_pw6_sum(struct PW6 p);
struct PW6 sw_pw6_make(void);
double sw_pw7_sum(struct PW7 p);
struct PW7 sw_pw7_make(void);
static int fail(const char *what, double got, double want) {
  if (got != want) { printf("FAIL %s got %g want %g\n", what, got, want); return 1; }
  return 0;
}
int main(void) {
  if (fail("sum_d2", sw_xhfa_sum_d2((struct D2){1.5, 2.25}), 3.75)) return 1;
  struct D2 m = sw_xhfa_make_d2(1.5, 2.25);
  if (m.x != 1.5 || m.y != 2.25) { printf("FAIL make_d2 %g %g\n", m.x, m.y); return 2; }
  if (fail("sum_f2", sw_xhfa_sum_f2((struct F2){1.5f, 2.25f}), 3.75)) return 3;
  struct F2 mf = sw_xhfa_make_f2(1.5f, 2.25f);
  if (mf.x != 1.5f || mf.y != 2.25f) { printf("FAIL make_f2 %g %g\n", mf.x, mf.y); return 4; }
  if (fail("sum_f4", sw_xhfa_sum_f4((struct F4){1,2,3,4}), 10)) return 5;
  if (fail("sum_f3", sw_xhfa_sum_f3((struct F3){1,2,3.5f}), 6.5)) return 6;
  if (fail("sum_df", sw_xhfa_sum_df((struct DF){1.5, 2.25f}), 3.75)) return 7;
  if (fail("sum_fd", sw_xhfa_sum_fd((struct FD){1.5f, 2.25}), 3.75)) return 8;
  struct DF mdf = sw_xhfa_make_df(1.5, 2.25f);
  if (mdf.a != 1.5 || mdf.b != 2.25f) { printf("FAIL make_df\n"); return 9; }
  if (fail("sum_nest", sw_xhfa_sum_nest((struct Nest){{1,2},0.5f}), 3.5)) return 10;
  if (fail("sum_arr3", sw_xhfa_sum_arr3((struct Arr3){{1,2,4}}), 7)) return 11;
  if (fail("sum_big3", sw_xhfa_sum_big3((struct Big3){{1,2,4}}), 7)) return 12;
  struct Big3 mb = sw_xhfa_make_big3(10);
  if (mb.v[0] != 10 || mb.v[1] != 11 || mb.v[2] != 12) { printf("FAIL make_big3\n"); return 13; }
  if (fail("seven_d2", sw_xhfa_seven_d2(1,2,3,4,5,6,7,(struct D2){8,16},1000), 1052)) return 14;
  if (fail("six_d2", sw_xhfa_six_d2(1,2,3,4,5,6,(struct D2){8,16},1000), 1045)) return 15;
  if (fail("seven_f2", sw_xhfa_seven_f2(1,2,3,4,5,6,7,(struct F2){100,200},1000), 1328)) return 16;
  struct D4 m4 = sw_xhfa_make_d4(10);
  if (m4.a != 10 || m4.b != 11 || m4.c != 12 || m4.d != 13) { printf("FAIL make_d4\n"); return 17; }
  if (fail("sum_d4", sw_xhfa_sum_d4((struct D4){1,2,3,4}), 10)) return 18;
  struct F4 mx = sw_xhfa_mix((struct D2){1,2}, 10, 100, 0.5f, (struct F4){0,20,30,0});
  if (mx.a != 111.5f || mx.b != 20 || mx.c != 30 || mx.d != 2) { printf("FAIL mix %g %g %g %g\n", mx.a, mx.b, mx.c, mx.d); return 19; }
  if (fail("mx_sum_fi", sw_mx_sum_fi((struct MxFI){1.5f, 7}), 8.5)) return 20;
  if (fail("mx_sum_if", sw_mx_sum_if((struct MxIF){13, 0.5f}), 13.5)) return 21;
  if (fail("mx_sum_di", sw_mx_sum_di((struct MxDI){3.5, 11}), 14.5)) return 22;
  if (fail("mx_sum_id", sw_mx_sum_id((struct MxID){9, 2.5}), 11.5)) return 23;
  struct MxFI mxmf = sw_mx_make_fi();
  if (mxmf.x != 1.5f || mxmf.y != 7) { printf("FAIL mx_make_fi\n"); return 24; }
  struct MxIF mif = sw_mx_make_if();
  if (mif.x != 13 || mif.y != 0.5f) { printf("FAIL mx_make_if %ld %g\n", mif.x, mif.y); return 25; }
  struct MxDI mdi = sw_mx_make_di();
  if (mdi.x != 3.5 || mdi.y != 11) { printf("FAIL mx_make_di\n"); return 26; }
  struct MxID mid = sw_mx_make_id();
  if (mid.x != 9 || mid.y != 2.5) { printf("FAIL mx_make_id %ld %g\n", mid.x, mid.y); return 27; }
  if (fail("mx_sum_f3i", sw_mx_sum_f3i((struct MxF3I){1,2,3,4}), 10)) return 28;
  struct MxF3I mf3 = sw_mx_make_f3i();
  if (mf3.a != 1 || mf3.b != 2 || mf3.c != 3 || mf3.d != 4) { printf("FAIL mx_make_f3i\n"); return 29; }
  if (fail("mx_sum_iff", sw_mx_sum_iff((struct MxIFF){100, 1.5f, 2.5f}), 104)) return 30;
  if (fail("mx_sum_nestfi", sw_mx_sum_nestfi((struct MxNestFI){{1.5f, 2.25f}, 7}), 10.75)) return 31;
  if (fail("mx_sum_nestis", sw_mx_sum_nestis((struct MxNestIS){7, {1.5f, 2.25f}}), 10.75)) return 32;
  if (fail("mx_sum_arr", sw_mx_sum_arr((struct MxArr){{1, 2}, 4}), 7)) return 33;
  if (fail("mx_sum_box8", sw_mx_sum_box8((struct MxBox8){2.5f, 5}), 7.5)) return 34;
  struct MxBox8 mb8 = sw_mx_make_box8();
  if (mb8.a != 2.5f || mb8.b != 5) { printf("FAIL mx_make_box8\n"); return 35; }
  if (fail("mx_seven_di", sw_mx_seven_di(1,2,3,4,5,6,7,(struct MxDI){8,16},1000), 1052)) return 36;
  if (fail("mx_seven_id", sw_mx_seven_id(1,2,3,4,5,6,7,(struct MxID){8,16.0},1000), 1052)) return 37;
  if (fail("mx_sixl_di", sw_mx_sixl_di(1,2,3,4,5,6,(struct MxDI){8,16},100), 145)) return 38;
  if (fail("mx_eightd_id", sw_mx_eightd_id(1,2,3,4,5,6,7,8,(struct MxID){16,0.5},1000), 1052.5)) return 39;
  struct MxID mmx = sw_mx_mix((struct MxDI){2.0, 10}, 100, 0.5, (struct MxID){1000, 3.0}, 0.25f);
  if (mmx.x != 1110 || mmx.y != 5.75) { printf("FAIL mx_mix %ld %g\n", mmx.x, mmx.y); return 40; }
  if (sw_ii_sum((struct II){40, 2}) != 42) { printf("FAIL ii_sum\n"); return 41; }
  struct II mii = sw_ii_make();
  if (mii.a != 40 || mii.b != 2) { printf("FAIL ii_make\n"); return 42; }
  if (fail("ii_sum_i3", sw_ii_sum_i3((struct I3){10, 20, 12}), 42)) return 43;
  struct I3 mi3 = sw_ii_make_i3();
  if (mi3.a != 10 || mi3.b != 20 || mi3.c != 12) { printf("FAIL ii_make_i3\n"); return 44; }
  if (fail("ii_sum_f2i", sw_ii_sum_f2i((struct F2I){1.5f, 2.5f, 4}), 8)) return 45;
  struct F2I mf2i = sw_ii_make_f2i();
  if (mf2i.a != 1.5f || mf2i.b != 2.5f || mf2i.c != 4) { printf("FAIL ii_make_f2i\n"); return 46; }
  if (sw_ii_five(1,2,3,4,5,(struct II){40,2},100) != 157) { printf("FAIL ii_five\n"); return 47; }
  if (sw_ii_six(1,2,3,4,5,6,(struct II){40,2},100) != 163) { printf("FAIL ii_six\n"); return 48; }
  if (fail("ii_five_i3", sw_ii_five_i3(1,2,3,4,5,(struct I3){10,20,12},100), 157)) return 49;
  if (fail("pct_sum_di", sw_pct_sum_di((struct PctDI){3.5, 11}), 14.5)) return 50;
  struct PctDI mpd = sw_pct_make_di();
  if (mpd.x != 3.5 || mpd.y != 11) { printf("FAIL pct_make_di\n"); return 51; }
  if (sw_pct_sum_f2((struct PF2){1.5f, 2.5f}) != 4.0f) { printf("FAIL pct_sum_f2\n"); return 52; }
  struct PF2 mpf2 = sw_pct_make_f2();
  if (mpf2.a != 1.5f || mpf2.b != 2.5f) { printf("FAIL pct_make_f2\n"); return 53; }
  if (fail("a16_sum", sw_a16_sum((struct A16){1.5, 2.5}), 4)) return 54;
  struct A16 ma16 = sw_a16_make();
  if (ma16.x != 1.5 || ma16.y != 2.5) { printf("FAIL a16_make\n"); return 55; }
  if (fail("sum_pfi", sw_sum_pfi((struct PFI){3, 2.5}), 5.5)) return 56;
  struct PFI mpfi = sw_make_pfi();
  if (mpfi.c != 3 || mpfi.d != 2.5) { printf("FAIL make_pfi\n"); return 57; }
  if (sw_sum_pf((struct PF){3, 1.5f}) != 4.5f) { printf("FAIL sum_pf\n"); return 58; }
  struct PF mpf = sw_make_pf();
  if (mpf.c != 3 || mpf.f != 1.5f) { printf("FAIL make_pf\n"); return 59; }
  if (sw_sum_pii((struct PII){3, 40}) != 43) { printf("FAIL sum_pii\n"); return 60; }
  struct PII mpii = sw_make_pii();
  if (mpii.c != 3 || mpii.y != 40) { printf("FAIL make_pii\n"); return 61; }
  if (fail("sum_pid", sw_sum_pid((struct PID){10, 1.5}), 11.5)) return 62;
  struct PID mpid = sw_make_pid();
  if (mpid.a != 10 || mpid.d != 1.5) { printf("FAIL make_pid\n"); return 63; }
  if (fail("pfi_spill", sw_pfi_spill(1,2,3,4,5,6,100,(struct PFI){3,2.5},1000), 1126.5)) return 64;
  struct PFI mop = sw_op_add_pfi((struct PFI){1,1.5}, (struct PFI){2,1.0});
  if (mop.c != 3 || mop.d != 2.5) { printf("FAIL op_add_pfi\n"); return 65; }
  if (fail("a16m_sum", sw_a16m_sum((struct A16M){1.5, 7}), 8.5)) return 66;
  struct A16M ma16m = sw_a16m_make();
  if (ma16m.x != 1.5 || ma16m.y != 7) { printf("FAIL a16m_make\n"); return 67; }
  if (fail("a16m_spill", sw_a16m_spill(1,2,3,4,5,6,100,(struct A16M){1.5,7},1000), 1129.5)) return 68;
  if (fail("a16_spill", sw_a16_spill(1,2,3,4,5,6,100,1,2,3,4,5,6,7,8,(struct A16){10,20},1000), 1187)) return 69;
  if (fail("pw1", sw_pw1_sum((struct PW1){1.5f,2.5f,4}), 8)) return 70;
  struct PW1 wpw1 = sw_pw1_make();
  if (wpw1.a != 1.5f || wpw1.b != 2.5f || wpw1.c != 4) { printf("FAIL pw1_make\n"); return 71; }
  if (fail("pw2", sw_pw2_sum((struct PW2){1.5f,2.5f,10}), 14)) return 72;
  struct PW2 wpw2 = sw_pw2_make();
  if (wpw2.a != 1.5f || wpw2.c != 10) { printf("FAIL pw2_make\n"); return 73; }
  if (fail("pw3", sw_pw3_sum((struct PW3){1.5f,2.5f,10,4}), 18)) return 74;
  struct PW3 wpw3 = sw_pw3_make();
  if (wpw3.c != 10 || wpw3.d != 4) { printf("FAIL pw3_make\n"); return 75; }
  if (fail("pw5", sw_pw5_sum((struct PW5){1.5f,2.5f,{1,2,3,4,5}}), 10)) return 76;
  struct PW5 wpw5 = sw_pw5_make();
  if (wpw5.c[0] != 1 || wpw5.c[4] != 5) { printf("FAIL pw5_make\n"); return 77; }
  if (fail("pw6", sw_pw6_sum((struct PW6){1.5f,2.5f,{1,2,3,4,5,6}}), 11)) return 78;
  struct PW6 wpw6 = sw_pw6_make();
  if (wpw6.c[0] != 1 || wpw6.c[5] != 6) { printf("FAIL pw6_make\n"); return 79; }
  if (fail("pw7", sw_pw7_sum((struct PW7){1.5f,2.5f,{1,2,3,4,5,6,7}}), 12)) return 80;
  struct PW7 wpw7 = sw_pw7_make();
  if (wpw7.c[0] != 1 || wpw7.c[6] != 7) { printf("FAIL pw7_make\n"); return 81; }
  printf("c-hfa-ok\n");
  return 0;
}
"""

REV_SWEAT = r"""module x64_hfa_rev

use std.rt (to_f64)

struct D2 { x: F64, y: F64 }
struct F2 { x: F32, y: F32 }
struct F3 { a: F32, b: F32, c: F32 }
struct DI { x: F64, y: Int }
struct ID { x: Int, y: F64 }
struct FI { x: F32, y: Int }
struct II { a: Int, b: Int }
struct I3 { a: I32, b: I32, c: I32 }
@repr(C, packed)
struct PctDI { x: F64, y: Int }
@repr(C, packed)
struct PFI { c: U8, d: F64 }
@align(16)
struct A16M { x: F64, y: Int }
@align(16)
struct A16 { x: F64, y: F64 }

extern "C" {
  fn c2_sum_d2(p: D2) -> F64
  fn c2_make_d2(x: F64, y: F64) -> D2
  fn c2_sum_f2(p: F2) -> F32
  fn c2_sum_f3(p: F3) -> F32
  fn c2_seven(a: F64, b: F64, c: F64, d: F64, e: F64, f: F64, g: F64, p: D2, tail: F64) -> F64
  fn c2_sum_di(p: DI) -> F64
  fn c2_make_id() -> ID
  fn c2_sum_fi(p: FI) -> F64
  fn c2_make_fi() -> FI
  fn c2_seven_id(a: F64, b: F64, c: F64, d: F64, e: F64, f: F64, g: F64, p: ID, tail: F64) -> F64
  fn c2_sixl_di(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, p: DI, tail: Int) -> F64
  fn c2_sum_ii(p: II) -> Int
  fn c2_make_ii() -> II
  fn c2_sum_i3(p: I3) -> F64
  fn c2_make_i3() -> I3
  fn c2_five_ii(a: Int, b: Int, c: Int, d: Int, e: Int, p: II, tail: Int) -> Int
  fn c2_six_ii(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, p: II, tail: Int) -> Int
  fn c2_sum_pctdi(p: PctDI) -> F64
  fn c2_make_pctdi() -> PctDI
  fn c2_sum_pfi(p: PFI) -> F64
  fn c2_make_pfi() -> PFI
  fn c2_pfi_spill(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, s: Int, p: PFI, tail: Int) -> F64
  fn c2_a16m_sum(p: A16M) -> F64
  fn c2_a16m_make() -> A16M
  fn c2_a16m_spill(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, s: Int, p: A16M, tail: Int) -> F64
  fn c2_a16_spill(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, s: Int, d1: F64, d2: F64, d3: F64, d4: F64, d5: F64, d6: F64, d7: F64, d8: F64, p: A16, tail: Int) -> F64
}

export "sw_rev_run" fn rev_run() unsafe -> Int {
  if c2_sum_d2(D2(x: 1.5, y: 2.25)) != 3.75 { return 1 }
  let m = c2_make_d2(1.5, 2.25)
  if m.x != 1.5 || m.y != 2.25 { return 2 }
  if c2_sum_f2(F2(x: 1.5f32, y: 2.25f32)) != 3.75f32 { return 3 }
  if c2_sum_f3(F3(a: 1.0f32, b: 2.0f32, c: 3.5f32)) != 6.5f32 { return 4 }
  if c2_seven(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, D2(x: 8.0, y: 16.0), 1000.0) != 1052.0 { return 5 }
  if c2_sum_di(DI(x: 3.5, y: 11)) != 14.5 { return 6 }
  let mid = c2_make_id()
  if mid.x != 9 || mid.y != 2.5 { return 7 }
  if c2_sum_fi(FI(x: 1.5f32, y: 7)) != 8.5 { return 8 }
  let mfi = c2_make_fi()
  if mfi.x != 1.5f32 || mfi.y != 7 { return 9 }
  if c2_seven_id(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, ID(x: 8, y: 16.0), 1000.0) != 1052.0 { return 10 }
  if c2_sixl_di(1, 2, 3, 4, 5, 6, DI(x: 8.0, y: 16), 100) != 145.0 { return 11 }
  if c2_sum_ii(II(a: 40, b: 2)) != 42 { return 12 }
  let mii = c2_make_ii()
  if mii.a != 40 || mii.b != 2 { return 13 }
  if c2_sum_i3(I3(a: 10, b: 20, c: 12)) != 42.0 { return 14 }
  let mi3 = c2_make_i3()
  if mi3.a != 10 || mi3.b != 20 || mi3.c != 12 { return 15 }
  if c2_five_ii(1, 2, 3, 4, 5, II(a: 40, b: 2), 100) != 157 { return 16 }
  if c2_six_ii(1, 2, 3, 4, 5, 6, II(a: 40, b: 2), 100) != 163 { return 17 }
  if c2_sum_pctdi(PctDI(x: 3.5, y: 11)) != 14.5 { return 18 }
  let mpd = c2_make_pctdi()
  if mpd.x != 3.5 || mpd.y != 11 { return 19 }
  if c2_sum_pfi(PFI(c: 3u8, d: 2.5)) != 5.5 { return 20 }
  let mpfi = c2_make_pfi()
  if mpfi.c != 3u8 || mpfi.d != 2.5 { return 21 }
  if c2_pfi_spill(1, 2, 3, 4, 5, 6, 100, PFI(c: 3u8, d: 2.5), 1000) != 1126.5 { return 22 }
  if c2_a16m_sum(A16M(x: 1.5, y: 7)) != 8.5 { return 23 }
  let ma16m = c2_a16m_make()
  if ma16m.x != 1.5 || ma16m.y != 7 { return 24 }
  if c2_a16m_spill(1, 2, 3, 4, 5, 6, 100, A16M(x: 1.5, y: 7), 1000) != 1129.5 { return 25 }
  if c2_a16_spill(1, 2, 3, 4, 5, 6, 100, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, A16(x: 10.0, y: 20.0), 1000) != 1187.0 { return 26 }
  0
}
"""

REV_C = r"""
struct D2 { double x, y; };
struct F2 { float x, y; };
struct F3 { float a, b, c; };
double c2_sum_d2(struct D2 p) { return p.x + p.y; }
struct D2 c2_make_d2(double x, double y) { struct D2 r = {x, y}; return r; }
float c2_sum_f2(struct F2 p) { return p.x + p.y; }
float c2_sum_f3(struct F3 p) { return p.a + p.b + p.c; }
double c2_seven(double a,double b,double c,double d,double e,double f,double g, struct D2 p, double tail) {
  return a+b+c+d+e+f+g+p.x+p.y+tail;
}
struct DI { double x; long y; };
struct ID { long x; double y; };
struct FI { float x; long y; };
double c2_sum_di(struct DI p) { return p.x + p.y; }
struct ID c2_make_id(void) { struct ID r = {9, 2.5}; return r; }
double c2_sum_fi(struct FI p) { return p.x + p.y; }
struct FI c2_make_fi(void) { struct FI r = {1.5f, 7}; return r; }
double c2_seven_id(double a,double b,double c,double d,double e,double f,double g, struct ID p, double tail) {
  return a+b+c+d+e+f+g+p.x+p.y+tail;
}
double c2_sixl_di(long a,long b,long c,long d,long e,long f, struct DI p, long tail) {
  return a+b+c+d+e+f+tail+p.x+p.y;
}
struct II { long a, b; };
struct I3 { int a, b, c; };
struct __attribute__((packed)) PctDI { double x; long y; };
long c2_sum_ii(struct II p) { return p.a + p.b; }
struct II c2_make_ii(void) { struct II r = {40, 2}; return r; }
double c2_sum_i3(struct I3 p) { return p.a + p.b + p.c; }
struct I3 c2_make_i3(void) { struct I3 r = {10, 20, 12}; return r; }
long c2_five_ii(long a,long b,long c,long d,long e, struct II p, long tail) { return a+b+c+d+e+p.a+p.b+tail; }
long c2_six_ii(long a,long b,long c,long d,long e,long f, struct II p, long tail) { return a+b+c+d+e+f+p.a+p.b+tail; }
double c2_sum_pctdi(struct PctDI p) { return p.x + p.y; }
struct PctDI c2_make_pctdi(void) { struct PctDI r = {3.5, 11}; return r; }
struct __attribute__((packed)) PFI { unsigned char c; double d; };
struct __attribute__((aligned(16))) A16M { double x; long y; };
struct __attribute__((aligned(16))) A16 { double x, y; };
double c2_sum_pfi(struct PFI p) { return p.c + p.d; }
struct PFI c2_make_pfi(void) { struct PFI r; r.c = 3; r.d = 2.5; return r; }
double c2_pfi_spill(long a,long b,long c,long d,long e,long f,long s,struct PFI p,long tail) { return a+b+c+d+e+f+s+tail+p.c+p.d; }
double c2_a16m_sum(struct A16M p) { return p.x + p.y; }
struct A16M c2_a16m_make(void) { struct A16M r = {1.5, 7}; return r; }
double c2_a16m_spill(long a,long b,long c,long d,long e,long f,long s,struct A16M p,long tail) { return a+b+c+d+e+f+s+tail+p.x+p.y; }
double c2_a16_spill(long a,long b,long c,long d,long e,long f,long s,double d1,double d2,double d3,double d4,double d5,double d6,double d7,double d8,struct A16 p,long tail) { return a+b+c+d+e+f+s+tail+d1+d2+d3+d4+d5+d6+d7+d8+p.x+p.y; }
int sw_rev_run(void);
int main(void) { return sw_rev_run(); }
"""


def disasm(obj):
    p = run([OBJDUMP, "-d", "--no-show-raw-insn", obj])
    if p.returncode != 0:
        p = run([OBJDUMP, "-d", obj])
    assert p.returncode == 0, p.stderr
    return p.stdout


def fn_bodies(text):
    bodies = {}
    current = None
    for line in text.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if m:
            current = m.group(1)
            bodies[current] = []
        elif current is not None:
            bodies[current].append(line)
    return {k: "\n".join(v) for k, v in bodies.items()}


def find_body(bodies, needle):
    for name, body in bodies.items():
        if needle in name:
            return body
    raise AssertionError(f"symbol containing {needle!r} not in {sorted(bodies)}")


def has(pattern, text):
    return re.search(pattern, text) is not None


def test_linux_obj(compiler, work):
    obj = work / "hfa-x64.o"
    build(compiler, FIXTURES / "x64_hfa_abi.swt", obj, LINUX_FLAGS)
    bodies = fn_bodies(disasm(obj))

    # Callee prologues: HFA params materialize from XMM0/XMM1 eightbytes.
    sum_d2 = find_body(bodies, "sw_xhfa_sum_d2")
    assert has(r"movsd\s+%xmm0,", sum_d2), sum_d2
    assert has(r"movsd\s+%xmm1,", sum_d2), sum_d2
    sum_f2 = find_body(bodies, "sw_xhfa_sum_f2")
    assert has(r"movsd\s+%xmm0,", sum_f2), sum_f2
    # Callee return: HFA result leaves in XMM0/XMM1.
    make_d2 = find_body(bodies, "sw_xhfa_make_d2")
    assert has(r"movsd\s+\S+,\s*%xmm0", make_d2), make_d2
    assert has(r"movsd\s+\S+,\s*%xmm1", make_d2), make_d2
    # Spilled D2 (7 doubles first): copied from the first stack arg.
    seven = find_body(bodies, "sw_xhfa_seven_d2")
    assert has(r"0x10\(%rbp\)", seven), seven

    # Callers: XMM0/XMM1 loaded before the call, AL counts vector regs.
    main = find_body(bodies, "4main")
    lines = main.splitlines()
    call_at = next(i for i, l in enumerate(lines) if re.search(r"\bcallq?\s+\S+ <sw_xhfa_sum_d2>", l))
    before = "\n".join(lines[max(0, call_at - 6):call_at])
    assert has(r"movsd\s+\S+,\s*%xmm0", before), before
    assert has(r"movsd\s+\S+,\s*%xmm1", before), before
    # Spilled seven_d2 call: tail double in XMM7, AL=8.
    call_at = next(i for i, l in enumerate(lines) if re.search(r"\bcallq?\s+\S+ <sw_xhfa_seven_d2>", l))
    before = "\n".join(lines[max(0, call_at - 12):call_at])
    assert has(r"movsd\s+\S+,\s*%xmm7", before), before
    assert has(r"mov\w*\s+\$0x8,\s*%eax", before), before

    # Internal (non-export) callee keeps the GPR convention: RDI/RSI words.
    inner = find_body(bodies, "inner_sum_d2")
    assert has(r"mov\w*\s+%rdi,", inner), inner
    assert has(r"mov\w*\s+%rsi,", inner), inner
    assert not has(r"movsd\s+%xmm0,", inner), inner

    # Fn-pointer to an exported HFA function: the synthesized internal-ABI
    # closure thunk (_SW_fnref_) must repack to the C entry (XMM0/XMM1
    # loaded right before the call), never call it with GPR args.
    thunk_calls = []
    for name, body in bodies.items():
        if "_SW_fnref_" in name:
            tlines = body.splitlines()
            for idx, line in enumerate(tlines):
                if re.search(r"\bcallq?\s+\S+ <sw_xhfa_sum_d2>", line):
                    thunk_calls.append("\n".join(tlines[max(0, idx - 4):idx]))
    assert thunk_calls, sorted(bodies)
    assert any(has(r"movsd\s+\S+,\s*%xmm0", b) and has(r"movsd\s+\S+,\s*%xmm1", b) for b in thunk_calls), thunk_calls
    # Dyn dispatch stays internal: the impl method for HfaCalc is not
    # SF_EXPORT, so it keeps the GPR convention.
    impl_sum = find_body(bodies, "sum_hfa")
    assert has(r"mov\w*\s+%rdi,", impl_sum) or has(r"mov\w*\s+%rsi,", impl_sum), impl_sum
    assert not has(r"movsd\s+%xmm1,", impl_sum), impl_sum


def test_native_run(compiler, work):
    exe = work / "hfa-x64"
    build(compiler, FIXTURES / "x64_hfa_abi.swt", exe, ["--no-cache"])
    p = execute(exe)
    assert (p.returncode, p.stdout.strip()) == (0, "x64-hfa-ok"), p


def test_internal_fixture(compiler, work):
    obj = work / "hfa-internal.o"
    build(compiler, FIXTURES / "x64_hfa_internal.swt", obj, LINUX_FLAGS)
    bodies = fn_bodies(disasm(obj))
    inner = find_body(bodies, "inner_sum_d2")
    assert has(r"mov\w*\s+%rdi,", inner), inner
    assert not has(r"movsd\s+%xmm0,", inner), inner
    if platform.machine() == "x86_64" and platform.system() == "Linux":
        exe = work / "hfa-internal"
        build(compiler, FIXTURES / "x64_hfa_internal.swt", exe, ["--no-cache"])
        p = execute(exe)
        assert (p.returncode, p.stdout.strip()) == (0, "x64-internal-ok"), p


def test_c_link(compiler, work):
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        return
    obj = work / "hfa-export.o"
    build(compiler, FIXTURES / "x64_hfa_export.swt", obj, LINUX_FLAGS)
    mobj = work / "mixed-export.o"
    build(compiler, FIXTURES / "x64_mixed_export.swt", mobj, LINUX_FLAGS)
    caller = write_source(work, "caller.c", C_CALLER)
    for tool in ("gcc", "clang"):
        exe_cc = shutil.which(tool)
        if not exe_cc:
            continue
        exe = work / f"hfa-c-{tool}"
        p = run([exe_cc, "-O2", caller, obj, mobj, "-o", exe])
        assert p.returncode == 0, p.stderr
        p = execute(exe)
        assert (p.returncode, p.stdout.strip()) == (0, "c-hfa-ok"), (tool, p)


def test_reverse_c_callee(compiler, work):
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        return
    src = write_source(work, "rev.swt", REV_SWEAT)
    obj = work / "rev.o"
    build(compiler, src, obj, LINUX_FLAGS)
    csrc = write_source(work, "rev.c", REV_C)
    exe = work / "rev"
    p = run([cc, "-O2", csrc, obj, "-o", exe])
    assert p.returncode == 0, p.stderr
    p = execute(exe)
    assert p.returncode == 0, p


def test_mixed_linux_obj(compiler, work):
    obj = work / "mixed-x64.o"
    build(compiler, FIXTURES / "x64_mixed_abi.swt", obj, LINUX_FLAGS)
    bodies = fn_bodies(disasm(obj))

    # (SSE,INTEGER) callee: SSE eightbyte from XMM0, INTEGER from RDI.
    sum_di = find_body(bodies, "sw_mx_sum_di")
    assert has(r"movsd\s+%xmm0,", sum_di), sum_di
    assert has(r"mov\w*\s+%rdi,", sum_di), sum_di
    assert not has(r"movsd\s+%xmm1,", sum_di), sum_di
    # (INTEGER,SSE) callee: INTEGER from RDI, SSE still XMM0 (per-class order).
    sum_id = find_body(bodies, "sw_mx_sum_id")
    assert has(r"mov\w*\s+%rdi,", sum_id), sum_id
    assert has(r"movsd\s+%xmm0,", sum_id), sum_id
    assert not has(r"movsd\s+%xmm1,", sum_id), sum_id
    # (INTEGER,SSE) return: INTEGER eightbyte in RAX, SSE in XMM0.
    make_id = find_body(bodies, "sw_mx_make_id")
    assert has(r"mov\w*\s+-?0x[0-9a-f]+\(%rbp\),\s*%rax", make_id), make_id
    assert has(r"movsd\s+\S+,\s*%xmm0", make_id), make_id
    # (SSE,INTEGER) return: SSE in XMM0, INTEGER in RAX.
    make_di = find_body(bodies, "sw_mx_make_di")
    assert has(r"movsd\s+\S+,\s*%xmm0", make_di), make_di
    assert has(r"mov\w*\s+-?0x[0-9a-f]+\(%rbp\),\s*%rax", make_di), make_di
    # Spilled seven_d2 analogue: DI in xmm7/rdi, tail double on the stack.
    seven = find_body(bodies, "sw_mx_seven_di")
    assert has(r"0x10\(%rbp\)", seven), seven
    # Internal (non-export) callee keeps the GPR-pair convention: both
    # words arrive in RDI/RSI (xmm0 may still be used for arithmetic).
    inner = find_body(bodies, "inner_sum_di")
    assert has(r"mov\w*\s+%rdi,", inner), inner
    assert has(r"mov\w*\s+%rsi,", inner), inner


def test_mixed_native_run(compiler, work):
    exe = work / "mixed-x64"
    build(compiler, FIXTURES / "x64_mixed_abi.swt", exe, ["--no-cache"])
    p = execute(exe)
    assert (p.returncode, p.stdout.strip()) == (0, "x64-mixed-ok"), p


def test_mixed_internal_fixture(compiler, work):
    obj = work / "mixed-internal.o"
    build(compiler, FIXTURES / "x64_mixed_internal.swt", obj, LINUX_FLAGS)
    bodies = fn_bodies(disasm(obj))
    inner = find_body(bodies, "inner_sum_di")
    assert has(r"mov\w*\s+%rdi,", inner), inner
    assert has(r"mov\w*\s+%rsi,", inner), inner
    if platform.machine() == "x86_64" and platform.system() == "Linux":
        exe = work / "mixed-internal"
        build(compiler, FIXTURES / "x64_mixed_internal.swt", exe, ["--no-cache"])
        p = execute(exe)
        assert (p.returncode, p.stdout.strip()) == (0, "x64-mixed-internal-ok"), p


def test_hello_size(compiler, work):
    exe = work / "hello"
    build(compiler, ROOT / "examples" / "hello", exe,
          ["--release", "--strip", "--no-cache"])
    size = exe.stat().st_size
    assert size == 840, f"examples/hello --strip is {size}B, want 840B (x86-64)"


def test_clang_reference(work):
    clang = shutil.which("clang")
    if not clang:
        return
    src = write_source(work, "ref.c", """
struct D2 { double x, y; };
struct F2 { float x, y; };
struct ID { long x; double y; };
double sum_d2(struct D2 p) { return p.x + p.y; }
double seven_d2(double a,double b,double c,double d,double e,double f,double g, struct D2 p, double tail) { return a+b+c+d+e+f+g+p.x+p.y+tail; }
double sum_id(struct ID p) { return p.x + p.y; }
struct ID make_id(void) { struct ID r = {9, 2.5}; return r; }
""")
    asm = work / "ref.s"
    p = run([clang, "--target=x86_64-linux-gnu", "-O1", "-S", "-o", asm, src])
    assert p.returncode == 0, p.stderr
    text = asm.read_text()
    # One eightbyte per XMM register; whole D2 spills when only xmm7 remains
    # for the following tail scalar.
    assert "addsd\t%xmm1, %xmm0" in text, text
    assert has(r"8\(%rsp\)", text), text
    assert has(r"16\(%rsp\)", text), text
    # Split (INTEGER,SSE): INTEGER eightbyte in RDI, SSE eightbyte in XMM0
    # (per-class counters), on both entry and return.
    assert has(r"cvtsi2sd\s+%rdi,\s*%xmm1", text), text
    assert has(r"addsd\s+%xmm1, %xmm0", text), text
    assert has(r"movl\s+\$9, %eax", text), text
    assert has(r"movsd\s+\S+,\s*%xmm0", text), text


PACKED_GOOD_INTERNAL = r"""module packed_good_internal
use std.io (println)
use std.rt (to_f64)
@repr(C, packed)
struct PFI { c: U8, d: F64 }
@inline(never) fn inner(p: PFI) -> F64 { to_f64(p.c) + p.d }
@inline(never) fn inner_make() -> PFI { PFI(c: 3u8, d: 2.5) }
fn main() unsafe io {
  if inner(PFI(c: 3u8, d: 2.5)) != 5.5 { panic("inner") }
  let m = inner_make()
  if m.c != 3u8 || m.d != 2.5 { panic("make") }
  println("packed-internal-ok")
}
"""

CCALL_C = r"""
struct DI { double x; long y; };
struct ID { long x; double y; };
struct II { long a, b; };
struct DI cc_make_di(void) { struct DI r = {3.5, 11}; return r; }
struct ID cc_make_id(void) { struct ID r = {9, 2.5}; return r; }
struct II cc_make_ii(void) { struct II r = {40, 2}; return r; }
"""

CCALL_SWEAT = r"""module x64_ccall_split
use std.io (println)
use std.rt (c_call_f64, c_call_i64)
use std.ffi (DynLib)
fn main() unsafe io fails IoError -> Unit {
  var bad = 0
  let lib = DynLib.open("{so}")?
  let pdi = lib.sym("cc_make_di")?
  if c_call_i64(pdi) != 11 { bad = 1 }
  if c_call_f64(pdi) != 3.5 { bad = 2 }
  let pid = lib.sym("cc_make_id")?
  if c_call_i64(pid) != 9 { bad = 3 }
  if c_call_f64(pid) != 2.5 { bad = 4 }
  let pii = lib.sym("cc_make_ii")?
  if c_call_i64(pii) != 40 { bad = 5 }
  if bad != 0 { panic("ccall-bad") }
  println("ccall-split-ok")
}
"""

CCALL_AGG_ARG = r"""module x64_ccall_agg
use std.rt (c_call_f64)
use std.ffi (null_ptr)
struct DI { x: F64, y: Int }
fn main() -> Unit {
  let _r = unsafe { c_call_f64(null_ptr(), DI(x: 1.5, y: 2)) }
}
"""

SPAWN_SWEAT = r"""module x64_spawn_mixed
use std.io (println)
use std.rt (to_f64, to_i32)
struct DI { x: F64, y: Int }
struct ID { x: Int, y: F64 }
struct I3 { a: I32, b: I32, c: I32 }
struct F2I { a: F32, b: F32, c: I32 }
fn work_di(p: DI) async -> F64 { p.x + to_f64(p.y) }
export "sw_spawn_work_di" fn work_di_exp(p: DI) async -> F64 { p.x + to_f64(p.y) }
fn work_id(p: ID) async -> ID { ID(x: p.x + 1, y: p.y + 0.5) }
fn work_i3(p: I3, tail: Int) async -> I3 { I3(a: p.a + to_i32(tail), b: p.b, c: p.c) }
fn work_f2i(p: F2I) async -> F2I { F2I(a: p.a + 1.0f32, b: p.b, c: p.c) }
@repr(C, packed)
struct PFI { c: U8, d: F64 }
@align(16)
struct A16M { x: F64, y: Int }
export "sw_spawn_work_pfi" fn work_pfi(p: PFI) async -> PFI { PFI(c: p.c + 1u8, d: p.d + 1.0) }
fn work_pfi_in(p: PFI) async -> F64 { to_f64(p.c) + p.d }
fn work_a16m(p: A16M) async -> A16M { A16M(x: p.x + 1.0, y: p.y + 1) }
fn main() async io {
  var bad = 0
  scope {
    let t1 = spawn work_di(DI(x: 1.5, y: 7))
    let t1e = spawn work_di_exp(DI(x: 1.5, y: 7))
    let t2 = spawn work_id(ID(x: 9, y: 2.0))
    let t3 = spawn work_i3(I3(a: 10, b: 20, c: 12), 5)
    let t4 = spawn work_f2i(F2I(a: 1.5f32, b: 2.5f32, c: 4))
    let t5 = spawn work_pfi(PFI(c: 3u8, d: 2.5))
    let t6 = spawn work_pfi_in(PFI(c: 3u8, d: 2.5))
    let t7 = spawn work_a16m(A16M(x: 1.5, y: 7))
    if t1.join() != 8.5 { bad = 1 }
    if t1e.join() != 8.5 { bad = 5 }
    let r2 = t2.join()
    if r2.x != 10 || r2.y != 2.5 { bad = 2 }
    let r3 = t3.join()
    if r3.a != 15 || r3.b != 20 || r3.c != 12 { bad = 3 }
    let r4 = t4.join()
    if r4.a != 2.5f32 || r4.b != 2.5f32 || r4.c != 4 { bad = 4 }
    let r5 = t5.join()
    if r5.c != 4u8 || r5.d != 3.5 { bad = 6 }
    if t6.join() != 5.5 { bad = 7 }
    let r7 = t7.join()
    if r7.x != 2.5 || r7.y != 8 { bad = 8 }
  }
  if bad != 0 { panic("spawn-bad") }
  println("spawn-mixed-ok")
}
"""

CANARY_C = r"""
struct I3 { int a, b, c; };
struct F2I { float a, b; int c; };
struct II { long a, b; };
struct I3 cn_make_i3(void) { struct I3 r = {10, 20, 12}; return r; }
struct F2I cn_make_f2i(void) { struct F2I r = {1.5f, 2.5f, 4}; return r; }
double cn_sum_i3(struct I3 p) { return p.a + p.b + p.c; }
double cn_sum_f2i(struct F2I p) { return p.a + p.b + p.c; }
long cn_sum_ii(struct II p) { return p.a + p.b; }
"""

CANARY_SWEAT = r"""module x64_canary_partial
use std.io (println)
struct I3 { a: I32, b: I32, c: I32 }
struct F2I { a: F32, b: F32, c: I32 }
struct II { a: Int, b: Int }
extern "C" {
  fn cn_make_i3() -> I3
  fn cn_make_f2i() -> F2I
  fn cn_sum_i3(p: I3) -> F64
  fn cn_sum_f2i(p: F2I) -> F64
  fn cn_sum_ii(p: II) -> Int
}
fn nested() unsafe -> Int {
  var x = cn_make_i3()
  var canary1: I32 = 0x12345678
  var canary2: Int = -987654321
  var y = cn_make_f2i()
  var z = cn_make_i3()
  x = z
  if canary1 != 0x12345678 { return 1 }
  if canary2 != -987654321 { return 2 }
  if x.a != 10 || x.b != 20 || x.c != 12 { return 3 }
  if y.a != 1.5f32 || y.b != 2.5f32 || y.c != 4 { return 4 }
  canary1 = 777
  let s1 = cn_sum_i3(x)
  let s2 = cn_sum_f2i(y)
  let s3 = cn_sum_ii(II(a: canary2, b: 1))
  if canary1 != 777 { return 5 }
  if s1 != 42.0 || s2 != 8.0 { return 6 }
  if s3 != -987654320 { return 7 }
  0
}
fn main() unsafe io {
  if nested() != 0 { panic("canary-bad") }
  println("canary-ok")
}
"""


def expect_diag(compiler, work, name, source, needle, flags):
    src = write_source(work, name, source)
    out = work / (name + ".bin")
    p = run([compiler, "build", src, "-o", out, "--no-cache", *flags])
    text = p.stdout + p.stderr
    assert p.returncode != 0, (name, p.returncode, text)
    assert "E0601" in text, (name, text)
    assert needle in text, (name, needle, text)


def test_packed_internal_only(compiler, work):
    # The same unaligned-leaf packed layout that crosses C boundaries as
    # MEMORY (covered by the gcc/clang link tests above) keeps the unified
    # internal convention for Sweat-internal calls.
    src = write_source(work, "packed_good_internal.swt", PACKED_GOOD_INTERNAL)
    exe = work / "packed-internal"
    build(compiler, src, exe, ["--no-cache"])
    p = execute(exe)
    assert (p.returncode, p.stdout.strip()) == (0, "packed-internal-ok"), p


def test_c_call_split_return(compiler, work):
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc or platform.machine() != "x86_64" or platform.system() != "Linux":
        return
    csrc = write_source(work, "ccall.c", CCALL_C)
    so = work / "libccall.so"
    p = run([cc, "-O2", "-shared", "-fPIC", csrc, "-o", so])
    assert p.returncode == 0, p.stderr
    src = write_source(work, "ccall.swt", CCALL_SWEAT.replace("{so}", str(so)))
    exe = work / "ccall-split"
    build(compiler, src, exe, ["--no-cache", "--link-c"])
    p = execute(exe)
    assert (p.returncode, p.stdout.strip()) == (0, "ccall-split-ok"), p
    # Aggregate arguments remain a compile-time error for c_call* (E0601).
    expect_diag(compiler, work, "ccall_agg.swt", CCALL_AGG_ARG,
                "C-ABI scalar", ["--link-c"])


def test_spawn_mixed(compiler, work):
    if platform.machine() != "x86_64" or platform.system() != "Linux":
        return
    src = write_source(work, "spawn_mixed.swt", SPAWN_SWEAT)
    exe = work / "spawn-mixed"
    build(compiler, src, exe, ["--no-cache"])
    p = execute(exe)
    assert (p.returncode, p.stdout.strip()) == (0, "spawn-mixed-ok"), p


def test_canary_partial(compiler, work):
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc or platform.machine() != "x86_64" or platform.system() != "Linux":
        return
    csrc = write_source(work, "canary.c", CANARY_C)
    cobj = work / "canary.o"
    p = run([cc, "-O2", "-c", csrc, "-o", cobj])
    assert p.returncode == 0, p.stderr
    src = write_source(work, "canary.swt", CANARY_SWEAT)
    for mode, flags in (("plain", []), ("release", ["--release"]), ("noopt", ["--no-opt"])):
        exe = work / f"canary-{mode}"
        build(compiler, src, exe, ["--no-cache", "--link-c", cobj, *flags])
        p = execute(exe)
        assert (p.returncode, p.stdout.strip()) == (0, "canary-ok"), (mode, p)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = ap.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-x64-hfa-") as td:
        work = Path(td)
        test_clang_reference(work)
        test_linux_obj(compiler, work)
        test_native_run(compiler, work)
        test_internal_fixture(compiler, work)
        test_mixed_linux_obj(compiler, work)
        test_mixed_native_run(compiler, work)
        test_mixed_internal_fixture(compiler, work)
        test_c_link(compiler, work)
        test_reverse_c_callee(compiler, work)
        test_packed_internal_only(compiler, work)
        test_c_call_split_return(compiler, work)
        test_spawn_mixed(compiler, work)
        test_canary_partial(compiler, work)
        test_hello_size(compiler, work)
    print("x86-64 SysV FP-aggregate C-ABI tests passed")


if __name__ == "__main__":
    main()
