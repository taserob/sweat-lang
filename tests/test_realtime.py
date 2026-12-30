#!/usr/bin/env python3
"""Compile-time real-time safety checks: `@realtime`, `@realtime_assume`, diagnostic E1901.

Positive programs (DSP loops, fixed-array math, std.ring SPSC push/pop, atomics, std.math)
must build and run unchanged. Negative programs cover every forbidden category, directly
and through call chains, generics, `dyn` traits, closures, and recursion.
"""
import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
WORK = os.path.join(ROOT, "build", "test-realtime")

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}: {detail}")


def run(cmd, timeout=60):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def write(name, src):
    path = os.path.join(WORK, name + ".swt")
    with open(path, "w") as f:
        f.write(src)
    return path


def diags(name, src):
    path = write(name, src)
    r = run([SWEAT, "check", path, "--json"])
    out = []
    for line in (r.stdout + "\n" + r.stderr).splitlines():
        line = line.strip()
        if line.startswith("{") and '"code"' in line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return r.returncode, out


STD_DSP_AUDIO = """use std.io (println)
use std.dsp (
  Biquad, BiquadCoeffs, OnePole, DcBlocker, Dither, RealFft, RealFftF32, Resampler,
  db_to_gain, gain_to_db, db_to_gain_f32, gain_to_db_f32, bessel_i0, i16_to_f32, i24_to_f32,
  hard_clip_sample, soft_clip_sample, peak, rms
)
use std.audio (
  AudioConfig, AudioBlock, AUDIO_FORMAT_S16_LE, f32_to_s16, f32_to_s32, s16_to_f32, s32_to_f32,
  f32_to_bits, f32_from_bits, audio_format_bytes
)
use std.rt (to_f32, to_f64, to_int, f64_to_int)

@realtime
fn fi(x: F32) -> Int {
  f64_to_int(to_f64(x))
}

/* Every stdlib function marked @realtime (std.dsp scalar/per-sample API, std.audio
   conversions and AudioBlock access) must be callable from a @realtime root. */
struct Chain {
  bq: Biquad
  sm: OnePole
  dc: DcBlocker
  di: Dither
}

@realtime
fn coeffs(sr: F64) -> F64 {
  var acc = 0.0
  let cs: [BiquadCoeffs; 9] = [
    BiquadCoeffs.identity(), BiquadCoeffs.lowpass(sr, 1000.0, 0.707), BiquadCoeffs.highpass(sr, 1000.0, 0.707),
    BiquadCoeffs.bandpass(sr, 1000.0, 1.0), BiquadCoeffs.notch(sr, 1000.0, 1.0), BiquadCoeffs.allpass(sr, 1000.0, 1.0),
    BiquadCoeffs.peaking(sr, 1000.0, 1.0, 6.0), BiquadCoeffs.low_shelf(sr, 200.0, 0.707, 3.0),
    BiquadCoeffs.high_shelf(sr, 5000.0, 0.707, -3.0)
  ]
  var i: USize = 0usize
  while i < 9usize {
    acc += cs[i].magnitude(sr, 1000.0) + cs[i].magnitude_db(sr, 100.0) * 0.0
    i += 1usize
  }
  acc
}

@realtime
fn per_sample(inout c: Chain, x: F32) -> F32 {
  var y = c.bq.process(x)
  let _ = c.bq.process_f64(to_f64(x))
  y = c.sm.process(y)
  c.sm.set_value(c.sm.value())
  let _ = c.sm.coefficient()
  y = c.dc.process(y)
  let _ = c.di.tpdf()
  let q = c.di.quantize_i16(y) + c.di.quantize_i24(y) * 0i32
  y = hard_clip_sample(y, 0.9f32) + soft_clip_sample(y) * 0.0f32 + i16_to_f32(q) * 0.0f32 + i24_to_f32(q) * 0.0f32
  y * db_to_gain_f32(0.0f32) + to_f32(db_to_gain(0.0) + gain_to_db(1.0) + to_f64(gain_to_db_f32(1.0f32)) + bessel_i0(0.0) - 1.0)
}

@realtime
fn per_block(inout c: Chain, ref xs: List[F32], ref blk: AudioBlock, ref fft: RealFft, ref fft32: RealFftF32, ref rs: Resampler) -> Int {
  c.bq.set_coeffs(BiquadCoeffs.identity())
  c.bq.reset()
  c.dc.reset()
  var i = 0
  while i < blk.frames {
    let s = per_sample(inout c, blk.get(i, 0))
    blk.set(i, 0, s)
    i += 1
  }
  let cfg = AudioConfig.new(AUDIO_FORMAT_S16_LE, 2, 48000).with_period(256, 2)
  let conv = to_int(f32_to_s16(0.5f32)) + to_int(f32_to_s32(0.0f32)) + fi(s16_to_f32(16384i32) * 2.0f32) + fi(s32_to_f32(0i32))
  let bits = to_int(f32_to_bits(f32_from_bits(0x3f800000u32)))
  let sizes = cfg.frame_bytes() + audio_format_bytes(AUDIO_FORMAT_S16_LE) + to_int(fft.bins()) + to_int(fft32.bins())
  let rsz = to_int(rs.latency()) * 0 + to_int(rs.max_output_len(0usize)) * 0 + bits * 0
  conv + sizes + rsz + fi(peak(xs) + rms(xs))
}

fn main() io -> Unit {
  var c = Chain(bq: Biquad.new(BiquadCoeffs.lowpass(48000.0, 1000.0, 0.707)), sm: OnePole.smoother(48000.0, 5.0), dc: DcBlocker.new(48000.0, 10.0), di: Dither.new(1u64))
  let _ = OnePole.lowpass(48000.0, 100.0)
  var xs: List[F32] = List.empty()
  xs.push(1.0f32)
  xs.push(-1.0f32)
  let fft = RealFft.new(16usize) else panic("fft")
  let fft32 = RealFftF32.new(16usize) else panic("fft32")
  let rs = Resampler.new(48000u32, 44100u32, 1) else panic("rs")
  var n = 0
  var i = 0
  while i < 64 {
    let x = if i % 2 == 0 { 0.5f32 } else { -0.5f32 }
    let y = per_sample(inout c, x)
    if y == y && y > -2.0f32 && y < 2.0f32 {
      n += 1
    }
    i += 1
  }
  println("{coeffs(48000.0) > 0.0} {n} {fft.bins()} {fft32.bins()} {rs.latency() >= 0usize} {fi(peak(xs))}")
}
"""


def expect_e1901(name, src, *needles, fix=None):
    rc, ds = diags(name, src)
    rt = [d for d in ds if d.get("code") == "E1901"]
    msgs = " | ".join(d.get("message", "") for d in rt)
    good = rc != 0 and len(rt) >= 1 and all(any(n in d.get("message", "") for d in rt) for n in needles)
    if good and fix is not None:
        texts = [e.get("new_text", "") for d in rt for fx in d.get("fixes", []) for e in fx.get("edits", [])]
        good = any(fix in t for t in texts)
        if not good:
            msgs += f" (fix texts: {texts})"
    other = [d.get("code") for d in ds if d.get("code") != "E1901" and d.get("severity") == "error"]
    if other:
        good = False
        msgs += f" (unexpected errors: {other})"
    check(good, name, msgs or f"rc={rc}, diags={ds}")
    return rt


def expect_clean_run(name, src, expect_out):
    path = write(name, src)
    binp = os.path.join(WORK, name)
    b = run([SWEAT, "build", path, "--no-cache", "-o", binp, "--human"], timeout=120)
    if b.returncode != 0:
        check(False, name, b.stderr.strip()[:2000])
        return
    r = run([binp])
    check(r.returncode == 0 and r.stdout.strip() == expect_out, name, f"rc={r.returncode} out={r.stdout!r}")


POSITIVE = """use std.io
use std.ring (RingBuf)
use std.thread (AtomicInt)
use std.math (sqrt, abs, sin)

struct Biquad {
  b0: F64
  b1: F64
  a1: F64
  z1: F64
}

trait Gain {
  fn apply(ref self, x: F64) -> F64
}

struct Half {
  k: F64
}

impl Gain for Half {
  fn apply(ref self, x: F64) -> F64 {
    x * self.k
  }
}

@realtime
fn gain(x: F64, g: F64) -> F64 {
  x * g
}

fn clamp[T: Ord](v: T, lo: T, hi: T) -> T {
  if v < lo {
    lo
  } else if v > hi {
    hi
  } else {
    v
  }
}

@realtime
fn process(inout buf: [F64; 64], g: F64) -> Unit {
  var i: USize = 0usize
  while i < 64usize {
    buf[i] = clamp(gain(buf[i], g), 0.0, 1.0)
    i += 1usize
  }
}

@realtime
fn step(inout f: Biquad, x: F64) -> F64 {
  let y = f.b0 * x + f.z1
  f.z1 = f.b1 * x - f.a1 * y
  y
}

@realtime
fn push_samples(ref q: RingBuf[Int], n: Int) -> Int {
  var sent = 0
  var i = 0
  while i < n {
    if q.try_push(i) {
      sent += 1
    }
    i += 1
  }
  if q.is_full() {
    sent += 1000
  }
  match q.try_pop() {
    .some(v) {
      sent + v
    }
    .none {
      sent
    }
  }
}

@realtime
fn counters(ref c: AtomicInt) -> Int {
  let _ = c.fetch_add(1)
  c.store(c.load() + 1)
  let r = if c.compare_exchange(2, 3) { 1 } else { 0 }
  r
}

@realtime
fn mathy(x: F64) -> F64 {
  sqrt(abs(x)) + sin(x)
}

@realtime
fn apply_twice(f: fn(Int) -> Int, x: Int) -> Int {
  x + 1
}

fn twice(f: fn(Int) -> Int, x: Int) -> Int {
  f(f(x))
}

fn sq(v: Int) -> Int {
  v * v
}

@realtime
fn sum_arr(ref xs: [Int; 8]) -> Int {
  var s = 0
  for i in 0..8 {
    s += xs[i]
  }
  let cube = fn(v: Int) v * v * v
  s + cube(2) + twice(sq, 2) + twice(fn(v: Int) v + 1, 0)
}

@realtime
fn via_dyn(g: dyn Gain, x: F64) -> F64 {
  g.apply(x)
}

@realtime_assume
fn audited_log(ref xs: List[Int]) -> Int {
  to_int_len(xs.len())
}

fn to_int_len(n: USize) -> Int {
  if n > 0usize { 1 } else { 0 }
}

@realtime
fn uses_assumed(ref xs: List[Int]) -> Int {
  audited_log(ref xs)
}

fn main() io -> Unit {
  var buf: [F64; 64] = [1.0; 64]
  process(inout buf, 0.5)
  var f = Biquad(b0: 1.0, b1: 0.5, a1: 0.25, z1: 0.0)
  let y = step(inout f, 1.0)
  let q: RingBuf[Int] = RingBuf.new(8usize)
  let c = AtomicInt.new(0)
  let xs: [Int; 8] = [1, 2, 3, 4, 5, 6, 7, 8]
  let h = Half(k: 0.5)
  let d: dyn Gain = ref h
  var l: List[Int] = List.empty()
  l.push(1)
  io.println("{push_samples(q, 3)} {counters(c)} {sum_arr(xs)} {mathy(4.0) > 1.0} {y > 0.0} {via_dyn(d, 4.0) == 2.0} {buf[0] == 0.5} {uses_assumed(l)} {apply_twice(sq, 1)}")
}
"""


def neg(name, body, *needles, fix=None, imports=""):
    src = "use std.io\n" + imports + body + "\nfn main() io -> Unit {\n  io.println(\"x\")\n}\n"
    return expect_e1901(name, src, *needles, fix=fix)


def main():
    global SWEAT
    if "--compiler" in sys.argv[1:-1]:
        SWEAT = os.path.abspath(sys.argv[sys.argv.index("--compiler") + 1])
    if not os.path.exists(SWEAT):
        print(f"compiler not found: {SWEAT}")
        return 1
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK, exist_ok=True)
    print("=== Real-time safety (@realtime / E1901) ===")

    expect_clean_run("rt_positive", POSITIVE, "3 1 62 true true true true 1 2")
    expect_clean_run("rt_std_dsp_audio", STD_DSP_AUDIO, "true 64 9 9 true 1")

    # Structural equality calls element Eq methods through the recorded
    # plan, even though the binary node has no callee symbol of its own.
    expect_e1901("rt_structural_eq_alloc", """struct A {
  s: String
}
impl Eq for A {
  fn eq(ref self, ref o: A) -> Bool {
    let x = "a" + "b"
    self.s == o.s && x.len() == 2usize
  }
}
@realtime
fn check(ref a: [A; 1], ref b: [A; 1]) -> Bool {
  a == b
}
fn main() -> Unit {
}
""", "reaches `A.eq`, which concatenates strings", "(via `check` -> `A.eq`)")
    expect_e1901("rt_structural_eq_tuple_alloc", """struct A {
  s: String
}
impl Eq for A {
  fn eq(ref self, ref o: A) -> Bool {
    let x = "a" + "b"
    self.s == o.s && x.len() == 2usize
  }
}
@realtime
fn check(ref a: (A, Int), ref b: (A, Int)) -> Bool {
  a == b
}
fn main() -> Unit {
}
""", "reaches `A.eq`, which concatenates strings", "(via `check` -> `A.eq`)")
    expect_clean_run("rt_structural_eq_pure", """struct V {
  x: Int
  y: Int
}
impl Eq for V {
  fn eq(ref self, ref o: V) -> Bool {
    self.x == o.x && self.y == o.y
  }
}
@realtime
fn check(ref a: [V; 1], ref b: [V; 1]) -> Bool {
  a == b
}
fn main() {
  assert check([V(x: 1, y: 2)], [V(x: 1, y: 2)])
  assert !check([V(x: 1, y: 2)], [V(x: 1, y: 3)])
}
""", "")
    expect_e1901("rt_std_dsp_list_block", """use std.dsp (Biquad, apply_gain)

@realtime
fn blk(inout b: Biquad, inout buf: List[F32]) -> Unit {
  b.process_block(inout buf)
}

@realtime
fn gain(inout buf: List[F32]) -> Unit {
  apply_gain(inout buf, 0.5f32)
}

fn main() -> Unit {
}
""", "`Biquad.process_block`, which writes through a `List` element", "`apply_gain`, which writes through a `List` element")

    # The root is never called from main. Following it must materialize the
    # generic library body, retain its source location and report the chain.
    rt = neg("rt_generic_library", """
fn step(a: Int, b: Int) -> Int { a + b }

fn through[T](ref xs: List[T], seed: T, f: fn(T, T) -> T) -> USize {
  scan(xs, seed, f).len()
}

@realtime
fn evaluate(ref xs: List[Int]) -> USize {
  through(xs, 0, step)
}
""", "via `evaluate` -> `through` -> `scan`", imports="use std.collections (scan)\n")
    check(any(note.get("span", {}).get("file") == "<std>/collections.swt"
              for d in rt for note in d.get("notes", [])),
          "generic call-chain note keeps the library source", str(rt))

    # Loading a library with realtime roots must never hide errors in an
    # unused user function, at either parsing or type-checking time.
    for name, expr, code in (("parse", "1 +", "E0200"), ("type", "true", "E0601")):
        rc, ds = diags("rt_unused_" + name, """use std.dsp (db_to_gain)
fn unused() -> Int { %s }
fn main() -> Unit { let _ = db_to_gain(0.0) }
""" % expr)
        check(rc == 1 and any(d.get("code") == code and d["primary"]["start"]["line"] == 2
                              for d in ds), "unused function " + name + " error", str(ds))

    # --- allocation ---
    neg("alloc_direct_push", """
@realtime
fn cb(inout xs: List[Int]) -> Unit {
  xs.push(1)
}
""", "realtime function `cb` calls `List.push`, which may allocate")
    rt = neg("alloc_two_levels", """
fn helper2(inout xs: List[Int]) -> Unit {
  xs.push(1)
}

fn helper1(inout xs: List[Int]) -> Unit {
  helper2(inout xs)
}

@realtime
fn cb(inout xs: List[Int]) -> Unit {
  helper1(inout xs)
}
""", "calls `List.push`, which may allocate (via `cb` -> `helper1` -> `helper2`)", fix="@realtime_assume\n")
    check(bool(rt) and any("helper2" in n.get("message", "") for d in rt for n in d.get("notes", [])),
          "call-chain note points at the offending call", str(rt))
    neg("alloc_interpolation", """
@realtime
fn cb(x: Int) -> Int {
  let s = "v={x}"
  x
}
""", "realtime function `cb`")
    neg("alloc_string_concat", """
@realtime
fn cb(ref a: String, ref b: String) -> Bool {
  let s = a + b
  s.len() > 0usize
}
""", "concatenates strings")
    neg("alloc_capturing_closure", """
fn call(f: fn(Int) -> Int) -> Int {
  f(1)
}

@realtime
fn cb(k: Int) -> Int {
  call(fn(v: Int) v + k)
}
""", "creates a capturing closure")
    neg("alloc_list_cow_write", """
@realtime
fn cb(inout xs: List[Int]) -> Unit {
  xs[0usize] = 1
}
""", "copy-on-write")
    neg("alloc_box_new", """
@realtime
fn cb() -> Int {
  let b = Box.new(1)
  b.get()
}
""", "`Box.new`")

    # --- deallocation ---
    neg("free_assign_heap_value", """
@realtime
fn cb(inout s: String, ref t: String) -> Unit {
  s = t
}
""", "overwrites a heap-owning value")
    neg("free_owned_param", """
@realtime
fn cb(s: String) -> USize {
  s.len()
}
""", "takes a heap-owning parameter by value", fix="ref ")
    neg("free_drop_ring_result", """
@realtime
fn cb(ref q: RingBuf[String]) -> Bool {
  let item = q.try_pop()
  item.is_some()
}
""", "drops the owned result of `RingBuf.try_pop`", imports="use std.ring (RingBuf)\n")

    # --- io / async / effects ---
    neg("io_effect", """
@realtime
fn cb() io -> Unit {
  io.println("tick")
}
""", "has the `io` effect")
    neg("io_indirect", """
fn log() io -> Unit {
  io.println("tick")
}

fn mid() io -> Unit {
  log()
}

@realtime
fn cb() io -> Unit {
  mid()
}
""", "realtime function `cb`")
    neg("async_effect", """
fn wait() async -> Int {
  1
}

@realtime
fn cb() async -> Int {
  wait()
}
""", "has the `async` effect")
    neg("user_effect_handle", """
effect Next {
  fn get() -> Int
}

fn ask() Next -> Int {
  perform Next.get()
}

@realtime
fn cb() -> Int {
  handle {
    ask()
  } with Next {
    fn get(resume) {
      let x = resume(3)
      x + 1
    }
  }
}
""", "installs an effect handler")

    # --- blocking syscalls / locks ---
    neg("block_thread_join", """
@realtime
fn cb(ref t: Thread) -> Int {
  t.join()
}
""", "`Thread.join`", imports="use std.thread (Thread)\n")
    neg("inline_asm", """
@realtime
fn cb() unsafe -> Unit {
  asm!("nop")
}
""", "contains inline assembly")
    neg("block_sync_mutex", """
use std.thread (SyncMutex)

@realtime
fn cb(ref m: SyncMutex[Int]) -> Int {
  m.lock()
  let v = m.get()
  m.unlock()
  v
}
""", "which may block")

    # --- extern C ---
    neg("extern_unmarked", """
extern "C" {
  fn usleep(us: U32) -> I32
}

@realtime
fn cb() unsafe -> I32 {
  usleep(10u32)
}
""", "calls extern function `usleep`, which is not marked `@realtime_assume`", fix="@realtime_assume\n")
    rc, ds = diags("extern_assumed", """use std.io
extern "C" {
  @realtime_assume
  fn lrint(x: F64) -> I64
}

@realtime
fn cb(x: F64) unsafe -> I64 {
  lrint(x)
}

fn main() io -> Unit {
  io.println("x")
}
""")
    check(not any(d.get("code") == "E1901" for d in ds), "extern marked @realtime_assume is accepted", str(ds))

    # --- generics, dyn, closures, recursion ---
    # A generic member node must never qualify an unrelated function
    # whose symbol has the same numeric ID.
    collision = """module names
fn pad() { let _ = List.from([%s]) }
struct Pocket[T] { x: T }
impl[T] Pocket[T] { fn get(ref self) -> T { self.x } }
fn plain0(inout xs: List[Int]) { xs.push(1) }
@realtime
fn callback(inout xs: List[Int]) { plain0(inout xs) }
""" % ",".join(["0"] * 127)
    rt = expect_e1901("method_owner", collision, "via `callback` -> `plain0`")
    check(any(n["message"].startswith("`plain0` calls `List.push`") for d in rt for n in d["notes"]),
          "realtime call-site note uses the free function name", str(rt))
    neg("generic_instantiation", """
fn grow[T](inout xs: List[T], v: T) -> Unit {
  xs.push(v)
}

@realtime
fn cb(inout xs: List[Int]) -> Unit {
  grow(inout xs, 1)
}
""", "calls `List.push`, which may allocate (via `cb` -> `grow`)")
    neg("dyn_trait_any_impl", """
trait Render {
  fn draw(ref self) -> USize
}

struct Fast {
  n: USize
}

struct Slow {
  n: Int
}

impl Render for Fast {
  fn draw(ref self) -> USize {
    self.n
  }
}

impl Render for Slow {
  fn draw(ref self) -> USize {
    let s = "n={self.n}"
    s.len()
  }
}

@realtime
fn cb(r: dyn Render) -> USize {
  r.draw()
}

fn wire() -> USize {
  let f = Fast(n: 1usize)
  let s = Slow(n: 2)
  let a: dyn Render = ref f
  let b: dyn Render = ref s
  a.draw() + b.draw()
}
""", "`Slow.draw`")
    neg("closure_fn_ref_arg", """
fn bump(inout xs: List[Int], v: Int) -> Int {
  xs.push(v)
  v
}

fn noisy(v: Int) -> Int {
  let s = "{v}"
  v
}

fn apply(f: fn(Int) -> Int, x: Int) -> Int {
  f(x)
}

@realtime
fn cb(x: Int) -> Int {
  apply(noisy, x)
}
""", "realtime function `cb`", "noisy")
    neg("closure_param_unverifiable", """
@realtime
fn cb(f: fn(Int) -> Int) -> Int {
  f(1)
}
""", "calls a function parameter")
    neg("recursion_chain", """
fn walk(n: Int) -> Int {
  if n == 0 {
    let s = "done {n}"
    return 0
  }
  walk(n - 1)
}

@realtime
fn cb() -> Int {
  walk(3)
}
""", "via `cb` -> `walk`")

    # --- the attribute on a method and inspect / effect-set JSON ---
    src = POSITIVE
    path = write("rt_inspect", src)
    r = run([SWEAT, "inspect", path, "--json"])
    check(r.returncode == 0 and '"realtime":"checked"' in r.stdout.replace(" ", "")
          and '"realtime":"assumed"' in r.stdout.replace(" ", ""),
          "inspect --json reports realtime checked/assumed", r.stdout[:400] + r.stderr[:400])
    r = run([SWEAT, "query", "effect_set", path])
    try:
        fns = {f["name"]: f.get("realtime") for f in json.loads(r.stdout)["functions"]}
        ok = fns.get("process") == "checked" and fns.get("audited_log") == "assumed" and fns.get("main") is None
    except (ValueError, KeyError) as exc:
        ok, fns = False, f"{exc}: {r.stdout[:300]}"
    check(ok, "query effect_set reports realtime contract", str(fns))
    r = run([SWEAT, "explain", "E1901", "--json"])
    check(r.returncode == 0 and "realtime" in r.stdout, "explain E1901", r.stdout[:300] + r.stderr[:300])

    shutil.rmtree(WORK, ignore_errors=True)
    print(f"\nResults: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
