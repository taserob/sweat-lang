#!/usr/bin/env python3
"""std.math F32 accuracy + std.dsp reference suite.

  1. tests/fixtures/dsp/f32_accuracy.swt evaluates every F32 std.math function on
     ~1.9M inputs: IEEE edge cases (signed zeros, subnormals, inf, NaN, huge trig
     arguments) and random bit patterns. Results are compared with a float64
     (numpy/Python) reference to report max ULP error per function. Exactly
     rounded functions (sqrt, fma, rounding, min/max, ...) must match bit for bit.
     F64 extras (exp2, sincos, copysign, lerp, fract, clamp, hardware sqrt) are
     checked as well. math_nan.swt checks generated NaN signs, input payloads
     and signed zero directly on each target.
  2. tests/fixtures/dsp/dsp_reference.swt dumps std.dsp outputs that are checked
     against scipy.signal (RBJ biquad designs, freqz, lfilter, get_window),
     numpy.fft (fft/ifft/rfft/irfft), an independent float64 polyphase reference
     plus sine SNR / stop-band levels for the resampler, and TPDF statistics.
  3. tests/fixtures/dsp/dsp_no_alloc.swt asserts zero heap allocations across all
     per-sample/per-block std.dsp paths.
The numerical harnesses must produce bit-identical output on x86-64 (debug and release)
and Wasm32 (node WASI); AArch64 is cross-compiled (and run when qemu-aarch64 is
available).
"""

import argparse
import math
import os
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict

from elf_checks import assert_zero_libc_pie

try:
    import numpy as np
    from scipy import signal
    from scipy.special import i0 as scipy_i0
except ImportError as e:  # pragma: no cover
    print(f"SKIP: numpy/scipy unavailable ({e})")
    sys.exit(0)

np.seterr(all="ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures", "dsp")
NODE = shutil.which("node")
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def build(compiler, src, out, extra=()):
    r = subprocess.run([compiler, "build", src, "-o", out, "--human", *extra],
                       capture_output=True, text=True, timeout=600)
    return r.returncode == 0, r.stdout + r.stderr


def run_native(path):
    return subprocess.run([path], capture_output=True, text=True, timeout=600)


WASM_RUNNER = """
const {WASI} = require('node:wasi');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const wasi = new WASI({version: 'preview1', returnOnExit: true});
process.exitCode = wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
"""


def run_targets(compiler, td, name, src):
    """Build/run release native; returns stdout. Checks debug, wasm32 and aarch64 parity."""
    native = os.path.join(td, name)
    ok, log = build(compiler, src, native, ["--release"])
    check(ok, f"{name}: x86-64 release build", log[-2000:])
    if not ok:
        return None
    r = run_native(native)
    check(r.returncode == 0, f"{name}: x86-64 run", r.stderr[-2000:])
    out = r.stdout
    dbg = native + "_dbg"
    ok, log = build(compiler, src, dbg)
    if ok:
        r = run_native(dbg)
        check(r.returncode == 0 and r.stdout == out, f"{name}: debug build output bit-identical to release")
    else:
        check(False, f"{name}: debug build", log[-2000:])
    if NODE:
        wasm = native + ".wasm"
        ok, log = build(compiler, src, wasm, ["--target", "wasm32", "--release"])
        check(ok, f"{name}: wasm32 build", log[-2000:])
        if ok:
            r = subprocess.run([NODE, "--no-warnings", "-e", WASM_RUNNER, wasm],
                               capture_output=True, text=True, timeout=600)
            check(r.returncode == 0 and r.stdout == out, f"{name}: wasm32 (node WASI) output bit-identical to x86-64",
                  r.stderr[-2000:])
    else:
        print("  [SKIP] node not found: wasm32 parity")
    a64 = native + "_a64"
    ok, log = build(compiler, src, a64, ["--target", "aarch64-linux", "--release"])
    check(ok, f"{name}: aarch64-linux cross-build", log[-2000:])
    if ok:
        elf_ok, why = assert_zero_libc_pie(a64)
        check(elf_ok, f"{name}: aarch64 binary is a zero-libc static PIE", why)
        if QEMU_A64:
            r = subprocess.run([QEMU_A64, a64], capture_output=True, text=True, timeout=1200)
            check(r.returncode == 0 and r.stdout == out, f"{name}: aarch64 (qemu) output bit-identical to x86-64",
                  r.stderr[-2000:])
    return out


# ---------------------------------------------------------------- F32 accuracy

NAMES = {0: "sqrt", 1: "cbrt", 2: "exp", 3: "exp2", 4: "ln", 5: "log2", 6: "log10", 7: "sin", 8: "cos",
         9: "tan", 10: "atan", 11: "asin", 12: "acos", 13: "floor", 14: "ceil", 15: "trunc", 16: "round",
         17: "fract", 18: "sincos.sin", 19: "sincos.cos", 20: "abs", 30: "pow", 31: "atan2", 32: "hypot",
         33: "min", 34: "max", 35: "copysign", 40: "fma", 41: "lerp"}
EXACT = {0, 13, 14, 15, 16, 17, 20, 33, 34, 35, 40}


def ulp32(v):
    v = abs(v)
    if v == 0 or not math.isfinite(v):
        return 2.0 ** -149
    e = max(math.frexp(v)[1] - 1, -126)
    return 2.0 ** (min(e, 127) - 23)


def round_f32_exact(a, b, c):
    """Correctly rounded fma(a, b, c) in float32 via exact rationals (finite inputs)."""
    from fractions import Fraction
    q = Fraction(a) * Fraction(b) + Fraction(c)
    if q == 0:
        return None
    s = -1 if q < 0 else 1
    q = abs(q)
    e = q.numerator.bit_length() - q.denominator.bit_length()
    if Fraction(2) ** e > q:
        e -= 1
    e = max(e, -126)
    sc = Fraction(2) ** (23 - e)
    m = q * sc
    mi = m.numerator // m.denominator
    rem = m - mi
    if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and mi % 2 == 1):
        mi += 1
    v = Fraction(mi) / sc
    if v >= Fraction(2) ** 128:
        return np.float64(s * np.inf)
    return np.float64(s * float(v))


def ref32(i, a, b, c):
    a64, b64, c64 = float(a), float(b), float(c)
    with np.errstate(all="ignore"):
        if i == 0: return np.sqrt(np.float64(a64))
        if i == 1: return np.cbrt(np.float64(a64))
        if i == 2: return np.exp(np.float64(a64))
        if i == 3: return np.exp2(np.float64(a64))
        if i == 4: return np.log(np.float64(a64))
        if i == 5: return np.log2(np.float64(a64))
        if i == 6: return np.log10(np.float64(a64))
        if i in (7, 18): return np.sin(np.float64(a64))
        if i in (8, 19): return np.cos(np.float64(a64))
        if i == 9: return np.tan(np.float64(a64))
        if i == 10: return np.arctan(np.float64(a64))
        if i == 11: return np.arcsin(np.float64(a64))
        if i == 12: return np.arccos(np.float64(a64))
        if i == 13: return np.floor(np.float64(a64))
        if i == 14: return np.ceil(np.float64(a64))
        if i == 15: return np.trunc(np.float64(a64))
        if i == 16: return math.copysign(math.floor(abs(a64) + 0.5), a64) if math.isfinite(a64) else a64
        if i == 17:
            if not math.isfinite(a64): return math.nan
            r = np.float32(np.float64(a64) - np.floor(np.float64(a64)))
            return float(np.float32(0.99999994)) if r >= 1 else float(r)
        if i == 20: return abs(a64)
        if i == 30:
            try:
                return math.pow(a64, b64)
            except (OverflowError, ValueError):
                return float(np.power(np.float64(a64), np.float64(b64)))
        if i == 31: return float(np.arctan2(np.float64(a64), np.float64(b64)))
        if i == 32: return float(np.hypot(np.float64(a64), np.float64(b64)))
        if i in (33, 34):
            if math.isnan(a64): return b64
            if math.isnan(b64): return a64
            if a64 == b64:
                neg = (math.copysign(1, a64) < 0 or math.copysign(1, b64) < 0) if i == 33 else \
                      (math.copysign(1, a64) < 0 and math.copysign(1, b64) < 0)
                return math.copysign(a64, -1.0 if neg else 1.0)
            return min(a64, b64) if i == 33 else max(a64, b64)
        if i == 35: return math.copysign(a64, b64)
        if i == 40:
            if not (math.isfinite(a64) and math.isfinite(b64) and math.isfinite(c64)):
                return float(np.float32(a64 * b64 + c64))
            r = round_f32_exact(a64, b64, c64)
            return a64 * b64 + c64 if r is None else float(r)
        if i == 41: return a64 + c64 * (b64 - a64)
    raise ValueError(i)


def f32v(u):
    return np.array([u], dtype=np.uint32).view(np.float32)[0]


def f64v(u):
    return np.array([u], dtype=np.uint64).view(np.float64)[0]


def analyze_f32(out):
    stats = {}
    bad = []
    f64_lines = []
    rows = []
    for line in out.splitlines():
        p = line.split()
        if p[0] == "d":
            f64_lines.append(p[1:])
        else:
            rows.append([int(v) for v in p])
    data = np.array(rows, dtype=np.uint64)
    cols = [data[:, k].astype(np.uint32).view(np.float32) for k in range(1, 5)]
    for k, i in enumerate(data[:, 0].astype(int).tolist()):
        a, b, c, r = cols[0][k], cols[1][k], cols[2][k], cols[3][k]
        rv = ref32(i, a, b, c)
        st = stats.setdefault(i, [0, 0.0, None, 0])
        st[0] += 1
        if math.isnan(rv) or np.isnan(r):
            if not (math.isnan(rv) and np.isnan(r)):
                bad.append((NAMES[i], a, b, c, r, rv))
            else:
                st[3] += 1
            continue
        cr = np.float32(rv)
        if cr == r and (cr != 0 or np.signbit(cr) == np.signbit(r)):
            st[3] += 1
            e = 0.0 if i in EXACT or not (math.isfinite(rv) and np.isfinite(r)) else abs(float(r) - rv) / ulp32(rv)
        else:
            if i in EXACT or (i == 41 and c in (0, 1)) or (cr == 0 and r == 0):
                bad.append((NAMES[i], a, b, c, r, rv))
                continue
            if not np.isfinite(r):
                e = abs(2.0 ** 128 - abs(rv)) / 2.0 ** 104 if abs(rv) > 3e38 else 1e9
            else:
                e = abs(float(r) - rv) / ulp32(rv)
        if e > st[1]:
            st[1], st[2] = e, (a, b, c, r, rv)
    print("    function       cases   max ULP   correctly rounded")
    for i in sorted(stats):
        n, mx, _, okc = stats[i]
        print(f"    {NAMES[i]:<12} {n:7d}  {mx:8.4f}   {100.0 * okc / n:8.4f}%")
    check(not bad, "F32: special cases (NaN/inf/signed zero/exact results) match C99/IEEE",
          "; ".join(map(repr, bad[:10])))
    worst = max(st[1] for i, st in stats.items() if i not in EXACT)
    check(worst < 0.51, f"F32: transcendental max error {worst:.4f} ULP (< 0.51)",
          repr([(NAMES[i], st[1], st[2]) for i, st in stats.items() if st[1] >= 0.51]))
    check(all(stats[i][1] == 0.0 for i in EXACT), "F32: sqrt/fma/floor/ceil/trunc/round/fract/abs/min/max/copysign exact")
    check(len(stats) == len(NAMES), "F32: every function covered")
    # mpmath spot checks of huge-argument trig reduction (independent of libm)
    try:
        import mpmath
        mpmath.mp.prec = 300
        worst_big = 0.0
        for line in out.splitlines():
            p = line.split()
            if p[0] in ("7", "8") and int(p[1]) & 0x7f800000 >= 0x5f000000 and int(p[1]) & 0x7f800000 != 0x7f800000:
                x = f32v(int(p[1]))
                ref = float((mpmath.sin if p[0] == "7" else mpmath.cos)(mpmath.mpf(float(x))))
                worst_big = max(worst_big, abs(float(f32v(int(p[4]))) - ref) / ulp32(ref))
        check(worst_big < 0.51, f"F32: sin/cos for |x| >= 2^63 vs mpmath: max {worst_big:.4f} ULP")
    except ImportError:
        print("  [SKIP] mpmath unavailable")
    # F64 extras
    worst = defaultdict(float)
    okx = True
    for p in f64_lines:
        i = int(p[0])
        x, r = f64v(int(p[1])), f64v(int(p[4]))
        if i == 50:
            ref = float(np.exp2(np.float64(x)))
            if ref != 0 and math.isfinite(ref):
                worst["exp2"] = max(worst["exp2"], abs(r - ref) / max(math.ulp(ref), 5e-324))
        elif i in (51, 52):
            okx &= p[2] == "true"
            ref = math.sin(x) if i == 51 else math.cos(x)
            worst["sincos"] = max(worst["sincos"], abs(r - ref) / math.ulp(ref))
        elif i == 53:
            okx &= f64v(int(p[4])) == math.copysign(x, f64v(int(p[2])))
        elif i == 54:
            y, t = f64v(int(p[2])), f64v(int(p[3]))
            okx &= abs(r - (x + t * (y - x))) <= 4 * math.ulp(max(abs(x), abs(y)))
        elif i == 55:
            okx &= 0 <= r < 1 and abs((x - math.floor(x)) - r) <= math.ulp(1.0)
        elif i == 56:
            okx &= r == min(1.0, max(-1.0, x))
        elif i == 57:
            okx &= (math.isnan(r) if x < 0 else r == math.sqrt(x))
    check(okx, "F64 extras: copysign/lerp/fract/clamp exact, sincos == (sin, cos), sqrt correctly rounded")
    check(worst["exp2"] <= 1.0 and worst["sincos"] <= 2.0,
          f"F64 extras: exp2 max {worst['exp2']:.2f} ULP, sincos (bit-identical to sin/cos) max {worst['sincos']:.2f} ULP")


# ---------------------------------------------------------------- std.dsp

def rbj(kind, fs, f0, q, g):
    a_ = 10 ** (g / 40)
    w0 = 2 * math.pi * f0 / fs
    cw, sw = math.cos(w0), math.sin(w0)
    al = sw / (2 * q)
    if kind == 0: b, a = [(1 - cw) / 2, 1 - cw, (1 - cw) / 2], [1 + al, -2 * cw, 1 - al]
    elif kind == 1: b, a = [(1 + cw) / 2, -(1 + cw), (1 + cw) / 2], [1 + al, -2 * cw, 1 - al]
    elif kind == 2: b, a = [al, 0, -al], [1 + al, -2 * cw, 1 - al]
    elif kind == 3: b, a = [1, -2 * cw, 1], [1 + al, -2 * cw, 1 - al]
    elif kind == 4: b, a = [1 - al, -2 * cw, 1 + al], [1 + al, -2 * cw, 1 - al]
    elif kind == 5: b, a = [1 + al * a_, -2 * cw, 1 - al * a_], [1 + al / a_, -2 * cw, 1 - al / a_]
    else:
        sa = 2 * math.sqrt(a_) * al
        if kind == 6:
            b = [a_ * ((a_ + 1) - (a_ - 1) * cw + sa), 2 * a_ * ((a_ - 1) - (a_ + 1) * cw), a_ * ((a_ + 1) - (a_ - 1) * cw - sa)]
            a = [(a_ + 1) + (a_ - 1) * cw + sa, -2 * ((a_ - 1) + (a_ + 1) * cw), (a_ + 1) + (a_ - 1) * cw - sa]
        else:
            b = [a_ * ((a_ + 1) + (a_ - 1) * cw + sa), -2 * a_ * ((a_ - 1) + (a_ + 1) * cw), a_ * ((a_ + 1) + (a_ - 1) * cw - sa)]
            a = [(a_ + 1) - (a_ - 1) * cw + sa, 2 * ((a_ - 1) - (a_ + 1) * cw), (a_ + 1) - (a_ - 1) * cw - sa]
    return np.array(b) / a[0], np.array(a) / a[0]


def analyze_dsp(out):
    L = defaultdict(list)
    for line in out.splitlines():
        p = line.split()
        L[p[0]].append(p[1:])
    # biquads
    x = np.array([f32v(int(a[0])) for a in L["bq_x"]], dtype=np.float32)
    mags, ys = L["bq_mag"], L["bq_y"]
    yi = 0
    max_coef = max_mag = max_y = 0.0
    for ci, c in enumerate(L["bq_case"]):
        case, kind = int(c[0]), int(c[1])
        fs, f0, q, g = (f64v(int(v)) for v in c[2:6])
        co = [f64v(int(v)) for v in c[6:11]]
        b, a = rbj(kind, fs, f0, q, g)
        ref = [b[0], b[1], b[2], a[1], a[2]]
        max_coef = max(max_coef, max(abs(p_ - q_) for p_, q_ in zip(co, ref)) / max(1.0, max(abs(v) for v in ref)))
        _, h = signal.freqz(b, a, worN=np.array([10.0, 100.0, 1000.0, 10000.0, 20000.0]), fs=fs)
        for k in range(5):
            max_mag = max(max_mag, abs(f64v(int(mags[ci * 5 + k][0])) - abs(h[k])) / max(abs(h[k]), 1e-3))
        if case % 7 == 0:
            y = np.array([f32v(int(v[0])) for v in ys[yi:yi + len(x)]], dtype=np.float64)
            yi += len(x)
            yr = signal.lfilter(b, a, x.astype(np.float64))
            max_y = max(max_y, np.max(np.abs(y - yr)) / max(1e-9, np.max(np.abs(yr))))
    n_designs = len(L["bq_case"])
    check(n_designs == 1920 and yi == len(ys) and not L["bq_mismatch"],
          f"biquad: {n_designs} RBJ designs (8 types), process() == process_block() bit-exact")
    check(max_coef < 1e-12, f"biquad: coefficients vs RBJ cookbook (float64) rel err {max_coef:.1e}")
    check(max_mag < 1e-9, f"biquad: magnitude() vs scipy.signal.freqz rel err {max_mag:.1e}")
    check(max_y < 2e-7, f"biquad: TDF-II output vs scipy.signal.lfilter err/peak {max_y:.1e}")
    a = f64v(int(L["op_a"][0][0]))
    yop = np.array([f32v(int(v[0])) for v in L["op_y"]], dtype=np.float64)
    e1 = np.max(np.abs(yop - signal.lfilter([1 - a], [1, -a], x.astype(np.float64))))
    check(abs(a - math.exp(-1000 / (5 * 48000))) < 1e-15 and e1 < 1e-7, f"one-pole smoother vs lfilter err {e1:.1e}")
    r = math.exp(-2 * math.pi * 10 / 48000)
    ydc = np.array([f32v(int(v[0])) for v in L["dc_y"]], dtype=np.float64)
    e2 = np.max(np.abs(ydc - signal.lfilter([1, -1], [1, -r], x.astype(np.float64) + np.float32(0.25))))
    check(e2 < 1e-6, f"DC blocker vs lfilter err {e2:.1e}")

    def cgroups(key, conv):
        d = defaultdict(list)
        for v in L[key]:
            d[int(v[0])].append(complex(float(conv(int(v[1]))), float(conv(int(v[2])))))
        return {k: np.array(v) for k, v in d.items()}

    for pre, conv, tol in (("fft", f64v, 1e-13), ("fft32", f32v, 2e-6)):
        gi, go, gv = cgroups(pre + "_in", conv), cgroups(pre + "_out", conv), cgroups(pre + "_inv", conv)
        worst = max(np.max(np.abs(go[n] - np.fft.fft(gi[n]))) / max(1.0, np.max(np.abs(np.fft.fft(gi[n])))) for n in gi)
        wi = max(np.max(np.abs(gv[n] - gi[n])) for n in gi)
        check(sorted(gi) == [1, 2, 8, 64, 1024, 4096] and worst < 4 * tol and wi < tol,
              f"{pre}: vs numpy.fft.fft err/peak {worst:.1e}, inverse round-trip {wi:.1e} (n=1..4096)")
    for pre, conv, tol in (("rfft", f64v, 1e-13), ("rfft32", f32v, 2e-6)):
        gi, gv = defaultdict(list), defaultdict(list)
        for v in L[pre + "_in"]:
            gi[int(v[0])].append(float(conv(int(v[1]))))
        for v in L[pre + "_inv"]:
            gv[int(v[0])].append(float(conv(int(v[1]))))
        go = cgroups(pre + "_out", conv)
        worst = wi = 0.0
        okb = True
        for n in gi:
            xr = np.array(gi[n])
            okb &= len(go[n]) == n // 2 + 1
            worst = max(worst, np.max(np.abs(go[n] - np.fft.rfft(xr))) / max(1.0, np.max(np.abs(np.fft.rfft(xr)))))
            wi = max(wi, np.max(np.abs(np.array(gv[n]) - np.fft.irfft(go[n], n))))
        check(okb and worst < 4 * tol and wi < tol,
              f"{pre}: vs numpy.fft.rfft err/peak {worst:.1e}, inverse vs irfft {wi:.1e}")
    check(L["fft_bad_size_rejected"][0][0] == "true", "FFT rejects non power-of-two sizes")
    names = ["hann", "hamming", "blackman", "blackmanharris", ("kaiser", 8.6), ("kaiser", 0.5)]
    w = defaultdict(list)
    for k, n, sym, b in L["win"]:
        w[(int(k), int(n), sym)].append(f64v(int(b)))
    we = max(np.max(np.abs(np.array(v) - (signal.get_window(names[k], n, fftbins=(sym == "false")) if n > 1 else 1.0)))
             for (k, n, sym), v in w.items())
    ie = max(abs(f64v(int(b)) - scipy_i0(f64v(int(a_)))) / scipy_i0(f64v(int(a_))) for a_, b in L["i0"])
    check(len(w) == 60 and we < 1e-13, f"windows (Hann/Hamming/Blackman/Blackman-Harris/Kaiser, sym+periodic) vs scipy.signal.get_window err {we:.1e}")
    check(ie < 1e-14, f"bessel_i0 vs scipy.special.i0 rel err {ie:.1e}")
    # resampler
    xs, ysr = L["rs_x"], L["rs_y"]
    xi = yi = 0
    for c, st, cn in zip(L["rs_case"], L["rs_stream"], L["rs_counts"]):
        fin, fout, q, kind, lat = (int(v) for v in c)
        n = 12000
        xx = np.array([f32v(int(v[0])) for v in xs[xi:xi + n]], dtype=np.float64)
        xi += n
        g = math.gcd(fin, fout)
        lr, m = fout // g, fin // g
        nout = -(-n * lr // m)
        half, beta, roll = {0: (8, 6., .8), 1: (16, 8., .87), 2: (32, 10., .92), 3: (64, 12., .95)}[q]
        fc = roll * min(1.0, lr / m)
        hin = math.ceil(half / fc - 1e-6)
        jj = np.arange(nout)
        ip, frac = (jj * m) // lr, ((jj * m) % lr) / lr
        yref = np.zeros(nout)
        norm = np.zeros(nout)
        for k in range(2 * hin):
            d = hin - 1 - k + frac
            idx = ip - hin + 1 + k
            hv = fc * np.sinc(fc * d) * np.i0(beta * np.sqrt(np.clip(1 - (d / hin) ** 2, 0, None))) / np.i0(beta)
            yref += hv * np.where((idx >= 0) & (idx < n), xx[np.clip(idx, 0, n - 1)], 0.0)
            norm += hv
        yref /= norm
        y = np.array([f32v(int(v[0])) for v in ysr[yi:yi + nout]], dtype=np.float64)
        yi += nout
        err = np.max(np.abs(y - yref))
        label = f"resampler {fin}->{fout} q{q}"
        check(hin == lat and int(cn[0]) + int(cn[1]) == nout and st[0] == st[1] and st[2] == "0" and err < 3e-6,
              f"{label} {'noise' if kind == 0 else f'{kind} Hz'}: {nout} samples, latency {lat}, "
              f"streaming (block sizes 1..1000) bit-exact, vs float64 polyphase reference {err:.1e}")
        sl = slice(2 * lat, nout - 2 * lat)
        if 0 < kind < min(fin, fout) / 2 * 0.8:
            ideal = 0.7 * np.sin(2 * np.pi * kind * jj / fout)
            snr = 10 * np.log10(np.sum(ideal[sl] ** 2) / np.sum((y[sl] - ideal[sl]) ** 2))
            check(snr > (120 if q == 3 else 95), f"{label}: {kind} Hz sine SNR {snr:.1f} dB")
        elif kind >= min(fin, fout) / 2:
            lvl = 20 * np.log10(np.sqrt(np.mean(y[sl] ** 2)) / (0.7 / math.sqrt(2)))
            check(lvl < -90, f"{label}: {kind} Hz (above output Nyquist) attenuated to {lvl:.1f} dB")
    check(xi == len(xs) and yi == len(ysr), "resampler: all cases consumed")
    # dither
    d16 = defaultdict(list)
    for v, qv in L["dith16"]:
        d16[f32v(int(v))].append(int(qv))
    okd = True
    for v, qs in d16.items():
        e = np.array(qs) - float(v) * 32768
        okd &= abs(e.mean()) < 0.02 and 0.2 < e.var() < 0.3 and np.max(np.abs(e)) < 1.5
    q24 = np.array([int(v[0]) for v in L["dith24"]])
    e24 = q24 - float(np.float32(0.1)) * 8388608.0
    okd &= abs(e24.mean()) < 0.02 and 0.2 < e24.var() < 0.3
    t = np.array([f64v(int(v[0])) for v in L["tpdf"]])
    check(okd, "TPDF dither: unbiased (|mean err| < 0.02 LSB), total error variance ~1/4 LSB^2, |err| < 1.5 LSB (int16 + int24)")
    check(abs(t.mean()) < 0.01 and abs(t.var() - 1 / 6) < 0.01 and t.min() > -1 and t.max() < 1,
          f"TPDF noise: mean {t.mean():+.4f}, variance {t.var():.4f} (1/6), range (-1, 1)")
    cl = {f32v(int(a_)): (int(b), int(c)) for a_, b, c in L["clip16"]}
    check(L["dith_det"][0][0] == "true" and cl[np.float32(1.5)] == (32767, 8388607) and cl[np.float32(-1.5)] == (-32768, -8388608),
          "dither: deterministic per seed, clips to int16/int24 range")
    # buffers
    il = L["il"][0]
    okb = il[0] == "3" and il[1] == "3" and [f32v(int(v)) for v in il[2:]] == \
        [np.float32(.1), np.float32(-.1), np.float32(.3), np.float32(-.3), np.float32(.3), np.float32(-.3)]
    mc = L["mixclip"][0]
    okb &= mc[0] == "2" and [f32v(int(v)) for v in mc[1:]] == [np.float32(.625), 1, -1, np.float32(.5)]
    okb &= [f32v(int(v)) for v in L["mix"][0]] == [np.float32(.75), np.float32(1.5)]
    h = L["hclip"][0]
    okb &= h[0] == "3" and [f32v(int(v)) for v in h[1:]] == [1, -1, .5, 0]
    prev = None
    for a_, b in L["soft"]:
        xa, ya = float(f32v(int(a_))), float(f32v(int(b)))
        ref = 1.0 if xa >= 3 else -1.0 if xa <= -3 else xa * (27 + xa * xa) / (27 + 9 * xa * xa)
        okb &= abs(ya - ref) < 1e-6 and (prev is None or ya >= prev)
        prev = ya
    pk = L["peakrms"][0]
    okb &= f32v(int(pk[0])) == np.float32(.75) and abs(f32v(int(pk[1])) - math.sqrt((.25 + .5625 + .0625) / 3)) < 1e-7
    check(okb, "interleave/deinterleave, mix, mix+clip, hard/soft clip, peak/rms")
    okg = True
    for a_, b, c in L["db"]:
        db = f64v(int(a_))
        okg &= abs(f64v(int(b)) - 10 ** (db / 20)) <= 4e-15 * 10 ** (db / 20) and f32v(int(c)) == np.float32(10 ** (db / 20))
    for a_, b, c in L["gdb"]:
        g = f64v(int(a_))
        if g == 0:
            okg &= f64v(int(b)) == -math.inf and f32v(int(c)) == -np.inf
        else:
            okg &= abs(f64v(int(b)) - 20 * math.log10(g)) < 1e-12 and abs(f32v(int(c)) - 20 * math.log10(g)) < 1e-5
    okg &= [f32v(int(v)) for v in L["i16f"][0]] == [-1, .5, .5]
    check(okg, "dB <-> gain (F64 within 4e-15, db_to_gain_f32 correctly rounded), int16/int24 -> F32")
    check(L["done"] == [[]], "dsp reference harness completed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    with tempfile.TemporaryDirectory(prefix="sweat_dsp_") as td:
        print("\n=== 1. std.math F32 accuracy (x86-64 / wasm32 / aarch64) ===")
        run_targets(compiler, td, "math_nan", os.path.join(FIX, "math_nan.swt"))
        out = run_targets(compiler, td, "f32_accuracy", os.path.join(FIX, "f32_accuracy.swt"))
        if out:
            analyze_f32(out)
        print("\n=== 2. std.dsp vs numpy / scipy ===")
        out = run_targets(compiler, td, "dsp_reference", os.path.join(FIX, "dsp_reference.swt"))
        if out:
            analyze_dsp(out)
        print("\n=== 3. std.dsp processing paths do not allocate ===")
        exe = os.path.join(td, "dsp_no_alloc")
        for mode in ([], ["--release"]):
            ok, log = build(compiler, os.path.join(FIX, "dsp_no_alloc.swt"), exe, mode)
            r = run_native(exe) if ok else None
            check(ok and r.returncode == 0 and r.stdout.strip() == "allocs during processing: 0",
                  f"zero heap allocations in process/forward/inverse/flush/dither/mix ({'release' if mode else 'debug'})",
                  log[-2000:] if not ok else r.stdout + r.stderr)
    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
