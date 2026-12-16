#!/usr/bin/env python3
"""
Sweat 2.0 vs Rust (rustc -O & rustc -C opt-level=3 -C target-cpu=native) Benchmark Suite.

Measures apples-to-apples performance across identical algorithms:
  1. Hello World: compile time, stripped binary size, cold start, peak RSS
  2. Full Benchmark Binary: compile time & stripped binary size
  3. F64 Dot Product (N=4,000,000 x 20 iters)  - Pass 3 + 4 + 5 AVX2/FMA
  4. F64 SAXPY       (N=4,000,000 x 20 iters)  - Pass 3 CoW hoist + Pass 5 AVX2/FMA
  5. Prime Sieve     (N=2,000,000 x 5 iters)   - Pass 3 strided hoist + Pass 4 regalloc/SIB/jcc
  6. Vec3 Methods    (20,000,000 iters)        - Pass 2 inlining + Pass 4 XMM regalloc
  7. 16 MiB Str Eq   (40 passes)               - Pass 1 zero-RC borrow + Pass 5 64B AVX2 vpcmpeqb
  8. Concurrency     (4 tasks x 25k msgs)      - Sweat scope/spawn/Channel vs Rust thread/mpsc

Verifies matching checksums across all 4 compiler configurations.
"""

import argparse
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SWEAT_HELLO = """fn main() io {
  print("Hello, world!")
}
"""

RUST_HELLO = """fn main() {
    println!("Hello, world!");
}
"""

SWEAT_BENCH = """use std.rt (to_f64, f64_to_int, heap_live_count)
use std.time (monotonic_ns)

struct Vec3 {
  x: F64
  y: F64
  z: F64

  fn dot(ref other: Vec3) -> F64 {
    self.x * other.x + self.y * other.y + self.z * other.z
  }

  fn norm2 -> F64 {
    self.x * self.x + self.y * self.y + self.z * self.z
  }
}

fn kernel_dot(ref a: List[F64], ref b: List[F64]) -> F64 {
  var acc = 0.0
  let n = a.len
  for i in 0usize..n {
    acc += a[i] * b[i]
  }
  acc
}

fn kernel_saxpy(ref a: List[F64], ref b: List[F64], inout c: List[F64], k: F64) {
  let n = a.len
  for i in 0usize..n {
    c[i] = a[i] * k + b[i]
  }
}

fn kernel_sieve(n: Int) -> Int {
  var is_p = List[U8]()
  for _ in 0..n {
    is_p.push(1u8)
  }
  is_p[0] = 0u8
  is_p[1] = 0u8
  var p = 2
  while p * p < n {
    if is_p[p] != 0u8 {
      var j = p * p
      while j < n {
        is_p[j] = 0u8
        j += p
      }
    }
    p += 1
  }
  var cnt = 0
  for i in 2..n {
    if is_p[i] != 0u8 {
      cnt += 1
    }
  }
  cnt
}

fn kernel_vec3(ref pts: List[Vec3], ref q: Vec3) -> F64 {
  var acc = 0.0
  let n = pts.len
  for i in 0usize..n {
    acc += pts[i].dot(q) + pts[i].norm2()
  }
  acc
}

fn kernel_streq(ref s1: String, ref s2: String, iters: Int) -> Int {
  var matches = 0
  for _ in 0..iters {
    if s1 == s2 {
      matches += 1
    }
  }
  matches
}

fn chan_producer(ch: Channel[Int], start: Int, count: Int) async {
  for i in 0..count {
    ch.send(start + i)
  }
}

fn kernel_chan(workers: Int, per_worker: Int) async -> Int {
  let ch = Channel[Int](64)
  var total = 0
  let target = workers * per_worker
  scope {
    for w in 0..workers {
      spawn chan_producer(ch, w * per_worker, per_worker)
    }
    var got = 0
    while got < target {
      if let v = ch.recv() {
        total += v
        got += 1
      }
    }
  }
  total
}

fn run_benchmarks() async io {
  /* Setup F64 arrays (N = 4_000_000) */
  let n_vec = 4000000usize
  var a = List[F64]()
  var b = List[F64]()
  var c = List[F64]()
  for i in 0usize..n_vec {
    a.push(to_f64(i % 17usize) * 0.25)
    b.push(to_f64(i % 13usize) * 0.5)
    c.push(0.0)
  }

  /* 1. F64 Dot Product (4M x 20) */
  let t0 = monotonic_ns()
  var dot_acc = 0.0
  for _ in 0..20 {
    dot_acc += kernel_dot(a, b)
  }
  let t1 = monotonic_ns()
  print("BENCH dot {t1 - t0} {f64_to_int(dot_acc / 1000.0)}")

  /* 2. F64 SAXPY (4M x 20) */
  let t2 = monotonic_ns()
  for _ in 0..20 {
    kernel_saxpy(a, b, inout c, 2.5)
  }
  let t3 = monotonic_ns()
  let saxpy_chk = kernel_dot(c, a)
  print("BENCH saxpy {t3 - t2} {f64_to_int(saxpy_chk / 1000.0)}")

  /* 3. Prime Sieve (2M x 5) */
  let t4 = monotonic_ns()
  var primes_sum = 0
  for _ in 0..5 {
    primes_sum += kernel_sieve(2000000)
  }
  let t5 = monotonic_ns()
  print("BENCH sieve {t5 - t4} {primes_sum}")

  /* 4. Vec3 Struct Methods (2M pts x 10 passes = 20M dot+norm2 calls) */
  let n_pts = 2000000usize
  var pts = List[Vec3]()
  for i in 0usize..n_pts {
    pts.push(Vec3(x: to_f64(i % 17usize) * 0.25, y: to_f64(i % 13usize) * 0.5, z: to_f64(i % 11usize) * 0.125))
  }
  let q = Vec3(x: -0.5, y: 1.5, z: 3.25)
  let t6 = monotonic_ns()
  var v3 = 0.0
  for _ in 0..10 {
    v3 += kernel_vec3(pts, q)
  }
  let t7 = monotonic_ns()
  print("BENCH vec3 {t7 - t6} {f64_to_int(v3 / 1000.0)}")

  /* 5. 16 MiB String Equality (40 passes, two distinct heap buffers) */
  var chunk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  for _ in 0..18 {
    chunk = chunk + chunk
  }
  let s1 = chunk + "!"
  let s2 = chunk + "!"
  let t8 = monotonic_ns()
  let eq_cnt = kernel_streq(s1, s2, 40)
  let t9 = monotonic_ns()
  print("BENCH streq {t9 - t8} {eq_cnt}")

  /* 6. Structured Concurrency (4 tasks x 25,000 msgs = 100,000 msgs) */
  let t10 = monotonic_ns()
  let ch_sum = kernel_chan(4, 25000)
  let t11 = monotonic_ns()
  print("BENCH chan {t11 - t10} {ch_sum}")
}

fn main() async io {
  run_benchmarks()
  assert heap_live_count() == 0
}
"""

RUST_BENCH = """use std::hint::black_box;
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

struct Vec3 {
    x: f64,
    y: f64,
    z: f64,
}

impl Vec3 {
    #[inline]
    fn dot(&self, other: &Vec3) -> f64 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }
    #[inline]
    fn norm2(&self) -> f64 {
        self.x * self.x + self.y * self.y + self.z * self.z
    }
}

#[inline(never)]
fn kernel_dot(a: &[f64], b: &[f64]) -> f64 {
    let mut acc = 0.0f64;
    let n = a.len();
    for i in 0..n {
        acc += a[i] * b[i];
    }
    acc
}

#[inline(never)]
fn kernel_saxpy(a: &[f64], b: &[f64], c: &mut [f64], k: f64) {
    let n = a.len();
    for i in 0..n {
        c[i] = a[i] * k + b[i];
    }
}

#[inline(never)]
fn kernel_sieve(n: usize) -> i64 {
    let mut is_p = Vec::new();
    for _ in 0..n {
        is_p.push(1u8);
    }
    is_p[0] = 0;
    is_p[1] = 0;
    let mut p = 2usize;
    while p * p < n {
        if is_p[p] != 0 {
            let mut j = p * p;
            while j < n {
                is_p[j] = 0;
                j += p;
            }
        }
        p += 1;
    }
    let mut cnt = 0i64;
    for i in 2..n {
        if is_p[i] != 0 {
            cnt += 1;
        }
    }
    cnt
}

#[inline(never)]
fn kernel_vec3(pts: &[Vec3], q: &Vec3) -> f64 {
    let mut acc = 0.0f64;
    let n = pts.len();
    for i in 0..n {
        acc += pts[i].dot(q) + pts[i].norm2();
    }
    acc
}

#[inline(never)]
fn kernel_streq(s1: &str, s2: &str, iters: i64) -> i64 {
    let mut matches = 0i64;
    for _ in 0..iters {
        if black_box(s1) == black_box(s2) {
            matches += 1;
        }
    }
    matches
}

#[inline(never)]
fn kernel_chan(workers: i64, per_worker: i64) -> i64 {
    let (tx, rx) = mpsc::sync_channel::<i64>(64);
    let target = workers * per_worker;
    let mut total = 0i64;
    thread::scope(|s| {
        for w in 0..workers {
            let tx_c = tx.clone();
            let start = w * per_worker;
            s.spawn(move || {
                for i in 0..per_worker {
                    tx_c.send(start + i).unwrap();
                }
            });
        }
        drop(tx);
        for _ in 0..target {
            if let Ok(v) = rx.recv() {
                total += v;
            }
        }
    });
    total
}

fn main() {
    let n_vec = 4_000_000usize;
    let mut a = Vec::with_capacity(n_vec);
    let mut b = Vec::with_capacity(n_vec);
    let mut c = Vec::with_capacity(n_vec);
    for i in 0..n_vec {
        a.push(((i % 17) as f64) * 0.25);
        b.push(((i % 13) as f64) * 0.5);
        c.push(0.0);
    }

    let t0 = Instant::now();
    let mut dot_acc = 0.0f64;
    for _ in 0..20 {
        dot_acc += kernel_dot(black_box(&a), black_box(&b));
    }
    let dt_dot = t0.elapsed().as_nanos();
    println!("BENCH dot {} {}", dt_dot, (dot_acc / 1000.0) as i64);

    let t2 = Instant::now();
    for _ in 0..20 {
        kernel_saxpy(black_box(&a), black_box(&b), black_box(&mut c), black_box(2.5));
    }
    let dt_saxpy = t2.elapsed().as_nanos();
    let saxpy_chk = kernel_dot(&c, &a);
    println!("BENCH saxpy {} {}", dt_saxpy, (saxpy_chk / 1000.0) as i64);

    let t4 = Instant::now();
    let mut primes_sum = 0i64;
    for _ in 0..5 {
        primes_sum += kernel_sieve(black_box(2_000_000));
    }
    let dt_sieve = t4.elapsed().as_nanos();
    println!("BENCH sieve {} {}", dt_sieve, primes_sum);

    let n_pts = 2_000_000usize;
    let mut pts = Vec::with_capacity(n_pts);
    for i in 0..n_pts {
        pts.push(Vec3 {
            x: ((i % 17) as f64) * 0.25,
            y: ((i % 13) as f64) * 0.5,
            z: ((i % 11) as f64) * 0.125,
        });
    }
    let q = Vec3 { x: -0.5, y: 1.5, z: 3.25 };
    let t6 = Instant::now();
    let mut v3 = 0.0f64;
    for _ in 0..10 {
        v3 += kernel_vec3(black_box(&pts), black_box(&q));
    }
    let dt_vec3 = t6.elapsed().as_nanos();
    println!("BENCH vec3 {} {}", dt_vec3, (v3 / 1000.0) as i64);

    let mut chunk = String::from("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    for _ in 0..18 {
        chunk = format!("{}{}", chunk, chunk);
    }
    let s1 = format!("{}!", chunk);
    let s2 = format!("{}!", chunk);
    let t8 = Instant::now();
    let eq_cnt = kernel_streq(&s1, &s2, 40);
    let dt_streq = t8.elapsed().as_nanos();
    println!("BENCH streq {} {}", dt_streq, eq_cnt);

    let t10 = Instant::now();
    let ch_sum = kernel_chan(4, 25_000);
    let dt_chan = t10.elapsed().as_nanos();
    println!("BENCH chan {} {}", dt_chan, ch_sum);
}
"""


def find_rustc():
    direct = shutil.which("rustc")
    if direct:
        chk = subprocess.run([direct, "--version"], capture_output=True, text=True)
        if chk.returncode == 0 and "rustc" in chk.stdout:
            return [direct]
    mise = shutil.which("mise")
    if mise:
        for spec in ["rust@latest", "rust@1.100.0"]:
            r = subprocess.run([mise, "x", spec, "--", "which", "rustc"], capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip():
                cand = r.stdout.strip()
                chk = subprocess.run([cand, "--version"], capture_output=True, text=True)
                if chk.returncode == 0 and "rustc" in chk.stdout:
                    return [cand]
        # Fallback: locate installed rustc directly under mise installs
        r3 = subprocess.run([mise, "ls", "rust", "--json"], capture_output=True, text=True)
        if r3.returncode == 0:
            import json
            try:
                items = json.loads(r3.stdout)
                for it in items:
                    ip = it.get("install_path", "")
                    cand = os.path.join(ip, "bin", "rustc")
                    if os.path.exists(cand):
                        return [cand]
            except Exception:
                pass
    return None


def measure_cmd(cmd, runs=3):
    times = []
    out = None
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True)
        dt = (time.perf_counter() - t0) * 1000.0
        if r.returncode != 0:
            raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{r.stderr}\n{r.stdout}")
        times.append(dt)
        out = r
    return statistics.median(times), out


SWEAT_RSS_PROBE = """use std.rt (argc, argv, syscall, ptr_from_int, int_from_ptr, str_ptr, load_u64, store_u64, store_u8, to_u64, to_u8, to_int)

fn main() io {
  unsafe {
    if argc() < 2usize {
      return
    }
    let target = argv(1usize)
    let page = syscall(9, 0, 4096, 3, 34, -1, 0)
    let p = ptr_from_int(page)
    store_u64(p, 168usize, to_u64(int_from_ptr(target)))
    store_u64(p, 176usize, 0u64)
    store_u64(p, 184usize, 0u64)
    let pid = syscall(57, 0, 0, 0, 0, 0, 0)
    if pid == 0 {
      let devnull = "/dev/null"
      let fd = syscall(257, -100, int_from_ptr(str_ptr(devnull)), 2, 0, 0, 0)
      if fd >= 0 {
        let _ = syscall(33, fd, 1, 0, 0, 0, 0)
        let _ = syscall(33, fd, 2, 0, 0, 0, 0)
      }
      let _ = syscall(59, int_from_ptr(target), page + 168, page + 184, 0, 0, 0)
      let _ = syscall(231, 127, 0, 0, 0, 0, 0)
    }
    let _ = syscall(61, pid, page + 160, 0, page, 0, 0)
    var v = load_u64(p, 32usize)
    var pos = 287usize
    store_u8(p, pos, 10u8)
    if v == 0u64 {
      pos -= 1usize
      store_u8(p, pos, 48u8)
    } else {
      while v > 0u64 {
        pos -= 1usize
        store_u8(p, pos, to_u8(48u64 + (v % 10u64)))
        v = v / 10u64
      }
    }
    let _ = syscall(1, 1, page + to_int(pos), to_int(288usize - pos), 0, 0, 0)
  }
}
"""

def measure_rss_kb(probe_bin, bin_path):
    r = subprocess.run([probe_bin, bin_path], capture_output=True, text=True)
    if r.returncode == 0 and r.stdout.strip().isdigit():
        return int(r.stdout.strip())
    return -1


def parse_bench(stdout):
    res = {}
    for line in stdout.strip().splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] == "BENCH":
            res[parts[1]] = (int(parts[2]) / 1e6, int(parts[3]))
    return res


def fmt_size(b):
    if b < 1024:
        return f"{b} B"
    if b < 1024 * 1024:
        return f"{b / 1024.0:.1f} KiB"
    return f"{b / (1024.0 * 1024.0):.2f} MiB"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(REPO, "build", "sweat-stage2"))
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    sweat = os.path.abspath(args.compiler)
    rustc_cmd = find_rustc()
    if not rustc_cmd:
        print("ERROR: rustc not found", file=sys.stderr)
        sys.exit(1)

    rv = subprocess.run(rustc_cmd + ["--version"], capture_output=True, text=True).stdout.strip()
    cpu_model = "unknown"
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass

    print(f"CPU:      {cpu_model}")
    print(f"Sweat:    {sweat}")
    print(f"Rust:     {rv} ({rustc_cmd[0]})")
    print(f"Repeats:  median of {args.runs} runs\n")

    with tempfile.TemporaryDirectory(prefix="sweat-bench-") as td:
        sw_hello = os.path.join(td, "hello.swt")
        rs_hello = os.path.join(td, "hello.rs")
        sw_bench = os.path.join(td, "bench.swt")
        rs_bench = os.path.join(td, "bench.rs")
        open(sw_hello, "w").write(SWEAT_HELLO)
        open(rs_hello, "w").write(RUST_HELLO)
        open(sw_bench, "w").write(SWEAT_BENCH)
        open(rs_bench, "w").write(RUST_BENCH)

        # ---- Part 1: Hello World (Compile time, stripped size, cold start, peak RSS) ----
        h_sw = os.path.join(td, "hello_sw")
        h_rs = os.path.join(td, "hello_rs")
        sw_h_ms, _ = measure_cmd([sweat, "build", sw_hello, "--no-cache", "--strip", "-o", h_sw], runs=args.runs)
        rs_h_ms, _ = measure_cmd(rustc_cmd + ["-O", "-C", "strip=symbols", rs_hello, "-o", h_rs], runs=args.runs)
        sw_h_sz = os.path.getsize(h_sw)
        rs_h_sz = os.path.getsize(h_rs)
        sw_h_start, _ = measure_cmd([h_sw], runs=10)
        rs_h_start, _ = measure_cmd([h_rs], runs=10)
        rss_probe_src = os.path.join(td, "rss_probe.swt")
        rss_probe_bin = os.path.join(td, "rss_probe")
        open(rss_probe_src, "w").write(SWEAT_RSS_PROBE)
        subprocess.run([sweat, "build", rss_probe_src, "--no-cache", "--strip", "-o", rss_probe_bin], check=True)
        sw_h_rss = measure_rss_kb(rss_probe_bin, h_sw)
        rs_h_rss = measure_rss_kb(rss_probe_bin, h_rs)

        print("=== 1. Hello World: Compile Speed, Binary Size, Cold Start, Peak RSS ===")
        print(f"{'Metric':<22} | {'Sweat 2.0':>14} | {'rustc -O':>14} | {'Sweat vs Rust':>16}")
        print("-" * 76)
        print(f"{'Compile time':<22} | {sw_h_ms:>11.1f} ms | {rs_h_ms:>11.1f} ms | {rs_h_ms/sw_h_ms:>13.1f}x faster")
        print(f"{'Stripped binary size':<22} | {fmt_size(sw_h_sz):>14} | {fmt_size(rs_h_sz):>14} | {rs_h_sz/sw_h_sz:>13.1f}x smaller")
        print(f"{'Cold start (median)':<22} | {sw_h_start:>11.2f} ms | {rs_h_start:>11.2f} ms | {rs_h_start/sw_h_start:>13.2f}x faster")
        if sw_h_rss >= 0 and rs_h_rss > 0:
            sw_rss_s = "< 64 KiB" if sw_h_rss == 0 else f"{sw_h_rss} KiB"
            ratio_s = f">{rs_h_rss/64.0:.0f}x less" if sw_h_rss == 0 else f"{rs_h_rss/sw_h_rss:.1f}x less"
            print(f"{'Peak RSS':<22} | {sw_rss_s:>14} | {rs_h_rss:>10} KiB | {ratio_s:>16}")
        print()

        # ---- Part 2: Build Benchmark Binaries ----
        b_sw_opt = os.path.join(td, "bench_sw_opt")
        b_sw_noopt = os.path.join(td, "bench_sw_noopt")
        b_rs_o = os.path.join(td, "bench_rs_o")
        b_rs_nat = os.path.join(td, "bench_rs_nat")

        ct_sw_opt, _ = measure_cmd([sweat, "build", sw_bench, "--no-cache", "--strip", "-o", b_sw_opt], runs=args.runs)
        ct_sw_noopt, _ = measure_cmd([sweat, "build", sw_bench, "--no-cache", "--no-opt", "--strip", "-o", b_sw_noopt], runs=1)
        ct_rs_o, _ = measure_cmd(rustc_cmd + ["-O", "-C", "strip=symbols", rs_bench, "-o", b_rs_o], runs=args.runs)
        ct_rs_nat, _ = measure_cmd(rustc_cmd + ["-C", "opt-level=3", "-C", "target-cpu=native", "-C", "strip=symbols", rs_bench, "-o", b_rs_nat], runs=1)

        sz_sw_opt = os.path.getsize(b_sw_opt)
        sz_rs_o = os.path.getsize(b_rs_o)
        print("=== 2. Full Benchmark Suite Build ===")
        print(f"{'Metric':<22} | {'Sweat 2.0':>14} | {'rustc -O':>14} | {'Sweat vs Rust':>16}")
        print("-" * 76)
        print(f"{'Compile time':<22} | {ct_sw_opt:>11.1f} ms | {ct_rs_o:>11.1f} ms | {ct_rs_o/ct_sw_opt:>13.1f}x faster")
        print(f"{'Stripped binary size':<22} | {fmt_size(sz_sw_opt):>14} | {fmt_size(sz_rs_o):>14} | {sz_rs_o/sz_sw_opt:>13.1f}x smaller")
        print()

        # ---- Part 3: Run Kernels & Verify Identical Outputs ----
        configs = [
            ("sweat_opt", b_sw_opt, args.runs),
            ("sweat_noopt", b_sw_noopt, 1),
            ("rustc_O", b_rs_o, args.runs),
            ("rustc_native", b_rs_nat, args.runs),
        ]
        results = {}
        checksums = {}
        for name, path, nruns in configs:
            per_k = {}
            for _ in range(nruns):
                r = subprocess.run([path], capture_output=True, text=True)
                if r.returncode != 0:
                    raise RuntimeError(f"Bench {name} failed:\n{r.stderr}\n{r.stdout}")
                parsed = parse_bench(r.stdout)
                for k, (ms, chk) in parsed.items():
                    per_k.setdefault(k, []).append(ms)
                    if k in checksums:
                        if checksums[k] != chk:
                            raise AssertionError(f"Checksum mismatch on {k} ({name}): got {chk}, expected {checksums[k]}")
                    else:
                        checksums[k] = chk
            results[name] = {k: statistics.median(vs) for k, vs in per_k.items()}

        labels = [
            ("dot", "F64 Dot Product (4M x 20)"),
            ("saxpy", "F64 SAXPY (4M x 20)"),
            ("sieve", "Prime Sieve (2M x 5)"),
            ("vec3", "Vec3 Inline Methods (20M)"),
            ("streq", "16 MiB String Eq (x40)"),
            ("chan", "Concurrency 100k Msgs"),
        ]
        print("=== 3. CPU & Concurrency Kernels (all checksums verified identical) ===")
        print(
            f"{'Kernel':<26} | {'Sweat --no-opt':>14} | {'Sweat 2.0':>10} | {'rustc -O':>10} | {'rustc native':>12} | {'vs rustc -O':>12}"
        )
        print("-" * 100)
        for key, label in labels:
            t_no = results["sweat_noopt"][key]
            t_sw = results["sweat_opt"][key]
            t_ro = results["rustc_O"][key]
            t_rn = results["rustc_native"][key]
            ratio = t_ro / t_sw if t_sw > 0 else 0.0
            rel = f"{ratio:.2f}x faster" if ratio >= 1.0 else f"{1.0/ratio:.2f}x slower"
            print(
                f"{label:<26} | {t_no:>11.1f} ms | {t_sw:>7.1f} ms | {t_ro:>7.1f} ms | {t_rn:>9.1f} ms | {rel:>12}"
            )
        print()
        print("Checksums verified identical across all 4 builds:", checksums)


if __name__ == "__main__":
    main()
