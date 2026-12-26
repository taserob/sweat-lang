#!/usr/bin/env python3
"""Cross-build and exercise AArch64 Mach-O objects for iOS and Simulator."""

import argparse
import json
import os
from pathlib import Path
import shutil
from struct import iter_unpack, pack, unpack_from
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "tests/ios"
TARGETS = [
    ("ios-arm64", "arm64-apple-ios", 2, "ios", "arm64-apple-ios15.0"),
    ("ios-simulator-arm64", "arm64-apple-ios-simulator", 7, "ios-simulator", "arm64-apple-ios15.0-simulator"),
]


def run(*args, status=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30,
                            env={**os.environ, "SWEAT_CACHE_TRACE": "1"})
    assert result.returncode == status, result
    return result.stderr


def commands(blob):
    count, size = unpack_from("<II", blob, 16)
    off = 32
    for _ in range(count):
        cmd, length = unpack_from("<II", blob, off)
        assert length >= 8 and length % 8 == 0
        yield cmd, blob[off:off + length]
        off += length
    assert off == 32 + size


def inspect(blob, platform, minimum=15):
    assert unpack_from("<4I", blob) == (0xFEEDFACF, 0x0100000C, 0, 1)
    cmds = dict(commands(blob))
    assert set(cmds) == {0x19, 0x32, 0x2, 0xB}
    assert unpack_from("<4I", cmds[0x32], 8) == (platform, minimum << 16, 0, 0)
    symoff, nsyms, stroff, strlen = unpack_from("<4I", cmds[2], 8)
    assert stroff == symoff + 16 * nsyms and stroff + strlen == len(blob)
    iloc, nloc, idef, ndef, iundef, nundef = unpack_from("<6I", cmds[0xB], 8)
    assert (iloc, idef, iundef, nsyms) == (0, nloc, nloc + ndef, nloc + ndef + nundef)
    names = []
    for i in range(nsyms):
        idx, kind, section, _, _ = unpack_from("<IBBHQ", blob, symoff + 16 * i)
        assert idx < strlen and kind == (14 if i < idef else 15 if i < iundef else 1)
        assert (section != 0) == (i < iundef)
        names.append(blob[stroff + idx:blob.index(0, stroff + idx)].decode())
    sections = {}
    for i in range(unpack_from("<I", cmds[0x19], 64)[0]):
        name, segment, addr, size, offset, align, reloc, count, flags = unpack_from(
            "<16s16sQQ5I", cmds[0x19], 72 + 80 * i)
        assert addr % (1 << align) == 0
        sections[name.rstrip(b"\0")] = (size, offset, reloc, count, flags)
    size, offset, reloc, count, flags = sections[b"__text"]
    assert flags == 0x80000400
    # Linux supervisor calls are never valid runtime dependencies on iOS.
    for (word,) in iter_unpack("<I", blob[offset:offset + size]):
        assert word & 0xFFE0001F != 0xD4000001
    kinds = set()
    previous = size
    for pc, info in iter_unpack("<II", blob[reloc:reloc + count * 8]):
        kind, index = info >> 28, info & 0xFFFFFF
        assert pc <= previous and pc < size and pc % 4 == 0
        assert (info >> 25) & 3 == 2
        assert (info >> 24) & 1 == (kind in (2, 3))
        assert (info >> 27) & 1 == (kind != 10)
        assert kind == 10 or index < nsyms
        if kind == 2:
            assert index >= iundef
        previous = pc
        kinds.add(kind)
    if minimum == 17:
        assert list(sections) == [b"__text", b"__const", b"__data", b"__bss"]
        assert len(set(names[iundef:])) == nundef
        size, offset, reloc, count, flags = sections[b"__data"]
        assert count == nundef and size >= 4096 and flags == 0
        assert blob[offset:offset + 4096] == bytes(4096)
        slots = {}
        previous = 4096
        for pc, info in iter_unpack("<II", blob[reloc:reloc + count * 8]):
            index = info & 0xFFFFFF
            assert info >> 24 == 0x0E and iundef <= index < nsyms
            assert 128 < pc < previous and pc % 8 == 0
            slots[pc] = names[index]
            previous = pc
        assert set(slots.values()) == set(names[iundef:])
        for off, symbol in [(8, "___error"), (32, "_pthread_create"), (80, "_read"),
                            (88, "_write"), (136, "_clock_gettime"), (144, "_arc4random_buf"),
                            (160, "_openat"), (712, "_malloc"), (736, "_connect"),
                            (752, "_free"), (768, "_socketpair"), (800, "_poll"), (808, "_calloc")]:
            assert slots[128 + off] == symbol
    return set(names[idef:iundef]), set(names[iundef:]), sections, kinds


def run_linked(qemu, image, runner, status=0):
    """Run ld64's linked code unchanged under Linux user-mode QEMU.

    The test-only executable has no dyld imports. Map its code and data
    segments at their linked addresses. A separate ELF page calls LC_MAIN
    then passes its return value to Linux exit. This only tests the CPU ABI.
    """
    segments = []
    for cmd, data in commands(image):
        if cmd == 0x19 and data[8:24].rstrip(b"\0") in (b"__TEXT", b"__DATA", b"__DATA_CONST"):
            addr, memsz, fileoff, size, _, perm = unpack_from("<4QII", data, 24)
            flags = 4 if data[8:24].rstrip(b"\0") == b"__DATA_CONST" else 5 if perm == 5 else 6
            segments.append((addr, memsz, image[fileoff:fileoff + size], flags))
        elif cmd == 0x80000028:
            entry_offset = unpack_from("<Q", data, 8)[0]
    base = segments[0][0]
    entry = base - 4096 + 512
    stub = pack("<3I", 0x94000000 | ((base + entry_offset - entry) // 4), 0xD2800BA8, 0xD4000001)
    # One RX startup page, the linked segments, and a non-executable stack.
    elf = pack("<16sHHIQQQIHHHHHH", b"\177ELF\2\1\1", 2, 183, 1, entry, 64, 0,
               0, 64, 56, len(segments) + 2, 0, 0, 0)
    elf += pack("<II6Q", 1, 5, 0, base - 4096, 0, 4096, 4096, 4096)
    contents = b""
    for addr, memsz, code, flags in segments:
        elf += pack("<II6Q", 1, flags, 4096 + len(contents), addr, 0, len(code), memsz, 4096)
        contents += code
    elf += pack("<II6Q", 0x6474E551, 6, 0, 0, 0, 0, 0, 16)
    runner.write_bytes((elf.ljust(512, b"\0") + stub).ljust(4096, b"\0") + contents)
    runner.chmod(0o700)
    run(qemu, runner, status=status)


def link_test(root, obj, state, triple, platform, linker, qemu):
    # A minimal allocator lets a Linux host execute the C/Sweat round trip
    # without an Apple SDK. Real apps link libSystem instead of these stubs.
    support = root / "support.c"
    support.write_text("""
static _Alignas(16) unsigned char storage[8192];
static unsigned long used;
void *malloc(unsigned long size) {
    unsigned long pos = used;
    used += (size + 15) & ~15UL;
    return used <= sizeof storage ? storage + pos : (void *)0;
}
void free(void *ptr) {}
void abort(void) { __builtin_trap(); }

long advance(void);
long sweat_stack(long, long, long, long, long, long, long, long, unsigned char, int, unsigned char, long);
long check_callback(void);
long host_stack(long a, long b, long c, long d, long e, long f, long g, long h,
                unsigned char i, int j, unsigned char k, long l) {
    return a + h + i + j + k + l;
}
int score_test(void);
int main(void) {
    if (advance() != 4 || advance() != 8) return 5;
    if (sweat_stack(1, 2, 3, 4, 5, 6, 7, 8, 9, -10, 11, 12) != 31) return 6;
    if (check_callback() != 31) return 7;
    return score_test();
}
""")
    objects = [obj, state]
    for src in (SAMPLE / "consumer.c", support):
        out = root / (src.stem + ".o")
        rename = ["-Dmain=score_test"] if src.name == "consumer.c" else []
        run("clang", "-target", triple, "-ffreestanding", "-fno-stack-protector", *rename, "-c", src, "-o", out)
        objects.append(out)
    exe = root / "consumer"
    run(linker, "-arch", "arm64", "-platform_version", platform, "15.0", "15.0",
        "-dead_strip", "-e", "_main", *objects, "-o", exe)
    image = exe.read_bytes()
    assert unpack_from("<4I", image) == (0xFEEDFACF, 0x0100000C, 0, 2)
    if qemu:
        run_linked(qemu, image, root / "runner")
    print(f"PASS {platform} C link" + (" and ARM64 execution" if qemu else ""))


WORKER_HOST = """
int sweat_mobile_main(int argc, char **argv, char **envp);
int main(void) {
#ifdef REAL_SDK
    char path[] = "/tmp/sweat-ios-XXXXXX";
    if (!mkdtemp(path)) return 10;
#else
    char path[] = "";
#endif
    char *args[] = {"worker", PLATFORM, path, 0};
    char *env[] = {"OTHER=one", "SWEAT_TEST=mobile", 0};
    int status = sweat_mobile_main(3, args, env);
#ifdef REAL_SDK
    if (rmdir(path) && status == 0) return 11;
    if (status == 0) puts("SWEAT_WORKER_OK");
#endif
    return status;
}
"""


def link_worker(root, obj, triple, platform, linker, qemu, imports, status=0):
    # The SDK-free harness tests actual instructions and relocations. Invoke
    # the callback synchronously; unused libSystem calls trap if reached.
    support = root / "worker_host.c"
    stubs = """
static _Alignas(16) unsigned char storage[65536];
static unsigned long used;
void *calloc(unsigned long n, unsigned long size) {
    unsigned long pos = used;
    used += (n * size + 15) & ~15UL;
    return used <= sizeof storage ? storage + pos : (void *)0;
}
void free(void *ptr) {}
void *memcpy(unsigned char *dest, const unsigned char *src, unsigned long n) {
    for (unsigned long i = 0; i < n; i++) dest[i] = src[i];
    return dest;
}
int clock_gettime(int id, long *ts) {
    if (id != 6 && id != 0) __builtin_trap();
    ts[0] = 123; ts[1] = 456;
    return 0;
}
void arc4random_buf(unsigned char *dst, unsigned long n) {
    static unsigned char next;
    for (unsigned long i = 0; i < n; i++) dst[i] = ++next;
}
int pthread_attr_init(long *attr) { *attr = 0; return 0; }
int pthread_attr_setstacksize(long *attr, long size) { *attr = size; return 0; }
int pthread_attr_destroy(long *attr) { return 0; }
int pthread_create(long *thread, long *attr, void *(*entry)(void *), void *arg) {
    if (*attr < 16384 || !arg) __builtin_trap();
    *thread = 123;
    return entry(arg) != 0;
}
int pthread_join(long thread, void **result) { return thread != 123 || result != 0; }
long write(int fd, const void *data, unsigned long n) {
    if (fd != 2) __builtin_trap();
    return n;
}
"""
    implemented = {"_calloc", "_free", "_memcpy", "_write", "_clock_gettime", "_arc4random_buf",
                   "_pthread_attr_init", "_pthread_attr_setstacksize", "_pthread_attr_destroy",
                   "_pthread_create", "_pthread_join"}
    assert implemented <= imports
    for i, name in enumerate(sorted(imports - implemented)):
        assert name.isascii() and name.isidentifier()
        stubs += f'void trap{i}(void) __asm__("{name}"); void trap{i}(void) {{ __builtin_trap(); }}\n'
    support.write_text(stubs + WORKER_HOST)
    host = root / "worker_host.o"
    env = "simulator" if platform == "ios-simulator" else "device"
    run("clang", "-target", triple, "-ffreestanding", "-fno-stack-protector",
        f'-DPLATFORM="{env}"', "-c", support, "-o", host)
    exe = root / "worker"
    # Classic rebases already contain the pointer at its preferred address,
    # which run_linked maps unchanged. No dyld is present in the ELF runner.
    run(linker, "-arch", "arm64", "-platform_version", platform, "17.0", "17.0",
        "-no_fixup_chains", "-dead_strip", "-e", "_main", obj, host, "-o", exe)
    if qemu:
        run_linked(qemu, exe.read_bytes(), root / "worker_runner", status)


def apple_link(root, obj, triple, platform):
    simulator = platform == "ios-simulator"
    sdk = "iphonesimulator" if simulator else "iphoneos"
    env = "simulator" if simulator else "device"
    host = root / "apple_host.c"
    host.write_text("#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n" + WORKER_HOST)
    exe = root / (obj.stem + "-" + sdk)
    sdkroot = subprocess.check_output(["xcrun", "--sdk", sdk, "--show-sdk-path"], text=True).strip()
    run("xcrun", "--sdk", sdk, "clang", "-target", triple, "-isysroot", sdkroot,
        "-DREAL_SDK", f'-DPLATFORM="{env}"', host, obj, "-o", exe)
    print(f"PASS {sdk} {obj.stem} link with Xcode")
    return exe


def run_simulator(executables):
    simctl = ["xcrun", "simctl"]
    data = json.loads(subprocess.check_output([*simctl, "list", "devices", "available", "-j"]))
    for runtime, devices in data["devices"].items():
        if ".iOS-" not in runtime or int(runtime.split(".iOS-")[1].split("-")[0]) < 17:
            continue
        for device in devices:
            if not device["name"].startswith("iPhone"):
                continue
            udid = device["udid"]
            boot = device["state"] != "Booted"
            try:
                subprocess.run([*simctl, "bootstatus", udid, "-b"], check=True, timeout=180)
                for exe in executables:
                    result = subprocess.run([*simctl, "spawn", udid, exe], capture_output=True,
                                            text=True, timeout=60)
                    assert result.returncode == 0 and "SWEAT_WORKER_OK" in result.stdout, result
                    print(f"PASS {exe.name} on {device['name']} ({runtime}) with libSystem")
            finally:
                if boot:
                    subprocess.run([*simctl, "shutdown", udid], check=True, timeout=60)
            return
    print("SKIP no available iOS 17+ iPhone simulator")


def check_worker(compiler, root, linker, qemu, target, alias, platform, ld_platform, triple, apple):
    source = SAMPLE / "worker.swt"
    run(compiler, "lint", source, "--target", target, "--deny-warnings")
    triple = triple.replace("15.0", "17.0")
    executables = []
    for mode in ("--no-opt", "--release"):
        obj = root / f"worker-{mode[2:]}.o"
        flags = [compiler, "build", source, "--emit-obj", mode, "--strip",
                 "--cache-dir", root / "cache", "-o", obj, "--target"]
        assert "cache hit" not in run(*flags, target)
        blob = obj.read_bytes()
        exports, imports, sections, kinds = inspect(blob, platform, minimum=17)
        assert exports == {"_sweat_mobile_main"} and kinds == {3, 4, 10}
        assert sections[b"__data"][0] == 4104 and sections[b"__bss"][0] > 8
        assert sections[b"__bss"][4] == 1
        assert {"_fdopendir", "_readdir", "_closedir", "_socket", "_pthread_join"} <= imports
        assert not imports.intersection({"_dlopen", "_dlsym", "_dlclose", "_fork", "_vfork", "_execve",
                                         "_posix_spawn", "_posix_spawnp", "_system", "_popen", "_openpty",
                                         "___getdirentries64", "_getdirentries64", "_getdirentries"})
        assert "cache hit" in run(*flags, alias) and obj.read_bytes() == blob
        if linker and shutil.which("clang"):
            link_worker(root, obj, triple, ld_platform, linker, qemu, imports)
        linked = " and C link" if linker and shutil.which("clang") else ""
        if linked and qemu:
            linked += " with ARM64 execution"
        print(f"PASS {target} {mode} worker entry, globals, static imports, cache{linked}")
        if apple:
            executables.append(apple_link(root, obj, triple, ld_platform))
    if apple and platform == 7:
        run_simulator(executables)
    if linker and shutil.which("clang") and qemu:
        failure = root / "failed.swt"
        failure.write_text("""module failed
use std.time (monotonic_ns)
fn main() io fails IoError {
  assert monotonic_ns() > 0u64
  fail IoError(code: 5, message: "worker failed")
}
""")
        run(compiler, "build", failure, "--target", target, "--emit-obj", "--release", "--no-cache", "-o", obj)
        exports, imports, _, _ = inspect(obj.read_bytes(), platform, minimum=17)
        assert exports == {"_sweat_mobile_main"}
        link_worker(root, obj, triple, ld_platform, linker, qemu, imports, status=1)
        print(f"PASS {target} unhandled error returns 1 to the C host")


def check(compiler, root, linker):
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    source = SAMPLE / "score.swt"
    out = root / "score.o"
    cache = root / "cache"
    # A workspace can contain pure library members with no main.swt.
    workspace = root / "workspace"
    package = workspace / "score"
    (package / "src").mkdir(parents=True)
    (workspace / "objects").mkdir()
    (workspace / "sweat.json").write_text('{"workspace":{"members":["score"]}}')
    (package / "sweat.json").write_text('{"name":"score","src":"src"}')
    shutil.copyfile(source, package / "src/lib.swt")
    state = root / "state.swt"
    state.write_text('''module state
use std.rt (to_int)
extern "C" {
  fn host_stack(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int, i: U8, j: I32, k: U8, l: Int) -> Int
}
export "C" fn sweat_stack(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int, i: U8, j: I32, k: U8, l: Int) -> Int {
  a + h + to_int(i) + to_int(j) + to_int(k) + l
}
export "C" fn check_callback() -> Int {
  unsafe { host_stack(1, 2, 3, 4, 5, 6, 7, 8, 9u8, -10i32, 11u8, 12) }
}
var increment: Int = 4
var value: Int
export "C" fn advance() unsafe -> Int {
  value += increment
  value
}
@cfg(target_env = "simulator")
export "C" fn is_simulator() -> Int { 1 }
@cfg(target_env = "device")
export "C" fn is_device() -> Int { 1 }
''')
    for target, alias, platform, ld_platform, triple in TARGETS:
        run(compiler, "check", source, "--target", target)
        run(compiler, "lint", source, "--target", alias)
        flags = [compiler, "build", source, "--emit-obj", "--release", "--cache-dir", cache, "-o", out]
        assert "cache hit" not in run(*flags, "--target", target)
        blob = out.read_bytes()
        assert not out.stat().st_mode & 0o111
        exports, imports, sections, kinds = inspect(blob, platform)
        assert exports == {"_sweat_round", "_sweat_score"}
        assert imports == {"_host_bonus", "_malloc", "_free", "_abort"}
        assert kinds == {2, 3, 4, 10}
        assert sections[b"__bss"][0] > 0 and sections[b"__bss"][4] == 1
        assert b"streak" in blob
        assert "cache hit" in run(*flags, "--target", alias)
        assert out.read_bytes() == blob
        ws = [compiler, "build", workspace, "--workspace", "--emit-obj", "--release",
              "-o", workspace / "objects", "--target"]
        assert "cache hit" not in run(*ws, target)
        assert "cache hit" in run(*ws, alias)
        assert (workspace / "objects/score").read_bytes() == blob
        state_obj = root / "state.o"
        run(compiler, "build", state, "--emit-obj", "--target", target, "--cache-dir", cache, "-o", state_obj)
        exports, _, sections, _ = inspect(state_obj.read_bytes(), platform)
        assert exports == {"_advance", "_sweat_stack", "_check_callback",
                           "_is_device" if platform == 2 else "_is_simulator"}
        assert sections[b"__bss"][0] == sections[b"__data"][0] == 8
        if linker and shutil.which("clang"):
            link_test(root, out, state_obj, triple, ld_platform, linker, qemu)
        run(compiler, "build", ROOT / "examples/hello", "--emit-obj", "--no-cache", "--target", target, "-o", out)
        exports, imports, _, _ = inspect(out.read_bytes(), platform)
        assert "_main" in exports and "_write" in imports
        print(f"PASS {target} object, platform, relocations, globals, cfg, alias and cache")
        check_worker(compiler, root, linker, qemu, target, alias, platform, ld_platform, triple, False)
    if not linker or not shutil.which("clang"):
        print("SKIP C link and execution (need clang and ld64.lld, or pass --linker)")
    elif not qemu:
        print("SKIP ARM64 execution (need qemu-aarch64 or qemu-aarch64-static)")
    run(compiler, "build", state, "--emit-obj", "--strip", "--target", "aarch64-linux", "--cache-dir", cache, "-o", out)
    assert out.read_bytes().startswith(b"\177ELF")
    previous = out.read_bytes()
    build = [compiler, "build", source, "-o", out, "--target", "ios-arm64"]
    assert "--emit-obj" in run(*build, status=2)
    for flag in ("--shared", "--dylib", "--link-c", "-lm", "--kernel", "--freestanding", "--link-base=0x0", "-g"):
        assert "iOS" in run(*build, "--emit-obj", flag, status=2)
    for command in ("run", "test", "bench"):
        assert "iOS" in run(compiler, command, source, "--target", "ios-arm64", status=2)
    state.write_text('''module unsupported
use std.rt (syscall)
export "C" fn test_call() unsafe io -> Int { syscall(1, 0) }
''')
    err = run(compiler, "build", state, "--target", "ios-arm64", "--emit-obj", "-o", out, status=1)
    assert "E1401" in err and "iOS" in err
    assert out.read_bytes() == previous
    print("PASS Linux cache isolation, unsupported modes and Linux intrinsics")
    state.write_text("""module unused
use std.time (monotonic_ns)
fn unused_clock() io -> U64 { monotonic_ns() }
fn main() -> Unit {}
""")
    build_worker = [compiler, "build", state, "--target", "ios-arm64", "--emit-obj", "--no-cache", "-o", out]
    run(*build_worker)
    assert inspect(out.read_bytes(), 2)[0] == {"_main"}
    state.write_text("""module folded
use std.time (monotonic_ns)
fn main() io { if false { let _ = monotonic_ns() } }
""")
    for mode in ("--release", "--no-opt"):
        run(*build_worker, mode)
        assert inspect(out.read_bytes(), 2, minimum=17)[0] == {"_sweat_mobile_main"}
    previous = out.read_bytes()
    # Local handle storage is available in workers. Neither a library nor
    # a worker can start the cooperative scheduler.
    for program in [
        """module library
export "C" fn read_cell() -> Int {
  let m = Mutex.new(1)
  m.set(42)
  m.get()
}
""",
        """module cooperative
use std.time (monotonic_ns)
fn main() async io {
  let m = Mutex.new(monotonic_ns())
  m.lock()
  m.unlock()
}
""",
        """module tasks
use std.time (monotonic_ns)
fn value() async -> Int { 1 }
fn main() async io {
  assert monotonic_ns() > 0u64
  scope { let task = spawn value(); assert task.join() == 1 }
}
""",
    ]:
        state.write_text(program)
        for mode in ("--release", "--no-opt"):
            assert "E1401" in run(*build_worker, mode, status=1)
            assert out.read_bytes() == previous
    for declaration, call in [
        ("use std.rt (syscall)", "syscall(1, 0)"),
        ("use std.proc (Command)", 'Command.new("child").spawn_child()'),
        ("use std.thread (Thread)", "Thread.start_io_with_stack_size(262144usize, fn() -> Int { 0 })"),
        ('extern "C" { fn fork() -> Int }', "fork()"),
        ('extern "C" { fn dlsym(p: Int, s: Int) -> Int }', "dlsym(0, 0)"),
        ('extern "C" { fn __sw_darwin_table() -> RawPtr }', "__sw_darwin_table()"),
        ('export "C" fn sweat_mobile_main() -> Int { 1 }', "sweat_mobile_main()"),
        ('export "C" fn read() -> Int { 1 }', "read()"),
        ('export "C" fn __sw_darwin_table() -> Int { 1 }', "__sw_darwin_table()"),
        ('pub var write: Int = 1', "write"),
    ]:
        state.write_text(f"""module unsupported
use std.time (monotonic_ns)
{declaration}
fn main() io -> Unit {{
  assert monotonic_ns() > 0u64
  let _ = unsafe {{ {call} }}
}}
""")
        err = run(*build_worker, status=1)
        assert "E1401" in err and "iOS" in err, err
        assert out.read_bytes() == previous
    print("PASS stable entry selection; workers reject unsupported intrinsics, imports and entry conflicts")
    # The standalone Mach-O/PE emitters (mcg_*/pecg_* in macho_pe.swt) have
    # no vtable emission: a dyn Trait dispatch must fail with E1401 at the
    # coercion/call span instead of panicking on an unbound code label when
    # fixups are resolved. The iOS object path (codegen_a64) does emit
    # vtables, so the same program must still build there.
    dyn = root / "dyn_trait.swt"
    dyn.write_text('''module dyn_trait
use std.io (println)
trait Shape {
  fn area(ref self) -> Int
}
struct Rect {
  w: Int
  h: Int
}
impl Shape for Rect {
  fn area(ref self) -> Int {
    self.w * self.h
  }
}
fn main() io -> Unit {
  let r = Rect(w: 3, h: 4)
  let d: dyn Shape = ref r
  println("area=" + String.from_int(d.area()))
}
''')
    for target in ("macos-aarch64", "aarch64-apple-darwin", "windows-x64", "uefi-x64"):
        desktop = root / f"dyn.{target}"
        err = run(compiler, "build", dyn, "--target", target, "--no-cache", "-o", desktop, status=1)
        assert "E1401" in err and "dyn" in err, err
        assert "panic" not in err and "invalid code label" not in err, err
        assert not desktop.exists(), target
    ios_obj = root / "dyn-ios.o"
    run(compiler, "build", dyn, "--target", "ios-arm64", "--emit-obj", "--no-cache", "-o", ios_obj)
    assert unpack_from("<I", ios_obj.read_bytes(), 0)[0] == 0xFEEDFACF
    print("PASS dyn Trait diagnoses E1401 (no panic) on standalone Mach-O/PE targets, still emits iOS object")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--linker", default=os.environ.get("LD64_LLD") or shutil.which("ld64.lld"))
    parser.add_argument("--apple-sdk", action="store_true", help="link both workers with Xcode and run on an available simulator")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-ios-") as tmp:
        root = Path(tmp).resolve()
        if args.apple_sdk:
            for entry in TARGETS:
                check_worker(args.compiler.resolve(), root, None, None, *entry, True)
        else:
            check(args.compiler.resolve(), root, args.linker)
