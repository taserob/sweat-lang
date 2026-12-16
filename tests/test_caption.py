#!/usr/bin/env python3
"""Build the Sweat GTK module and exercise both it and the embedded image."""
import argparse
import base64
import ctypes as ct
import fcntl
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "examples/tase-browser/native"
SOURCE = NATIVE / "gtk_caption_layout.swt"
EMBEDDED = NATIVE.parent / "src/caption_image.swt"

# A locally loaded GTK ABI fixture. Record the variadic property argument
# pointers verbatim so Python can check the names, values and final NULL.
GTK = r'''
module fixture
use std.rt (store_u64, int_from_ptr, to_u64)
export "C" fn gdk_display_get_default_screen(display: RawPtr) -> RawPtr { display }
export "C" fn gtk_settings_get_for_screen(screen: RawPtr) -> RawPtr { screen }
export "C" fn g_object_set(settings: RawPtr, a: RawPtr, b: RawPtr, c: RawPtr, d: RawPtr, end: RawPtr) unsafe {
  store_u64(settings, 0usize, to_u64(int_from_ptr(a)))
  store_u64(settings, 8usize, to_u64(int_from_ptr(b)))
  store_u64(settings, 16usize, to_u64(int_from_ptr(c)))
  store_u64(settings, 24usize, to_u64(int_from_ptr(d)))
  store_u64(settings, 32usize, to_u64(int_from_ptr(end)))
}
'''


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, timeout=60, env=dict(os.environ, LC_ALL="C"))


def inspect(path):
    info = run("readelf", "-W", "-l", "-d", "--dyn-syms", path).decode()
    assert "DYN (Shared object" in info and "GNU_RELRO" in info and "BIND_NOW" in info, info
    assert "NEEDED" not in info and "INTERP" not in info and "RWE" not in info
    assert re.search(r"GNU_STACK.* RW ", info), info
    imports, exports = set(), set()
    for line in info.splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[4] == "GLOBAL":
            (imports if fields[6] == "UND" else exports).add(fields[7])
    assert imports == {"dlopen", "dlclose", "dlsym"}, imports
    assert exports == {"gtk_module_init", "gtk_module_display_init"}, exports


def load(path):
    fd = os.memfd_create("caption-test", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    image = path.read_bytes()
    assert os.write(fd, image) == len(image)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK |
                fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
    module = ct.CDLL(f"/proc/self/fd/{fd}")
    module.gtk_module_init.argtypes = [ct.c_void_p, ct.c_void_p]
    module.gtk_module_init.restype = None
    module.gtk_module_display_init.argtypes = [ct.c_void_p]
    module.gtk_module_display_init.restype = None
    module.gtk_module_init(None, None)
    module.gtk_module_display_init(None)
    return fd, module


def check_real_gtk(module):
    gtk = ct.CDLL("libgtk-3.so.0", mode=os.RTLD_LOCAL)
    gtk.gtk_init_check.argtypes = [ct.c_void_p, ct.c_void_p]
    gtk.gtk_init_check.restype = ct.c_int
    assert gtk.gtk_init_check(None, None), "no GTK 3 display"
    gtk.gdk_display_get_default.restype = ct.c_void_p
    gtk.gtk_settings_get_default.restype = ct.c_void_p
    settings = ct.c_void_p(gtk.gtk_settings_get_default())
    gtk.g_object_set.restype = None
    gtk.g_object_get.restype = None
    gtk.g_free.argtypes = [ct.c_void_p]
    gtk.g_free.restype = None
    gtk.g_object_set(settings, b"gtk-decoration-layout", b":close", b"gtk-font-name", b"Sans 11", None)
    module.gtk_module_display_init(gtk.gdk_display_get_default())
    layout, font = ct.c_char_p(), ct.c_char_p()
    gtk.g_object_get(settings, b"gtk-decoration-layout", ct.byref(layout), b"gtk-font-name", ct.byref(font), None)
    assert (layout.value, font.value) == (b"close,minimize,maximize:", b"Geist 7.5")
    gtk.g_free(layout)
    gtk.g_free(font)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    ap.add_argument("--strict", action="store_true", help="require byte identity with the checked-in image")
    ap.add_argument("--gtk", action="store_true", help="use a real GTK 3 display")
    args = ap.parse_args()
    compiler = args.compiler.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        obj, fresh, saved = work / "caption.o", work / "caption.so", work / "saved.so"
        run(compiler, "build", SOURCE.relative_to(ROOT), "--release", "--emit-obj", "--no-cache", "-o", obj)
        run("ld", "-shared", "-z", "noexecstack", "-z", "relro", "-z", "now",
            "--build-id=none", "--strip-all", "-o", fresh, obj)
        text = EMBEDDED.read_text()
        payload = re.search(r'CAPTION_ELF: String = "([A-Za-z0-9+/=]+)"', text)
        saved.write_bytes(base64.b64decode(payload[1], validate=True))
        assert "Source SHA-512 " + hashlib.sha512(SOURCE.read_bytes()).hexdigest() in text
        assert "Image SHA-512 " + hashlib.sha512(saved.read_bytes()).hexdigest() in text
        embed = work / "embed"
        run(compiler, "build", NATIVE / "embed.swt", "--release", "--forbid-unsafe", "-o", embed)
        assert run(embed, saved) == EMBEDDED.read_bytes()
        # Never produce a source file for a truncated image or a relocatable object.
        truncated = work / "short.so"
        truncated.write_bytes(saved.read_bytes()[:32])
        for invalid in (truncated, obj):
            rejected = subprocess.run([embed, invalid], capture_output=True, cwd=ROOT, timeout=10)
            assert rejected.returncode == 1 and not rejected.stdout
        same = fresh.read_bytes() == saved.read_bytes()
        if args.strict:
            assert same, "regenerate the caption image with the matching compiler and linker"
        print(f"Fresh and embedded images byte-identical: {same}")
        for artifact in (fresh, saved):
            inspect(artifact)
        modules = [load(p) for p in (fresh, saved)]
        if args.gtk:
            for fd, module in modules:
                check_real_gtk(module)
                os.close(fd)
            print("GTK 3 settings verified for both images")
            return

        fixture = work / "gtk.swt"
        fixture.write_text(GTK)
        lib = work / "libgtk-3.so.0"
        run(compiler, "build", fixture, "--emit-obj", "--release", "--no-cache", "-o", obj)
        run("ld", "-shared", "-z", "noexecstack", "-soname", lib.name, "-o", lib, obj)
        # Keep a reference live while the module obtains and releases its own.
        gtk = ct.CDLL(str(lib), mode=os.RTLD_LOCAL)
        assert gtk.g_object_set
        for fd, module in modules:
            dst = (ct.c_void_p * 5)(1, 1, 1, 1, 1)
            module.gtk_module_display_init(dst)
            assert None not in dst[:4] and 1 not in dst[:4] and dst[4] is None
            assert [ct.string_at(p) for p in dst[:4]] == [
                b"gtk-decoration-layout", b"close,minimize,maximize:", b"gtk-font-name", b"Geist 7.5"]
            os.close(fd)
        print("Exports, ELF permissions, sealed loading and GTK ABI verified for both images")


if __name__ == "__main__":
    main()
