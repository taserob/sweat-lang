#!/usr/bin/env python3
"""std.vulkan test suite.

1. ABI: every `pub struct Vk*` in std.vulkan is compared field-by-field (offset)
   and in size against the Khronos C headers compiled with gcc; every `VK_*`
   constant that also exists in the headers must have the same value, and the
   raw offset constants (VK_PROPS_*, VK_LIMITS_*, ...) are checked against
   offsetof()/sizeof(). Headers: $VULKAN_HEADERS, /usr/include, or
   build/vkhdr/Vulkan-Headers/include (skipped when none is found).
2. Runtime (skips gracefully without a Vulkan driver): a SPIR-V compute shader
   squares 1000 u32s (checked against Python), and an offscreen 64x64 triangle
   is rendered, copied to a host buffer and compared with an independent
   point-in-triangle rasterisation. With the Khronos validation layer
   available, zero validation messages of severity error are required. Also
   runs the program with no ICD to check the graceful-skip path.
3. examples/vk-triangle builds with --link-c (runs for 30 frames when
   SWEAT_VK_WINDOW=1 and a Wayland compositor is reachable), both programs
   build with --forbid-unsafe, and AArch64 objects are emitted.
4. tools: the generated std.vulkan / shader modules are canonical.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PASS = 0
FAIL = 0
SKIP = 0
WORK = ROOT / "build" / "test_vulkan"
TRIANGLE = ROOT / "tests/fixtures/shaders/vk-triangle"
CC = shutil.which("gcc") or shutil.which("cc")


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        for ln in str(detail).splitlines()[:25]:
            print(f"         {ln}")


def skip(name, why):
    global SKIP
    SKIP += 1
    print(f"  [SKIP] {name}: {why}")


def run(cmd, timeout=180, env=None, cwd=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd)


def setup_stdlib_tool(compiler):
    tool = WORK / "swt_to_stdlib"
    result = build(compiler, ROOT / "tools/swt_to_stdlib.swt", tool, ("--release", "--forbid-unsafe"))
    if result.returncode != 0:
        raise RuntimeError(result.stderr)
    result = run([tool, "--extract", ROOT / "compiler/src/stdlib_vulkan.swt"])
    if result.returncode != 0:
        raise RuntimeError(result.stderr)
    (WORK / "vulkan.swt").write_text(result.stdout, encoding="utf-8")


def vulkan_source():
    return (WORK / "vulkan.swt").read_text(encoding="utf-8")


def find_headers():
    cands = [os.environ.get("VULKAN_HEADERS", ""), "/usr/include", str(ROOT / "build/vkhdr/Vulkan-Headers/include")]
    for c in cands:
        if c and (Path(c) / "vulkan/vulkan_core.h").exists():
            return Path(c)
    return None


def write_pkg(name, main_src, shaders):
    pkg = WORK / name
    if pkg.exists():
        shutil.rmtree(pkg)
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(f'{{\n  "name": "{name}",\n  "version": "0.1.0",\n  "src": "src"\n}}\n')
    (pkg / "src/main.swt").write_text(main_src)
    if shaders:
        args = [WORK / "spirv-to-sweat", f"{name}.shaders", str(pkg / "src/shaders.swt")]
        args += [f"{k}={v}" for k, v in shaders.items()]
        r = run(args)
        if r.returncode != 0:
            raise RuntimeError(r.stderr)
    return pkg


def build(compiler, pkg, out, extra=()):
    if Path(out).exists():
        Path(out).unlink()
    return run([compiler, "build", str(pkg), "-o", str(out), "--no-cache", "--human", *extra])


# ---------------------------------------------------------------- ABI ----

def parse_c_structs(text):
    out = {}
    for m in re.finditer(r"typedef (struct|union) (Vk\w+) \{(.*?)\} \2;", text, re.S):
        mem = []
        for decl in m.group(3).split(";"):
            decl = re.sub(r"//.*", "", decl).strip()
            mm = re.match(r"(.*?)(\w+)\s*(\[[^\]]+\])?$", decl, re.S)
            if decl and mm:
                mem.append((mm.group(2), mm.group(1).replace("const", "").replace("struct", "").strip(), mm.group(3)))
        out[m.group(2)] = (m.group(1), mem)
    return out


def snake(name):
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


ALIAS = {"shader_module": "module", "kind": "type"}  # Sweat keywords


def c_path(cstructs, cname, field):
    """Map a (possibly flattened) Sweat field to a C member designator."""
    kind, mem = cstructs[cname]
    if kind == "union" and field.isdigit():
        n, t, arr = mem[0]
        return f"{n}[{field}]" if arr else n + "." + c_path(cstructs, t, field)
    for n, _t, _a in mem:
        if field == snake(n) or ALIAS.get(field) == n:
            return n
    for n, t, arr in mem:
        pre = snake(n) + "_"
        if field.startswith(pre):
            rest = field[len(pre):]
            if arr and rest.isdigit():
                return f"{n}[{rest}]"
            if t in cstructs:
                sub = c_path(cstructs, t, rest)
                if sub:
                    return n + "." + sub
    return None


ZERO = {"U32": "0u32", "I32": "0i32", "U64": "0u64", "F32": "0.0f32", "U8": "0u8", "U16": "0u16", "RawPtr": "z"}

RAW_OFFSETS = {
    "VK_PROPS_API_VERSION": "offsetof(VkPhysicalDeviceProperties, apiVersion)",
    "VK_PROPS_DRIVER_VERSION": "offsetof(VkPhysicalDeviceProperties, driverVersion)",
    "VK_PROPS_VENDOR_ID": "offsetof(VkPhysicalDeviceProperties, vendorID)",
    "VK_PROPS_DEVICE_ID": "offsetof(VkPhysicalDeviceProperties, deviceID)",
    "VK_PROPS_DEVICE_TYPE": "offsetof(VkPhysicalDeviceProperties, deviceType)",
    "VK_PROPS_DEVICE_NAME": "offsetof(VkPhysicalDeviceProperties, deviceName)",
    "VK_PROPS_LIMITS": "offsetof(VkPhysicalDeviceProperties, limits)",
    "VK_PROPS_SIZE": "sizeof(VkPhysicalDeviceProperties)",
    "VK_LIMITS_MAX_IMAGE_DIMENSION_2D": "offsetof(VkPhysicalDeviceLimits, maxImageDimension2D)",
    "VK_LIMITS_MAX_PUSH_CONSTANTS_SIZE": "offsetof(VkPhysicalDeviceLimits, maxPushConstantsSize)",
    "VK_LIMITS_MAX_BOUND_DESCRIPTOR_SETS": "offsetof(VkPhysicalDeviceLimits, maxBoundDescriptorSets)",
    "VK_LIMITS_MAX_COMPUTE_WORK_GROUP_COUNT": "offsetof(VkPhysicalDeviceLimits, maxComputeWorkGroupCount)",
    "VK_LIMITS_MAX_COMPUTE_WORK_GROUP_INVOCATIONS": "offsetof(VkPhysicalDeviceLimits, maxComputeWorkGroupInvocations)",
    "VK_LIMITS_MAX_COMPUTE_WORK_GROUP_SIZE": "offsetof(VkPhysicalDeviceLimits, maxComputeWorkGroupSize)",
    "VK_LIMITS_TIMESTAMP_PERIOD": "offsetof(VkPhysicalDeviceLimits, timestampPeriod)",
    "VK_LIMITS_MIN_UNIFORM_BUFFER_OFFSET_ALIGNMENT": "offsetof(VkPhysicalDeviceLimits, minUniformBufferOffsetAlignment)",
    "VK_LIMITS_MIN_STORAGE_BUFFER_OFFSET_ALIGNMENT": "offsetof(VkPhysicalDeviceLimits, minStorageBufferOffsetAlignment)",
    "VK_LIMITS_NON_COHERENT_ATOM_SIZE": "offsetof(VkPhysicalDeviceLimits, nonCoherentAtomSize)",
    "VK_MEMORY_PROPS_HEAP_COUNT": "offsetof(VkPhysicalDeviceMemoryProperties, memoryHeapCount)",
    "VK_MEMORY_PROPS_HEAPS": "offsetof(VkPhysicalDeviceMemoryProperties, memoryHeaps)",
    "VK_MEMORY_PROPS_SIZE": "sizeof(VkPhysicalDeviceMemoryProperties)",
    "VK_QUEUE_FAMILY_PROPS_SIZE": "sizeof(VkQueueFamilyProperties)",
    "VK_QUEUE_FAMILY_TIMESTAMP_VALID_BITS": "offsetof(VkQueueFamilyProperties, timestampValidBits)",
    "VK_EXTENSION_PROPS_SIZE": "sizeof(VkExtensionProperties)",
    "VK_LAYER_PROPS_SIZE": "sizeof(VkLayerProperties)",
    "VK_SURFACE_CAPS_SIZE": "sizeof(VkSurfaceCapabilitiesKHR)",
    "VK_DEBUG_CALLBACK_DATA_MESSAGE_ID_NAME": "offsetof(VkDebugUtilsMessengerCallbackDataEXT, pMessageIdName)",
    "VK_DEBUG_CALLBACK_DATA_MESSAGE": "offsetof(VkDebugUtilsMessengerCallbackDataEXT, pMessage)",
}


def test_abi(compiler):
    print("== ABI vs Khronos headers (gcc)")
    inc = find_headers()
    if inc is None or CC is None:
        skip("ABI", "no Vulkan-Headers (set VULKAN_HEADERS or clone https://github.com/KhronosGroup/Vulkan-Headers into build/vkhdr/) or no C compiler")
        return
    src = vulkan_source()
    hdr_text = (inc / "vulkan/vulkan_core.h").read_text() + (inc / "vulkan/vulkan_wayland.h").read_text()
    for extra_hdr in ("vulkan/vulkan_xlib.h", "vulkan/vulkan_xcb.h"):
        hp = inc / extra_hdr
        if hp.exists():
            hdr_text += hp.read_text()
    cstructs = parse_c_structs(hdr_text)
    sstructs = {}
    for m in re.finditer(r"^pub struct (Vk\w+) \{\n(.*?)^\}", src, re.S | re.M):
        if m.group(1) != "VkError":
            sstructs[m.group(1)] = re.findall(r"^\s+pub (\w+): (\w+)$", m.group(2), re.M)
    missing = [s for s in sstructs if s not in cstructs]
    check(not missing and len(sstructs) >= 50, f"{len(sstructs)} Vk* structs exist in the C headers", missing)

    c_lines, s_lines, unmapped = [], [], []
    for s, fields in sstructs.items():
        c_lines.append(f'  printf("{s} size %zu\\n", sizeof({s}));')
        for f, _t in fields:
            p = c_path(cstructs, s, f)
            if p is None:
                unmapped.append(f"{s}.{f}")
                continue
            c_lines.append(f'  printf("{s}.{f} %zu\\n", offsetof({s}, {p}));')
    check(not unmapped, "every Sweat field maps to a C member", unmapped)

    enumerants = set(re.findall(r"^\s+(VK_[A-Z0-9_]+) = ", hdr_text, re.M)) | set(re.findall(r"^#define (VK_[A-Z0-9_]+) ", hdr_text, re.M))
    consts = {}
    for name, ty, val in re.findall(r"^pub const (VK_\w+): (U32|I32|U64|USize) = (-?(?:0x)?[0-9a-fA-F]+)(?:u32|i32|u64|usize)$", src, re.M):
        consts[name] = int(val, 0)
        if name in RAW_OFFSETS:
            c_lines.append(f'  printf("const {name} %lld\\n", (long long)({RAW_OFFSETS[name]}));')
        elif name in enumerants:
            c_lines.append(f'  printf("const {name} %lld\\n", (long long)({name}));')
    check(all(k in consts for k in RAW_OFFSETS), "all raw offset constants present", [k for k in RAW_OFFSETS if k not in consts])

    WORK.mkdir(parents=True, exist_ok=True)
    cfile = WORK / "abi.c"
    cfile.write_text("#include <stdio.h>\n#include <stddef.h>\n#include <vulkan/vulkan_core.h>\nstruct wl_display; struct wl_surface;\n"
                     "#include <vulkan/vulkan_wayland.h>\n"
                     "typedef struct _XDisplay Display; typedef unsigned long Window; typedef unsigned long VisualID;\n"
                     "#include <vulkan/vulkan_xlib.h>\n"
                     "typedef struct xcb_connection_t xcb_connection_t; typedef uint32_t xcb_window_t; typedef uint32_t xcb_visualid_t;\n"
                     "#include <vulkan/vulkan_xcb.h>\nint main(void) {\n" + "\n".join(c_lines) + "\n  return 0;\n}\n")
    r = run([CC, "-std=c11", "-Wall", "-I", str(inc), str(cfile), "-o", str(WORK / "abi_c")])
    check(r.returncode == 0, "gcc compiles the offset checker", r.stderr)
    if r.returncode != 0:
        return
    c_out = run([str(WORK / "abi_c")]).stdout.splitlines()
    c_vals = dict(ln.rsplit(" ", 1) for ln in c_out)

    # Sweat side: real compiled layout via addr_of on populated structs.
    def ctor(s):
        args = []
        for f, t in sstructs[s]:
            args.append(f"{f}: {ctor(t) if t in sstructs else ZERO[t]}")
        return f"{s}({', '.join(args)})"

    body = []
    for i, (s, fields) in enumerate(sstructs.items()):
        body.append(f"fn lay{i}(z: RawPtr) io -> Unit {{")
        body.append(f"  var v: List[{s}] = List.empty()")
        body.append(f"  v.push({ctor(s)})")
        body.append(f"  v.push({ctor(s)})")
        body.append("  let b0 = unsafe { int_from_ptr(addr_of(v[0usize])) }")
        body.append("  let b1 = unsafe { int_from_ptr(addr_of(v[1usize])) }")
        body.append(f'  println("{s} size {{b1 - b0}}")')
        body.append(f"  var x = {ctor(s)}")
        body.append("  let xb = unsafe { int_from_ptr(addr_of(x)) }")
        for j, (f, _t) in enumerate(fields):
            body.append(f"  let o{j} = unsafe {{ int_from_ptr(addr_of(x.{f})) }}")
            body.append(f'  println("{s}.{f} {{o{j} - xb}}")')
        body.append("}\n")
    const_names = [k for k in consts if f"const {k}" in c_vals]
    main = ["fn main() io -> Unit {", "  let z = unsafe { ptr_from_int(0usize) }"]
    main += [f"  lay{i}(z)" for i in range(len(sstructs))]
    for k in const_names:
        main.append(f'  println("const {k} {{{k}}}")')
    main.append("}")
    imports = ", ".join(list(sstructs) + const_names)
    prog = ("use std.io (println)\nuse std.rt (addr_of, int_from_ptr, ptr_from_int)\n"
            f"use std.vulkan ({imports})\n\n" + "\n".join(body) + "\n".join(main) + "\n")
    pkg = write_pkg("vkabi", prog, None)
    r = build(compiler, pkg, WORK / "abi_swt", ["--link-c"])
    check(r.returncode == 0, "Sweat layout probe builds", r.stdout + r.stderr)
    if r.returncode != 0:
        return
    s_out = run([str(WORK / "abi_swt")]).stdout.splitlines()
    s_vals = dict(ln.rsplit(" ", 1) for ln in s_out)
    layout_keys = [k for k in c_vals if not k.startswith("const ")]
    diffs = [f"{k}: sweat={s_vals.get(k)} C={c_vals[k]}" for k in layout_keys if s_vals.get(k) != c_vals[k]]
    check(not diffs, f"{len(layout_keys)} struct sizes/field offsets match C", diffs)
    cdiffs = []
    for k in [k for k in c_vals if k.startswith("const ")]:
        name = k[6:]
        cv = int(c_vals[k])
        sv = s_vals.get(k)
        if sv is None or cv & 0xFFFFFFFF != int(sv) & 0xFFFFFFFF or consts[name] & 0xFFFFFFFF != cv & 0xFFFFFFFF:
            cdiffs.append(f"{name}: sweat={sv} source={consts[name]} C={cv}")
    check(not cdiffs, f"{len(const_names)} VK_* constants match the headers", cdiffs)


# ------------------------------------------------------------ runtime ----

RUNTIME_MAIN = r'''use std.io (println, eprintln)
use std.env (var_opt)
use std.rt (to_u32, to_u64, to_usize, f32_from_bits, heap_alloc_count)
use std.time (monotonic_ns, sleep_ns)
use vkrt.shaders (square_comp, tri_vert, tri_frag)
use std.vulkan (
  Loader, Instance, Device, Buffer, Sampler, X11Window, VkDescriptorSetLayoutBinding, VkDescriptorPoolSize, VkError,
  VkSamplerCreateInfo, VkPipelineDepthStencilStateCreateInfo, VkXlibSurfaceCreateInfoKHR, VkXcbSurfaceCreateInfoKHR,
  instance_options, device_options, graphics_pipeline_desc, sampler_desc, vk_binding, vk_pool_size, vk_null_handle,
  vk_debug_error_count, vk_device_type_name, vk_version_string, vk_elapsed_ns,
  MEMORY_UPLOAD, MEMORY_READBACK, VK_QUEUE_COMPUTE_BIT, VK_QUEUE_GRAPHICS_BIT,
  VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, VK_BUFFER_USAGE_TRANSFER_DST_BIT,
  VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,
  VK_SHADER_STAGE_COMPUTE_BIT, VK_SHADER_STAGE_VERTEX_BIT, VK_SHADER_STAGE_FRAGMENT_BIT,
  VK_PIPELINE_BIND_POINT_COMPUTE,
  VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
  VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
  VK_ACCESS_SHADER_WRITE_BIT, VK_ACCESS_HOST_READ_BIT, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
  VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT, VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
  VK_ACCESS_TRANSFER_READ_BIT, VK_ACCESS_TRANSFER_WRITE_BIT,
  VK_FORMAT_R8G8B8A8_UNORM, VK_FORMAT_D32_SFLOAT, VK_COMPARE_OP_LESS,
  VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, VK_IMAGE_USAGE_TRANSFER_SRC_BIT, VK_IMAGE_USAGE_SAMPLED_BIT,
  VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
  VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
  VK_KHR_WAYLAND_SURFACE, VK_KHR_XLIB_SURFACE, VK_KHR_XCB_SURFACE
)

fn check_clock() io -> Unit {
  // A narrow clock wraps, high bits are ignored, and fractional ns round once.
  let a = vk_elapsed_ns(0xffffffffeu64, 3u64, 36u32, 2.5f32) else 0u64
  let b = vk_elapsed_ns(0xfffffffffffffffeu64, 3u64, 64u32, 2.0f32) else 0u64
  let c = vk_elapsed_ns(0x8000000000000001u64, 0x8000000000000002u64, 64u32, 1.0f32) else 0u64
  assert a == 13u64 && b == 10u64 && c == 1u64
  assert vk_elapsed_ns(0u64, 1u64, 0u32, 1.0f32).is_none()
  assert vk_elapsed_ns(0u64, 1u64, 35u32, 1.0f32).is_none()
  assert vk_elapsed_ns(0u64, 1u64, 65u32, 1.0f32).is_none()
  assert vk_elapsed_ns(0u64, 1u64, 64u32, 0.0f32).is_none()
  assert vk_elapsed_ns(0u64, 1u64, 64u32, -1.0f32).is_none()
  assert vk_elapsed_ns(0u64, 1u64, 64u32, f32_from_bits(0x7f800000u32)).is_none()
  assert vk_elapsed_ns(0u64, 1u64, 64u32, f32_from_bits(0x7fc00000u32)).is_none()
  assert vk_elapsed_ns(0u64, 0xffffffffffffffffu64, 64u32, 1.0f32).is_none()
  println("clock ok")
}

fn check_frames(ref dev: Device, timed: Bool) io fails VkError -> Unit {
  var frame = dev.create_gpu_frame(timed)?
  let null = vk_null_handle()
  assert frame.take_elapsed_ns().is_none()
  assert frame.submit(null, 0u32, null).is_err()
  let _ = frame.begin()?
  assert frame.begin().is_err()
  assert frame.wait(0u64).is_err()
  frame.submit(null, 0u32, null)?
  assert frame.begin().is_err()
  assert frame.take_elapsed_ns().is_none()
  let ready = frame.wait(5000000000u64)?
  assert ready
  assert frame.take_elapsed_ns().is_some() == timed
  let before = heap_alloc_count()
  for i in 0usize..16usize {
    let _ = frame.begin()?
    frame.submit(null, 0u32, null)?
    let polled = frame.wait(0u64)?
    if !polled {
      assert frame.take_elapsed_ns().is_none()
      let done = frame.wait(5000000000u64)?
      assert done
    }
    let elapsed = frame.take_elapsed_ns()
    assert elapsed.is_some() == timed
    assert frame.take_elapsed_ns().is_none()
  }
  let allocations = heap_alloc_count() - before
  println("frames timed={timed} allocations={allocations}")
  // Drop with work still pending must retire it before destroying the pool.
  let _ = frame.begin()?
  frame.submit(null, 0u32, null)?
}

fn two_large_buffers(ref dev: Device) fails VkError -> Buffer {
  // Drop the older dedicated allocation first. The newer head must stay live.
  let a = dev.create_buffer(33554436u64, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, MEMORY_UPLOAD)?
  let b = dev.create_buffer(33554436u64, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, MEMORY_UPLOAD)?
  let stats = dev.memory_stats()
  assert stats.blocks == 2usize && stats.dedicated_blocks == 2usize
  assert stats.allocations == 2usize && stats.optimal_bytes == 0u64
  assert stats.linear_bytes == a.allocation().size + b.allocation().size
  assert stats.reserved_bytes == stats.linear_bytes && stats.mapped_bytes == stats.reserved_bytes
  b
}

fn check_memory(ref dev: Device) fails VkError -> Unit {
  let buf = two_large_buffers(dev)?
  let before = heap_alloc_count()
  let stats = dev.memory_stats()
  assert heap_alloc_count() == before
  assert stats.used_bytes == buf.allocation().size && stats.allocations == 1usize
  assert stats.peak_used_bytes > stats.used_bytes && stats.peak_reserved_bytes > stats.reserved_bytes
  assert stats.blocks == 1usize && stats.dedicated_blocks == 1usize && dev.memory_block_count() == 1usize
  assert buf.read_bytes(0xffffffffffffffffu64, 2usize).is_err()
  assert buf.read_f32s(1u64, 0x4000000000000000usize).is_err()
  assert buf.read_u32s(1u64, 0x4000000000000000usize).is_err()
}

fn compute(ref dev: Device) io fails VkError -> Unit {
  let n = 1000usize
  var input: List[U32] = List.empty()
  var i = 0usize
  while i < n {
    input.push(to_u32(i) * 7919u32 + 3u32)
    i += 1usize
  }
  let buf = dev.create_buffer(to_u64(n * 4usize), VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, MEMORY_UPLOAD)?
  buf.write_u32s(0u64, input)?
  let words = square_comp()
  let shader = dev.create_shader_module_words(words)?
  var bindings: List[VkDescriptorSetLayoutBinding] = List.empty()
  bindings.push(vk_binding(0u32, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_SHADER_STAGE_COMPUTE_BIT))
  let dsl = dev.create_descriptor_set_layout(bindings)?
  var set_layouts: List[RawPtr] = List.empty()
  set_layouts.push(dsl.handle())
  let layout = dev.create_pipeline_layout(set_layouts, 4u32, VK_SHADER_STAGE_COMPUTE_BIT)?
  let pipeline = dev.create_compute_pipeline(layout, shader, "main")?
  var sizes: List[VkDescriptorPoolSize] = List.empty()
  sizes.push(vk_pool_size(VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1u32))
  let pool = dev.create_descriptor_pool(1u32, sizes)?
  let set = pool.allocate(dsl)?
  dev.write_buffer_descriptor(set, 0u32, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, buf)
  let cmd_pool = dev.create_command_pool(false)?
  let cb = cmd_pool.allocate()?
  cb.begin(true)?
  cb.bind_pipeline(pipeline)
  cb.bind_descriptor_set(VK_PIPELINE_BIND_POINT_COMPUTE, layout, 0u32, set)
  var pc: List[U32] = List.empty()
  pc.push(to_u32(n))
  cb.push_u32s(layout, VK_SHADER_STAGE_COMPUTE_BIT, 0u32, pc)
  cb.dispatch((to_u32(n) + 63u32) / 64u32, 1u32, 1u32)
  cb.buffer_barrier(buf, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, VK_ACCESS_SHADER_WRITE_BIT, VK_ACCESS_HOST_READ_BIT)
  cb.end()?
  let fence = dev.create_fence(false)?
  dev.queue().submit(cb, vk_null_handle(), 0u32, vk_null_handle(), fence.handle())?
  let done = fence.wait(5000000000u64)?
  println("compute done={done}")
  let out = buf.read_u32s(0u64, n)?
  var line = "compute"
  i = 0usize
  while i < n {
    line = line + " {out[i]}"
    i += 1usize
  }
  println(line)
}

fn triangle(ref dev: Device, rate: U64) io fails VkError -> Unit {
  let w = if rate == 0u64 { 64u32 } else { 1920u32 }
  let h = if rate == 0u64 { 64u32 } else { 1080u32 }
  let img = dev.create_image_2d(w, h, VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT)?
  let out = dev.create_buffer(to_u64(to_usize(w * h) * 4usize), VK_BUFFER_USAGE_TRANSFER_DST_BIT, MEMORY_READBACK)?
  let stats = dev.memory_stats()
  assert stats.allocations == 2usize && stats.optimal_bytes > 0u64
  assert stats.linear_bytes == out.allocation().size
  assert stats.linear_bytes + stats.optimal_bytes == stats.used_bytes
  assert stats.reserved_bytes >= stats.used_bytes && stats.reserved_bytes >= stats.mapped_bytes
  let vw = tri_vert()
  let fw = tri_frag()
  let vs = dev.create_shader_module_words(vw)?
  let fs = dev.create_shader_module_words(fw)?
  var no_sets: List[RawPtr] = List.empty()
  let layout = dev.create_pipeline_layout(no_sets, 8u32, VK_SHADER_STAGE_VERTEX_BIT)?
  let pipe = dev.create_graphics_pipeline(layout, vs, fs, graphics_pipeline_desc(VK_FORMAT_R8G8B8A8_UNORM))?
  var frame = dev.create_gpu_frame(dev.supports_timestamps())?
  var pc: List[F32] = List.empty()
  pc.push(0.0f32)
  pc.push(1.0f32)
  let count = if rate == 0u64 { 1u64 } else { rate * 10u64 }
  // Reserve the sample storage before timing and defer all output.
  var samples: List[U64] = List.empty()
  while samples.len() < to_usize(count) * 3usize { samples.push(0u64) }
  let epoch = monotonic_ns()
  var slot = 0u64
  while slot < count {
    if rate > 0u64 {
      let target = epoch + slot * 1000000000u64 / rate
      let now = monotonic_ns()
      if target > now { sleep_ns(target - now) }
    }
    let start = monotonic_ns()
    let cb = frame.begin()?
    cb.image_barrier(img.handle(), VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, 0u32, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT)
    cb.begin_rendering(img.view(), w, h, 0.0f32, 0.0f32, 0.0f32, 0.0f32)
    cb.bind_pipeline(pipe)
    cb.set_viewport_scissor(w, h)
    cb.push_f32s(layout, VK_SHADER_STAGE_VERTEX_BIT, 0u32, pc)
    cb.draw(3u32, 1u32, 0u32, 0u32)
    cb.end_rendering()
    cb.image_barrier(img.handle(), VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, VK_ACCESS_TRANSFER_READ_BIT)
    cb.copy_image_to_buffer(img.handle(), VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, w, h, out)
    cb.buffer_barrier(out, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_HOST_READ_BIT)
    frame.submit(vk_null_handle(), 0u32, vk_null_handle())?
    let done = frame.wait(5000000000u64)?
    assert done
    let finish = monotonic_ns()
    if rate > 0u64 {
      let gpu = frame.take_elapsed_ns() else 0u64
      let duration = finish - start
      let response = finish - (epoch + slot * 1000000000u64 / rate)
      let index = to_usize(slot) * 3usize
      samples[index] = duration
      samples[index + 1usize] = response
      samples[index + 2usize] = gpu
    }
    slot += 1u64
  }
  if rate > 0u64 {
    let center = out.read_u32s(to_u64((w * (h / 2u32) + w / 2u32) * 4u32), 1usize)?
    assert center[0usize] != 0u32
    var pos = 0usize
    while pos < samples.len() {
      let duration = samples[pos]
      let response = samples[pos + 1usize]
      let gpu = samples[pos + 2usize]
      println("pace {rate} {duration} {response} {gpu}")
      pos += 3usize
    }
    return
  }
  match frame.take_elapsed_ns() {
    .some(ns) { println("triangle_ns={ns}") }
    .none { println("triangle_ns=unavailable") }
  }
  let px = out.read_u32s(0u64, to_usize(w * h))?
  var line = "pixels"
  var i = 0usize
  while i < px.len() {
    line = line + " {px[i]}"
    i += 1usize
  }
  println(line)
}

fn check_depth_and_sampler(ref inst: Instance, ref dev: Device) io fails VkError -> Unit {
  assert dev.present_queue_family() == dev.queue_family()
  /* 1. Sampler + combined image sampler descriptor update. */
  let sampler = dev.create_sampler(sampler_desc())?
  let tex = dev.create_image_2d(4u32, 4u32, VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_USAGE_SAMPLED_BIT)?
  var bindings: List[VkDescriptorSetLayoutBinding] = List.empty()
  bindings.push(vk_binding(0u32, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, VK_SHADER_STAGE_FRAGMENT_BIT))
  let dsl = dev.create_descriptor_set_layout(bindings)?
  var sizes: List[VkDescriptorPoolSize] = List.empty()
  sizes.push(vk_pool_size(VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 1u32))
  let pool = dev.create_descriptor_pool(1u32, sizes)?
  let set = pool.allocate(dsl)?
  dev.write_combined_image_sampler(set, 0u32, tex.view(), VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL, sampler)

  /* 2. Depth attachment + LOAD_OP_LOAD multi-pass rendering. */
  let w = 64u32
  let h = 64u32
  let color = dev.create_image_2d(w, h, VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT)?
  let depth = dev.create_depth_image(w, h, VK_FORMAT_D32_SFLOAT)?
  let out = dev.create_buffer(to_u64(to_usize(w * h) * 4usize), VK_BUFFER_USAGE_TRANSFER_DST_BIT, MEMORY_READBACK)?
  let vw = tri_vert()
  let fw = tri_frag()
  let vs = dev.create_shader_module_words(vw)?
  let fs = dev.create_shader_module_words(fw)?
  var no_sets: List[RawPtr] = List.empty()
  let layout = dev.create_pipeline_layout(no_sets, 8u32, VK_SHADER_STAGE_VERTEX_BIT)?
  var desc = graphics_pipeline_desc(VK_FORMAT_R8G8B8A8_UNORM)
  desc.depth_format = VK_FORMAT_D32_SFLOAT
  desc.depth_test = true
  desc.depth_write = true
  desc.depth_compare_op = VK_COMPARE_OP_LESS
  let pipe = dev.create_graphics_pipeline(layout, vs, fs, desc)?
  var frame = dev.create_gpu_frame(false)?
  var pc: List[F32] = List.empty()
  pc.push(0.0f32)
  pc.push(1.0f32)

  /* Pass A: depth cleared to 1.0 -> z=0.0 passes LESS, then LOAD_OP_LOAD preserves pixels. */
  let cb = frame.begin()?
  cb.image_barrier(color.handle(), VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, 0u32, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT)
  cb.depth_barrier(depth.handle(), VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT, 0u32, VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT)
  cb.begin_rendering_with_depth(color.view(), depth.view(), w, h, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 1.0f32, false)
  cb.bind_pipeline(pipe)
  cb.set_viewport_scissor(w, h)
  cb.push_f32s(layout, VK_SHADER_STAGE_VERTEX_BIT, 0u32, pc)
  cb.draw(3u32, 1u32, 0u32, 0u32)
  cb.end_rendering()
  cb.image_barrier(color.handle(), VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT)
  cb.begin_rendering_load(color.view(), w, h)
  cb.end_rendering()
  cb.image_barrier(color.handle(), VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, VK_ACCESS_TRANSFER_READ_BIT)
  cb.copy_image_to_buffer(color.handle(), VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, w, h, out)
  cb.buffer_barrier(out, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_HOST_READ_BIT)
  frame.submit(vk_null_handle(), 0u32, vk_null_handle())?
  assert frame.wait(5000000000u64)?
  let px_pass = out.read_u32s(0u64, to_usize(w * h))?
  let center_pass = px_pass[to_usize(32u32 * w + 32u32)]
  assert center_pass != 0u32 && px_pass[0usize] == 0u32

  /* Pass B: depth cleared to 0.0 -> z=0.0 fails LESS, so entire image stays cleared to 0! */
  let cb2 = frame.begin()?
  cb2.image_barrier(color.handle(), VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_ACCESS_TRANSFER_READ_BIT, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT)
  cb2.depth_barrier(depth.handle(), VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL, VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT, VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT, VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT, VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT)
  cb2.begin_rendering_with_depth(color.view(), depth.view(), w, h, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, false)
  cb2.bind_pipeline(pipe)
  cb2.set_viewport_scissor(w, h)
  cb2.push_f32s(layout, VK_SHADER_STAGE_VERTEX_BIT, 0u32, pc)
  cb2.draw(3u32, 1u32, 0u32, 0u32)
  cb2.end_rendering()
  cb2.image_barrier(color.handle(), VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, VK_ACCESS_TRANSFER_READ_BIT)
  cb2.copy_image_to_buffer(color.handle(), VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, w, h, out)
  cb2.buffer_barrier(out, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_HOST_READ_BIT)
  frame.submit(vk_null_handle(), 0u32, vk_null_handle())?
  assert frame.wait(5000000000u64)?
  let px_rej = out.read_u32s(0u64, to_usize(w * h))?
  assert px_rej[to_usize(32u32 * w + 32u32)] == 0u32

  /* 3. WSI extension & null-handle guard checks (Wayland / Xlib / XCB). */
  let loader = Loader.open()?
  let exts = loader.extensions()
  var has_wl = false
  var has_xlib = false
  var has_xcb = false
  var ei = 0usize
  while ei < exts.len() {
    if exts[ei] == VK_KHR_WAYLAND_SURFACE { has_wl = true }
    if exts[ei] == VK_KHR_XLIB_SURFACE { has_xlib = true }
    if exts[ei] == VK_KHR_XCB_SURFACE { has_xcb = true }
    ei += 1usize
  }
  var wopts = instance_options("wsi-check")
  wopts.wayland = has_wl
  wopts.xlib = has_xlib
  wopts.xcb = has_xcb
  let winst = Instance.create(wopts)?
  assert winst.wayland_enabled() == has_wl
  assert winst.xlib_enabled() == has_xlib
  assert winst.xcb_enabled() == has_xcb
  assert winst.create_wayland_surface_raw(vk_null_handle(), vk_null_handle()).is_err()
  assert winst.create_xlib_surface_raw(vk_null_handle(), 0u64).is_err()
  assert winst.create_xcb_surface_raw(vk_null_handle(), 0u32).is_err()
  assert !winst.supports_wayland_present(dev.physical, dev.queue_family(), vk_null_handle())
  assert !winst.supports_xlib_present(dev.physical, dev.queue_family(), vk_null_handle(), 0u64)
  assert !winst.supports_xcb_present(dev.physical, dev.queue_family(), vk_null_handle(), 0u32)
  if var_opt("DISPLAY").unwrap_or("") == "" {
    let xw = X11Window.open(320u32, 240u32, "headless-check")
    assert xw.is_err()
  }
  println("depth_sampler_wsi ok wl={has_wl} xlib={has_xlib} xcb={has_xcb}")
}

fn run() io fails VkError -> Unit {
  var opts = instance_options("std.vulkan test")
  let want = var_opt("SWEAT_VK_VALIDATE") else ""
  opts.validation = want == "1"
  let inst = Instance.create(opts)?
  println("validation={inst.validation_enabled()}")
  let pd = inst.pick_physical_device(VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT)?
  println("device {pd.name} type={vk_device_type_name(pd.device_type)} api={vk_version_string(pd.api_version)}")
  let dev = Device.create(inst, pd, device_options())?
  let family = pd.queue_families[to_usize(dev.queue_family())]
  println("timestamp_bits={family.timestamp_valid_bits}")
  check_frames(dev, false)?
  if family.timestamp_valid_bits > 0u32 {
    assert dev.supports_timestamps()
    check_frames(dev, true)?
  }
  check_memory(dev)?
  let empty = dev.memory_stats()
  assert empty.blocks == 0usize && empty.dedicated_blocks == 0usize
  assert empty.used_bytes == 0u64 && empty.mapped_bytes == 0u64 && empty.reserved_bytes == 0u64
  compute(dev)?
  triangle(dev, 0u64)?
  check_depth_and_sampler(inst, dev)?
  if var_opt("SWEAT_FRAME_PACING").unwrap_or("") == "1" {
    triangle(dev, 60u64)?
    triangle(dev, 120u64)?
    triangle(dev, 240u64)?
  }
  let released = dev.memory_stats()
  assert released.allocations == 0usize && released.blocks > 0usize
  assert released.reserved_bytes > 0u64 && released.used_bytes == 0u64
  assert released.peak_reserved_bytes >= released.reserved_bytes
  println("memory ok")
  println("blocks={dev.memory_block_count()}")
}

fn main() io -> Unit {
  check_clock()
  let r = run()
  match r {
    .ok(_) { println("validation_errors={vk_debug_error_count()}") }
    .err(e) {
      if e.is_unavailable() {
        println("SKIP: {e.message}")
      } else {
        println("ERROR: {e.message}")
      }
    }
  }
}
'''

TRI = [(0.0, -0.6), (0.6, 0.5), (-0.6, 0.5)]


def edge_dist(px, py, a, b):
    (ax, ay), (bx, by) = a, b
    cross = (bx - ax) * (py - ay) - (by - ay) * (px - ax)
    return cross / ((bx - ax) ** 2 + (by - ay) ** 2) ** 0.5


def test_runtime(compiler):
    print("== runtime (compute + offscreen triangle)")
    shaders = {
        "square_comp": ROOT / "tests/vulkan/square.comp.spv",
        "tri_vert": TRIANGLE / "triangle.vert.spv",
        "tri_frag": TRIANGLE / "triangle.frag.spv",
    }
    pkg = write_pkg("vkrt", RUNTIME_MAIN, shaders)
    exe = WORK / "vkrt.bin"
    r = build(compiler, pkg, exe, ["--link-c", "--forbid-unsafe"])
    check(r.returncode == 0, "runtime program builds with --link-c --forbid-unsafe", r.stdout + r.stderr)
    if r.returncode != 0:
        return
    r2 = build(compiler, pkg, WORK / "vkrt_a64.o", ["--target", "aarch64-linux", "--emit-obj"])
    obj = WORK / "vkrt_a64.o"
    check(r2.returncode == 0 and obj.exists() and obj.read_bytes()[:4] == b"\x7fELF" and obj.read_bytes()[18] == 183,
          "AArch64 object emitted (EM_AARCH64)", r2.stdout + r2.stderr)

    env = dict(os.environ)
    env.pop("VK_INSTANCE_LAYERS", None)
    nodev = dict(env, VK_DRIVER_FILES=str(WORK / "no-such-icd.json"), VK_ICD_FILENAMES=str(WORK / "no-such-icd.json"))
    rn = run([str(exe)], env=nodev, timeout=60)
    check("clock ok" in rn.stdout, "timestamp rollover, precision and invalid clocks without an ICD", rn.stdout + rn.stderr)
    check(rn.returncode == 0 and "SKIP:" in rn.stdout, "no Vulkan driver -> graceful SKIP", rn.stdout + rn.stderr)

    layers = os.environ.get("VK_LAYER_PATH") or str(ROOT / "build/vkhdr/layers")
    validate = Path(layers).is_dir() and any(Path(layers).glob("*.json"))
    if validate:
        env["VK_LAYER_PATH"] = layers
        env["SWEAT_VK_VALIDATE"] = "1"
    res = run([str(exe)], env=env, timeout=120)
    if env.get("SWEAT_FRAME_PACING") == "1":
        (WORK / "pacing.log").write_text(res.stdout)
        for rate in (60, 120, 240):
            rows = [tuple(map(int, line.split()[2:])) for line in res.stdout.splitlines()
                    if line.startswith(f"pace {rate} ")]
            check(len(rows) == rate * 10, f"{rate} FPS offscreen samples", res.stderr[-500:])
            if rows:
                work, response, gpu = map(sorted, zip(*rows))
                misses = sum(ns * rate > 1_000_000_000 for ns in response)
                n = len(rows)
                print(f"{rate} FPS, {n} frames, {misses} missed deadlines, "
                      f"work p99 {work[n*99//100-1]/1e6:.3f} ms, "
                      f"scheduled-to-complete p99 {response[n*99//100-1]/1e6:.3f} ms, "
                      f"GPU p99 {gpu[n*99//100-1]/1e6:.3f} ms")
    out = res.stdout
    if "SKIP:" in out:
        skip("compute/offscreen", out.strip().splitlines()[-1])
        return
    dev = next((ln for ln in out.splitlines() if ln.startswith("device ")), "device ?")
    print(f"         {dev}")
    check(res.returncode == 0 and "ERROR" not in out, "runtime program ran", out[-2000:] + res.stderr[-2000:])
    check("frames timed=false allocations=0" in out, "untimed frame reuse and sequencing", out[:500])
    check("memory ok" in out, "buffer bounds, dedicated frees, pooled usage and memory peaks", out[-500:])
    if "timestamp_bits=0\n" in out:
        check("triangle_ns=unavailable" in out, "queue without timestamp support still renders", out[:500])
    else:
        timing = re.search(r"^triangle_ns=(\d+)$", out, re.M)
        check("frames timed=true allocations=0" in out and timing and int(timing[1]) < 5_000_000_000,
              "timed frame reuse, no heap churn and offscreen GPU timestamp interval", out[:500])

    comp = next((ln for ln in out.splitlines() if ln.startswith("compute ") and "done=" not in ln), "")
    got = [int(v) for v in comp.split()[1:]]
    want = [((i * 7919 + 3) ** 2) & 0xFFFFFFFF for i in range(1000)]
    check("compute done=true" in out and got == want, "compute shader squares 1000 u32 (vs Python)",
          f"got {got[:8]}... len={len(got)}")

    pix = next((ln for ln in out.splitlines() if ln.startswith("pixels ")), "")
    px = [int(v) for v in pix.split()[1:]]
    ok = len(px) == 64 * 64
    bad = []
    inside = 0
    if ok:
        for y in range(64):
            for x in range(64):
                nx, ny = (x + 0.5) / 32 - 1, (y + 0.5) / 32 - 1
                d = [edge_dist(nx, ny, TRI[i], TRI[(i + 1) % 3]) for i in range(3)]
                sign_in = all(v > 0 for v in d) or all(v < 0 for v in d)
                margin = min(abs(v) for v in d) * 32
                if margin < 1.0:
                    continue
                p = px[y * 64 + x]
                if sign_in:
                    inside += 1
                    if (p >> 24) != 255 or (p & 0xFFFFFF) == 0:
                        bad.append(f"({x},{y}) inside but 0x{p:08x}")
                elif p != 0:
                    bad.append(f"({x},{y}) outside but 0x{p:08x}")
        tx, ty = 32, int((-0.6 + 1) * 32 + 4)
        top = px[ty * 64 + tx]
        r_, g_, b_ = top & 255, (top >> 8) & 255, (top >> 16) & 255
        if not (r_ > g_ and r_ > b_):
            bad.append(f"pixel near the red vertex is 0x{top:08x}")
        for cx, cy in ((0, 0), (63, 0), (0, 63), (63, 63)):
            if px[cy * 64 + cx] != 0:
                bad.append(f"corner ({cx},{cy}) = 0x{px[cy * 64 + cx]:08x}")
    check(ok and inside > 500 and not bad, f"offscreen triangle matches reference rasterisation ({inside} interior px)", "\n".join(bad[:20]))
    check("depth_sampler_wsi ok " in out, "hardware depth test, LOAD_OP_LOAD, sampler descriptor, and WSI checks", out[-1000:])

    if validate and "validation=true" in out:
        check("validation_errors=0" in out and "[vulkan error]" not in res.stderr, "Khronos validation layer: 0 errors",
              res.stderr[-3000:])
    else:
        skip("validation", "VK_LAYER_KHRONOS_validation not found (set VK_LAYER_PATH)")


def test_example(compiler):
    print("== examples/vk-triangle")
    exe = WORK / "vk-triangle.bin"
    WORK.mkdir(parents=True, exist_ok=True)
    r = build(compiler, ROOT / "examples/vk-triangle", exe, ["--link-c", "--forbid-unsafe"])
    check(r.returncode == 0 and exe.exists(), "builds with --link-c --forbid-unsafe", r.stdout + r.stderr)
    obj = WORK / "vk-triangle-a64.o"
    r2 = build(compiler, ROOT / "examples/vk-triangle", obj, ["--target", "aarch64-linux", "--emit-obj"])
    check(r2.returncode == 0 and obj.exists(), "AArch64 object emitted", r2.stdout + r2.stderr)
    if os.environ.get("SWEAT_VK_WINDOW") != "1" or not os.environ.get("WAYLAND_DISPLAY"):
        skip("window run", "set SWEAT_VK_WINDOW=1 with WAYLAND_DISPLAY to present 30 frames")
        return
    env = dict(os.environ)
    args = [str(exe), "--frames", "30", "--gpu-timing"]
    layers = os.environ.get("VK_LAYER_PATH") or str(ROOT / "build/vkhdr/layers")
    if Path(layers).is_dir():
        env["VK_LAYER_PATH"] = layers
        args.append("--validate")
    res = run(args, env=env, timeout=60)
    if res.returncode == 2:
        skip("window run", (res.stdout + res.stderr).strip()[-200:])
        return
    check(res.returncode == 0 and "presented 30 frames" in res.stdout, "presents 30 frames", res.stdout + res.stderr[-2000:])
    if "queue does not support GPU timestamps" in res.stderr:
        skip("GPU timing", "no timestamp support")
    else:
        count = re.search(r"GPU timing: submissions=(\d+)", res.stdout)
        check(count and int(count[1]) >= 30 and "sweat_draw_allocations=0\n" in res.stdout,
              "all timed submissions including the final in-flight slots", res.stdout + res.stderr[-2000:])


def test_tools(check_shaders):
    print("== generated sources")
    gen_path = ROOT / "compiler/src/stdlib_vulkan.swt"
    result = run([WORK / "swt_to_stdlib", WORK / "vulkan.swt", "vulkan", "--out", gen_path, "--check"])
    check(vulkan_source().startswith("module std.vulkan\n") and result.returncode == 0,
          "compiler/src/stdlib_vulkan.swt is canonical tools/swt_to_stdlib.swt output", result.stderr)
    tool = WORK / "spirv-to-sweat"
    triangle = [tool, "--triangle", ROOT / "examples/vk-triangle", "--check"]
    r = run([*triangle, "--from-spv"])
    check(r.returncode == 0, "embedded triangle matches the reference SPIR-V", r.stdout + r.stderr)
    if check_shaders:
        r = run(triangle)
        check(r.returncode == 0, "triangle GLSL rebuild and spirv-val", r.stdout + r.stderr)
    src = WORK / "input=shader.spv"
    output = WORK / "checked.swt"
    output.write_text("old content")
    src.write_bytes((TRIANGLE / "triangle.vert.spv").read_bytes())
    cmd = [tool, "demo.shaders", output, f"vertex={src}"]
    check(run([*cmd, "--check"]).returncode == 1 and output.read_text() == "old content",
          "stale shader check leaves output untouched")
    check(run(cmd).returncode == 0 and run([*cmd, "--check"]).returncode == 0,
          "SPIR-V paths may contain equals signs")
    original = output.read_bytes()
    for reason, args in [("duplicate name", [*cmd, cmd[-1]]),
                         ("missing path", [*cmd[:-1], "broken"]),
                         ("invalid name", [*cmd[:-1], f"bad-name={src}"])]:
        check(run(args).returncode == 1 and output.read_bytes() == original,
              f"preserve the module on {reason}")
    for data in (bytes(20), bytes(21), bytes(16)):
        src.write_bytes(data)
        check(run(cmd).returncode == 1 and output.read_bytes() == original,
              f"reject malformed SPIR-V ({len(data)} bytes) before writing")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    ap.add_argument("--check-shaders", action="store_true",
                    help="recompile the triangle with glslc and check with spirv-val")
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    WORK.mkdir(parents=True, exist_ok=True)
    setup_stdlib_tool(compiler)
    result = build(compiler, ROOT / "tools/spirv_to_sweat.swt", WORK / "spirv-to-sweat",
                   ["--release", "--forbid-unsafe"])
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    test_tools(args.check_shaders)
    if os.uname().machine != "x86_64":
        skip("ABI/runtime/example", "--link-c requires an x86-64 host")
    else:
        test_abi(compiler)
        test_runtime(compiler)
        test_example(compiler)
    print(f"\ntest_vulkan: {PASS} passed, {FAIL} failed, {SKIP} skipped")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
