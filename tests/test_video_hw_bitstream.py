#!/usr/bin/env python3
"""Comprehensive Wave-3 verification suite for Pure-Sweat Video Bitstream Parsers,
Zero-Copy DmaBufFrame/VideoPipeline, Linux V4L2 Capture/M2M Bindings, and
KMS/Wayland Zero-Copy Video Presentation.

Covers (under --forbid-unsafe --check-leaks, 0 heap/FD leaks, zero ffprobe):
  1. Host C UAPI ABI verification against <linux/videodev2.h>, <drm/drm.h>,
     <drm/drm_mode.h>, <drm/drm_fourcc.h> (struct sizes, offsets, ioctls, fourccs).
  2. Real libx264 H.264 Annex-B & AVCC bitstreams (Baseline w/ EPB 00 00 03,
     High 1920x1080 w/ cropping + BT.709 + NTSC 30000/1001, High 10-bit 640x360
     BT.2020 Full 60fps w/ EPB, Interlaced frame_mbs_only=0 1920x1080, High 4:2:2,
     High 4:4:4, avcC box, PPS CAVLC/CABAC, IDR vs non-IDR) + truncated/malformed fuzzing.
  3. Real libaom-av1 OBU streams (8-bit BT.709 Limited & 10-bit BT.2020 Full,
     keyframe vs inter, reduced still header, multi-byte LEB128, ext header) and
     real libvpx-vp9 frames (Profile 0 8-bit 640x360, Profile 2 10-bit 320x180,
     Profile 1/3, keyframe vs inter) + unified probe_video_packet + malformed fuzzing.
  4. Pure --max-allocs 0 gate on BitReader + H.264 SPS + AV1 SeqHdr + VP9 Header.
  5. VideoPipeline 0-alloc/frame steady-state proof across 30+ frames (FramePool ->
     NV12/YUYV -> Bgra8 -> Bilinear/Letterbox -> RGBA overlay -> sink) + DmaBufFrame
     move-only resource FD cleanup (single FD, shared multi-plane FD, take_fd, borrowed).
  6. std.v4l2 struct packing/unpacking, MockV4l2Source 0-alloc steady-state capture +
     memfd DMA-BUF export, V4l2Device safe error paths & enumerate_devices().
  7. std.kms DRM PRIME/ADDFB2 struct packing + safe invalid-fd checks + memory-backed
     KmsScreen.present_video_frame (Bgra8/Rgba8/Nv12 pixel verification).
  8. std.wayland zwp_linux_dmabuf_v1 wire encoding + live AF_UNIX SCM_RIGHTS import
     roundtrip + zero-alloc WlShmBuffer.blit_video_frame & live present_video_frame_shm.
  9. Cross-target `sweat check` on x86_64-linux, aarch64-linux, macos-aarch64,
     windows-x64, and wasm32 for std.video, std.v4l2, std.kms, and std.wayland.
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            for ln in detail.strip().splitlines()[:25]:
                print(f"         {ln}")


def run_cmd(cmd, timeout=180):
    return subprocess.run(
        [str(x) for x in cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def parse_swt_consts(path: Path) -> dict[str, int]:
    text = path.read_text(encoding="utf-8")
    out: dict[str, int] = {}
    for m in re.finditer(
        r"pub\s+const\s+([A-Z0-9_]+)\s*:\s*(?:U64|U32|USize|Int)\s*=\s*(0x[0-9a-fA-F]+|\d+)",
        text,
    ):
        name, raw = m.group(1), m.group(2)
        out[name] = int(raw, 16) if raw.startswith("0x") else int(raw, 10)
    return out


def verify_host_uapi_abi(td: Path) -> None:
    """Compile a small C probe against host Linux UAPI headers and verify every
    V4L2 & DRM ioctl number, struct size, flag, and fourcc constant."""
    c_src = r"""
#include <stdio.h>
#include <stddef.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <drm/drm_fourcc.h>

#define EMIT(k, v) printf("%s=%llu\n", k, (unsigned long long)(v))

int main(void) {
  EMIT("V4L2_CAPABILITY_SIZE", sizeof(struct v4l2_capability));
  EMIT("V4L2_FORMAT_SIZE", sizeof(struct v4l2_format));
  EMIT("V4L2_PIX_FORMAT_MPLANE_SIZE", sizeof(struct v4l2_pix_format_mplane));
  EMIT("V4L2_PLANE_PIX_FORMAT_SIZE", sizeof(struct v4l2_plane_pix_format));
  EMIT("V4L2_REQUESTBUFFERS_SIZE", sizeof(struct v4l2_requestbuffers));
  EMIT("V4L2_BUFFER_SIZE", sizeof(struct v4l2_buffer));
  EMIT("V4L2_PLANE_SIZE", sizeof(struct v4l2_plane));
  EMIT("V4L2_EXPORTBUFFER_SIZE", sizeof(struct v4l2_exportbuffer));
  EMIT("V4L2_FMTDESC_SIZE", sizeof(struct v4l2_fmtdesc));
  EMIT("VIDEO_MAX_PLANES", VIDEO_MAX_PLANES);
  /* Verify key LP64 MPLANE struct offsets directly */
  if (offsetof(struct v4l2_buffer, m.planes) != 64 || offsetof(struct v4l2_buffer, length) != 72) return 2;
  if (offsetof(struct v4l2_plane, bytesused) != 0 || offsetof(struct v4l2_plane, length) != 4
      || offsetof(struct v4l2_plane, m.mem_offset) != 8 || offsetof(struct v4l2_plane, m.fd) != 8
      || offsetof(struct v4l2_plane, data_offset) != 16) return 3;

  EMIT("VIDIOC_QUERYCAP", VIDIOC_QUERYCAP);
  EMIT("VIDIOC_ENUM_FMT", VIDIOC_ENUM_FMT);
  EMIT("VIDIOC_G_FMT", VIDIOC_G_FMT);
  EMIT("VIDIOC_S_FMT", VIDIOC_S_FMT);
  EMIT("VIDIOC_TRY_FMT", VIDIOC_TRY_FMT);
  EMIT("VIDIOC_REQBUFS", VIDIOC_REQBUFS);
  EMIT("VIDIOC_QUERYBUF", VIDIOC_QUERYBUF);
  EMIT("VIDIOC_QBUF", VIDIOC_QBUF);
  EMIT("VIDIOC_EXPBUF", VIDIOC_EXPBUF);
  EMIT("VIDIOC_DQBUF", VIDIOC_DQBUF);
  EMIT("VIDIOC_STREAMON", VIDIOC_STREAMON);
  EMIT("VIDIOC_STREAMOFF", VIDIOC_STREAMOFF);

  EMIT("V4L2_BUF_TYPE_VIDEO_CAPTURE", V4L2_BUF_TYPE_VIDEO_CAPTURE);
  EMIT("V4L2_BUF_TYPE_VIDEO_OUTPUT", V4L2_BUF_TYPE_VIDEO_OUTPUT);
  EMIT("V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE", V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE);
  EMIT("V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE", V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE);
  EMIT("V4L2_MEMORY_MMAP", V4L2_MEMORY_MMAP);
  EMIT("V4L2_MEMORY_USERPTR", V4L2_MEMORY_USERPTR);
  EMIT("V4L2_MEMORY_DMABUF", V4L2_MEMORY_DMABUF);

  EMIT("V4L2_CAP_VIDEO_CAPTURE", V4L2_CAP_VIDEO_CAPTURE);
  EMIT("V4L2_CAP_VIDEO_OUTPUT", V4L2_CAP_VIDEO_OUTPUT);
  EMIT("V4L2_CAP_VIDEO_CAPTURE_MPLANE", V4L2_CAP_VIDEO_CAPTURE_MPLANE);
  EMIT("V4L2_CAP_VIDEO_OUTPUT_MPLANE", V4L2_CAP_VIDEO_OUTPUT_MPLANE);
  EMIT("V4L2_CAP_VIDEO_M2M", V4L2_CAP_VIDEO_M2M);
  EMIT("V4L2_CAP_VIDEO_M2M_MPLANE", V4L2_CAP_VIDEO_M2M_MPLANE);
  EMIT("V4L2_CAP_STREAMING", V4L2_CAP_STREAMING);
  EMIT("V4L2_CAP_DEVICE_CAPS", V4L2_CAP_DEVICE_CAPS);

  EMIT("V4L2_PIX_FMT_NV12", V4L2_PIX_FMT_NV12);
  EMIT("V4L2_PIX_FMT_YU12", V4L2_PIX_FMT_YUV420);
  EMIT("V4L2_PIX_FMT_YUYV", V4L2_PIX_FMT_YUYV);
  EMIT("V4L2_PIX_FMT_MJPG", V4L2_PIX_FMT_MJPEG);
  EMIT("V4L2_PIX_FMT_H264", V4L2_PIX_FMT_H264);
  EMIT("V4L2_PIX_FMT_VP90", V4L2_PIX_FMT_VP9);
  EMIT("V4L2_PIX_FMT_AV01", v4l2_fourcc('A','V','0','1'));

  EMIT("DRM_PRIME_HANDLE_SIZE", sizeof(struct drm_prime_handle));
  EMIT("DRM_MODE_FB_CMD2_SIZE", sizeof(struct drm_mode_fb_cmd2));
  EMIT("DRM_IOCTL_GEM_CLOSE", DRM_IOCTL_GEM_CLOSE);
  EMIT("DRM_IOCTL_PRIME_HANDLE_TO_FD", DRM_IOCTL_PRIME_HANDLE_TO_FD);
  EMIT("DRM_IOCTL_PRIME_FD_TO_HANDLE", DRM_IOCTL_PRIME_FD_TO_HANDLE);
  EMIT("DRM_IOCTL_MODE_ADDFB2", DRM_IOCTL_MODE_ADDFB2);
  EMIT("DRM_IOCTL_MODE_RMFB", DRM_IOCTL_MODE_RMFB);
  EMIT("DRM_CLOEXEC", DRM_CLOEXEC);
  EMIT("DRM_RDWR", DRM_RDWR);
  EMIT("DRM_MODE_FB_MODIFIERS", DRM_MODE_FB_MODIFIERS);
  EMIT("DRM_FORMAT_NV12", DRM_FORMAT_NV12);
  EMIT("DRM_FORMAT_YU12", DRM_FORMAT_YUV420);
  EMIT("DRM_FORMAT_XR24", DRM_FORMAT_XRGB8888);
  EMIT("DRM_FORMAT_AR24", DRM_FORMAT_ARGB8888);
  EMIT("DRM_FORMAT_AB24", DRM_FORMAT_ABGR8888);
  return 0;
}
"""
    c_path = td / "uapi_probe.c"
    b_path = td / "uapi_probe"
    c_path.write_text(c_src, encoding="utf-8")
    r_cc = run_cmd(["cc", "-O2", c_path, "-o", b_path])
    if r_cc.returncode != 0:
        check(False, "host UAPI C probe compiles", r_cc.stderr)
        return
    r_run = run_cmd([b_path])
    if r_run.returncode != 0:
        check(False, "host UAPI C probe executes", r_run.stderr)
        return
    expected: dict[str, int] = {}
    for line in r_run.stdout.strip().splitlines():
        k, v = line.split("=", 1)
        expected[k] = int(v)

    v4l2_consts = parse_swt_consts(ROOT / "compiler" / "src" / "stdlib_v4l2.swt")
    kms_consts = parse_swt_consts(ROOT / "compiler" / "src" / "stdlib_kms.swt")
    combined = {**v4l2_consts, **kms_consts}
    mismatches = []
    for k, exp_v in expected.items():
        got = combined.get(k)
        if got != exp_v:
            mismatches.append(f"{k}: got={got} expected={exp_v}")
    check(
        len(mismatches) == 0,
        f"all {len(expected)} V4L2 & DRM UAPI struct sizes/ioctls/fourccs match host kernel headers",
        "\n".join(mismatches),
    )


SWEAT_TEST_SRC = r'''@forbid(unsafe)
module test_video_hw_bitstream

use std.video (
  VideoError, PixelFormat, ColorMatrix, ColorRange, Rational,
  VideoFrame, FramePool, Packet,
  BitReader,
  H264_NAL_SLICE, H264_NAL_IDR, H264_NAL_SPS, H264_NAL_PPS,
  H264NalSpan, H264Sps, H264Pps,
  h264_split_annexb, h264_split_annexb_into, h264_split_avcc, h264_parse_avcc_config,
  h264_is_keyframe_annexb, h264_is_keyframe_avcc, h264_parse_sps, h264_parse_pps,
  AV1_OBU_SEQUENCE_HEADER, AV1_OBU_TEMPORAL_DELIMITER, AV1_OBU_FRAME_HEADER, AV1_OBU_FRAME,
  AV1_FRAME_KEY, AV1_FRAME_INTER,
  Av1ObuSpan, Av1SequenceHeader, Av1FrameHeader,
  av1_split_obus, av1_parse_sequence_header, av1_parse_frame_header,
  Vp9FrameHeader, vp9_parse_frame_header,
  VideoCodec, VideoStreamInfo, probe_video_bytes, probe_video_packet,
  DmaBufPlane, DmaBufFrame, dmabuf_fd_is_open,
  ScaleMode, VideoPipelineConfig, VideoPipeline
)
use std.v4l2 (
  V4L2_CAPABILITY_SIZE, V4L2_FORMAT_SIZE, V4L2_REQUESTBUFFERS_SIZE,
  V4L2_BUFFER_SIZE, V4L2_PLANE_SIZE, V4L2_EXPORTBUFFER_SIZE, V4L2_FMTDESC_SIZE,
  VIDEO_MAX_PLANES,
  VIDIOC_QUERYCAP, VIDIOC_S_FMT, VIDIOC_REQBUFS, VIDIOC_QBUF, VIDIOC_DQBUF,
  VIDIOC_EXPBUF, VIDIOC_STREAMON, VIDIOC_STREAMOFF,
  V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
  V4L2_MEMORY_MMAP, V4L2_MEMORY_DMABUF,
  V4L2_CAP_VIDEO_CAPTURE, V4L2_CAP_VIDEO_M2M, V4L2_CAP_STREAMING, V4L2_CAP_DEVICE_CAPS,
  V4L2_PIX_FMT_NV12, V4L2_PIX_FMT_YU12, V4L2_PIX_FMT_YUYV, V4L2_PIX_FMT_MJPG,
  V4L2_PIX_FMT_H264, V4L2_PIX_FMT_VP90, V4L2_PIX_FMT_AV01,
  v4l2_fourcc, v4l2_fourcc_str, v4l2_fourcc_to_pixel_format, pixel_format_to_v4l2_fourcc,
  v4l2_encode_format, v4l2_decode_format, v4l2_encode_reqbufs,
  v4l2_encode_exportbuffer, v4l2_encode_plane, v4l2_decode_plane,
  v4l2_encode_buffer_mplane, v4l2_decode_buffer_mplane,
  v4l2_encode_buffer, v4l2_decode_buffer, v4l2_decode_caps,
  V4l2PlaneInfo, V4l2Device, V4l2CodecMode, V4l2M2mCodec, MockV4l2Source
)
use std.kms (
  DRM_PRIME_HANDLE_SIZE, DRM_MODE_FB_CMD2_SIZE,
  DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_PRIME_FD_TO_HANDLE,
  DRM_IOCTL_MODE_ADDFB2, DRM_IOCTL_MODE_RMFB, DRM_IOCTL_GEM_CLOSE,
  DRM_CLOEXEC, DRM_RDWR, DRM_MODE_FB_MODIFIERS,
  DRM_FORMAT_NV12, DRM_FORMAT_YU12, DRM_FORMAT_XR24, DRM_FORMAT_AR24,
  DRM_FORMAT_MOD_LINEAR,
  DrmFb2Spec, drm_fourcc, drm_pixel_format_to_fourcc,
  drm_encode_prime_handle, drm_encode_fb_cmd2,
  drm_prime_fd_to_handle, drm_prime_handle_to_fd, drm_mode_add_fb2, drm_mode_rm_fb, drm_gem_close,
  drm_import_dmabuf_fb2
)
use std.wayland (
  WL_SHM_FORMAT_ARGB8888, WL_SURFACE_ATTACH, WL_SURFACE_DAMAGE_BUFFER, WL_SURFACE_COMMIT,
  ZWP_LINUX_DMABUF_V1_CREATE_PARAMS, ZWP_LINUX_BUFFER_PARAMS_V1_ADD,
  ZWP_LINUX_BUFFER_PARAMS_V1_CREATE, ZWP_LINUX_BUFFER_PARAMS_V1_CREATE_IMMED,
  ZWP_LINUX_BUFFER_PARAMS_V1_DESTROY, ZWP_LINUX_BUFFER_PARAMS_V1_FLAGS_Y_INVERT,
  WlBufReader, WlShmBuffer, WlConnection, wl_close_fd,
  wl_dmabuf_encode_create_params, wl_dmabuf_encode_add_plane,
  wl_dmabuf_encode_create, wl_dmabuf_encode_create_immed, wl_dmabuf_encode_destroy_params,
  present_video_frame_shm
)
use std.unix (UnixListener, UnixStream)
use std.image (Image, rgba)
use std.rt (
  zeroed_bytes, to_u8, to_u32, to_u64, to_i32, to_int, to_usize,
  heap_alloc_count, alloc_scope_begin, alloc_scope_end, alloc_scope_allocs
)

fn hex_nibble(b: U8) -> U8 {
  if b >= 48u8 && b <= 57u8 { return b - 48u8 }
  if b >= 97u8 && b <= 102u8 { return b - 87u8 }
  if b >= 65u8 && b <= 70u8 { return b - 55u8 }
  0u8
}

fn from_hex(s: String) -> Bytes {
  let n = s.len() / 2usize
  var out = Bytes.with_capacity(n)
  var i: USize = 0usize
  while i < n {
    let hi = hex_nibble(s.byte_at(i * 2usize))
    let lo = hex_nibble(s.byte_at(i * 2usize + 1usize))
    (inout out).push((hi << 4u8) | lo)
    i += 1usize
  }
  out
}

fn push_annexb4(inout out: Bytes, ref nal: Bytes) -> Unit {
  (inout out).push(0u8); (inout out).push(0u8); (inout out).push(0u8); (inout out).push(1u8)
  (inout out).extend(nal)
}

fn push_annexb3(inout out: Bytes, ref nal: Bytes) -> Unit {
  (inout out).push(0u8); (inout out).push(0u8); (inout out).push(1u8)
  (inout out).extend(nal)
}

fn push_avcc4(inout out: Bytes, ref nal: Bytes) -> Unit {
  let l = to_u32(nal.len())
  (inout out).push(to_u8((l >> 24u32) & 255u32))
  (inout out).push(to_u8((l >> 16u32) & 255u32))
  (inout out).push(to_u8((l >> 8u32) & 255u32))
  (inout out).push(to_u8(l & 255u32))
  (inout out).extend(nal)
}

fn rd_u32_le(ref b: Bytes, off: USize) -> U32 {
  to_u32(b[off]) | (to_u32(b[off + 1usize]) << 8u32) | (to_u32(b[off + 2usize]) << 16u32) | (to_u32(b[off + 3usize]) << 24u32)
}

fn rd_u64_le(ref b: Bytes, off: USize) -> U64 {
  var v: U64 = 0u64
  var i: USize = 0usize
  while i < 8usize {
    v = v | (to_u64(b[off + i]) << to_u64(i * 8usize))
    i += 1usize
  }
  v
}

test "bitreader_epb_expgolomb_and_zero_alloc_gate" {
  // 1. Direct EPB 0x00 0x00 0x03 unescaping without heap allocation
  // Raw RBSP: 00 00 00 00 01 02 03 -> NAL with EPB: 00 00 03 00 00 03 01 02 03
  let epb_buf = Bytes.from([0u8, 0u8, 3u8, 0u8, 0u8, 3u8, 1u8, 2u8, 3u8])
  // Real libx264 High 1920x1080 SPS (with cropping 1088->1080, BT.709, Limited, 30000/1001 fps)
  let sps_1080 = from_hex("67640028acd940780227e5c05a810100a000007d20001d4c01e30632c0")
  // Real libx264 High 10-bit 640x360 SPS (with EPB 00 00 03, BT.2020, Full, 60fps)
  let sps_10bit = from_hex("676e001fa6cd940a02ff97016e04041280000003008000003c078c18cb")
  // Real libaom-av1 sequence header OBU payload (320x180, 10-bit, BT.2020, Full)
  let av1_sh = from_hex("000000043cfeccdaf95020209840")
  // Real libvpx-vp9 keyframe (Profile 0, 640x360, BT.709, Limited)
  let vp9_kf = from_hex("824983424027f016760038241c18")

  // Exp-Golomb test bytes:
  // ue: 0 -> 1, 1 -> 010, 2 -> 011, 3 -> 00100, 4 -> 00101, 5 -> 00110, 6 -> 00111, 7 -> 0001000
  // bits: 1 010 011 00100 00101 00110 00111 0001000 = 10100110 01000010 10011000 11100010 00(000000)
  let eg_buf = Bytes.from([0xa6u8, 0x42u8, 0x98u8, 0xe2u8, 0x00u8])

  // Verify 0 heap allocations across BitReader + H.264 SPS + AV1 SeqHdr + VP9 Header!
  let sc = alloc_scope_begin(0u64, 0u64)
  let before = heap_alloc_count()

  var rb = BitReader.h264_rbsp(epb_buf, 0usize, epb_buf.len()) else panic("rb")
  assert ((inout rb).read_u32(8u32) else panic("b0")) == 0u32
  assert ((inout rb).read_u32(8u32) else panic("b1")) == 0u32
  assert ((inout rb).read_u32(8u32) else panic("b2")) == 0u32
  assert ((inout rb).read_u32(8u32) else panic("b3")) == 0u32
  assert ((inout rb).read_u32(8u32) else panic("b4")) == 1u32
  assert ((inout rb).read_u32(8u32) else panic("b5")) == 2u32
  assert ((inout rb).read_u32(8u32) else panic("b6")) == 3u32
  assert !rb.has_more_data()

  var eg = BitReader.new(eg_buf)
  assert ((inout eg).read_ue() else panic("ue0")) == 0u32
  assert ((inout eg).read_ue() else panic("ue1")) == 1u32
  assert ((inout eg).read_ue() else panic("ue2")) == 2u32
  assert ((inout eg).read_ue() else panic("ue3")) == 3u32
  assert ((inout eg).read_ue() else panic("ue4")) == 4u32
  assert ((inout eg).read_ue() else panic("ue5")) == 5u32
  assert ((inout eg).read_ue() else panic("ue6")) == 6u32
  assert ((inout eg).read_ue() else panic("ue7")) == 7u32

  var seg = BitReader.new(eg_buf)
  assert ((inout seg).read_se() else panic("se0")) == 0i32
  assert ((inout seg).read_se() else panic("se1")) == 1i32
  assert ((inout seg).read_se() else panic("se2")) == -1i32
  assert ((inout seg).read_se() else panic("se3")) == 2i32
  assert ((inout seg).read_se() else panic("se4")) == -2i32
  assert ((inout seg).read_se() else panic("se5")) == 3i32
  assert ((inout seg).read_se() else panic("se6")) == -3i32

  let s1 = h264_parse_sps(sps_1080, 0usize, sps_1080.len()) else panic("sps_1080")
  assert s1.width == 1920u32 && s1.height == 1080u32 && s1.profile_idc == 100u8 && s1.level_idc == 40u8
  assert s1.crop_bottom == 4u32 && s1.bit_depth_luma == 8u8 && s1.frame_mbs_only
  assert s1.color_matrix == ColorMatrix.Bt709 && s1.color_range == ColorRange.Limited
  assert s1.has_timing && s1.fps.num == 30000 && s1.fps.den == 1001

  let s2 = h264_parse_sps(sps_10bit, 0usize, sps_10bit.len()) else panic("sps_10bit")
  assert s2.width == 640u32 && s2.height == 360u32 && s2.profile_idc == 110u8
  assert s2.bit_depth_luma == 10u8 && s2.bit_depth_chroma == 10u8
  assert s2.color_matrix == ColorMatrix.Bt2020 && s2.color_range == ColorRange.Full
  assert s2.has_timing && s2.fps.num == 60 && s2.fps.den == 1

  let ash = av1_parse_sequence_header(av1_sh, 0usize, av1_sh.len()) else panic("av1_sh")
  assert ash.max_frame_width == 320u32 && ash.max_frame_height == 180u32 && ash.bit_depth == 10u8
  assert ash.color_matrix == ColorMatrix.Bt2020 && ash.color_range == ColorRange.Full

  let v9 = vp9_parse_frame_header(vp9_kf) else panic("vp9_kf")
  assert v9.is_keyframe && v9.profile == 0u8 && v9.width == 640u32 && v9.height == 360u32
  assert v9.color_matrix == ColorMatrix.Bt709 && v9.color_range == ColorRange.Limited

  let delta = heap_alloc_count() - before
  if sc == 1u64 {
    let _ = alloc_scope_end()
    assert alloc_scope_allocs() == 0u64
  }
  assert delta == 0u64
}

test "h264_annexb_avcc_profiles_cropping_epb_and_fuzzing" {
  // Real libx264 vectors: Baseline 320x240 (EPB), High 1920x1080 (cropped+VUI),
  // High 10-bit 640x360 (EPB+BT.2020+Full), Interlaced 1920x1080 (frame_mbs_only=0+EPB),
  // High 4:2:2 320x240 (EPB), High 4:4:4 320x240 (EPB).
  let sps_base = from_hex("6742c01ed90141fb011000000300100000030320f162e480")
  let pps_base = from_hex("68cb83cb20")
  let idr_base = from_hex("6588840bf118a00028731c0004d6a380")
  let non_idr  = from_hex("419a3815e012d8")

  // Annex-B mixed 4-byte & 3-byte start codes
  var annexb = Bytes.empty()
  push_annexb4(inout annexb, sps_base)
  push_annexb3(inout annexb, pps_base)
  push_annexb4(inout annexb, idr_base)
  let nals = h264_split_annexb(annexb)
  assert nals.len() == 3usize
  assert nals[0usize].nal_unit_type == H264_NAL_SPS && !nals[0usize].is_idr
  assert nals[1usize].nal_unit_type == H264_NAL_PPS && !nals[1usize].is_idr
  assert nals[2usize].nal_unit_type == H264_NAL_IDR && nals[2usize].is_idr
  assert h264_is_keyframe_annexb(annexb)

  let info_b = probe_video_packet(VideoCodec.H264AnnexB, Packet.new(0, false, annexb)) else panic("probe base")
  assert info_b.width == 320u32 && info_b.height == 240u32 && info_b.profile == 66u8 && info_b.level == 30u8
  assert info_b.bit_depth == 8u8 && info_b.chroma_subsampling == "4:2:0"
  assert info_b.fps.num == 25 && info_b.fps.den == 1 && info_b.keyframe && info_b.has_sequence_header

  let pps_b = h264_parse_pps(annexb, nals[1usize].offset, nals[1usize].len) else panic("pps_b")
  assert pps_b.pps_id == 0u32 && pps_b.sps_id == 0u32 && !pps_b.entropy_coding_cabac

  // Non-IDR Annex-B packet is NOT a keyframe
  var p_slice = Bytes.empty()
  push_annexb4(inout p_slice, non_idr)
  assert !h264_is_keyframe_annexb(p_slice)
  let info_p = probe_video_bytes(VideoCodec.H264AnnexB, p_slice) else panic("probe p")
  assert !info_p.keyframe && !info_p.has_sequence_header

  // AVCC 4-byte length-prefixed High 1920x1080 + PPS (CABAC) + IDR
  let sps_hi = from_hex("67640028acd940780227e5c05a810100a000007d20001d4c01e30632c0")
  let pps_hi = from_hex("68ebe3cb22c0")
  let idr_hi = from_hex("658884002bfffed8e7f32c9d4b1ab438")
  var avcc_pkt = Bytes.empty()
  push_avcc4(inout avcc_pkt, sps_hi)
  push_avcc4(inout avcc_pkt, pps_hi)
  push_avcc4(inout avcc_pkt, idr_hi)
  assert h264_is_keyframe_avcc(avcc_pkt, 4u8)
  let info_hi = probe_video_packet(VideoCodec.H264Avcc, Packet.new(0, false, avcc_pkt)) else panic("probe avcc")
  assert info_hi.width == 1920u32 && info_hi.height == 1080u32 && info_hi.profile == 100u8 && info_hi.level == 40u8
  assert info_hi.matrix == ColorMatrix.Bt709 && info_hi.range == ColorRange.Limited
  assert info_hi.fps.num == 30000 && info_hi.fps.den == 1001 && info_hi.keyframe

  let pps_h = h264_parse_pps(pps_hi, 0usize, pps_hi.len()) else panic("pps_hi")
  assert pps_h.entropy_coding_cabac && pps_h.deblocking_filter_control_present

  // AVCDecoderConfigurationRecord (avcC) box parsing
  var avcc_cfg = Bytes.from([1u8, 0x64u8, 0x00u8, 0x28u8, 0xffu8, 0xe1u8, 0x00u8, to_u8(sps_hi.len())])
  (inout avcc_cfg).extend(sps_hi)
  (inout avcc_cfg).push(1u8); (inout avcc_cfg).push(0u8); (inout avcc_cfg).push(to_u8(pps_hi.len()))
  (inout avcc_cfg).extend(pps_hi)
  let (lsz, sps_spans, pps_spans) = h264_parse_avcc_config(avcc_cfg) else panic("avcc_cfg")
  assert lsz == 4u8 && sps_spans.len() == 1usize && pps_spans.len() == 1usize
  let sps_from_cfg = h264_parse_sps(avcc_cfg, sps_spans[0usize].offset, sps_spans[0usize].len) else panic("sps_cfg")
  assert sps_from_cfg.width == 1920u32 && sps_from_cfg.height == 1080u32

  // Interlaced 1920x1080 (frame_mbs_only == false, interlaced crop_unit_y = 4)
  let sps_int = from_hex("67640028acd94078044fde0220000003002000000783e2c5b2c0")
  let si = h264_parse_sps(sps_int, 0usize, sps_int.len()) else panic("sps_int")
  assert !si.frame_mbs_only && si.width == 1920u32 && si.height == 1080u32 && si.fps.num == 30 && si.fps.den == 1

  // High 4:2:2 (profile 122) & High 4:4:4 (profile 244)
  let sps_422 = from_hex("677a000dbcd94141fb0110000003001000000303c0f1429960")
  let s422 = h264_parse_sps(sps_422, 0usize, sps_422.len()) else panic("sps_422")
  assert s422.profile_idc == 122u8 && s422.chroma_format_idc == 2u8 && s422.width == 320u32 && s422.height == 240u32

  let sps_444 = from_hex("67f4000d919b28283f6022000003000200000300781e28532c")
  let s444 = h264_parse_sps(sps_444, 0usize, sps_444.len()) else panic("sps_444")
  assert s444.profile_idc == 244u8 && s444.chroma_format_idc == 3u8 && s444.width == 320u32 && s444.height == 240u32

  // Truncated prefix & malformed fuzzing (0 panics!)
  var tlen: USize = 0usize
  while tlen < sps_hi.len() {
    let pref = sps_hi.copy_range(0usize, tlen)
    let _ = h264_parse_sps(pref, 0usize, pref.len())
    tlen += 1usize
  }
  // All-zero Exp-Golomb bomb, all-0xFF, invalid NAL type, truncated AVCC
  let z32 = zeroed_bytes(32usize)
  assert h264_parse_sps(z32, 0usize, z32.len()).is_err()
  var sps_zeros = Bytes.from([0x67u8, 0x64u8, 0x00u8, 0x28u8])
  (inout sps_zeros).extend(z32)
  assert h264_parse_sps(sps_zeros, 0usize, sps_zeros.len()).is_err()
  let ff32 = Bytes.filled(32usize, 0xffu8)
  assert h264_parse_sps(ff32, 0usize, ff32.len()).is_err()
  assert h264_split_avcc(ff32, 4u8).is_err()
  assert h264_split_avcc(avcc_pkt, 3u8).is_err()
  assert probe_video_bytes(VideoCodec.H264AnnexB, Bytes.empty()).is_err()
  // Deterministic bit-flip fuzzing over SPS/PPS
  var fi: USize = 0usize
  while fi < sps_hi.len() {
    var mut_b = sps_hi.copy_range(0usize, sps_hi.len())
    mut_b[fi] = mut_b[fi] ^ 0xa5u8
    let _ = h264_parse_sps(mut_b, 0usize, mut_b.len())
    fi += 1usize
  }
}

test "av1_obu_and_vp9_parsers_and_fuzzing" {
  // Real libaom-av1 8-bit BT.709 Limited keyframe & inter frame
  let av1_kf8 = from_hex("12000a0e000000043cfeccdaf91020201040321e100090000000a0002001c5783c3bb2f590f30c0d1ed8e2dd4bb93f551a40")
  let av1_p8  = from_hex("120032143003c08000000690000000a00008009923aa1b2e")
  let obus = av1_split_obus(av1_kf8) else panic("av1 obus")
  assert obus.len() == 3usize
  assert obus[0usize].obu_type == AV1_OBU_TEMPORAL_DELIMITER
  assert obus[1usize].obu_type == AV1_OBU_SEQUENCE_HEADER
  assert obus[2usize].obu_type == AV1_OBU_FRAME

  let info_a8 = probe_video_packet(VideoCodec.Av1, Packet.new(0, false, av1_kf8)) else panic("probe av1 8")
  assert info_a8.width == 320u32 && info_a8.height == 180u32 && info_a8.bit_depth == 8u8
  assert info_a8.profile == 0u8 && info_a8.chroma_subsampling == "4:2:0"
  assert info_a8.matrix == ColorMatrix.Bt709 && info_a8.range == ColorRange.Limited
  assert info_a8.keyframe && info_a8.has_sequence_header

  let info_ap8 = probe_video_bytes(VideoCodec.Av1, av1_p8) else panic("probe av1 inter")
  assert !info_ap8.keyframe && !info_ap8.has_sequence_header

  // Real libaom-av1 10-bit BT.2020 Full keyframe & inter frame
  let av1_kf10 = from_hex("12000a0e000000043cfeccdaf95020209840321f100090000000a0002001c578f2faad76f8d5a16589422e3c50841643c96540")
  let info_a10 = probe_video_bytes(VideoCodec.Av1, av1_kf10) else panic("probe av1 10")
  assert info_a10.width == 320u32 && info_a10.height == 180u32 && info_a10.bit_depth == 10u8
  assert info_a10.matrix == ColorMatrix.Bt2020 && info_a10.range == ColorRange.Full && info_a10.keyframe

  // Multi-byte LEB128 OBU size + OBU extension header (temporal_id=2, spatial_id=1)
  // hdr: type=1 (seq hdr)=0x08 | ext=0x04 | has_size=0x02 = 0x0e; ext=(2<<5)|(1<<3)=0x48; leb128(14)=0x8e,0x00
  var av1_ext = Bytes.from([0x0eu8, 0x48u8, 0x8eu8, 0x00u8])
  (inout av1_ext).extend(from_hex("000000043cfeccdaf91020201040"))
  let obus_ext = av1_split_obus(av1_ext) else panic("av1 ext")
  assert obus_ext.len() == 1usize && obus_ext[0usize].temporal_id == 2u8 && obus_ext[0usize].spatial_id == 1u8
  let sh_ext = av1_parse_sequence_header(av1_ext, obus_ext[0usize].payload_offset, obus_ext[0usize].payload_len) else panic("sh_ext")
  assert sh_ext.max_frame_width == 320u32 && sh_ext.max_frame_height == 180u32

  // Real libaom-av1 AV1 §5.5.2 sRGB (cp=1, tc=13, mc=0 -> separate_uv_delta_q IS present) & Monochrome (mono_chrome=1 -> skipped)
  let av1_srgb_fg0 = from_hex("20000002afff9f5f3404340080")
  let av1_srgb_fg1 = from_hex("20000002afff9f5f3404340180")
  let sh_srgb0 = av1_parse_sequence_header(av1_srgb_fg0, 0usize, av1_srgb_fg0.len()) else panic("sh_srgb0")
  assert sh_srgb0.seq_profile == 1u8 && sh_srgb0.max_frame_width == 64u32 && sh_srgb0.max_frame_height == 64u32
  assert sh_srgb0.color_primaries == 1u8 && sh_srgb0.transfer_characteristics == 13u8 && sh_srgb0.matrix_coeffs == 0u8
  assert sh_srgb0.color_range == ColorRange.Full && sh_srgb0.subsampling_x == 0u8 && sh_srgb0.subsampling_y == 0u8
  assert !sh_srgb0.mono_chrome && !sh_srgb0.film_grain_params_present
  let sh_srgb1 = av1_parse_sequence_header(av1_srgb_fg1, 0usize, av1_srgb_fg1.len()) else panic("sh_srgb1")
  assert sh_srgb1.film_grain_params_present && sh_srgb1.color_range == ColorRange.Full

  let av1_mono_fg0 = from_hex("00000002afff9f5f3540")
  let av1_mono_fg1 = from_hex("00000002afff9f5f35c0")
  let sh_mono0 = av1_parse_sequence_header(av1_mono_fg0, 0usize, av1_mono_fg0.len()) else panic("sh_mono0")
  assert sh_mono0.mono_chrome && !sh_mono0.film_grain_params_present && sh_mono0.color_range == ColorRange.Full
  let sh_mono1 = av1_parse_sequence_header(av1_mono_fg1, 0usize, av1_mono_fg1.len()) else panic("sh_mono1")
  assert sh_mono1.mono_chrome && sh_mono1.film_grain_params_present

  // Real libvpx-vp9 Profile 0 (8-bit, 640x360, BT.709, Limited) & inter frame
  let vp9_kf0 = from_hex("824983424027f016760038241c184a10005061f63af6805cd1ee")
  let vp9_p0  = from_hex("860040929c00500100020026ac")
  let info_v0 = probe_video_packet(VideoCodec.Vp9, Packet.new(0, false, vp9_kf0)) else panic("probe vp9 0")
  assert info_v0.width == 640u32 && info_v0.height == 360u32 && info_v0.profile == 0u8 && info_v0.bit_depth == 8u8
  assert info_v0.matrix == ColorMatrix.Bt709 && info_v0.range == ColorRange.Limited && info_v0.keyframe && info_v0.has_sequence_header
  let info_vp0 = probe_video_bytes(VideoCodec.Vp9, vp9_p0) else panic("probe vp9 inter")
  assert !info_vp0.keyframe && !info_vp0.has_sequence_header

  // Real libvpx-vp9 Profile 2 (10-bit, 320x180, BT.2020, Full) & inter frame
  let vp9_kf2 = from_hex("924983425809f8059b001c120e0c2c00002861f630")
  let vp9_p2  = from_hex("960040929c00500000032000005a3517ae10")
  let info_v2 = probe_video_bytes(VideoCodec.Vp9, vp9_kf2) else panic("probe vp9 2")
  assert info_v2.width == 320u32 && info_v2.height == 180u32 && info_v2.profile == 2u8 && info_v2.bit_depth == 10u8
  assert info_v2.matrix == ColorMatrix.Bt2020 && info_v2.range == ColorRange.Full && info_v2.keyframe
  let info_vp2 = probe_video_bytes(VideoCodec.Vp9, vp9_p2) else panic("probe vp9 p2")
  assert info_vp2.profile == 2u8 && !info_vp2.keyframe

  // Malformed AV1 & VP9 fuzzing (0 panics!)
  // AV1 forbidden bit set (0x80), invalid 9-byte LEB128, truncated prefixes
  assert av1_split_obus(Bytes.from([0x8au8, 0x01u8, 0x00u8])).is_err()
  assert av1_split_obus(Bytes.from([0x0au8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0x01u8])).is_err()
  var k: USize = 0usize
  while k < av1_kf8.len() {
    let pref = av1_kf8.copy_range(0usize, k)
    let _ = probe_video_bytes(VideoCodec.Av1, pref)
    k += 1usize
  }
  // VP9 bad frame_marker, bad sync code, truncated prefixes, bit flips
  assert vp9_parse_frame_header(Bytes.from([0x00u8, 0x49u8, 0x83u8, 0x42u8])).is_err()
  assert vp9_parse_frame_header(Bytes.from([0x82u8, 0x00u8, 0x00u8, 0x00u8, 0x40u8, 0x27u8, 0xf0u8, 0x16u8, 0x76u8])).is_err()
  k = 0usize
  while k < vp9_kf0.len() {
    let pref = vp9_kf0.copy_range(0usize, k)
    let _ = vp9_parse_frame_header(pref)
    k += 1usize
  }
  k = 0usize
  while k < vp9_kf2.len() {
    var mut_v = vp9_kf2.copy_range(0usize, vp9_kf2.len())
    mut_v[k] = mut_v[k] ^ 0x5au8
    let _ = vp9_parse_frame_header(mut_v)
    k += 1usize
  }
}

test "video_pipeline_zero_alloc_30_frames_and_dmabuf_fd_cleanup" {
  // 1. DmaBufFrame resource FD cleanup: single-plane, shared multi-plane NV12, take_fd, borrowed
  var src_nv12 = VideoFrame.alloc(32u32, 24u32, PixelFormat.Nv12) else panic("nv12")
  var tracked_fd: I32 = -1i32
  if true {
    let dmabuf = DmaBufFrame.from_video_frame_memfd(src_nv12) else panic("memfd")
    assert dmabuf.plane_count() == 2u8
    let p0 = dmabuf.plane(0usize) else panic("p0")
    let p1 = dmabuf.plane(1usize) else panic("p1")
    assert p0.fd == p1.fd
    assert dmabuf.plane_fd(0usize) == p0.fd && dmabuf.plane_fd(1usize) == p1.fd
    assert dmabuf.is_fd_owned(0usize) && dmabuf.is_fd_owned(1usize)
    assert p0.fd >= 0i32
    assert p1.offset > 0u32
    tracked_fd = p0.fd
    assert dmabuf_fd_is_open(tracked_fd)
    // Drop runs at end of block — closes shared FD exactly once!
  }
  assert !dmabuf_fd_is_open(tracked_fd)

  // DmaBufFrame.from_borrowed validates fd >= 0 && stride > 0; from_video_frame_memfd rejects >U32.max stride
  let bad_ps: [DmaBufPlane; 4] = [
    DmaBufPlane(fd: -5i32, offset: 0u32, stride: 0u32, modifier: 0u64),
    DmaBufPlane.empty(), DmaBufPlane.empty(), DmaBufPlane.empty()
  ]
  assert DmaBufFrame.from_borrowed(32u32, 24u32, PixelFormat.Nv12, ColorMatrix.Bt709, ColorRange.Limited, bad_ps, 1u8).is_err()
  var huge_stride_vf = VideoFrame.alloc(8u32, 8u32, PixelFormat.Rgba8) else panic("hs")
  huge_stride_vf.planes[0usize].stride = 0x100000000usize
  assert DmaBufFrame.from_video_frame_memfd(huge_stride_vf).is_err()

  // take_fd transfers ownership; Drop must NOT close it; explicit wl_close_fd cleans it up
  var taken_fd: I32 = -1i32
  if true {
    var dmabuf2 = DmaBufFrame.from_video_frame_memfd(src_nv12) else panic("memfd2")
    taken_fd = (inout dmabuf2).take_fd(0usize) else panic("take_fd")
    assert dmabuf_fd_is_open(taken_fd)
    // Second take_fd must fail cleanly
    assert (inout dmabuf2).take_fd(1usize).is_err()
  }
  assert dmabuf_fd_is_open(taken_fd)
  // Borrowed DmaBufFrame does NOT close borrowed fd on Drop
  if true {
    let ps: [DmaBufPlane; 4] = [
      DmaBufPlane(fd: taken_fd, offset: 0u32, stride: 64u32, modifier: 0u64),
      DmaBufPlane.empty(), DmaBufPlane.empty(), DmaBufPlane.empty()
    ]
    let _borrowed = DmaBufFrame.from_borrowed(32u32, 24u32, PixelFormat.Nv12, ColorMatrix.Bt709, ColorRange.Limited, ps, 1u8) else panic("borrowed")
  }
  assert dmabuf_fd_is_open(taken_fd)
  wl_close_fd(taken_fd)
  assert !dmabuf_fd_is_open(taken_fd)

  // 2. Reusable multi-stage VideoPipeline: MockV4l2Source (NV12 32x24) ->
  //    convert (Nv12 -> Bgra8) -> Letterbox (48x48) -> RGBA badge overlay -> sink
  //    ZERO heap allocations across 35 steady-state frames!
  var cam = MockV4l2Source.new(32u32, 24u32, V4L2_PIX_FMT_NV12, Rational.fps_30()) else panic("cam")
  let caps = cam.query_caps()
  assert caps.supports_capture() && caps.supports_m2m() && caps.supports_streaming()
  let granted = (inout cam).reqbufs(4u32, V4L2_MEMORY_DMABUF) else panic("reqbufs")
  assert granted == 4u32
  for bi in 0u32..4u32 { (inout cam).qbuf(bi) else panic("qbuf") }
  (inout cam).stream_on() else panic("stream_on")

  let cfg = VideoPipelineConfig.new(
    32u32, 24u32, PixelFormat.Nv12,
    48u32, 48u32, PixelFormat.Bgra8,
    ScaleMode.Letterbox(bg_rgba: 0x102030ffu32),
    4usize
  )
  var pipe = VideoPipeline.new(cfg) else panic("pipe")
  var badge = Image.new(8u32, 8u32)
  for by in 0u32..8u32 {
    for bx in 0u32..8u32 {
      (inout badge).set_pixel(bx, by, rgba(240u8, 40u8, 20u8, 200u8))
    }
  }
  (inout pipe).set_overlay(badge, 4i32, 4i32, 255u8)

  // Also test wl_shm target inside the same 0-alloc steady-state loop!
  let shm = WlShmBuffer.create(48u32, 48u32, WL_SHM_FORMAT_ARGB8888) else panic("shm")

  let sc = alloc_scope_begin(0u64, 0u64)
  let before = heap_alloc_count()
  for _ in 0..35 {
    var fin = (inout pipe).acquire_input() else panic("acq_in")
    let binfo = (inout cam).dqbuf_into(inout fin) else panic("dqbuf")
    assert binfo.is_keyframe()
    let sink_ok = (inout pipe).process_to_sink(fin, fn(f: VideoFrame) -> Unit {
      assert f.width == 48u32 && f.height == 48u32 && f.format == PixelFormat.Bgra8
    }) else panic("process_to_sink")
    assert sink_ok
    let fout = ((inout pipe).process_pooled(fin) else panic("process_pooled")) else panic("expected pooled out")
    assert fout.width == 48u32 && fout.height == 48u32 && fout.format == PixelFormat.Bgra8
    shm.blit_video_frame(fout) else panic("shm blit")
    assert (inout pipe).release_output(fout)
    (inout cam).qbuf(binfo.index) else panic("re-qbuf")
  }
  let delta = heap_alloc_count() - before
  if sc == 1u64 {
    let bytes = alloc_scope_end()
    assert bytes == 0u64 && alloc_scope_allocs() == 0u64
  }
  assert delta == 0u64
  assert pipe.frames_processed == 70u64
  assert pipe.input_pool.available() == 4usize && pipe.output_pool.available() == 4usize

  // Verify MockV4l2Source DMA-BUF export creates a real FD and cleans up on Drop
  var exp_fd: I32 = -1i32
  if true {
    let exp = cam.export_dmabuf(0u32) else panic("export_dmabuf")
    assert exp.width == 32u32 && exp.height == 24u32 && exp.format == PixelFormat.Nv12
    exp_fd = exp.plane_fd(0usize)
    assert dmabuf_fd_is_open(exp_fd)
  }
  assert !dmabuf_fd_is_open(exp_fd)

  // Soundness check: MockV4l2Source.dqbuf_into rejects truncated/corrupted VideoFrame safely (no SIGSEGV!)
  var bad_dst = VideoFrame.alloc(32u32, 24u32, PixelFormat.Nv12) else panic("bad_dst")
  bad_dst.data = Bytes.from([0u8])
  assert (inout cam).dqbuf_into(inout bad_dst).is_err()
  var bad_stride = VideoFrame.alloc(32u32, 24u32, PixelFormat.Nv12) else panic("bad_stride")
  bad_stride.planes[0usize].stride = 0x4000000000000000usize
  assert (inout cam).dqbuf_into(inout bad_stride).is_err()
  var bad_pc = VideoFrame.alloc(32u32, 24u32, PixelFormat.Nv12) else panic("bad_pc")
  bad_pc.plane_count = 1u8
  assert (inout cam).dqbuf_into(inout bad_pc).is_err()
  (inout cam).stream_off()
}

test "v4l2_abi_structs_mock_yuyv_and_safe_device_errors" {
  // ABI constant & struct packing verification
  assert V4L2_CAPABILITY_SIZE == 104usize
  assert V4L2_FORMAT_SIZE == 208usize
  assert V4L2_REQUESTBUFFERS_SIZE == 20usize
  assert V4L2_BUFFER_SIZE == 88usize
  assert V4L2_PLANE_SIZE == 64usize
  assert V4L2_EXPORTBUFFER_SIZE == 64usize
  assert V4L2_FMTDESC_SIZE == 64usize
  assert VIDEO_MAX_PLANES == 8usize
  assert v4l2_fourcc_str(V4L2_PIX_FMT_NV12) == "NV12"
  assert v4l2_fourcc_str(V4L2_PIX_FMT_YU12) == "YU12"
  assert v4l2_fourcc_str(V4L2_PIX_FMT_YUYV) == "YUYV"
  assert v4l2_fourcc_str(V4L2_PIX_FMT_MJPG) == "MJPG"
  assert v4l2_fourcc_str(V4L2_PIX_FMT_H264) == "H264"
  assert v4l2_fourcc_str(V4L2_PIX_FMT_VP90) == "VP90"
  assert v4l2_fourcc_str(V4L2_PIX_FMT_AV01) == "AV01"
  assert v4l2_fourcc(78u8, 86u8, 49u8, 50u8) == V4L2_PIX_FMT_NV12

  let fmt_b = v4l2_encode_format(V4L2_BUF_TYPE_VIDEO_CAPTURE, 1280u32, 720u32, V4L2_PIX_FMT_NV12)
  assert fmt_b.len() == 208usize
  let fmt_d = v4l2_decode_format(fmt_b) else panic("decode fmt")
  assert fmt_d.width == 1280u32 && fmt_d.height == 720u32 && fmt_d.fourcc == V4L2_PIX_FMT_NV12

  let rb = v4l2_encode_reqbufs(4u32, V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_MEMORY_DMABUF)
  assert rb.len() == 20usize && rd_u32_le(rb, 0usize) == 4u32 && rd_u32_le(rb, 8usize) == V4L2_MEMORY_DMABUF

  let eb = v4l2_encode_exportbuffer(V4L2_BUF_TYPE_VIDEO_CAPTURE, 2u32, 1u32, 0x80002u32)
  assert eb.len() == 64usize && rd_u32_le(eb, 4usize) == 2u32 && rd_u32_le(eb, 8usize) == 1u32

  let bb = v4l2_encode_buffer(V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_MEMORY_DMABUF, 3u32, 4096u32, 8192u32, 7i32)
  assert bb.len() == 88usize
  let bd = v4l2_decode_buffer(bb) else panic("decode buf")
  assert bd.index == 3u32 && bd.bytesused == 4096u32 && bd.length == 8192u32 && bd.dmabuf_fd == 7i32
  // Overflow-safe timestamp in v4l2_decode_buffer (0x7fffffffffffffff seconds must not trap!)
  var bb_ov = v4l2_encode_buffer(V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_MEMORY_MMAP, 0u32, 0u32, 0u32, -1i32)
  bb_ov[24usize] = 0xffu8; bb_ov[25usize] = 0xffu8; bb_ov[26usize] = 0xffu8; bb_ov[27usize] = 0xffu8
  bb_ov[28usize] = 0xffu8; bb_ov[29usize] = 0xffu8; bb_ov[30usize] = 0xffu8; bb_ov[31usize] = 0x7fu8
  let bd_ov = v4l2_decode_buffer(bb_ov) else panic("decode buf overflow ts")
  assert bd_ov.timestamp_us == 0

  // LP64 MPLANE struct v4l2_buffer + struct v4l2_plane[2] ABI roundtrip (DMABUF & MMAP)
  let p0_raw = v4l2_encode_plane(2073600u32, 2073600u32, V4L2_MEMORY_DMABUF, 17i32, 0u32)
  let p1_raw = v4l2_encode_plane(1036800u32, 1036800u32, V4L2_MEMORY_DMABUF, 18i32, 64u32)
  assert p0_raw.len() == 64usize && p1_raw.len() == 64usize
  let p0_dec = v4l2_decode_plane(p0_raw, 0usize, V4L2_MEMORY_DMABUF) else panic("p0_dec")
  assert p0_dec.bytesused == 2073600u32 && p0_dec.length == 2073600u32 && p0_dec.dmabuf_fd == 17i32 && p0_dec.data_offset == 0u32
  var planes_arr = Bytes.with_capacity(128usize)
  (inout planes_arr).extend(p0_raw)
  (inout planes_arr).extend(p1_raw)
  let mb_raw = v4l2_encode_buffer_mplane(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4L2_MEMORY_DMABUF, 5u32, 0x00007fff12345678u64, 2u32)
  assert mb_raw.len() == 88usize
  assert rd_u64_le(mb_raw, 64usize) == 0x00007fff12345678u64
  assert rd_u32_le(mb_raw, 72usize) == 2u32
  let mb_dec = v4l2_decode_buffer_mplane(mb_raw, planes_arr, 2u32) else panic("mb_dec")
  assert mb_dec.index == 5u32 && mb_dec.num_planes == 2u8
  assert mb_dec.planes[0usize].dmabuf_fd == 17i32 && mb_dec.planes[0usize].bytesused == 2073600u32
  assert mb_dec.planes[1usize].dmabuf_fd == 18i32 && mb_dec.planes[1usize].data_offset == 64u32
  assert v4l2_decode_buffer_mplane(mb_raw, p0_raw, 2u32).is_err()

  // YUYV422 webcam capture -> Bgra8 pipeline conversion (0-alloc)
  var yuyv_cam = MockV4l2Source.new(16u32, 12u32, V4L2_PIX_FMT_YUYV, Rational.fps_30()) else panic("yuyv")
  let _ = (inout yuyv_cam).reqbufs(2u32, V4L2_MEMORY_MMAP) else panic("req")
  (inout yuyv_cam).qbuf(0u32) else panic("q0")
  (inout yuyv_cam).stream_on() else panic("son")
  var yuyv_f = VideoFrame.alloc(16u32, 12u32, PixelFormat.Yuyv422) else panic("yuyv_f")
  let _ = (inout yuyv_cam).dqbuf_into(inout yuyv_f) else panic("dq")
  var bgra_f = VideoFrame.alloc(16u32, 12u32, PixelFormat.Bgra8) else panic("bgra_f")
  let pipe_cfg = VideoPipelineConfig.new(16u32, 12u32, PixelFormat.Yuyv422, 16u32, 12u32, PixelFormat.Bgra8, ScaleMode.None, 2usize)
  var yuyv_pipe = VideoPipeline.new(pipe_cfg) else panic("ypipe")
  (inout yuyv_pipe).process_into(yuyv_f, inout bgra_f) else panic("yuyv->bgra")
  assert bgra_f.data[3usize] == 255u8

  // Multi-planar V4L2 format decode & v4l2_decode_caps verification
  var mp_raw = zeroed_bytes(208usize)
  mp_raw[0usize] = to_u8(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE)
  mp_raw[8usize] = 0x80u8; mp_raw[9usize] = 0x07u8   // width = 1920
  mp_raw[12usize] = 0x38u8; mp_raw[13usize] = 0x04u8 // height = 1080
  mp_raw[16usize] = 78u8; mp_raw[17usize] = 86u8; mp_raw[18usize] = 49u8; mp_raw[19usize] = 50u8 // NV12
  mp_raw[28usize] = 0x00u8; mp_raw[29usize] = 0x00u8; mp_raw[30usize] = 0x20u8 // plane0 sizeimage = 0x200000
  mp_raw[32usize] = 0x80u8; mp_raw[33usize] = 0x07u8 // plane0 bpl = 1920
  mp_raw[48usize] = 0x00u8; mp_raw[49usize] = 0x00u8; mp_raw[50usize] = 0x10u8 // plane1 sizeimage = 0x100000
  mp_raw[52usize] = 0x80u8; mp_raw[53usize] = 0x07u8 // plane1 bpl = 1920
  mp_raw[188usize] = 2u8 // num_planes = 2
  let mp_fmt = v4l2_decode_format(mp_raw) else panic("decode mp fmt")
  assert mp_fmt.width == 1920u32 && mp_fmt.height == 1080u32 && mp_fmt.num_planes == 2u8
  assert mp_fmt.planes[0usize].bytesperline == 1920u32 && mp_fmt.planes[1usize].bytesperline == 1920u32

  var caps_raw = zeroed_bytes(104usize)
  caps_raw[0usize] = 117u8; caps_raw[1usize] = 118u8; caps_raw[2usize] = 99u8 // "uvc"
  caps_raw[16usize] = 67u8; caps_raw[17usize] = 97u8; caps_raw[18usize] = 109u8 // "Cam"
  // capabilities = V4L2_CAP_DEVICE_CAPS (0x80000000) | V4L2_CAP_STREAMING (0x04000000)
  caps_raw[87usize] = 0x84u8
  // device_caps = V4L2_CAP_VIDEO_CAPTURE_MPLANE (0x1000) | V4L2_CAP_STREAMING (0x04000000)
  caps_raw[89usize] = 0x10u8; caps_raw[91usize] = 0x04u8
  let caps_d = v4l2_decode_caps(caps_raw) else panic("decode caps")
  assert caps_d.driver == "uvc" && caps_d.card == "Cam"
  assert caps_d.supports_capture() && caps_d.supports_mplane() && caps_d.supports_streaming() && !caps_d.supports_m2m()

  // Safe device open error (including embedded NUL rejection!) & enumerate_devices on headless Linux
  assert V4l2Device.open("/dev/sweat_nonexistent_video999").is_err()
  match V4l2Device.open("/dev/null\0ignored_suffix") {
    .ok(_) { panic("embedded NUL must be rejected") }
    .err(e) { assert e.code == 22 }
  }
  match V4l2Device.open_blocking("/dev/null\0ignored_suffix") {
    .ok(_) { panic("embedded NUL blocking must be rejected") }
    .err(e) { assert e.code == 22 }
  }
  assert MockV4l2Source.new(16u32, 12u32, V4L2_PIX_FMT_NV12, Rational(num: 30, den: 1000000000)).is_err()
  assert V4l2M2mCodec.open("/dev/sweat_nonexistent_video999", V4l2CodecMode.StatefulDecode).is_err()
  let _devs = V4l2Device.enumerate_devices()
}

test "kms_drm_prime_addfb2_and_wayland_dmabuf_shm_handoff" {
  // 1. DRM PRIME & ADDFB2 struct layout + safe error handling
  assert DRM_PRIME_HANDLE_SIZE == 12usize
  assert DRM_MODE_FB_CMD2_SIZE == 104usize
  assert drm_fourcc(78u8, 86u8, 49u8, 50u8) == DRM_FORMAT_NV12
  assert drm_fourcc(89u8, 85u8, 49u8, 50u8) == DRM_FORMAT_YU12
  assert drm_fourcc(88u8, 82u8, 50u8, 52u8) == DRM_FORMAT_XR24
  assert drm_fourcc(65u8, 82u8, 50u8, 52u8) == DRM_FORMAT_AR24

  let ph = drm_encode_prime_handle(42u32, DRM_CLOEXEC | DRM_RDWR, 9i32)
  assert ph.len() == 12usize
  assert rd_u32_le(ph, 0usize) == 42u32
  assert rd_u32_le(ph, 4usize) == (DRM_CLOEXEC | DRM_RDWR)
  assert rd_u32_le(ph, 8usize) == 9u32

  let spec = DrmFb2Spec(
    width: 1920u32, height: 1080u32, pixel_format: DRM_FORMAT_NV12,
    flags: DRM_MODE_FB_MODIFIERS,
    handles: [11u32, 11u32, 0u32, 0u32],
    pitches: [1920u32, 1920u32, 0u32, 0u32],
    offsets: [0u32, 2073600u32, 0u32, 0u32],
    modifiers: [0x0100000000000001u64, 0x0100000000000001u64, 0u64, 0u64]
  )
  let fb2 = drm_encode_fb_cmd2(spec)
  assert fb2.len() == 104usize
  assert rd_u32_le(fb2, 4usize) == 1920u32
  assert rd_u32_le(fb2, 8usize) == 1080u32
  assert rd_u32_le(fb2, 12usize) == DRM_FORMAT_NV12
  assert rd_u32_le(fb2, 16usize) == DRM_MODE_FB_MODIFIERS
  assert rd_u32_le(fb2, 20usize) == 11u32 && rd_u32_le(fb2, 24usize) == 11u32
  assert rd_u32_le(fb2, 36usize) == 1920u32 && rd_u32_le(fb2, 40usize) == 1920u32
  assert rd_u32_le(fb2, 52usize) == 0u32 && rd_u32_le(fb2, 56usize) == 2073600u32
  assert rd_u64_le(fb2, 72usize) == 0x0100000000000001u64 && rd_u64_le(fb2, 80usize) == 0x0100000000000001u64

  assert drm_prime_fd_to_handle(-1i32, -1i32).is_err()
  assert drm_prime_handle_to_fd(-1i32, 1u32, 0u32).is_err()
  assert drm_mode_add_fb2(-1i32, spec).is_err()
  assert drm_mode_rm_fb(-1i32, 1u32).is_err()
  assert drm_gem_close(-1i32, 1u32).is_err()

  // 2. Wayland zwp_linux_dmabuf_v1 wire encoding + live AF_UNIX SCM_RIGHTS roundtrip
  let m_cp = wl_dmabuf_encode_create_params(10u32, 20u32) else panic("enc cp")
  assert m_cp.header.object_id == 10u32 && m_cp.header.opcode == ZWP_LINUX_DMABUF_V1_CREATE_PARAMS && m_cp.header.size == 12u16
  let m_ci = wl_dmabuf_encode_create_immed(20u32, 30u32, 1920i32, 1080i32, DRM_FORMAT_NV12, ZWP_LINUX_BUFFER_PARAMS_V1_FLAGS_Y_INVERT) else panic("enc ci")
  assert m_ci.header.object_id == 20u32 && m_ci.header.opcode == ZWP_LINUX_BUFFER_PARAMS_V1_CREATE_IMMED && m_ci.header.size == 28u16
  var r_ci = WlBufReader.from_bytes(m_ci.payload)
  assert ((inout r_ci).read_new_id() else panic("bid")) == 30u32
  assert ((inout r_ci).read_i32() else panic("w")) == 1920i32
  assert ((inout r_ci).read_i32() else panic("h")) == 1080i32
  assert ((inout r_ci).read_u32() else panic("fmt")) == DRM_FORMAT_NV12
  assert ((inout r_ci).read_u32() else panic("fl")) == ZWP_LINUX_BUFFER_PARAMS_V1_FLAGS_Y_INVERT

  // Live Wayland client <-> server over abstract AF_UNIX socket:
  // First verify 64-bit modifier hi/lo split on wl_dmabuf_encode_add_plane!
  var mod_vf = VideoFrame.alloc(8u32, 8u32, PixelFormat.Rgba8) else panic("mod_vf")
  let mod_dmabuf = DmaBufFrame.from_video_frame_memfd(mod_vf) else panic("mod_dmabuf")
  let m_ap = wl_dmabuf_encode_add_plane(20u32, mod_dmabuf.plane_fd(0usize), 1u32, 4096u32, 1920u32, 0x0102030405060708u64) else panic("enc add_plane")
  assert m_ap.header.object_id == 20u32 && m_ap.header.opcode == ZWP_LINUX_BUFFER_PARAMS_V1_ADD && m_ap.header.size == 28u16
  assert m_ap.fds.len() == 1usize
  var r_ap = WlBufReader.from_bytes(m_ap.payload)
  assert ((inout r_ap).read_u32() else panic("pidx")) == 1u32
  assert ((inout r_ap).read_u32() else panic("poff")) == 4096u32
  assert ((inout r_ap).read_u32() else panic("pstr")) == 1920u32
  assert ((inout r_ap).read_u32() else panic("mhi")) == 0x01020304u32
  assert ((inout r_ap).read_u32() else panic("mlo")) == 0x05060708u32

  // A) zwp_linux_dmabuf_import_frame (passing 2-plane NV12 DmaBufFrame with SCM_RIGHTS!)
  // B) present_video_frame_shm (Rgba8 & Nv12 VideoFrame -> WlShmBuffer + attach/damage/commit)
  let sock_name = "sweat-video-hw-wl-dmabuf-test"
  var listener = UnixListener.bind_abstract(sock_name) else panic("bind abstract")
  let cli_stream = UnixStream.connect_abstract(sock_name) else panic("connect abstract")
  let srv_stream = listener.accept() else panic("accept")
  var cli = WlConnection.from_stream(cli_stream, false)
  var srv = WlConnection.from_stream(srv_stream, true)

  var nv12_vf = VideoFrame.alloc(16u32, 12u32, PixelFormat.Nv12) else panic("nv12_vf")
  let dmabuf_vf = DmaBufFrame.from_video_frame_memfd(nv12_vf) else panic("dmabuf_vf")

  // Pre-validation check: invalid buffer_id==0 or frame with taken/closed FD must fail BEFORE
  // sending create_params (0 wire messages leaked to compositor!)
  assert cli.zwp_linux_dmabuf_import_frame(10u32, 20u32, 0u32, dmabuf_vf, 0u32).is_err()
  var taken_vf = DmaBufFrame.from_video_frame_memfd(nv12_vf) else panic("taken_vf")
  let tfd = (inout taken_vf).take_fd(0usize) else panic("tfd")
  assert cli.zwp_linux_dmabuf_import_frame(10u32, 20u32, 30u32, taken_vf, 0u32).is_err()
  wl_close_fd(tfd)

  cli.zwp_linux_dmabuf_import_frame(10u32, 20u32, 30u32, dmabuf_vf, 0u32) else panic("import_frame")

  // Server's VERY FIRST message must be our valid create_params(10, 20) — zero leaked traffic from failed imports!
  let s_cp = (inout srv).recv_message() else panic("srv cp")
  assert s_cp.header.object_id == 10u32 && s_cp.header.opcode == ZWP_LINUX_DMABUF_V1_CREATE_PARAMS
  let s_a0 = (inout srv).recv_message() else panic("srv add0")
  assert s_a0.header.object_id == 20u32 && s_a0.header.opcode == ZWP_LINUX_BUFFER_PARAMS_V1_ADD
  let fd0 = (inout srv).take_fd() else panic("srv fd0")
  assert dmabuf_fd_is_open(fd0)
  wl_close_fd(fd0)
  let s_a1 = (inout srv).recv_message() else panic("srv add1")
  assert s_a1.header.object_id == 20u32 && s_a1.header.opcode == ZWP_LINUX_BUFFER_PARAMS_V1_ADD
  let fd1 = (inout srv).take_fd() else panic("srv fd1")
  assert dmabuf_fd_is_open(fd1)
  wl_close_fd(fd1)
  let s_im = (inout srv).recv_message() else panic("srv immed")
  assert s_im.header.object_id == 20u32 && s_im.header.opcode == ZWP_LINUX_BUFFER_PARAMS_V1_CREATE_IMMED
  let s_ds = (inout srv).recv_message() else panic("srv destroy")
  assert s_ds.header.object_id == 20u32 && s_ds.header.opcode == ZWP_LINUX_BUFFER_PARAMS_V1_DESTROY

  // Present Rgba8 VideoFrame via present_video_frame_shm and check exact ARGB pixel in wl_shm!
  var rgba_vf = VideoFrame.alloc(8u32, 8u32, PixelFormat.Rgba8) else panic("rgba_vf")
  rgba_vf.data[0usize] = 0x11u8  // R
  rgba_vf.data[1usize] = 0x22u8  // G
  rgba_vf.data[2usize] = 0x33u8  // B
  rgba_vf.data[3usize] = 0xffu8  // A
  let shm = WlShmBuffer.create(8u32, 8u32, WL_SHM_FORMAT_ARGB8888) else panic("shm8")
  present_video_frame_shm(cli, 50u32, 60u32, shm, rgba_vf) else panic("present_shm")
  // ARGB8888 little-endian: 0xAARRGGBB = 0xff112233
  let px0 = shm.get_pixel(0u32, 0u32) else panic("get_pixel")
  assert px0 == 0xff112233u32

  // Also test zero-alloc Nv12 AND Yuyv422 -> WlShmBuffer direct blit
  let shm16 = WlShmBuffer.create(16u32, 12u32, WL_SHM_FORMAT_ARGB8888) else panic("shm16")
  var yuyv_wl = VideoFrame.alloc(16u32, 12u32, PixelFormat.Yuyv422) else panic("yuyv_wl")
  yuyv_wl.data[0usize] = 235u8; yuyv_wl.data[1usize] = 128u8
  yuyv_wl.data[2usize] = 235u8; yuyv_wl.data[3usize] = 128u8
  let sc_s = alloc_scope_begin(0u64, 0u64)
  let b_s = heap_alloc_count()
  shm16.blit_video_frame(nv12_vf) else panic("nv12 shm blit")
  shm16.blit_video_frame(yuyv_wl) else panic("yuyv shm blit")
  let d_s = heap_alloc_count() - b_s
  if sc_s == 1u64 {
    let _ = alloc_scope_end()
    assert alloc_scope_allocs() == 0u64
  }
  assert d_s == 0u64
  let yuyv_px = shm16.get_pixel(0u32, 0u32) else panic("yuyv_px")
  assert ((yuyv_px >> 16u32) & 255u32) >= 245u32 && ((yuyv_px >> 8u32) & 255u32) >= 245u32 && (yuyv_px & 255u32) >= 245u32

  // Overflow-safe huge stride in WlShmBuffer.blit_video_frame fails cleanly without panic/SIGSEGV
  var bad_vf = VideoFrame.alloc(8u32, 8u32, PixelFormat.Rgba8) else panic("bad_vf")
  bad_vf.planes[0usize].stride = 0x4000000000000000usize
  assert shm.blit_video_frame(bad_vf).is_err()

  let m_att = (inout srv).recv_message() else panic("srv attach")
  assert m_att.header.object_id == 50u32 && m_att.header.opcode == WL_SURFACE_ATTACH
  let m_dmg = (inout srv).recv_message() else panic("srv damage")
  assert m_dmg.header.object_id == 50u32 && m_dmg.header.opcode == WL_SURFACE_DAMAGE_BUFFER
  let m_com = (inout srv).recv_message() else panic("srv commit")
  assert m_com.header.object_id == 50u32 && m_com.header.opcode == WL_SURFACE_COMMIT

  (inout cli).close()
  (inout srv).close()
  (inout listener).close()
}

fn main() {}
'''


def test_kms_present_video_frame(compiler: Path, td: Path) -> None:
    """Splice std.kms over a memory-backed KmsScreen (just like test_kms_perf_gap44.py)
    and verify KmsScreen.present_video_frame for Bgra8 (0-alloc), Rgba8 (0-alloc R<->B swap),
    and Nv12 (YUV -> BGRA)."""
    from kms_fixture import native_kms_syscalls
    import ast

    src_path = ROOT / "compiler" / "src" / "stdlib_kms.swt"
    text = src_path.read_text(encoding="utf-8")
    parts = []
    prefix = "bbuf_lit(inout a, inout b, "
    i, n = 0, len(text)
    while i < n:
        nl = text.find("\n", i)
        if nl < 0:
            nl = n
        raw_line = text[i:nl]
        line = raw_line.strip()
        i = nl + 1
        if line.startswith(prefix):
            arg = line[len(prefix):]
            if arg.startswith("r#"):
                hashes = 0
                while 1 + hashes < len(arg) and arg[1 + hashes] == "#":
                    hashes += 1
                if 1 + hashes < len(arg) and arg[1 + hashes] == '"':
                    close = '"' + ("#" * hashes) + ")"
                    start_col = raw_line.index(prefix) + len(prefix) + 2 + hashes
                    body_start = (i - len(raw_line) - 1) + start_col
                    if nl == n:
                        body_start = (n - len(raw_line)) + start_col
                    end = text.find(close, body_start)
                    if end >= 0:
                        parts.append(text[body_start:end])
                        after = text.find("\n", end + len(close))
                        i = n if after < 0 else after + 1
                        continue
            elif line.endswith(")"):
                parts.append(ast.literal_eval(arg[:-1]))
    kms_src = native_kms_syscalls("".join(parts))
    assert kms_src.startswith("module std.kms\n")

    harness = r'''
fn make_mem_screen_vid(w: U32, h: U32) -> KmsScreen {
  let stride = w * 4u32
  let sz = to_usize(stride) * to_usize(h)
  let p0 = unsafe { heap_alloc(sz) }
  let p1 = unsafe { heap_alloc(sz) }
  unsafe { kms_zero(p0, sz); kms_zero(p1, sz) }
  var bufs: List[KmsBuffer] = List.empty()
  (inout bufs).push(KmsBuffer(handle: 1u32, fb: 1u32, ptr: p0, size: sz, stride: stride))
  (inout bufs).push(KmsBuffer(handle: 2u32, fb: 2u32, ptr: p1, size: sz, stride: stride))
  let null_p = unsafe { ptr_from_int(0usize) }
  let saved = KmsSavedCrtc(
    valid: false, fb: 0u32, x: 0u32, y: 0u32, mode_valid: false,
    mode_words: List.empty(), connectors: List.empty()
  )
  KmsScreen(
    fd: -1i32, card: "mem", connector: 1u32, crtc: 1u32,
    width: w, height: h, stride: stride, mode_words: List.empty(),
    bufs: bufs, front: 0usize, back: 1usize, scanout_active: false,
    dirty_frames: 0u64, flips: 0u64, setcrtcs: 0u64, flip_pending: false,
    cursor_spare: List.empty(), cur_handle: 0u32, cur_size: 0usize,
    cur_stride: 0u32, cur_ptr: null_p, hw_cursor: false,
    cursor_x: 0i32, cursor_y: 0i32, cursor_visible: false,
    clip_x: 0i32, clip_y: 0i32, clip_x1: to_i32(w), clip_y1: to_i32(h),
    saved: saved, restore_crtc: false, rt_state: null_p
  )
}

fn free_mem_screen_vid(inout sc: KmsScreen) -> Unit {
  var i: USize = 0usize
  while i < sc.bufs.len() {
    let p = sc.bufs[i].ptr
    let pa = unsafe { int_from_ptr(p) }
    if pa != 0usize { unsafe { heap_free(p) } }
    let zp = unsafe { ptr_from_int(0usize) }
    sc.bufs[i].ptr = zp
    sc.bufs[i].size = 0usize
    i += 1usize
  }
}

fn main() io -> Unit {
  var sc = make_mem_screen_vid(16u32, 12u32)

  // 1. Bgra8 zero-alloc direct upload
  var bgra = VideoFrame.alloc(16u32, 12u32, PixelFormat.Bgra8) else panic("bgra")
  bgra.data[0usize] = 0x44u8 // B
  bgra.data[1usize] = 0x55u8 // G
  bgra.data[2usize] = 0x66u8 // R
  bgra.data[3usize] = 0xffu8 // A
  let b0 = heap_alloc_count()
  (inout sc).present_video_frame(bgra) else panic("present bgra")
  assert heap_alloc_count() - b0 == 0u64
  assert sc.get_pixel(0i32, 0i32) == 0xff665544u32

  // 2. Rgba8 zero-alloc SIMD swap_rb upload
  var rgba_f = VideoFrame.alloc(16u32, 12u32, PixelFormat.Rgba8) else panic("rgba")
  rgba_f.data[0usize] = 0xaau8 // R
  rgba_f.data[1usize] = 0xbbu8 // G
  rgba_f.data[2usize] = 0xccu8 // B
  rgba_f.data[3usize] = 0xffu8 // A
  let b1 = heap_alloc_count()
  (inout sc).present_video_frame(rgba_f) else panic("present rgba")
  assert heap_alloc_count() - b1 == 0u64
  assert sc.get_pixel(0i32, 0i32) == 0xffaabbccu32

  // 3. Nv12 conversion + presentation
  var nv12 = VideoFrame.alloc(16u32, 12u32, PixelFormat.Nv12) else panic("nv12")
  nv12.data[0usize] = 235u8
  nv12.data[nv12.planes[1usize].offset] = 128u8
  nv12.data[nv12.planes[1usize].offset + 1usize] = 128u8
  (inout sc).present_video_frame(nv12) else panic("present nv12")
  let white = sc.get_pixel(0i32, 0i32)
  assert ((white >> 16u32) & 255u32) >= 245u32
  assert ((white >> 8u32) & 255u32) >= 245u32
  assert (white & 255u32) >= 245u32

  // 4. Overflow-safe huge stride and extreme dx/dy (including I32.min!) fail/clip cleanly without trap
  var bad_bgra = VideoFrame.alloc(16u32, 12u32, PixelFormat.Bgra8) else panic("bad_bgra")
  bad_bgra.planes[0usize].stride = 0x4000000000000000usize
  assert (inout sc).present_video_frame(bad_bgra).is_err()
  sc.blit_video_frame(bgra, 2147483640i32, 0i32) else panic("clipped offscreen dx")
  sc.blit_video_frame(bgra, 0i32, -2147483648i32) else panic("clipped I32.min dy")
  sc.blit_video_frame(bgra, -2147483648i32, 0i32) else panic("clipped I32.min dx")
  sc.blit_video_frame(bgra, -4i32, -4i32) else panic("clipped negative dx/dy")

  free_mem_screen_vid(inout sc)
}
'''
    pkg = td / "kms_vid_present"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"kms_vid_present","version":"0.1.0","entry":"src/main.swt"}\n')
    extra_uses = "use std.rt (heap_alloc_count)"
    (pkg / "src" / "main.swt").write_text(
        f"module kms_vid_present.main\n{extra_uses}\n" + kms_src[len("module std.kms\n"):] + "\n" + harness,
        encoding="utf-8",
    )
    exe = td / "kms_vid_present_bin"
    rb = run_cmd([compiler, "build", pkg, "--no-cache", "--release", "-o", exe, "--human"])
    check(rb.returncode == 0, "KmsScreen.present_video_frame harness compiles", rb.stderr + rb.stdout)
    if rb.returncode == 0:
        rr = run_cmd([exe], timeout=30)
        check(
            rr.returncode == 0,
            "KmsScreen.present_video_frame passes (0-alloc Bgra8/Rgba8 + Nv12 conversion)",
            rr.stderr + rr.stdout,
        )


def test_cross_targets(compiler: Path, td: Path) -> None:
    targets = ["x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "wasm32"]
    for mod in ["std.video", "std.v4l2", "std.kms", "std.wayland"]:
        src = td / f"xcheck_{mod.replace('.', '_')}.swt"
        src.write_text(f"@forbid(unsafe)\nmodule xcheck\nuse {mod}\nfn main() {{}}\n", encoding="utf-8")
        bad = []
        for tgt in targets:
            r = run_cmd([compiler, "check", src, "--target", tgt, "--no-cache"])
            if r.returncode != 0:
                bad.append(f"{tgt}: {(r.stderr or r.stdout).strip()[:300]}")
        check(
            len(bad) == 0,
            f"cross-target check passes for {mod} across {', '.join(targets)}",
            "\n".join(bad),
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"
    print(f"Testing Wave-3 Video Bitstream + V4L2 + KMS/Wayland pipeline with: {compiler}")

    with tempfile.TemporaryDirectory(prefix="sweat_video_hw_") as tmp:
        td = Path(tmp)

        verify_host_uapi_abi(td)

        swt_path = td / "test_video_hw_bitstream.swt"
        swt_path.write_text(SWEAT_TEST_SRC, encoding="utf-8")

        r_all = run_cmd(
            [compiler, "test", swt_path, "--forbid-unsafe", "--check-leaks", "--report-allocs", "--no-cache", "--human"],
            timeout=180,
        )
        check(
            r_all.returncode == 0 and "6 passed" in r_all.stdout and "0 failed" in r_all.stdout,
            "all 6 video bitstream + pipeline + DmaBufFrame + V4L2 + KMS/Wayland tests pass (--forbid-unsafe --check-leaks --report-allocs)",
            r_all.stdout + "\n" + r_all.stderr,
        )

        # Negative linearity checks: DmaBufFrame and V4l2Device are move-only `resource struct` (E1044 on double-use)
        neg_dmabuf = td / "neg_dmabuf_move.swt"
        neg_dmabuf.write_text(
            '@forbid(unsafe)\nmodule neg_dm\nuse std.video (DmaBufFrame, VideoFrame, PixelFormat)\n'
            'fn sink(f: DmaBufFrame) io -> U32 { f.width }\n'
            'fn main() io -> Unit {\n'
            '  let vf = VideoFrame.alloc(8u32, 8u32, PixelFormat.Rgba8) else { return }\n'
            '  let d = DmaBufFrame.from_video_frame_memfd(vf) else { return }\n'
            '  let _ = sink(d)\n'
            '  let _ = sink(d)\n'
            '}\n',
            encoding="utf-8",
        )
        r_nd = run_cmd([compiler, "check", neg_dmabuf, "--forbid-unsafe", "--no-cache"])
        check(
            r_nd.returncode != 0 and "E1044" in (r_nd.stderr + r_nd.stdout),
            "DmaBufFrame double-move rejected at compile time (E1044 move-only resource)",
            r_nd.stderr + r_nd.stdout,
        )

        # Negative encapsulation check: safe code cannot mutate private DmaBufFrame.planes / plane_count
        neg_dmabuf_priv = td / "neg_dmabuf_priv.swt"
        neg_dmabuf_priv.write_text(
            '@forbid(unsafe)\nmodule neg_dm_priv\nuse std.video (DmaBufFrame, VideoFrame, PixelFormat)\n'
            'fn main() io -> Unit {\n'
            '  let vf = VideoFrame.alloc(8u32, 8u32, PixelFormat.Rgba8) else { return }\n'
            '  var d = DmaBufFrame.from_video_frame_memfd(vf) else { return }\n'
            '  d.planes[0usize].fd = 1i32\n'
            '}\n',
            encoding="utf-8",
        )
        r_np = run_cmd([compiler, "check", neg_dmabuf_priv, "--forbid-unsafe", "--no-cache"])
        check(
            r_np.returncode != 0,
            "DmaBufFrame private planes field mutation rejected at compile time under @forbid(unsafe)",
            r_np.stderr + r_np.stdout,
        )

        neg_v4l2 = td / "neg_v4l2_move.swt"
        neg_v4l2.write_text(
            '@forbid(unsafe)\nmodule neg_v4\nuse std.v4l2 (V4l2Device)\n'
            'fn consume(d: V4l2Device) io -> I32 { d.fd() }\n'
            'fn main() io -> Unit {\n'
            '  let d = V4l2Device.open("/dev/video0") else { return }\n'
            '  let _ = consume(d)\n'
            '  let _ = consume(d)\n'
            '}\n',
            encoding="utf-8",
        )
        r_nv = run_cmd([compiler, "check", neg_v4l2, "--forbid-unsafe", "--no-cache"])
        check(
            r_nv.returncode != 0 and "E1044" in (r_nv.stderr + r_nv.stdout),
            "V4l2Device double-move rejected at compile time (E1044 move-only resource)",
            r_nv.stderr + r_nv.stdout,
        )

        # Verify combined zero-libc PIE binary using all 4 modules (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK)
        from elf_checks import assert_zero_libc_pie
        comb_src = td / "combined_pie.swt"
        comb_bin = td / "combined_pie"
        comb_src.write_text(
            '@forbid(unsafe)\nmodule combined_pie\n'
            'use std.video (VideoCodec, probe_video_bytes, VideoPipeline, VideoPipelineConfig, PixelFormat, ScaleMode, Rational)\n'
            'use std.v4l2 (MockV4l2Source, V4L2_PIX_FMT_NV12, V4L2_MEMORY_DMABUF)\n'
            'use std.kms (DRM_FORMAT_NV12, drm_encode_prime_handle)\n'
            'use std.wayland (WlShmBuffer, WL_SHM_FORMAT_ARGB8888)\n'
            'fn main() io -> Unit {\n'
            '  let _ = drm_encode_prime_handle(1u32, 0u32, 3i32)\n'
            '  let _ = probe_video_bytes(VideoCodec.Vp9, b"\\x82\\x49\\x83\\x42\\x40\\x27\\xf0\\x16\\x76\\x00")\n'
            '  let cam = MockV4l2Source.new(16u32, 12u32, V4L2_PIX_FMT_NV12, Rational.fps_30()) else { return }\n'
            '  assert cam.query_caps().supports_capture()\n'
            '  let shm = WlShmBuffer.create(16u32, 12u32, WL_SHM_FORMAT_ARGB8888) else { return }\n'
            '  let _ = shm.as_raw_fd()\n'
            '}\n',
            encoding="utf-8",
        )
        r_cb = run_cmd([compiler, "build", comb_src, "--forbid-unsafe", "--release", "--strip", "--no-cache", "-o", comb_bin, "--human"])
        ok_pie, pie_err = (assert_zero_libc_pie(str(comb_bin)) if r_cb.returncode == 0 else (False, r_cb.stderr + r_cb.stdout))
        check(
            r_cb.returncode == 0 and ok_pie,
            "combined std.video + std.v4l2 + std.kms + std.wayland binary is zero-libc PIE (0 PT_INTERP, 0 RWX, NX stack)",
            pie_err,
        )

        # Pure --max-allocs 0 gate on zero-alloc ABI/caps/fourcc/config primitives
        # AND explicit alloc_scope_allocs()==0 proof inside the bitstream & 35-frame VideoPipeline tests above!
        zero_src = r'''@forbid(unsafe)
module test_zero_alloc_gate

use std.video (
  PixelFormat, ColorMatrix, ColorRange, DmaBufPlane, ScaleMode, VideoPipelineConfig
)
use std.v4l2 (
  V4L2_PIX_FMT_NV12, V4L2_PIX_FMT_YU12, V4L2_PIX_FMT_YUYV, V4L2_PIX_FMT_H264,
  V4L2_PIX_FMT_VP90, V4L2_PIX_FMT_AV01, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
  v4l2_fourcc, v4l2_fourcc_to_pixel_format, pixel_format_to_v4l2_fourcc, v4l2_is_mplane_type
)
use std.kms (
  DRM_FORMAT_NV12, DRM_FORMAT_YU12, DRM_FORMAT_XR24, DRM_FORMAT_AR24,
  DRM_MODE_FB_MODIFIERS, DrmFb2Spec, drm_fourcc, drm_pixel_format_to_fourcc
)

test "zero_alloc_abi_fourcc_and_specs" {
  assert v4l2_fourcc(78u8, 86u8, 49u8, 50u8) == V4L2_PIX_FMT_NV12
  assert v4l2_fourcc(72u8, 50u8, 54u8, 52u8) == V4L2_PIX_FMT_H264
  assert v4l2_fourcc(86u8, 80u8, 57u8, 48u8) == V4L2_PIX_FMT_VP90
  assert v4l2_fourcc(65u8, 86u8, 48u8, 49u8) == V4L2_PIX_FMT_AV01
  assert v4l2_fourcc_to_pixel_format(V4L2_PIX_FMT_NV12).is_some()
  assert v4l2_fourcc_to_pixel_format(V4L2_PIX_FMT_YU12).is_some()
  assert v4l2_fourcc_to_pixel_format(V4L2_PIX_FMT_YUYV).is_some()
  assert pixel_format_to_v4l2_fourcc(PixelFormat.Nv12).is_some()
  assert v4l2_is_mplane_type(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE)
  assert drm_fourcc(78u8, 86u8, 49u8, 50u8) == DRM_FORMAT_NV12
  assert drm_fourcc(89u8, 85u8, 49u8, 50u8) == DRM_FORMAT_YU12
  assert drm_fourcc(88u8, 82u8, 50u8, 52u8) == DRM_FORMAT_XR24
  assert drm_fourcc(65u8, 82u8, 50u8, 52u8) == DRM_FORMAT_AR24
  assert drm_pixel_format_to_fourcc(PixelFormat.Nv12).is_some()
  let sp = DrmFb2Spec.single_plane(1920u32, 1080u32, DRM_FORMAT_XR24, 5u32, 7680u32, 0u32, 0x0100000000000001u64)
  assert sp.flags == DRM_MODE_FB_MODIFIERS && sp.handles[0usize] == 5u32
  let pl = DmaBufPlane.empty()
  assert pl.fd == -1i32 && pl.stride == 0u32
  let cfg = VideoPipelineConfig.new(1920u32, 1080u32, PixelFormat.Nv12, 1280u32, 720u32, PixelFormat.Bgra8, ScaleMode.Bilinear, 4usize)
  assert cfg.in_width == 1920u32 && cfg.out_height == 720u32
}

fn main() {}
'''
        zpath = td / "test_zero_alloc_gate.swt"
        zpath.write_text(zero_src, encoding="utf-8")
        r_z = run_cmd(
            [compiler, "test", zpath, "--max-allocs", "0", "--forbid-unsafe", "--check-leaks", "--no-cache", "--human"],
            timeout=120,
        )
        check(
            r_z.returncode == 0 and "1 passed" in r_z.stdout and "0 failed" in r_z.stdout,
            "V4L2/DRM FourCC, DrmFb2Spec, DmaBufPlane & VideoPipelineConfig pass strict --max-allocs 0 gate",
            r_z.stdout + "\n" + r_z.stderr,
        )

        test_kms_present_video_frame(compiler, td)
        test_cross_targets(compiler, td)

    print(f"\n=== SUMMARY (test_video_hw_bitstream): {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
