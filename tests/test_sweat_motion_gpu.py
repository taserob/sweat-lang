"""Optional integration checks. Run after make smotion on a Vulkan host with glslc and FFmpeg."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SMOTION = ROOT / "build/smotion"
# Partial 16x16 workgroups on both axes, with a complete final YUV word.
W, H = 328, 186
PIXELS = W * H
FRAME = PIXELS * 3 // 2

PATTERN = """#version 450
layout(local_size_x=16, local_size_y=16) in;
layout(std430, binding=2) writeonly buffer HDR { uvec2 pixels[]; };
layout(push_constant) uniform PC { float width; float height; } pc;
void main() {
  uint x = gl_GlobalInvocationID.x, y = gl_GlobalInvocationID.y;
  if (x >= uint(pc.width) || y >= uint(pc.height)) return;
  vec3 c = vec3(0.0);
  c[(x / 2u + y / 2u) % 3u] = 1.0;
  pixels[y * uint(pc.width) + x] = uvec2(packHalf2x16(c.rg), packHalf2x16(vec2(c.b, 1.0)));
}
"""


def render(path, *args, capture=False):
    env = os.environ.copy()
    if capture:
        # Inspect the GPU readback directly, before lossy encoding.
        env["PATH"] = str(path.parent) + os.pathsep + env["PATH"]
    subprocess.run([SMOTION, "render", "--width", str(W), "--height", str(H),
                    "--fps", "4", "--duration", "1", "--no-audio", "--out", path, *args],
                   cwd=ROOT, env=env, check=True, timeout=60)


def check_viewport(work):
    clip = work / "source.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=160x90:r=4:d=1",
                    "-c:v", "libx264", clip], check=True, timeout=10)
    scene = work / "loop.json"
    scene.write_text(json.dumps({"width": 320, "height": 180, "duration": 1, "fps": 4,
                                 "layers": [{"type": "video", "src": clip.name, "stabilize": 0.5},
                                            {"type": "smoke", "trim": 0.25, "blend": "screen"}]}))

    def snapshot(frame, count):
        out = work / "viewport.png"
        subprocess.run([SMOTION, "edit", "--scene-file", scene, "--snapshot", out,
                        "--frame", str(frame), "--frames", str(count)], cwd=ROOT, check=True, timeout=30)
        return out.read_bytes()

    first = snapshot(0, 1)
    assert first != snapshot(3, 1)
    assert first == snapshot(3, 2)


def check_review(work):
    scene = work / "generated.json"
    movie = work / "title.mp4"
    metrics = work / "findings.json"
    title = 'A "title" / λ'
    subprocess.run([SMOTION, "generate", "--out", scene, "--width", "384", "--height", "216",
                    "--title", title, "--subtitle", "2026", "--duration", "1", "--fps", "6"],
                   check=True, cwd=ROOT, timeout=10)
    project = scene.read_bytes()
    assert json.loads(project)["layers"][2]["text"] == title
    subprocess.run([SMOTION, "iterate", "--scene-file", scene, "--out", movie,
                    "--report", metrics, "--target-luma", "0.28"], check=True, cwd=ROOT, timeout=60)
    assert scene.read_bytes() == project
    result = json.loads(metrics.read_bytes())
    assert len(result["trials"]) >= 2
    assert result["brightness"] == min(result["trials"], key=lambda row: row["loss"])["brightness"]
    inspected = json.loads(subprocess.check_output([SMOTION, "inspect", movie], cwd=ROOT, timeout=15))
    assert inspected == result["output"]
    assert abs(inspected["mean_luma"] - 0.28) < 0.02
    assert inspected["mean_change"] > 0 and inspected["samples"] == 6
    assert inspected["flat_frames"] == 0 and inspected["rms_contrast"] > 0
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "color=black:r=4:d=1", movie],
                   check=True, timeout=15)
    black = json.loads(subprocess.check_output([SMOTION, "inspect", movie], cwd=ROOT, timeout=15))
    assert black["black_fraction"] == 1 and black["low_motion_pairs"] == 3 and black["flat_frames"] == 4


def check_cache(work):
    args = ["--scene-file", ROOT / "examples/sweat-motion/ember.json", "--width", str(W),
            "--height", str(H), "--duration", "1", "--fps", "4"]
    cache = work / "frames"
    path = work / "cached.yuv"
    render(path, *args, capture=True)
    reference = path.read_bytes()
    assert len(reference) == 4 * FRAME
    path.write_bytes(b"keep export")

    def job(*flags, good=True):
        proc = subprocess.run([SMOTION, "render", *args, "--cache", cache, "--out", path, *flags],
                              cwd=ROOT, env=dict(os.environ, PATH=str(work) + os.pathsep + os.environ["PATH"]),
                              capture_output=True, timeout=60)
        assert (proc.returncode == 0) == good, (proc.stdout, proc.stderr)
        return proc.stdout if good else proc.stderr

    job("--shard", "0/2", good=False)
    job("--shard", "2/2")
    assert path.read_bytes() == b"keep export"
    folder, = cache.iterdir()
    assert {f.name for f in folder.glob("*.raw")} == {"1.raw", "3.raw"}
    assert b"missing or corrupt frame 0" in job("--assemble", good=False)
    assert path.read_bytes() == b"keep export"
    job("--shard", "1/2")
    assert b"reused 4/4" in job("--assemble", "--crf", "22")
    assert path.read_bytes() == reference
    (folder / "1.raw").write_bytes(bytes(FRAME))
    (folder / "3.ok").unlink()
    assert b"missing or corrupt frame 1" in job("--assemble", good=False)
    assert path.read_bytes() == reference
    assert b"reused 2/4" in job()
    assert path.read_bytes() == reference
    assert b"reused 4/4" in job()
    assert b"missing or corrupt" in job("--assemble", "--fps", "5", good=False)

    # A file replaced in place and a change in shader source both invalidate the cache.
    scene = work / "asset.json"
    plate = work / "cache.svg"
    scene.write_text(json.dumps({"layers": [{"type": "image", "src": plate.name, "width": W, "height": H}]}))
    for color in ["red", "blue"]:
        plate.write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10">'
                         f'<rect width="10" height="10" fill="{color}"/></svg>')
        assert b"reused 0/4" in job("--scene-file", scene)
        assert b"reused 4/4" in job("--scene-file", scene)
    scene.write_text('{"layers":[]}')
    shader = work / "cache.comp"
    for code in [PATTERN, PATTERN.replace("1.0;", "0.5;")]:
        shader.write_text(code)
        assert b"reused 0/4" in job("--scene-file", scene, "--scene", "monolith", "--shader", shader)


def check_packing(work):
    shader = work / "pattern.comp"
    shader.write_text(PATTERN)
    path = work / "pattern.yuv"
    render(path, "--shader", shader, "--no-breakdown", capture=True)
    data = path.read_bytes()
    assert len(data) == FRAME * 4
    # Rec.709 limited range primaries, allowing one code value for dithering.
    colors = [(63, 102, 240), (173, 42, 26), (32, 240, 118)]
    for frame in range(4):
        start = frame * FRAME
        # Skip the HUD, but include the rightmost column and bottom two rows.
        for y in [*range(48, H - 24), H - 2, H - 1]:
            for x in range(W):
                uv = start + PIXELS + (y // 2) * (W // 2) + x // 2
                got = data[start + y * W + x], data[uv], data[uv + PIXELS // 4]
                expected = colors[(x // 2 + y // 2) % 3]
                assert all(abs(a - b) <= 1 for a, b in zip(got, expected)), (x, y, got, expected)


def check_portal(work):
    # One-pixel stripes reveal any subpixel shift on the raw side of the wipe.
    plate = work / "plate.png"
    stripes = bytes([0, 255]) * (PIXELS // 2)
    subprocess.run(["ffmpeg", "-v", "error", "-f", "rawvideo", "-pix_fmt", "gray",
                    "-s", f"{W}x{H}", "-i", "pipe:0", "-frames:v", "1", "-pix_fmt", "rgb24", plate],
                   input=stripes, check=True, timeout=15)
    path = work / "portal.yuv"
    render(path, "--scene", "portal", "--plate-image", plate, capture=True)
    data = path.read_bytes()
    start = 3 * FRAME + (H // 2) * W
    for x in range(2, 120):
        assert abs(data[start + x] - (235 if x % 2 else 16)) <= 1, x


def check_textures(work):
    # Explicit post shaders retain the buffer contract for all passes.
    post = ROOT / "packages/sweat-motion/shaders/post_aces.comp"
    path = work / "filtered.raw"
    for scene in ("tase", "monolith"):
        render(path, "--scene", scene, "--post-shader", post, capture=True)
        original = path.read_bytes()
        render(path, "--scene", scene, capture=True)
        filtered = path.read_bytes()
        assert len(original) == len(filtered) == 4 * FRAME
        for i in range(4):
            a = original[i * FRAME:(i + 1) * FRAME]
            b = filtered[i * FRAME:(i + 1) * FRAME]
            error = sum(abs(x - y) for x, y in zip(a, b)) / FRAME
            assert error < .35, (scene, i, error)


def check_compact(work):
    # Exercise both readback layouts, including a 2-pixel partial tile.
    for scene, width in [("monolith", W), ("tase", 322)]:
        path = work / "frames.raw"
        args = ["--scene", scene, "--width", str(width)]
        render(path, *args, capture=True)
        reference = path.read_bytes()
        yuv = width % 8 == 0
        size = width * H * 3 // 2 if yuv else width * H * 4
        assert len(reference) == 4 * size
        # Exercise incomplete workgroups on both the 45- and 60-pixel grids.
        for flags, limit in [(["--compact"], 8), (["--adaptive"], 2),
                             (["--adaptive", "--compact"], 8)]:
            render(path, *args, *flags, capture=True)
            sampled = path.read_bytes()
            assert len(sampled) == len(reference)
            assert reference != sampled
            for i in range(4):
                start = i * size
                end = start + size
                if yuv:
                    assert all(16 <= x <= 235 for x in sampled[start:start + width * H])
                else:
                    assert all(x == 255 for x in sampled[start + 3:end:4])
                error = sum(abs(a - b) for a, b in zip(reference[start:end], sampled[start:end]))
                assert error / size < limit, (scene, flags, i, error / size)
            if "--adaptive" in flags:
                render(path, *args, *flags, capture=True)
                assert path.read_bytes() == sampled
        # The shader cache must still serve the native variant.
        render(path, *args, capture=True)
        assert reference == path.read_bytes()

    for flags in [["--adaptive", "--width", "321"], ["--width", "321"], ["--scene", "portal"], ["--backend", "cpu"],
                  ["--shader", "custom.comp"], ["--input", "camera.mp4"]]:
        result = subprocess.run([SMOTION, "render", "--compact", "--out", work / "invalid.mp4", *flags],
                                cwd=ROOT, capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and "--compact" in result.stderr, result
    for preset in ["rapid", "compact"]:
        result = subprocess.run([SMOTION, "render", "--encoder", "libx265", "--enc-preset", preset,
                                 "--out", work / "invalid.mp4"], cwd=ROOT, capture_output=True,
                                text=True, timeout=10)
        assert result.returncode != 0 and "requires --encoder libx264" in result.stderr, result


def check_layers(work):
    path = work / "canvas.raw"
    scene = work / "project.json"
    # An unaligned width exercises raw RGBA readback. Check pixels before the codec.
    width = 322

    def draw(layers, **props):
        scene.write_text(json.dumps({"width": width, "layers": layers, **props}))
        render(path, "--scene-file", scene, capture=True)
        data = path.read_bytes()
        assert len(data) == width * H * 4 * 4

        def at(f, x, y):
            off = ((f * H + y) * width + x) * 4
            return tuple(data[off:off + 3])

        return at

    def expect(rgb, target):
        assert all(abs(a - b) <= 1 for a, b in zip(rgb, target)), (rgb, target)

    px = draw([
        {"type": "group", "opacity": 0.5, "start": 0.25, "width": 220, "height": 180,
         "layers": [{"type": "rect", "color": "#ff0000"},
                    {"type": "group", "mask": "ellipse", "width": 160, "height": 160,
                     "layers": [{"type": "rect", "color": "#00ff00", "duration": 0.5}]}]},
        {"type": "rect", "x": 30, "width": 40, "color": "#ff00ff", "blend": "screen",
         "opacity": [{"time": 0, "value": 0}, {"time": 0.5, "value": 1}]}
    ], background="#0000ff")
    expect(px(0, 161, 93), (0, 0, 255))
    expect(px(1, 161, 93), (0, 128, 128))  # Group opacity applied once
    expect(px(1, 90, 22), (128, 0, 128))   # Outside the nested mask
    expect(px(3, 161, 93), (128, 0, 128))
    expect(px(1, 30, 93), (128, 0, 255))

    svg = work / "mask.svg"
    svg.write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2 1">'
                   '<rect width="1" height="1" fill="white"/></svg>')
    (work / "test.ppm").write_bytes(b"P6\n2 1\n255\n" + bytes([255, 0, 0, 0, 255, 0]))
    px = draw([
        {"type": "image", "src": "test.ppm", "chroma_key": "#00ff00"},
        {"type": "rect", "matte": svg.name, "color": "#0000ff", "opacity": 0.5},
        {"type": "path", "width": 60, "height": 60, "d": "M0 0 L60 30 L0 60Z"}
    ])
    expect(px(0, 10, 93), (128, 0, 128))
    expect(px(0, 310, 93), (0, 0, 0))
    expect(px(0, 150, 93), (255, 255, 255))

    colors = [(255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 0)]
    subprocess.run(["ffmpeg", "-v", "error", "-f", "rawvideo", "-pix_fmt", "rgb24",
                    "-s", "64x48", "-r", "4", "-i", "pipe:0", "-c:v", "ffv1", work / "cut.mkv"],
                   input=b"".join(bytes(c) * (64 * 48) for c in colors), check=True, timeout=15)
    px = draw([
        {"type": "video", "src": "cut.mkv", "width": 100, "x": 60, "trim": 0.25,
         "source_time": [{"time": 0, "value": 0}, {"time": 0.25, "value": 0},
                         {"time": 0.5, "value": 0.5}]},
        {"type": "video", "src": "cut.mkv", "width": 100, "x": 220, "rate": 2, "stabilize": 0.5}
    ])
    for f, index in enumerate([1, 1, 3, 3]):
        expect(px(f, 60, 90), colors[index])
    for f, index in enumerate([0, 2, 3, 3]):
        expect(px(f, 220, 90), colors[index])

    px = draw([{"type": "text", "text": "XX", "font_size": 52, "rise": 10,
                "stagger": 0.5, "enter": 0.2}])
    for f, left, right in [(0, False, False), (1, True, False), (3, True, True)]:
        for x, present in [(110, left), (161, right)]:
            ink = max(px(f, u, v)[0] for u in range(x, x + 51) for v in range(50, 130))
            assert (ink > 220) == present, (f, x, ink)

    for layer, error in [({"type": "image", "src": "missing.png"}, "image not found"),
                         ({"type": "video", "src": "cut.mkv", "trim": 10}, "no frames"),
                         ({"type": "group"}, "group requires layers")]:
        scene.write_text(json.dumps({"layers": [layer]}))
        path.write_bytes(b"preserve")
        reject = subprocess.run([SMOTION, "render", "--scene-file", scene, "--out", path],
                                cwd=ROOT, capture_output=True, text=True, timeout=10)
        assert reject.returncode and error in reject.stderr, reject
        assert path.read_bytes() == b"preserve"


def check_effects(work):
    project = work / "effects.json"
    path = work / "effects.raw"
    width = 322
    frame = width * H * 4

    def draw(layers, **props):
        project.write_text(json.dumps({"width": width, "layers": layers, **props}))
        render(path, "--scene-file", project, capture=True)
        return path.read_bytes()

    def at(data, x, y=93):
        return tuple(data[(y * width + x) * 4:(y * width + x) * 4 + 3])

    for kind in ("smoke", "particles"):
        layers = [{"type": kind, "trim": 0.25, "seed": 12}]
        slow = draw(layers)
        fast = draw(layers, fps=8)
        assert len(slow) == 4 * frame and len(fast) == 8 * frame
        assert slow[:frame] != slow[-frame:]
        assert max(slow[0::4]) > 128
        for i in range(4):
            assert slow[i*frame:(i+1)*frame] == fast[2*i*frame:(2*i+1)*frame], (kind, i)

    moving = [{"type": "rect", "width": 20, "height": 50, "x": [
        {"time": 0, "value": 60}, {"time": 1, "value": 260}]}]
    normal = draw(moving)
    blurred = draw(moving, shutter=360, motion_samples=8)
    assert at(normal, 60)[0] > 250 and at(normal, 85)[0] <= 1
    assert 70 < at(blurred, 85)[0] < 200
    assert 0 < at(blurred, 60)[0] < 200

    distorted = draw(moving, distortion=0.8, dispersion=0.2)
    assert at(distorted, 60)[0] < 5
    assert any(abs(at(distorted, x)[0] - at(distorted, x)[2]) > 80 for x in range(62, 100))
    vignette = draw([{"type": "rect"}], vignette=0.9)
    assert at(vignette, 161)[0] > 250 and at(vignette, 5, 5)[0] < 70


def check_color(work):
    raw = work / "packed10.raw"
    # Width ends in a four-pixel chroma word and a partial workgroup.
    width = 1028
    shader = work / "ramp.comp"
    shader.write_text(PATTERN.replace("vec3 c = vec3(0.0);",
                                     "vec3 c = vec3(float(x) / float(uint(pc.width) - 1u));")
                      .replace("c[(x / 2u + y / 2u) % 3u] = 1.0;", ""))
    render(raw, "--width", str(width), "--shader", shader, "--color", "sdr10",
           "--no-breakdown", capture=True)
    values = memoryview(raw.read_bytes()).cast("H")
    assert len(values) == 4 * width * H * 3 // 2
    middle = values[width * 90:width * 91]
    assert len(set(middle)) > 600, len(set(middle))
    assert min(middle) == 64 and max(middle) == 940
    assert all(abs(v - 512) <= 1 for v in values[width*H+width*15:width*H+width*16])
    for frame in range(4):
        offset = frame * width * H * 3 // 2
        assert all(64 <= y <= 940 for y in values[offset:offset + width * H])
        assert all(64 <= c <= 960 for c in values[offset + width * H:offset + width * H * 3 // 2])

    cube = work / "swap.cube"
    cube.write_text('TITLE "Swap red and blue"\nLUT_3D_SIZE 2\nDOMAIN_MIN 0 0 0\nDOMAIN_MAX 1 1 1\n'
                    + "".join(f"{b} {g} {r}\n" for b in range(2) for g in range(2) for r in range(2)))
    project = work / "lut.json"
    project.write_text(json.dumps({"width": 322, "background": "#4080c0",
                                   "layers": [{"type": "grade", "lut": cube.name}]}))
    render(raw, "--scene-file", project, capture=True)
    assert all(abs(x - y) <= 1 for x, y in zip(raw.read_bytes()[16:19], (192, 128, 64)))

    project.write_text(json.dumps({"background": "#ffffff", "color": "hdr10", "encoder": "libx265"}))
    render(raw, "--scene-file", project, capture=True)
    pq = memoryview(raw.read_bytes()).cast("H")
    assert abs(pq[100] - (64 + 876 * 0.580689)) <= 1  # 203 nit white
    render(raw, "--scene", "tase", "--color", "hdr10", "--encoder", "libx265", capture=True)
    pq = memoryview(raw.read_bytes()).cast("H")
    assert max(pq[:PIXELS]) > 600  # Scene highlights survive above diffuse white.

    for mode, codec, profile, tags in [
        ("sdr10", "libx264", "High 10", ("bt709", "bt709", "bt709")),
        ("hdr10", "libx265", "Main 10", ("bt2020", "smpte2084", "bt2020nc")),
    ]:
        movie = work / f"{mode}.mp4"
        render(movie, "--color", mode, "--encoder", codec, "--stills", work / mode)
        probe = json.loads(subprocess.check_output(["ffprobe", "-v", "error", "-show_streams",
                                                   "-show_frames", "-of", "json", movie]))
        video = probe["streams"][0]
        assert (video["profile"], video["pix_fmt"], video["nb_frames"]) == (profile, "yuv420p10le", "4")
        assert tuple(video[k] for k in ("color_primaries", "color_transfer", "color_space")) == tags
        assert list((work / mode).glob("*.png"))
        if mode == "hdr10":
            metadata = probe["frames"][0]["side_data_list"]
            assert any(m.get("max_luminance") == "10000000/10000" for m in metadata)


def check_models(work):
    # A textured XY card and a small elevated occluder. The light from the
    # upper right should cast a shadow left of the occluder's silhouette.
    obj = work / "board.obj"
    board = ("v -1 -1 0\nv 1 -1 0\nv 1 1 0\nv -1 1 0\n"
             "vt 0 0\nvt 1 0\nvt 1 1\nvt 0 1\nvn 0 0 1\n"
             "f 1/1/1 2/2/1 3/3/1 4/4/1\n")
    obj.write_text(board)
    (work / "albedo.ppm").write_bytes(b"P6\n2 1\n255\n" + bytes([255, 0, 0, 0, 255, 0]))
    path = work / "model.rgba"
    scene = work / "model.json"
    model = {"type": "mesh", "src": obj.name, "width": 180, "height": 180,
             "light_x": 1, "light_y": 0, "light_z": 1, "roughness": 0.65}

    def draw(**fields):
        scene.write_text(json.dumps({"width": 322, "layers": [dict(model, **fields)]}))
        render(path, "--scene-file", scene, capture=True)
        return path.read_bytes()

    def pixel(data, x, y=93, frame=0):
        start = ((frame * H + y) * 322 + x) * 4
        return data[start:start + 3]

    card = draw(texture="albedo.ppm", yaw=[{"time": 0, "value": 0}, {"time": 0.5, "value": 90}])
    left, right = pixel(card, 117), pixel(card, 204)
    assert left[0] > left[1] + 80 and right[1] > right[0] + 80, (left, right)
    assert max(pixel(card, 117, frame=2)) < 3
    assert max(pixel(card, 2, 2)) < 3
    sharp = draw()
    blurred = draw(aperture=0.4, focus=2, lens_samples=12)
    row = range(80, 145)
    assert sum(5 < pixel(blurred, x)[0] < 140 for x in row) > 4
    assert sum(5 < pixel(sharp, x)[0] < 140 for x in row) == 0
    occluder = ("v -0.15 -0.15 0.5\nv 0.15 -0.15 0.5\n"
                "v 0.15 0.15 0.5\nv -0.15 0.15 0.5\nf 5 6 7 8\n")
    obj.write_text(board + occluder)
    shadow = draw()
    assert pixel(shadow, 135)[0] + 40 < pixel(shadow, 187)[0]
    # Force internal hierarchy nodes as well as leaf triangles.
    obj.write_text(board + occluder + "f 5 6 7\n")
    branch = draw()
    assert pixel(branch, 135) == pixel(shadow, 135)
    assert pixel(branch, 187) == pixel(shadow, 187)


def check_mix(work):
    path = work / "mix.mp4"
    scene = work / "mix.json"
    tone = work / "tone.flac"
    subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i",
                    "sine=frequency=480:duration=0.2", tone], check=True)
    tracks = [{"src": tone.name, "start": 0.25, "duration": 0.1, "fade_out": 0.02},
              {"src": tone.name, "start": 0.75, "trim": 0.01, "gain": 0.5}]
    scene.write_text(json.dumps({"tracks": tracks,
                                 "layers": [{"type": "rect", "pulse": 1, "width": 80}]}))
    render(path, "--scene-file", scene)
    info = json.loads(subprocess.check_output(["ffprobe", "-v", "error", "-show_streams",
                                              "-of", "json", path]))["streams"]
    assert info[0]["nb_frames"] == "4" and info[1]["sample_rate"] == "48000"
    beats = json.loads(subprocess.check_output([SMOTION, "beats", path], cwd=ROOT))
    assert len(beats) == 2 and abs(beats[0] - 0.25) <= 0.011 and abs(beats[1] - 0.75) <= 0.011, beats
    audio = subprocess.check_output(["ffmpeg", "-v", "error", "-i", path, "-ac", "1",
                                     "-ar", "8000", "-f", "s16le", "pipe:1"])
    samples = memoryview(audio).cast("h")
    peaks = [max(abs(x) for x in samples[start:start + 300]) for start in (300, 2100, 4000, 6100)]
    assert peaks[0] < 50 and peaks[2] < 50 and 1.7 < peaks[1] / peaks[3] < 2.3, peaks
    frames = subprocess.check_output(["ffmpeg", "-v", "error", "-i", path, "-pix_fmt", "gray",
                                      "-f", "rawvideo", "pipe:1"])
    assert [frames[f * PIXELS + 93 * W + 100] > 128 for f in range(4)] == [False, True, False, True]
    render(path, "--scene-file", scene, "--no-audio")
    info = json.loads(subprocess.check_output(["ffprobe", "-v", "error", "-show_streams",
                                              "-of", "json", path]))["streams"]
    assert len(info) == 1


def check_vulkan_video(work):
    # These tests require Vulkan Video Encode, not just a compute queue.
    # Compare each decoded frame to the exact corresponding compute frame.
    for scene, codec, name in [("tase", "h264_vulkan", "h264"),
                               ("monolith", "hevc_vulkan", "hevc")]:
        reference = work / f"{scene}.yuv"
        movie = work / f"{codec}.mp4"
        width, height = 640, 360
        args = ("--scene", scene, "--width", str(width), "--height", str(height), "--fps", "12")
        render(reference, *args, capture=True)
        render(movie, *args, "--encoder", codec, "--audio")
        streams = json.loads(subprocess.check_output(["ffprobe", "-v", "error", "-show_streams",
                                                     "-of", "json", movie]))["streams"]
        assert (streams[0]["codec_name"], streams[0]["nb_frames"]) == (name, "12")
        assert (streams[0]["color_space"], streams[0]["pix_fmt"]) == ("bt709", "yuv420p")
        assert streams[0]["color_primaries"] == streams[0]["color_transfer"] == "bt709"
        assert streams[1]["sample_rate"] == "48000" and float(streams[1]["duration"]) >= 0.98
        decoded = subprocess.check_output(["ffmpeg", "-v", "error", "-i", movie,
                                           "-pix_fmt", "yuv420p", "-f", "rawvideo", "pipe:1"])
        source = reference.read_bytes()
        frame = width * height * 3 // 2
        assert len(source) == len(decoded) == 12 * frame
        for i in range(12):
            start = frame * i
            end = start + frame
            error = sum(abs(a - b) for a, b in zip(source[start:end], decoded[start:end]))
            assert error / frame < 5, (codec, i, error / frame)


def check_benchmark():
    args = [SMOTION, "bench", "--width", str(W), "--height", str(H), "--frames", "4"]
    out = subprocess.check_output([*args, "--scene", "tase", "--adaptive", "--compact"],
                                  text=True, cwd=ROOT, timeout=30)
    assert "tase (adaptive=true, compact=true)" in out and "4 frames" in out, out
    for flags in [["--scene", "portal"], ["--frames", "0"], ["--unknown"]]:
        result = subprocess.run([*args, *flags], text=True, capture_output=True, cwd=ROOT, timeout=10)
        assert result.returncode != 0 and "bench" in result.stderr, result


def check_encode(work, *flags):
    path = work / "clip.mp4"
    render(path, "--scene", "tase", *flags)
    info = subprocess.check_output(["ffprobe", "-v", "error", "-show_streams", "-of", "json", path])
    video = json.loads(info)["streams"][0]
    assert (video["codec_name"], video["pix_fmt"], video["color_space"]) == ("h264", "yuv420p", "bt709")
    assert (video["width"], video["height"], video["nb_frames"]) == (W, H, "4")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        sink = work / "ffmpeg"
        sink.write_text('#!/bin/sh\nfor output do :; done\n'
                        f'if [ "$output" = pipe:1 ]; then exec "{shutil.which("ffmpeg")}" "$@"; fi\n'
                        'cat > "$output"\n')
        sink.chmod(0o700)
        if os.getenv("SMOTION_TEST_VULKAN_VIDEO") == "1":
            check_vulkan_video(work)
        check_viewport(work)
        check_review(work)
        check_cache(work)
        check_effects(work)
        check_color(work)
        check_models(work)
        check_mix(work)
        check_layers(work)
        check_packing(work)
        check_portal(work)
        check_textures(work)
        check_compact(work)
        check_benchmark()
        check_encode(work)
        check_encode(work, "--compact")
        check_encode(work, "--adaptive")
        check_encode(work, "--adaptive", "--compact", "--enc-preset", "rapid")
        check_encode(work, "--enc-preset", "compact")
        print("PASS: viewport reverse seeks, generated scenes and iteration, cache integrity and assembly, simulation and shutter, 10-bit color, LUT and PQ, OBJ materials and lens, audio sync, layers, clip timing, shaped text, GPU YUV packing, portal sampling, compact and adaptive shading, H.264 output")
