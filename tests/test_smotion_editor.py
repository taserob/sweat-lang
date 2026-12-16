"""Exercise the native editor in a private, headless Sway session on a Vulkan host."""

import json
import os
import socket
import struct
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SMOTION = ROOT / "build/smotion"


def wait_for(predicate, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.06)
    raise AssertionError(f"timed out waiting for {predicate}")


def open_pointer(path):
    """Advertise one pointer on the otherwise device-free test compositor."""
    connection = socket.socket(socket.AF_UNIX)
    connection.settimeout(3)
    connection.connect(str(path))

    def send(obj, opcode, payload):
        connection.sendall(struct.pack("<IHH", obj, opcode, len(payload) + 8) + payload)

    send(1, 1, struct.pack("<I", 2))  # wl_display.get_registry
    send(1, 0, struct.pack("<I", 3))  # wl_display.sync
    stream = connection.makefile("rb")
    while True:
        obj, opcode, size = struct.unpack("<IHH", stream.read(8))
        payload = stream.read(size - 8)
        if obj == 3:
            break
        if obj == 2 and opcode == 0:
            name, length = struct.unpack_from("<II", payload)
            interface = payload[8:8 + length]
            if interface == b"zwlr_virtual_pointer_manager_v1\0":
                # Bind manager v1, create a virtual pointer on the default seat.
                send(2, 0, struct.pack("<II", name, length) + interface.ljust((length + 3) & ~3, b"\0")
                     + struct.pack("<II", 1, 4))
                send(4, 0, struct.pack("<II", 0, 5))
                return connection
    raise AssertionError("Sway virtual pointer unavailable")


def run_session(work):
    config = work / "sway.conf"
    config.write_text("output * mode 1280x800\ndefault_border none\ndefault_floating_border none\n"
                      "seat seat0 fallback true\nfor_window [title=\"Sweat Motion\"] floating enable, move position 0 0\n")
    env = dict(os.environ, WLR_BACKENDS="headless", WLR_RENDERER="pixman", XDG_RUNTIME_DIR=str(work),
               WLR_LIBINPUT_NO_DEVICES="1", XDG_CONFIG_HOME=str(work))
    for name in ["WAYLAND_DISPLAY", "SWAYSOCK", "DISPLAY", "I3SOCK"]:
        env.pop(name, None)
    sway = subprocess.Popen(["sway", "-c", config], env=env, cwd=ROOT)
    app = None
    try:
        env["SWAYSOCK"] = str(wait_for(lambda: next(work.glob("sway-ipc.*.sock"), None)))
        env["WAYLAND_DISPLAY"] = wait_for(lambda: next((p.name for p in work.glob("wayland-*") if p.is_socket()), None))

        def ipc(*args):
            return json.loads(subprocess.check_output(["swaymsg", "-r", *args], env=env, timeout=4))

        def surface():
            tree = ipc("-t", "get_tree")
            stack = [tree]
            while stack:
                node = stack.pop()
                if node["name"] == "Sweat Motion":
                    return node["rect"]
                stack.extend(node["nodes"] + node["floating_nodes"])

        pointer = open_pointer(work / env["WAYLAND_DISPLAY"])
        wait_for(lambda: ipc("-t", "get_seats")[0]["capabilities"] & 1)
        scene = work / "motion.json"
        subprocess.run([SMOTION, "generate", "--out", scene], check=True, env=env, cwd=ROOT)
        app = subprocess.Popen([SMOTION, "edit", "--scene-file", scene], env=env, cwd=ROOT)
        rect = wait_for(surface)
        print("Surface", rect, ipc("-t", "get_seats"), flush=True)

        def click(x, y):
            ipc("seat", "seat0", "cursor", "set", str(rect["x"] + x), str(rect["y"] + y))
            ipc("seat", "seat0", "cursor", "press", "button1")
            ipc("seat", "seat0", "cursor", "release", "button1")
            time.sleep(.14)

        time.sleep(.2)
        click(670, 553)
        click(1080, 153)
        click(1050, 27)
        wait_for(lambda: json.loads(scene.read_text())["layers"][0]["x"] == 654)
        click(974, 493)
        click(1050, 27)
        wait_for(lambda: len(json.loads(scene.read_text())["layers"]) == 5)
        click(902, 27)
        click(1050, 27)
        wait_for(lambda: len(json.loads(scene.read_text())["layers"]) == 4)
        # Inspect only our test compositor. A broken edit must keep the last
        # working Vulkan pipeline alive and a repaired shader must take over.
        shader = work / "live.comp"

        def solid(red, green):
            return """#version 450
layout(local_size_x=16, local_size_y=16) in;
layout(std430,binding=2) writeonly buffer HDR { uvec2 px[]; };
layout(push_constant) uniform PC { float width; float height; } pc;
void main() {
    uvec2 xy = gl_GlobalInvocationID.xy;
    if (xy.x >= uint(pc.width) || xy.y >= uint(pc.height)) return;
    px[xy.y*uint(pc.width)+xy.x] = uvec2(packHalf2x16(vec2(%s,%s)),0u);
}
""" % (red, green)

        def pixel():
            assert app.poll() is None
            data = subprocess.check_output(["grim", "-t", "ppm", "-g", "424,295 1x1", "-"],
                                           env=env, timeout=3)
            return data[-3:]

        shader.write_text(solid("1.0", "0.0"))
        scene.write_text(json.dumps({"scene": "monolith", "shader": str(shader), "width": 800, "height": 450}))
        wait_for(lambda: pixel()[0] > 200 and pixel()[1] < 80)
        shader.write_text("#version 450\ninvalid edit\n")
        time.sleep(.7)
        assert pixel()[0] > 200 and pixel()[1] < 80
        shader.write_text(solid("0.0", "1.0"))
        wait_for(lambda: pixel()[1] > 200 and pixel()[0] < 80)
        ipc("[title=\"Sweat Motion\"]", "kill")
        assert app.wait(timeout=5) == 0
        pointer.close()
    finally:
        for child in [app, sway]:
            if child is not None and child.poll() is None:
                child.terminate()
                child.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run_session(Path(directory))
    print("PASS: native Wayland editing, project reload and recovery after GLSL error")
