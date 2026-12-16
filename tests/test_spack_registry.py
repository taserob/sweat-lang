"""Exercise spack against a disposable HTTPS registry. No public network needed."""
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler
import io
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading

from test_download_cli import TLSHTTPServer, make_test_certs


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def encoded(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def fixtures():
    blobs = {}

    def save(kind, raw):
        sha = digest(raw)
        blobs[sha] = raw
        return {"mediaType": f"application/vnd.oci.image.{kind}", "digest": sha, "size": len(raw)}

    platforms = []
    layers = {}
    for arch in ("arm64", "amd64"):
        data = arch.encode() + bytes(range(256)) * 1024
        buf = io.BytesIO()
        with tarfile.open(mode="w", fileobj=buf) as archive:
            item = tarfile.TarInfo("arch")
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
        raw = buf.getvalue()
        layer = save("layer.v1.tar+gzip", gzip.compress(raw, compresslevel=0, mtime=0))
        layers[arch] = layer["digest"]
        cfg = save("config.v1+json", encoded({
            "os": "linux", "architecture": arch, "config": {"Env": ["ARCH=" + arch]},
            "rootfs": {"type": "layers", "diff_ids": [digest(raw)]},
        }))
        manifest = save("manifest.v1+json", encoded({
            "schemaVersion": 2, "config": cfg, "layers": [layer],
        }))
        manifest["platform"] = {"architecture": arch, "os": "linux"}
        platforms.append(manifest)
    index = save("index.v1+json", encoded({"schemaVersion": 2, "manifests": platforms}))
    return blobs, index["digest"], layers


class Registry(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.hits.append(self.path)
        blobs, root, layers = self.server.data
        name = self.path.rsplit("/", 1)[-1]
        if name in ("latest", "broken", "bad-size", "wrong-hash", "plain-http"):
            self.server.mode = name
            name = root
        if name == digest(b"not this manifest"):
            name = root
        if name not in blobs:
            self.send_error(404)
            return
        mode = self.server.mode
        if name == root and "application/vnd.oci.image.index.v1+json" not in self.headers["Accept"]:
            self.send_error(406)
            return
        if name in layers.values() and not self.path.startswith("/cdn/"):
            self.send_response(307)
            scheme = "http" if mode == "plain-http" else "https"
            self.send_header("Location", f"{scheme}://127.0.0.1:{self.server.server_port}/cdn/{name}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = blobs[name]
        self.send_response(200)
        if name == root:
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Docker-Content-Digest", layers["arm64"] if mode == "wrong-hash" else name)
            self.end_headers()
            for part in (data[:21], data[21:]):
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        if name in layers.values() and mode == "broken":
            data = data[:-1] + bytes([data[-1] ^ 1])
        extra = 1 if name in layers.values() and mode == "bad-size" else 0
        self.send_header("Content-Length", str(len(data) + extra))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass


def check(binary, tmp):
    ca, cert, key = make_test_certs(tmp)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    registry = TLSHTTPServer(("127.0.0.1", 0), Registry)
    registry.socket = tls.wrap_socket(registry.socket, server_side=True)
    registry.data = fixtures()
    registry.mode = "latest"
    registry.hits = []
    thread = threading.Thread(target=registry.serve_forever, daemon=True)
    thread.start()

    store = tmp / "store"
    context = tmp / "context"
    context.mkdir()
    host = f"127.0.0.1:{registry.server_port}"
    repo = host + "/public/image"
    blobs, root, layers = registry.data

    def run(*args, ok=True, trust=True):
        env = {"SPACK_STORE": str(store), "PATH": ""}
        if trust:
            env["SPACK_CA_FILE"] = str(ca)
        action = [binary, *args]
        result = subprocess.run(action, cwd=tmp, env=env, capture_output=True, timeout=20)
        assert (result.returncode == 0 if ok else result.returncode in (1, 2)), (args, result)
        return result.stderr

    def build(name, *flags, arch="amd64", ok=True):
        (context / "Dockerfile").write_text("FROM " + name + "\n")
        return run("build", "--platform", "linux/" + arch, *flags, "-o", tmp / "out", context, ok=ok)

    try:
        build(repo, ok=False)
        for invalid in (repo + "@sha256:bad", host + "/../escape", host + "/bad//repo",
                        host + "/repo:t?query", host + "/repo:tag\r\nHost:new"):
            run("pull", invalid, ok=False)
        assert registry.hits == []
        assert b"TLS" in run("pull", repo, ok=False, trust=False)
        assert registry.hits == []

        run("pull", repo, "--platform", "linux/amd64")
        assert registry.hits[0] == "/v2/public/image/manifests/latest"
        assert any(path.endswith(layers["amd64"]) for path in registry.hits)
        assert all(not path.endswith(layers["arm64"]) for path in registry.hits)
        layout, = (store / "registry").iterdir()
        blob = layout / "blobs" / "sha256" / layers["amd64"].split(":")[1]
        assert blob.read_bytes() == blobs[layers["amd64"]]

        registry.hits.clear()
        build(repo + ":latest")
        assert not registry.hits
        build(repo, "--pull")
        assert registry.hits == ["/v2/public/image/manifests/latest"]
        registry.hits.clear()
        blob.write_bytes(b"damaged")
        build(repo, ok=False)
        assert not registry.hits
        build(repo, "--pull")
        assert blob.read_bytes() == blobs[layers["amd64"]]

        pin = repo + "@" + root
        build(pin, "--pull", arch="arm64")
        assert any(path.endswith(layers["arm64"]) for path in registry.hits)
        registry.hits.clear()
        build(pin, arch="arm64")
        pinned, = (path for path in (store / "registry").iterdir() if path != layout)
        top = pinned / "blobs" / "sha256" / root.split(":")[1]
        top.write_bytes(b"damaged")
        assert b"digest" in build(pin, arch="arm64", ok=False)
        assert not registry.hits
        assert b"digest" in run("pull", repo + "@" + digest(b"not this manifest"), ok=False)
        for tag, diagnostic in (("broken", b"digest"), ("wrong-hash", b"Digest"),
                                ("bad-size", b"size"), ("plain-http", b"HTTPS")):
            assert diagnostic in run("pull", repo + ":" + tag, ok=False)
    finally:
        registry.shutdown()
        thread.join()
        registry.server_close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        check(Path(sys.argv[1] if len(sys.argv) > 1 else "build/spack").resolve(), Path(work))
    print("spack registry tests passed")
