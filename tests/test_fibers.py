"""Linux event-driven fiber checks. Use --stress for 10,000 socket waits."""
import argparse
import json
import os
from pathlib import Path
import resource
import select
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def build(compiler, temp, name, *flags):
    exe = temp / name
    subprocess.run([compiler, "build", temp, "--no-cache", "--human", *flags,
                    "-o", exe], check=True, timeout=120)
    return exe


def socket_test(command, temp, count, measure):
    # Each peer remains in this process. The child inherits one side of
    # each pair and owns those descriptors until its tasks finish.
    pairs = [socket.socketpair() for _ in range(count)]
    fds = [child.fileno() for _, child in pairs]
    path = temp / "fds"
    path.write_text(",".join(map(str, fds)))
    proc = subprocess.Popen([*command, path], pass_fds=fds, stdout=subprocess.PIPE,
                            text=True)
    try:
        for _, child in pairs:
            child.close()
        barrier = select.poll()
        barrier.register(proc.stdout, select.POLLIN)
        assert barrier.poll(30000), "no registration barrier"
        assert proc.stdout.readline() == "WAITING\n", proc.poll()
        if measure:
            base = Path("/proc") / str(proc.pid)
            # Give the last waiter a chance to suspend. Inspect actual
            # kernel registrations, not the number of calls to spawn.
            time.sleep(.05)
            pollers = [p for p in (base / "fd").iterdir()
                       if os.readlink(p) == "anon_inode:[eventpoll]"]
            assert len(pollers) == 1, pollers
            info = (base / "fdinfo" / pollers[0].name).read_text()
            assert info.count("tfd:") == count, info[:250]
            assert len(list((base / "task").iterdir())) == 1
            status = dict(line.split(":", 1) for line in (base / "status").read_text().splitlines())
            rss = int(status["VmRSS"].split()[0])
            virt = int(status["VmSize"].split()[0])

            def ticks():
                return sum(map(int, (base / "stat").read_text().rsplit(")", 1)[1].split()[11:13]))

            before = ticks()
            time.sleep(.30)
            cpu = (ticks() - before) / os.sysconf("SC_CLK_TCK")
            print(f"{count} simultaneous waits: one thread, one epoll, RSS {rss} KiB, "
                  f"virtual {virt} KiB, idle CPU {cpu:.3f}s / 0.30s")
            assert cpu < .06, cpu
            assert rss <= 16384 + count * 16, rss
            assert virt <= 32768 + count * (136 if os.uname().machine == "aarch64" else 76), virt
        for peer, _ in reversed(pairs):
            peer.sendall(b"a")
        out, _ = proc.communicate(timeout=35)
        assert proc.returncode == 0 and out == "FIBERS_OK\n", (proc.returncode, out)
        for peer, _ in pairs:
            assert peer.recv(2) == b"b" and peer.recv(1) == b""
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        for peer, child in pairs:
            peer.close()
            child.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--stress", action="store_true")
    args = parser.parse_args()
    count = 10000 if args.stress else 96
    assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 2 * count + 16
    with tempfile.TemporaryDirectory(prefix="sweat-fibers-") as tmp:
        temp = Path(tmp)
        (temp / "src").mkdir()
        shutil.copyfile(ROOT / "tests/concurrency/fibers.swt", temp / "src/main.swt")
        (temp / "sweat.json").write_text(json.dumps({
            "name": "fiber_test", "src": "src",
            "dependencies": {"fibers": {"path": str(ROOT / "packages/fibers")}},
        }))
        cc = args.compiler.resolve()
        native = build(cc, temp, "native", "--release", "--hardened")
        scalar = build(cc, temp, "debug", "--no-opt")
        commands = [[native], [scalar]]
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            arm = build(cc, temp, "arm", "--release", "--target", "aarch64-linux")
            commands.append([qemu, arm])
        for command in commands:
            assert subprocess.check_output(command, text=True, timeout=15) == "FIBERS_OK\n"
            socket_test(command, temp, count if command == [native] else 32, command == [native])
            print(command[-1].name, "cancellation, fairness, timers, mailbox, workers, sockets passed")


if __name__ == "__main__":
    main()
