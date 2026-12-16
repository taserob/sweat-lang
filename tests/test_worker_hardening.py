"""Run an already-built Linux worker fixture under a disposable supervisor."""

import ctypes
import os
import resource
import signal
import subprocess
import sys


def main(worker):
    # This script runs separately so only the test runner adopts the orphan.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot adopt the test worker")

    supervisor = os.fork()
    if supervisor == 0:
        try:
            # Give the worker a soft ceiling below its hard limit, preserving
            # any tighter constraints already imposed by the test environment.
            soft, hard = resource.getrlimit(resource.RLIMIT_AS)
            if soft == resource.RLIM_INFINITY or soft > (512 << 20):
                soft = 512 << 20
            resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
            child = subprocess.Popen([worker], stdout=subprocess.PIPE)
            ready = child.stdout.readline() == b"ready\n" and child.poll() is None
            os._exit(0 if ready else 1)
        except BaseException:
            os._exit(2)

    _, status = os.waitpid(supervisor, 0)
    if status:
        raise RuntimeError("worker failed hardening checks before its parent exited")
    _, status = os.waitpid(-1, 0)
    if not os.WIFSIGNALED(status) or os.WTERMSIG(status) != signal.SIGKILL:
        raise RuntimeError(f"expected SIGKILL after supervisor exit, got status {status}")


if __name__ == "__main__":
    main(sys.argv[1])
