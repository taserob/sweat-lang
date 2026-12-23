#!/usr/bin/env python3
"""Wayland wire proxy for live IME rectangle tests.

Shunts one client connection to the real compositor socket, forwarding
raw bytes and attached fds (SCM_RIGHTS) untouched, while decoding the
zwp_text_input_v3 traffic in both directions (registry binds, manager
get_text_input, and every text-input request/event with arguments) to
a log. This is the evidence that a set_cursor_rectangle request was
actually delivered to the compositor with exact values, which neither
sway nor fcitx5 logs.

Usage: wl_wire_proxy.py LISTEN_PATH REAL_PATH LOG_PATH
Exits when either side disconnects; terminate it to stop.
"""

import array
import os
import socket
import struct
import sys
import threading

LISTEN, REAL, LOGP = sys.argv[1], sys.argv[2], sys.argv[3]
logf = open(LOGP, "w", buffering=1)


def log(line):
    print(line, file=logf, flush=True)


def read_string(buf, off):
    if off + 4 > len(buf):
        return None, off
    (n,) = struct.unpack_from("<I", buf, off)
    off += 4
    if n == 0:
        return None, off
    if off + n > len(buf):
        return None, off
    raw = bytes(buf[off:off + n])
    off += (n + 3) & ~3
    return raw.split(b"\0")[0].decode("utf-8", "replace"), off


class Parser:
    """One direction of the stream; `state` is shared across directions
    so the text-input object id learned client->server can decode the
    server->client events on the same object."""

    def __init__(self, direction, state):
        self.dir = direction
        self.buf = bytearray()
        self.state = state

    def feed(self, data):
        self.buf += data
        while True:
            if len(self.buf) < 8:
                return
            obj, word = struct.unpack_from("<II", self.buf, 0)
            # Wire header word 2: opcode in the low 16 bits, message
            # size (including the 8-byte header) in the high 16 bits.
            size = word >> 16
            op = word & 0xFFFF
            if size < 8 or len(self.buf) < size:
                return
            msg = bytes(self.buf[:size])
            del self.buf[:size]
            self.handle(obj, op, msg[8:])

    def handle(self, obj, op, payload):
        args = memoryview(payload)

        def u32(off):
            return struct.unpack_from("<I", args, off)[0] if off + 4 <= len(args) else None

        def i32(off):
            return struct.unpack_from("<i", args, off)[0] if off + 4 <= len(args) else None

        st = self.state
        if self.dir == "c2s":
            if obj == 1 and op == 1:  # wl_display.get_registry(new_id)
                st["reg"] = u32(0)
                return
            if obj == st.get("reg") and op == 0:  # wl_registry.bind
                name = u32(0)
                iface, off = read_string(args, 4)
                ver = u32(off)
                new_id = u32(off + 4)
                log("TI c2s bind name=%s iface=%r ver=%s new_id=%s"
                    % (name, iface, ver, new_id))
                if iface == "zwp_text_input_manager_v3":
                    st["mgr"] = new_id
                return
            if st.get("mgr") is not None and obj == st["mgr"] and op == 1:
                st["ti"] = u32(0)
                log("TI c2s get_text_input ti_obj=%s seat=%s" % (st["ti"], u32(4)))
                return
            if st.get("ti") is not None and obj == st["ti"]:
                names = {0: "destroy", 1: "enable", 2: "disable",
                         3: "set_surrounding_text", 4: "set_text_change_cause",
                         5: "set_content_type", 6: "set_cursor_rectangle",
                         7: "commit"}
                if op == 3:
                    text, off = read_string(args, 0)
                    log("TI c2s set_surrounding_text text=%r cursor=%s anchor=%s"
                        % (text, i32(off), i32(off + 4)))
                elif op == 4:
                    log("TI c2s set_text_change_cause cause=%s" % u32(0))
                elif op == 5:
                    log("TI c2s set_content_type hint=%s purpose=%s"
                        % (u32(0), u32(4)))
                elif op == 6:
                    log("TI c2s set_cursor_rectangle x=%s y=%s w=%s h=%s"
                        % (i32(0), i32(4), i32(8), i32(12)))
                else:
                    log("TI c2s %s" % names.get(op, "op%d" % op))
                return
        else:
            if st.get("ti") is not None and obj == st["ti"]:
                if op == 0:
                    log("TI s2c enter surface=%s" % u32(0))
                elif op == 1:
                    log("TI s2c leave surface=%s" % u32(0))
                elif op == 2:
                    text, off = read_string(args, 0)
                    log("TI s2c preedit_string text=%r cursor_begin=%s cursor_end=%s"
                        % (text, i32(off), i32(off + 4)))
                elif op == 3:
                    text, off = read_string(args, 0)
                    log("TI s2c commit_string text=%r" % text)
                elif op == 4:
                    log("TI s2c delete_surrounding_text before=%s after=%s"
                        % (u32(0), u32(4)))
                elif op == 5:
                    log("TI s2c done serial=%s" % u32(0))
                else:
                    log("TI s2c unknown op=%s" % op)
                return


def pump(src, dst, parser):
    ancsize = socket.CMSG_SPACE(64 * struct.calcsize("i"))
    try:
        while True:
            data, anc, flags, _addr = src.recvmsg(65536, ancsize)
            # recvmsg creates local copies of the descriptors. Transfer them
            # once, even when the socket accepts only part of the payload.
            fds = array.array("i")
            try:
                for level, kind, payload in anc:
                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                        fds.frombytes(payload)
                if flags & socket.MSG_CTRUNC:
                    raise OSError("truncated Wayland file descriptors")
                if not data:
                    break
                parser.feed(data)
                sent = dst.sendmsg([data], anc)
                if not sent:
                    raise BrokenPipeError("Wayland proxy disconnected")
                if sent < len(data):
                    dst.sendall(data[sent:])
            finally:
                for fd in fds:
                    os.close(fd)
    except (ConnectionResetError, BrokenPipeError, OSError) as e:
        log("PROXY pump end dir=%s: %s" % (parser.dir, e))
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass


def main():
    ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ls.bind(LISTEN)
    ls.listen(1)
    log("PROXY_READY")
    client, _addr = ls.accept()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.connect(REAL)
    log("PROXY_CONNECTED")
    state = {}
    t1 = threading.Thread(
        target=pump, args=(client, server, Parser("c2s", state)), daemon=True)
    t2 = threading.Thread(
        target=pump, args=(server, client, Parser("s2c", state)), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    log("PROXY_DONE")


if __name__ == "__main__":
    main()
