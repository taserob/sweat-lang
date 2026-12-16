#!/usr/bin/env python3
"""Differential tests for std.vecmath against float64 Python/numpy references.

Builds tests/fixtures/std_vecmath_check.swt for x86-64 and wasm32 (run with
node's WASI) and cross-compiles it for AArch64. Thousands of random cases and
hand-picked degenerate ones (zero vectors, singular matrices, gimbal lock,
antipodal slerp, parallel rays, up parallel to view direction) are piped
through the binary; every F32 result is compared with a reference computed
in float64 from the same F32 inputs.
"""
import argparse
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile

try:
    import numpy as np
except ImportError:  # pragma: no cover - numpy is optional
    np = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "std_vecmath_check.swt")
NODE = shutil.which("node")
QEMU = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
PASSED = 0
FAILED = 0


def check(ok, label, detail=""):
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  [PASS] {label}")
    else:
        FAILED += 1
        print(f"  [FAIL] {label}")
        if detail:
            print("    " + detail.strip().replace("\n", "\n    ")[:4000])


def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]


def enc(x):
    b = struct.unpack("<Q", struct.pack("<d", f32(x)))[0]
    return f"{b >> 32} {b & 0xffffffff}"


def dec(tok):
    return struct.unpack("<d", struct.pack("<Q", int(tok)))[0]


# ---------------------------------------------------------------- references

def dot(a, b):
    return sum(x * y for x, y in zip(a, b))


def norm(a):
    return math.sqrt(dot(a, a))


def cross(a, b):
    return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]


def sub(a, b):
    return [x - y for x, y in zip(a, b)]


def add(a, b):
    return [x + y for x, y in zip(a, b)]


def scale(a, s):
    return [x * s for x in a]


def normalize(a):
    n = norm(a)
    return [x / n for x in a]


def cols_to_rows(flat, n):
    """Column-major flat list -> row-major nested list."""
    return [[flat[c * n + r] for c in range(n)] for r in range(n)]


def rows_to_cols(m):
    n = len(m)
    return [m[r][c] for c in range(n) for r in range(n)]


def matmul(a, b):
    n = len(a)
    k = len(b[0])
    return [[sum(a[i][t] * b[t][j] for t in range(n)) for j in range(k)] for i in range(n)]


def matvec(a, v):
    return [sum(a[i][j] * v[j] for j in range(len(v))) for i in range(len(a))]


def det(m):
    if np is not None:
        return float(np.linalg.det(np.array(m, dtype=np.float64)))
    n = len(m)
    a = [row[:] for row in m]
    d = 1.0
    for i in range(n):
        p = max(range(i, n), key=lambda r: abs(a[r][i]))
        if a[p][i] == 0.0:
            return 0.0
        if p != i:
            a[i], a[p] = a[p], a[i]
            d = -d
        d *= a[i][i]
        for r in range(i + 1, n):
            f = a[r][i] / a[i][i]
            for c in range(i, n):
                a[r][c] -= f * a[i][c]
    return d


def inv(m):
    if np is not None:
        return np.linalg.inv(np.array(m, dtype=np.float64)).tolist()
    n = len(m)
    a = [row[:] + [1.0 if i == j else 0.0 for j in range(n)] for i, row in enumerate(m)]
    for i in range(n):
        p = max(range(i, n), key=lambda r: abs(a[r][i]))
        a[i], a[p] = a[p], a[i]
        pv = a[i][i]
        a[i] = [x / pv for x in a[i]]
        for r in range(n):
            if r != i:
                f = a[r][i]
                a[r] = [x - f * y for x, y in zip(a[r], a[i])]
    return [row[n:] for row in a]


def cond(m):
    if np is not None:
        return float(np.linalg.cond(np.array(m, dtype=np.float64)))
    mi = inv(m)
    return max(map(lambda r: sum(map(abs, r)), m)) * max(map(lambda r: sum(map(abs, r)), mi))


def qmul(a, b):
    ax, ay, az, aw = a
    bx, by, bz, bw = b
    return [aw * bx + ax * bw + ay * bz - az * by,
            aw * by - ax * bz + ay * bw + az * bx,
            aw * bz + ax * by - ay * bx + az * bw,
            aw * bw - ax * bx - ay * by - az * bz]


def qmat(q):
    x, y, z, w = normalize(q)
    return [[1 - 2 * (y * y + z * z), 2 * (x * y - w * z), 2 * (x * z + w * y)],
            [2 * (x * y + w * z), 1 - 2 * (x * x + z * z), 2 * (y * z - w * x)],
            [2 * (x * z - w * y), 2 * (y * z + w * x), 1 - 2 * (x * x + y * y)]]


def qaxis(axis, ang):
    n = normalize(axis)
    s = math.sin(ang / 2)
    return [n[0] * s, n[1] * s, n[2] * s, math.cos(ang / 2)]


def rx(t):
    c, s = math.cos(t), math.sin(t)
    return [[1, 0, 0], [0, c, -s], [0, s, c]]


def ry(t):
    c, s = math.cos(t), math.sin(t)
    return [[c, 0, s], [0, 1, 0], [-s, 0, c]]


def rz(t):
    c, s = math.cos(t), math.sin(t)
    return [[c, -s, 0], [s, c, 0], [0, 0, 1]]


def euler_mat(yaw, pitch, roll):
    return matmul(matmul(ry(yaw), rx(pitch)), rz(roll))


def mat4_from3(m, t=(0.0, 0.0, 0.0)):
    return [m[0] + [t[0]], m[1] + [t[1]], m[2] + [t[2]], [0.0, 0.0, 0.0, 1.0]]


def srgb_to_linear(c):
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def linear_to_srgb(c):
    return c * 12.92 if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055


def plane_dist(p, x):
    return dot(p[:3], x) + p[3]


def gribb(m, zo):
    r = m
    planes = [add(r[3], r[0]), sub(r[3], r[0]), add(r[3], r[1]), sub(r[3], r[1]),
              r[2][:] if zo else add(r[3], r[2]), sub(r[3], r[2])]
    out = []
    for p in planes:
        n = norm(p[:3])
        out.append([x / n for x in p])
    return out


# --------------------------------------------------------------- comparison

def close(got, want, atol, rtol=0.0):
    if len(got) != len(want):
        return False
    for g, w in zip(got, want):
        if math.isnan(w):
            if not math.isnan(g):
                return False
            continue
        if not abs(g - w) <= atol + rtol * abs(w):
            return False
    return True


def same_rot(got_q, want_q, tol):
    a = normalize(got_q)
    b = normalize(want_q)
    return abs(abs(dot(a, b)) - 1.0) <= tol and abs(norm(got_q) - 1.0) <= 1e-5


# ------------------------------------------------------------------- cases

class Cases:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.items = []

    def add(self, op, vals, verify, desc=None):
        vals = [f32(v) for v in vals]
        self.items.append((op, vals, verify, desc or op))

    def r(self, lo=-10.0, hi=10.0):
        return f32(self.rng.uniform(lo, hi))

    def v(self, n, lo=-10.0, hi=10.0):
        return [self.r(lo, hi) for _ in range(n)]

    def unit(self):
        while True:
            v = self.v(3, -1, 1)
            if 0.01 < norm(v) <= 1.0:
                return [f32(x) for x in normalize(v)]

    def quat(self):
        while True:
            q = self.v(4, -1, 1)
            if norm(q) > 0.05:
                return [f32(x) for x in normalize(q)]


def expect_none(out):
    return out is None


def gen(c, n):
    rng = c.rng

    # ---- vectors
    for _ in range(n):
        v2 = c.v(2)
        c.add("v2len", v2, lambda o, v2=v2: close(o, [norm(v2)], 0, 2e-7))
        c.add("v2norm", v2, lambda o, v2=v2: close(o, normalize(v2), 1e-7, 2e-7))
        v3 = c.v(3, -1e3, 1e3) if rng.random() < 0.5 else c.v(3, -1e-3, 1e-3)
        c.add("v3len", v3, lambda o, v3=v3: close(o, [norm(v3)], 0, 2e-7))
        c.add("v3norm", v3, lambda o, v3=v3: close(o, normalize(v3), 1e-7, 2e-7))
        c.add("v3safe", v3, lambda o, v3=v3: close(o, normalize(v3), 1e-7, 2e-7))
        v4 = c.v(4)
        c.add("v4norm", v4, lambda o, v4=v4: close(o, normalize(v4), 1e-7, 2e-7))
        a, b = c.v(3), c.v(3)
        s = c.r(-2, 2)
        mag = norm(a) * norm(b)
        c.add("v3cross", a + b, lambda o, a=a, b=b, mag=mag: close(o, cross(a, b), 4e-7 * mag))
        c.add("v3dot", a + b, lambda o, a=a, b=b, mag=mag: close(o, [dot(a, b)], 4e-7 * mag))
        want = add(a, b) + sub(a, b) + [x * y for x, y in zip(a, b)] + scale(a, s) + scale(a, -1) + add(a, scale(sub(b, a), s))
        c.add("v3ops", a + b + [s], lambda o, w=want: close(o, w, 1e-5, 2e-7))
        nn = c.unit()
        c.add("v3reflect", a + nn, lambda o, a=a, nn=nn: close(o, sub(a, scale(nn, 2 * dot(a, nn))), 1e-5))
    for z in ([0, 0], [1e-20, -1e-20]):
        c.add("v2norm", z, expect_none, "v2 try_normalize(zero) is none")
    for z in ([0, 0, 0], [1e-16, 0, 1e-16], [-0.0, 0, 0]):
        c.add("v3norm", z, expect_none, "v3 try_normalize(degenerate) is none")
        c.add("v3safe", z, lambda o: o == [0.0, 0.0, 0.0], "v3 normalize(degenerate) is zero")
    c.add("v4norm", [0, 0, 0, 0], expect_none, "v4 try_normalize(zero) is none")
    c.add("v3norm", [1e-15, 0, 0], lambda o: close(o, [1, 0, 0], 1e-7), "v3 normalize tiny but valid")
    c.add("v3norm", [3e38, 3e38, 3e38], lambda o: close(o, [1 / math.sqrt(3)] * 3, 1e-7), "v3 normalize near F32 max")
    c.add("v3len", [3e38, 3e38, 0], lambda o: o == [math.inf], "v3 length overflow rounds to inf")
    c.add("v3cross", [1, 2, 3, 2, 4, 6], lambda o: o == [0.0, 0.0, 0.0], "cross of parallel vectors is zero")

    # ---- matrices
    for _ in range(n):
        a3, b3 = c.v(9), c.v(9)
        A, B = cols_to_rows(a3, 3), cols_to_rows(b3, 3)
        bound = 10 * 10 * 3
        c.add("m3mul", a3 + b3, lambda o, A=A, B=B, bound=bound: close(o, rows_to_cols(matmul(A, B)), 1e-6 * bound))
        c.add("m3det", a3, lambda o, A=A: close(o, [det(A)], 1e-4, 1e-6))
        c.add("m3inv", a3, inv_check(A))
        a4, b4 = c.v(16), c.v(16)
        A4, B4 = cols_to_rows(a4, 4), cols_to_rows(b4, 4)
        c.add("m4mul", a4 + b4, lambda o, A=A4, B=B4: close(o, rows_to_cols(matmul(A, B)), 4e-4))
        v = c.v(4)
        c.add("m4vec", a4 + v, lambda o, A=A4, v=v: close(o, matvec(A, v), 4e-5))
        c.add("m4det", a4, lambda o, A=A4: close(o, [det(A)], 1e-1, 1e-6))
        c.add("m4inv", a4, inv_check(A4))
        c.add("m4t", a4, lambda o, A=A4: o == [f32(x) for x in rows_to_cols([list(r) for r in zip(*A)])])
        q = c.quat()
        t = c.v(3)
        rig = mat4_from3(qmat(q), t)
        rig_f = [f32(x) for x in rows_to_cols(rig)]
        c.add("m4rigidinv", rig_f, lambda o, M=cols_to_rows(rig_f, 4): close(o, rows_to_cols(inv(M)), 2e-5))
    # degenerate / singular matrices
    sing3 = [[1, 2, 3, 2, 4, 6, 0, 1, 0], [0] * 9, [1, 0, 0, 0, 1, 0, 1, 1, 0]]
    for m in sing3:
        c.add("m3inv", m, expect_none, "singular Mat3 inverse is none")
        c.add("m3det", m, lambda o, A=cols_to_rows([f32(x) for x in m], 3): close(o, [det(A)], 1e-12), "singular Mat3 det")
    sing4 = [[1, 2, 3, 4, 2, 4, 6, 8, 0, 1, 0, 0, 0, 0, 1, 0], [0] * 16,
             [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
             [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0]]
    for m in sing4:
        c.add("m4inv", m, expect_none, "singular Mat4 inverse is none")
    c.add("m4inv", [1e-8] + [0] * 4 + [1e-8] + [0] * 4 + [1e-8] + [0] * 4 + [1e-8],
          lambda o: close(o, [1e8, 0, 0, 0, 0, 1e8, 0, 0, 0, 0, 1e8, 0, 0, 0, 0, 1e8], 0, 1e-6),
          "uniformly tiny Mat4 is invertible (scale-relative epsilon)")
    c.add("m4inv", [1e-39] + [0] * 4 + [1e-39] + [0] * 4 + [1e-39] + [0] * 4 + [1e-39], expect_none,
          "Mat4 inverse overflowing F32 is none")
    c.add("m4inv", [math.inf] + [0] * 4 + [1] + [0] * 4 + [1] + [0] * 4 + [1], expect_none, "non-finite Mat4 inverse is none")

    # ---- quaternions
    for _ in range(n):
        axis = c.v(3, -1, 1)
        ang = c.r(-7, 7)
        if norm(axis) > 1e-3:
            c.add("qaxis", axis + [ang], lambda o, w=qaxis(axis, ang): close(o, w, 3e-6))
        q = c.v(4, -1, 1)
        if norm(q) > 0.05:
            def toaxis_ok(o, q=q):
                ax, ang = o[:3], o[3]
                if not (0 <= ang <= math.pi + 1e-6) or abs(norm(ax) - 1) > 1e-5:
                    return False
                return same_rot(qaxis(ax, ang), q, 2e-6)
            c.add("qtoaxis", q, toaxis_ok)
        y, p, r = c.r(-3.1, 3.1), c.r(-1.5, 1.5), c.r(-3.1, 3.1)
        c.add("qeuler", [y, p, r], lambda o, M=euler_mat(y, p, r): close(sum(qmat(o), []), sum(M, []), 3e-6))
        qn = c.quat()
        c.add("qtoeuler", qn, euler_check(qn))
        M = qmat(qn)
        m3 = [f32(x) for x in rows_to_cols(M)]
        c.add("qfrommat3", m3, lambda o, q=qn: same_rot(o, q, 2e-6))
        c.add("qtomat3", qn, lambda o, M=M: close(o, rows_to_cols(M), 3e-7))
        q2 = c.quat()
        c.add("qmul", qn + q2, lambda o, w=qmul(qn, q2): close(o, w, 3e-7))
        v = c.v(3)
        c.add("qrot", qn + v, lambda o, w=matvec(M, v): close(o, w, 2e-5))
        t = c.r(0, 1)
        c.add("qslerp", qn + q2 + [t], lambda o, w=slerp_ref(qn, q2, t): same_rot(o, w, 2e-6))
        c.add("qnlerp", qn + q2 + [t], lambda o, w=nlerp_ref(qn, q2, t): same_rot(o, w, 2e-6))
        u1, u2 = c.unit(), c.unit()
        c.add("qarc", u1 + u2, arc_check(u1, u2))
        qq = c.v(4, -2, 2)
        if norm(qq) > 0.1:
            n2 = dot(qq, qq)
            c.add("qinv", qq, lambda o, qq=qq, n2=n2: close(o, [-qq[0] / n2, -qq[1] / n2, -qq[2] / n2, qq[3] / n2], 1e-6, 1e-6))
    # quaternion degenerate inputs
    c.add("qaxis", [0, 0, 0, 1.0], lambda o: o == [0.0, 0.0, 0.0, 1.0], "from_axis_angle(zero axis) is identity")
    c.add("qtoaxis", [0, 0, 0, 1], lambda o: o == [1.0, 0.0, 0.0, 0.0], "identity to_axis_angle")
    c.add("qtoaxis", [0, 0, 0, -1], lambda o: o == [1.0, 0.0, 0.0, 0.0], "negated identity to_axis_angle")
    c.add("qtoaxis", [0, 1, 0, 0], lambda o: close(o, [0, 1, 0, math.pi], 1e-6), "180 degree to_axis_angle")
    c.add("qinv", [0, 0, 0, 0], lambda o: o == [0.0, 0.0, 0.0, 1.0], "inverse(zero quat) is identity")
    for y in (0.3, -2.0, 1.0):
        for p in (math.pi / 2, -math.pi / 2):
            for r in (0.0, 0.7, -1.2):
                M = euler_mat(y, p, r)
                c.add("qeuler", [y, p, r], lambda o, M=M: close(sum(qmat(o), []), sum(M, []), 3e-6), "gimbal-lock from_euler")
                qg = qeuler_ref(y, p, r)
                c.add("qtoeuler", qg, euler_check(qg, gimbal=True), "gimbal-lock to_euler")
    for qa in ([0, 0, 0, 1], [0.5, 0.5, 0.5, 0.5], [0, 0.6, 0, 0.8]):
        qb = [-x for x in qa]
        for t in (0.0, 0.25, 0.5, 1.0):
            c.add("qslerp", qa + qb + [t], lambda o, qa=qa: same_rot(o, qa, 1e-6), "antipodal slerp stays on the rotation")
            c.add("qslerp", qa + qa + [t], lambda o, qa=qa: same_rot(o, qa, 1e-6), "slerp of identical quaternions")
            c.add("qnlerp", qa + qb + [t], lambda o, qa=qa: same_rot(o, qa, 1e-6), "antipodal nlerp stays on the rotation")
    c.add("qslerp", [0, 0, 0, 1, 1, 0, 0, 0, 0.5], lambda o: same_rot(o, qaxis([1, 0, 0], math.pi / 2), 1e-6), "slerp 0 -> 180 degrees")
    for a in ([1, 0, 0], [0, 1, 0], [0, 0, 1], normalize([1, 2, 3])):
        b = [-x for x in a]
        c.add("qarc", [f32(x) for x in a] + [f32(x) for x in b], arc_check([f32(x) for x in a], [f32(x) for x in b]), "antiparallel rotation_arc")
        c.add("qarc", [f32(x) for x in a] * 2, lambda o: same_rot(o, [0, 0, 0, 1], 1e-7), "rotation_arc(a, a) is identity")
    for gm in ([[0, 0, 1], [0, 1, 0], [-1, 0, 0]], [[-1, 0, 0], [0, -1, 0], [0, 0, 1]],
               [[1, 0, 0], [0, -1, 0], [0, 0, -1]], [[-1, 0, 0], [0, 1, 0], [0, 0, -1]]):
        m3 = rows_to_cols(gm)
        c.add("qtomat3", qfrom_rows(gm), lambda o, m3=m3: close(o, m3, 1e-6), "to_mat3 of 90/180 degree rotations")
        c.add("qfrommat3", m3, lambda o, gm=gm: close(sum(qmat(o), []), sum(gm, []), 1e-6), "Shepperd branches for 180 degree rotations")

    # ---- transforms and projections
    for _ in range(n // 4):
        t = c.r(-7, 7)
        want = [rows_to_cols(mat4_from3(f(t))) for f in (rx, ry, rz)]
        c.add("rotx", [t], lambda o, w=sum(want, []): close(o, w, 2e-6))
        tr, q, s = c.v(3), c.quat(), c.v(3, -3, 3)
        T = mat4_from3([[1, 0, 0], [0, 1, 0], [0, 0, 1]], tr)
        R = mat4_from3(qmat(q))
        S = [[s[0], 0, 0, 0], [0, s[1], 0, 0], [0, 0, s[2], 0], [0, 0, 0, 1]]
        c.add("trs", tr + q + s, lambda o, w=rows_to_cols(matmul(matmul(T, R), S)): close(o, w, 4e-6, 1e-6))
        e, tg, up = c.v(3), c.v(3), c.unit()
        if norm(sub(tg, e)) > 0.1 and norm(cross(normalize(sub(tg, e)), up)) > 0.05:
            c.add("lookat", e + tg + up, lambda o, w=lookat_ref(e, tg, up): close(o, w, 2e-5, 2e-6))
        fov, asp = c.r(0.2, 2.5), c.r(0.5, 3)
        near = c.r(0.01, 1)
        far = f32(near + c.r(1, 1000))
        c.add("persp", [fov, asp, near, far], persp_check(fov, asp, near, far))
        lo = c.v(3, -10, -1)
        hi = c.v(3, 1, 10)
        c.add("ortho", [lo[0], hi[0], lo[1], hi[1], lo[2] + 11, hi[2] + 11], ortho_check(lo[0], hi[0], lo[1], hi[1], lo[2] + 11, hi[2] + 11))
        m4 = c.v(16, -3, 3)
        M = cols_to_rows(m4, 4)
        p = c.v(3)
        hp = matvec(M, p + [1.0])
        hv = matvec(M, p + [0.0])
        if abs(hp[3]) > 0.05:
            c.add("xform", m4 + p, lambda o, hp=hp, hv=hv: close(o, hp[:3] + hv[:3] + [x / hp[3] for x in hp[:3]], 1e-4, 1e-4))
    for up in ([0, 1, 0], [0, -1, 0], [0, 2, 0]):
        c.add("lookat", [0, 0, 0, 0, 5, 0] + up, lookat_degenerate, "look_at with up parallel to view direction")
    c.add("lookat", [1, 2, 3, 1, 2, 3, 0, 1, 0], lookat_degenerate, "look_at with eye == target")

    # ---- intersections
    for _ in range(n):
        o, d = c.v(3), c.v(3, -1, 1)
        nn = c.unit()
        pd = c.r(-5, 5)
        c.add("rayplane", o + d + nn + [pd], ray_plane_check(o, d, nn, pd))
        ctr, rad = c.v(3, -5, 5), c.r(0.1, 4)
        c.add("raysphere", o + d + ctr + [rad], ray_sphere_check(o, d, ctr, rad))
        lo = c.v(3, -5, 0)
        hi = [f32(x + c.r(0.1, 6)) for x in lo]
        c.add("rayaabb", o + d + lo + hi, ray_aabb_check(o, d, lo, hi))
        p0, p1, p2 = c.v(3, -5, 5), c.v(3, -5, 5), c.v(3, -5, 5)
        c.add("raytri", o + d + p0 + p1 + p2, ray_tri_check(o, d, p0, p1, p2))
    c.add("rayplane", [0, 1, 0, 1, 0, 0, 0, 1, 0, 0], expect_none, "ray parallel to plane is none")
    c.add("rayplane", [0, 1, 0, 0, 1, 0, 0, 1, 0, 0], expect_none, "plane behind ray is none")
    c.add("rayplane", [0, 0, 0, 0, 1, 0, 0, 1, 0, 0], lambda o: o == [0.0], "ray origin on plane gives t=0")
    c.add("raysphere", [0, 0, 0, 1, 0, 0, 0, 0, 0, 1], lambda o: o == [0.0], "ray origin inside sphere gives t=0")
    c.add("raysphere", [0, 0, -5, 0, 0, 1, 0, 1, 0, 1], lambda o: close(o, [5], 1e-6), "tangent ray hits sphere")
    c.add("raysphere", [0, 0, -5, 0, 0, 0, 0, 0, 0, 1], expect_none, "zero-direction ray misses sphere")
    c.add("rayaabb", [0, 0, -5, 0, 0, 1, -1, -1, -1, 1, 1, 1], lambda o: close(o, [4], 1e-6), "axis-parallel ray hits box")
    c.add("rayaabb", [2, 0, -5, 0, 0, 1, -1, -1, -1, 1, 1, 1], expect_none, "axis-parallel ray outside slab misses")
    c.add("rayaabb", [0, 0, 0, 0, 0, 1, -1, -1, -1, 1, 1, 1], lambda o: o == [0.0], "ray inside box gives t=0")
    c.add("rayaabb", [0, 0, 5, 0, 0, 1, -1, -1, -1, 1, 1, 1], expect_none, "box behind ray is none")
    c.add("raytri", [0.2, 0.2, -1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0], lambda o: close(o, [1], 1e-6), "ray hits triangle front")
    c.add("raytri", [0.2, 0.2, 1, 0, 0, -1, 0, 0, 0, 1, 0, 0, 0, 1, 0], lambda o: close(o, [1], 1e-6), "ray hits triangle back face")
    c.add("raytri", [0.2, 0.2, -1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0], expect_none, "ray parallel to triangle is none")
    c.add("raytri", [0, 0, -1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 2, 0, 0], expect_none, "degenerate triangle is none")

    # ---- frustum
    for _ in range(n // 4):
        fov, asp = c.r(0.4, 2.0), c.r(0.5, 2.5)
        near = c.r(0.05, 1)
        far = f32(near + c.r(5, 100))
        e, tg = c.v(3), c.v(3)
        if norm(sub(tg, e)) < 0.5:
            continue
        up = [0.0, 1.0, 0.0]
        if norm(cross(normalize(sub(tg, e)), up)) < 0.05:
            continue
        for zo in (0, 1):
            P = persp_ref(fov, asp, near, far, zo)
            V = cols_to_rows(lookat_ref(e, tg, up), 4)
            vp = [f32(x) for x in rows_to_cols(matmul(P, V))]
            VP = cols_to_rows(vp, 4)
            planes = gribb(VP, zo)
            c.add("frustum", vp + [zo], lambda o, w=sum(planes, []): close(o, w, 2e-4, 2e-5))
            for _ in range(4):
                pt = c.v(3, -30, 30)
                r = c.r(0, 5)
                lo = c.v(3, -30, 30)
                hi = [f32(x + c.r(0, 10)) for x in lo]
                c.add("cull", vp + [zo] + pt + [r] + lo + hi, cull_check(planes, pt, r, lo, hi))
    P = persp_ref(1.0, 1.0, 0.1, 100.0, 0)
    vp = [f32(x) for x in rows_to_cols(P)]
    c.add("cull", vp + [0, 0, 0, -1, 0.5, -1, -1, -3, 1, 1, -2], lambda o: o == [1.0, 1.0, 1.0, 1.0], "view-space object in front is visible")
    c.add("cull", vp + [0, 0, 0, 5, 0.5, -1, -1, 3, 1, 1, 4], lambda o: o == [0.0, 0.0, 0.0, 0.0], "object behind camera is culled")

    # An identity transform gives exact plane distances. Test each plane in
    # isolation so a missing early-out cannot hide behind the other five.
    identity = [int(i % 5 == 0) for i in range(16)]
    for zo in (0, 1):
        for axis in range(3):
            for sign in (-1, 1):
                edge = 0 if zo and axis == 2 and sign < 0 else sign
                for delta, expected in [
                    (-0.25, [1, 1, 1, 1]),  # box wholly inside, touching
                    (0, [1, 1, 1, 0]),       # center on plane
                    (0.25, [0, 1, 1, 0]),    # sphere and box tangent
                    (0.5, [0, 0, 0, 0]),     # fully rejected
                ]:
                    point = [0, 0, 0.5]
                    point[axis] = edge + sign * delta
                    lo = [x - 0.25 for x in point]
                    hi = [x + 0.25 for x in point]
                    c.add("cull", identity + [zo] + point + [0.25] + lo + hi,
                          lambda o, expected=expected: o == expected,
                          f"depth mode {zo}, axis {axis}, sign {sign}, offset {delta}")

    # ---- boxes, spheres
    for _ in range(n):
        lo = c.v(3, -5, 5)
        hi = [f32(x + c.r(0, 4)) for x in lo]
        m4 = c.v(16, -2, 2)
        M = cols_to_rows(m4, 4)
        corners = [matvec(M, [x, y, z, 1.0])[:3] for x in (lo[0], hi[0]) for y in (lo[1], hi[1]) for z in (lo[2], hi[2])]
        want = [min(p[i] for p in corners) for i in range(3)] + [max(p[i] for p in corners) for i in range(3)]
        c.add("aabbxf", lo + hi + m4, lambda o, w=want: close(o, w, 2e-5, 2e-6))
        c0, r0, c1, r1 = c.v(3), c.r(0, 4), c.v(3), c.r(0, 4)
        lo2 = c.v(3, -5, 5)
        hi2 = [f32(x + c.r(0, 4)) for x in lo2]
        c.add("shapes", c0 + [r0] + c1 + [r1] + lo + hi + lo2 + hi2, shapes_check(c0, r0, c1, r1, lo, hi, lo2, hi2))
    c.add("shapes", [0, 0, 0, 1, 2, 0, 0, 1, -1, -1, -1, 1, 1, 1, 1, -1, -1, 2, 1, 1], lambda o: o == [1.0, 1.0, 1.0, 1.0], "touching spheres and boxes intersect")

    # ---- color
    for i in range(n // 2):
        x = c.r(0, 1)
        c.add("srgb", [x], lambda o, x=x: close(o, [srgb_to_linear(x), linear_to_srgb(x)], 1e-7, 2e-6))
        col = c.v(4, -0.2, 1.2)
        c.add("rgba8", col, rgba_check(col))
    for x in (0.0, 1.0, 0.04045, 0.0031308, 0.5):
        c.add("srgb", [x], lambda o, x=x: close(o, [srgb_to_linear(f32(x)), linear_to_srgb(f32(x))], 1e-7, 2e-6), "sRGB boundary values")
    for v in range(256):
        lin = f32(srgb_to_linear(v / 255))
        c.add("rgba8", [lin, lin, lin, v / 255], lambda o, v=v: (int(o[0]) << 16 | int(o[1])) == (v << 24 | v << 16 | v << 8 | v), "sRGB 8-bit round trip")


def inv_check(A):
    n = len(A)
    cols = [norm([A[r][j] for r in range(n)]) for j in range(n)]
    bound = math.prod(cols)
    d = det(A)
    ratio = abs(d) / bound if bound > 0 else 0.0

    def ok(o):
        if ratio < 2e-7 and ratio > 0.5e-7:
            return True  # too close to the documented threshold to call
        if ratio <= 1e-7:
            return o is None
        if o is None:
            return False
        ref = inv(A)
        k = cond(A)
        mx = max(abs(x) for row in ref for x in row)
        return close(o, rows_to_cols(ref), 4e-7 * k * mx)
    return ok


def qeuler_ref(y, p, r):
    qy = [0, math.sin(y / 2), 0, math.cos(y / 2)]
    qx = [math.sin(p / 2), 0, 0, math.cos(p / 2)]
    qz = [0, 0, math.sin(r / 2), math.cos(r / 2)]
    return [f32(x) for x in qmul(qmul(qy, qx), qz)]


def qfrom_rows(m):
    if np is None:
        raise RuntimeError("numpy required")
    w, v = np.linalg.eigh(np.array([
        [m[0][0] - m[1][1] - m[2][2], m[1][0] + m[0][1], m[2][0] + m[0][2], m[2][1] - m[1][2]],
        [m[1][0] + m[0][1], m[1][1] - m[0][0] - m[2][2], m[2][1] + m[1][2], m[0][2] - m[2][0]],
        [m[2][0] + m[0][2], m[2][1] + m[1][2], m[2][2] - m[0][0] - m[1][1], m[1][0] - m[0][1]],
        [m[2][1] - m[1][2], m[0][2] - m[2][0], m[1][0] - m[0][1], m[0][0] + m[1][1] + m[2][2]]]) / 3.0)
    return [float(x) for x in v[:, int(np.argmax(w))]]


def euler_check(q, gimbal=False):
    M = qmat(q)

    def ok(o):
        y, p, r = o
        if not (-math.pi / 2 - 1e-6 <= p <= math.pi / 2 + 1e-6):
            return False
        if gimbal and r != 0.0:
            return False
        # Near gimbal lock the decomposition is ill-conditioned; compare the
        # rotation it reconstructs rather than the angles themselves.
        tol = 2e-3 if abs(abs(M[1][2]) - 1) < 1e-6 else 2e-5
        return close(sum(euler_mat(y, p, r), []), sum(M, []), tol)
    return ok


def slerp_ref(a, b, t):
    d = dot(a, b)
    if d < 0:
        b = [-x for x in b]
        d = -d
    d = min(d, 1.0)
    th = math.acos(d)
    if th < 1e-9:
        return a
    return add(scale(a, math.sin((1 - t) * th) / math.sin(th)), scale(b, math.sin(t * th) / math.sin(th)))


def nlerp_ref(a, b, t):
    if dot(a, b) < 0:
        b = [-x for x in b]
    return normalize(add(a, scale(sub(b, a), t)))


def arc_check(u1, u2):
    def ok(o):
        if abs(norm(o) - 1) > 1e-5:
            return False
        return close(matvec(qmat(o), u1), u2, 3e-4)
    return ok


def lookat_ref(e, t, up):
    f = normalize(sub(t, e))
    s = normalize(cross(f, up))
    u = cross(s, f)
    m = [s + [-dot(s, e)], u + [-dot(u, e)], [-x for x in f] + [dot(f, e)], [0, 0, 0, 1]]
    return rows_to_cols(m)


def lookat_degenerate(o):
    M = cols_to_rows(o, 4)
    R = [row[:3] for row in M[:3]]
    RtR = matmul([list(r) for r in zip(*R)], R)
    ident = sum([[1.0 if i == j else 0.0 for j in range(3)] for i in range(3)], [])
    return all(math.isfinite(x) for x in o) and close(sum(RtR, []), ident, 1e-6) and abs(det(R) - 1) < 1e-6


def persp_ref(fov, asp, n, f, zo):
    k = 1 / math.tan(fov / 2)
    if zo:
        return [[k / asp, 0, 0, 0], [0, k, 0, 0], [0, 0, f / (n - f), n * f / (n - f)], [0, 0, -1, 0]]
    return [[k / asp, 0, 0, 0], [0, k, 0, 0], [0, 0, (f + n) / (n - f), 2 * f * n / (n - f)], [0, 0, -1, 0]]


def persp_check(fov, asp, n, f):
    gl, zo = persp_ref(fov, asp, n, f, 0), persp_ref(fov, asp, n, f, 1)

    def ok(o):
        if not close(o, rows_to_cols(gl) + rows_to_cols(zo), 1e-6, 2e-6):
            return False
        G, Z = cols_to_rows(o[:16], 4), cols_to_rows(o[16:], 4)
        ndc = lambda M, z: (lambda h: h[2] / h[3])(matvec(M, [0, 0, -z, 1]))
        return (abs(ndc(G, n) + 1) < 1e-4 and abs(ndc(G, f) - 1) < 1e-3
                and abs(ndc(Z, n)) < 1e-4 and abs(ndc(Z, f) - 1) < 1e-3)
    return ok


def ortho_check(l, r, b, t, n, f):
    gl = [[2 / (r - l), 0, 0, -(r + l) / (r - l)], [0, 2 / (t - b), 0, -(t + b) / (t - b)],
          [0, 0, -2 / (f - n), -(f + n) / (f - n)], [0, 0, 0, 1]]
    zo = [[2 / (r - l), 0, 0, -(r + l) / (r - l)], [0, 2 / (t - b), 0, -(t + b) / (t - b)],
          [0, 0, -1 / (f - n), -n / (f - n)], [0, 0, 0, 1]]
    return lambda o: close(o, rows_to_cols(gl) + rows_to_cols(zo), 1e-6, 2e-6)


def ray_plane_check(o, d, n, pd):
    den = dot(n, d)
    num = -(dot(n, o) + pd)

    def ok(out):
        if abs(den) < 1e-6:
            return True
        t = num / den
        if abs(t) < 1e-4:
            return True
        if t < 0:
            return out is None
        return out is not None and close(out, [t], 1e-4, 1e-4)
    return ok


def ray_sphere_check(o, d, ctr, rad):
    oc = sub(o, ctr)
    a, b, cc = dot(d, d), dot(oc, d), dot(oc, oc) - rad * rad

    def ok(out):
        if abs(cc) < 1e-3:
            return True
        if cc < 0:
            return out == [0.0]
        disc = b * b - a * cc
        if abs(disc) < 1e-3 * max(1.0, b * b) or a < 1e-12:
            return True
        if b >= 0 or disc < 0:
            return out is None
        t = (-b - math.sqrt(disc)) / a
        return out is not None and close(out, [t], 1e-4, 1e-4)
    return ok


def ray_aabb_check(o, d, lo, hi):
    tmin, tmax, margin = 0.0, math.inf, math.inf
    for i in range(3):
        if d[i] == 0:
            if o[i] < lo[i] or o[i] > hi[i]:
                return expect_none
            continue
        t0, t1 = sorted(((lo[i] - o[i]) / d[i], (hi[i] - o[i]) / d[i]))
        tmin, tmax = max(tmin, t0), min(tmax, t1)
    gap = tmax - tmin

    def ok(out):
        if abs(gap) < 1e-4:
            return True
        if gap < 0:
            return out is None
        return out is not None and close(out, [tmin], 1e-4, 1e-4)
    return ok


def ray_tri_check(o, d, a, b, c):
    e1, e2 = sub(b, a), sub(c, a)
    p = cross(d, e2)
    dt = dot(e1, p)

    def ok(out):
        if abs(dt) < 1e-3:
            return True
        s = sub(o, a)
        u = dot(s, p) / dt
        q = cross(s, e1)
        v = dot(d, q) / dt
        t = dot(e2, q) / dt
        if min(abs(u), abs(u - 1), abs(v), abs(u + v - 1), abs(t)) < 1e-4:
            return True
        hit = u >= 0 and v >= 0 and u + v <= 1 and t >= 0
        if not hit:
            return out is None
        return out is not None and close(out, [t], 1e-4, 1e-4)
    return ok


def cull_check(planes, pt, r, lo, hi):
    dists = [plane_dist(p, pt) for p in planes]

    def pv(p, pos):
        return [(hi if (p[i] >= 0) == pos else lo)[i] for i in range(3)]

    inter = [plane_dist(p, pv(p, True)) for p in planes]
    cont = [plane_dist(p, pv(p, False)) for p in planes]
    eps = 1e-3

    def decide(vals, thr):
        if any(abs(v - thr) < eps for v in vals):
            return None
        return 1.0 if all(v >= thr for v in vals) else 0.0

    want = [decide(dists, 0), decide([d + r for d in dists], 0), decide(inter, 0), decide(cont, 0)]

    def ok(o):
        return o is not None and all(w is None or g == w for g, w in zip(o, want))
    return ok


def shapes_check(c0, r0, c1, r1, lo, hi, lo2, hi2):
    def decide(v, eps=1e-4):
        return None if abs(v) < eps else (1.0 if v >= 0 else 0.0)

    d01 = norm(sub(c0, c1))
    q = [min(max(c0[i], lo[i]), hi[i]) for i in range(3)]
    want = [decide(r0 + r1 - d01),
            decide(r0 - norm(sub(q, c0))),
            decide(min(min(hi[i], hi2[i]) - max(lo[i], lo2[i]) for i in range(3))),
            decide(min(min(c0[i] - lo[i], hi[i] - c0[i]) for i in range(3)))]
    return lambda o: all(w is None or g == w for g, w in zip(o, want))


def rgba_check(col):
    def u8(x):
        return int(math.floor(min(max(x, 0.0), 1.0) * 255 + 0.5))

    def ok(o):
        px = int(o[0]) << 16 | int(o[1])
        exp = [u8(linear_to_srgb(min(max(x, 0.0), 1.0)) if i < 3 else x) for i, x in enumerate(col)]
        got = [(px >> s) & 255 for s in (24, 16, 8, 0)]
        if any(abs(g - e) > 1 for g, e in zip(got, exp)):
            return False
        back = [f32(srgb_to_linear(v / 255)) for v in got[:3]] + [f32(got[3] / 255)]
        return close(o[2:], back, 1e-7, 2e-6)
    return ok


# ------------------------------------------------------------------ running

def run_native(binary, data):
    return subprocess.run([binary], input=data, capture_output=True, text=True, timeout=600)


def run_wasm(path, data):
    script = """
const {WASI} = require('node:wasi');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const wasi = new WASI({version: 'preview1', returnOnExit: true});
process.exitCode = wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
"""
    return subprocess.run([NODE, "--no-warnings", "-e", script, path], input=data,
                          capture_output=True, text=True, timeout=600)


def verify(label, cases, result):
    if result.returncode != 0:
        check(False, f"{label}: harness exits 0", result.stderr[-2000:])
        return
    lines = result.stdout.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) != len(cases.items):
        check(False, f"{label}: one output line per case", f"{len(lines)} != {len(cases.items)}\n{result.stderr[-2000:]}")
        return
    groups = {}
    for (op, vals, verify_fn, desc), line in zip(cases.items, lines):
        out = None if line == "none" else [dec(t) for t in line.split(" ")]
        try:
            ok = verify_fn(out)
        except Exception as exc:  # noqa: BLE001 - report as a failure
            ok = False
            line = f"{line} ({exc!r})"
        g = groups.setdefault(desc, [0, 0, None])
        g[0] += 1
        if not ok:
            g[1] += 1
            if g[2] is None:
                g[2] = f"{op} {vals} -> {line}"
    total = sum(g[0] for g in groups.values())
    bad = {k: g for k, g in groups.items() if g[1]}
    detail = "\n".join(f"{k}: {g[1]}/{g[0]} failed, e.g. {g[2]}" for k, g in bad.items())
    check(not bad, f"{label}: {total} cases across {len(groups)} groups match float64 references", detail)


def build(compiler, out, extra):
    return subprocess.run([compiler, "build", FIXTURE, "--no-cache", "-o", out, "--human"] + extra,
                          capture_output=True, text=True, timeout=600)


def float_literal_regression(compiler, td):
    src = """use std.io (println)
fn pick(x: F64) -> F64 {
  let p = if x > 0.0 { 1.5 } else { -2.5 }
  let q = if x > 0.0 { 0.0 - 0.5 } else { 0.25 }
  let n = -p
  p + q + n + p
}
fn main() io -> Unit {
  println("{pick(1.0)} {pick(-1.0)}")
}
"""
    path = os.path.join(td, "float_lit.swt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    want = "1.000000 -2.250000"
    native = os.path.join(td, "float_lit")
    r = subprocess.run([compiler, "build", path, "--no-cache", "-o", native, "--human"],
                       capture_output=True, text=True, timeout=120)
    if r.returncode == 0:
        r = subprocess.run([native], capture_output=True, text=True, timeout=60)
    check(r.returncode == 0 and r.stdout.strip() == want,
          "x86-64 untyped float-literal if-expressions and negation are F64", r.stderr + r.stdout)
    if QEMU:
        arm = os.path.join(td, "float_lit_arm")
        for mode in ("--no-opt", "--release"):
            r = subprocess.run([compiler, "build", path, "--target", "aarch64-linux", mode,
                                "--no-cache", "-o", arm, "--human"],
                               capture_output=True, text=True, timeout=120)
            if r.returncode == 0:
                r = subprocess.run([QEMU, arm], capture_output=True, text=True, timeout=60)
            check(r.returncode == 0 and r.stdout.strip() == want,
                  f"AArch64 {mode} untyped float-literal negation is F64", r.stderr + r.stdout)
    if not NODE:
        return
    wasm = os.path.join(td, "float_lit.wasm")
    r = subprocess.run([compiler, "build", path, "--target", "wasm32", "--no-cache", "-o", wasm, "--human"],
                       capture_output=True, text=True, timeout=120)
    if r.returncode == 0:
        r = run_wasm(wasm, "")
    check(r.returncode == 0 and r.stdout.strip() == want,
          "wasm32 untyped float-literal if-expressions and negation are F64", r.stderr + r.stdout)


def batch_regression(compiler, td):
    source = os.path.join(ROOT, "tests", "fixtures", "frustum_batch.swt")
    modes = [("release", ["--release"]), ("no-opt", ["--no-opt"]),
             ("no-simd", ["--release", "--no-simd"]), ("hardened", ["--release", "--hardened"])]
    if QEMU:
        modes.append(("arm", ["--release", "--target", "aarch64-linux"]))
    if NODE:
        modes.append(("wasm", ["--release", "--target", "wasm32"]))
    for label, flags in modes:
        path = os.path.join(td, "batch-" + label)
        r = subprocess.run([compiler, "build", source, "--no-cache", "--forbid-unsafe", "--human",
                            "-o", path, *flags], capture_output=True, text=True, timeout=120)
        if r.returncode == 0:
            if label == "wasm":
                r = run_wasm(path, "")
            else:
                r = subprocess.run(([QEMU] if label == "arm" else []) + [path],
                                   capture_output=True, text=True, timeout=60)
        check(r.returncode == 0 and r.stdout.strip() == "batch ok",
              f"{label} sphere batch matches scalar, empty, tail and plane masks", r.stderr + r.stdout)
        if label in ("release", "no-simd", "no-opt") and r.returncode == 0 and shutil.which("objdump"):
            asm = subprocess.check_output(["objdump", "-d", path], text=True)
            check(("vmovmskps" in asm) == (label == "release") and ("korw" in asm) == (label == "release"),
                  f"{label} sphere SIMD selection")
        qemu_x86 = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
        if label == "release" and r.returncode == 0 and qemu_x86:
            r = subprocess.run([qemu_x86, "-cpu", "Nehalem", path],
                               capture_output=True, text=True, timeout=60)
            check(r.returncode == 0 and r.stdout.strip() == "batch ok",
                  "pre-AVX CPU runs the scalar fallback from a release binary", r.stderr + r.stdout)
            for features in ("max,-avx512f", "max,-popcnt"):
                r = subprocess.run([qemu_x86, "-cpu", features, path],
                                   capture_output=True, text=True, timeout=60)
                check(r.returncode == 0 and r.stdout.strip() == "batch ok",
                      f"runtime sphere dispatch with {features}", r.stderr + r.stdout)


def spin_cube_example(compiler, td):
    exe = os.path.join(td, "spin-cube")
    png = os.path.join(td, "spin-cube.png")
    r = subprocess.run([compiler, "build", os.path.join(ROOT, "examples", "spin-cube"), "--no-cache", "-o", exe, "--human"],
                       capture_output=True, text=True, timeout=300)
    if r.returncode == 0:
        r = subprocess.run([exe, png], capture_output=True, text=True, timeout=60)
    ok = (r.returncode == 0 and "corner 0: (50, 100)" in r.stdout
          and "frustum: cube true, behind camera false, far sphere false" in r.stdout
          and os.path.exists(png) and open(png, "rb").read(8) == b"\x89PNG\r\n\x1a\n")
    check(ok, "examples/spin-cube renders a PNG and culls correctly", r.stderr + r.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2")))
    ap.add_argument("--cases", type=int, default=400, help="random cases per operation group")
    ap.add_argument("--seed", type=int, default=20240611)
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}", file=sys.stderr)
        return 1
    if np is None:
        print("  [INFO] numpy not available; using pure-Python float64 references")

    cases = Cases(args.seed)
    gen(cases, args.cases)
    data = "".join(op + "".join(" " + enc(v) for v in vals) + "\n" for op, vals, _, _ in cases.items)
    print(f"std.vecmath differential test: {len(cases.items)} cases")

    with tempfile.TemporaryDirectory(prefix="vecmath-", dir=os.path.join(ROOT, "build")) as td:
        native = os.path.join(td, "check")
        r = build(compiler, native, [])
        check(r.returncode == 0, "x86-64 harness builds", r.stderr + r.stdout)
        if r.returncode == 0:
            verify("x86-64", cases, run_native(native, data))
        rf = build(compiler, native + "-fast", ["--release", "--fast-math"])
        check(rf.returncode == 0, "x86-64 --release --fast-math harness builds", rf.stderr + rf.stdout)
        if rf.returncode == 0:
            verify("x86-64 --release --fast-math", cases, run_native(native + "-fast", data))
        arm = os.path.join(td, "check-arm")
        r = build(compiler, arm, ["--target", "aarch64-linux"])
        ok = r.returncode == 0 and open(arm, "rb").read(20)[18] == 0xB7
        check(ok, "AArch64 harness cross-compiles", r.stderr + r.stdout)
        if ok and QEMU:
            verify("aarch64 (qemu)", cases, subprocess.run([QEMU, arm], input=data, capture_output=True, text=True, timeout=1200))
        if NODE:
            wasm = os.path.join(td, "check.wasm")
            r = build(compiler, wasm, ["--target", "wasm32"])
            check(r.returncode == 0, "wasm32 harness builds", r.stderr + r.stdout)
            if r.returncode == 0:
                verify("wasm32 (node WASI)", cases, run_wasm(wasm, data))
        else:
            print("  [SKIP] node not found; wasm32 run skipped")
        float_literal_regression(compiler, td)
        batch_regression(compiler, td)
        spin_cube_example(compiler, td)

    print(f"\n{PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
