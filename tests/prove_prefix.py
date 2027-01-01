"""Z3 laws for the x86-64 SSE2 two-receiver byte-prefix preheader
(codegen.swt `emit_byte_prefix_match`, plan from opt.swt
`opt_byte_prefix_match`).

Shape: `while base1+k < lim1 && base2+k < lim2 && r1[base1+k] == r2[base2+k]`
(Int or USize). The emitter checks both position adds, then the two limit
tests in source order (a failed limit exits directly, before any later
materialisation), then unsigned length guards, then byte 0; a remaining
span >= 16 enters a pcmpeqb chunk loop, every other outcome diverts to
the scalar loop head. Opt rebinds plan.receiver/receiver2 to follow the
limit order, so crossed equality reads pair each position with the
receiver its base actually reads.

Ties to the real compiler, so the laws cannot drift into a vacuous
reimplementation:
- source guards assert the emitter/opt guard *order* (normalised
  snippets in increasing position) plus the overflow-diverts materialiser
  and the DWARF/inline gate (`x64_plain_body`);
- emitted probes (`asm --fn`) assert the pass fires for straight,
  crossed and USize forms, declines the unpairable crossed form and in
  DWARF builds, and that in f_straight both limit `jle`s target the done
  epilogue (not the scalar head the `jo`s target) before byte 0 / chunk;
- runtime cases pin first-trap order (lim1 false exits cleanly although
  lim2 `m+d` would overflow; lim1 true traps overflow) and crossed
  pairing with unequal lengths.

Assumptions (each law states its hypotheses; the emitter establishes
them before the chunk loop or diverts to scalar):
- signed: idx >= 0 (or the fresh-zero subcase idx == 0, which skips the
  sign test and adds -- both exact for +0, base sign still checked);
  bases >= 0 after sign guards; pos = base+idx exact (checked add);
  receiver lengths in [0, I64MAX] (real allocations; length guards are
  unsigned compares on header words).
- unsigned: all values U64; position/limit adds exact (carry diverts).
- lim_is_len bypass only when the limit is that receiver's own length
  word (`direct_binding(...) == plan.receiver`); pos < lim then *is*
  pos < len.
- remaining span R = min(lim_i-pos_i, len_i-pos_i) over the non-bypassed
  bounds; subs exact because pos < lim and pos < len already passed.
- scalar `&&` is left-to-right: pos1 add, lim1 materialisation, test,
  pos2 add, lim2 materialisation, test, then reads (trap iff pos >= len).
  Body `k++` overflow is replayed at the scalar head; the mismatch-lane
  law keeps the advanced index in range so that replay is exact.

The nested maximum laws also cover `emit_bounded_prefix_max`. They
assume the matcher identified a private zero-based prefix count and a
single maximum update on an immutable view. The two spans share a
receiver; the outer index is strictly below a proven length bound.

The mismatch laws cover `emit_byte_mismatch` after the original range
entry test. A constant Boolean write followed by an immediate break is
the only permitted effect. The two headers need not be the same length.

Out of scope: the fallback prefix-scan-skip emitter, non-x86 backends
(scalar), and opt's full shape matching beyond the crossed-receiver
rebinding guarded below (the laws assume the plan pairing is correct).
"""

import argparse
import re
import subprocess
import tempfile
from pathlib import Path

import z3

ROOT = Path(__file__).resolve().parents[1]
CODEGEN = ROOT / "compiler/src/codegen.swt"
OPT = ROOT / "compiler/src/opt.swt"
I64MAX = 2**63 - 1
U64MAX = 2**64 - 1

PROVED = 0


def prove(name, claim):
    global PROVED
    s = z3.Solver()
    s.set(timeout=15000)
    s.add(z3.Not(claim))
    r = s.check()
    if r != z3.unsat:
        detail = s.model() if r == z3.sat else s.reason_unknown()
        raise AssertionError(f"{name}: {r} {detail}")
    PROVED += 1
    print(f"proved  {name}")


def prove_sat(name, hyps, goal):
    # Non-vacuity: the negation of the (mispaired) goal must be satisfiable.
    s = z3.Solver()
    s.set(timeout=15000)
    for h in hyps:
        s.add(h)
    s.add(goal)
    r = s.check()
    if r != z3.sat:
        raise AssertionError(f"{name}: expected sat, got {r}")
    print(f"witness {name}")


def _norm(text):
    return " ".join(text.split())


def _slice(text, start, end):
    i, j = text.index(start), text.index(end, text.index(start))
    return _norm(text[i:j])


def _ordered(text, snippets, where):
    pos = -1
    for snip in snippets:
        k = text.find(_norm(snip), pos + 1)
        if k < 0:
            raise AssertionError(f"{where}: guard snippet missing/out of order: {snip[:80]}...")
        pos = k


def guard_source():
    codegen = CODEGEN.read_text()
    emit = _slice(codegen, "fn emit_byte_prefix_match", "fn prefix_candidates")
    _ordered(emit, [
        # gate: DWARF/inline arrive via x64_plain_body (checked below)
        "if (cg.no_simd || cg.freestanding || cg.target_win64 || !x64_plain_body(cg) || cg.licm_len != 0usize || cg.av_sym != 0u32 || cg.drops.above(cg.scope_depth) || cg.defers.above(cg.scope_depth) || (cg.used_xmm_mask & 0x1f1fu32) != 0u32) { return false }",
        "x64_test_rr(inout a, inout cg.x, idx, idx) x64_jcc(inout a, inout cg.x, CC_S, scalar)",
        "prefix_mat_expr(inout a, it, ast, p, inout cg, plan.base1, ty, plan.receiver, off, signed, RSI, RDX, scalar)",
        "x64_cmp_ri(inout a, inout cg.x, RSI, 0i32) x64_jcc(inout a, inout cg.x, CC_L, scalar)",
        "x64_add_rr(inout a, inout cg.x, RSI, idx) x64_jcc(inout a, inout cg.x, ovf_cc, scalar)",
        "prefix_mat_expr(inout a, it, ast, p, inout cg, plan.base2, ty, plan.receiver2, off2, signed, RDI, RDX, scalar)",
        "x64_add_rr(inout a, inout cg.x, RDI, idx) x64_jcc(inout a, inout cg.x, ovf_cc, scalar)",
        # only limit tests may exit directly, in source order
        "prefix_mat_expr(inout a, it, ast, p, inout cg, plan.lim1, ty, plan.receiver, off, signed, RCX, RDX, scalar) x64_cmp_rr(inout a, inout cg.x, RCX, RSI) x64_jcc(inout a, inout cg.x, lim_cc, done)",
        "prefix_mat_expr(inout a, it, ast, p, inout cg, plan.lim2, ty, plan.receiver2, off2, signed, R10, RDX, scalar) x64_cmp_rr(inout a, inout cg.x, R10, RDI) x64_jcc(inout a, inout cg.x, lim_cc, done)",
        "let lim1_le_len = (pl1 != 0u32 && direct_binding(ast, p, pl1) == plan.receiver) || (lim1_sym != 0u32 && binding_bound(cg, lim1_sym, LIMIT_LE_LEN_OF) == to_u64(plan.receiver))",
        "let lim2_le_len = (pl2 != 0u32 && direct_binding(ast, p, pl2) == plan.receiver2) || (lim2_sym != 0u32 && binding_bound(cg, lim2_sym, LIMIT_LE_LEN_OF) == to_u64(plan.receiver2))",
        "if !lim1_le_len { x64_cmp_rm64(inout a, inout cg.x, RSI, RBP, off + 8i32) x64_jcc(inout a, inout cg.x, CC_AE, scalar)",
        "if !lim2_le_len { x64_cmp_rm64(inout a, inout cg.x, RDI, RBP, off2 + 8i32) x64_jcc(inout a, inout cg.x, CC_AE, scalar)",
        "x64_movzx_rm8_sib(inout a, inout cg.x, RAX, RDX, RSI)",
        "x64_cmp_rr(inout a, inout cg.x, RAX, RDX) x64_jcc(inout a, inout cg.x, CC_NE, done)",
        "let exhaust_dst = if lim1_le_len && lim2_le_len { done } else { scalar }",
        "x64_cmp_ri(inout a, inout cg.x, RCX, 16i32) x64_jcc(inout a, inout cg.x, CC_B, tail_from_1)",
        "x64_movdqu_xm(inout a, inout cg.x, XMM0, RAX, 0i32)",
        "x64_pcmpeqb_rr(inout a, inout cg.x, XMM0, XMM1)",
        "x64_movzx_rm8_sib(inout a, inout cg.x, R10, RAX, RDX) x64_cmp8_rm_sib(inout a, inout cg.x, R10, RDI, RDX, 0i32) x64_jcc(inout a, inout cg.x, CC_NE, tail_done)",
        "x64_bind_label(inout cg.x, tail_exhaust) x64_add_rr(inout a, inout cg.x, idx, RDX) x64_jmp(inout a, inout cg.x, exhaust_dst)",
        "x64_bind_label(inout cg.x, found) x64_bsf32_rr(inout a, inout cg.x, RDX, RDX) x64_bind_label(inout cg.x, tail_done) x64_add_rr(inout a, inout cg.x, idx, RDX) x64_jmp(inout a, inout cg.x, done)",
    ], "codegen.swt emit_byte_prefix_match")
    # Materialisation overflow diverts to scalar, never traps in the preheader.
    mat = _slice(codegen, "fn prefix_mat_expr", "// RCX holds the common remaining length")
    if "x64_jcc(inout a, inout cg.x, ovf_cc, scalar)" not in mat:
        raise AssertionError("prefix_mat_expr: overflow must divert to scalar")
    plain = _slice(codegen, "fn x64_plain_body", "fn checked_byte_position")
    if "!cg.emit_dwarf && x64_local_facts(cg)" not in plain:
        raise AssertionError("x64_plain_body: DWARF/inline gate changed")

    opt_src = OPT.read_text()
    opt = _slice(opt_src, "pub fn opt_byte_prefix_match", "pub struct PrefixScanSkip")
    _ordered(opt, [
        "if (!prefix_side(it, ast, p, ty, idx_sym, base1, lim1, lb, left) || !prefix_side(it, ast, p, ty, idx_sym, base2, lim2, rb, right)) {",
        "if (!prefix_side(it, ast, p, ty, idx_sym, base1, lim1, rb, right) || !prefix_side(it, ast, p, ty, idx_sym, base2, lim2, lb, left)) { return Option.none }",
        "recv1 = right recv2 = left",
        "Option.some(BytePrefixMatch(receiver: recv1, receiver2: recv2",
    ], "opt.swt opt_byte_prefix_match crossed pairing")
    nested = _slice(opt_src, "pub fn opt_prefix_scan_skip", "fn leaf_ok")
    _ordered(nested, [
        "n.kind != NK_EX_FOR || n.flags != 0u32",
        "rg.kind != NK_EX_RANGE || rg.c != 0u32 || rg.flags != 0u32",
        "let slen0 = ast_list_len(ast, sequence) if slen0 == 1usize",
        "assignment.kind != NK_ST_ASSIGN || assignment.flags != ASN_MAX",
        "rhs.kind != NK_EX_BLOCK || rhs.b != 0u32",
        "if slen == 3usize { let s1_p = ast_list_item(ast, sequence, 1usize) if ast_kind(ast, s1_p) == NK_ST_EXPR && ast_kind(ast, ast_get(ast, s1_p).a) == NK_EX_WHILE { return opt_prefix_scan_skip_3stmt(it, ast, p, nid, ref rg, j_sym, sequence, update) } }",
    ], "opt.swt opt_prefix_scan_skip")
    nested_3 = _slice(opt_src, "fn opt_prefix_scan_skip_3stmt", "pub fn opt_prefix_scan_skip")
    _ordered(nested_3, [
        "if plan.receiver != plan.receiver2 { return Option.none }",
        "if !k_ok { return Option.none }",
        "if tail.kind != NK_ST_EXPR || tail.flags != 0u32 { return Option.none }",
        "if meta_get(p, value).sym_id != k_sym || meta_get(p, value).flags != 0u32",
        "if best_sym == j_sym || best_sym == k_sym || best_sym == plan.receiver",
        "if bs.kind != SK_LOCAL && !(bs.kind == SK_PARAM && sym_pmode(bs) == PMODE_OWNED)",
        "if (rs.flags & SF_MUTATED) != 0u32 { return Option.none }",
    ], "opt.swt opt_prefix_scan_skip_3stmt")
    bounded = _slice(codegen, "fn emit_bounded_prefix_max", "fn emit_prefix_scan_skip_preheader")
    _ordered(bounded, [
        "!plan.signed || cg.no_simd || !x64_plain_native(p, cg)",
        "let lim1_half = (limit == 0u32 && is_len_div2(it, ast, p, plan.lim1, plan.receiver) &&",
        "binding_bound(cg, plan.a_sym, LIMIT_END_HALF) == to_u64(plan.receiver))",
        "binding_limit(cg, plan.a_sym) == UNKNOWN_INDEX",
        "binding_bound(cg, plan.a_sym, LIMIT_END_EXCLUSIVE) != to_u64(limit)",
        "binding_bound(cg, limit, LIMIT_LE_LEN_OF) != to_u64(plan.receiver)",
        "for id in [plan.hi_expr, plan.lim2]",
        "direct_binding(ast, p, len) != plan.receiver",
        "!nonnegative_dividend(it, ast, p, cg, plan.lo_expr)",
        "if a_slot > 7u8 || (a_slot == 0u8 && a_off == 0i32) { return false }",
        "if lslot == 0u8 || lslot > 7u8 || (mask & (1u32 << to_u32(lslot))) != 0u32 { return false }",
        "if (bslot == 0u8 || bslot > 7u8 || jslot == 0u8 || jslot > 7u8 || bslot == jslot ||",
        "(mask & (1u32 << to_u32(bslot))) != 0u32 || (mask & (1u32 << to_u32(jslot))) != 0u32) { return false }",
        "x64_sub_rr(inout a, inout cg.x, RDX, RAX) x64_jcc(inout a, inout cg.x, CC_LE, done)",
        "x64_cmovcc_rr(inout a, inout cg.x, CC_S, best, RAX)",
        "x64_cmp_rr(inout a, inout cg.x, R10, best) x64_jcc(inout a, inout cg.x, CC_BE, done)",
        "x64_sub_rr(inout a, inout cg.x, RDX, best) x64_jcc(inout a, inout cg.x, CC_BE, done)",
        "x64_cmp_ri(inout a, inout cg.x, best, 3i32) x64_jcc(inout a, inout cg.x, CC_B, single)",
        "prefix_candidates(inout a, inout cg.x, true, match_prefix, done)",
        "x64_bind_label(inout cg.x, single) prefix_candidates(inout a, inout cg.x, false, match_prefix, done)",
        "x64_bind_label(inout cg.x, match_prefix) x64_add_rr(inout a, inout cg.x, RDX, best)",
        "prefix_min_into(inout a, inout cg.x, R10)",
        "x64_cmp_ri(inout a, inout cg.x, RCX, 16i32) x64_jcc(inout a, inout cg.x, CC_B, tail)",
        "x64_movdqu_indexed(inout a, inout cg.x, false, XMM0, RSI, k, 0u32, 0i32)",
        "x64_movdqu_indexed(inout a, inout cg.x, false, XMM1, RDI, k, 0u32, 0i32)",
        "x64_cmovcc_rr(inout a, inout cg.x, CC_B, best, k)",
    ], "codegen.swt emit_bounded_prefix_max")
    candidates = _slice(codegen, "fn prefix_candidates", "fn emit_bounded_prefix_max")
    _ordered(candidates, [
        "x64_cmp_ri(inout a, inout x, RDX, 16i32) x64_jcc(inout a, inout x, CC_B, tail)",
        "x64_bind_label(inout x, scan)",
        "for disp in 0..4",
        "x64_movdqu_xm(inout a, inout x, reg, RDI, to_i32(disp))",
        "x64_pcmpeqd_rr(inout a, inout x, reg, XMM2)",
        "if disp != 0 { x64_por_rr(inout a, inout x, XMM0, XMM1) }",
        "x64_pmovmskb_rx(inout a, inout x, RCX, XMM0)",
        "x64_jcc(inout a, inout x, CC_NE, group)",
        "x64_add_ri(inout a, inout x, RDI, 16i32) x64_sub_ri(inout a, inout x, RDX, 16i32)",
        "x64_cmp_ri(inout a, inout x, RDX, 16i32) x64_jcc(inout a, inout x, CC_AE, scan)",
        "x64_test_rr(inout a, inout x, RDX, RDX) x64_jcc(inout a, inout x, CC_E, done)",
        "x64_lea_sib_disp(inout a, inout x, RDI, RDI, RDX, 0u32, -16i32)",
        "x64_mov_ri32(inout a, inout x, RDX, 16u32) x64_jmp(inout a, inout x, scan)",
        "x64_bind_label(inout x, group)",
        "x64_bsf32_rr(inout a, inout x, RCX, RCX)",
        "x64_add_rr(inout a, inout x, RDI, RCX) x64_sub_rr(inout a, inout x, RDX, RCX)",
        "if !word { x64_jmp(inout a, inout x, hit) }",
        "x64_bind_label(inout x, tail)",
        "x64_dec_r(inout a, inout x, RDX) x64_jcc(inout a, inout x, CC_NE, tail)",
    ], "codegen.swt prefix_candidates")

    mismatch = _slice(codegen, "fn emit_byte_mismatch", "fn emit_byte_bitset_quantifier")
    _ordered(mismatch, [
        "!x64_plain_native(p, cg)",
        "rg.kind != NK_EX_RANGE || rg.flags != 0u32 || rg.c != 0u32",
        "if lhs == 0u32 || rhs == 0u32 { return }",
        "direct_binding(ast, p, opt_string_length_place(it, ast, p, rg.b)) != recv",
        "direct_binding(ast, p, opt_string_length_place(it, ast, p, sub.a)) != recv",
        "if prefix != recv {",
        "x64_cmp64_mi(inout a, inout cg.x, RBP, prefix_off + 8i32, 8i32)",
        "x64_jcc(inout a, inout cg.x, CC_B, scalar)",
        "x64_sub_rr(inout a, inout cg.x, RAX, idx) x64_jcc(inout a, inout cg.x, CC_B, scalar)",
        "x64_cmp_ri(inout a, inout cg.x, RAX, 8i32) x64_jcc(inout a, inout cg.x, CC_B, scalar)",
        "x64_mov_rm64_sib(inout a, inout cg.x, RAX, base, idx, 0u32)",
        "x64_cmp_ri(inout a, inout cg.x, RCX, 8i32) x64_jcc(inout a, inout cg.x, CC_B, scalar)",
        "x64_cmp_ri(inout a, inout cg.x, RAX, 8i32) x64_jcc(inout a, inout cg.x, CC_B, scalar)",
        "x64_sub_rr(inout a, inout cg.x, RAX, delta) x64_jcc(inout a, inout cg.x, CC_B, scalar)",
        "if offset != 0u8 { x64_cmp_ri(inout a, inout cg.x, RAX, 8i32) x64_jcc(inout a, inout cg.x, CC_B, scalar)",
        "x64_mov_rm64_sib(inout a, inout cg.x, RAX, base, pos, 0u32)",
        "x64_cmp_rm64(inout a, inout cg.x, RAX, prefix_base, 0i32)",
        "x64_jmp(inout a, inout cg.x, done)",
        "x64_add_ri(inout a, inout cg.x, idx, 8i32)",
        "end.compare(inout a, inout cg.x, idx) x64_jcc(inout a, inout cg.x, CC_E, done)",
    ], "codegen.swt emit_byte_mismatch")

    # RA slots (opt_direct_gpr leaves, idx) must stay clear of emitter scratch.
    # Slots 1..7 are the general RA pool (must be disjoint from scratch); leaf-overflow
    # slots 8..11 (RSI/RDI/R11/R10) are explicitly excluded by used_si_di/used_r10/used_r11 guards.
    i = opt_src.index("pub fn opt_reg_x64")
    body = opt_src[i:opt_src.index("\n}\n", i)]
    core_body = body[:body.index("slot == 8u8")]
    ra_core = set(re.findall(r"\b(RBX|R\d+|RSI|RDI)\b", core_body))
    scratch = {"RAX", "RCX", "RDX", "RSI", "RDI", "R10", "R11"}
    if ra_core != {"RBX", "R12", "R13", "R14", "R15", "R8", "R9"} or not ra_core.isdisjoint(scratch):
        raise AssertionError(f"opt_reg_x64 core slots 1..7 {sorted(ra_core)} clash with emitter scratch {sorted(scratch)}")
    pm = _slice(codegen, "fn emit_byte_prefix_match", "fn emit_prefix_scan_skip")
    if "if cg.used_si_di || cg.used_r10 || cg.used_r11 { return false }" not in pm:
        raise AssertionError("emit_byte_prefix_match missing used_si_di/used_r10/used_r11 guard")
    if "if cg.used_si_di || cg.used_r10 || cg.used_r11 { return false }" not in bounded:
        raise AssertionError("emit_bounded_prefix_max missing used_si_di/used_r10/used_r11 guard")
    if "if cg.used_r10 || cg.used_r11 { return }" not in mismatch:
        raise AssertionError("emit_byte_mismatch missing used_r10/used_r11 guard")
    print("guarded  source guard ordering (codegen + opt crossed pairing + RA disjointness)")


def _min4(a, b, c, d):
    m = z3.If(a <= b, a, b)
    m = z3.If(c <= m, c, m)
    return z3.If(d <= m, d, m)


def _block_laws(tag, lo, hi):
    idx, b1, b2, l1, l2, n1, n2 = z3.Ints("idx b1 b2 l1 l2 len1 len2")
    p1, p2 = b1 + idx, b2 + idx
    hyps = [
        idx >= 0, b1 >= lo, b2 >= lo, n1 >= lo, n2 >= lo, n1 <= hi, n2 <= hi,
        p1 >= lo, p1 <= hi, p2 >= lo, p2 <= hi,  # checked adds exact (no divert)
        l1 > p1, l2 > p2, p1 < n1, p2 < n2,
        _min4(l1 - p1, l2 - p2, n1 - p1, n2 - p2) >= 16,
    ]
    t = z3.Int("t")
    prove(f"{tag}: 16B loads and every lane in-bounds (pos+16<=len,lim)",
          z3.Implies(z3.And(hyps), z3.And(
              p1 + 16 <= n1, p2 + 16 <= n2, p1 + 16 <= l1, p2 + 16 <= l2,
              z3.Implies(z3.And(t >= 0, t < 16),
                         z3.And(p1 + t < n1, p2 + t < n2, p1 + t < l1, p2 + t < l2)))))
    p1n, p2n = p1 + 16, p2 + 16
    rn = _min4(l1 - p1n, l2 - p2n, n1 - p1n, n2 - p2n)
    r = _min4(l1 - p1, l2 - p2, n1 - p1, n2 - p2)
    prove(f"{tag}: skipped block restores invariant R' = R-16 >= 0",
          z3.Implies(z3.And(hyps), z3.And(rn == r - 16, rn >= 0,
                                          p1n <= n1, p2n <= n2, p1n <= l1, p2n <= l2)))


def prove_maximum():
    n, i, end, j, k, seed, t = z3.Ints("size pivot end start length seed offset")
    left, right = end - i, n - j
    best = z3.If(seed < 0, 0, seed)
    nonempty = z3.And(0 <= i, i < end, end <= n, n <= I64MAX, 0 <= j, j < n)
    prefix = z3.And(nonempty, 0 <= k, k <= left, k <= right)
    prove("maximum: a nonempty range may clamp the seed to zero",
          z3.Implies(prefix, z3.If(k > seed, k, seed) == z3.If(k > best, k, best)))
    prove("maximum: even the terminating additions fit signed Int",
          z3.Implies(prefix, z3.And(i + k <= I64MAX, j + k <= I64MAX,
                                   z3.Implies(z3.And(k < left, k < right),
                                              z3.And(k + 1 <= I64MAX, i + k < n, j + k < n)))))
    prove("maximum: a short span rules out every later candidate",
          z3.Implies(z3.And(prefix, z3.Or(left <= best, right <= best),
                            t >= 0, k <= right - t), k <= best))
    prove_sat("maximum: an empty range must preserve a negative seed",
              [n >= 0, j >= n, seed < 0], best != seed)
    starts = right - best
    for width in (1, 4):
        active = z3.And(prefix, best >= width - 1, best < left, best < right)
        prove(f"maximum: {width}-byte pivot and candidate fit; mismatches cannot improve",
              z3.Implies(active, z3.And(i + width <= end, j + width <= n,
                                        z3.Implies(k < width, k <= best))))
        prove(f"maximum: {width}-byte filter, all shifted vector loads fit",
              z3.Implies(z3.And(active, starts >= 16, 0 <= t, t < width),
                         z3.And(right >= 15 + width, j + t + 16 <= n, j + 16 <= n)))
        prove(f"maximum: {width}-byte candidate restores the exact suffix length",
              z3.Implies(z3.And(active, 0 <= t, t < starts),
                         z3.And(starts - t + best == n - (j + t),
                                width <= starts - t + best, starts - t + best <= I64MAX)))
        # Start j rejected sixteen candidates. Slide by the residual
        # count to cover the remaining starts, including the last one.
        residual = starts - 16
        last = j + residual
        overlap = z3.And(active, 0 < residual, residual < 16)
        prove(f"maximum: {width}-byte overlapping block stays inside the same spans",
              z3.Implies(overlap, z3.And(j < last, last < j + 16,
                                         last + 16 + best == n, last + 15 + width <= n)))
        prove(f"maximum: {width}-byte overlap skips no start and repeats only misses",
              z3.Implies(overlap, z3.And(
                  z3.Implies(z3.And(j + 16 <= t, t < n - best), z3.And(last <= t, t < last + 16)),
                  z3.Implies(z3.And(last <= t, t < j + 16), z3.And(j <= t, t < j + 16)))))

    # Four pcmpeqd alignments, OR, pmovmskb and BSF. No correlation
    # assumptions on the sixteen candidate words are needed.
    hits = [z3.Bool(f"word_match_{lane}") for lane in range(16)]
    groups = [z3.Or(hits[lo:lo+4]) for lo in range(0, 16, 4)]
    first = z3.IntVal(16)
    for g in reversed(range(4)):
        first = z3.If(groups[g], 4*g, first)
    prove("maximum: no matching word precedes the first selected group",
          z3.And(*[z3.Implies(hit, first <= lane) for lane, hit in enumerate(hits)]))
    prove("maximum: an empty mask rejects exactly sixteen starts",
          (first == 16) == z3.Not(z3.Or(hits)))
    prove_sat("maximum: 18 bytes would allow the shifted load to cross the end",
              [nonempty, right == 18], j + 3 + 16 > n)


def prove_mismatch():
    length, start, count = z3.BitVecs("header start count", 64)
    # Real signed header lengths have the sign bit clear. The range
    # condition has already excluded nonpositive counts.
    prove("mismatch: negative signed bias cannot pass the borrow test",
          z3.Implies(z3.And(length >= 0, z3.UGE(length, start)), start >= 0))
    prove("mismatch: signed ranges have at least eight iterations",
          z3.Implies(z3.And(count > 0, z3.UGE(count, 8)), count >= 8))
    wide = lambda value: z3.ZeroExt(1, value)
    prove("mismatch: offset and relative comparisons fit the source and permit exact advancement",
          z3.Implies(z3.And(z3.UGE(length, start), z3.UGE(length - start, 8)),
                     z3.And(z3.ULE(wide(start) + 8, wide(length)),
                            wide(start + 8) == wide(start) + 8,
                            z3.Implies(length >= 0, start + 8 >= 0))))
    prove("mismatch: a suffix uses the guarded count as its remaining length",
          z3.Implies(z3.And(z3.UGE(length, count), z3.UGE(count, 8)),
                     z3.And(z3.ULE(wide(length - count) + 8, wide(length)),
                            z3.Implies(length >= 0, length - count >= 0))))
    n, m, pos, lane = z3.Ints("nbytes mbytes offset byte_lane")
    prove("mismatch: both loads fit when either the headers coincide or the prefix guard passes",
          z3.Implies(z3.And(0 <= pos, pos + 8 <= n, z3.Or(n == m, m >= 8), 0 <= lane, lane < 8),
                     z3.And(pos + lane < n, lane < m, pos + lane - pos == lane)))
    prove_sat("mismatch: checking only the shifted word permits a short second header",
              [0 <= pos, pos + 8 <= n, 0 < m, 0 <= lane, lane < 8], lane >= m)
    left, right = z3.BitVecs("left_word right_word", 64)
    prove("mismatch: word inequality iff some scalar comparison would break",
          (left != right) == z3.Or(*[z3.Extract(i+7, i, left) != z3.Extract(i+7, i, right)
                                     for i in range(0, 64, 8)]))


def prove_laws():
    prove_mismatch()
    prove_maximum()
    _block_laws("signed", 0, I64MAX)
    _block_laws("unsigned", 0, U64MAX)

    # Signed counter: idx+16 and mismatch stop idx+t (t<=15) stay in range.
    idx, b1, l1, n1 = z3.Ints("cidx cb1 cl1 clen1")
    p1, t = b1 + idx, z3.Int("ct")
    hyps = [idx >= 0, b1 >= 0, p1 <= I64MAX, p1 + 16 <= n1, n1 <= I64MAX,
            t >= 0, t <= 15]
    prove("signed: idx+16 / idx+t cannot overflow (idx<=pos, pos+16<=len<=I64MAX)",
          z3.Implies(z3.And(hyps), z3.And(idx + 16 <= I64MAX, idx + t <= I64MAX, idx <= p1)))

    # Machine-word form: add idx,16 carries out never (idx<=pos checked-add exact).
    bidx, bpos, blen = z3.BitVecs("bidx bpos blen", 64)
    prove("BV64: add idx,16 no wrap (idx<=pos, pos+16<=len in 65-bit)",
          z3.Implies(z3.And(z3.ULE(bidx, bpos),
                            z3.ULE(z3.ZeroExt(1, bpos) + 16, z3.ZeroExt(1, blen))),
                     z3.ULE(bidx + 16, blen)))

    # lim_le_len bypass: limit is <= the receiver's own length word.
    for tag, hi in (("signed", I64MAX), ("unsigned", U64MAX)):
        pos, lim, ln = z3.Ints(f"{tag}pos {tag}lim {tag}len")
        prove(f"{tag} lim_le_len bypass: lim<=len, pos<lim => pos<len",
              z3.Implies(z3.And(0 <= pos, pos < lim, lim <= ln, ln <= hi), pos < ln))

    # Inline byte-tail & direct-done exhaustion laws:
    # For any offset t in [0, R), pos_i + t < min(lim_i, len_i), so every tail
    # byte load is in-bounds and a mismatch at t means scalar exits at idx+t.
    # When both lim1<=len1 and lim2<=len2, exhausting R means pos1+R==lim1 or
    # pos2+R==lim2, so scalar exits cleanly without trapping (-> done).
    for tag, hi in (("signed", I64MAX), ("unsigned", U64MAX)):
        p1, p2, l1, l2, n1, n2, t = z3.Ints(f"{tag}tp1 {tag}tp2 {tag}tl1 {tag}tl2 {tag}tn1 {tag}tn2 {tag}tt")
        r = _min4(l1 - p1, l2 - p2, n1 - p1, n2 - p2)
        hyps = [0 <= p1, p1 < l1, p1 < n1, n1 <= hi, 0 <= p2, p2 < l2, p2 < n2, n2 <= hi]
        prove(f"{tag} inline tail loads in-bounds & exhaustion hits limit when lim<=len",
              z3.Implies(z3.And(hyps), z3.And(
                  r >= 1,
                  z3.Implies(z3.And(0 <= t, t < r),
                             z3.And(p1 + t < n1, p2 + t < n2, p1 + t < l1, p2 + t < l2)),
                  z3.Implies(z3.And(l1 <= n1, l2 <= n2),
                             z3.Or(p1 + r == l1, p2 + r == l2)))))

    # Source-order soundness vs scalar && (first-trap order).
    # ovf_*: materialisation overflowed, in scalar evaluation order
    # pos1, lim1, pos2, lim2. Emitter checks both pos adds before either
    # limit (overflow diverts), then lim1 (fail -> done, before lim2 mat),
    # then lim2 (fail -> done). done* include the preceding checks exact.
    op1, op2, ol1, ol2 = z3.Bools("ovf_pos1 ovf_pos2 ovf_lim1 ovf_lim2")
    p1, p2, l1, l2, n1, n2 = z3.Ints("sp1 sp2 sl1 sl2 slen1 slen2")
    diff = z3.Bool("byte0_differs")
    lim1pass = z3.And(z3.Not(op1), z3.Not(ol1), p1 < l1)
    lim2pass = z3.And(z3.Not(op2), z3.Not(ol2), p2 < l2)
    scalar_trap = z3.Or(op1, ol1,
                        z3.And(lim1pass, z3.Or(op2, ol2)),
                        z3.And(lim1pass, lim2pass, z3.Or(p1 >= n1, p2 >= n2)))
    scalar_exit = z3.Or(z3.And(z3.Not(op1), z3.Not(ol1), p1 >= l1),
                        z3.And(lim1pass, z3.Not(op2), z3.Not(ol2), p2 >= l2),
                        z3.And(lim1pass, lim2pass, p1 < n1, p2 < n2, diff))
    done1 = z3.And(z3.Not(op1), z3.Not(op2), z3.Not(ol1), p1 >= l1)
    done2 = z3.And(z3.Not(op1), z3.Not(op2), z3.Not(ol1), p1 < l1, z3.Not(ol2), p2 >= l2)
    done0 = z3.And(z3.Not(op1), z3.Not(op2), z3.Not(ol1), p1 < l1,
                   z3.Not(ol2), p2 < l2, p1 < n1, p2 < n2, diff)
    prove("source-order: direct done (lim1/lim2/byte0) => scalar exits, never traps",
          z3.And(*[z3.Implies(d, z3.And(scalar_exit, z3.Not(scalar_trap)))
                   for d in (done1, done2, done0)]))
    prove("source-order: lim1 pass + pos2/lim2 overflow => no direct done (scalar replays trap)",
          z3.Implies(z3.And(lim1pass, z3.Or(op2, ol2)), z3.Not(z3.Or(done1, done2, done0))))

    # Crossed pairing is load-bearing: checking pos against the *other*
    # receiver's length admits a 16B load past this receiver's end.
    pos, len_self, len_other = z3.Ints("xpos xlen_self xlen_other")
    prove_sat("crossed mispairing is unsafe (other-len guard passes, own-len overruns)",
              [pos >= 0, len_self >= 0, pos + 16 <= len_other, pos + 16 > len_self],
              z3.BoolVal(True))


PROBE = """\
module probe
use std.env (ArgView, arg_view, arg_count)
use std.io (println)
use std.rt (to_int, to_usize)

@inline(never)
fn f_straight(a: ArgView, b: ArgView, i: Int, j: Int) -> Int {
  var k = 0
  while i+k < a.size && j+k < b.size && a[i+k] == b[j+k] { k++ }
  k
}

@inline(never)
fn f_crossed(a: ArgView, b: ArgView, i: Int, j: Int) -> Int {
  var k = 0
  while b.size > j+k && a.size > i+k && a[i+k] == b[j+k] { k++ }
  k
}

@inline(never)
fn f_usize(a: String, b: String, i: USize, j: USize) -> USize {
  var k = 0usize
  while i+k < #a && j+k < #b && a.byte_at(i+k) == b.byte_at(j+k) { k++ }
  k
}

@inline(never)
fn f_declined(a: String, b: String, i: USize, j: USize) -> USize {
  var k = 0usize
  while i+k < #a && j+k < #b && b.byte_at(i+k) == a.byte_at(j+k) { k++ }
  k
}

@inline(never)
fn f_trap(a: ArgView, b: ArgView, i: Int, j: Int, m: Int, d: Int) -> Int {
  var k = 0
  while i+k < a.size && j+k < m + d && a[i+k] == b[j+k] { k++ }
  k
}

fn main() io {
  let a = arg_view(1usize) else { return }
  let b = arg_view(2usize) else { return }
  let mode_arg = arg_view(3usize) else { return }
  let mode = mode_arg.parse_int().unwrap_or(0)
  var p = [0, 0, 0]
  for idx in 0usize..3usize {
    let pos = 4usize + idx
    if pos < arg_count() {
      let av = arg_view(pos) else { return }
      p[idx] = av.parse_int().unwrap_or(0)
    }
  }
  var r = 0
  if mode == 0 { r = f_straight(a, b, p[0], p[1]) }
  else if mode == 1 { r = f_crossed(a, b, p[0], p[1]) }
  else if mode == 2 { r = to_int(f_usize(a.to_string(), b.to_string(), to_usize(p[0]), to_usize(p[1]))) }
  else if mode == 3 { r = to_int(f_declined(a.to_string(), b.to_string(), to_usize(p[0]), to_usize(p[1]))) }
  else if mode == 4 { r = f_trap(a, b, p[0], 0, 9223372036854775807, 1) }
  println("r={r}")
}
"""


def _run(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def check_emitted(compiler):
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "probe.swt"
        src.write_text(PROBE)
        prog = Path(tmp) / "probe"
        build = _run([str(compiler), "build", str(src), "--target", "x86_64-linux",
                      "--no-cache", "--release", "--strip", "-o", str(prog)])
        if build.returncode != 0:
            raise AssertionError(f"probe build failed:\n{build.stdout}{build.stderr}")

        def asm(fn, *flags):
            r = _run([str(compiler), "asm", str(src), "--fn", fn, *flags,
                      "--target", "x86_64-linux"])
            if r.returncode != 0:
                raise AssertionError(f"asm {fn} failed:\n{r.stdout}{r.stderr}")
            return r.stdout + r.stderr

        def pcmpeqb_count(fn, *flags):
            return len(re.findall(r"\bpcmpeqb\b", asm(fn, *flags)))

        expect = {"f_straight": 1, "f_crossed": 1, "f_usize": 1, "f_trap": 1, "f_declined": 0}
        for fn, want in expect.items():
            got = pcmpeqb_count(fn, "--release", "--strip")
            if got != want:
                raise AssertionError(f"emitted {fn}: pcmpeqb x{got}, want {want} (pass applied={want})")
        prog_dwarf = Path(tmp) / "probe-dwarf"
        dwarf_build = _run([str(compiler), "build", str(src), "--target", "x86_64-linux",
                            "--no-cache", "--release", "-g", "-o", str(prog_dwarf)])
        if dwarf_build.returncode != 0:
            raise AssertionError(f"DWARF probe build failed:\n{dwarf_build.stdout}{dwarf_build.stderr}")
        sections = _run(["readelf", "-SW", str(prog_dwarf)])
        if sections.returncode != 0 or ".debug_line" not in sections.stdout:
            raise AssertionError("DWARF probe build did not emit .debug_line")
        dis = _run(["objdump", "-d", str(prog_dwarf)])
        if dis.returncode != 0:
            raise AssertionError(f"objdump failed:\n{dis.stderr}")
        m = re.search(r"(?ms)^[0-9a-f]+ <[^>\n]*f_straight[^>\n]*>:\n(.*?)(?=^[0-9a-f]+ <|\Z)", dis.stdout)
        if not m or re.search(r"\bpcmpeqb\b", m.group(1)):
            raise AssertionError("emitted f_straight: DWARF build must decline the pass")
        print("checked  emitted asm: straight/crossed/usize/trap apply, declined mispair + DWARF decline")

        # Guard order in emitted f_straight: lim1 cmp/jle, lim2 cmp/jle (both
        # to done), byte0, span cmp, then chunk. Overflow jo's target scalar.
        text = asm("f_straight", "--release", "--strip")
        marks = {name: (m.start() if (m := re.search(pat, text)) else -1) for name, pat in {
            "lim1": r"cmp\s+rcx,rsi", "lim2": r"cmp\s+r10,rdi",
            "byte0": r"\bmovzx\b", "span": r"cmp\s+rcx,0x10", "chunk": r"\bpcmpeqb\b"}.items()}
        if not (0 <= marks["lim1"] < marks["lim2"] < marks["byte0"] < marks["span"] < marks["chunk"]):
            raise AssertionError(f"emitted f_straight guard order unexpected: {marks}")
        pre = text[:marks["chunk"]]
        # x64_share_far_branches may chain a short `jcc <prev_jcc>` through an
        # earlier identical-condition far branch; resolve each jump to its final target.
        jcc_map = {addr: (mnem, dst) for addr, mnem, dst in re.findall(
            r"^\s*([0-9a-f]+):.*?\b(j\w+)\s+([0-9a-f]+)", pre, re.M)}

        def resolve(mnem, dst):
            seen = set()
            while dst in jcc_map and jcc_map[dst][0] == mnem and dst not in seen:
                seen.add(dst)
                dst = jcc_map[dst][1]
            return dst

        done = [resolve("jle", d) for d in re.findall(r"\bjle\s+([0-9a-f]+)", pre)]
        scalar = [resolve("jo", d) for d in re.findall(r"\bjo\s+([0-9a-f]+)", pre)]
        if len(done) < 2 or done[0] != done[1] or not scalar or set(scalar) != {scalar[0]} \
                or done[0] == scalar[0]:
            raise AssertionError(f"emitted f_straight exits: jle{done[:2]} jo{scalar[:1]} (want distinct done/scalar)")
        print("checked  emitted f_straight: lim1<lim2<byte0<span<chunk, done!=scalar targets")

        def run(args):
            return _run([str(prog), *args], timeout=10)

        a32, a64 = "A" * 32, "A" * 64
        cases = [
            # (label, args, want_rc, want_stdout, want_stderr_substr)
            ("straight 64B equal", [a64, a64, "0", "0", "0"], 0, "r=64", ""),
            ("crossed offset equal-16", ["A" * 16 + "B" * 16, a32, "1", "0", "16"], 0, "r=16", ""),
            ("crossed mismatch at 0", ["B" + "A" * 31, a32, "1", "0", "0"], 0, "r=0", ""),
            ("usize 32B equal", [a32, a32, "2", "0", "0"], 0, "r=32", ""),
            ("declined keeps scalar count", [a32, "A" * 16 + "B" * 16, "3", "0", "0"], 0, "r=16", ""),
            ("trap order: lim1 false, lim2 ovf latent", [a32, a32, "4", "32"], 0, "r=0", ""),
            ("trap order: lim1 true, lim2 ovf traps", [a32, a32, "4", "0"], 101, "", "integer overflow"),
        ]
        for label, args, rc, out, err in cases:
            r = run(args)
            if (r.returncode != rc or r.stdout.strip() != out
                    or (err not in r.stderr if err else bool(r.stderr))):
                raise AssertionError(
                    f"runtime {label}: rc={r.returncode} stdout={r.stdout!r} stderr={r.stderr!r}")
        print("checked  runtime: trap order, crossed pairing, declined scalar path")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    guard_source()
    prove_laws()
    check_emitted(args.compiler.resolve())
    print(f"total Z3 proofs: {PROVED}")


if __name__ == "__main__":
    main()
