#!/usr/bin/env python3
"""Wasm32 L4 speed & size regression and chess rules perft benchmark suite.

Verifies:
  1. Minimal exported function .wasm size (< 500 B via W4 reachability compaction).
  2. Zero-frame shadow-stack prologue/epilogue elision (W3) and i32 ref/inout
     pointer promotion + constant offset folding (W1): zero global.get/set ops.
  3. Auto-inlining (W2) of normal small functions, impl methods, ref/inout
     helpers, and early-return helpers, with --release/--no-opt parity.
  4. Value-range & bitwise/non-zero proof propagation (W5): elides provably
     safe loop underflow and fixed-array bounds checks while preserving all
     real overflow, underflow, shift, and out-of-bounds traps.
  5. Same-algorithm @forbid(unsafe) chess rules perft: exact standard node
     counts (startpos d4=197,281, d5=4,865,609; kiwipete d3=97,862,
     d4=4,085,603), compact .wasm size (< 18 KB), and V8 throughput vs an
     optional same-algorithm clang --target=wasm32 -O3 oracle.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MIN_ADD_SRC = """\
export "C" fn add(a: Int, b: Int) -> Int {
  a + b
}
"""

ZERO_FRAME_SRC = """\
struct Pair {
  a: U64
  b: U64
  arr: [U64; 4]
}

export "C" fn leaf_scalar(x: U64, y: U64) -> U64 {
  (x ^ y) + (x & y)
}

fn read_pair(ref p: Pair) -> U64 {
  p.a + p.b + p.arr[0u64] + p.arr[3u64]
}

fn bump_pair(inout p: Pair, delta: U64) {
  p.a = p.a + delta
  p.arr[2u64] = p.arr[2u64] ^ delta
}

export "C" fn leaf_ref_sum(a: U64, b: U64, d: U64) -> U64 {
  var p = Pair(a: a, b: b, arr: [10u64, 20u64, 30u64, 40u64])
  bump_pair(inout p, d)
  read_pair(p) + p.arr[2u64]
}
"""

AUTO_INLINE_SRC = """\
struct Acc {
  v: U64
  scale: U64
}

fn mix_small(x: U64, y: U64) -> U64 {
  (x ^ (y << 3u64)) ^ (x >> 2u64)
}

fn clamp_early(x: U64, hi: U64) -> U64 {
  if x == 0u64 { return 1u64 }
  if x > hi { return hi }
  x
}

fn add_into(inout a: Acc, x: U64) {
  a.v = a.v ^ (x * a.scale)
}

impl Acc {
  fn step(inout self, x: U64) -> U64 {
    let c = clamp_early(x, 100u64)
    add_into(inout self, mix_small(c, self.scale))
    self.v
  }
}

export "C" fn run_inline(n: U64) -> U64 {
  var a = Acc(v: 7u64, scale: 3u64)
  var i: U64 = 0u64
  var out: U64 = 0u64
  while i < n {
    out = out ^ a.step(i)
    i = i + 1u64
  }
  out
}
"""

RANGE_PROOF_SRC = """\
use std.rt (ctz, to_u64, wrapping_add)

fn sum_bits_inner(bb_in: U64, ref tbl: [U64; 64], x: U64, y: U64) -> U64 {
  var bb = bb_in
  var sum: U64 = 0u64
  while bb != 0u64 {
    let sq = to_u64(ctz(bb))
    bb = bb & (bb - 1u64)
    sum = wrapping_add(sum, tbl[sq])
  }
  let idx = (x & 7u64) * 8u64 + (y & 7u64)
  wrapping_add(sum, tbl[idx])
}

export "C" fn sum_bits(bb: U64, x: U64, y: U64) -> U64 {
  var tbl: [U64; 64] = [0u64; 64]
  var i: U64 = 0u64
  while i < 64u64 {
    tbl[i] = i * 3u64 + 1u64
    i = i + 1u64
  }
  sum_bits_inner(bb, tbl, x, y)
}

export "C" fn leaf_bitloop(bb_in: U64, x: U64, y: U64) -> U64 {
  var bb = bb_in
  var acc: U64 = 0u64
  while bb != 0u64 {
    let sq = to_u64(ctz(bb))
    bb = bb & (bb - 1u64)
    acc = acc ^ (1u64 << sq) ^ ((x & 7u64) * 8u64 + (y & 7u64))
  }
  acc
}
"""

TRAP_TESTS = {
    "underflow_u64": """\
export "C" fn run(x: U64) -> U64 {
  x - 1u64
}
""",
    "oob_ctz_zero": """\
use std.rt (ctz, to_u64)
export "C" fn run(bb: U64) -> U64 {
  let tbl: [U64; 64] = [7u64; 64]
  let sq = to_u64(ctz(bb))
  tbl[sq]
}
""",
    "bad_shift_64": """\
export "C" fn run(s: U64) -> U64 {
  1u64 << s
}
""",
    "signed_overflow": """\
export "C" fn run(x: Int) -> Int {
  x + 1
}
""",
}

CHESS_SWT_SRC = """\
@forbid(unsafe)
module chess_perft

use std.rt (ctz, clz, to_u64, to_u32, to_u8)

const WP: U64 = 0u64
const WN: U64 = 1u64
const WB: U64 = 2u64
const WR: U64 = 3u64
const WQ: U64 = 4u64
const WK: U64 = 5u64
const BP: U64 = 6u64
const BN: U64 = 7u64
const BB: U64 = 8u64
const BR: U64 = 9u64
const BQ: U64 = 10u64
const BK: U64 = 11u64
const EMPTY: U64 = 12u64
const EMPTY_U8: U8 = 12u8

const MF_QUIET: U32 = 0u32
const MF_DBL_PAWN: U32 = 1u32
const MF_CASTLE_K: U32 = 2u32
const MF_CASTLE_Q: U32 = 3u32
const MF_CAPTURE: U32 = 4u32
const MF_EP: U32 = 5u32
const MF_PROMO_N: U32 = 8u32
const MF_PROMO_B: U32 = 9u32
const MF_PROMO_R: U32 = 10u32
const MF_PROMO_Q: U32 = 11u32
const MF_PCAP_N: U32 = 12u32
const MF_PCAP_B: U32 = 13u32
const MF_PCAP_R: U32 = 14u32
const MF_PCAP_Q: U32 = 15u32

const ALL_ONES: U64 = 18446744073709551615u64
const TOP_BIT: U64 = 9223372036854775808u64

struct Tables {
  knight: [U64; 64]
  king: [U64; 64]
  pawn_w: [U64; 64]
  pawn_b: [U64; 64]
  ray_n: [U64; 64]
  ray_s: [U64; 64]
  ray_e: [U64; 64]
  ray_w: [U64; 64]
  ray_ne: [U64; 64]
  ray_nw: [U64; 64]
  ray_se: [U64; 64]
  ray_sw: [U64; 64]
  castle_mask: [U64; 64]
}

struct Board {
  bb: [U64; 12]
  occ: [U64; 3]
  side: U64
  castle: U64
  ep_sq: U64
  piece_on: [U8; 64]
}

struct Undo {
  castle: U64
  ep_sq: U64
  captured: U64
}

fn enc_move(from: U64, to: U64, flags: U32) -> U32 {
  to_u32(from | (to << 6u64) | (to_u64(flags) << 12u64))
}

fn init_tables(inout t: Tables) {
  let kr = [-2, -2, -1, -1, 1, 1, 2, 2]
  let kf = [-1, 1, -2, 2, -2, 2, -1, 1]
  var sq: Int = 0
  while sq < 64 {
    let r = sq >> 3
    let f = sq & 7
    let usq = to_u64(sq)

    var k: U64 = 0u64
    var i: Int = 0
    while i < 8 {
      let nr = r + kr[i]
      let nf = f + kf[i]
      if nr >= 0 && nr < 8 && nf >= 0 && nf < 8 {
        k = k | (1u64 << to_u64(nr * 8 + nf))
      }
      i += 1
    }
    t.knight[usq] = k

    var kg: U64 = 0u64
    var dr: Int = -1
    while dr <= 1 {
      var df: Int = -1
      while df <= 1 {
        if dr != 0 || df != 0 {
          let nr = r + dr
          let nf = f + df
          if nr >= 0 && nr < 8 && nf >= 0 && nf < 8 {
            kg = kg | (1u64 << to_u64(nr * 8 + nf))
          }
        }
        df += 1
      }
      dr += 1
    }
    t.king[usq] = kg

    var pw: U64 = 0u64
    var pb: U64 = 0u64
    if r < 7 {
      if f > 0 { pw = pw | (1u64 << to_u64((r + 1) * 8 + (f - 1))) }
      if f < 7 { pw = pw | (1u64 << to_u64((r + 1) * 8 + (f + 1))) }
    }
    if r > 0 {
      if f > 0 { pb = pb | (1u64 << to_u64((r - 1) * 8 + (f - 1))) }
      if f < 7 { pb = pb | (1u64 << to_u64((r - 1) * 8 + (f + 1))) }
    }
    t.pawn_w[usq] = pw
    t.pawn_b[usq] = pb

    var rn: U64 = 0u64
    var nr = r + 1
    while nr < 8 { rn = rn | (1u64 << to_u64(nr * 8 + f)); nr += 1 }
    var rs: U64 = 0u64
    nr = r - 1
    while nr >= 0 { rs = rs | (1u64 << to_u64(nr * 8 + f)); nr -= 1 }
    var re: U64 = 0u64
    var nf = f + 1
    while nf < 8 { re = re | (1u64 << to_u64(r * 8 + nf)); nf += 1 }
    var rw: U64 = 0u64
    nf = f - 1
    while nf >= 0 { rw = rw | (1u64 << to_u64(r * 8 + nf)); nf -= 1 }
    var rne: U64 = 0u64
    nr = r + 1; nf = f + 1
    while nr < 8 && nf < 8 { rne = rne | (1u64 << to_u64(nr * 8 + nf)); nr += 1; nf += 1 }
    var rnw: U64 = 0u64
    nr = r + 1; nf = f - 1
    while nr < 8 && nf >= 0 { rnw = rnw | (1u64 << to_u64(nr * 8 + nf)); nr += 1; nf -= 1 }
    var rse: U64 = 0u64
    nr = r - 1; nf = f + 1
    while nr >= 0 && nf < 8 { rse = rse | (1u64 << to_u64(nr * 8 + nf)); nr -= 1; nf += 1 }
    var rsw: U64 = 0u64
    nr = r - 1; nf = f - 1
    while nr >= 0 && nf >= 0 { rsw = rsw | (1u64 << to_u64(nr * 8 + nf)); nr -= 1; nf -= 1 }

    t.ray_n[usq] = rn
    t.ray_s[usq] = rs
    t.ray_e[usq] = re
    t.ray_w[usq] = rw
    t.ray_ne[usq] = rne
    t.ray_nw[usq] = rnw
    t.ray_se[usq] = rse
    t.ray_sw[usq] = rsw

    var cm: U64 = 15u64
    if sq == 0 { cm = 13u64 }
    else if sq == 4 { cm = 12u64 }
    else if sq == 7 { cm = 14u64 }
    else if sq == 56 { cm = 7u64 }
    else if sq == 60 { cm = 3u64 }
    else if sq == 63 { cm = 11u64 }
    t.castle_mask[usq] = cm

    sq += 1
  }
}

impl Tables {
  fn rook_attacks(ref self, sq: U64, occ: U64) -> U64 {
    var an = self.ray_n[sq]
    let bn = (an & occ) | TOP_BIT
    an = an ^ self.ray_n[to_u64(ctz(bn))]

    var ae = self.ray_e[sq]
    let be = (ae & occ) | TOP_BIT
    ae = ae ^ self.ray_e[to_u64(ctz(be))]

    var as_ = self.ray_s[sq]
    let bs = (as_ & occ) | 1u64
    as_ = as_ ^ self.ray_s[63u64 - to_u64(clz(bs))]

    var aw = self.ray_w[sq]
    let bw = (aw & occ) | 1u64
    aw = aw ^ self.ray_w[63u64 - to_u64(clz(bw))]

    an | ae | as_ | aw
  }

  fn bishop_attacks(ref self, sq: U64, occ: U64) -> U64 {
    var ane = self.ray_ne[sq]
    let bne = (ane & occ) | TOP_BIT
    ane = ane ^ self.ray_ne[to_u64(ctz(bne))]

    var anw = self.ray_nw[sq]
    let bnw = (anw & occ) | TOP_BIT
    anw = anw ^ self.ray_nw[to_u64(ctz(bnw))]

    var ase = self.ray_se[sq]
    let bse = (ase & occ) | 1u64
    ase = ase ^ self.ray_se[63u64 - to_u64(clz(bse))]

    var asw = self.ray_sw[sq]
    let bsw = (asw & occ) | 1u64
    asw = asw ^ self.ray_sw[63u64 - to_u64(clz(bsw))]

    ane | anw | ase | asw
  }

  fn ray_between(ref self, sq1: U64, sq2: U64) -> U64 {
    let bit2 = 1u64 << sq2
    if (self.ray_n[sq1] & bit2) != 0u64 { return self.ray_n[sq1] ^ self.ray_n[sq2] }
    if (self.ray_s[sq1] & bit2) != 0u64 { return self.ray_s[sq1] ^ self.ray_s[sq2] }
    if (self.ray_e[sq1] & bit2) != 0u64 { return self.ray_e[sq1] ^ self.ray_e[sq2] }
    if (self.ray_w[sq1] & bit2) != 0u64 { return self.ray_w[sq1] ^ self.ray_w[sq2] }
    if (self.ray_ne[sq1] & bit2) != 0u64 { return self.ray_ne[sq1] ^ self.ray_ne[sq2] }
    if (self.ray_nw[sq1] & bit2) != 0u64 { return self.ray_nw[sq1] ^ self.ray_nw[sq2] }
    if (self.ray_se[sq1] & bit2) != 0u64 { return self.ray_se[sq1] ^ self.ray_se[sq2] }
    if (self.ray_sw[sq1] & bit2) != 0u64 { return self.ray_sw[sq1] ^ self.ray_sw[sq2] }
    bit2
  }

  fn ray_line(ref self, sq1: U64, sq2: U64) -> U64 {
    let bit1 = 1u64 << sq1
    let bit2 = 1u64 << sq2
    if ((self.ray_n[sq1] | self.ray_s[sq1]) & bit2) != 0u64 {
      return self.ray_n[sq1] | self.ray_s[sq1] | bit1
    }
    if ((self.ray_e[sq1] | self.ray_w[sq1]) & bit2) != 0u64 {
      return self.ray_e[sq1] | self.ray_w[sq1] | bit1
    }
    if ((self.ray_ne[sq1] | self.ray_sw[sq1]) & bit2) != 0u64 {
      return self.ray_ne[sq1] | self.ray_sw[sq1] | bit1
    }
    if ((self.ray_nw[sq1] | self.ray_se[sq1]) & bit2) != 0u64 {
      return self.ray_nw[sq1] | self.ray_se[sq1] | bit1
    }
    0u64
  }
}

fn is_attacked_by(ref b: Board, ref t: Tables, sq: U64, by_side: U64, occ: U64) -> Bool {
  let base = by_side * 6u64
  let patk = if by_side == 0u64 { t.pawn_b[sq] } else { t.pawn_w[sq] }
  if (patk & b.bb[base]) != 0u64 { return true }
  if (t.knight[sq] & b.bb[base + 1u64]) != 0u64 { return true }
  if (t.king[sq] & b.bb[base + 5u64]) != 0u64 { return true }
  let diag = b.bb[base + 2u64] | b.bb[base + 4u64]
  if diag != 0u64 && (t.bishop_attacks(sq, occ) & diag) != 0u64 { return true }
  let orth = b.bb[base + 3u64] | b.bb[base + 4u64]
  if orth != 0u64 && (t.rook_attacks(sq, occ) & orth) != 0u64 { return true }
  false
}

fn gen_legal_moves(ref b: Board, ref t: Tables, inout moves: [U32; 256]) -> U64 {
  let us = b.side
  let them = us ^ 1u64
  let ub = us * 6u64
  let tb = them * 6u64
  let us_occ = b.occ[us]
  let them_occ = b.occ[them]
  let all_occ = b.occ[2u64]
  let ksq = to_u64(ctz(b.bb[ub + 5u64]))
  let kbit = 1u64 << ksq
  let occ_no_k = all_occ ^ kbit

  let them_p = b.bb[tb]
  let them_n = b.bb[tb + 1u64]
  let them_b = b.bb[tb + 2u64]
  let them_r = b.bb[tb + 3u64]
  let them_q = b.bb[tb + 4u64]
  let them_diag = them_b | them_q
  let them_orth = them_r | them_q

  let patk_k = if us == 0u64 { t.pawn_w[ksq] } else { t.pawn_b[ksq] }
  var checkers = (patk_k & them_p) | (t.knight[ksq] & them_n)
  let k_diag_atk = t.bishop_attacks(ksq, all_occ)
  let k_orth_atk = t.rook_attacks(ksq, all_occ)
  checkers = checkers | (k_diag_atk & them_diag) | (k_orth_atk & them_orth)

  var count: U64 = 0u64

  var kmoves = t.king[ksq] & (us_occ ^ ALL_ONES)
  while kmoves != 0u64 {
    let to = to_u64(ctz(kmoves))
    kmoves = kmoves & (kmoves - 1u64)
    if !is_attacked_by(b, t, to, them, occ_no_k) {
      let fl = if ((1u64 << to) & them_occ) != 0u64 { MF_CAPTURE } else { MF_QUIET }
      moves[count] = enc_move(ksq, to, fl)
      count += 1u64
    }
  }

  if checkers != 0u64 && (checkers & (checkers - 1u64)) != 0u64 {
    return count
  }

  var check_mask = ALL_ONES
  if checkers != 0u64 {
    let csq = to_u64(ctz(checkers))
    check_mask = t.ray_between(ksq, csq)
  }

  var pinned_d: U64 = 0u64
  var pinners_d = t.bishop_attacks(ksq, them_occ) & them_diag
  while pinners_d != 0u64 {
    let psq = to_u64(ctz(pinners_d))
    pinners_d = pinners_d & (pinners_d - 1u64)
    let btw = t.ray_between(ksq, psq) & ((1u64 << psq) ^ ALL_ONES)
    let blockers = btw & us_occ
    if blockers != 0u64 && (blockers & (blockers - 1u64)) == 0u64 {
      pinned_d = pinned_d | blockers
    }
  }
  var pinned_o: U64 = 0u64
  var pinners_o = t.rook_attacks(ksq, them_occ) & them_orth
  while pinners_o != 0u64 {
    let psq = to_u64(ctz(pinners_o))
    pinners_o = pinners_o & (pinners_o - 1u64)
    let btw = t.ray_between(ksq, psq) & ((1u64 << psq) ^ ALL_ONES)
    let blockers = btw & us_occ
    if blockers != 0u64 && (blockers & (blockers - 1u64)) == 0u64 {
      pinned_o = pinned_o | blockers
    }
  }
  let pinned = pinned_d | pinned_o

  if checkers == 0u64 {
    if us == 0u64 {
      if (b.castle & 1u64) != 0u64 && (all_occ & 96u64) == 0u64 {
        if !is_attacked_by(b, t, 5u64, 1u64, all_occ) && !is_attacked_by(b, t, 6u64, 1u64, all_occ) {
          moves[count] = enc_move(4u64, 6u64, MF_CASTLE_K)
          count += 1u64
        }
      }
      if (b.castle & 2u64) != 0u64 && (all_occ & 14u64) == 0u64 {
        if !is_attacked_by(b, t, 3u64, 1u64, all_occ) && !is_attacked_by(b, t, 2u64, 1u64, all_occ) {
          moves[count] = enc_move(4u64, 2u64, MF_CASTLE_Q)
          count += 1u64
        }
      }
    } else {
      if (b.castle & 4u64) != 0u64 && (all_occ & 6917529027641081856u64) == 0u64 {
        if !is_attacked_by(b, t, 61u64, 0u64, all_occ) && !is_attacked_by(b, t, 62u64, 0u64, all_occ) {
          moves[count] = enc_move(60u64, 62u64, MF_CASTLE_K)
          count += 1u64
        }
      }
      if (b.castle & 8u64) != 0u64 && (all_occ & 1008806316530991104u64) == 0u64 {
        if !is_attacked_by(b, t, 59u64, 0u64, all_occ) && !is_attacked_by(b, t, 58u64, 0u64, all_occ) {
          moves[count] = enc_move(60u64, 58u64, MF_CASTLE_Q)
          count += 1u64
        }
      }
    }
  }

  let pawns = b.bb[ub]
  let empty = all_occ ^ ALL_ONES
  if us == 0u64 {
    var p = pawns
    while p != 0u64 {
      let from = to_u64(ctz(p))
      p = p & (p - 1u64)
      let fbit = 1u64 << from
      let pin_mask = if (pinned & fbit) != 0u64 { t.ray_line(ksq, from) } else { ALL_ONES }
      let allowed = check_mask & pin_mask
      let to1 = from + 8u64
      let b1 = 1u64 << to1
      if (b1 & empty) != 0u64 {
        if (b1 & allowed) != 0u64 {
          if to1 >= 56u64 {
            moves[count] = enc_move(from, to1, MF_PROMO_Q); count += 1u64
            moves[count] = enc_move(from, to1, MF_PROMO_R); count += 1u64
            moves[count] = enc_move(from, to1, MF_PROMO_B); count += 1u64
            moves[count] = enc_move(from, to1, MF_PROMO_N); count += 1u64
          } else {
            moves[count] = enc_move(from, to1, MF_QUIET); count += 1u64
          }
        }
        if from < 16u64 {
          let to2 = from + 16u64
          let b2 = 1u64 << to2
          if (b2 & empty & allowed) != 0u64 {
            moves[count] = enc_move(from, to2, MF_DBL_PAWN); count += 1u64
          }
        }
      }
      var caps = t.pawn_w[from] & them_occ & allowed
      while caps != 0u64 {
        let to = to_u64(ctz(caps))
        caps = caps & (caps - 1u64)
        if to >= 56u64 {
          moves[count] = enc_move(from, to, MF_PCAP_Q); count += 1u64
          moves[count] = enc_move(from, to, MF_PCAP_R); count += 1u64
          moves[count] = enc_move(from, to, MF_PCAP_B); count += 1u64
          moves[count] = enc_move(from, to, MF_PCAP_N); count += 1u64
        } else {
          moves[count] = enc_move(from, to, MF_CAPTURE); count += 1u64
        }
      }
    }
    if b.ep_sq < 64u64 {
      let ep = b.ep_sq
      var ep_froms = t.pawn_b[ep] & pawns
      while ep_froms != 0u64 {
        let from = to_u64(ctz(ep_froms))
        ep_froms = ep_froms & (ep_froms - 1u64)
        let cap_sq = ep - 8u64
        let new_occ = (all_occ ^ (1u64 << from) ^ (1u64 << cap_sq)) | (1u64 << ep)
        var ep_ok = true
        if (t.pawn_w[ksq] & (them_p ^ (1u64 << cap_sq))) != 0u64 { ep_ok = false }
        else if (t.knight[ksq] & them_n) != 0u64 { ep_ok = false }
        else if (t.bishop_attacks(ksq, new_occ) & them_diag) != 0u64 { ep_ok = false }
        else if (t.rook_attacks(ksq, new_occ) & them_orth) != 0u64 { ep_ok = false }
        if ep_ok {
          moves[count] = enc_move(from, ep, MF_EP); count += 1u64
        }
      }
    }
  } else {
    var p = pawns
    while p != 0u64 {
      let from = to_u64(ctz(p))
      p = p & (p - 1u64)
      let fbit = 1u64 << from
      let pin_mask = if (pinned & fbit) != 0u64 { t.ray_line(ksq, from) } else { ALL_ONES }
      let allowed = check_mask & pin_mask
      let to1 = from - 8u64
      let b1 = 1u64 << to1
      if (b1 & empty) != 0u64 {
        if (b1 & allowed) != 0u64 {
          if to1 < 8u64 {
            moves[count] = enc_move(from, to1, MF_PROMO_Q); count += 1u64
            moves[count] = enc_move(from, to1, MF_PROMO_R); count += 1u64
            moves[count] = enc_move(from, to1, MF_PROMO_B); count += 1u64
            moves[count] = enc_move(from, to1, MF_PROMO_N); count += 1u64
          } else {
            moves[count] = enc_move(from, to1, MF_QUIET); count += 1u64
          }
        }
        if from >= 48u64 {
          let to2 = from - 16u64
          let b2 = 1u64 << to2
          if (b2 & empty & allowed) != 0u64 {
            moves[count] = enc_move(from, to2, MF_DBL_PAWN); count += 1u64
          }
        }
      }
      var caps = t.pawn_b[from] & them_occ & allowed
      while caps != 0u64 {
        let to = to_u64(ctz(caps))
        caps = caps & (caps - 1u64)
        if to < 8u64 {
          moves[count] = enc_move(from, to, MF_PCAP_Q); count += 1u64
          moves[count] = enc_move(from, to, MF_PCAP_R); count += 1u64
          moves[count] = enc_move(from, to, MF_PCAP_B); count += 1u64
          moves[count] = enc_move(from, to, MF_PCAP_N); count += 1u64
        } else {
          moves[count] = enc_move(from, to, MF_CAPTURE); count += 1u64
        }
      }
    }
    if b.ep_sq < 64u64 {
      let ep = b.ep_sq
      var ep_froms = t.pawn_w[ep] & pawns
      while ep_froms != 0u64 {
        let from = to_u64(ctz(ep_froms))
        ep_froms = ep_froms & (ep_froms - 1u64)
        let cap_sq = ep + 8u64
        let new_occ = (all_occ ^ (1u64 << from) ^ (1u64 << cap_sq)) | (1u64 << ep)
        var ep_ok = true
        if (t.pawn_b[ksq] & (them_p ^ (1u64 << cap_sq))) != 0u64 { ep_ok = false }
        else if (t.knight[ksq] & them_n) != 0u64 { ep_ok = false }
        else if (t.bishop_attacks(ksq, new_occ) & them_diag) != 0u64 { ep_ok = false }
        else if (t.rook_attacks(ksq, new_occ) & them_orth) != 0u64 { ep_ok = false }
        if ep_ok {
          moves[count] = enc_move(from, ep, MF_EP); count += 1u64
        }
      }
    }
  }

  var knights = b.bb[ub + 1u64] & (pinned ^ ALL_ONES)
  let target_mask = check_mask & (us_occ ^ ALL_ONES)
  while knights != 0u64 {
    let from = to_u64(ctz(knights))
    knights = knights & (knights - 1u64)
    var atk = t.knight[from] & target_mask
    while atk != 0u64 {
      let to = to_u64(ctz(atk))
      atk = atk & (atk - 1u64)
      let fl = if ((1u64 << to) & them_occ) != 0u64 { MF_CAPTURE } else { MF_QUIET }
      moves[count] = enc_move(from, to, fl)
      count += 1u64
    }
  }

  var diags = b.bb[ub + 2u64] | b.bb[ub + 4u64]
  while diags != 0u64 {
    let from = to_u64(ctz(diags))
    diags = diags & (diags - 1u64)
    let fbit = 1u64 << from
    if (pinned_o & fbit) != 0u64 { continue }
    var mask = target_mask
    if (pinned_d & fbit) != 0u64 { mask = mask & t.ray_line(ksq, from) }
    var atk = t.bishop_attacks(from, all_occ) & mask
    while atk != 0u64 {
      let to = to_u64(ctz(atk))
      atk = atk & (atk - 1u64)
      let fl = if ((1u64 << to) & them_occ) != 0u64 { MF_CAPTURE } else { MF_QUIET }
      moves[count] = enc_move(from, to, fl)
      count += 1u64
    }
  }

  var orths = b.bb[ub + 3u64] | b.bb[ub + 4u64]
  while orths != 0u64 {
    let from = to_u64(ctz(orths))
    orths = orths & (orths - 1u64)
    let fbit = 1u64 << from
    if (pinned_d & fbit) != 0u64 { continue }
    var mask = target_mask
    if (pinned_o & fbit) != 0u64 { mask = mask & t.ray_line(ksq, from) }
    var atk = t.rook_attacks(from, all_occ) & mask
    while atk != 0u64 {
      let to = to_u64(ctz(atk))
      atk = atk & (atk - 1u64)
      let fl = if ((1u64 << to) & them_occ) != 0u64 { MF_CAPTURE } else { MF_QUIET }
      moves[count] = enc_move(from, to, fl)
      count += 1u64
    }
  }

  count
}

impl Board {
  fn make_move(inout self, ref t: Tables, mv: U32) -> Undo {
    let mv64 = to_u64(mv)
    let from = mv64 & 63u64
    let to = (mv64 >> 6u64) & 63u64
    let flags = to_u32((mv64 >> 12u64) & 15u64)
    let us = self.side
    let them = us ^ 1u64
    let pc = to_u64(self.piece_on[from])
    let cap = to_u64(self.piece_on[to])

    let u = Undo(castle: self.castle, ep_sq: self.ep_sq, captured: cap)

    let fbit = 1u64 << from
    let tbit = 1u64 << to
    let ft = fbit ^ tbit

    self.bb[pc] = self.bb[pc] ^ ft
    self.occ[us] = self.occ[us] ^ ft
    self.piece_on[from] = EMPTY_U8
    self.piece_on[to] = to_u8(pc)

    if cap != EMPTY {
      self.bb[cap] = self.bb[cap] ^ tbit
      self.occ[them] = self.occ[them] ^ tbit
    }

    self.ep_sq = 64u64
    self.castle = self.castle & t.castle_mask[from] & t.castle_mask[to]

    if flags == MF_DBL_PAWN {
      self.ep_sq = if us == 0u64 { from + 8u64 } else { from - 8u64 }
    } else if flags == MF_EP {
      let cap_sq = if us == 0u64 { to - 8u64 } else { to + 8u64 }
      let cbit = 1u64 << cap_sq
      let ep_pc = them * 6u64
      self.bb[ep_pc] = self.bb[ep_pc] ^ cbit
      self.occ[them] = self.occ[them] ^ cbit
      self.piece_on[cap_sq] = EMPTY_U8
    } else if flags == MF_CASTLE_K {
      let rfrom = if us == 0u64 { 7u64 } else { 63u64 }
      let rto = if us == 0u64 { 5u64 } else { 61u64 }
      let rft = (1u64 << rfrom) ^ (1u64 << rto)
      let rpc = us * 6u64 + 3u64
      self.bb[rpc] = self.bb[rpc] ^ rft
      self.occ[us] = self.occ[us] ^ rft
      self.piece_on[rfrom] = EMPTY_U8
      self.piece_on[rto] = to_u8(rpc)
    } else if flags == MF_CASTLE_Q {
      let rfrom = if us == 0u64 { 0u64 } else { 56u64 }
      let rto = if us == 0u64 { 3u64 } else { 59u64 }
      let rft = (1u64 << rfrom) ^ (1u64 << rto)
      let rpc = us * 6u64 + 3u64
      self.bb[rpc] = self.bb[rpc] ^ rft
      self.occ[us] = self.occ[us] ^ rft
      self.piece_on[rfrom] = EMPTY_U8
      self.piece_on[rto] = to_u8(rpc)
    } else if flags >= MF_PROMO_N {
      let promo_kind = (to_u64(flags) & 3u64) + 1u64
      let ppc = us * 6u64 + promo_kind
      self.bb[pc] = self.bb[pc] ^ tbit
      self.bb[ppc] = self.bb[ppc] ^ tbit
      self.piece_on[to] = to_u8(ppc)
    }

    self.occ[2u64] = self.occ[0u64] | self.occ[1u64]
    self.side = them
    u
  }

  fn unmake_move(inout self, mv: U32, u: Undo) {
    let them = self.side
    let us = them ^ 1u64
    self.side = us
    self.castle = u.castle
    self.ep_sq = u.ep_sq

    let mv64 = to_u64(mv)
    let from = mv64 & 63u64
    let to = (mv64 >> 6u64) & 63u64
    let flags = to_u32((mv64 >> 12u64) & 15u64)
    let fbit = 1u64 << from
    let tbit = 1u64 << to

    if flags >= MF_PROMO_N {
      let ppc = to_u64(self.piece_on[to])
      let pawn = us * 6u64
      self.bb[ppc] = self.bb[ppc] ^ tbit
      self.bb[pawn] = self.bb[pawn] ^ fbit
      self.occ[us] = self.occ[us] ^ fbit ^ tbit
      self.piece_on[from] = to_u8(pawn)
      self.piece_on[to] = to_u8(u.captured)
    } else {
      let pc = to_u64(self.piece_on[to])
      let ft = fbit ^ tbit
      self.bb[pc] = self.bb[pc] ^ ft
      self.occ[us] = self.occ[us] ^ ft
      self.piece_on[from] = to_u8(pc)
      self.piece_on[to] = to_u8(u.captured)
    }

    if u.captured != EMPTY {
      self.bb[u.captured] = self.bb[u.captured] ^ tbit
      self.occ[them] = self.occ[them] ^ tbit
    }

    if flags == MF_EP {
      let cap_sq = if us == 0u64 { to - 8u64 } else { to + 8u64 }
      let cbit = 1u64 << cap_sq
      let ep_pc = them * 6u64
      self.bb[ep_pc] = self.bb[ep_pc] ^ cbit
      self.occ[them] = self.occ[them] ^ cbit
      self.piece_on[cap_sq] = to_u8(ep_pc)
    } else if flags == MF_CASTLE_K {
      let rfrom = if us == 0u64 { 7u64 } else { 63u64 }
      let rto = if us == 0u64 { 5u64 } else { 61u64 }
      let rft = (1u64 << rfrom) ^ (1u64 << rto)
      let rpc = us * 6u64 + 3u64
      self.bb[rpc] = self.bb[rpc] ^ rft
      self.occ[us] = self.occ[us] ^ rft
      self.piece_on[rfrom] = to_u8(rpc)
      self.piece_on[rto] = EMPTY_U8
    } else if flags == MF_CASTLE_Q {
      let rfrom = if us == 0u64 { 0u64 } else { 56u64 }
      let rto = if us == 0u64 { 3u64 } else { 59u64 }
      let rft = (1u64 << rfrom) ^ (1u64 << rto)
      let rpc = us * 6u64 + 3u64
      self.bb[rpc] = self.bb[rpc] ^ rft
      self.occ[us] = self.occ[us] ^ rft
      self.piece_on[rfrom] = to_u8(rpc)
      self.piece_on[rto] = EMPTY_U8
    }

    self.occ[2u64] = self.occ[0u64] | self.occ[1u64]
  }
}

fn perft_rec(inout b: Board, ref t: Tables, depth: U64) -> U64 {
  var moves: [U32; 256] = [0u32; 256]
  let n = gen_legal_moves(b, t, inout moves)
  if depth <= 1u64 { return n }
  var nodes: U64 = 0u64
  var i: U64 = 0u64
  while i < n {
    let mv = moves[i]
    let u = b.make_move(t, mv)
    nodes += perft_rec(inout b, t, depth - 1u64)
    b.unmake_move(mv, u)
    i += 1u64
  }
  nodes
}

fn empty_tables() -> Tables {
  Tables(
    knight: [0u64; 64], king: [0u64; 64],
    pawn_w: [0u64; 64], pawn_b: [0u64; 64],
    ray_n: [0u64; 64], ray_s: [0u64; 64],
    ray_e: [0u64; 64], ray_w: [0u64; 64],
    ray_ne: [0u64; 64], ray_nw: [0u64; 64],
    ray_se: [0u64; 64], ray_sw: [0u64; 64],
    castle_mask: [0u64; 64]
  )
}

fn empty_board() -> Board {
  Board(
    bb: [0u64; 12], occ: [0u64; 3],
    side: 0u64, castle: 0u64, ep_sq: 64u64,
    piece_on: [12u8; 64]
  )
}

fn put_piece(inout b: Board, pc: U64, sq: U64) {
  let bit = 1u64 << sq
  b.bb[pc] = b.bb[pc] | bit
  let c = if pc >= 6u64 { 1u64 } else { 0u64 }
  b.occ[c] = b.occ[c] | bit
  b.occ[2u64] = b.occ[2u64] | bit
  b.piece_on[sq] = to_u8(pc)
}

fn setup_startpos(inout b: Board) {
  var f: U64 = 0u64
  while f < 8u64 {
    put_piece(inout b, WP, 8u64 + f)
    put_piece(inout b, BP, 48u64 + f)
    f += 1u64
  }
  put_piece(inout b, WR, 0u64); put_piece(inout b, WN, 1u64); put_piece(inout b, WB, 2u64); put_piece(inout b, WQ, 3u64)
  put_piece(inout b, WK, 4u64); put_piece(inout b, WB, 5u64); put_piece(inout b, WN, 6u64); put_piece(inout b, WR, 7u64)
  put_piece(inout b, BR, 56u64); put_piece(inout b, BN, 57u64); put_piece(inout b, BB, 58u64); put_piece(inout b, BQ, 59u64)
  put_piece(inout b, BK, 60u64); put_piece(inout b, BB, 61u64); put_piece(inout b, BN, 62u64); put_piece(inout b, BR, 63u64)
  b.side = 0u64
  b.castle = 15u64
  b.ep_sq = 64u64
}

fn setup_kiwipete(inout b: Board) {
  put_piece(inout b, WR, 0u64); put_piece(inout b, WK, 4u64); put_piece(inout b, WR, 7u64)
  put_piece(inout b, WP, 8u64); put_piece(inout b, WP, 9u64); put_piece(inout b, WP, 10u64)
  put_piece(inout b, WB, 11u64); put_piece(inout b, WB, 12u64)
  put_piece(inout b, WP, 13u64); put_piece(inout b, WP, 14u64); put_piece(inout b, WP, 15u64)
  put_piece(inout b, WN, 18u64); put_piece(inout b, WQ, 21u64); put_piece(inout b, BP, 23u64)
  put_piece(inout b, BP, 25u64); put_piece(inout b, WP, 28u64)
  put_piece(inout b, WP, 35u64); put_piece(inout b, WN, 36u64)
  put_piece(inout b, BB, 40u64); put_piece(inout b, BN, 41u64); put_piece(inout b, BP, 44u64)
  put_piece(inout b, BN, 45u64); put_piece(inout b, BP, 46u64)
  put_piece(inout b, BP, 48u64); put_piece(inout b, BP, 50u64); put_piece(inout b, BP, 51u64)
  put_piece(inout b, BQ, 52u64); put_piece(inout b, BP, 53u64); put_piece(inout b, BB, 54u64)
  put_piece(inout b, BR, 56u64); put_piece(inout b, BK, 60u64); put_piece(inout b, BR, 63u64)
  b.side = 0u64
  b.castle = 15u64
  b.ep_sq = 64u64
}

export "C" fn perft_startpos(depth: U64) -> U64 {
  if depth == 0u64 { return 1u64 }
  var t = empty_tables()
  init_tables(inout t)
  var b = empty_board()
  setup_startpos(inout b)
  perft_rec(inout b, t, depth)
}

export "C" fn perft_kiwipete(depth: U64) -> U64 {
  if depth == 0u64 { return 1u64 }
  var t = empty_tables()
  init_tables(inout t)
  var b = empty_board()
  setup_kiwipete(inout b)
  perft_rec(inout b, t, depth)
}
"""

CHESS_C_SRC = """\
#include <stdint.h>

#define WP 0ULL
#define WN 1ULL
#define WB 2ULL
#define WR 3ULL
#define WQ 4ULL
#define WK 5ULL
#define BP 6ULL
#define BN 7ULL
#define BB 8ULL
#define BR 9ULL
#define BQ 10ULL
#define BK 11ULL
#define EMPTY 12ULL

#define MF_QUIET    0u
#define MF_DBL_PAWN 1u
#define MF_CASTLE_K 2u
#define MF_CASTLE_Q 3u
#define MF_CAPTURE  4u
#define MF_EP       5u
#define MF_PROMO_N  8u
#define MF_PROMO_B  9u
#define MF_PROMO_R  10u
#define MF_PROMO_Q  11u
#define MF_PCAP_N   12u
#define MF_PCAP_B   13u
#define MF_PCAP_R   14u
#define MF_PCAP_Q   15u

typedef struct {
    uint64_t knight[64];
    uint64_t king[64];
    uint64_t pawn_w[64];
    uint64_t pawn_b[64];
    uint64_t ray_n[64];
    uint64_t ray_s[64];
    uint64_t ray_e[64];
    uint64_t ray_w[64];
    uint64_t ray_ne[64];
    uint64_t ray_nw[64];
    uint64_t ray_se[64];
    uint64_t ray_sw[64];
    uint64_t castle_mask[64];
} Tables;

typedef struct {
    uint64_t bb[12];
    uint64_t occ[3];
    uint64_t side;
    uint64_t castle;
    uint64_t ep_sq;
    uint8_t piece_on[64];
} Board;

typedef struct {
    uint64_t castle;
    uint64_t ep_sq;
    uint64_t captured;
} Undo;

static inline uint64_t ctz64(uint64_t x) { return (uint64_t)__builtin_ctzll(x); }
static inline uint64_t clz64(uint64_t x) { return (uint64_t)__builtin_clzll(x); }

static uint32_t enc_move(uint64_t from, uint64_t to, uint32_t flags) {
    return (uint32_t)(from | (to << 6) | ((uint64_t)flags << 12));
}

static void init_tables(Tables *t) {
    int kr[8] = {-2, -2, -1, -1, 1, 1, 2, 2};
    int kf[8] = {-1, 1, -2, 2, -2, 2, -1, 1};
    for (int sq = 0; sq < 64; sq++) {
        int r = sq >> 3;
        int f = sq & 7;
        uint64_t k = 0;
        for (int i = 0; i < 8; i++) {
            int nr = r + kr[i], nf = f + kf[i];
            if (nr >= 0 && nr < 8 && nf >= 0 && nf < 8)
                k |= 1ULL << (nr * 8 + nf);
        }
        t->knight[sq] = k;

        uint64_t kg = 0;
        for (int dr = -1; dr <= 1; dr++) {
            for (int df = -1; df <= 1; df++) {
                if (dr != 0 || df != 0) {
                    int nr = r + dr, nf = f + df;
                    if (nr >= 0 && nr < 8 && nf >= 0 && nf < 8)
                        kg |= 1ULL << (nr * 8 + nf);
                }
            }
        }
        t->king[sq] = kg;

        uint64_t pw = 0, pb = 0;
        if (r < 7) {
            if (f > 0) pw |= 1ULL << ((r + 1) * 8 + (f - 1));
            if (f < 7) pw |= 1ULL << ((r + 1) * 8 + (f + 1));
        }
        if (r > 0) {
            if (f > 0) pb |= 1ULL << ((r - 1) * 8 + (f - 1));
            if (f < 7) pb |= 1ULL << ((r - 1) * 8 + (f + 1));
        }
        t->pawn_w[sq] = pw;
        t->pawn_b[sq] = pb;

        uint64_t rn = 0, rs = 0, re = 0, rw = 0;
        uint64_t rne = 0, rnw = 0, rse = 0, rsw = 0;
        for (int nr = r + 1; nr < 8; nr++) rn |= 1ULL << (nr * 8 + f);
        for (int nr = r - 1; nr >= 0; nr--) rs |= 1ULL << (nr * 8 + f);
        for (int nf = f + 1; nf < 8; nf++) re |= 1ULL << (r * 8 + nf);
        for (int nf = f - 1; nf >= 0; nf--) rw |= 1ULL << (r * 8 + nf);
        for (int nr = r + 1, nf = f + 1; nr < 8 && nf < 8; nr++, nf++) rne |= 1ULL << (nr * 8 + nf);
        for (int nr = r + 1, nf = f - 1; nr < 8 && nf >= 0; nr++, nf--) rnw |= 1ULL << (nr * 8 + nf);
        for (int nr = r - 1, nf = f + 1; nr >= 0 && nf < 8; nr--, nf++) rse |= 1ULL << (nr * 8 + nf);
        for (int nr = r - 1, nf = f - 1; nr >= 0 && nf >= 0; nr--, nf--) rsw |= 1ULL << (nr * 8 + nf);
        t->ray_n[sq] = rn; t->ray_s[sq] = rs; t->ray_e[sq] = re; t->ray_w[sq] = rw;
        t->ray_ne[sq] = rne; t->ray_nw[sq] = rnw; t->ray_se[sq] = rse; t->ray_sw[sq] = rsw;

        uint64_t cm = 15ULL;
        if (sq == 0) cm = 13ULL;
        else if (sq == 4) cm = 12ULL;
        else if (sq == 7) cm = 14ULL;
        else if (sq == 56) cm = 7ULL;
        else if (sq == 60) cm = 3ULL;
        else if (sq == 63) cm = 11ULL;
        t->castle_mask[sq] = cm;
    }
}

static uint64_t rook_attacks(const Tables *t, uint64_t sq, uint64_t occ) {
    uint64_t an = t->ray_n[sq];
    uint64_t bn = (an & occ) | 0x8000000000000000ULL;
    an ^= t->ray_n[ctz64(bn)];
    uint64_t ae = t->ray_e[sq];
    uint64_t be = (ae & occ) | 0x8000000000000000ULL;
    ae ^= t->ray_e[ctz64(be)];
    uint64_t as = t->ray_s[sq];
    uint64_t bs = (as & occ) | 1ULL;
    as ^= t->ray_s[63ULL - clz64(bs)];
    uint64_t aw = t->ray_w[sq];
    uint64_t bw = (aw & occ) | 1ULL;
    aw ^= t->ray_w[63ULL - clz64(bw)];
    return an | ae | as | aw;
}

static uint64_t bishop_attacks(const Tables *t, uint64_t sq, uint64_t occ) {
    uint64_t ane = t->ray_ne[sq];
    uint64_t bne = (ane & occ) | 0x8000000000000000ULL;
    ane ^= t->ray_ne[ctz64(bne)];
    uint64_t anw = t->ray_nw[sq];
    uint64_t bnw = (anw & occ) | 0x8000000000000000ULL;
    anw ^= t->ray_nw[ctz64(bnw)];
    uint64_t ase = t->ray_se[sq];
    uint64_t bse = (ase & occ) | 1ULL;
    ase ^= t->ray_se[63ULL - clz64(bse)];
    uint64_t asw = t->ray_sw[sq];
    uint64_t bsw = (asw & occ) | 1ULL;
    asw ^= t->ray_sw[63ULL - clz64(bsw)];
    return ane | anw | ase | asw;
}

static uint64_t ray_between(const Tables *t, uint64_t sq1, uint64_t sq2) {
    uint64_t bit2 = 1ULL << sq2;
    if (t->ray_n[sq1] & bit2) return t->ray_n[sq1] ^ t->ray_n[sq2];
    if (t->ray_s[sq1] & bit2) return t->ray_s[sq1] ^ t->ray_s[sq2];
    if (t->ray_e[sq1] & bit2) return t->ray_e[sq1] ^ t->ray_e[sq2];
    if (t->ray_w[sq1] & bit2) return t->ray_w[sq1] ^ t->ray_w[sq2];
    if (t->ray_ne[sq1] & bit2) return t->ray_ne[sq1] ^ t->ray_ne[sq2];
    if (t->ray_nw[sq1] & bit2) return t->ray_nw[sq1] ^ t->ray_nw[sq2];
    if (t->ray_se[sq1] & bit2) return t->ray_se[sq1] ^ t->ray_se[sq2];
    if (t->ray_sw[sq1] & bit2) return t->ray_sw[sq1] ^ t->ray_sw[sq2];
    return bit2;
}

static uint64_t ray_line(const Tables *t, uint64_t sq1, uint64_t sq2) {
    uint64_t bit1 = 1ULL << sq1;
    uint64_t bit2 = 1ULL << sq2;
    if ((t->ray_n[sq1] | t->ray_s[sq1]) & bit2) return t->ray_n[sq1] | t->ray_s[sq1] | bit1;
    if ((t->ray_e[sq1] | t->ray_w[sq1]) & bit2) return t->ray_e[sq1] | t->ray_w[sq1] | bit1;
    if ((t->ray_ne[sq1] | t->ray_sw[sq1]) & bit2) return t->ray_ne[sq1] | t->ray_sw[sq1] | bit1;
    if ((t->ray_nw[sq1] | t->ray_se[sq1]) & bit2) return t->ray_nw[sq1] | t->ray_se[sq1] | bit1;
    return 0ULL;
}

static int is_attacked_by(const Board *b, const Tables *t, uint64_t sq, uint64_t by_side, uint64_t occ) {
    uint64_t base = by_side * 6ULL;
    uint64_t patk = (by_side == 0ULL) ? t->pawn_b[sq] : t->pawn_w[sq];
    if ((patk & b->bb[base]) != 0ULL) return 1;
    if ((t->knight[sq] & b->bb[base + 1ULL]) != 0ULL) return 1;
    if ((t->king[sq] & b->bb[base + 5ULL]) != 0ULL) return 1;
    uint64_t diag = b->bb[base + 2ULL] | b->bb[base + 4ULL];
    if (diag != 0ULL && (bishop_attacks(t, sq, occ) & diag) != 0ULL) return 1;
    uint64_t orth = b->bb[base + 3ULL] | b->bb[base + 4ULL];
    if (orth != 0ULL && (rook_attacks(t, sq, occ) & orth) != 0ULL) return 1;
    return 0;
}

static uint64_t gen_legal_moves(const Board *b, const Tables *t, uint32_t *moves) {
    uint64_t us = b->side;
    uint64_t them = us ^ 1ULL;
    uint64_t ub = us * 6ULL;
    uint64_t tb = them * 6ULL;
    uint64_t us_occ = b->occ[us];
    uint64_t them_occ = b->occ[them];
    uint64_t all_occ = b->occ[2];
    uint64_t ksq = ctz64(b->bb[ub + 5ULL]);
    uint64_t kbit = 1ULL << ksq;
    uint64_t occ_no_k = all_occ ^ kbit;

    uint64_t them_p = b->bb[tb];
    uint64_t them_n = b->bb[tb + 1ULL];
    uint64_t them_b = b->bb[tb + 2ULL];
    uint64_t them_r = b->bb[tb + 3ULL];
    uint64_t them_q = b->bb[tb + 4ULL];
    uint64_t them_diag = them_b | them_q;
    uint64_t them_orth = them_r | them_q;

    uint64_t patk_k = (us == 0ULL) ? t->pawn_w[ksq] : t->pawn_b[ksq];
    uint64_t checkers = (patk_k & them_p) | (t->knight[ksq] & them_n);
    uint64_t k_diag_atk = bishop_attacks(t, ksq, all_occ);
    uint64_t k_orth_atk = rook_attacks(t, ksq, all_occ);
    checkers |= (k_diag_atk & them_diag) | (k_orth_atk & them_orth);

    uint64_t count = 0ULL;

    uint64_t kmoves = t->king[ksq] & ~us_occ;
    while (kmoves != 0ULL) {
        uint64_t to = ctz64(kmoves);
        kmoves &= kmoves - 1ULL;
        if (!is_attacked_by(b, t, to, them, occ_no_k)) {
            uint32_t fl = ((1ULL << to) & them_occ) ? MF_CAPTURE : MF_QUIET;
            moves[count++] = enc_move(ksq, to, fl);
        }
    }

    if (checkers != 0ULL && (checkers & (checkers - 1ULL)) != 0ULL) return count;

    uint64_t check_mask = 0xFFFFFFFFFFFFFFFFULL;
    if (checkers != 0ULL) {
        uint64_t csq = ctz64(checkers);
        check_mask = ray_between(t, ksq, csq);
    }

    uint64_t pinned_d = 0ULL;
    uint64_t pinners_d = bishop_attacks(t, ksq, them_occ) & them_diag;
    while (pinners_d != 0ULL) {
        uint64_t psq = ctz64(pinners_d);
        pinners_d &= pinners_d - 1ULL;
        uint64_t btw = ray_between(t, ksq, psq) & ~(1ULL << psq);
        uint64_t blockers = btw & us_occ;
        if (blockers != 0ULL && (blockers & (blockers - 1ULL)) == 0ULL) pinned_d |= blockers;
    }
    uint64_t pinned_o = 0ULL;
    uint64_t pinners_o = rook_attacks(t, ksq, them_occ) & them_orth;
    while (pinners_o != 0ULL) {
        uint64_t psq = ctz64(pinners_o);
        pinners_o &= pinners_o - 1ULL;
        uint64_t btw = ray_between(t, ksq, psq) & ~(1ULL << psq);
        uint64_t blockers = btw & us_occ;
        if (blockers != 0ULL && (blockers & (blockers - 1ULL)) == 0ULL) pinned_o |= blockers;
    }
    uint64_t pinned = pinned_d | pinned_o;

    if (checkers == 0ULL) {
        if (us == 0ULL) {
            if ((b->castle & 1ULL) != 0ULL && (all_occ & 0x60ULL) == 0ULL) {
                if (!is_attacked_by(b, t, 5ULL, 1ULL, all_occ) && !is_attacked_by(b, t, 6ULL, 1ULL, all_occ))
                    moves[count++] = enc_move(4ULL, 6ULL, MF_CASTLE_K);
            }
            if ((b->castle & 2ULL) != 0ULL && (all_occ & 0x0EULL) == 0ULL) {
                if (!is_attacked_by(b, t, 3ULL, 1ULL, all_occ) && !is_attacked_by(b, t, 2ULL, 1ULL, all_occ))
                    moves[count++] = enc_move(4ULL, 2ULL, MF_CASTLE_Q);
            }
        } else {
            if ((b->castle & 4ULL) != 0ULL && (all_occ & 0x6000000000000000ULL) == 0ULL) {
                if (!is_attacked_by(b, t, 61ULL, 0ULL, all_occ) && !is_attacked_by(b, t, 62ULL, 0ULL, all_occ))
                    moves[count++] = enc_move(60ULL, 62ULL, MF_CASTLE_K);
            }
            if ((b->castle & 8ULL) != 0ULL && (all_occ & 0x0E00000000000000ULL) == 0ULL) {
                if (!is_attacked_by(b, t, 59ULL, 0ULL, all_occ) && !is_attacked_by(b, t, 58ULL, 0ULL, all_occ))
                    moves[count++] = enc_move(60ULL, 58ULL, MF_CASTLE_Q);
            }
        }
    }

    uint64_t pawns = b->bb[ub];
    uint64_t empty = ~all_occ;
    if (us == 0ULL) {
        uint64_t p = pawns;
        while (p != 0ULL) {
            uint64_t from = ctz64(p);
            p &= p - 1ULL;
            uint64_t fbit = 1ULL << from;
            uint64_t pin_mask = ((pinned & fbit) != 0ULL) ? ray_line(t, ksq, from) : 0xFFFFFFFFFFFFFFFFULL;
            uint64_t allowed = check_mask & pin_mask;
            uint64_t to1 = from + 8ULL;
            uint64_t b1 = 1ULL << to1;
            if ((b1 & empty) != 0ULL) {
                if ((b1 & allowed) != 0ULL) {
                    if (to1 >= 56ULL) {
                        moves[count++] = enc_move(from, to1, MF_PROMO_Q);
                        moves[count++] = enc_move(from, to1, MF_PROMO_R);
                        moves[count++] = enc_move(from, to1, MF_PROMO_B);
                        moves[count++] = enc_move(from, to1, MF_PROMO_N);
                    } else {
                        moves[count++] = enc_move(from, to1, MF_QUIET);
                    }
                }
                if (from < 16ULL) {
                    uint64_t to2 = from + 16ULL;
                    uint64_t b2 = 1ULL << to2;
                    if ((b2 & empty & allowed) != 0ULL) moves[count++] = enc_move(from, to2, MF_DBL_PAWN);
                }
            }
            uint64_t caps = t->pawn_w[from] & them_occ & allowed;
            while (caps != 0ULL) {
                uint64_t to = ctz64(caps);
                caps &= caps - 1ULL;
                if (to >= 56ULL) {
                    moves[count++] = enc_move(from, to, MF_PCAP_Q);
                    moves[count++] = enc_move(from, to, MF_PCAP_R);
                    moves[count++] = enc_move(from, to, MF_PCAP_B);
                    moves[count++] = enc_move(from, to, MF_PCAP_N);
                } else {
                    moves[count++] = enc_move(from, to, MF_CAPTURE);
                }
            }
        }
        if (b->ep_sq < 64ULL) {
            uint64_t ep = b->ep_sq;
            uint64_t ep_froms = t->pawn_b[ep] & pawns;
            while (ep_froms != 0ULL) {
                uint64_t from = ctz64(ep_froms);
                ep_froms &= ep_froms - 1ULL;
                uint64_t cap_sq = ep - 8ULL;
                uint64_t new_occ = (all_occ ^ (1ULL << from) ^ (1ULL << cap_sq)) | (1ULL << ep);
                int ep_ok = 1;
                if ((t->pawn_w[ksq] & (them_p ^ (1ULL << cap_sq))) != 0ULL) ep_ok = 0;
                else if ((t->knight[ksq] & them_n) != 0ULL) ep_ok = 0;
                else if ((bishop_attacks(t, ksq, new_occ) & them_diag) != 0ULL) ep_ok = 0;
                else if ((rook_attacks(t, ksq, new_occ) & them_orth) != 0ULL) ep_ok = 0;
                if (ep_ok) moves[count++] = enc_move(from, ep, MF_EP);
            }
        }
    } else {
        uint64_t p = pawns;
        while (p != 0ULL) {
            uint64_t from = ctz64(p);
            p &= p - 1ULL;
            uint64_t fbit = 1ULL << from;
            uint64_t pin_mask = ((pinned & fbit) != 0ULL) ? ray_line(t, ksq, from) : 0xFFFFFFFFFFFFFFFFULL;
            uint64_t allowed = check_mask & pin_mask;
            uint64_t to1 = from - 8ULL;
            uint64_t b1 = 1ULL << to1;
            if ((b1 & empty) != 0ULL) {
                if ((b1 & allowed) != 0ULL) {
                    if (to1 < 8ULL) {
                        moves[count++] = enc_move(from, to1, MF_PROMO_Q);
                        moves[count++] = enc_move(from, to1, MF_PROMO_R);
                        moves[count++] = enc_move(from, to1, MF_PROMO_B);
                        moves[count++] = enc_move(from, to1, MF_PROMO_N);
                    } else {
                        moves[count++] = enc_move(from, to1, MF_QUIET);
                    }
                }
                if (from >= 48ULL) {
                    uint64_t to2 = from - 16ULL;
                    uint64_t b2 = 1ULL << to2;
                    if ((b2 & empty & allowed) != 0ULL) moves[count++] = enc_move(from, to2, MF_DBL_PAWN);
                }
            }
            uint64_t caps = t->pawn_b[from] & them_occ & allowed;
            while (caps != 0ULL) {
                uint64_t to = ctz64(caps);
                caps &= caps - 1ULL;
                if (to < 8ULL) {
                    moves[count++] = enc_move(from, to, MF_PCAP_Q);
                    moves[count++] = enc_move(from, to, MF_PCAP_R);
                    moves[count++] = enc_move(from, to, MF_PCAP_B);
                    moves[count++] = enc_move(from, to, MF_PCAP_N);
                } else {
                    moves[count++] = enc_move(from, to, MF_CAPTURE);
                }
            }
        }
        if (b->ep_sq < 64ULL) {
            uint64_t ep = b->ep_sq;
            uint64_t ep_froms = t->pawn_w[ep] & pawns;
            while (ep_froms != 0ULL) {
                uint64_t from = ctz64(ep_froms);
                ep_froms &= ep_froms - 1ULL;
                uint64_t cap_sq = ep + 8ULL;
                uint64_t new_occ = (all_occ ^ (1ULL << from) ^ (1ULL << cap_sq)) | (1ULL << ep);
                int ep_ok = 1;
                if ((t->pawn_b[ksq] & (them_p ^ (1ULL << cap_sq))) != 0ULL) ep_ok = 0;
                else if ((t->knight[ksq] & them_n) != 0ULL) ep_ok = 0;
                else if ((bishop_attacks(t, ksq, new_occ) & them_diag) != 0ULL) ep_ok = 0;
                else if ((rook_attacks(t, ksq, new_occ) & them_orth) != 0ULL) ep_ok = 0;
                if (ep_ok) moves[count++] = enc_move(from, ep, MF_EP);
            }
        }
    }

    uint64_t knights = b->bb[ub + 1ULL] & ~pinned;
    uint64_t target_mask = check_mask & ~us_occ;
    while (knights != 0ULL) {
        uint64_t from = ctz64(knights);
        knights &= knights - 1ULL;
        uint64_t atk = t->knight[from] & target_mask;
        while (atk != 0ULL) {
            uint64_t to = ctz64(atk);
            atk &= atk - 1ULL;
            uint32_t fl = ((1ULL << to) & them_occ) ? MF_CAPTURE : MF_QUIET;
            moves[count++] = enc_move(from, to, fl);
        }
    }

    uint64_t diags = b->bb[ub + 2ULL] | b->bb[ub + 4ULL];
    while (diags != 0ULL) {
        uint64_t from = ctz64(diags);
        diags &= diags - 1ULL;
        uint64_t fbit = 1ULL << from;
        if ((pinned_o & fbit) != 0ULL) continue;
        uint64_t mask = target_mask;
        if ((pinned_d & fbit) != 0ULL) mask &= ray_line(t, ksq, from);
        uint64_t atk = bishop_attacks(t, from, all_occ) & mask;
        while (atk != 0ULL) {
            uint64_t to = ctz64(atk);
            atk &= atk - 1ULL;
            uint32_t fl = ((1ULL << to) & them_occ) ? MF_CAPTURE : MF_QUIET;
            moves[count++] = enc_move(from, to, fl);
        }
    }

    uint64_t orths = b->bb[ub + 3ULL] | b->bb[ub + 4ULL];
    while (orths != 0ULL) {
        uint64_t from = ctz64(orths);
        orths &= orths - 1ULL;
        uint64_t fbit = 1ULL << from;
        if ((pinned_d & fbit) != 0ULL) continue;
        uint64_t mask = target_mask;
        if ((pinned_o & fbit) != 0ULL) mask &= ray_line(t, ksq, from);
        uint64_t atk = rook_attacks(t, from, all_occ) & mask;
        while (atk != 0ULL) {
            uint64_t to = ctz64(atk);
            atk &= atk - 1ULL;
            uint32_t fl = ((1ULL << to) & them_occ) ? MF_CAPTURE : MF_QUIET;
            moves[count++] = enc_move(from, to, fl);
        }
    }

    return count;
}

static Undo make_move(Board *b, const Tables *t, uint32_t mv) {
    uint64_t from = (uint64_t)(mv & 63u);
    uint64_t to = (uint64_t)((mv >> 6) & 63u);
    uint64_t flags = (uint64_t)((mv >> 12) & 15u);
    uint64_t us = b->side;
    uint64_t them = us ^ 1ULL;
    uint64_t pc = (uint64_t)b->piece_on[from];
    uint64_t cap = (uint64_t)b->piece_on[to];

    Undo u;
    u.castle = b->castle;
    u.ep_sq = b->ep_sq;
    u.captured = cap;

    uint64_t fbit = 1ULL << from;
    uint64_t tbit = 1ULL << to;
    uint64_t ft = fbit ^ tbit;

    b->bb[pc] ^= ft;
    b->occ[us] ^= ft;
    b->piece_on[from] = EMPTY;
    b->piece_on[to] = (uint8_t)pc;

    if (cap != EMPTY) {
        b->bb[cap] ^= tbit;
        b->occ[them] ^= tbit;
    }

    b->ep_sq = 64ULL;
    b->castle &= t->castle_mask[from] & t->castle_mask[to];

    if (flags == MF_DBL_PAWN) {
        b->ep_sq = (us == 0ULL) ? (from + 8ULL) : (from - 8ULL);
    } else if (flags == MF_EP) {
        uint64_t cap_sq = (us == 0ULL) ? (to - 8ULL) : (to + 8ULL);
        uint64_t cbit = 1ULL << cap_sq;
        uint64_t ep_pc = them * 6ULL;
        b->bb[ep_pc] ^= cbit;
        b->occ[them] ^= cbit;
        b->piece_on[cap_sq] = EMPTY;
    } else if (flags == MF_CASTLE_K) {
        uint64_t rfrom = (us == 0ULL) ? 7ULL : 63ULL;
        uint64_t rto = (us == 0ULL) ? 5ULL : 61ULL;
        uint64_t rft = (1ULL << rfrom) ^ (1ULL << rto);
        uint64_t rpc = us * 6ULL + 3ULL;
        b->bb[rpc] ^= rft;
        b->occ[us] ^= rft;
        b->piece_on[rfrom] = EMPTY;
        b->piece_on[rto] = (uint8_t)rpc;
    } else if (flags == MF_CASTLE_Q) {
        uint64_t rfrom = (us == 0ULL) ? 0ULL : 56ULL;
        uint64_t rto = (us == 0ULL) ? 3ULL : 59ULL;
        uint64_t rft = (1ULL << rfrom) ^ (1ULL << rto);
        uint64_t rpc = us * 6ULL + 3ULL;
        b->bb[rpc] ^= rft;
        b->occ[us] ^= rft;
        b->piece_on[rfrom] = EMPTY;
        b->piece_on[rto] = (uint8_t)rpc;
    } else if (flags >= MF_PROMO_N) {
        uint64_t promo_kind = (flags & 3ULL) + 1ULL;
        uint64_t ppc = us * 6ULL + promo_kind;
        b->bb[pc] ^= tbit;
        b->bb[ppc] ^= tbit;
        b->piece_on[to] = (uint8_t)ppc;
    }

    b->occ[2] = b->occ[0] | b->occ[1];
    b->side = them;
    return u;
}

static void unmake_move(Board *b, uint32_t mv, Undo u) {
    uint64_t them = b->side;
    uint64_t us = them ^ 1ULL;
    b->side = us;
    b->castle = u.castle;
    b->ep_sq = u.ep_sq;

    uint64_t from = (uint64_t)(mv & 63u);
    uint64_t to = (uint64_t)((mv >> 6) & 63u);
    uint64_t flags = (uint64_t)((mv >> 12) & 15u);
    uint64_t fbit = 1ULL << from;
    uint64_t tbit = 1ULL << to;

    if (flags >= MF_PROMO_N) {
        uint64_t ppc = (uint64_t)b->piece_on[to];
        uint64_t pawn = us * 6ULL;
        b->bb[ppc] ^= tbit;
        b->bb[pawn] ^= fbit;
        b->occ[us] ^= fbit ^ tbit;
        b->piece_on[from] = (uint8_t)pawn;
        b->piece_on[to] = (uint8_t)u.captured;
    } else {
        uint64_t pc = (uint64_t)b->piece_on[to];
        uint64_t ft = fbit ^ tbit;
        b->bb[pc] ^= ft;
        b->occ[us] ^= ft;
        b->piece_on[from] = (uint8_t)pc;
        b->piece_on[to] = (uint8_t)u.captured;
    }

    if (u.captured != EMPTY) {
        b->bb[u.captured] ^= tbit;
        b->occ[them] ^= tbit;
    }

    if (flags == MF_EP) {
        uint64_t cap_sq = (us == 0ULL) ? (to - 8ULL) : (to + 8ULL);
        uint64_t cbit = 1ULL << cap_sq;
        uint64_t ep_pc = them * 6ULL;
        b->bb[ep_pc] ^= cbit;
        b->occ[them] ^= cbit;
        b->piece_on[cap_sq] = (uint8_t)ep_pc;
    } else if (flags == MF_CASTLE_K) {
        uint64_t rfrom = (us == 0ULL) ? 7ULL : 63ULL;
        uint64_t rto = (us == 0ULL) ? 5ULL : 61ULL;
        uint64_t rft = (1ULL << rfrom) ^ (1ULL << rto);
        uint64_t rpc = us * 6ULL + 3ULL;
        b->bb[rpc] ^= rft;
        b->occ[us] ^= rft;
        b->piece_on[rfrom] = (uint8_t)rpc;
        b->piece_on[rto] = EMPTY;
    } else if (flags == MF_CASTLE_Q) {
        uint64_t rfrom = (us == 0ULL) ? 0ULL : 56ULL;
        uint64_t rto = (us == 0ULL) ? 3ULL : 59ULL;
        uint64_t rft = (1ULL << rfrom) ^ (1ULL << rto);
        uint64_t rpc = us * 6ULL + 3ULL;
        b->bb[rpc] ^= rft;
        b->occ[us] ^= rft;
        b->piece_on[rfrom] = (uint8_t)rpc;
        b->piece_on[rto] = EMPTY;
    }

    b->occ[2] = b->occ[0] | b->occ[1];
}

static uint64_t perft_rec(Board *b, const Tables *t, uint64_t depth) {
    uint32_t moves[256];
    uint64_t n = gen_legal_moves(b, t, moves);
    if (depth <= 1ULL) return n;
    uint64_t nodes = 0ULL;
    for (uint64_t i = 0ULL; i < n; i++) {
        Undo u = make_move(b, t, moves[i]);
        nodes += perft_rec(b, t, depth - 1ULL);
        unmake_move(b, moves[i], u);
    }
    return nodes;
}

static void clear_board(Board *b) {
    for (int i = 0; i < 12; i++) b->bb[i] = 0ULL;
    b->occ[0] = 0ULL; b->occ[1] = 0ULL; b->occ[2] = 0ULL;
    b->side = 0ULL; b->castle = 0ULL; b->ep_sq = 64ULL;
    for (int i = 0; i < 64; i++) b->piece_on[i] = EMPTY;
}

static void put_piece(Board *b, uint64_t pc, uint64_t sq) {
    uint64_t bit = 1ULL << sq;
    b->bb[pc] |= bit;
    b->occ[pc >= 6ULL ? 1ULL : 0ULL] |= bit;
    b->occ[2] |= bit;
    b->piece_on[sq] = (uint8_t)pc;
}

static void setup_startpos(Board *b) {
    clear_board(b);
    for (uint64_t f = 0; f < 8; f++) {
        put_piece(b, WP, 8 + f);
        put_piece(b, BP, 48 + f);
    }
    put_piece(b, WR, 0); put_piece(b, WN, 1); put_piece(b, WB, 2); put_piece(b, WQ, 3);
    put_piece(b, WK, 4); put_piece(b, WB, 5); put_piece(b, WN, 6); put_piece(b, WR, 7);
    put_piece(b, BR, 56); put_piece(b, BN, 57); put_piece(b, BB, 58); put_piece(b, BQ, 59);
    put_piece(b, BK, 60); put_piece(b, BB, 61); put_piece(b, BN, 62); put_piece(b, BR, 63);
    b->side = 0ULL; b->castle = 15ULL; b->ep_sq = 64ULL;
}

static void setup_kiwipete(Board *b) {
    clear_board(b);
    put_piece(b, WR, 0); put_piece(b, WK, 4); put_piece(b, WR, 7);
    put_piece(b, WP, 8); put_piece(b, WP, 9); put_piece(b, WP, 10);
    put_piece(b, WB, 11); put_piece(b, WB, 12);
    put_piece(b, WP, 13); put_piece(b, WP, 14); put_piece(b, WP, 15);
    put_piece(b, WN, 18); put_piece(b, WQ, 21); put_piece(b, BP, 23);
    put_piece(b, BP, 25); put_piece(b, WP, 28);
    put_piece(b, WP, 35); put_piece(b, WN, 36);
    put_piece(b, BB, 40); put_piece(b, BN, 41); put_piece(b, BP, 44);
    put_piece(b, BN, 45); put_piece(b, BP, 46);
    put_piece(b, BP, 48); put_piece(b, BP, 50); put_piece(b, BP, 51);
    put_piece(b, BQ, 52); put_piece(b, BP, 53); put_piece(b, BB, 54);
    put_piece(b, BR, 56); put_piece(b, BK, 60); put_piece(b, BR, 63);
    b->side = 0ULL; b->castle = 15ULL; b->ep_sq = 64ULL;
}

uint64_t perft_startpos(uint64_t depth) {
    if (depth == 0ULL) return 1ULL;
    Tables t; init_tables(&t);
    Board b; setup_startpos(&b);
    return perft_rec(&b, &t, depth);
}

uint64_t perft_kiwipete(uint64_t depth) {
    if (depth == 0ULL) return 1ULL;
    Tables t; init_tables(&t);
    Board b; setup_kiwipete(&b);
    return perft_rec(&b, &t, depth);
}
"""


def read_uleb(buf: bytes, i: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, i
        shift += 7


def read_sleb(buf: bytes, i: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                val |= -(1 << shift)
            return val, i


def inspect_wasm(path: Path) -> dict[str, dict]:
    """Parse exported Wasm functions and count key bytecode ops."""
    data = path.read_bytes()
    assert data[:8] == b"\x00asm\x01\x00\x00\x00", f"bad wasm header in {path}"
    pos = 8
    n_imp_funcs = 0
    exports: dict[str, int] = {}
    bodies: list[bytes] = []
    while pos < len(data):
        sid = data[pos]
        pos += 1
        slen, pos = read_uleb(data, pos)
        end = pos + slen
        if sid == 2:  # import
            cnt, p = read_uleb(data, pos)
            for _ in range(cnt):
                ml, p = read_uleb(data, p)
                p += ml
                nl, p = read_uleb(data, p)
                p += nl
                kind = data[p]
                p += 1
                if kind == 0:
                    _, p = read_uleb(data, p)
                    n_imp_funcs += 1
                elif kind == 1:
                    p += 1
                    fl, p = read_uleb(data, p)
                    _, p = read_uleb(data, p)
                    if fl & 1:
                        _, p = read_uleb(data, p)
                elif kind == 2:
                    fl, p = read_uleb(data, p)
                    _, p = read_uleb(data, p)
                    if fl & 1:
                        _, p = read_uleb(data, p)
                elif kind == 3:
                    p += 2
        elif sid == 7:  # export
            cnt, p = read_uleb(data, pos)
            for _ in range(cnt):
                nl, p = read_uleb(data, p)
                name = data[p : p + nl].decode("utf-8")
                p += nl
                kind = data[p]
                p += 1
                idx, p = read_uleb(data, p)
                if kind == 0:
                    exports[name] = idx
        elif sid == 10:  # code
            cnt, p = read_uleb(data, pos)
            for _ in range(cnt):
                bsz, p = read_uleb(data, p)
                bodies.append(data[p : p + bsz])
                p += bsz
        pos = end

    result: dict[str, dict] = {"__module__": {"bytes": len(data), "n_funcs": len(bodies)}}
    for name, fidx in exports.items():
        body = bodies[fidx - n_imp_funcs]
        p = 0
        ng, p = read_uleb(body, p)
        n_locals = 0
        for _ in range(ng):
            c, p = read_uleb(body, p)
            p += 1
            n_locals += c
        code = body[p:]
        globals_ops = 0
        calls: list[int] = []
        unreach = 0
        loop_unreach = 0
        loop_depth = 0
        block_stack: list[int] = []
        k = 0
        while k < len(code):
            op = code[k]
            k += 1
            if op == 0x00:
                unreach += 1
                if loop_depth > 0:
                    loop_unreach += 1
            elif op in (0x02, 0x03, 0x04):
                block_stack.append(op)
                if op == 0x03:
                    loop_depth += 1
                bt = code[k]
                if bt in (0x40, 0x7F, 0x7E, 0x7D, 0x7C, 0x7B):
                    k += 1
                else:
                    _, k = read_sleb(code, k)
            elif op == 0x0B:
                if block_stack and block_stack.pop() == 0x03:
                    loop_depth -= 1
            elif op in (0x0C, 0x0D, 0x20, 0x21, 0x22, 0x23, 0x24):
                if op in (0x23, 0x24):
                    globals_ops += 1
                _, k = read_uleb(code, k)
            elif op == 0x0E:
                nc, k = read_uleb(code, k)
                for _ in range(nc + 1):
                    _, k = read_uleb(code, k)
            elif op == 0x10:
                t, k = read_uleb(code, k)
                calls.append(t)
            elif op == 0x11:
                _, k = read_uleb(code, k)
                _, k = read_uleb(code, k)
            elif 0x28 <= op <= 0x3E:
                _, k = read_uleb(code, k)
                _, k = read_uleb(code, k)
            elif op in (0x3F, 0x40):
                k += 1
            elif op in (0x41, 0x42):
                _, k = read_sleb(code, k)
            elif op == 0x43:
                k += 4
            elif op == 0x44:
                k += 8
            elif op == 0xFC:
                sub, k = read_uleb(code, k)
                if sub == 10:
                    _, k = read_uleb(code, k)
                    _, k = read_uleb(code, k)
                elif sub == 11:
                    _, k = read_uleb(code, k)
            elif op == 0xFD:
                sub, k = read_uleb(code, k)
                if sub <= 11 or sub in (84, 85, 86, 87, 92, 93):
                    _, k = read_uleb(code, k)
                    _, k = read_uleb(code, k)
                    if sub in (84, 85, 86, 87):
                        k += 1
                elif sub in (12, 13):
                    k += 16
                elif 21 <= sub <= 34:
                    k += 1
        result[name] = {
            "bytes": len(body),
            "locals": n_locals,
            "globals_ops": globals_ops,
            "calls": calls,
            "unreachable": unreach,
            "loop_unreachable": loop_unreach,
        }
    return result


def build_sweat_wasm(compiler: Path, src: Path, out: Path, extra_flags: list[str]) -> None:
    cmd = [str(compiler), "build", str(src), "--target", "wasm32", "--no-cache", "-o", str(out)] + extra_flags
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"compile failed ({' '.join(cmd)}):\n{res.stdout}\n{res.stderr}")


def run_node(js: str) -> str:
    res = subprocess.run(["node", "-e", js], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"node failed:\n{res.stdout}\n{res.stderr}")
    return res.stdout.strip()


def find_rust_lld() -> str | None:
    found = shutil.which("wasm-ld") or shutil.which("rust-lld")
    if found:
        return found
    home = Path.home()
    cands = sorted(glob.glob(str(home / ".rustup/toolchains/*/lib/rustlib/*/bin/rust-lld")))
    return cands[-1] if cands else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    args = ap.parse_args()
    compiler = args.compiler.resolve()
    if not compiler.exists():
        print(f"error: compiler not found: {compiler}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="sweat_wasm_l4_") as td:
        tmp = Path(td)

        # 1. Minimal add.wasm size (< 500 B)
        min_src = tmp / "min_add.swt"
        min_wasm = tmp / "min_add.wasm"
        min_src.write_text(MIN_ADD_SRC)
        build_sweat_wasm(compiler, min_src, min_wasm, ["--release"])
        min_size = min_wasm.stat().st_size
        assert min_size < 500, f"min_add.wasm regression: {min_size} B >= 500 B"
        out = run_node(
            f"""
const fs = require('fs');
const b = fs.readFileSync({json.dumps(str(min_wasm))});
if (!WebAssembly.validate(b)) throw new Error('invalid');
WebAssembly.instantiate(b, {{}}).then(({{instance}}) => {{
  const r = instance.exports.add(40n, 2n);
  if (r !== 42n) throw new Error('got ' + r);
  console.log(r.toString());
}});
"""
        )
        assert out == "42"
        print(f"[PASS] 1. Minimal add.wasm: {min_size} B (< 500 B), add(40,2)==42")

        # 2. Zero-frame leaf function (zero global.get/set shadow stack traffic)
        zf_src = tmp / "zero_frame.swt"
        zf_wasm = tmp / "zero_frame.wasm"
        zf_src.write_text(ZERO_FRAME_SRC)
        build_sweat_wasm(compiler, zf_src, zf_wasm, ["--release"])
        zf_info = inspect_wasm(zf_wasm)
        assert zf_info["leaf_scalar"]["globals_ops"] == 0, (
            f"leaf_scalar emitted shadow-stack global ops: {zf_info['leaf_scalar']}"
        )
        zf_out = run_node(
            f"""
const fs = require('fs');
const b = fs.readFileSync({json.dumps(str(zf_wasm))});
if (!WebAssembly.validate(b)) throw new Error('invalid');
WebAssembly.instantiate(b, {{}}).then(({{instance}}) => {{
  const ex = instance.exports;
  const r1 = ex.leaf_scalar(17n, 9n);
  const r2 = ex.leaf_ref_sum(5n, 6n, 3n);
  console.log(JSON.stringify([r1.toString(), r2.toString()]));
}});
"""
        )
        # leaf_scalar(17,9) = (17^9)+(17&9) = 24+1 = 25
        # leaf_ref_sum(5,6,3): a=8, b=6, arr=[10,20,30^3=29,40] -> read_pair=8+6+10+40=64; 64+29=93
        assert json.loads(zf_out) == ["25", "93"], f"zero_frame mismatch: {zf_out}"
        print(
            f"[PASS] 2. Zero-frame leaf & ref/inout promotion: "
            f"leaf_scalar globals_ops=0, semantics ok ({zf_out})"
        )

        # 3. Auto-inlining: normal helper + method + ref/inout + early return
        inl_src = tmp / "auto_inline.swt"
        inl_rel = tmp / "auto_inline_rel.wasm"
        inl_noopt = tmp / "auto_inline_noopt.wasm"
        inl_src.write_text(AUTO_INLINE_SRC)
        build_sweat_wasm(compiler, inl_src, inl_rel, ["--release"])
        build_sweat_wasm(compiler, inl_src, inl_noopt, ["--no-opt"])
        inl_info = inspect_wasm(inl_rel)
        # Only rt_panic (checked arithmetic) may remain; zero user helpers should be called or kept.
        assert inl_info["__module__"]["n_funcs"] <= 2, (
            f"expected all 4 small helpers to auto-inline and compact away, got {inl_info}"
        )
        inl_out = run_node(
            f"""
const fs = require('fs');
async function go(p) {{
  const b = fs.readFileSync(p);
  if (!WebAssembly.validate(b)) throw new Error('invalid ' + p);
  const {{instance}} = await WebAssembly.instantiate(b, {{}});
  return [instance.exports.run_inline(0n), instance.exports.run_inline(10n), instance.exports.run_inline(150n)].map(String);
}}
Promise.all([go({json.dumps(str(inl_rel))}), go({json.dumps(str(inl_noopt))})]).then(([r, n]) => {{
  console.log(JSON.stringify({{rel: r, noopt: n}}));
}});
"""
        )
        inl_res = json.loads(inl_out)
        assert inl_res["rel"] == inl_res["noopt"], f"inline parity mismatch: {inl_res}"
        print(
            f"[PASS] 3. Auto-inlining (fn + method + inout + early return): "
            f"n_funcs={inl_info['__module__']['n_funcs']}, parity ok ({inl_res['rel']})"
        )

        # 4. Bitwise/non-zero range proof elision + trap preservation
        rp_src = tmp / "range_proof.swt"
        rp_rel = tmp / "range_proof_rel.wasm"
        rp_noopt = tmp / "range_proof_noopt.wasm"
        rp_src.write_text(RANGE_PROOF_SRC)
        build_sweat_wasm(compiler, rp_src, rp_rel, ["--release"])
        build_sweat_wasm(compiler, rp_src, rp_noopt, ["--no-opt"])
        rp_info = inspect_wasm(rp_rel)
        assert len(rp_info["leaf_bitloop"]["calls"]) == 0, (
            f"expected zero panic calls in leaf_bitloop, got {rp_info['leaf_bitloop']}"
        )
        assert rp_info["leaf_bitloop"]["loop_unreachable"] == 0, (
            f"expected zero unreachable traps inside loop in leaf_bitloop, got {rp_info['leaf_bitloop']}"
        )
        assert rp_info["leaf_bitloop"]["globals_ops"] == 0, (
            f"expected zero shadow-stack global ops in leaf_bitloop, got {rp_info['leaf_bitloop']}"
        )
        assert len(rp_info["sum_bits"]["calls"]) <= 1, (
            f"expected only rt_bzero (or zero) calls in sum_bits, got {rp_info['sum_bits']}"
        )
        rp_out = run_node(
            f"""
const fs = require('fs');
async function go(p) {{
  const b = fs.readFileSync(p);
  if (!WebAssembly.validate(b)) throw new Error('invalid ' + p);
  const {{instance}} = await WebAssembly.instantiate(b, {{}});
  const ex = instance.exports;
  return [
    ex.sum_bits(0x8000000000000001n, 13n, 29n),
    ex.sum_bits(0x0000ff00000000ffn, 7n, 7n),
    ex.leaf_bitloop(0x8000000000000005n, 3n, 5n),
  ].map(String);
}}
Promise.all([go({json.dumps(str(rp_rel))}), go({json.dumps(str(rp_noopt))})]).then(([r, n]) => {{
  console.log(JSON.stringify({{rel: r, noopt: n}}));
}});
"""
        )
        rp_res = json.loads(rp_out)
        assert rp_res["rel"] == rp_res["noopt"], f"range proof parity mismatch: {rp_res}"
        # Verify real traps are 100% preserved in --release!
        trap_args = {
            "underflow_u64": "0n",
            "oob_ctz_zero": "0n",
            "bad_shift_64": "64n",
            "signed_overflow": "9223372036854775807n",
        }
        for name, src_code in TRAP_TESTS.items():
            tsrc = tmp / f"trap_{name}.swt"
            twasm = tmp / f"trap_{name}.wasm"
            tsrc.write_text(src_code)
            build_sweat_wasm(compiler, tsrc, twasm, ["--release"])
            trapped = run_node(
                f"""
const fs = require('fs');
const b = fs.readFileSync({json.dumps(str(twasm))});
WebAssembly.instantiate(b, {{}}).then(({{instance}}) => {{
  try {{
    instance.exports.run({trap_args[name]});
    console.log('NO_TRAP');
  }} catch (e) {{
    console.log('TRAPPED:' + e.name);
  }}
}});
"""
            )
            assert trapped.startswith("TRAPPED:"), f"{name} failed to trap in --release: {trapped}"
        print(
            f"[PASS] 4. W5 range/bitwise/non-zero proofs: leaf_bitloop calls=0, "
            f"sum_bits calls={len(rp_info['sum_bits']['calls'])}, all 4 negative traps preserved"
        )

        # 5. Chess rules perft correctness + size + speed vs LLVM -O3 C oracle
        chess_swt = tmp / "chess_swt.swt"
        chess_swt_wasm = tmp / "chess_swt.wasm"
        chess_swt.write_text(CHESS_SWT_SRC)
        build_sweat_wasm(compiler, chess_swt, chess_swt_wasm, ["--release"])
        swt_bytes = chess_swt_wasm.stat().st_size
        assert swt_bytes < 18000, f"chess_swt.wasm size regression: {swt_bytes} B >= 18000 B"

        chess_c_wasm: Path | None = None
        clang = shutil.which("clang")
        lld = find_rust_lld()
        if clang and lld:
            chess_c = tmp / "chess_c.c"
            chess_c_obj = tmp / "chess_c.o"
            c_out = tmp / "chess_c.wasm"
            chess_c.write_text(CHESS_C_SRC)
            c1 = subprocess.run([clang, "--target=wasm32", "-O3", "-c", str(chess_c), "-o", str(chess_c_obj)], capture_output=True)
            if c1.returncode == 0:
                link_cmd = [lld]
                if Path(lld).name == "rust-lld":
                    link_cmd += ["-flavor", "wasm"]
                link_cmd += [
                    "--no-entry",
                    "--strip-all",
                    "--export=perft_startpos",
                    "--export=perft_kiwipete",
                    str(chess_c_obj),
                    "-o",
                    str(c_out),
                ]
                c2 = subprocess.run(link_cmd, capture_output=True)
                if c2.returncode == 0:
                    chess_c_wasm = c_out

        targets = [{"name": "Sweat WASM (--release)", "path": str(chess_swt_wasm)}]
        if chess_c_wasm is not None:
            targets.append({"name": "Clang -O3 WASM (C oracle)", "path": str(chess_c_wasm)})

        bench_out = run_node(
            f"""
const fs = require('fs');
const targets = {json.dumps(targets)};
async function load(p) {{
  const bytes = fs.readFileSync(p);
  if (!WebAssembly.validate(bytes)) throw new Error('Invalid wasm: ' + p);
  const {{instance}} = await WebAssembly.instantiate(bytes, {{
    wasi_snapshot_preview1: {{
      fd_write: () => 0,
      proc_exit: (c) => {{ throw new Error('proc_exit ' + c); }},
    }},
  }});
  return {{ size: bytes.length, ex: instance.exports }};
}}
function verify(label, fn, arg, expected) {{
  const got = BigInt(fn(arg));
  if (got !== BigInt(expected)) throw new Error(`${{label}} depth=${{arg}}: got ${{got}}, expected ${{expected}}`);
}}
function bench(fn, arg, expected, runs = 5) {{
  verify('warmup', fn, arg, expected);
  fn(arg);
  const ts = [];
  for (let i = 0; i < runs; i++) {{
    const t0 = performance.now();
    const r = fn(arg);
    const t1 = performance.now();
    if (BigInt(r) !== BigInt(expected)) throw new Error('mismatch');
    ts.push(t1 - t0);
  }}
  ts.sort((a, b) => a - b);
  const med = ts[Math.floor(runs / 2)];
  return {{ med_ms: med, mps: Number(expected) / (med / 1000) / 1e6 }};
}}
(async () => {{
  const results = [];
  for (const t of targets) {{
    const m = await load(t.path);
    verify(t.name + ' sp', m.ex.perft_startpos, 4n, 197281n);
    verify(t.name + ' kw', m.ex.perft_kiwipete, 3n, 97862n);
    const sp5 = bench(m.ex.perft_startpos, 5n, 4865609n);
    const kw4 = bench(m.ex.perft_kiwipete, 4n, 4085603n);
    results.push({{ name: t.name, size: m.size, sp5, kw4 }});
  }}
  console.log(JSON.stringify(results));
}})();
"""
        )
        rows = json.loads(bench_out)
        print("[PASS] 5. Chess rules perft exact counts verified (sp4=197281, sp5=4865609, kw3=97862, kw4=4085603):")
        for r in rows:
            print(
                f"       {r['name']:28s} | {r['size']:6d} B | "
                f"sp5: {r['sp5']['med_ms']:6.2f} ms ({r['sp5']['mps']:6.2f} M/s) | "
                f"kw4: {r['kw4']['med_ms']:6.2f} ms ({r['kw4']['mps']:6.2f} M/s)"
            )

        # 6. Regression: scalar-returning functions ending in TY_NEVER (loop / if-else) validate under --release
        div_swt = tmp / "div_tail.swt"
        div_swt.write_text(
            """
export "C" fn find_first(n: Int) -> Int {
  var i = 0
  loop {
    if i >= n { return i * 3 + 1 }
    i += 1
  }
}

export "C" fn branch_ret(x: Int) -> Int {
  if x > 0 { return x + 10 } else { return x - 10 }
}
"""
        )
        div_wasm = tmp / "div_tail.wasm"
        build_sweat_wasm(compiler, div_swt, div_wasm, ["--release"])
        div_out = run_node(
            f"""
const fs = require('fs');
const b = fs.readFileSync({str(div_wasm)!r});
if (!WebAssembly.validate(b)) throw new Error('validate failed');
const inst = new WebAssembly.Instance(new WebAssembly.Module(b), {{}});
const a = inst.exports.find_first(7n);
const c = inst.exports.branch_ret(5n);
const d = inst.exports.branch_ret(-2n);
if (a !== 22n || c !== 15n || d !== -12n) throw new Error([a, c, d].join(','));
console.log('OK');
"""
        )
        assert div_out.strip() == "OK", div_out
        print("[PASS] 6. Diverging TY_NEVER tail (loop & if/else) validates under --release")
    print("ALL wasm_l4_speed_size tests PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
