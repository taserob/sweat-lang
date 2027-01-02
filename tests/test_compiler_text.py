"""Check compiler text buffers, packed tokens, JSON and byte searches."""
import argparse
import json
from pathlib import Path
import random
import shutil
import subprocess
import tempfile

from test_backends import QEMU

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''module sweatc.main

use std.env (args)
use std.rt (buf_free, load_u8, load_u32, store_u8, store_u64, to_u8, to_u32, to_u64, to_usize)
use sweatc.sys (is_null, null_ptr, ptr_add, write_all)
use sweatc.mem (Arena, compiler_buffer, compiler_arena, arena_from_memory, arena_alloc, arena_calloc,
  name_record, u32vec_new, u32vec_push,
  CodeLabels, name_index, name_find, store_record_name,
  Str, interner_new, interner_get, bbuf_new, bbuf_append, bbuf_lit, bbuf_push, bbuf_u64_dec, bbuf_i64_dec, u64_dec_len, json_push_str,
  str_lit, str_contains, str_cmp, str_eq, str_eq_lit, str_find_range, str_starts_with, str_ends_with)
use sweatc.json_scan (json_match_key, json_read_str, json_skip_str, json_skip_val, json_skip_ws)
use sweatc.diag (diag_new, diag_register_source, diag_byte_to_line_col, span_empty, span_join)
use sweatc.ast (PMODE_OWNED, PMODE_REF, PMODE_INOUT, NK_EX_INT, NK_EX_FIELD,
  ast_for_sources, ast_add_file, ast_add, ast_get, ast_set, ast_kind, node_empty, ast_clone_node,
  ast_make_list, ast_list_len, ast_list_item, ast_node_span, ast_set_field_span, ast_field_span)
use sweatc.types (sym_empty, sym_pmode_flags, sym_pmode, sym_decl_state, SF_MUTATED, SF_ADDR_TAKEN)
use sweatc.elf (elf_pie_layout_demand, elf_seg_vaddr_of)
use sweatc.x64 (CC_NE, x64_new, x64_new_label, x64_bind_label, x64_nop, x64_jcc, x64_jmp, x64_relax_function, x64_loop_pad,
  x64_jtbl_dispatch, x64_begin_jtbl, x64_emit_jtbl_entry)
use sweatc.a64 (a64_new, a64_new_label, a64_add_fixup, a64_branches_fit, a64_tbz, a64_cbz,
  a64_ldr64, a64_str64, X0, X1, X16, X29, A64_FIX_B19, A64_FIX_B26)
use sweatc.lexer (Tok, TokList, toklist_push, toklist_kind, toklist_sym, toklist_span, toklist_get,
  toklist_set_span, toklist_payload, lex_file, lex_std_declarations, lex_std_body, TK_PENDING_BODY, TLF_STD_TRUSTED,
  TK_FN, TK_IDENT, TK_ENSURES, TK_OLD, TK_DOT, TK_RESULT, TK_SEMI, TK_BANG, TK_DOLLAR, TK_PERCENT, TK_FAILS,
  TK_AMP, TK_LPAR, TK_RPAR, TK_STAR, TK_PLUS, TK_COMMA, TK_MINUS, TK_SLASH, TK_COLON, TK_TYPESEMI,
  TK_LT, TK_EQ, TK_GT, TK_QMARK, TK_AT, TK_LSQB, TK_RSQB, TK_CARET, TK_LBRACE, TK_RBRACE, TK_PIPE,
  TK_EQEQ, TK_BANGEQ, TK_LE, TK_GE, TK_PLUSEQ, TK_MINUSEQ, TK_STAREQ, TK_SLASHEQ, TK_PERCENTEQ,
  TK_ARROW, TK_ANDAND, TK_OROR, TK_LSHIFT, TK_RSHIFT, TK_DOTDOT, TK_DOTDOTEQ, TK_STRING, TK_INT,
  TK_EOF)

// Exercise the exact signed-byte boundaries independently of instruction
// selection and register allocation in a particular source-level example.
fn branch_limits(inout a: Arena) unsafe {
  let mark = a.pos
  // An origin mask is reusable across moves, including a fetch-block
  // boundary. A truncated displacement would not reach the desired origin.
  var probe = x64_new(inout a)
  assert x64_loop_pad(probe, 29usize, 1u32) == 0usize
  probe.code_base_mod32 = 16usize
  for start in 0usize..32usize {
    for n in 0usize..32usize {
      let origin = (start + 16usize + n) & 31usize
      let mask = 1u32 << to_u32(origin)
      let want = if n <= 7usize { n } else { 0usize }
      assert x64_loop_pad(probe, start, mask) == want
      assert x64_loop_pad(probe, start, 0u32) == 0usize
    }
  }
  a.pos = mark
  for n in [126usize, 127usize, 128usize] {
    for forward in [true, false] {
      var x = x64_new(inout a)
      x.relax_enabled = true
      let target = x64_new_label(inout a, inout x)
      if forward { x64_jcc(inout a, inout x, CC_NE, target) }
      else { x64_bind_label(inout x, target) }
      for _ in 0usize..n { x64_nop(inout a, inout x) }
      if forward { x64_bind_label(inout x, target) }
      else { x64_jmp(inout a, inout x, target) }
      let old = x.code.len
      let map = x64_relax_function(inout a, inout x, 0usize, 0usize, 0usize, 0usize, 0usize)
      assert map.remap(old) == x.code.len
      if forward && n <= 127usize {
        assert x.code.len == n + 2usize && x.fixup_len == 0usize
        assert load_u8(x.code.ptr, 0usize) == 0x75u8 && load_u8(x.code.ptr, 1usize) == to_u8(n)
      } else if !forward && n == 126usize {
        assert x.code.len == n + 2usize && x.fixup_len == 0usize
        assert load_u8(x.code.ptr, n) == 0xebu8 && load_u8(x.code.ptr, n + 1usize) == 0x80u8
      } else {
        assert x.code.len == old && x.fixup_len == 1usize
      }
      a.pos = mark
    }
  }
}

fn a64_limits(inout a: Arena) unsafe {
  let mark = a.pos
  // The range scan only reads label and fixup metadata. Model a 128 MiB
  // span without allocating or writing the intervening instructions.
  for kind in [A64_FIX_B19, A64_FIX_B26] {
    let limit = if kind == A64_FIX_B19 { 1048576usize } else { 134217728usize }
    for forward in [true, false] {
      for distance in [limit - 4usize, limit, limit + 4usize] {
        var x = a64_new(inout a)
        let target = a64_new_label(inout a, inout x)
        x.labels.bind(target, if forward { distance } else { 0usize })
        a64_add_fixup(inout a, inout x, kind, if forward { 0usize } else { distance }, target)
        x.code.len = distance + 4usize
        assert a64_branches_fit(x, kind) == (distance < limit || (!forward && distance == limit))
        a.pos = mark
      }
    }
  }
  for forward in [true, false] {
    for distance in [32764usize, 32768usize, 32772usize] {
      var x = a64_new(inout a)
      let target = a64_new_label(inout a, inout x)
      x.labels.bind(target, if forward { distance } else { 0usize })
      x.code = bbuf_new(inout a, 33000usize)
      let pc = if forward { 0usize } else { distance }
      x.code.len = pc
      a64_tbz(inout a, inout x, X0, 45u32, target)
      let fits = distance < 32768usize || (!forward && distance == 32768usize)
      assert x.code.len == pc + (if fits { 4usize } else { 8usize })
      assert (x.fixup_len == 0usize) == fits
      a.pos = mark
    }
  }
  var branch = a64_new(inout a)
  let target = a64_new_label(inout a, inout branch)
  branch.wide_addresses = true
  a64_cbz(inout a, inout branch, X0, target)
  assert branch.code.len == 4usize
  branch.wide_cond = true
  a64_cbz(inout a, inout branch, X0, target)
  assert branch.code.len == 12usize
  a.pos = mark

  // The second access is at the lower address. SUB + LDP/STP must
  // reverse the register order and never consume X16 as data.
  for load in [true, false] {
    for alias in [false, true] {
      var x = a64_new(inout a)
      x.peep_enabled = true
      let r = if alias { X16 } else { X1 }
      if load {
        a64_ldr64(inout a, inout x, X0, X29, -768i32)
        a64_ldr64(inout a, inout x, r, X29, -776i32)
      } else {
        a64_str64(inout a, inout x, X0, X29, -768i32)
        a64_str64(inout a, inout x, r, X29, -776i32)
      }
      if alias {
        assert x.code.len > 8usize
      } else {
        assert x.code.len == 8usize
        let pair = if load { 0xa9400000u32 } else { 0xa9000000u32 }
        assert load_u32(x.code.ptr, 4usize) == (pair | (X16 << 5u32) | X1)
        assert x.last_x16_page_end == 0usize
      }
      a.pos = mark
    }
  }
}

// Distances use the smallest unsigned width that fits *before* shrinking
// the arms. The bytes must describe the final layout, with or without cuts.
fn table_limits(inout a: Arena) unsafe {
  let mark = a.pos
  for n in [255usize, 256usize, 65535usize, 65536usize] {
    for shrink in [true, false] {
      var x = x64_new(inout a)
      x.relax_enabled = true
      let table = x64_new_label(inout a, inout x)
      let first = x64_new_label(inout a, inout x)
      let last = x64_new_label(inout a, inout x)
      let pc = x64_jtbl_dispatch(inout a, inout x, table)
      let arms = x.code.len
      x64_bind_label(inout x, first)
      while x.code.len < arms + n - 6usize { x64_nop(inout a, inout x) }
      if shrink { x64_jmp(inout a, inout x, last) }
      else { for _ in 0..5 { x64_nop(inout a, inout x) } }
      x64_bind_label(inout x, last)
      x64_nop(inout a, inout x)
      let width = x64_begin_jtbl(inout a, inout x, pc, arms)
      let want = if n < 256usize { 1u32 } else if n < 65536usize { 2u32 } else { 4u32 }
      assert width == want
      x64_bind_label(inout x, table)
      let base = x.code.len
      x64_emit_jtbl_entry(inout a, inout x, base, first, width)
      x64_emit_jtbl_entry(inout a, inout x, base, last, width)
      let map = x64_relax_function(inout a, inout x, 0usize, 0usize, 0usize, 0usize, 0usize)
      let distance = if shrink { n - 5usize } else { n }
      let pos = map.remap(base)
      assert pos == arms + distance && x.code.len == pos + 2usize * to_usize(width)
      assert x.fixup_len == 1usize // only the RIP-relative table address remains
      for i in 0usize..to_usize(width) {
        let shift = i * 8usize
        assert load_u8(x.code.ptr, pos + i) == to_u8(distance >> shift)
        assert load_u8(x.code.ptr, pos + to_usize(width) + i) == to_u8(1usize >> shift)
      }
      a.pos = mark
    }
  }
}

// With seven headers the first cut is 64 bytes earlier than with six.
// Moving one whole function onto each preceding page makes an exact fit.
fn island_limits(inout a: Arena) unsafe {
  let mark = a.pos
  for page in [4096usize, 16384usize] {
    var ends = u32vec_new(inout a, 7usize)
    for i in 1usize..4usize {
      u32vec_push(inout a, inout ends, to_u32(i * page - 464usize))
      u32vec_push(inout a, inout ends, to_u32(i * page - 400usize))
    }
    let cold = 3usize * page + 2000usize
    u32vec_push(inout a, inout ends, to_u32(cold))
    for excess in [0usize, 1usize] {
      let len = 4usize * page - 400usize + excess
      // Use rodata > page on 4 KiB pages to exercise the separate-RO 6-vs-7 header cut
      // (<= 4-page 4 KiB PIEs with <= 1 page of .rodata fold .rodata into the final RX island).
      let ro_sep = if page == 4096usize { page + 64usize } else { 512usize }
      let l = elf_pie_layout_demand(len, ro_sep, 0usize, true, true, page / 2usize, cold, ends.ptr, ends.len, page)
      assert l.phnum == to_u32(6usize + excess)
      assert l.seg_cnt == 4usize + excess && l.seg_cold_idx == 4usize
      assert l.separate_ro && l.seg_src[l.seg_cnt] == len
      assert l.text_off == 400usize + 64usize * excess
      assert l.cold_split == cold * excess
      for i in 0usize..4usize {
        let lo = l.seg_src[i]
        assert l.seg_src[i + 1usize] == (if i == 3usize && excess == 1usize { cold } else { (i + 1usize) * page - l.text_off })
        let size = l.seg_src[i + 1usize] - lo
        let start = elf_seg_vaddr_of(l, lo)
        assert (start & 31usize) == ((l.text_off + lo) & 31usize)
        assert start % page == l.seg_foff[i] % page
        assert start % page + size <= page
        assert elf_seg_vaddr_of(l, lo + size - 1usize) == start + size - 1usize
        if i > 0usize { assert start == i * 2usize * page }
      }
      if page == 16384usize {
        assert l.rodata_off % page == 0usize && l.cold_off % page == 0usize
      }
      let rw = elf_pie_layout_demand(len, ro_sep, 8usize, true, true, page / 2usize, cold, ends.ptr, ends.len, page)
      assert rw.seg_cnt == 0usize && rw.bss_delta != 0usize
    }
    if page == 4096usize {
      let compact = elf_pie_layout_demand(4usize * page - 400usize, 512usize, 0usize, true, true, page / 2usize, cold, ends.ptr, ends.len, page)
      assert !compact.separate_ro && compact.phnum == 4u32 && compact.seg_cnt == 3usize
    }
  }
  a.pos = mark
}

fn node_storage(inout a: Arena) unsafe {
  // A comment-heavy input only needs a bounded list/path hint. Poison the
  // memory we will reuse, including the sentinel and every node's origin bit.
  let sparse = ast_for_sources(inout a, 268435456usize)
  assert sparse.node_count == 1u32 && a.pos < 9usize * 1048576usize
  a.pos = 0usize
  let dirty = arena_alloc(inout a, 5usize * 1048576usize)
  for i in 0usize..655360usize { store_u64(dirty, 8usize * i, U64.max) }
  a.pos = 0usize
  var tree = ast_for_sources(inout a, 0usize)
  assert ast_kind(tree, 0u32) == 0u32 && ast_get(tree, 0u32).val == 0u64
  let name = str_lit("nodes.swt")
  let fid = ast_add_file(inout a, inout tree, name, name.ptr, name.len)
  var sp = span_empty(name)
  sp.src_file = fid + 1u32
  // Force the directory to double at 16384 and 32768. Clone a list
  // across 65536, with a child on each side of the first block boundary.
  for id in 1u32..65534u32 {
    sp.s_line = id
    sp.fixable = id != 2048u32
    var n = node_empty(NK_EX_INT, fid, sp)
    n.val = U64.max - to_u64(id)
    assert ast_add(inout a, inout tree, n) == id
  }
  var field = node_empty(NK_EX_FIELD, fid, sp)
  field.a = 2048u32
  let f = ast_add(inout a, inout tree, field)
  ast_set_field_span(inout a, inout tree, f, sp)
  var items = u32vec_new(inout a, 2usize)
  u32vec_push(inout a, inout items, 2047u32)
  u32vec_push(inout a, inout items, f)
  let list = ast_make_list(inout a, inout tree, fid, sp, items)
  let copy = ast_clone_node(inout a, inout tree, list)
  assert list == 65535u32 && ast_list_len(tree, copy) == 2usize
  assert ast_list_item(tree, copy, 0usize) == 65536u32
  let cloned = ast_list_item(tree, copy, 1usize)
  assert ast_field_span(tree, cloned).s_line == sp.s_line
  assert !ast_node_span(tree, ast_get(tree, cloned).a).fixable
  // 64 bytes/node plus one incomplete block and small metadata tables.
  assert a.pos < 5usize * 1048576usize
  for id in 1u32..65534u32 {
    let n = ast_get(tree, id)
    assert n.kind == NK_EX_INT && n.s_line == id && n.val == U64.max - to_u64(id)
    assert ast_node_span(tree, id).fixable == (id != 2048u32)
  }
  ast_set(tree, 2048u32, ast_get(tree, 1u32))
  assert !ast_node_span(tree, 2048u32).fixable
  assert ast_get(tree, ast_get(tree, cloned).a).val == U64.max - 2048u64
  a.pos = 0usize
}

fn native_tables(inout arena: Arena) unsafe {
  // Mutation and address escape are independent of the parameter ABI.
  for mode in [PMODE_OWNED, PMODE_REF, PMODE_INOUT] {
    var s = sym_empty()
    s.flags = sym_pmode_flags(mode)
    assert (s.flags & (SF_MUTATED | SF_ADDR_TAKEN)) == 0u32 && sym_pmode(s) == mode
    s.flags = s.flags | SF_MUTATED
    assert (s.flags & SF_ADDR_TAKEN) == 0u32 && sym_pmode(s) == mode
    s.flags = s.flags | SF_ADDR_TAKEN
    assert sym_pmode(s) == mode && sym_decl_state(s) == 0u32
  }
  var labels = CodeLabels.new(inout arena, 1usize)
  let entry = labels.reserve(inout arena, 1usize)
  assert !labels.bound(entry)
  labels.bind(entry, 0usize)
  let first = labels.reserve(inout arena, 64usize)
  assert first == entry + 1usize && labels.bound(entry) && labels.offset(entry) == 0u64
  for i in first..labels.len { assert !labels.bound(i) }
  assert !labels.bound(labels.len)
  labels.bind(first, 32usize)
  labels.bind(first, 80usize)
  assert labels.offset(first) == 80u64

  let records = arena_alloc(inout arena, 72usize)
  let a = str_lit("first")
  let b = str_lit("second")
  store_record_name(records, a)
  store_record_name(ptr_add(records, 24usize), b)
  store_record_name(ptr_add(records, 48usize), a)
  var names = name_index(records, 3usize, 24usize)
  let mark = arena.pos
  assert name_find(inout arena, inout names, a, 2usize) == 2usize
  assert arena.pos == mark
  assert name_find(inout arena, inout names, b, 0usize) == 1usize
  let indexed = arena.pos
  assert name_find(inout arena, inout names, a, 3usize) == 0usize
  assert name_find(inout arena, inout names, a, 2usize) == 2usize
  assert name_find(inout arena, inout names, str_lit("absent"), 3usize) == 3usize
  assert arena.pos == indexed
}

fn diagnostic_sources(inout arena: Arena) unsafe {
  var de = diag_new(inout arena, true)
  // Cross several source table growths. Look up older entries after every
  // growth, including a byte inside CRLF and a non-ASCII column.
  let names = arena_alloc(inout arena, 514usize)
  let src = str_lit("a\r\nβ\r🌊\nx")
  for i in 0usize..257usize {
    store_u8(names, 2usize * i, to_u8(65usize + i / 26usize))
    store_u8(names, 2usize * i + 1usize, to_u8(65usize + i % 26usize))
    let file = Str(ptr: ptr_add(names, i * 2usize), len: 2usize)
    diag_register_source(inout arena, inout de, file, src)
    let before = arena.pos
    let (ln, col) = diag_byte_to_line_col(inout arena, inout de, file, src, 10usize)
    assert ln == 3u32 && col == 2u32 && arena.pos > before
    let indexed = arena.pos
    let first = Str(ptr: names, len: 2usize)
    let (cr, crcol) = diag_byte_to_line_col(inout arena, inout de, first, src, 2usize)
    assert cr == 1u32 && crcol == 3u32 && arena.pos == indexed
  }
  let stable = arena.pos
  for i in 0usize..257usize {
    let file = Str(ptr: ptr_add(names, (256usize - i) * 2usize), len: 2usize)
    let (ln, col) = diag_byte_to_line_col(inout arena, inout de, file, src, 99usize)
    assert ln == 4u32 && col == 2u32
  }
  assert arena.pos == stable

  // An index borrowing eleven records also supports appending names.
  let records = arena_alloc(inout arena, 11usize * 16usize)
  for i in 0usize..11usize {
    let file = Str(ptr: ptr_add(names, i * 2usize), len: 2usize)
    store_record_name(ptr_add(records, 16usize * i), file)
  }
  var growing = name_index(records, 11usize, 16usize)
  for i in 11usize..257usize {
    let file = Str(ptr: ptr_add(names, i * 2usize), len: 2usize)
    let entry = name_record(inout arena, inout growing, file, true)
    assert !is_null(entry) && growing.count == i + 1usize
  }
  for i in 0usize..257usize {
    let file = Str(ptr: ptr_add(names, i * 2usize), len: 2usize)
    assert name_find(inout arena, inout growing, file, growing.count) == i
  }

  // Replace the same path in-place. Every re-registration invalidates the
  // previous line table, even with equal source addresses and lengths.
  let path = str_lit("AA")
  let edit = Str(ptr: arena_alloc(inout arena, 2usize), len: 2usize)
  store_u8(edit.ptr, 0usize, 10u8)
  store_u8(edit.ptr, 1usize, 97u8)
  diag_register_source(inout arena, inout de, path, edit)
  let (line1, col1) = diag_byte_to_line_col(inout arena, inout de, path, edit, 2usize)
  assert line1 == 2u32 && col1 == 2u32
  store_u8(edit.ptr, 0usize, 98u8)
  let mark = arena.pos
  for _ in 0..1000 { diag_register_source(inout arena, inout de, path, edit) }
  assert arena.pos == mark
  let (line2, col2) = diag_byte_to_line_col(inout arena, inout de, path, edit, 2usize)
  assert line2 == 1u32 && col2 == 3u32
  let (old, old_col) = diag_byte_to_line_col(inout arena, inout de, path, src, 12usize)
  assert old == 4u32 && old_col == 2u32
  let (miss, miss_col) = diag_byte_to_line_col(inout arena, inout de, str_lit("missing"), src, 5usize)
  assert miss == 2u32 && miss_col == 2u32
}

fn lexical_tokens(inout arena: Arena) unsafe {
  var it = interner_new(inout arena)
  var de = diag_new(inout arena, true)
  // fn and gy collide in the short spelling cache. old and result must
  // change kinds inside ensures, except after a dot.
  let source = str_lit("fn gy fn old result ensures old .old result .result\nold result ! $ % & ( ) * + , - . / : ; < = > ? @ [ ] ^ { } | == != <= >= += -= *= /= %= -> && || << >> .. ..= \"01234567\\n🌊abcdefghijklmnop\" r#\"01234567\\nabcdefgh\"# 42u32")
  let list = lex_file(inout arena, inout it, inout de, str_lit("lex.swt"), source.ptr, source.len)
  assert de.error_count == 0u32
  let expected = [
    TK_FN, TK_IDENT, TK_FN, TK_IDENT, TK_IDENT, TK_ENSURES, TK_OLD, TK_DOT, TK_IDENT, TK_RESULT,
    TK_DOT, TK_IDENT, TK_SEMI, TK_IDENT, TK_IDENT, TK_BANG, TK_DOLLAR, TK_PERCENT, TK_AMP, TK_LPAR,
    TK_RPAR, TK_STAR, TK_PLUS, TK_COMMA, TK_MINUS, TK_DOT, TK_SLASH, TK_COLON, TK_TYPESEMI, TK_LT,
    TK_EQ, TK_GT, TK_QMARK, TK_AT, TK_LSQB, TK_RSQB, TK_CARET, TK_LBRACE, TK_RBRACE, TK_PIPE,
    TK_EQEQ, TK_BANGEQ, TK_LE, TK_GE, TK_PLUSEQ, TK_MINUSEQ, TK_STAREQ, TK_SLASHEQ, TK_PERCENTEQ,
    TK_ARROW, TK_ANDAND, TK_OROR, TK_LSHIFT, TK_RSHIFT, TK_DOTDOT, TK_DOTDOTEQ, TK_STRING,
    TK_STRING, TK_INT, TK_SEMI, TK_EOF
  ]
  var i = 0usize
  for k in expected {
    assert toklist_kind(list, i) == k
    i += 1usize
  }
  assert i == list.len
  assert toklist_kind(list, USize.max) == TK_EOF
  let end = toklist_span(list, USize.max)
  assert end.s_byte == to_u32(source.len) && end.e_byte == end.s_byte
  assert toklist_sym(list, 0usize) == toklist_sym(list, 2usize)
  assert str_eq_lit(interner_get(it, toklist_sym(list, 1usize)), "gy")
  assert str_eq_lit(interner_get(it, toklist_sym(list, list.len - 5usize)), "01234567\n🌊abcdefghijklmnop")
  assert str_eq_lit(interner_get(it, toklist_sym(list, list.len - 4usize)), "01234567\\nabcdefgh")
  let number = toklist_get(list, list.len - 3usize)
  assert number.s_line == 2u32 && number.int_val == 42u64 && number.e_byte == to_u32(source.len)
}

fn same_token(ref lhs: Tok, ref rhs: Tok) {
  assert lhs.kind == rhs.kind && lhs.sym == rhs.sym
  assert lhs.s_byte == rhs.s_byte && lhs.e_byte == rhs.e_byte
  assert lhs.s_line == rhs.s_line && lhs.s_col == rhs.s_col
  assert lhs.e_line == rhs.e_line && lhs.e_col == rhs.e_col
  assert lhs.int_val == rhs.int_val && lhs.int_suf == rhs.int_suf && lhs.overflow == rhs.overflow
}

// Reinsert deferred bodies and compare the complete token stream, including
// implicit semicolons and absolute positions after nested, multiline bodies.
fn deferred_tokens(inout arena: Arena) unsafe {
  var it = interner_new(inout arena)
  var de = diag_new(inout arena, true)
  let file = str_lit("<std>/fixture.swt")
  let src = str_lit(r###"module std.fixture
pub fn nested(x: Int) -> Int {
var sum = x
for i in 0..20 {
if i > 1 { sum += i }
}
let constant = 18446744073709551615u64
sum
}
fn single(x: Int) -> Int { let a = x + 21; let b = a * 2; let c = b + a; let d = c + b; d + c }
fn short() -> Int { 0 }
fn fallible(x: Int) fails { VeryLongErrorNameAlpha, VeryLongErrorNameBeta,
VeryLongErrorNameGamma, VeryLongErrorNameDelta } -> Int { x }
fn contract(n: Int) -> Int {
requires n >= 0
ensures result >= 0
example contract(2) == 3
let one = 1
n + one
}
fn named(n: Int) -> total: Int = 1 { for i in 0..n { total += i }; for i in 0..n { total += i * 2 } }
fn literal() -> String { let padding = 123456789; let text = "the } and { are quoted"; text }
fn escaped() -> String { let padding = 123456789; let text = "a \" } quoted"; text }
fn raw() -> String { let padding = 123456789; let text = r#"a " } raw " string"#; text }
fn byte_string() -> Bytes { let padding = 123456789; let text = b"the } and { are bytes"; text }
fn multiline(
x: Int, y: Int
) -> Int {
let a = x + 21; let b = a * 2; let c = b + a; let d = c + b; d + c + y
}
trait Eager {
fn run(ref self) -> Int { let a = 124; let b = a * 2; let c = b + a; let d = c + b; d + c }
}
impl Sample {
fn risky(ref self) fails /* set */ { VeryLongErrorNameAlpha, VeryLongErrorNameBeta, VeryLongErrorNameGamma } -> Int { self.value }
pub fn show(ref self) -> String { let v = self.value; let text = "a method with {v} in it"; text }
pub fn plain(ref self) -> Int { let a = self.value; let b = a * 2; let c = b + a; let d = c + b; d + c }
fn contract(ref self) -> Int {
requires self.value >= 0
let a = self.value; let b = a * 2; let c = b + a; let d = c + b; d + c
}
}
fn comments(x: Int) -> Int { /* } */ let double = x + x; let triple = x + double; triple + x }
macro nested_fn(x) { fn inner() -> Int { let a = 1; let b = a + $x; let c = b + a; let d = c + b; d + c } }
"###)
  let lazy = lex_std_declarations(inout arena, inout it, inout de, file, src)
  let full = lex_file(inout arena, inout it, inout de, file, src.ptr, src.len)
  assert de.error_count == 0u32 && (lazy.flags & (0xffffffffu32 ^ TLF_STD_TRUSTED)) == full.flags && (lazy.flags & TLF_STD_TRUSTED) != 0u32 && (full.flags & TLF_STD_TRUSTED) == 0u32
  var j = 0usize
  var count = 0usize
  for i in 0usize..lazy.len {
    if toklist_kind(lazy, i) != TK_PENDING_BODY {
      same_token(toklist_get(lazy, i), toklist_get(full, j))
      j += 1usize
      continue
    }
    count += 1usize
    assert toklist_kind(lazy, i - 1usize) == TK_LBRACE && toklist_kind(lazy, i + 1usize) == TK_RBRACE
    assert toklist_kind(lazy, i - 2usize) != TK_FAILS
    var sp = span_join(toklist_span(lazy, i - 1usize), toklist_span(lazy, i + 1usize))
    sp.src_file = 7u32
    let body = lex_std_body(inout arena, inout it, inout de, src, sp)
    assert de.error_count == 0u32 && body.src_len == src.len && body.src_file == sp.src_file
    same_token(toklist_get(body, 0usize), toklist_get(full, j - 1usize))
    var k = 1usize
    loop {
      assert k < body.len && j < full.len
      let tok = toklist_get(body, k)
      same_token(tok, toklist_get(full, j))
      if tok.kind == TK_RBRACE && tok.e_byte == sp.e_byte { break }
      k += 1usize
      j += 1usize
    }
  }
  // nested, single, escaped, multiline and Sample.plain.
  assert count == 5usize && j == full.len
}

fn packed_tokens(inout arena: Arena) unsafe {
  let file = str_lit("example.swt")
  var list = TokList(file: file, ptr: null_ptr(), len: 0usize, cap: 0usize,
    src_ptr: file.ptr, src_len: file.len, origins: null_ptr(), desc: null_ptr())
  // Exercise every tag bit, both overflow states and growth of the backing array.
  for i in 0usize..512usize {
    let tag = to_u32(i % 256usize)
    toklist_push(inout arena, inout list, Tok(kind: tag, sym: U32.max - tag,
      s_line: 1u32, s_col: 2u32, s_byte: 3u32, e_line: 4u32, e_col: 5u32, e_byte: U32.max,
      int_suf: 255u32 - tag, overflow: i >= 256usize, int_val: U64.max - to_u64(i)))
  }
  toklist_set_span(list, 255usize, 7u32, 8u32, 9u32, 10u32, 11u32, 12u32)
  toklist_payload(list, 256usize, U32.max)
  for i in 0usize..512usize {
    let tag = to_u32(i % 256usize)
    let t = toklist_get(list, i)
    let sp = toklist_span(list, i)
    assert str_eq(sp.file, file)
    assert sp.s_line == t.s_line && sp.s_col == t.s_col && sp.s_byte == t.s_byte
    assert sp.e_line == t.e_line && sp.e_col == t.e_col && sp.e_byte == t.e_byte
    assert t.kind == tag && toklist_kind(list, i) == t.kind
    assert t.sym == U32.max - tag && toklist_sym(list, i) == t.sym
    assert t.int_suf == 255u32 - tag && t.overflow == (i >= 256usize)
    let payload = if i == 256usize { to_u64(U32.max) } else { U64.max - to_u64(i) }
    assert t.int_val == payload
    if i == 255usize {
      assert t.s_line == 7u32 && t.s_col == 8u32 && t.s_byte == 9u32
      assert t.e_line == 10u32 && t.e_col == 11u32 && t.e_byte == 12u32
    } else {
      assert t.s_line == 1u32 && t.s_col == 2u32 && t.s_byte == 3u32
      assert t.e_line == 4u32 && t.e_col == 5u32 && t.e_byte == U32.max
    }
  }
}

fn main() io {
  unsafe {
    let buf = compiler_buffer(10usize * 1048576usize)
    var a = compiler_arena(buf)
    node_storage(inout a)
    branch_limits(inout a)
    a64_limits(inout a)
    table_limits(inout a)
    island_limits(inout a)
    // Overlap two dirty ranges, an alignment gap and untouched pages.
    let p = arena_alloc(inout a, 5usize)
    let q = arena_alloc(inout a, 8193usize)
    for i in 0usize..5usize { store_u8(p, i, 255u8) }
    for i in 0usize..8193usize { store_u8(q, i, 255u8) }
    a.pos = 5usize
    let first = arena_calloc(inout a, 32usize)
    assert load_u8(p, 4usize) == 255u8 && load_u8(q, 32usize) == 255u8
    for i in 0usize..32usize { assert load_u8(first, i) == 0u8 }
    a.pos = 0usize
    let both = arena_calloc(inout a, 10000usize)
    for i in 0usize..10000usize { assert load_u8(both, i) == 0u8 }
    // A buffer provided by a caller need not start zeroed.
    store_u8(both, 0usize, 255u8)
    var reused = arena_from_memory(both, 10000usize)
    assert load_u8(arena_calloc(inout reused, 1usize), 0usize) == 0u8
    // Append an unaligned slice of the completed prefix, with and
    // without growth. The prefix must survive a change of backing store.
    for n in [0usize, 1usize, 7usize, 8usize, 15usize, 16usize, 17usize,
              31usize, 32usize, 33usize, 64usize, 127usize, 128usize, 129usize] {
      var part = bbuf_new(inout a, 64usize)
      for i in 0usize..n + 1usize { bbuf_push(inout a, inout part, to_u8(i)) }
      let src = ptr_add(part.ptr, 1usize)
      bbuf_append(inout a, inout part, src, n)
      assert part.len == n * 2usize + 1usize
      for i in 0usize..n {
        assert load_u8(part.ptr, i + 1usize) == to_u8(i + 1usize)
        assert load_u8(part.ptr, n + 1usize + i) == to_u8(i + 1usize)
      }
    }
    // Compact an initialized span inside the same backing store.
    // The last native block would reread overwritten source bytes.
    var shifted = bbuf_new(inout a, 64usize)
    for i in 0usize..18usize { bbuf_push(inout a, inout shifted, to_u8(i)) }
    shifted.len = 0usize
    let from = ptr_add(shifted.ptr, 1usize)
    bbuf_append(inout a, inout shifted, from, 17usize)
    for i in 0usize..17usize { assert load_u8(shifted.ptr, i) == to_u8(i + 1usize) }
    var out = bbuf_new(inout a, 64usize)
    // The first two-digit value crosses the 64-byte buffer boundary.
    for _ in 0..63 { bbuf_push(inout a, inout out, 32u8) }
    for number in [NUMBERS] {
      let offset = out.len
      bbuf_u64_dec(inout a, inout out, number)
      assert out.len - offset == u64_dec_len(number)
      bbuf_push(inout a, inout out, 10u8)
    }
    bbuf_i64_dec(inout a, inout out, Int.min)
    // Interleave borrowed strings and temporary values across buffer growth.
    for i in 0..64 {
      let key = "key{i}"
      bbuf_lit(inout a, inout out, key)
      bbuf_lit(inout a, inout out, ":{i} ")
      bbuf_lit(inout a, inout out, key)
    }
    let bytes = arena_alloc(inout a, 256usize)
    for i in 0usize..256usize { store_u8(bytes, i, to_u8(i)) }
    json_push_str(inout a, inout out, Str(ptr: bytes, len: 256usize))
    let argv = args()
    for i in 1usize..argv.len() {
      let text = str_lit(argv[i])
      let (end, value) = json_read_str(inout a, text, 0usize)
      assert !is_null(value.ptr) && end == text.len && load_u8(value.ptr, value.len) == 0u8
      assert json_skip_str(text, 0usize) == end && json_skip_val(text, 0usize) == end
      let mark = a.pos
      let (next, matched) = json_match_key(inout a, text, 0usize, value)
      assert matched && next == end && mark == a.pos
      let (skip, other) = json_match_key(inout a, text, 0usize, str_lit("non-matching key"))
      assert !other && skip == end && mark == a.pos
      assert write_all(1, value.ptr, value.len)
      json_push_str(inout a, inout out, value)
    }
    assert write_all(1, out.ptr, out.len)
    let nested = str_lit(" \t\r\n[1, {\"key\":\"\\\"}[]\",\"k\":[[]]}] ,2")
    assert json_skip_ws(nested, 0usize) == 4usize
    assert json_skip_val(nested, 0usize) == nested.len - 3usize
    let partial = str_lit("\"unterminated\\")
    let (stop, missing) = json_read_str(inout a, partial, 0usize)
    assert stop == partial.len && is_null(missing.ptr)
    let (past, match_empty) = json_match_key(inout a, partial, 0usize, str_lit(""))
    assert past == partial.len && !match_empty
    assert json_skip_str(partial, 0usize) > partial.len
    assert json_skip_val(partial, 0usize) == partial.len
    let hay = str_lit("HAYSTACK")
    assert str_contains(hay, str_lit("")) && str_starts_with(hay, "") && str_ends_with(hay, "")
    assert str_starts_with(hay, "abc") && str_ends_with(hay, "abc")
    assert !str_starts_with(hay, "bc") && !str_ends_with(hay, "ab")
    assert str_eq(hay, hay) && str_cmp(hay, hay) == 0
    assert str_cmp(str_lit(""), hay) == -1 && str_cmp(hay, str_lit("abc")) == 1
    assert str_cmp(str_lit("a\0z"), str_lit("a\0x")) == 1
    assert str_cmp(str_lit("Z"), str_lit("µ")) == -1
    SEARCHES
    native_tables(inout a)
    diagnostic_sources(inout a)
    lexical_tokens(inout a)
    deferred_tokens(inout a)
    packed_tokens(inout a)
    buf_free(buf)
  }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2", type=Path)
    args = parser.parse_args()
    rng = random.Random(9301)
    values = ["", "a", "🙂", "\b\f\t\n\r\"\\/\0", "µ水" * 127, "x" * 4096 + "\n" + "z" * 4096]
    # Force the escaped path, then cross a buffer boundary with ordinary
    # bytes, a surrogate pair, an escape or the trailing zero.
    values += ["\n" + "x" * (n - 1) + tail for n in (61, 62, 63, 64, 65, 127, 128)
               for tail in ("", "x", "🌊", "\t")]
    values += ["".join(rng.choices('Aab42\\"🌊水ê\0\r\t', k=rng.randrange(128))) for _ in range(96)]
    encoded = [json.dumps(v, ensure_ascii=ascii_only) for v in values for ascii_only in (True, False)]
    encoded.extend([r'"\/"', r'"\ud800"', r'"\udc00"', r'"\ud800\u0041"'])
    decoded = [v for v in values for _ in range(2)] + ["/", "�", "�", "�A"]
    numbers = [10, 0, 2**64 - 1] + [10**p + i for p in range(20) for i in (-1, 0, 1)]
    expected = "".join(decoded).encode() + b" " * 63
    expected += "".join(f"{n}\n" for n in numbers).encode() + str(-(2**63)).encode()
    expected += "".join(f"key{i}:{i} key{i}" for i in range(64)).encode()
    expected += json.dumps(bytes(range(128)).decode() + "�" * 128).replace(r"\u007f", "\x7f").encode()
    expected += "".join(json.dumps(v, ensure_ascii=False) for v in decoded).encode()
    hay = "abc" + "a" * 127 + "x" + "a" * 127 + "abc"
    checks = []
    for n in (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255):
        other = hay[:n] + "b" + hay[n + 1:]
        if hay == other:
            other = hay[:n] + "a" + hay[n + 1:]
        checks.append(f'assert !str_eq_lit(hay, "{other}") && '
                      f'str_cmp(hay, str_lit("{other}")) == {1 if hay > other else -1}')
    for needle in ("", "a", "x", "abc", "ba", "aaaaxaa", "aaaaab", "a" * 33, hay + "x"):
        for start in (0, 1, 64, 129, 131, 258, len(hay)):
            for end in (start, min(start + 15, len(hay)), len(hay) - 1, len(hay)):
                pos = hay.find(needle, start, end) if needle else -1
                checks.append(f'assert str_find_range(hay, {start}usize, {end}usize, str_lit("{needle}"))'
                              f' == {end if pos < 0 else pos}usize')
    with tempfile.TemporaryDirectory() as tmp:
        package = Path(tmp)
        src = package / "src"
        src.mkdir()
        (package / "sweat.json").write_text('{"name":"sweatc","src":"src"}')
        for name in ("host", "sys", "mem", "json_scan", "lexer", "type_ext", "ast", "diag",
                     "types", "version", "elf", "elf_obj", "cabi_header", "trace_emit",
                     "baremetal", "rt_layout", "dwarf", "x64", "a64"):
            shutil.copyfile(ROOT / "compiler" / "src" / f"{name}.swt", src / f"{name}.swt")
        source = SOURCE.replace("NUMBERS", ", ".join(f"{v}u64" for v in numbers))
        (src / "main.swt").write_text(source.replace("HAYSTACK", hay).replace("SEARCHES", "\n    ".join(checks)))
        exe = package / "runner"
        for target, mode, prefix in (("x86_64", "--no-opt", []), ("x86_64", "--release", []),
                                     ("aarch64", "--release", [QEMU])):
            subprocess.run([args.compiler, "build", package, "--no-cache", "--human", "--target",
                            target, mode, "-o", exe], check=True, timeout=45)
            assert subprocess.check_output([*prefix, exe, *encoded], timeout=15) == expected
            print(f"{target} {mode} passed lexer and 512 packed tokens, {len(encoded)} JSON strings and {len(checks)} bounded searches")


if __name__ == "__main__":
    main()
