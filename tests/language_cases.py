"""Shared success cases for native Linux, AArch64 under QEMU and Wasm/WASI."""

from pathlib import Path

_FIXTURES = Path(__file__).resolve().parent / "fixtures"

# Each program also checks heap_live_count() after the test scope has ended.
LANGUAGE_CASES = (
    (_FIXTURES / "lang_drop.swt", "drop-with-ok", "Drop order and with blocks"),
    (_FIXTURES / "lang_box.swt", "box-weak-ok", "Box and Weak lifetimes, cycles and auto-dereference"),
    (_FIXTURES / "lang_operators.swt", "ops-ok", "Overloaded operators and compound assignments"),
    (_FIXTURES / "lang_structural_eq.swt", "structural-eq-ok", "Structural equality of arrays, tuples, Option and Box"),
    (_FIXTURES / "lang_derive.swt", "enum-derive-ok", "Enum derives with nested and optional payloads"),
    (_FIXTURES / "lang_derive_lengths.swt", "derive-lengths-ok", "Derives with const and arithmetic array lengths"),
    (_FIXTURES / "lang_iterator.swt", "iter-ok", "Owned, borrowed and generic iterators"),
    (_FIXTURES / "lang_contracts.swt", "contracts-ok", "Contracts, old values and fallible returns"),
    (_FIXTURES / "lang_owned_eq_aggregate.swt", "owned-eq-ok", "Owned element eq in aggregates keeps originals live"),
    (_FIXTURES / "lang_unwrap.swt", "unwrap-ok", "Option/Result conditional wildcards, unwrap/expect/unwrap_or_else, contextual default method, trailing operator continuation"),
    (_FIXTURES / "lang_defer.swt", "defer-ok", "Block-scoped defer LIFO ordering, drops interleave, early exits and loops"),
)
