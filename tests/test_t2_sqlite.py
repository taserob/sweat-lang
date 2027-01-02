#!/usr/bin/env python3
"""Comprehensive test suite for std.sqlite (pure-Sweat, zero-libc, SQLite-format-3 engine).

Sections:
  1. SQL semantics cross-check vs Python sqlite3 (>= 250 SELECT queries) + DML/API/PRAGMA checks
  2. File-format interoperability both directions (Sweat <-> Python sqlite3 & sqlite3 CLI, >10 MB DB)
  3. Crash safety (SIGKILL mid-transaction + hot-journal rollback, deterministic & random timing)
  4. Sweat and stock SQLite locking, journal recovery, large-file allocation and concurrent writers
  5. Corruption fuzz (>= 320 corrupted DB variants) + SQL parser hardening (100k parens, huge/garbage SQL)
  6. Query planner (db.plan, EXPLAIN QUERY PLAN, stat_rows_visited on 100k-row table)
  7. Performance table vs Python sqlite3 (100k insert, 100k indexed lookups, range scan, GROUP BY)
  8. Invariants (0 heap leaks via heap_live_count, 0 PT_INTERP/0 RWX/NX stack, hello 840 B x64 / 792 B a64)
"""

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
import math
import os
import random
import select
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import traceback

from elf_checks import assert_zero_libc_pie

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            for line in str(detail).splitlines()[:15]:
                print(f"         {line}")


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def compile_sweat(sweat_bin, td, name, source, extra_args=None):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    cmd = [sweat_bin, "build", src_path, "-o", bin_path, "--human"] + (extra_args or [])
    b = run_cmd(cmd)
    if b.returncode != 0:
        return None, f"build failed:\n{b.stdout}\n{b.stderr}"
    ok_pie, pie_err = assert_zero_libc_pie(bin_path)
    if not ok_pie:
        return None, pie_err
    return bin_path, ""


def compile_and_run(sweat_bin, td, name, source, args=None, timeout=60, extra_args=None):
    bin_path, err = compile_sweat(sweat_bin, td, name, source, extra_args=extra_args)
    if err:
        return False, "", err
    try:
        r = run_cmd([bin_path] + (args or []), timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "", f"timed out after {timeout}s"
    if r.returncode != 0:
        return False, r.stdout, f"run rc={r.returncode}: stdout={r.stdout[-500:]!r} stderr={r.stderr[-500:]!r}"
    return True, r.stdout, ""


# =============================================================================
# Section 1: SQL semantics cross-check (>= 250 SELECT queries) + DML/API checks
# =============================================================================

SEMANTICS_SETUP_SQL = """
CREATE TABLE nums (
  id INTEGER PRIMARY KEY,
  a INTEGER,
  b INTEGER,
  r REAL,
  t TEXT,
  bl BLOB
);
INSERT INTO nums VALUES
  (1,  10,   3,   2.5,       'alpha',        X'000102'),
  (2,  -7,   2,   -3.75,     'Alpha',        X'deadbeef'),
  (3,   0,   0,   0.0,       '',             X''),
  (4,  42,  -5,   1.25,      '42',           X'4142'),
  (5,  NULL, 7,   NULL,      NULL,           NULL),
  (6,  10,   NULL, 0.5,      '  hello  ',    X'0102'),
  (7,  100,  25,  100.0,     '100% pure_ok', X'ff'),
  (8,  -100, -4,  1e-5,      'a\\b%c_d',     X'00'),
  (9,  7,    2,   3.14159265, 'Beta',        X'cafe'),
  (10, 9223372036854775807, 1, 1e10, 'gamma', X'1234'),
  (11, -9223372036854775808, -1, -0.0, 'DELTA', X'abcd'),
  (12, 15,   4,   2.5,       '3.5',          X'414243');

CREATE INDEX idx_nums_a ON nums(a);

CREATE TABLE depts (
  code TEXT PRIMARY KEY,
  label TEXT,
  budget INTEGER
);
INSERT INTO depts VALUES
  ('ENG', 'Engineering', 500),
  ('OPS', 'Operations',  300),
  ('HR',  'People',      150),
  ('RND', 'Research',    NULL);

CREATE TABLE people (
  id INTEGER PRIMARY KEY,
  name TEXT,
  dept TEXT,
  salary INTEGER,
  bonus REAL,
  mgr_id INTEGER
);
INSERT INTO people VALUES
  (1, 'Alice',   'ENG', 120, 10.5, NULL),
  (2, 'bob',     'ENG', 100, 5.0,  1),
  (3, 'Charlie', 'ENG', 120, NULL, 1),
  (4, 'diana',   'OPS', 90,  7.5,  1),
  (5, 'Eve',     'OPS', 90,  7.5,  4),
  (6, 'frank',   'HR',  80,  NULL, 1),
  (7, 'Grace',   NULL,  70,  2.0,  4),
  (8, 'heidi',   'MKT', 110, 0.0,  NULL),
  (9, 'Ivan',    NULL,  NULL, NULL, 7);

CREATE INDEX idx_people_dept ON people(dept);
CREATE INDEX idx_people_name_nc ON people(name COLLATE NOCASE);

CREATE TABLE comp_pk (
  k1 TEXT,
  k2 INTEGER,
  val TEXT,
  score REAL,
  PRIMARY KEY (k1, k2)
);
INSERT INTO comp_pk VALUES
  ('a', 1, 'a1', 1.5),
  ('a', 2, 'a2', 2.5),
  ('b', 1, 'b1', NULL),
  ('b', 2, 'b2', 4.5),
  ('A', 1, 'A1', 0.5);

CREATE TABLE empty_tbl (
  x INTEGER,
  y TEXT
);

CREATE TABLE nocase_tbl (
  id INTEGER PRIMARY KEY,
  tag TEXT COLLATE NOCASE
);
INSERT INTO nocase_tbl VALUES
  (1, 'Apple'),
  (2, 'banana'),
  (3, 'APPLE'),
  (4, 'Cherry'),
  (5, 'apricot');
"""


def build_semantics_queries():
    """Return list of (sql, ordered, opts) tuples.

    ordered: True if query has deterministic row ordering (e.g. single row or top-level ORDER BY).
    opts: optional dict:
      - 'expect_err': True if SQLite itself errors on this query
      - 'gc_cols': dict {col_idx: sep} for unordered GROUP_CONCAT columns
    """
    qs = []

    def q(sql, ordered=True, **opts):
        qs.append((sql, ordered, opts))

    # --- 1. Arithmetic, precedence, unary ops, int-vs-real division, div-by-zero (32) ---
    q("SELECT 1 + 2, 10 - 3, 4 * 5, 20 / 4, 20 % 6")
    q("SELECT 1 + 2 * 3, (1 + 2) * 3, 20 - 6 / 2, (20 - 6) / 2")
    q("SELECT -5, +5, - -5, -(-5), -(3 + 4)")
    q("SELECT 7 / 2, -7 / 2, 7 / -2, -7 / -2")
    q("SELECT 7 % 2, -7 % 2, 7 % -2, -7 % -2")
    q("SELECT 7 / 2.0, 7.0 / 2, -7.0 / 2, 7.0 / 2.0")
    q("SELECT 1 / 0, 1.0 / 0.0, 1.0 / 0, 1 / 0.0, 1 % 0, 0 / 0")
    q("SELECT 1 + 2.5, 5 - 1.25, 3 * 0.5, 10.0 - 10")
    q("SELECT typeof(1 + 2), typeof(1 + 2.0), typeof(7 / 2), typeof(7 / 2.0)")
    q("SELECT 0 * 100, -0, -0.0, 0.0 + 0.0")
    q("SELECT 1000000 * 1000000, 1000000 * 1000000 / 1000")
    q("SELECT id, a + b, a - b, a * b FROM nums WHERE id <= 4 ORDER BY id")
    q("SELECT id, a / b, a % b FROM nums WHERE b IS NOT NULL AND b != 0 AND id <= 9 ORDER BY id")
    q("SELECT id, a / 2.0, r * 2.0, r + 1 FROM nums WHERE id <= 6 ORDER BY id")
    q("SELECT '10' + 5, '3.5' + 1.5, 'abc' + 5, '12abc' * 2, '' + 7")
    q("SELECT '10' - '3', '2.5' * '4', '9' / '2'")
    q("SELECT 1 & 3, 1 | 2, ~0, 1 << 4, 32 >> 2")
    q("SELECT -1 >> 1, 255 & 15, 8 | 4")
    # Integer overflow to real (SQLite converts overflowing int64 ops to IEEE-754 real)
    q("SELECT 9223372036854775807 + 1, typeof(9223372036854775807 + 1)")
    q("SELECT -9223372036854775808 - 1, typeof(-9223372036854775808 - 1)")
    q("SELECT 9223372036854775807 * 2, typeof(9223372036854775807 * 2)")
    q("SELECT -(-9223372036854775808), typeof(-(-9223372036854775808))")
    q("SELECT (-9223372036854775808) / (-1), typeof((-9223372036854775808) / (-1))")
    q("SELECT 9223372036854775807 - (-1), typeof(9223372036854775807 - (-1))")
    q("SELECT 3037000500 * 3037000500, typeof(3037000500 * 3037000500)")
    q("SELECT a + 1, typeof(a + 1) FROM nums WHERE id IN (10, 11) ORDER BY id")
    q("SELECT a - 1, typeof(a - 1) FROM nums WHERE id IN (10, 11) ORDER BY id")
    q("SELECT -a, typeof(-a) FROM nums WHERE id IN (10, 11) ORDER BY id")
    q("SELECT 9223372036854775807 + 0, typeof(9223372036854775807 + 0)")
    q("SELECT -9223372036854775808 + 0, typeof(-9223372036854775808 + 0)")
    q("SELECT 9223372036854775807 * 1, -9223372036854775808 * 1")
    q("SELECT 9223372036854775807 % 10, -9223372036854775808 % 10")

    # --- 2. NULL propagation & 3-valued logic (24) ---
    q("SELECT NULL + 1, 1 + NULL, NULL - 1, NULL * 0, NULL / 1, NULL % 2")
    q("SELECT -NULL, +NULL, ~NULL, NULL | 1, NULL & 0")
    q("SELECT NULL = NULL, NULL != NULL, NULL = 1, NULL != 1, NULL < 1, NULL > 1, NULL <= 1, NULL >= 1")
    q("SELECT NULL IS NULL, NULL IS NOT NULL, 1 IS NULL, 1 IS NOT NULL, '' IS NULL, 0 IS NULL")
    q("SELECT NULL IS 1, NULL IS NOT 1, 1 IS 1, 1 IS NOT 1, NULL IS NULL, 1 IS 1.0")
    q("SELECT 2 IS TRUE, 'abc' IS FALSE, NULL IS FALSE, NULL IS NOT TRUE, 2 IS +TRUE")
    q("SELECT 2 IS TRUE, TRUE FROM (SELECT 2 AS true)")
    q("SELECT ifnull(3,abs(-9223372036854775808)),coalesce(NULL,4,abs(-9223372036854775808)),iif(0,abs(-9223372036854775808),5)")
    q("SELECT likely(NULL),unlikely(1),likelihood('x',(.75))")
    q("SELECT iif(0,likelihood('x',1),1)", expect_err=True)
    q("SELECT likelihood('x',0.25+0.25)", expect_err=True)
    q("SELECT iif(0,abs(-9223372036854775808)),if(1,'yes',abs(-9223372036854775808),'no')")
    q("SELECT if(0,5,NULL,6,-1,7),iif(NULL,5,0,6),iif(NULL,5,0,6,8)")

    q("SELECT nullif('A' COLLATE NOCASE,'a'),min('a' COLLATE NOCASE,'Z'),max('A' COLLATE NOCASE,'z')")
    q("SELECT 0 AND 0, 0 AND 1, 1 AND 0, 1 AND 1")
    q("SELECT 0 AND NULL, NULL AND 0, 1 AND NULL, NULL AND 1, NULL AND NULL")
    q("SELECT 0 OR 0, 0 OR 1, 1 OR 0, 1 OR 1")
    q("SELECT 0 OR NULL, NULL OR 0, 1 OR NULL, NULL OR 1, NULL OR NULL")
    q("SELECT NOT 0, NOT 1, NOT 42, NOT -5, NOT 0.0, NOT 0.5, NOT NULL")
    q("SELECT NOT '', NOT '0', NOT '1', NOT 'abc'")
    q("SELECT 1 AND 2, 0 OR 5, (1 OR 0) AND NOT 0")
    q("SELECT id FROM nums WHERE a IS NULL ORDER BY id")
    q("SELECT id FROM nums WHERE a IS NOT NULL AND b IS NULL ORDER BY id")
    q("SELECT id FROM nums WHERE a = 10 OR b = 2 ORDER BY id")
    q("SELECT id FROM nums WHERE (a = 10 OR a = 42) AND b IS NOT NULL ORDER BY id")
    q("SELECT id FROM nums WHERE NOT (a = 10) ORDER BY id")
    q("SELECT id FROM nums WHERE NOT (a IS NULL) ORDER BY id")
    q("SELECT id FROM nums WHERE a IS NOT 10 ORDER BY id")
    q("SELECT id FROM nums WHERE a IS 10 ORDER BY id")
    q("SELECT id FROM nums WHERE r IS NULL AND t IS NULL AND bl IS NULL ORDER BY id")
    q("SELECT id, a + b, r + 1.0 FROM nums WHERE id IN (5, 6) ORDER BY id")
    q("SELECT id FROM people WHERE bonus IS NULL OR mgr_id IS NULL ORDER BY id")
    q("SELECT id FROM people WHERE dept IS NOT NULL AND bonus IS NOT NULL ORDER BY id")

    # --- 3. Comparisons, storage class ordering & type affinity (24) ---
    q("SELECT 1 = 1, 1 == 1, 1 != 2, 1 <> 2, 1 < 2, 1 <= 1, 2 > 1, 2 >= 2")
    q("SELECT 1 = 1.0, 1 < 1.5, 2 > 1.5, 0 = -0.0, -5 = -5.0")
    q("SELECT NULL < -999999, -999999 < 0, 0 < '', '' < '0', '9' < 'a', 'z' < X'00'")
    q("SELECT 100 < '0', 100.0 < '0', 'zzz' < X'00', X'00' < X'01', X'01' < X'0100'")
    q("SELECT '10' = 10, '10' < 10, '10' > 10, '10' = '10'")
    q("SELECT 'abc' = 'abc', 'abc' = 'ABC', 'abc' < 'abd', 'ab' < 'abc'")
    q("SELECT X'4142' = 'AB', X'4142' > 'AB', X'4142' = X'4142'")
    # Column affinity in comparisons
    q("SELECT id FROM nums WHERE a = '10' ORDER BY id")
    q("SELECT id FROM nums WHERE a = '42' ORDER BY id")
    q("SELECT id FROM nums WHERE a > '10' ORDER BY id")
    q("SELECT id FROM nums WHERE t = 42 ORDER BY id")
    q("SELECT id FROM nums WHERE t = '42' ORDER BY id")
    q("SELECT id FROM nums WHERE r = '2.5' ORDER BY id")
    q("SELECT id FROM nums WHERE r = 100 ORDER BY id")
    q("SELECT id FROM nums WHERE a = r ORDER BY id")
    q("SELECT id FROM nums WHERE a < r ORDER BY id")
    q("SELECT id FROM nums WHERE a > r ORDER BY id")
    q("SELECT id FROM nums WHERE bl = X'4142' ORDER BY id")
    q("SELECT id FROM nums WHERE bl > X'0102' ORDER BY id")
    q("SELECT id, a = 10, b > 0, r <= 2.5 FROM nums WHERE id <= 6 ORDER BY id")
    q("SELECT k1, k2, val FROM comp_pk WHERE k1 = 'a' ORDER BY k2")
    q("SELECT id FROM people WHERE salary >= 100 ORDER BY id")
    q("SELECT id FROM people WHERE salary > '95' ORDER BY id")
    q("SELECT id FROM nums WHERE a = 9223372036854775807 OR a = -9223372036854775808 ORDER BY id")

    # --- 4. IN / NOT IN & BETWEEN / NOT BETWEEN (22) ---
    q("SELECT 2 IN (1, 2, 3), 4 IN (1, 2, 3), 2 NOT IN (1, 2, 3), 4 NOT IN (1, 2, 3)")
    q("SELECT 1 IN (1, NULL), 2 IN (1, NULL), 1 NOT IN (1, NULL), 2 NOT IN (1, NULL)")
    q("SELECT NULL IN (1, 2), NULL NOT IN (1, 2), NULL IN (NULL), NULL NOT IN (NULL)")
    q("SELECT 1 IN (), 1 NOT IN (), NULL IN (), NULL NOT IN ()")
    q("SELECT 'b' IN ('a', 'b', 'c'), 'B' IN ('a', 'b', 'c')")
    q("SELECT 1.0 IN (1, 2), 1 IN (1.0, 2.0)")
    q("SELECT id FROM nums WHERE a IN (10, 42, -7) ORDER BY id")
    q("SELECT id FROM nums WHERE a NOT IN (10, 42, -7) ORDER BY id")
    q("SELECT id FROM nums WHERE a IN (10, NULL) ORDER BY id")
    q("SELECT id FROM nums WHERE a NOT IN (10, NULL) ORDER BY id")
    q("SELECT id FROM people WHERE dept IN ('ENG', 'HR') ORDER BY id")
    q("SELECT id FROM people WHERE dept NOT IN ('ENG', 'HR') ORDER BY id")
    q("SELECT 5 BETWEEN 1 AND 10, 1 BETWEEN 1 AND 10, 10 BETWEEN 1 AND 10")
    q("SELECT 0 BETWEEN 1 AND 10, 11 BETWEEN 1 AND 10, 5 BETWEEN 10 AND 1")
    q("SELECT 5 NOT BETWEEN 1 AND 10, 0 NOT BETWEEN 1 AND 10, 5 NOT BETWEEN 10 AND 1")
    q("SELECT 5 BETWEEN NULL AND 10, 15 BETWEEN NULL AND 10, 5 BETWEEN 1 AND NULL, 0 BETWEEN 1 AND NULL")
    q("SELECT NULL BETWEEN 1 AND 10, NULL NOT BETWEEN 1 AND 10")
    q("SELECT id FROM nums WHERE a BETWEEN 0 AND 50 ORDER BY id")
    q("SELECT id FROM nums WHERE a NOT BETWEEN 0 AND 50 ORDER BY id")
    q("SELECT id FROM people WHERE salary BETWEEN 90 AND 120 ORDER BY id")
    q("SELECT id FROM nums WHERE r BETWEEN 0.0 AND 3.0 ORDER BY id")
    q("SELECT k1, k2, val FROM comp_pk WHERE k1 BETWEEN 'a' AND 'b' ORDER BY k1, k2")

    # --- 5. LIKE & GLOB (26) ---
    q("SELECT 'Hello' LIKE 'hello', 'Hello' LIKE 'HELLO', 'Hello' LIKE 'he%'")
    q("SELECT 'Hello' LIKE '%lo', 'Hello' LIKE '%ell%', 'Hello' LIKE 'H_llo'")
    q("SELECT 'Hello' LIKE 'H_lo', 'Hello' LIKE '_____', 'Hello' LIKE '____'")
    q("SELECT '' LIKE '', '' LIKE '%', '' LIKE '_', 'a' LIKE '_'")
    q("SELECT 'abc' NOT LIKE 'a%', 'abc' NOT LIKE 'b%'")
    q("SELECT NULL LIKE '%', 'abc' LIKE NULL, NULL LIKE NULL")
    q("SELECT '100%' LIKE '100\\%' ESCAPE '\\', '100x' LIKE '100\\%' ESCAPE '\\'")
    q("SELECT 'a_b' LIKE 'a\\_b' ESCAPE '\\', 'axb' LIKE 'a\\_b' ESCAPE '\\'")
    q("SELECT 'a\\b' LIKE 'a\\\\b' ESCAPE '\\', 'a%b_c' LIKE 'a!%b!_c' ESCAPE '!'")
    q("SELECT id, t FROM nums WHERE t LIKE 'alpha' ORDER BY id")
    q("SELECT id, t FROM nums WHERE t LIKE '%pure%' ORDER BY id")
    q("SELECT id, t FROM nums WHERE t LIKE '%\\%%' ESCAPE '\\' ORDER BY id")
    q("SELECT id, t FROM nums WHERE t LIKE '%\\_%' ESCAPE '\\' ORDER BY id")
    q("SELECT id, name FROM people WHERE name LIKE 'a%' OR name LIKE 'b%' ORDER BY id")
    q("SELECT id, name FROM people WHERE name NOT LIKE '%a%' ORDER BY id")
    q("SELECT 12345 LIKE '12%5', 12345 LIKE '_234_'")
    # GLOB (case-sensitive)
    q("SELECT 'Hello' GLOB 'H*', 'Hello' GLOB 'h*', 'Hello' GLOB '*lo'")
    q("SELECT 'Hello' GLOB 'H?llo', 'Hello' GLOB 'H?lo', 'Hello' GLOB '?????'")
    q("SELECT 'cat' GLOB '[a-c]at', 'dog' GLOB '[a-c]at', 'Cat' GLOB '[a-c]at'")
    q("SELECT 'dog' GLOB '[^a-c]og', 'cat' GLOB '[^a-c]at'")
    q("SELECT 'a1' GLOB 'a[0-9]', 'ab' GLOB 'a[0-9]', 'a-' GLOB 'a[-z]'")
    q("SELECT '' GLOB '', '' GLOB '*', '' GLOB '?'")
    q("SELECT 'abc' NOT GLOB 'a*', 'abc' NOT GLOB 'A*'")
    q("SELECT NULL GLOB '*', 'abc' GLOB NULL")
    q("SELECT id, name FROM people WHERE name GLOB '[A-Z]*' ORDER BY id")
    q("SELECT id, name FROM people WHERE name GLOB '[a-z]*' ORDER BY id")

    # --- 6. ORDER BY & LIMIT / OFFSET (22) ---
    q("SELECT id, a FROM nums ORDER BY a ASC, id ASC")
    q("SELECT id, a FROM nums ORDER BY a DESC, id ASC")
    q("SELECT id, r FROM nums ORDER BY r ASC, id ASC")
    q("SELECT id, r FROM nums ORDER BY r DESC, id ASC")
    q("SELECT id, dept, salary FROM people ORDER BY dept ASC, salary DESC, id ASC")
    q("SELECT id, dept, salary FROM people ORDER BY dept DESC, salary ASC, id DESC")
    q("SELECT id, name FROM people ORDER BY name ASC")
    q("SELECT id, name FROM people ORDER BY name COLLATE NOCASE ASC, id ASC")
    q("SELECT id, name FROM people ORDER BY name COLLATE NOCASE DESC, id DESC")
    q("SELECT id, salary * 2 AS dbl FROM people ORDER BY dbl DESC, id ASC")
    q("SELECT id, name, salary FROM people ORDER BY 3 DESC, 1 ASC")
    q("SELECT id, a FROM nums ORDER BY COALESCE(a, 0) ASC, id ASC")
    q("SELECT id, name FROM people ORDER BY id LIMIT 3")
    q("SELECT id, name FROM people ORDER BY id LIMIT 0")
    q("SELECT id, name FROM people ORDER BY id LIMIT -1")
    q("SELECT id, name FROM people ORDER BY id LIMIT 3 OFFSET 2")
    q("SELECT id, name FROM people ORDER BY id LIMIT 2, 3")
    q("SELECT id, name FROM people ORDER BY id LIMIT 5 OFFSET 7")
    q("SELECT id, name FROM people ORDER BY id LIMIT 5 OFFSET 50")
    q("SELECT id, name FROM people ORDER BY salary DESC, id ASC LIMIT 4 OFFSET 1")
    q("SELECT k1, k2, val FROM comp_pk ORDER BY k1 ASC, k2 DESC")
    q("SELECT id, tag FROM nocase_tbl ORDER BY tag ASC, id ASC")

    # --- 7. Aggregates, GROUP BY, HAVING, DISTINCT (34) ---
    q("SELECT COUNT(*), COUNT(a), COUNT(b), COUNT(r), COUNT(t), COUNT(bl) FROM nums")
    q("SELECT COUNT(DISTINCT a), COUNT(DISTINCT r), COUNT(DISTINCT dept) FROM nums, people WHERE nums.id = 1")
    q("SELECT COUNT(DISTINCT dept) FROM people")
    q("SELECT COUNT(DISTINCT salary), SUM(DISTINCT salary) FROM people")
    q("SELECT SUM(salary), TOTAL(salary), AVG(salary), MIN(salary), MAX(salary) FROM people")
    q("SELECT SUM(bonus), TOTAL(bonus), AVG(bonus), MIN(bonus), MAX(bonus) FROM people")
    q("SELECT COUNT(*), COUNT(x), SUM(x), TOTAL(x), AVG(x), MIN(x), MAX(x), GROUP_CONCAT(y) FROM empty_tbl")
    q("SELECT SUM(bonus), TOTAL(bonus), AVG(bonus), MIN(bonus), MAX(bonus) FROM people WHERE dept = 'HR'")
    q("SELECT COUNT(*), SUM(salary) FROM people WHERE salary > 9999")
    q("SELECT dept, COUNT(*), COUNT(salary), SUM(salary), TOTAL(salary), AVG(salary), MIN(salary), MAX(salary) FROM people GROUP BY dept ORDER BY dept")
    q("SELECT dept, COUNT(*) AS cnt FROM people GROUP BY dept HAVING COUNT(*) >= 2 ORDER BY dept")
    q("SELECT dept, SUM(salary) AS s FROM people GROUP BY dept HAVING SUM(salary) > 150 ORDER BY s DESC")
    q("SELECT dept, AVG(salary) FROM people GROUP BY dept HAVING AVG(salary) >= 100 ORDER BY dept")
    q("SELECT dept, mgr_id, COUNT(*) FROM people GROUP BY dept, mgr_id ORDER BY dept, mgr_id")
    q("SELECT mgr_id, COUNT(*), SUM(salary) FROM people GROUP BY mgr_id ORDER BY mgr_id")
    q("SELECT dept, GROUP_CONCAT(name) FROM people GROUP BY dept ORDER BY dept", ordered=True, gc_cols={1: ","})
    q("SELECT dept, GROUP_CONCAT(name, '|') FROM people GROUP BY dept ORDER BY dept", ordered=True, gc_cols={1: "|"})
    q("SELECT dept, GROUP_CONCAT(bonus, ';') FROM people GROUP BY dept ORDER BY dept", ordered=True, gc_cols={1: ";"})
    q("SELECT GROUP_CONCAT(DISTINCT dept) FROM people", ordered=True, gc_cols={0: ","})
    q("SELECT GROUP_CONCAT(name, '-') FROM (SELECT name FROM people WHERE dept = 'ENG' ORDER BY id)")
    q("SELECT GROUP_CONCAT(val, ':') FROM (SELECT val FROM comp_pk ORDER BY k1, k2)")
    q("SELECT COUNT(*) FROM people HAVING COUNT(*) > 5")
    q("SELECT COUNT(*) FROM people HAVING COUNT(*) > 50")
    q("SELECT SUM(salary) FROM people WHERE dept = 'ENG' HAVING SUM(salary) = 340")
    q("SELECT k1, COUNT(*), SUM(score), TOTAL(score), MIN(val), MAX(val) FROM comp_pk GROUP BY k1 ORDER BY k1")
    q("SELECT tag, COUNT(*) FROM nocase_tbl GROUP BY tag ORDER BY tag")
    q("SELECT dept, COUNT(*) FROM people WHERE salary IS NOT NULL GROUP BY dept ORDER BY dept")
    q("SELECT COUNT(a), MIN(a), MAX(a) FROM nums WHERE id <= 9")
    q("SELECT SUM(b), TOTAL(b), AVG(b) FROM nums WHERE id <= 9")
    q("SELECT DISTINCT dept FROM people ORDER BY dept")
    q("SELECT DISTINCT dept, mgr_id FROM people ORDER BY dept, mgr_id")
    q("SELECT DISTINCT salary FROM people ORDER BY salary DESC")
    q("SELECT DISTINCT a FROM nums WHERE a IS NOT NULL ORDER BY a ASC LIMIT 5")
    q("SELECT DISTINCT k1 FROM comp_pk ORDER BY k1")

    # --- 8. JOINs (16) ---
    q("SELECT p.id, p.name, d.label FROM people p INNER JOIN depts d ON p.dept = d.code ORDER BY p.id")
    q("SELECT p.id, p.name, d.label FROM people p JOIN depts d ON p.dept = d.code ORDER BY p.id")
    q("SELECT p.id, p.name, d.label, d.budget FROM people p LEFT JOIN depts d ON p.dept = d.code ORDER BY p.id")
    q("SELECT p.id, p.name, d.label FROM people p LEFT OUTER JOIN depts d ON p.dept = d.code ORDER BY p.id")
    q("SELECT d.code, d.label, p.name FROM depts d LEFT JOIN people p ON d.code = p.dept ORDER BY d.code, p.id")
    # Crucial LEFT JOIN ON vs WHERE filter distinction!
    q("SELECT p.id, p.name, d.label FROM people p LEFT JOIN depts d ON p.dept = d.code AND d.budget > 200 ORDER BY p.id")
    q("SELECT p.id, p.name, d.label FROM people p LEFT JOIN depts d ON p.dept = d.code WHERE d.budget > 200 ORDER BY p.id")
    q("SELECT p.id, p.name, d.label FROM people p LEFT JOIN depts d ON p.dept = d.code WHERE d.code IS NULL ORDER BY p.id")
    # Self-join
    q("SELECT e.id, e.name, m.name FROM people e LEFT JOIN people m ON e.mgr_id = m.id ORDER BY e.id")
    q("SELECT e.id, e.name, m.name FROM people e INNER JOIN people m ON e.mgr_id = m.id ORDER BY e.id")
    # 3-way join
    q("SELECT e.id, e.name, m.name, d.label FROM people e LEFT JOIN people m ON e.mgr_id = m.id LEFT JOIN depts d ON e.dept = d.code ORDER BY e.id")
    # Cross / comma join
    q("SELECT d.code, c.k2 FROM depts d CROSS JOIN (SELECT DISTINCT k2 FROM comp_pk) c ORDER BY d.code, c.k2")
    q("SELECT d.code, c.k1, c.k2 FROM depts d, comp_pk c WHERE c.k1 = 'a' AND d.budget >= 300 ORDER BY d.code, c.k2")
    # JOIN with GROUP BY
    q("SELECT d.code, COUNT(p.id), COALESCE(SUM(p.salary), 0) FROM depts d LEFT JOIN people p ON d.code = p.dept GROUP BY d.code ORDER BY d.code")
    q("SELECT m.name, COUNT(e.id) FROM people m INNER JOIN people e ON e.mgr_id = m.id GROUP BY m.id, m.name ORDER BY m.id")
    # USING join
    q("SELECT a.id, b.id FROM (SELECT id, dept FROM people WHERE id <= 3) a JOIN (SELECT id, dept FROM people WHERE id <= 3) b USING (dept) ORDER BY a.id, b.id")

    # --- 9. Subqueries (18) ---
    q("SELECT id, name FROM people WHERE dept IN (SELECT code FROM depts) ORDER BY id")
    q("SELECT id, name FROM people WHERE dept NOT IN (SELECT code FROM depts) ORDER BY id")
    q("SELECT id, name FROM people WHERE dept IN (SELECT code FROM depts WHERE budget >= 300) ORDER BY id")
    q("SELECT id, name FROM people WHERE id IN (SELECT mgr_id FROM people) ORDER BY id")
    # NOT IN (SELECT ...) when subquery contains NULL -> empty result!
    q("SELECT id, name FROM people WHERE id NOT IN (SELECT mgr_id FROM people) ORDER BY id")
    q("SELECT id, name FROM people WHERE id NOT IN (SELECT mgr_id FROM people WHERE mgr_id IS NOT NULL) ORDER BY id")
    q("SELECT id, name FROM people WHERE dept IN (SELECT y FROM empty_tbl) ORDER BY id")
    q("SELECT id, name FROM people WHERE dept NOT IN (SELECT y FROM empty_tbl) ORDER BY id")
    # Scalar subqueries
    q("SELECT (SELECT MAX(salary) FROM people), (SELECT MIN(salary) FROM people)")
    q("SELECT (SELECT x FROM empty_tbl), COALESCE((SELECT x FROM empty_tbl), 99)")
    q("SELECT id, name FROM people WHERE salary > (SELECT AVG(salary) FROM people) ORDER BY id")
    q("SELECT id, name, salary - (SELECT MIN(salary) FROM people) FROM people WHERE salary IS NOT NULL ORDER BY id")
    # Correlated scalar subquery
    q("SELECT d.code, (SELECT COUNT(*) FROM people p WHERE p.dept = d.code) FROM depts d ORDER BY d.code")
    q("SELECT p.id, p.name, (SELECT d.label FROM depts d WHERE d.code = p.dept) FROM people p ORDER BY p.id")
    # EXISTS / NOT EXISTS
    q("SELECT code FROM depts d WHERE EXISTS (SELECT 1 FROM people p WHERE p.dept = d.code) ORDER BY code")
    q("SELECT code FROM depts d WHERE NOT EXISTS (SELECT 1 FROM people p WHERE p.dept = d.code) ORDER BY code")
    q("SELECT EXISTS (SELECT 1 FROM people), EXISTS (SELECT 1 FROM empty_tbl), NOT EXISTS (SELECT 1 FROM empty_tbl)")
    # Derived table in FROM
    q("SELECT sub.dept, sub.tot FROM (SELECT dept, SUM(salary) AS tot FROM people GROUP BY dept) AS sub WHERE sub.tot > 100 ORDER BY sub.tot DESC")

    # --- 10. CASE, CAST, Explicit Text Rendering, COLLATE NOCASE (30) ---
    q("SELECT CASE WHEN 1 = 1 THEN 'yes' ELSE 'no' END, CASE WHEN 1 = 2 THEN 'yes' ELSE 'no' END")
    q("SELECT CASE WHEN 0 THEN 'a' WHEN 1 THEN 'b' ELSE 'c' END, CASE WHEN 0 THEN 'a' END")
    q("SELECT CASE 2 WHEN 1 THEN 'one' WHEN 2 THEN 'two' ELSE 'other' END")
    q("SELECT CASE 9 WHEN 1 THEN 'one' WHEN 2 THEN 'two' END")
    q("SELECT CASE NULL WHEN NULL THEN 'matched' ELSE 'not_matched' END")
    q("SELECT id, CASE WHEN salary >= 110 THEN 'hi' WHEN salary >= 90 THEN 'mid' WHEN salary IS NULL THEN 'unk' ELSE 'lo' END FROM people ORDER BY id")
    q("SELECT id, CASE dept WHEN 'ENG' THEN 1 WHEN 'OPS' THEN 2 ELSE 0 END FROM people ORDER BY id")
    # CAST
    q("SELECT CAST(42 AS TEXT), CAST(-7 AS TEXT), CAST(NULL AS TEXT), typeof(CAST(42 AS TEXT))")
    q("SELECT CAST('42' AS INTEGER), CAST('  -99  ' AS INTEGER), CAST('123abc' AS INTEGER), CAST('abc' AS INTEGER), CAST('' AS INTEGER)")
    q("SELECT CAST(3.9 AS INTEGER), CAST(-3.9 AS INTEGER), CAST(0.0 AS INTEGER), CAST(NULL AS INTEGER)")
    q("SELECT CAST('3.5' AS REAL), CAST('  -2.25xyz' AS REAL), CAST('abc' AS REAL), CAST(42 AS REAL), CAST(NULL AS REAL)")
    q("SELECT CAST('42' AS NUMERIC), typeof(CAST('42' AS NUMERIC)), CAST('3.5' AS NUMERIC), typeof(CAST('3.5' AS NUMERIC)), CAST('abc' AS NUMERIC), typeof(CAST('abc' AS NUMERIC))")
    q("SELECT CAST('AB' AS BLOB), typeof(CAST('AB' AS BLOB)), CAST(X'4142' AS TEXT), typeof(CAST(X'4142' AS TEXT))")
    q("SELECT CAST(123 AS BLOB), CAST(NULL AS BLOB)")
    # Explicit text rendering checks against sqlite3
    q("SELECT CAST(1.0 AS TEXT), CAST(0.0 AS TEXT), CAST(-0.0 AS TEXT), CAST(0.1 AS TEXT), CAST(-2.5 AS TEXT)")
    q("SELECT CAST(1e20 AS TEXT), CAST(1e-10 AS TEXT), CAST(123456.789 AS TEXT)")
    q("SELECT 1.0 || '', 0.5 || '', 42 || '', -7 || '', 0 || ''")
    q("SELECT CAST(9223372036854775807 AS TEXT), CAST(-9223372036854775808 AS TEXT)")
    q("SELECT CAST(r AS TEXT) FROM nums WHERE id IN (1, 2, 3, 4, 6, 7) ORDER BY id")
    # COLLATE NOCASE
    q("SELECT 'abc' = 'ABC', 'abc' = 'ABC' COLLATE NOCASE, 'abc' COLLATE NOCASE = 'ABC'")
    q("SELECT 'B' < 'a', 'B' < 'a' COLLATE NOCASE, 'a' < 'B' COLLATE NOCASE")
    q("SELECT id, tag FROM nocase_tbl WHERE tag = 'apple' ORDER BY id")
    q("SELECT id, tag FROM nocase_tbl WHERE tag = 'BANANA' ORDER BY id")
    q("SELECT id, tag FROM nocase_tbl WHERE tag < 'C' ORDER BY id")
    q("SELECT id, name FROM people WHERE name = 'ALICE' COLLATE NOCASE ORDER BY id")
    q("SELECT id, name FROM people WHERE name = 'alice' ORDER BY id")
    q("SELECT id, t FROM nums WHERE t = 'ALPHA' COLLATE NOCASE ORDER BY id")
    q("SELECT DISTINCT t COLLATE NOCASE FROM nums WHERE t IS NOT NULL ORDER BY t COLLATE NOCASE")
    q("SELECT k1, k2, val FROM comp_pk ORDER BY k1 COLLATE NOCASE, k2, k1")
    q("SELECT COUNT(*) FROM nocase_tbl WHERE tag IN ('apple', 'cherry')")

    # --- 11. Scalar functions & string concatenation || (50) ---
    q("SELECT 'hello' || ' ' || 'world', '' || '', 'a' || NULL, NULL || 'b'")
    q("SELECT 1 || 2, 1.5 || 'x', 'id=' || id FROM nums WHERE id <= 3 ORDER BY id")
    q("SELECT length(''), length('hello'), length('héllo'), length(X'01020304'), length(X''), length(12345), length(-42), length(NULL)")
    nul_text = "CAST(X'C3A900F09F8C8D42' AS TEXT)"
    q(f"SELECT length({nul_text}), length(X'C3A900F09F8C8D42'), instr({nul_text}, 'B'), instr({nul_text}, X'00')")
    q(f"SELECT hex(substr({nul_text}, 1)), hex(substring({nul_text}, -1, 1)), hex(substr({nul_text}, 2, 1))")
    q("SELECT instr(X'C3A90042', X'42'), instr(X'C3A90042', X'A9'), instr('éB', X'A9'), instr(X'C3A942', 'B')")
    q("SELECT hex(substring('é🌍b', 2, 1)), hex(substr('é🌍b', -1, -2)), hex(substr(X'00C3A9', 2))")
    q("SELECT substr('abc', -9223372036854775808), hex(substr(X'414243', -9223372036854775808)), substring('abc', NULL)")
    q("CREATE TABLE substring_checks(t TEXT CHECK(substr(t, 2, 1)='é'), b BLOB CHECK(substring(b, -1)=X'00'))")
    q("INSERT INTO substring_checks VALUES('aé', X'4100'), (NULL, NULL)")
    q("UPDATE substring_checks SET b=X'4101' WHERE t IS NOT NULL", expect_err=True)
    q("SELECT t, hex(b) FROM substring_checks ORDER BY rowid")
    q("SELECT lower('HeLLo 123!'), upper('HeLLo 123!'), lower(''), upper(''), lower(NULL), upper(NULL)")
    q("SELECT lower(123), upper(123)")
    q("SELECT substr('abcdef', 1), substr('abcdef', 3), substr('abcdef', 7), substr('abcdef', 1, 3), substr('abcdef', 2, 4)")
    q("SELECT substr('abcdef', 0, 3), substr('abcdef', 0, 1), substr('abcdef', -1), substr('abcdef', -3, 2), substr('abcdef', -10, 4)")
    q("SELECT substr('abcdef', 4, -2), substr('abcdef', 1, -2), substr('abcdef', -1, -2), substr('abcdef', 3, 0)")
    q("SELECT substr('abcdef', 2, 100), substr('', 1, 5), substr(NULL, 1, 2), substr('abc', NULL, 2), substr('abc', 1, NULL)")
    q("SELECT hex(substr(X'0102030405', 2, 3)), hex(substr(X'0102030405', -2))")
    q("SELECT coalesce(NULL, NULL, 3, 4), coalesce(1, 2), coalesce(NULL, NULL), coalesce('a', NULL)")
    q("SELECT ifnull(NULL, 'fallback'), ifnull('val', 'fallback'), ifnull(NULL, NULL), ifnull(0, 99)")
    q("SELECT abs(5), abs(-5), abs(0), abs(-3.5), abs(3.5), abs('-42'), abs('abc'), abs(NULL)")
    q("SELECT abs(9223372036854775807), typeof(abs(-5)), typeof(abs(-5.0))")
    q("SELECT typeof(NULL), typeof(0), typeof(1), typeof(1.0), typeof(''), typeof('1'), typeof(X''), typeof(X'00')")
    q("SELECT id, typeof(a), typeof(r), typeof(t), typeof(bl) FROM nums WHERE id IN (1, 3, 5) ORDER BY id")
    q("SELECT hex(X'00010a0fdeadbeef'), hex(X''), hex('ABC'), hex(NULL)")
    q("SELECT instr('hello world', 'world'), instr('hello world', 'o'), instr('hello world', 'xyz')")
    q("SELECT instr('hello', ''), instr('', ''), instr('', 'a'), instr(NULL, 'a'), instr('a', NULL)")
    q("SELECT instr(X'01020304', X'0203'), instr(X'01020304', X'09')")
    q("SELECT replace('banana', 'a', 'o'), replace('banana', 'na', 'XY'), replace('banana', 'z', 'q')")
    q("SELECT replace('banana', 'a', ''), replace('banana', '', 'X'), replace('', 'a', 'b')")
    q("SELECT replace(NULL, 'a', 'b'), replace('abc', NULL, 'b'), replace('abc', 'a', NULL)")
    q("SELECT trim('  hello  '), ltrim('  hello  '), rtrim('  hello  ')")
    q("SELECT trim('xxhelloxx', 'x'), ltrim('xyxhelloxy', 'xy'), rtrim('xyxhelloxy', 'xy')")
    q("SELECT trim('   '), ltrim(''), rtrim('abc', ''), trim(NULL), trim('abc', NULL)")
    q("SELECT round(2.5), round(-2.5), round(2.4), round(-2.4), round(0.0), round(42)")
    q("SELECT round(3.14159, 0), round(3.14159, 2), round(3.14159, 4), round(-3.145, 2)")
    q("SELECT round(123.456, -1), round(NULL), round(3.14, NULL), typeof(round(5))")
    q("SELECT nullif(1, 1), nullif(1, 2), nullif('a', 'a'), nullif('a', 'b'), nullif(1, 1.0)")
    q("SELECT nullif(NULL, 1), nullif(1, NULL), nullif(NULL, NULL)")
    q("SELECT min(3, 1, 2), max(3, 1, 2), min('b', 'a', 'c'), max('b', 'a', 'c')")
    q("SELECT min(1, NULL, 3), max(1, NULL, 3), min(1, 1.5, 0.5), max(1, 'a', X'00')")
    q("SELECT quote(NULL), quote(0), quote(-42), quote(1.5), quote(''), quote('abc'), quote('a''b''c')")
    q("SELECT quote(X''), quote(X'00ffdead')")
    q("SELECT id, length(t), trim(t), upper(trim(t)) FROM nums WHERE id IN (1, 2, 3, 6) ORDER BY id")
    q("SELECT id, coalesce(a, b, -1), ifnull(t, 'none'), nullif(a, 10) FROM nums WHERE id <= 6 ORDER BY id")
    q("SELECT id, name, substr(upper(name), 1, 3) || ':' || coalesce(dept, 'NONE') FROM people ORDER BY id")
    q("SELECT id, round(coalesce(bonus, 0.0) * 1.15, 2) FROM people ORDER BY id")
    q("SELECT id, hex(bl), length(bl), quote(bl) FROM nums WHERE id IN (1, 2, 3, 4, 5) ORDER BY id")
    q("SELECT id, instr(t, 'a'), replace(t, 'a', '@') FROM nums WHERE id IN (1, 2, 9, 10) ORDER BY id")
    q("SELECT max(coalesce(salary, 0), 100), min(coalesce(salary, 999), 100) FROM people ORDER BY id")
    q("SELECT typeof(NULL || 'a'), typeof(1 || 2), typeof(coalesce(NULL, 1.5))")
    q("SELECT length(replace('a,b,c,d', ',', '')), instr(lower('FoObAr'), 'bar')")
    q("SELECT substr(trim('  abcdef  '), 2, 4), quote(replace('hi''lo', '''', '!'))")
    q("SELECT abs(min(-10, -20, 5)), abs(max(-10, -20, -3))")
    q("SELECT round(avg(salary), 2) FROM people")
    q("SELECT dept, round(avg(salary), 1) FROM people GROUP BY dept ORDER BY dept")
    q("SELECT id, a, b FROM nums WHERE a IS NOT NULL AND id <= 9 ORDER BY abs(a) ASC, id ASC")
    q("SELECT id, t FROM nums WHERE length(t) > 4 ORDER BY id")

    # --- 12. Unordered queries (explicitly testing order-insensitive compare) (8) ---
    q("SELECT id, name FROM people WHERE dept = 'ENG'", ordered=False)
    q("SELECT id, a FROM nums WHERE a = 10", ordered=False)
    q("SELECT DISTINCT dept FROM people", ordered=False)
    q("SELECT dept, COUNT(*) FROM people GROUP BY dept", ordered=False)
    q("SELECT p.name, d.label FROM people p INNER JOIN depts d ON p.dept = d.code", ordered=False)
    q("SELECT k1, k2 FROM comp_pk WHERE score IS NOT NULL", ordered=False)
    q("SELECT id FROM nums WHERE b > 0 AND a IS NOT NULL", ordered=False)
    q("SELECT tag FROM nocase_tbl WHERE tag = 'apple'", ordered=False)

    # --- 13. Error parity checks & #229 review regressions ---
    q("SELECT * FROM no_such_table_xyz", expect_err=True)
    q("SELECT no_such_col_xyz FROM people", expect_err=True)
    q("SELECT FROM WHERE", expect_err=True)
    q("SELECT abs(-9223372036854775808)", expect_err=True)
    q("SELECT 1 +", expect_err=True)
    q("SELECT * FROM people ORDER BY 99", expect_err=True)
    q("SELECT substr('hello', 1, -9223372036854775808), substr('hello', 2, 9223372036854775807)")
    q("SELECT substr('hello', -9223372036854775808, 9223372036854775807), substr('hello', 9223372036854775807, -9223372036854775808)")
    q("SELECT substr('hello', 10, -7), substr('hello', 10, -3), substr('hello', -2, -9223372036854775808)")
    q("SELECT substr(X'414243', 1, -9223372036854775808), substr(X'414243', 2, 9223372036854775807)")
    q("SELECT 1e30 % 3, -1e30 % 3, 10 % 1e30")
    q("SELECT dept, COUNT(*) AS cnt FROM people GROUP BY dept HAVING cnt >= 2 ORDER BY dept")

    for spec in ("%!6.1s", "%.3c", "%#12Q", "%.4q", "%!5w", "%z", "%#p", "%3%", "%n%d", "%"):
        for value in ("NULL", "'é漢'", "X'80'", "'a'||char(0)||'b'", "char(1)||char(92)", "-1"):
            q(f"SELECT hex(format('{spec}',{value})),hex(printf('{spec}',{value}))")
    q("SELECT hex(format('abc'||char(0)||'%d',7)),format('%.*s',-2,'abc')")
    q("SELECT format('%0g',1e999),format('%012.1E',-1e999),length(format('%0f',1e999))")
    q("SELECT hex(format('%-5.3c',X'80')),hex(format('%3.1c',X'C08080808080'))")


    # SQL integer formatting applies zero padding before grouping the digits.
    for value in (-9223372036854775808, -42, 0, 42, 12345, 9223372036854775807):
        for width in (-9, 0, 12):
            q(f"SELECT printf('%+0*d', {width}, {value}), printf('%-,0*d', {width}, {value}), "
              f"printf('%,*.8u', {width}, {value}), printf('%#*.6o', {width}, {value})")

    # Calendar arithmetic, Julian day conversion, ISO fields and UTC offsets.
    for value in ("1969-12-31 23:59:59.750", "2000-02-29", "1900-02-28",
                  "2024-02-29 23:30:15+02:45", "2025-12-31T23:59:59Z"):
        q(f"SELECT date('{value}'), time('{value}'), datetime('{value}'), julianday('{value}')")
        q(f"SELECT strftime('%Y-%m-%d %H:%M:%f %w %j', '{value}')")
        for modifier in ("start of month", "start of year", "+1 month", "-1 year", "weekday 1"):
            q(f"SELECT datetime('{value}', '{modifier}')")
    for seconds in (-86401, -1, 0, 1, 951782400, 2147483647):
        q(f"SELECT datetime({seconds}, 'unixepoch'), strftime('%s', {seconds}, 'unixepoch')")
    for invalid in ("", "2024-13-01", "2024-01-01 99:00:00", "abc"):
        q(f"SELECT date('{invalid}'), julianday('{invalid}')")

    return qs


def py_val_from_sqlite(v):
    if v is None:
        return ("null", None)
    if isinstance(v, bool):
        return ("int", int(v))
    if isinstance(v, int):
        return ("int", v)
    if isinstance(v, float):
        return ("real", v)
    if isinstance(v, str):
        return ("text", v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        return ("blob", bytes(v))
    raise TypeError(f"unexpected sqlite value type: {type(v)}")


def parse_sweat_val(tok):
    if tok == "n":
        return ("null", None)
    if tok.startswith("i:"):
        return ("int", int(tok[2:]))
    if tok.startswith("r:"):
        bits = int(tok[2:])
        fval = struct.unpack("<d", struct.pack("<Q", bits))[0]
        return ("real", fval)
    if tok.startswith("t:"):
        return ("text", bytes.fromhex(tok[2:]).decode("utf-8", errors="surrogateescape"))
    if tok.startswith("b:"):
        return ("blob", bytes.fromhex(tok[2:]))
    raise ValueError(f"bad value token: {tok!r}")


def values_equal(a, b, gc_sep=None):
    ta, va = a
    tb, vb = b
    if ta != tb:
        return False
    if ta == "null":
        return True
    if ta == "real":
        if math.isnan(va) and math.isnan(vb):
            return True
        if math.isinf(va) or math.isinf(vb):
            return va == vb
        return math.isclose(va, vb, rel_tol=1e-12, abs_tol=1e-15)
    if ta == "text" and gc_sep is not None:
        return sorted(va.split(gc_sep)) == sorted(vb.split(gc_sep))
    return va == vb


def rows_equal(r1, r2, gc_cols=None):
    if len(r1) != len(r2):
        return False
    for idx, (a, b) in enumerate(zip(r1, r2)):
        sep = gc_cols.get(idx) if gc_cols else None
        if not values_equal(a, b, gc_sep=sep):
            return False
    return True


def canonical_row_sort_key(row):
    order_map = {"null": 0, "int": 1, "real": 2, "text": 3, "blob": 4}
    out = []
    for t, v in row:
        if t == "null":
            out.append((0, 0))
        elif t == "real":
            out.append((2, round(v, 9) if math.isfinite(v) else (1e308 if v > 0 else -1e308)))
        else:
            out.append((order_map[t], v))
    return tuple(out)


def compare_result_sets(sw_rows, py_rows, ordered=True, gc_cols=None):
    if len(sw_rows) != len(py_rows):
        return False, f"row count mismatch: sweat={len(sw_rows)} vs sqlite3={len(py_rows)}\n  sweat={sw_rows[:5]}\n  sqlite3={py_rows[:5]}"
    if ordered:
        for i, (sr, pr) in enumerate(zip(sw_rows, py_rows)):
            if not rows_equal(sr, pr, gc_cols=gc_cols):
                return False, f"row {i} mismatch:\n  sweat={sr}\n  sqlite3={pr}"
        return True, ""
    sw_sorted = sorted(sw_rows, key=canonical_row_sort_key)
    py_sorted = sorted(py_rows, key=canonical_row_sort_key)
    for i, (sr, pr) in enumerate(zip(sw_sorted, py_sorted)):
        if not rows_equal(sr, pr, gc_cols=gc_cols):
            return False, f"unordered row {i} mismatch:\n  sweat={sw_sorted[:5]}\n  sqlite3={py_sorted[:5]}"
    return True, ""


SEMANTICS_RUNNER_SWT = r'''module main
use std.io (println)
use std.env (args)
use std.fs (read_to_string)
use std.rt (f64_bits, to_u64, to_usize, exit)
use std.sqlite (Db, Value, DbError, params0)

fn fmt_val(v: Value) -> String {
  match v {
    .null { "n" }
    .int(n) { "i:" + String.from_int(n) }
    .real(r) { "r:" + String.from_u64(f64_bits(r)) }
    .text(s) {
      let bs = s.as_bytes()
      "t:" + String.from_bytes_hex(bs)
    }
    .blob(b) { "b:" + String.from_bytes_hex(b) }
  }
}

fn run_runner(setup_path: String, queries_path: String) io -> Unit {
  let setup_sql = match read_to_string(setup_path) {
    .ok(s) { s }
    .err(e) {
      println("FATAL:read setup:" + e.message)
      exit(2i32)
      ""
    }
  }
  let q_text = match read_to_string(queries_path) {
    .ok(s) { s }
    .err(e) {
      println("FATAL:read queries:" + e.message)
      exit(2i32)
      ""
    }
  }
  let db = match Db.open_memory() {
    .ok(d) { d }
    .err(e) {
      println("FATAL:open:" + e.message)
      exit(2i32)
      return
    }
  }
  match db.exec(setup_sql) {
    .ok(_) {}
    .err(e) {
      println("FATAL:setup:" + String.from_int(e.code) + ":" + e.message)
      exit(3i32)
    }
  }
  let queries = q_text.split("\n--Q--\n")
  var qi: USize = 0usize
  while qi < queries.len() {
    let sql = queries[qi].trim()
    if !sql.is_empty() {
      let qtag = "Q" + String.from_u64(to_u64(qi))
      match db.query(sql, params0()) {
        .ok(rows) {
          for row in rows {
            var parts: List[String] = List.empty()
            var ci = 0
            let nc = row.len()
            while ci < nc {
              (inout parts).push(fmt_val(row.get(ci)))
              ci += 1
            }
            println(qtag + "|" + parts.join("|"))
          }
          println(qtag + "#END")
        }
        .err(e) {
          println(qtag + "!ERR|" + String.from_int(e.code) + "|" + e.message)
        }
      }
    }
    qi += 1usize
  }
  db.close()
}

fn main() io -> Unit {
  let av = args()
  if av.len() < 3usize {
    println("FATAL:usage")
    exit(2i32)
  }
  run_runner(av[1usize], av[2usize])
}
'''


def test_section1_semantics(sweat_bin, td):
    print("\n=== 1. SQL Semantics Cross-Check vs Python sqlite3 & DML/API Surface ===")
    queries = build_semantics_queries()
    check(len(queries) >= 220, f"SQL semantics suite has >= 220 queries (count={len(queries)})")

    setup_path = os.path.join(td, "sem_setup.sql")
    queries_path = os.path.join(td, "sem_queries.sql")
    with open(setup_path, "w") as f:
        f.write(SEMANTICS_SETUP_SQL)
    with open(queries_path, "w") as f:
        f.write("\n--Q--\n".join(q[0] for q in queries))

    # Run Python sqlite3 oracle
    py_con = sqlite3.connect(":memory:")
    py_con.executescript(SEMANTICS_SETUP_SQL)
    py_results = {}
    for idx, (sql, _ordered, opts) in enumerate(queries):
        try:
            rows = py_con.execute(sql).fetchall()
            py_results[idx] = ("ok", [[py_val_from_sqlite(c) for c in row] for row in rows])
            if opts.get("expect_err"):
                check(False, f"oracle expected error for Q{idx}: {sql}", f"got {rows}")
        except sqlite3.Error as e:
            py_results[idx] = ("err", str(e))
            if not opts.get("expect_err"):
                check(False, f"oracle unexpected error for Q{idx}: {sql}", str(e))
    py_con.close()

    # Compile & run Sweat semantics runner
    ok, out, err = compile_and_run(
        sweat_bin, td, "sem_runner", SEMANTICS_RUNNER_SWT, args=[setup_path, queries_path], timeout=60
    )
    check(ok, "SQL semantics runner compiles (0 PT_INTERP) and executes", err)
    if not ok:
        return

    # Parse Sweat output
    sw_rows_map = {}
    sw_status = {}
    for line in out.splitlines():
        if not line.startswith("Q"):
            continue
        if "!ERR|" in line:
            head, rest = line.split("!ERR|", 1)
            qi = int(head[1:])
            sw_status[qi] = ("err", rest)
        elif line.endswith("#END"):
            qi = int(line[1:-4])
            sw_status[qi] = ("ok", sw_rows_map.get(qi, []))
        elif "|" in line:
            head, rest = line.split("|", 1)
            qi = int(head[1:])
            vals = [parse_sweat_val(tok) for tok in rest.split("|")] if rest else []
            sw_rows_map.setdefault(qi, []).append(vals)

    matched = 0
    mismatches = []
    for idx, (sql, ordered, opts) in enumerate(queries):
        py_kind, py_data = py_results[idx]
        if idx not in sw_status:
            mismatches.append((idx, sql, "missing output from Sweat runner"))
            continue
        sw_kind, sw_data = sw_status[idx]
        if py_kind == "err":
            if sw_kind == "err":
                matched += 1
            else:
                mismatches.append((idx, sql, f"expected error ({py_data}), Sweat returned {sw_data}"))
        else:
            if sw_kind != "ok":
                mismatches.append((idx, sql, f"Sweat errored ({sw_data}), sqlite3 returned {py_data[:3]}"))
            else:
                eq, diff = compare_result_sets(sw_data, py_data, ordered=ordered, gc_cols=opts.get("gc_cols"))
                if eq:
                    matched += 1
                else:
                    mismatches.append((idx, sql, diff))

    detail_lines = [f"Q{i}: {s}\n  {d}" for i, s, d in mismatches[:20]]
    if len(mismatches) > 20:
        detail_lines.append(f"... and {len(mismatches) - 20} more mismatches")
    check(
        len(mismatches) == 0,
        f"SQL semantics cross-check: {matched}/{len(queries)} queries match Python sqlite3",
        "\n".join(detail_lines),
    )

    # --- Section 1b: DML, Constraints, Bound Params, Transactions, PRAGMAs, API ---
    dml_db_path = os.path.join(td, "dml_test.db")
    backup_db_path = os.path.join(td, "dml_backup.db")
    dml_src = f'''module main
use std.io (println)
use std.rt (exit, to_u64)
use std.sqlite (Db, Stmt, Row, Value, DbError, params0, params1, params2, params3, params4)

fn assert_eq_int(got: Int, exp: Int, label: String) io fails DbError -> Unit {{
  if got != exp {{
    fail DbError(code: 1, message: label + ": got " + String.from_int(got) + " expected " + String.from_int(exp))
  }}
}}

fn assert_eq_str(got: String, exp: String, label: String) io fails DbError -> Unit {{
  if got != exp {{
    fail DbError(code: 1, message: label + ": got '" + got + "' expected '" + exp + "'")
  }}
}}

fn assert_true(cond: Bool, label: String) io fails DbError -> Unit {{
  if !cond {{
    fail DbError(code: 1, message: "assertion failed: " + label)
  }}
}}

fn run_dml_tests(db_path: String, backup_path: String) io fails DbError -> Unit {{
  let db = Db.open_memory()?

  /* PRAGMA journal_mode on :memory: */
  let jm_row = db.query_one("PRAGMA journal_mode", params0())?
  match jm_row {{
    .some(r) {{ assert_eq_str(r.text(0).to_lower(), "memory", "memory journal_mode")? }}
    .none {{ fail DbError(code: 1, message: "missing journal_mode") }}
  }}

  /* PRAGMA synchronous: FULL (2) by default; setter returns effective mode */
  let sy_row = db.query_one("PRAGMA synchronous", params0())?
  match sy_row {{
    .some(r) {{ assert_eq_int(r.int(0), 2, "default synchronous FULL")? }}
    .none {{ fail DbError(code: 1, message: "missing synchronous") }}
  }}
  let sy_set = db.query_one("PRAGMA synchronous=NORMAL", params0())?
  match sy_set {{
    .some(r) {{ assert_eq_int(r.int(0), 1, "synchronous=NORMAL")? }}
    .none {{ fail DbError(code: 1, message: "missing synchronous setter") }}
  }}
  let sy_full = db.query_one("PRAGMA synchronous=2", params0())?
  match sy_full {{
    .some(r) {{ assert_eq_int(r.int(0), 2, "synchronous=2")? }}
    .none {{ fail DbError(code: 1, message: "missing synchronous=2") }}
  }}

  /* Value helpers */
  assert_eq_str(Value.null.type_name(), "null", "type_name null")?
  assert_eq_str(Value.int(7).type_name(), "integer", "type_name int")?
  assert_eq_str(Value.real(1.5).type_name(), "real", "type_name real")?
  assert_eq_str(Value.text("hi").type_name(), "text", "type_name text")?
  assert_eq_str(Value.blob(Bytes.from_string("x")).type_name(), "blob", "type_name blob")?
  assert_eq_str(Value.null.to_text(), "", "to_text null")?
  assert_eq_str(Value.int(-42).to_text(), "-42", "to_text int")?
  assert_eq_str(Value.real(1.0).to_text(), "1.0", "to_text real 1.0")?
  assert_eq_str(Value.real(0.1).to_text(), "0.1", "to_text real 0.1")?
  assert_eq_str(Value.text("abc").to_text(), "abc", "to_text text")?

  /* CREATE TABLE with DEFAULT, NOT NULL, UNIQUE */
  db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, k TEXT UNIQUE NOT NULL, v INTEGER DEFAULT 10, tag TEXT DEFAULT 'def', score REAL DEFAULT 1.5)")?

  /* Multi-row INSERT + last_insert_rowid + changes + total_changes */
  let ch1 = db.execute("INSERT INTO items(k, v) VALUES ('a', 1), ('b', 2), ('c', 3)", params0())?
  assert_eq_int(ch1, 3, "multi-row insert changes")?
  assert_eq_int(db.changes(), 3, "db.changes after multi-row")?
  assert_eq_int(db.last_insert_rowid(), 3, "last_insert_rowid after 3 inserts")?

  /* DEFAULT values */
  let _ = db.execute("INSERT INTO items(k) VALUES (?)", params1(Value.text("d")))?
  match db.query_one("SELECT v, tag, score FROM items WHERE k = ?", params1(Value.text("d")))? {{
    .some(r) {{
      assert_eq_int(r.int(0), 10, "default int")?
      assert_eq_str(r.text(1), "def", "default text")?
      assert_true(r.real(2) > 1.49 && r.real(2) < 1.51, "default real")?
    }}
    .none {{ fail DbError(code: 1, message: "default row missing") }}
  }}

  /* UNIQUE constraint error (code 19) */
  match db.execute("INSERT INTO items(k, v) VALUES ('a', 99)", params0()) {{
    .ok(_) {{ fail DbError(code: 1, message: "expected UNIQUE constraint error") }}
    .err(e) {{ assert_eq_int(e.code, 19, "UNIQUE error code 19")? }}
  }}

  /* NOT NULL constraint error (code 19) */
  match db.execute("INSERT INTO items(k, v) VALUES (NULL, 99)", params0()) {{
    .ok(_) {{ fail DbError(code: 1, message: "expected NOT NULL constraint error") }}
    .err(e) {{ assert_eq_int(e.code, 19, "NOT NULL error code 19")? }}
  }}

  /* PRIMARY KEY constraint error (code 19) */
  match db.execute("INSERT INTO items(id, k, v) VALUES (1, 'z', 99)", params0()) {{
    .ok(_) {{ fail DbError(code: 1, message: "expected PK constraint error") }}
    .err(e) {{ assert_eq_int(e.code, 19, "PK error code 19")? }}
  }}

  /* INSERT OR IGNORE & INSERT OR REPLACE */
  let ch_ign = db.execute("INSERT OR IGNORE INTO items(k, v) VALUES ('a', 999), ('e', 5)", params0())?
  assert_eq_int(ch_ign, 1, "OR IGNORE changes")?
  let _ = db.execute("INSERT OR REPLACE INTO items(k, v) VALUES ('a', 111)", params0())?
  match db.query_one("SELECT v FROM items WHERE k = 'a'", params0())? {{
    .some(r) {{ assert_eq_int(r.int(0), 111, "OR REPLACE updated v")? }}
    .none {{ fail DbError(code: 1, message: "OR REPLACE row missing") }}
  }}

  /* ON CONFLICT DO NOTHING / DO UPDATE SET x = excluded.x */
  let ch_dn = db.execute("INSERT INTO items(k, v) VALUES ('a', 222) ON CONFLICT DO NOTHING", params0())?
  assert_eq_int(ch_dn, 0, "ON CONFLICT DO NOTHING changes")?
  let _ = db.execute("INSERT INTO items(k, v) VALUES ('a', 333) ON CONFLICT(k) DO UPDATE SET v = excluded.v, tag = 'upserted'", params0())?
  match db.query_one("SELECT v, tag FROM items WHERE k = 'a'", params0())? {{
    .some(r) {{
      assert_eq_int(r.int(0), 333, "ON CONFLICT DO UPDATE v")?
      assert_eq_str(r.text(1), "upserted", "ON CONFLICT DO UPDATE tag")?
    }}
    .none {{ fail DbError(code: 1, message: "upsert row missing") }}
  }}

  /* INSERT ... SELECT */
  db.exec("CREATE TABLE items_copy (k TEXT, v INTEGER)")?
  let ch_is = db.execute("INSERT INTO items_copy SELECT k, v FROM items WHERE v >= 5", params0())?
  assert_true(ch_is >= 3, "INSERT..SELECT count")?

  /* Plain UPDATE / DELETE with WHERE (checking changes() return value) */
  let ch_u = db.execute("UPDATE items_copy SET v = v + 100 WHERE v >= 10", params0())?
  assert_true(ch_u >= 2, "plain UPDATE WHERE changes")?
  assert_eq_int(db.changes(), ch_u, "db.changes after UPDATE")?
  let ch_d = db.execute("DELETE FROM items_copy WHERE v < 100", params0())?
  assert_true(ch_d >= 1, "plain DELETE WHERE changes")?
  assert_eq_int(db.changes(), ch_d, "db.changes after DELETE")?

  /* UPDATE / DELETE with WHERE + RETURNING */
  let ret_ins = db.query("INSERT INTO items(k, v) VALUES ('ret1', 50), ('ret2', 60) RETURNING k, v", params0())?
  assert_eq_int(to_int_usize(ret_ins.len()), 2, "INSERT RETURNING row count")?
  assert_eq_str(ret_ins[0usize].text(0), "ret1", "INSERT RETURNING col0")?
  assert_eq_int(ret_ins[1usize].int(1), 60, "INSERT RETURNING col1")?

  let ret_upd = db.query("UPDATE items SET v = v + 5 WHERE k = 'ret1' RETURNING k, v", params0())?
  assert_eq_int(to_int_usize(ret_upd.len()), 1, "UPDATE RETURNING row count")?
  assert_eq_int(ret_upd[0usize].int(1), 55, "UPDATE RETURNING value")?

  let ret_del = db.query("DELETE FROM items WHERE k IN ('ret1', 'ret2') RETURNING k", params0())?
  assert_eq_int(to_int_usize(ret_del.len()), 2, "DELETE RETURNING row count")?

  /* ALTER TABLE ADD COLUMN */
  db.exec("ALTER TABLE items ADD COLUMN extra TEXT DEFAULT 'ex'")?
  match db.query_one("SELECT extra FROM items WHERE k = 'b'", params0())? {{
    .some(r) {{ assert_eq_str(r.text(0), "ex", "ALTER TABLE default")? }}
    .none {{ fail DbError(code: 1, message: "ALTER TABLE row missing") }}
  }}

  /* CREATE / DROP INDEX & DROP TABLE */
  db.exec("CREATE INDEX idx_items_v ON items(v)")?
  db.exec("DROP INDEX idx_items_v")?
  db.exec("DROP INDEX IF EXISTS idx_items_v")?
  db.exec("DROP TABLE items_copy")?
  db.exec("DROP TABLE IF EXISTS items_copy")?

  /* Bound parameters: ?, ?NNN, :name, @name, $name + Stmt API */
  db.exec("CREATE TABLE ptest (id INTEGER PRIMARY KEY, i INTEGER, r REAL, t TEXT, b BLOB, n INTEGER)")?
  let st = db.prepare("INSERT INTO ptest(i, r, t, b, n) VALUES (?, ?, ?, ?, ?)")?
  assert_eq_int(st.param_count(), 5, "param_count 5")?
  st.bind_int(1, 77)
  st.bind_real(2, 2.25)
  st.bind_text(3, "hello")
  st.bind_blob(4, Bytes.from_string("BLOB"))
  st.bind_null(5)
  st.step()?
  st.reset()
  st.clear_bindings()
  st.bind(1, Value.int(88))
  st.bind(2, Value.real(-1.5))
  st.bind(3, Value.text("world"))
  st.bind(4, Value.blob(Bytes.from_string("XY")))
  st.bind(5, Value.null)
  st.run()?

  /* ?NNN numbered parameters */
  let r_num = db.query("SELECT ?2, ?1, ?2", params2(Value.text("first"), Value.int(99)))?
  assert_eq_int(r_num[0usize].int(0), 99, "?2 first")?
  assert_eq_str(r_num[0usize].text(1), "first", "?1 second")?
  assert_eq_int(r_num[0usize].int(2), 99, "?2 repeated")?

  /* Named parameters :name, @name, $name */
  let stn = db.prepare("SELECT :a AS ca, @b AS cb, $c AS cc")?
  stn.bind_name(":a", Value.int(11))
  stn.bind_name("@b", Value.text("mid"))
  stn.bind_name("$c", Value.real(4.5))
  assert_true(stn.next()?, "named param next()")?
  assert_true(stn.has_row(), "named param has_row()")?
  assert_eq_int(stn.column_count(), 3, "column_count 3")?
  assert_eq_str(stn.column_name(0), "ca", "column_name 0")?
  assert_eq_str(stn.column_name(1), "cb", "column_name 1")?
  assert_eq_str(stn.column_name(2), "cc", "column_name 2")?
  assert_eq_int(stn.int(0), 11, "stn.int(0)")?
  assert_eq_str(stn.text(1), "mid", "stn.text(1)")?
  assert_true(stn.real(2) > 4.49 && stn.real(2) < 4.51, "stn.real(2)")?
  let cur_row = stn.row()
  assert_eq_str(cur_row.name(1), "cb", "row.name(1)")?
  assert_true(!stn.is_null(0), "stn.is_null(0)")?

  /* Row & Stmt blob/is_null/params3/params4 */
  let qst = db.prepare("SELECT i, r, t, b, n FROM ptest WHERE i = ?")?
  qst.bind_int(1, 77)
  assert_true(qst.next()?, "qst next")?
  assert_eq_str(qst.blob(3).as_string(), "BLOB", "qst.blob(3)")?
  assert_true(qst.is_null(4), "qst.is_null(4)")?
  let p4 = db.query("SELECT ? + ? + ? + ?", params4(Value.int(1), Value.int(2), Value.int(3), Value.int(4)))?
  assert_eq_int(p4[0usize].int(0), 10, "params4 sum")?
  let p3 = db.query("SELECT ? || ? || ?", params3(Value.text("a"), Value.text("b"), Value.text("c")))?
  assert_eq_str(p3[0usize].text(0), "abc", "params3 concat")?

  /* Transactions: begin/commit/rollback + in_transaction + db.transaction */
  assert_true(!db.in_transaction(), "not in tx initially")?
  db.begin()?
  assert_true(db.in_transaction(), "in tx after begin")?
  let _ = db.execute("INSERT INTO ptest(i) VALUES (1001)", params0())?
  db.rollback()?
  assert_true(!db.in_transaction(), "not in tx after rollback")?
  match db.query_one("SELECT COUNT(*) FROM ptest WHERE i = 1001", params0())? {{
    .some(r) {{ assert_eq_int(r.int(0), 0, "rollback undid insert")? }}
    .none {{ fail DbError(code: 1, message: "count missing") }}
  }}

  db.begin()?
  let _ = db.execute("INSERT INTO ptest(i) VALUES (1002)", params0())?
  db.commit()?
  match db.query_one("SELECT COUNT(*) FROM ptest WHERE i = 1002", params0())? {{
    .some(r) {{ assert_eq_int(r.int(0), 1, "commit persisted insert")? }}
    .none {{ fail DbError(code: 1, message: "count missing") }}
  }}

  /* db.transaction commit on ok */
  db.transaction(fn(tx: Db) io fails DbError -> Unit {{
    let _ = tx.execute("INSERT INTO ptest(i) VALUES (2001)", params0())?
  }})?
  match db.query_one("SELECT COUNT(*) FROM ptest WHERE i = 2001", params0())? {{
    .some(r) {{ assert_eq_int(r.int(0), 1, "transaction commit persisted")? }}
    .none {{ fail DbError(code: 1, message: "count missing") }}
  }}

  /* db.transaction rollback on fail + error re-raised */
  match db.transaction(fn(tx: Db) io fails DbError -> Unit {{
    let _ = tx.execute("INSERT INTO ptest(i) VALUES (2002)", params0())?
    fail DbError(code: 19, message: "deliberate_abort")
  }}) {{
    .ok(_) {{ fail DbError(code: 1, message: "expected transaction error re-raise") }}
    .err(e) {{
      assert_eq_int(e.code, 19, "transaction re-raised code")?
      assert_eq_str(e.message, "deliberate_abort", "transaction re-raised message")?
    }}
  }}
  assert_true(!db.in_transaction(), "not in tx after failed transaction closure")?
  match db.query_one("SELECT COUNT(*) FROM ptest WHERE i = 2002", params0())? {{
    .some(r) {{ assert_eq_int(r.int(0), 0, "transaction closure rolled back")? }}
    .none {{ fail DbError(code: 1, message: "count missing") }}
  }}

  /* PRAGMAs: user_version, table_info, page_size, page_count, freelist_count, foreign_keys, schema_version, integrity_check */
  db.exec("PRAGMA user_version = 1234")?
  match db.query_one("PRAGMA user_version", params0())? {{
    .some(r) {{ assert_eq_int(r.int(0), 1234, "PRAGMA user_version")? }}
    .none {{ fail DbError(code: 1, message: "user_version missing") }}
  }}
  db.exec("CREATE TABLE fkparent(k INTEGER PRIMARY KEY)")?
  db.exec("CREATE TABLE fkchild(k INTEGER REFERENCES fkparent(k))")?
  let fk_insert = db.prepare("INSERT INTO fkchild VALUES(?)")?
  fk_insert.bind_int(1, 7)
  fk_insert.step()?
  fk_insert.reset()
  db.exec("PRAGMA foreign_keys = ON")?
  match db.query_one("PRAGMA foreign_keys", params0())? {{
    .some(r) {{ assert_eq_int(r.int(0), 1, "connection enables foreign keys")? }}
    .none {{ fail DbError(code: 1, message: "foreign_keys pragma returned no row") }}
  }}
  match fk_insert.step() {{
    .ok(_) {{ fail DbError(code: 1, message: "cached statement admitted an orphan") }}
    .err(e) {{ assert_eq_int(e.code, 19, "cached statement honors foreign_keys")? }}
  }}
  db.exec("PRAGMA foreign_keys = OFF")?
  fk_insert.reset()
  fk_insert.step()?
  let tinfo = db.query("PRAGMA table_info(ptest)", params0())?
  assert_eq_int(to_int_usize(tinfo.len()), 6, "PRAGMA table_info col count")?
  match db.query_one("PRAGMA page_size", params0())? {{
    .some(r) {{ assert_true(r.int(0) >= 512, "PRAGMA page_size")? }}
    .none {{ fail DbError(code: 1, message: "page_size missing") }}
  }}
  match db.query_one("PRAGMA page_count", params0())? {{
    .some(r) {{ assert_true(r.int(0) >= 1, "PRAGMA page_count")? }}
    .none {{ fail DbError(code: 1, message: "page_count missing") }}
  }}
  match db.query_one("PRAGMA freelist_count", params0())? {{
    .some(r) {{ assert_true(r.int(0) >= 0, "PRAGMA freelist_count")? }}
    .none {{ fail DbError(code: 1, message: "freelist_count missing") }}
  }}
  match db.query_one("PRAGMA schema_version", params0())? {{
    .some(r) {{ assert_true(r.int(0) >= 1, "PRAGMA schema_version")? }}
    .none {{ fail DbError(code: 1, message: "schema_version missing") }}
  }}
  match db.query_one("PRAGMA integrity_check", params0())? {{
    .some(r) {{ assert_eq_str(r.text(0).to_lower(), "ok", "PRAGMA integrity_check")? }}
    .none {{ fail DbError(code: 1, message: "integrity_check missing") }}
  }}

  /* EXPLAIN QUERY PLAN via query() */
  let eqp = db.query("EXPLAIN QUERY PLAN SELECT * FROM items WHERE k = 'a'", params0())?
  assert_true(eqp.len() >= 1usize, "EXPLAIN QUERY PLAN returns rows")?
  assert_true(eqp[0usize].len() >= 4, "EXPLAIN QUERY PLAN has 4 cols")?
  assert_true(db.total_changes() > 5, "total_changes > 5")?
  db.close()
  match db.plan("SELECT 1") {{
    .ok(_) {{ fail DbError(code: 1, message: "plan on closed memory db should fail") }}
    .err(e) {{ assert_eq_int(e.code, 21, "closed memory db.plan() code == SQLITE_MISUSE (21)")? }}
  }}

  /* File DB: journal_mode, close rolls back uncommitted tx, backup_to */
  let fdb = Db.open(db_path)?
  match fdb.query_one("PRAGMA journal_mode", params0())? {{
    .some(r) {{ assert_eq_str(r.text(0).to_lower(), "delete", "file journal_mode")? }}
    .none {{ fail DbError(code: 1, message: "file journal_mode missing") }}
  }}
  fdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER); INSERT INTO t VALUES (1, 100)")?
  fdb.backup_to(backup_path)?
  fdb.begin()?
  let _ = fdb.execute("INSERT INTO t VALUES (2, 200)", params0())?
  fdb.close()

  let fdb2 = Db.open(db_path)?
  match fdb2.query_one("SELECT COUNT(*) FROM t", params0())? {{
    .some(r) {{ assert_eq_int(r.int(0), 1, "close() rolled back open tx")? }}
    .none {{ fail DbError(code: 1, message: "reopen count missing") }}
  }}
  fdb2.close()
  match fdb2.plan("SELECT * FROM t") {{
    .ok(_) {{ fail DbError(code: 1, message: "plan on closed file db should fail") }}
    .err(e) {{ assert_eq_int(e.code, 21, "closed file db.plan() code == SQLITE_MISUSE (21)")? }}
  }}
  println("DML_API_OK")
}}

fn to_int_usize(u: USize) -> Int {{
  std.rt.to_int(u)
}}

fn main() io -> Unit {{
  match run_dml_tests("{dml_db_path}", "{backup_db_path}") {{
    .ok(_) {{}}
    .err(e) {{
      println("DML_FAIL:" + String.from_int(e.code) + ":" + e.message)
      exit(1i32)
    }}
  }}
}}
'''
    ok_dml, out_dml, err_dml = compile_and_run(sweat_bin, td, "dml_api_test", dml_src)
    check(ok_dml and "DML_API_OK" in out_dml, "DML, constraints, params, transactions, PRAGMAs, backup_to", err_dml or out_dml)
    if ok_dml and os.path.exists(backup_db_path):
        bcon = sqlite3.connect(backup_db_path)
        bic = bcon.execute("PRAGMA integrity_check").fetchall()
        brows = bcon.execute("SELECT id, x FROM t ORDER BY id").fetchall()
        bcon.close()
        check(bic == [("ok",)] and brows == [(1, 100)], "db.backup_to() readable & valid in Python sqlite3", f"ic={bic} rows={brows}")


# =============================================================================
# Section 2: File-format interoperability both directions
# =============================================================================

def test_read_only(sweat_bin, td):
    path = Path(td) / "read-only.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE items (n INTEGER PRIMARY KEY) STRICT")
        conn.execute("INSERT INTO items VALUES (42)")
        conn.commit()
    original = path.read_bytes()
    missing = Path(td) / "absent.db"
    ok, out, err = compile_and_run(sweat_bin, td, "read_only", r'''module read_only
use std.sqlite (Db, DbError, params0)
use std.env (args)
use std.io (println)

fn read(path: String) io fails DbError -> Unit {
  let db = Db.open_read_only(path)?
  let rows = db.query("SELECT n FROM items", params0())?
  assert rows[0usize].int(0) == 42
  assert !db.exec("INSERT INTO items VALUES (43)").is_ok()
  assert !db.exec("DROP TABLE items").is_ok()
  assert !db.exec("PRAGMA user_version=5").is_ok()
  assert !db.exec("VACUUM").is_ok()
  let after = db.query("SELECT n FROM items", params0())?
  assert after.len() == 1usize && after[0usize].int(0) == 42
  db.close()
}

fn main() io {
  let argv = args()
  assert !Db.open_read_only(argv[2usize]).is_ok()
  assert !Db.open_read_only(":memory:").is_ok()
  match read(argv[1usize]) {
    .ok(_) { println("READ_OK") }
    .err(e) { println(e.message); std.rt.exit(1i32) }
  }
}''', [str(path), str(missing)])
    check(ok and "READ_OK" in out, "read-only handle rejects writes to a writable database", err or out)
    check(not missing.exists(), "read-only open does not create a missing file")
    check(path.read_bytes() == original and not Path(str(path) + "-journal").exists(),
          "read-only queries leave the database and journal untouched")


def test_section2_interop(sweat_bin, td):
    print("\n=== 2. File-Format Interoperability (Sweat <-> Python sqlite3 & CLI) ===")
    sw_db = os.path.join(td, "sweat_created.db")
    sw_backup = os.path.join(td, "sweat_created_bak.db")
    py_complex_db = os.path.join(td, "py_complex.db")
    py_big_db = os.path.join(td, "py_big.db")
    sqlite3_cli = shutil.which("sqlite3")

    # --- 2a: Sweat creates rich DB -> Python sqlite3 + CLI validate ---
    sw_create_src = f'''module main
use std.io (println)
use std.rt (to_u8, exit)
use std.sqlite (Db, Value, DbError, params0)

fn make_text(n: Int, seed: Int) -> String {{
  var b: Bytes = Bytes.empty()
  var i = 0
  while i < n {{
    let ch = 65 + ((i * 7 + seed) % 26)
    (inout b).push(to_u8(ch))
    i += 1
  }}
  b.as_string()
}}

fn make_blob(n: Int, seed: Int) -> Bytes {{
  var b: Bytes = Bytes.empty()
  var i = 0
  while i < n {{
    (inout b).push(to_u8((i * 31 + seed) & 255))
    i += 1
  }}
  b
}}

fn go(db_path: String, bak_path: String) io fails DbError -> Unit {{
  let db = Db.open(db_path)?
  db.exec("PRAGMA user_version = 77")?
  db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, cat INTEGER, val INTEGER, note TEXT, raw BLOB)")?
  db.exec("CREATE INDEX idx_items_cat ON items(cat)")?
  db.exec("CREATE UNIQUE INDEX idx_items_cat_id ON items(cat, id)")?
  db.exec("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")?
  db.exec("CREATE TABLE comp (a TEXT, b INTEGER, payload TEXT, PRIMARY KEY (a, b))")?

  db.begin()?
  let st = db.prepare("INSERT INTO items(id, cat, val, note, raw) VALUES (?, ?, ?, ?, ?)")?
  var i = 1
  while i <= 2500 {{
    st.bind_int(1, i)
    st.bind_int(2, i % 25)
    st.bind_int(3, i * 3)
    if i == 100 || i == 200 || i == 300 || i == 400 || i == 1500 || i == 2000 {{
      let sz = 6000 + (i % 7) * 1000
      st.bind_text(4, make_text(sz, i))
      st.bind_blob(5, make_blob(8000 + (i % 5) * 1000, i))
    }} else {{
      st.bind_text(4, "note_" + String.from_int(i))
      if i % 10 == 0 {{
        st.bind_blob(5, make_blob(64, i))
      }} else {{
        st.bind_null(5)
      }}
    }}
    st.step()?
    st.reset()
    i += 1
  }}

  let st_kv = db.prepare("INSERT INTO kv(k, v) VALUES (?, ?)")?
  var k = 0
  while k < 300 {{
    st_kv.bind_text(1, "key_" + String.from_int(k))
    st_kv.bind_text(2, "val_" + String.from_int(k * k))
    st_kv.step()?
    st_kv.reset()
    k += 1
  }}

  let st_c = db.prepare("INSERT INTO comp(a, b, payload) VALUES (?, ?, ?)")?
  var c = 0
  while c < 200 {{
    st_c.bind_text(1, "g" + String.from_int(c % 10))
    st_c.bind_int(2, c)
    st_c.bind_text(3, "p_" + String.from_int(c))
    st_c.step()?
    st_c.reset()
    c += 1
  }}
  db.commit()?

  /* Delete 800 rows including overflow rows (100, 200, 300, 400) to populate freelist */
  db.begin()?
  let _ = db.execute("DELETE FROM items WHERE id <= 800", params0())?
  db.commit()?

  db.backup_to(bak_path)?
  db.close()
  println("SWEAT_CREATE_OK")
}}

fn main() io -> Unit {{
  match go("{sw_db}", "{sw_backup}") {{
    .ok(_) {{}}
    .err(e) {{
      println("CREATE_ERR:" + String.from_int(e.code) + ":" + e.message)
      exit(1i32)
    }}
  }}
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "interop_create", sw_create_src, timeout=60)
    check(ok and "SWEAT_CREATE_OK" in out, "2a: Sweat creates multi-table/index/overflow/freelist DB", err or out)
    if ok:
        def exp_text(n, seed):
            return "".join(chr(65 + ((i * 7 + seed) % 26)) for i in range(n))

        def exp_blob(n, seed):
            return bytes((i * 31 + seed) & 255 for i in range(n))

        con = sqlite3.connect(sw_db)
        ic = con.execute("PRAGMA integrity_check").fetchall()
        uv = con.execute("PRAGMA user_version").fetchone()[0]
        fl = con.execute("PRAGMA freelist_count").fetchone()[0]
        cnt, s_val = con.execute("SELECT COUNT(*), SUM(val) FROM items").fetchone()
        exp_cnt = 2500 - 800
        exp_sum = sum(i * 3 for i in range(801, 2501))
        cat7 = con.execute("SELECT COUNT(*) FROM items WHERE cat = 7").fetchone()[0]
        exp_cat7 = sum(1 for i in range(801, 2501) if i % 25 == 7)
        ov1500 = con.execute("SELECT note, raw FROM items WHERE id = 1500").fetchone()
        ov2000 = con.execute("SELECT note, raw FROM items WHERE id = 2000").fetchone()
        kv_cnt = con.execute("SELECT COUNT(*) FROM kv").fetchone()[0]
        comp_cnt = con.execute("SELECT COUNT(*) FROM comp").fetchone()[0]
        con.close()

        check(ic == [("ok",)], "2a: Python sqlite3 PRAGMA integrity_check == 'ok' on Sweat DB", f"got {ic}")
        check(uv == 77, f"2a: user_version == 77 (got {uv})")
        check(fl > 0, f"2a: freelist_count > 0 after deleting overflow/table rows (got {fl})")
        check(
            cnt == exp_cnt and s_val == exp_sum and cat7 == exp_cat7 and kv_cnt == 300 and comp_cnt == 200,
            "2a: Python sqlite3 reads exact counts, sums, and indexed queries from Sweat DB",
            f"cnt={cnt}/{exp_cnt} sum={s_val}/{exp_sum} cat7={cat7}/{exp_cat7} kv={kv_cnt} comp={comp_cnt}",
        )
        ok_ov1500 = (
            ov1500 is not None
            and ov1500[0] == exp_text(6000 + (1500 % 7) * 1000, 1500)
            and ov1500[1] == exp_blob(8000 + (1500 % 5) * 1000, 1500)
        )
        ok_ov2000 = (
            ov2000 is not None
            and ov2000[0] == exp_text(6000 + (2000 % 7) * 1000, 2000)
            and ov2000[1] == exp_blob(8000 + (2000 % 5) * 1000, 2000)
        )
        check(ok_ov1500 and ok_ov2000, "2a: >5 KB text & blob overflow pages match byte-for-byte in Python sqlite3")

        # Validate backup file too
        bcon = sqlite3.connect(sw_backup)
        bic = bcon.execute("PRAGMA integrity_check").fetchall()
        bcnt = bcon.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        bcon.close()
        check(bic == [("ok",)] and bcnt == exp_cnt, "2a: Sweat backup_to() passes integrity_check & matches count", f"ic={bic} cnt={bcnt}")

        if sqlite3_cli:
            cli_r = run_cmd([sqlite3_cli, sw_db, "PRAGMA integrity_check;"])
            check(cli_r.returncode == 0 and cli_r.stdout.strip() == "ok", "2a: sqlite3 CLI PRAGMA integrity_check == 'ok'", f"rc={cli_r.returncode} out={cli_r.stdout!r} err={cli_r.stderr!r}")

    # --- 2b: Python writes complex DB + >10 MB DB -> Sweat reads & modifies -> Python re-validates ---
    con = sqlite3.connect(py_complex_db)
    con.executescript("""
        CREATE TABLE records (
          id INTEGER PRIMARY KEY,
          grp INTEGER,
          label TEXT,
          amount REAL,
          body TEXT,
          data BLOB
        );
        CREATE INDEX idx_rec_grp ON records(grp);
        CREATE INDEX idx_rec_label ON records(label);
        CREATE TABLE tags (
          rec_id INTEGER,
          tag TEXT,
          PRIMARY KEY (rec_id, tag)
        );
    """)
    rec_rows = []
    for i in range(1, 3001):
        if i in (50, 150, 250, 350, 1200, 2400, 2900):
            body = f"OV_START_{i}_" + ("XYZW" * (2000 + (i % 5) * 500)) + f"_OV_END_{i}"
            data = bytes((j * 17 + i) & 255 for j in range(9000 + (i % 3) * 3000))
        else:
            body = f"body_{i}"
            data = bytes([i & 255, (i >> 8) & 255]) if (i % 4 == 0) else None
        rec_rows.append((i, i % 30, f"lbl_{i:04d}", round(i * 0.25, 2), body, data))
    con.executemany("INSERT INTO records VALUES (?, ?, ?, ?, ?, ?)", rec_rows)
    con.executemany("INSERT INTO tags VALUES (?, ?)", [(i, f"t{i % 7}") for i in range(1, 1001)])
    con.execute("DELETE FROM records WHERE id <= 900")  # frees pages + overflow chains
    con.commit()
    exp_py_cnt, exp_py_sum_id = con.execute("SELECT COUNT(*), SUM(id) FROM records").fetchone()
    exp_grp5_cnt = con.execute("SELECT COUNT(*) FROM records WHERE grp = 5").fetchone()[0]
    ov1200_body, ov1200_data = con.execute("SELECT body, data FROM records WHERE id = 1200").fetchone()
    exp_ov1200_blen = len(ov1200_body)
    exp_ov1200_dlen = len(ov1200_data)
    con.close()

    # Build >10 MB DB
    bcon = sqlite3.connect(py_big_db)
    bcon.execute("CREATE TABLE bigdata (id INTEGER PRIMARY KEY, k INTEGER, payload TEXT)")
    bcon.execute("CREATE INDEX idx_big_k ON bigdata(k)")
    pad = "P" * 380
    bcon.executemany(
        "INSERT INTO bigdata VALUES (?, ?, ?)",
        [(i, (i * 1009) % 30000, f"{i:06d}_{pad}") for i in range(1, 30001)],
    )
    bcon.commit()
    big_cnt, big_sum_k = bcon.execute("SELECT COUNT(*), SUM(k) FROM bigdata").fetchone()
    big_row_15000 = bcon.execute("SELECT id, k, length(payload) FROM bigdata WHERE id = 15000").fetchone()
    bcon.close()
    big_sz = os.path.getsize(py_big_db)
    check(big_sz > 10 * 1024 * 1024, f"2b: Python generated >10 MB DB ({big_sz / (1024*1024):.2f} MiB)")

    sw_rw_src = f'''module main
use std.io (println)
use std.rt (to_u8, to_int, exit)
use std.sqlite (Db, Value, DbError, params0, params1)

fn make_text(n: Int, ch: Int) -> String {{
  var b: Bytes = Bytes.empty()
  var i = 0
  while i < n {{
    (inout b).push(to_u8(ch))
    i += 1
  }}
  b.as_string()
}}

fn assert_eq(got: Int, exp: Int, msg: String) io fails DbError -> Unit {{
  if got != exp {{
    fail DbError(code: 1, message: msg + ": got " + String.from_int(got) + " exp " + String.from_int(exp))
  }}
}}

fn go(complex_path: String, big_path: String) io fails DbError -> Unit {{
  /* 1. Read & verify >10 MB DB */
  let bdb = Db.open(big_path)?
  match bdb.query_one("PRAGMA integrity_check", params0())? {{
    .some(r) {{
      if r.text(0).to_lower() != "ok" {{ fail DbError(code: 1, message: "big db ic: " + r.text(0)) }}
    }}
    .none {{ fail DbError(code: 1, message: "big db ic missing") }}
  }}
  match bdb.query_one("SELECT COUNT(*), SUM(k) FROM bigdata", params0())? {{
    .some(r) {{
      assert_eq(r.int(0), {big_cnt}, "big_cnt")?
      assert_eq(r.int(1), {big_sum_k}, "big_sum_k")?
    }}
    .none {{ fail DbError(code: 1, message: "big agg missing") }}
  }}
  match bdb.query_one("SELECT id, k, length(payload) FROM bigdata WHERE id = 15000", params0())? {{
    .some(r) {{
      assert_eq(r.int(0), {big_row_15000[0]}, "big id")?
      assert_eq(r.int(1), {big_row_15000[1]}, "big k")?
      assert_eq(r.int(2), {big_row_15000[2]}, "big payload len")?
    }}
    .none {{ fail DbError(code: 1, message: "big row 15000 missing") }}
  }}
  bdb.close()
  println("BIG_READ_OK")

  /* 2. Read & verify py_complex_db */
  let db = Db.open(complex_path)?
  match db.query_one("PRAGMA integrity_check", params0())? {{
    .some(r) {{
      if r.text(0).to_lower() != "ok" {{ fail DbError(code: 1, message: "complex ic: " + r.text(0)) }}
    }}
    .none {{ fail DbError(code: 1, message: "complex ic missing") }}
  }}
  match db.query_one("SELECT COUNT(*), SUM(id) FROM records", params0())? {{
    .some(r) {{
      assert_eq(r.int(0), {exp_py_cnt}, "complex cnt")?
      assert_eq(r.int(1), {exp_py_sum_id}, "complex sum_id")?
    }}
    .none {{ fail DbError(code: 1, message: "complex agg missing") }}
  }}
  match db.query_one("SELECT COUNT(*) FROM records WHERE grp = 5", params0())? {{
    .some(r) {{ assert_eq(r.int(0), {exp_grp5_cnt}, "complex grp=5")? }}
    .none {{ fail DbError(code: 1, message: "grp5 missing") }}
  }}
  match db.query_one("SELECT body, data FROM records WHERE id = 1200", params0())? {{
    .some(r) {{
      let body = r.text(0)
      let blob = r.blob(1)
      assert_eq(to_int(body.len()), {exp_ov1200_blen}, "ov1200 body len")?
      assert_eq(to_int(blob.len()), {exp_ov1200_dlen}, "ov1200 blob len")?
      if !body.starts_with("OV_START_1200_") || !body.ends_with("_OV_END_1200") {{
        fail DbError(code: 1, message: "ov1200 body markers mismatch")
      }}
    }}
    .none {{ fail DbError(code: 1, message: "ov1200 missing") }}
  }}
  println("COMPLEX_READ_OK")

  /* 3. Modify py_complex_db (reusing freelist + writing new overflow + new index) */
  db.begin()?
  let st = db.prepare("INSERT INTO records(id, grp, label, amount, body, data) VALUES (?, ?, ?, ?, ?, ?)")?
  var k = 4001
  while k <= 4100 {{
    st.bind_int(1, k)
    st.bind_int(2, k % 30)
    st.bind_text(3, "sw_" + String.from_int(k))
    st.bind_real(4, 9.5)
    if k == 4050 {{
      st.bind_text(5, "SW_OV_" + make_text(7000, 83))
      st.bind_blob(6, make_text(9000, 66).as_bytes())
    }} else {{
      st.bind_text(5, "sw_body_" + String.from_int(k))
      st.bind_null(6)
    }}
    st.step()?
    st.reset()
    k += 1
  }}
  let _ = db.execute("UPDATE records SET label = 'updated_1000', amount = 77.75 WHERE id = 1000", params0())?
  let _ = db.execute("DELETE FROM records WHERE id BETWEEN 901 AND 950", params0())?
  db.exec("CREATE INDEX idx_rec_amt ON records(amount)")?
  db.commit()?

  match db.query_one("PRAGMA integrity_check", params0())? {{
    .some(r) {{
      if r.text(0).to_lower() != "ok" {{ fail DbError(code: 1, message: "post-mod ic: " + r.text(0)) }}
    }}
    .none {{ fail DbError(code: 1, message: "post-mod ic missing") }}
  }}
  db.close()
  println("COMPLEX_MOD_OK")
}}

fn main() io -> Unit {{
  match go("{py_complex_db}", "{py_big_db}") {{
    .ok(_) {{}}
    .err(e) {{
      println("INTEROP_ERR:" + String.from_int(e.code) + ":" + e.message)
      exit(1i32)
    }}
  }}
}}
'''
    ok2, out2, err2 = compile_and_run(sweat_bin, td, "interop_rw", sw_rw_src, timeout=90)
    check(ok2 and "BIG_READ_OK" in out2, "2b: Sweat reads & integrity-checks >10 MB Python DB", err2 or out2)
    check(ok2 and "COMPLEX_READ_OK" in out2, "2b: Sweat reads Python DB (interior, indexes, overflow, freelist)", err2 or out2)
    check(ok2 and "COMPLEX_MOD_OK" in out2, "2b: Sweat modifies Python DB and passes its own integrity_check", err2 or out2)

    if ok2:
        con = sqlite3.connect(py_complex_db)
        ic = con.execute("PRAGMA integrity_check").fetchall()
        cnt = con.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        upd = con.execute("SELECT label, amount FROM records WHERE id = 1000").fetchone()
        ov4050 = con.execute("SELECT body, data FROM records WHERE id = 4050").fetchone()
        con.close()
        exp_after = exp_py_cnt + 100 - 50
        check(ic == [("ok",)], "2b: Python sqlite3 PRAGMA integrity_check == 'ok' after Sweat edits", f"got {ic}")
        check(
            cnt == exp_after and upd == ("updated_1000", 77.75),
            "2b: Python sqlite3 sees exact Sweat inserts/updates/deletes",
            f"cnt={cnt}/{exp_after} upd={upd}",
        )
        check(
            ov4050 is not None and ov4050[0] == "SW_OV_" + ("S" * 7000) and ov4050[1] == (b"B" * 9000),
            "2b: Sweat-written >6 KB overflow text & blob verified byte-for-byte in Python sqlite3",
        )
        if sqlite3_cli:
            cli_r = run_cmd([sqlite3_cli, py_complex_db, "PRAGMA integrity_check;"])
            check(cli_r.returncode == 0 and cli_r.stdout.strip() == "ok", "2b: sqlite3 CLI integrity_check == 'ok' after Sweat edits", cli_r.stdout + cli_r.stderr)


# =============================================================================
# Section 3: Crash safety (SIGKILL mid-transaction + hot-journal rollback)
# =============================================================================

CRASH_WORKER_SWT = r'''module main
use std.io (println)
use std.env (args)
use std.time (sleep_ms)
use std.rt (to_u8, exit)
use std.sqlite (Db, Value, DbError, params0)

fn make_pad(n: Int, ch: Int) -> String {
  var b: Bytes = Bytes.empty()
  var i = 0
  while i < n {
    (inout b).push(to_u8(ch))
    i += 1
  }
  b.as_string()
}

fn do_init(path: String) io fails DbError -> Unit {
  let db = Db.open(path)?
  db.exec("CREATE TABLE ledger (id INTEGER PRIMARY KEY, batch INTEGER, val INTEGER, pad TEXT)")?
  db.begin()?
  let st = db.prepare("INSERT INTO ledger(id, batch, val, pad) VALUES (?, 0, ?, ?)")?
  let p = make_pad(240, 65)
  var i = 1
  while i <= 400 {
    st.bind_int(1, i)
    st.bind_int(2, i)
    st.bind_text(3, p)
    st.step()?
    st.reset()
    i += 1
  }
  db.commit()?
  db.close()
  println("INIT_OK")
}

fn do_tx_marker(path: String, batch: Int) io fails DbError -> Unit {
  let db = Db.open(path)?
  db.begin()?
  let u = db.prepare("UPDATE ledger SET batch = ?, val = id + ? WHERE id = ?")?
  var i = 1
  while i <= 400 {
    u.bind_int(1, batch)
    u.bind_int(2, batch * 1000)
    u.bind_int(3, i)
    u.step()?
    u.reset()
    i += 1
  }
  /* Also insert many rows + overflow to guarantee journal & page spill to disk */
  let ins = db.prepare("INSERT INTO ledger(id, batch, val, pad) VALUES (?, ?, ?, ?)")?
  let big = make_pad(6500, 66)
  var j = 1
  while j <= 300 {
    ins.bind_int(1, batch * 10000 + j)
    ins.bind_int(2, batch)
    ins.bind_int(3, j)
    if j == 1 || j == 2 {
      ins.bind_text(4, big)
    } else {
      ins.bind_text(4, make_pad(240, 67))
    }
    ins.step()?
    ins.reset()
    j += 1
  }
  println("READY_FOR_KILL")
  sleep_ms(5000u64)
  db.commit()?
  db.close()
  println("COMMITTED")
}

fn do_tx_race(path: String, batch: Int) io fails DbError -> Unit {
  let db = Db.open(path)?
  db.begin()?
  let u = db.prepare("UPDATE ledger SET batch = ?, val = id + ? WHERE id = ?")?
  var i = 1
  while i <= 400 {
    u.bind_int(1, batch)
    u.bind_int(2, batch * 1000)
    u.bind_int(3, i)
    u.step()?
    u.reset()
    i += 1
  }
  let ins = db.prepare("INSERT INTO ledger(id, batch, val, pad) VALUES (?, ?, ?, ?)")?
  let p = make_pad(300, 68)
  var j = 1
  while j <= 800 {
    ins.bind_int(1, batch * 10000 + j)
    ins.bind_int(2, batch)
    ins.bind_int(3, j)
    ins.bind_text(4, p)
    ins.step()?
    ins.reset()
    j += 1
  }
  db.commit()?
  db.close()
  println("COMMITTED")
}

fn do_verify(path: String) io fails DbError -> Unit {
  let db = Db.open(path)?
  let ic = match db.query_one("PRAGMA integrity_check", params0())? {
    .some(r) { r.text(0) }
    .none { "missing" }
  }
  match db.query_one("SELECT COUNT(*), SUM(val), MIN(batch), MAX(batch) FROM ledger", params0())? {
    .some(r) {
      println("VER|" + ic + "|" + String.from_int(r.int(0)) + "|" + String.from_int(r.int(1)) + "|" + String.from_int(r.int(2)) + "|" + String.from_int(r.int(3)))
    }
    .none { fail DbError(code: 1, message: "verify row missing") }
  }
  db.close()
}

fn main() io -> Unit {
  let av = args()
  if av.len() < 3usize {
    exit(2i32)
  }
  let mode = av[1usize]
  let path = av[2usize]
  let res = if mode == "init" {
    do_init(path)
  } else if mode == "verify" {
    do_verify(path)
  } else if mode == "tx_marker" {
    let b = av[3usize].parse_int().unwrap_or(1)
    do_tx_marker(path, b)
  } else if mode == "tx_race" {
    let b = av[3usize].parse_int().unwrap_or(1)
    do_tx_race(path, b)
  } else {
    Result.err(DbError(code: 1, message: "bad mode"))
  }
  match res {
    .ok(_) {}
    .err(e) {
      println("ERR:" + String.from_int(e.code) + ":" + e.message)
      exit(1i32)
    }
  }
}
'''


# ---------------------------------------------------------------------------
# SQL feature corpus: statement sequences that std.sqlite must answer exactly
# like stock SQLite (rows, error codes and change counters) on a file database
# that stock SQLite then accepts with PRAGMA integrity_check. Generated from a
# differential inventory and truncated where std.sqlite deliberately rejects.
# ---------------------------------------------------------------------------
FEATURE_WORKER_SWT = r'''module feature_worker
use std.sqlite (Db, DbError, Value)
use std.io (println, read_line)
use std.env (args)

fn esc(s: String) -> String {
  s.split("\\").join("\\\\").split("\n").join("\\n").split("\t").join("\\t")
}

fn cell(v: Value) -> String {
  match v {
    .null { "n:" }
    .int(i) { "i:" + String.from_int(i) }
    .real(_) { "r:" + v.to_text() }
    .text(s) { "s:" + esc(s) }
    .blob(b) { "b:" + String.from_bytes_hex(b) }
  }
}

fn command(db: Db, sql: String) io fails DbError -> String {
  if sql == "counters" {
    return String.from_int(db.changes()) + "|" + String.from_int(db.total_changes()) + "|" + String.from_int(db.last_insert_rowid())
  }
  let st = db.prepare(sql)?
  var rows: List[String] = List.empty()
  while st.next()? {
    var cells: List[String] = List.empty()
    var i = 0
    while i < st.column_count() { (inout cells).push(cell(st.get(i))); i += 1 }
    (inout rows).push(cells.join("\t"))
  }
  "R " + rows.join("\u{1e}")
}

fn run(path: String) io fails DbError -> Unit {
  let db = Db.open(path)?
  println("ready")
  loop {
    match read_line() {
      .ok(line) {
        match line {
          .some(sql) {
            match command(db, sql.split("\u{1f}").join("\n")) {
              .ok(value) { println(value) }
              .err(e) { println("E " + String.from_int(e.code) + " " + esc(e.message)) }
            }
          }
          .none { break }
        }
      }
      .err(_) { break }
    }
  }
  db.close()
}

fn main() io {
  match run(args()[1usize]) {
    .ok(_) {}
    .err(e) { println("E " + String.from_int(e.code) + " " + e.message); std.rt.exit(1i32) }
  }
}
'''

FEATURE_CORPUS = [('window',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n",
  ['SELECT id, row_number() OVER (ORDER BY id) FROM t ORDER BY id',
   'SELECT id, rank() OVER (ORDER BY x) FROM t ORDER BY id',
   'SELECT id, dense_rank() OVER (ORDER BY x) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (PARTITION BY g ORDER BY id) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER () FROM t ORDER BY id',
   'SELECT id, count(*) OVER (PARTITION BY g) FROM t ORDER BY id',
   'SELECT id, lag(x) OVER (ORDER BY id), lead(x,2,-1) OVER (ORDER BY id) FROM t ORDER BY id',
   'SELECT id, first_value(x) OVER (PARTITION BY g ORDER BY id), last_value(x) OVER (PARTITION BY g ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) FROM t ORDER BY id',
   'SELECT id, nth_value(x,2) OVER (ORDER BY id) FROM t ORDER BY id',
   'SELECT id, ntile(4) OVER (ORDER BY id) FROM t ORDER BY id',
   'SELECT id, percent_rank() OVER (ORDER BY x), cume_dist() OVER (ORDER BY x) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY id ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY x RANGE BETWEEN 10 PRECEDING AND CURRENT ROW) FROM t ORDER BY id',
   'SELECT id, count(*) OVER (ORDER BY x GROUPS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM t ORDER BY id',
   'SELECT id, avg(y) OVER w FROM t WINDOW w AS (PARTITION BY g) ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY id ROWS UNBOUNDED PRECEDING EXCLUDE CURRENT ROW) FROM t ORDER BY id',
   'SELECT g, sum(x), rank() OVER (ORDER BY sum(x) DESC) FROM t GROUP BY g ORDER BY g',
   "SELECT id, group_concat(s, ',') OVER (ORDER BY id) FROM t ORDER BY id",
   'SELECT id, max(x) OVER (PARTITION BY g ORDER BY id ROWS 1 PRECEDING) FROM t ORDER BY id',
   'SELECT id, x FROM t WHERE row_number() OVER () > 1',
   'SELECT * FROM (SELECT id, row_number() OVER (PARTITION BY g ORDER BY x DESC) AS rn FROM t) WHERE rn = 1 ORDER BY id']),
 ('cte',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n",
  ['WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<10) SELECT sum(n) FROM c',
   'WITH RECURSIVE c(n) AS (VALUES(1) UNION SELECT n*2 FROM c WHERE n<100) SELECT n FROM c ORDER BY n',
   'WITH a AS (SELECT g, sum(x) s FROM t GROUP BY g) SELECT * FROM a ORDER BY g',
   'WITH a(k) AS MATERIALIZED (SELECT id FROM t) SELECT count(*) FROM a',
   'WITH a AS NOT MATERIALIZED (SELECT id FROM t) SELECT count(*) FROM a',
   'WITH RECURSIVE f(a,b) AS (SELECT 0,1 UNION ALL SELECT b,a+b FROM f LIMIT 10) SELECT group_concat(a) FROM f',
   'WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c ORDER BY 1 LIMIT 5) SELECT n FROM c',
   'WITH x AS (SELECT 1 v), y AS (SELECT v+1 v FROM x) SELECT * FROM x, y',
   "INSERT INTO t(id,g) WITH n(i) AS (SELECT 100 UNION ALL SELECT i+1 FROM n WHERE i<103) SELECT i, 'z' FROM n",
   'SELECT count(*) FROM t',
   "WITH d AS (SELECT id FROM t WHERE g='z') DELETE FROM t WHERE id IN d",
   'SELECT count(*) FROM t']),
 ('returning',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n",
  ["INSERT INTO t(id,g,x) VALUES(10,'r',1) RETURNING id, g, x*2",
   "INSERT INTO t(g) VALUES('auto') RETURNING *",
   "UPDATE t SET x=x+1 WHERE g='a' RETURNING id, x",
   "DELETE FROM t WHERE g='b' RETURNING id, s",
   "INSERT INTO t(id,g) VALUES(1,'dup') ON CONFLICT(id) DO UPDATE SET g=excluded.g RETURNING id,g",
   'SELECT id,g,x FROM t ORDER BY id']),
 ('upsert',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  'CREATE TABLE kv(k TEXT PRIMARY KEY, v INTEGER, n INTEGER DEFAULT 0); CREATE UNIQUE INDEX kvv ON kv(v);',
  ["INSERT INTO kv VALUES('a',1,0),('b',2,0)",
   "INSERT INTO kv VALUES('a',5,0) ON CONFLICT(k) DO UPDATE SET v=excluded.v, n=n+1",
   "INSERT INTO kv VALUES('c',2,0) ON CONFLICT(k) DO NOTHING",
   "INSERT INTO kv VALUES('c',2,0) ON CONFLICT DO NOTHING",
   "INSERT INTO kv VALUES('c',2,0) ON CONFLICT(v) DO UPDATE SET n=n+10",
   "INSERT INTO kv VALUES('a',9,0) ON CONFLICT(k) DO UPDATE SET v=excluded.v WHERE excluded.v>100"]),
 ('strict',
  '',
  ['CREATE TABLE s(a INTEGER, b TEXT, c ANY, d REAL) STRICT',
   "INSERT INTO s VALUES(1,'x',2.5,3)",
   "INSERT INTO s VALUES('12','x',1,1)",
   "INSERT INTO s VALUES('abc','x',1,1)",
   'INSERT INTO s VALUES(1,2,1,1)',
   'SELECT a,typeof(a),b,typeof(b),c,typeof(c),d,typeof(d) FROM s ORDER BY rowid',
   'CREATE TABLE s2(a FOO) STRICT',
   "UPDATE s SET a='zz'"]),
 ('strict_read',
  "CREATE TABLE s(a INTEGER, b TEXT) STRICT; INSERT INTO s VALUES(1,'x');",
  ['SELECT * FROM s', "INSERT INTO s VALUES('bad','y')", "INSERT INTO s VALUES(2,'y')", 'SELECT * FROM s ORDER BY a']),
 ('without_rowid',
  '',
  ['CREATE TABLE w(k TEXT PRIMARY KEY, v) WITHOUT ROWID',
   "INSERT INTO w VALUES('b',2),('a',1)",
   "INSERT INTO w VALUES('a',3)",
   'SELECT * FROM w',
   "UPDATE w SET v=v*10 WHERE k='a'",
   "DELETE FROM w WHERE k='b'",
   'SELECT * FROM w']),
 ('filter',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n",
  ["SELECT count(*) FILTER (WHERE x > 10), sum(x) FILTER (WHERE g='a') FROM t",
   'SELECT g, count(*) FILTER (WHERE y IS NULL) FROM t GROUP BY g ORDER BY g',
   'SELECT total(x), avg(x), min(s), max(s) FROM t',
   'SELECT count(DISTINCT g), sum(DISTINCT x) FROM t']),
 ('operators',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n",
  ['SELECT 1 IS DISTINCT FROM 1, NULL IS NOT DISTINCT FROM NULL, 1 IS DISTINCT FROM NULL',
   'SELECT x IS NOT 30 FROM t ORDER BY id',
   "SELECT 5 BETWEEN 1 AND 10, 'b' NOT BETWEEN 'a' AND 'c'",
   'SELECT 2 IN (1,2,3), 4 NOT IN (SELECT x FROM t WHERE x IS NOT NULL)',
   "SELECT CASE WHEN 1 THEN 'y' END, iif(0,'a','b'), if(1,'p','q')",
   'SELECT 1 << 3, 256 >> 2, 5 & 3, 5 | 3, ~5',
   "SELECT 'abc' || 1 || 2.5",
   'SELECT EXISTS(SELECT 1 FROM t WHERE x>25)',
   "SELECT s FROM t WHERE s GLOB 'F*' OR s LIKE 'b%' ORDER BY id",
   "SELECT 'abc' REGEXP 'b'",
   "SELECT s FROM t WHERE s LIKE 'B!%' ESCAPE '!' ORDER BY id",
   'SELECT x FROM t ORDER BY x NULLS FIRST',
   'SELECT x FROM t ORDER BY x DESC NULLS LAST',
   "SELECT CAST('12abc' AS INTEGER), CAST(3.9 AS INTEGER), CAST(x'41' AS TEXT), CAST('1e3' AS REAL), CAST(5 AS NUMERIC)",
   'SELECT unlikely(1), likely(0), likelihood(1, 0.5)']),
 ('collate',
  "CREATE TABLE c(a TEXT COLLATE NOCASE, b TEXT COLLATE RTRIM, d TEXT);INSERT INTO c VALUES('Abc','x  ','Q'),('abc','x','q'),('ABD','y ','r');",
  ["SELECT count(*) FROM c WHERE a='ABC'",
   "SELECT count(*) FROM c WHERE b='x'",
   'SELECT d FROM c ORDER BY d COLLATE NOCASE, d',
   'SELECT DISTINCT a FROM c ORDER BY 1',
   'SELECT a, count(*) FROM c GROUP BY a ORDER BY 1',
   "SELECT 'a' = 'A' COLLATE NOCASE, 'a ' = 'a' COLLATE RTRIM, 'a' < 'B' COLLATE BINARY",
   'SELECT max(d COLLATE NOCASE) FROM c',
   'CREATE INDEX ci ON c(d COLLATE NOCASE)',
   "SELECT d FROM c WHERE d='Q' COLLATE NOCASE ORDER BY rowid"]),
 ('math',
  '',
  ['SELECT sqrt(16), pow(2,10), power(2,0.5), exp(1), ln(10), log(100), log10(1000), log2(8), log(2, 8)',
   'SELECT ceil(1.2), ceiling(-1.2), floor(-1.5), trunc(-1.7), sign(-3), sign(0)',
   'SELECT pi(), sin(0), cos(0), tan(0), asin(1), acos(1), atan(1), atan2(1,1), sinh(0), degrees(pi()), radians(180)',
   'SELECT mod(7,3), mod(7.5, 2)',
   'SELECT sqrt(-1), ln(0)',
   "SELECT abs(-5), round(2.567, 2), round(-0.5), max(1,2,3), min(3,'a',2)"]),
 ('strings',
  '',
  ["SELECT printf('%5d|%-5s|%.2f|%x|%o|%e|%g|%%', 42, 'ab', 3.14159, 255, 8, 12345.678, 0.0001)",
   'SELECT format(\'%s=%d\', \'a\', 5), printf(\'%q\', \'it\'\'s\'), printf(\'%Q\', NULL), printf(\'%w\', \'x"y\')',
   "SELECT printf('%,d', 1234567), printf('%05.1f', 3.14159), printf('%c', 'hello'), printf('%10.3s|', 'abcdef')",
   "SELECT substr('hello', 2, 3), substring('hello', -3), instr('hello', 'l'), replace('aaa','a','bb')",
   "SELECT upper('abc'), lower('ÀBC'), length('héllo'), octet_length('héllo'), hex('abc'), unhex('414243'), unhex('4G')",
   "SELECT trim('  x  '), ltrim('xxay','x'), rtrim('ayy','y'), quote('a''b'), quote(x'00ff'), quote(1.5), quote(NULL)",
   "SELECT char(72,105), unicode('A'), concat('a',NULL,'b'), concat_ws('-', 'a', NULL, 'b')"]),
 ('datetime',
  '',
  ["SELECT date('2024-02-28', '+1 day'), date('2024-01-31', '+1 month'), datetime('2024-01-01 10:00:00', '-90 minutes')",
   "SELECT date('2024-05-15', 'start of month'), date('2024-05-15', 'start of year'), date('2024-05-15', 'weekday 0')",
   "SELECT julianday('2000-01-01'), unixepoch('2024-01-01'), datetime(1700000000, 'unixepoch'), datetime(1700000000, 'auto')",
   "SELECT strftime('%Y-%m-%d %H:%M:%S %j %w %W %s', '2024-03-10 14:30:15')",
   "SELECT strftime('%U %u %V %G %g %e %k %l %I %p %P %R %T %F %D', '2024-03-10 14:30:15')",
   "SELECT time('12:30', '+45 minutes'), date('2024-01-31', '+1 month', 'floor'), date('2024-01-31', '+1 month', 'ceiling')",
   "SELECT datetime('2024-01-01', '+1 year', '+2 months', '-3 days', '+4 hours', '+5 minutes', '+6 seconds')"]),
 ('joins',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  "CREATE TABLE u(id INTEGER PRIMARY KEY, tid INTEGER, v TEXT); INSERT INTO u VALUES(1,1,'p'),(2,1,'q'),(3,9,'r');",
  ['SELECT t.id, u.v FROM t LEFT JOIN u ON u.tid=t.id ORDER BY t.id, u.v',
   'SELECT t.id, u.v FROM t RIGHT JOIN u ON u.tid=t.id ORDER BY u.id',
   'SELECT t.id, u.v FROM t FULL OUTER JOIN u ON u.tid=t.id ORDER BY t.id, u.id',
   'SELECT count(*) FROM t CROSS JOIN u',
   'SELECT t.id FROM t NATURAL JOIN u ORDER BY 1',
   'SELECT id FROM t JOIN u USING(id) ORDER BY 1',
   'SELECT id FROM t INTERSECT SELECT tid FROM u',
   'SELECT id FROM t EXCEPT SELECT tid FROM u ORDER BY 1',
   'SELECT (SELECT count(*) FROM u WHERE u.tid=t.id) FROM t ORDER BY id',
   'SELECT * FROM (SELECT g, max(x) m FROM t GROUP BY g) WHERE m > 10 ORDER BY g',
   'SELECT g FROM t GROUP BY g HAVING count(*) > 1 ORDER BY g',
   'SELECT * FROM t LIMIT 2 OFFSET 3',
   'SELECT * FROM t ORDER BY id LIMIT 3, 2',
   'SELECT x FROM t UNION SELECT tid FROM u ORDER BY 1',
   "VALUES (1,'a'),(2,'b')",
   'SELECT * FROM (VALUES (1,2),(3,4))']),
 ('views',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  'CREATE VIEW v AS SELECT id, g, x FROM t WHERE x > 5;',
  ['SELECT * FROM v ORDER BY id',
   'SELECT g, count(*) FROM v GROUP BY g ORDER BY g',
   'CREATE VIEW v2(a,b) AS SELECT id, x*2 FROM t',
   'SELECT * FROM v2 WHERE a<3 ORDER BY a',
   "INSERT INTO v VALUES(100,'z',1)"]),
 ('triggers_instead',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  'CREATE VIEW v AS SELECT id, g, x FROM t; CREATE TABLE log(m);',
  ["CREATE TRIGGER vi INSTEAD OF INSERT ON v BEGIN INSERT INTO t(id,g,x) VALUES(NEW.id, NEW.g, NEW.x); INSERT INTO log VALUES('ins '||NEW.id); END",
   "INSERT INTO v VALUES(100,'z',1)",
   'SELECT id,g,x FROM t WHERE id=100',
   'CREATE TRIGGER vu INSTEAD OF UPDATE ON v BEGIN UPDATE t SET x=NEW.x WHERE id=OLD.id; END',
   'UPDATE v SET x=777 WHERE id=1',
   'SELECT x FROM t WHERE id=1',
   "CREATE TRIGGER vd INSTEAD OF DELETE ON v BEGIN DELETE FROM t WHERE id=OLD.id; INSERT INTO log VALUES('del '||OLD.id); END",
   "DELETE FROM v WHERE g='b'",
   'SELECT count(*) FROM t',
   'SELECT m FROM log ORDER BY rowid']),
 ('triggers_raise',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  'CREATE TABLE log(m);',
  ["CREATE TRIGGER r1 BEFORE INSERT ON t WHEN NEW.x < 0 BEGIN SELECT RAISE(ABORT, 'negative'); END",
   'INSERT INTO t(id,x) VALUES(20,-1)',
   'INSERT INTO t(id,x) VALUES(20,1)',
   'CREATE TRIGGER r2 BEFORE INSERT ON t WHEN NEW.x = 999 BEGIN SELECT RAISE(IGNORE); END',
   'INSERT INTO t(id,x) VALUES(21,999)',
   'SELECT count(*) FROM t WHERE id=21',
   "CREATE TRIGGER r3 BEFORE DELETE ON t BEGIN SELECT CASE WHEN OLD.g='a' THEN RAISE(FAIL, 'keep a') END; END",
   'DELETE FROM t WHERE id IN (3,1)',
   'SELECT count(*) FROM t',
   'BEGIN',
   "CREATE TRIGGER r4 AFTER UPDATE ON t WHEN NEW.x=12345 BEGIN SELECT RAISE(ROLLBACK, 'rb'); END",
   'UPDATE t SET x=12345 WHERE id=2',
   'COMMIT',
   "SELECT sql FROM sqlite_schema WHERE type='trigger' ORDER BY name",
   'CREATE TRIGGER sel AFTER INSERT ON t BEGIN SELECT 1; INSERT INTO log VALUES(NEW.id); END',
   'INSERT INTO t(id) VALUES(60)',
   'SELECT m FROM log']),
 ('triggers_misc',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  'CREATE TABLE log(m);',
  ["CREATE TRIGGER u1 AFTER UPDATE OF x ON t BEGIN INSERT INTO log VALUES('x:'||OLD.x||'->'||NEW.x); END",
   "UPDATE t SET s='z' WHERE id=1",
   'UPDATE t SET x=11 WHERE id=1',
   "CREATE TRIGGER b1 BEFORE INSERT ON t BEGIN INSERT INTO log VALUES('before '||NEW.id); END",
   'INSERT INTO t(id,x) VALUES(30,1)',
   "CREATE TRIGGER d1 AFTER DELETE ON t FOR EACH ROW WHEN OLD.x > 20 BEGIN INSERT INTO log VALUES('d'||OLD.id); END",
   "DELETE FROM t WHERE g='b'"]),
 ('pragmas',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  'CREATE INDEX tx ON t(x);',
  ['PRAGMA table_info(t)',
   'PRAGMA table_xinfo(t)',
   'PRAGMA index_list(t)',
   'PRAGMA index_info(tx)',
   'PRAGMA foreign_key_list(t)',
   'PRAGMA integrity_check',
   'PRAGMA quick_check',
   'PRAGMA page_size',
   'PRAGMA user_version=5',
   'PRAGMA user_version',
   'PRAGMA application_id',
   'PRAGMA journal_mode',
   'PRAGMA foreign_keys',
   'PRAGMA encoding',
   'PRAGMA schema_version']),
 ('autoinc_fk',
  'PRAGMA foreign_keys=ON; CREATE TABLE p(id INTEGER PRIMARY KEY AUTOINCREMENT, n); CREATE TABLE c(pid REFERENCES p(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED);',
  ['PRAGMA foreign_keys=ON',
   "INSERT INTO p(n) VALUES('a'),('b')",
   'DELETE FROM p WHERE id=2',
   "INSERT INTO p(n) VALUES('c')",
   'SELECT * FROM p',
   'SELECT * FROM sqlite_sequence',
   'BEGIN',
   'INSERT INTO c VALUES(99)',
   'COMMIT',
   'SELECT count(*) FROM c',
   'INSERT INTO c VALUES(1)',
   'DELETE FROM p WHERE id=1',
   'SELECT count(*) FROM c',
   'PRAGMA foreign_key_check',
   'PRAGMA defer_foreign_keys']),
 ('pragma2',
  'create table t(a text primary key, b unique, c, d, unique(c,d)); create index i1 on t(c desc, d collate nocase); create unique index i2 on t(d) where d>0; create index i3 on t(c+d, a);\n'
  'create table w(a, b, c, primary key(b,a)) without rowid; create index wi on w(c); create table r(id integer primary key, x);create index ri on r(x);\n'
  'create table cnt(n); insert into cnt values(0);\n'
  'create table rt(n); create trigger rtt after insert on rt when new.n < 5 begin insert into rt values(new.n+1); end;',
  ['pragma index_list(t)', 'pragma index_list(w)', 'pragma index_list(r)', 'pragma index_info(i1)']),
 ('strict',
  'create table s(a int, b real, c text, d blob, e any, f integer primary key, g int not null check(g>0)) strict;\n'
  'create table sw(k text primary key, v int) strict, without rowid;\n'
  'create table oc(a unique on conflict replace, b not null on conflict ignore, c integer primary key on conflict fail);\n'
  'insert into oc values(1,2,3);',
  ["insert into s values('12',1,12,x'00','12',null,1)",
   'select typeof(a),a,typeof(b),b,typeof(c),c,typeof(e),e from s',
   'insert into s values(1.0,1,1.5,1,1,null,1)',
   "insert into s values(1.5,1,1,x'01',1,null,1)",
   "insert into s values('x',1,1,x'01',1,null,1)",
   "insert or ignore into s values('x',1,1,x'01',1,null,1)",
   "insert or ignore into s values(1,1,1,x'01',1,null,null)",
   "insert into s values(1,'x',1,x'01',1,null,1)",
   "insert into s values(1,1,x'00',x'01',1,null,1)",
   "insert into s values(1,1,1,'a',1,null,1)",
   "insert into s values(1,1,1,x'01',1,null,0)",
   "insert into s values(' 5',1,1,x'01',1.5,null,1)",
   "insert into s values(1e20,1,1,x'01',1,null,1)",
   "update s set a='y'",
   "update s set a='7' where f=1",
   'select a, typeof(a) from s order by f',
   "insert into s(f,g) values(10,1) on conflict(f) do update set b='q'",
   "insert into s(f,g) values(1,1) on conflict(f) do update set b='q'",
   "insert into sw values('a',1)",
   'insert into sw values(1,1)',
   "insert into sw values('b','z')",
   'select * from sw',
   'create table x(a) strict',
   'create table x(a varchar) strict',
   'create table x(a int) foo',
   'create table x(a Integer, b TEXT) STRICT',
   'pragma table_info(x)',
   "insert into x values('1','a')",
   'select typeof(a) from x',
   'alter table x add column c',
   'alter table x add column c blob',
   "insert into x values(1,'a',2)",
   'select * from oc']),
 ('views',
  'create table t(a,b); insert into t values(1,2),(3,4),(5,NULL);\n'
  'create view v(x , y)  as   select a, b from t ;\n'
  'create view "w w" as select * from t where a>1;\n'
  'create table i(a); create index ix on i(a);',
  ['select * from v order by x',
   'select x from v where y is null',
   'select v.x, t.b from v join t on v.x=t.a order by 1',
   'select * from "w w" order by a',
   'select * from v as q where q.y=4',
   'select count(*), sum(x) from v',
   'select * from t where a in (select x from v where x>1) order by a',
   'create view v2 as select * from nosuch',
   'select * from v2',
   'create view v3(x) as select a,b from t',
   'select * from v3',
   'create view v4 as select a, a from t',
   'select * from v4 order by 1',
   'create view v5 as select ?',
   'create view v6 as select a+1, count(*) from t',
   'select * from v6',
   'drop view nosuch',
   'drop view if exists nosuch',
   'drop view t',
   'drop table v',
   'drop table if exists v',
   'create view v7 as with c as (select 1 x) select * from c',
   'select * from v7',
   'create view v8 as select * from v8',
   'select * from v8',
   'create view vv as select * from v',
   'select * from vv order by 1',
   'create view vv2 as select x, (select count(*) from vv) n from v',
   'select * from vv2 order by 1',
   'create view v as select 1',
   'create view if not exists v as select 1',
   'create table v(a)',
   'create table if not exists v(a)',
   'create index v on t(a)',
   'create index ix2 on v(x)',
   'create table ix(a)',
   'create view ix as select 1',
   'insert into v values(1,2)',
   'update v set x=1',
   'delete from v',
   'alter table v rename to w',
   'alter table t rename to v',
   'alter table v add column z',
   'create trigger tr after insert on v begin select 1; end',
   'select name, type from sqlite_master order by name',
   'drop view v',
   'select * from vv',
   'drop view vv',
   'drop view vv2',
   "select name from sqlite_master where type='view' order by 1",
   'create view if not exists v as select b from t where b > 2',
   'select * from v',
   'begin',
   'create view tmpv as select 1',
   'rollback',
   'select * from tmpv',
   'pragma foreign_keys=on',
   'insert into v values(1)']),
 ('generated',
  'create table g(a int, b as (a*2) stored, c text);\n'
  "insert into g(a,c) values(1,'x'),(2,'y');\n"
  'create table gv(a int, b generated always as (a+1) virtual, c);\n'
  "insert into gv(a,c) values(5,'z');\n"
  'create table plain(x); insert into plain values(1);',
  ['select * from g order by a', 'select b from g where a=2']),
 ('window2',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  "CREATE TABLE e(a,b); CREATE TABLE u(k TEXT, v INT); INSERT INTO u VALUES('A',1),('a',2),('B',3),('b',4),('a',5);",
  ['SELECT id, sum(x) OVER (ORDER BY x GROUPS BETWEEN 1 PRECEDING AND 1 FOLLOWING EXCLUDE GROUP) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY x ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING EXCLUDE TIES) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY x DESC RANGE BETWEEN 5 PRECEDING AND 10 FOLLOWING) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY y RANGE BETWEEN 1.5 PRECEDING AND 1 FOLLOWING) FROM t ORDER BY id',
   'SELECT id, count(*) OVER (ORDER BY s RANGE BETWEEN 1 PRECEDING AND 1 FOLLOWING) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY id ROWS BETWEEN 2 FOLLOWING AND 3 FOLLOWING) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY id ROWS BETWEEN 3 PRECEDING AND 1 PRECEDING) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY id ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (ORDER BY id ROWS BETWEEN CURRENT ROW AND 1 PRECEDING) FROM t',
   'SELECT id, sum(x) OVER (RANGE 1 PRECEDING) FROM t',
   'SELECT id, sum(x) OVER (ROWS -1 PRECEDING) FROM t',
   "SELECT id, sum(x) OVER (ORDER BY x RANGE 'x' PRECEDING) FROM t",
   'SELECT sum(x) OVER (ROWS -1 PRECEDING) FROM e',
   'SELECT id, sum(x) OVER w2 FROM t WINDOW w1 AS (PARTITION BY g), w2 AS (w1 ORDER BY id) ORDER BY id',
   'SELECT id, sum(x) OVER (w1 ORDER BY id ROWS 1 PRECEDING) FROM t WINDOW w1 AS (PARTITION BY g) ORDER BY id',
   'SELECT id, sum(x) OVER (w1 ORDER BY id) FROM t WINDOW w1 AS (ORDER BY x)',
   'SELECT id, sum(x) OVER nope FROM t',
   'SELECT DISTINCT g, count(*) OVER (PARTITION BY g) FROM t ORDER BY g',
   'SELECT id, row_number() OVER (ORDER BY id DESC) AS rn FROM t ORDER BY rn LIMIT 3 OFFSET 1',
   'SELECT id FROM t ORDER BY row_number() OVER (ORDER BY x DESC, id), id',
   'SELECT id, sum(x) FILTER (WHERE x > 10) OVER (ORDER BY id), count(*) FILTER (WHERE y IS NULL) OVER () FROM t ORDER BY id',
   'SELECT g, count(*) FILTER (WHERE x > 5), sum(x) FILTER (WHERE id % 2 = 0), total(y) FILTER (WHERE y > 1) FROM t GROUP BY g ORDER BY g',
   'SELECT count(*) FILTER (WHERE x IS NULL), count(DISTINCT g) FILTER (WHERE id > 2) FROM t',
   'SELECT abs(x) FILTER (WHERE 1) FROM t',
   'SELECT id, lag(x, NULL) OVER (ORDER BY id), lag(x, 0) OVER (ORDER BY id), lead(x, 1, id*100) OVER (ORDER BY id) FROM t ORDER BY id',
   'SELECT id, nth_value(x, 10) OVER (), nth_value(s, 2) OVER (PARTITION BY g ORDER BY id) FROM t ORDER BY id',
   'SELECT id, ntile(0) OVER () FROM t',
   'SELECT id, nth_value(x, 0) OVER () FROM t',
   'SELECT ntile(10) OVER (ORDER BY id), ntile(4) OVER (PARTITION BY g ORDER BY id) FROM t ORDER BY id',
   'SELECT k, v, row_number() OVER (PARTITION BY k COLLATE NOCASE ORDER BY v DESC) FROM u ORDER BY v',
   'SELECT k, rank() OVER (ORDER BY k COLLATE NOCASE) FROM u ORDER BY v',
   'SELECT t.id, u.v, sum(u.v) OVER (PARTITION BY t.g ORDER BY t.id, u.v) FROM t JOIN u ON u.v = t.id ORDER BY 1, 2',
   'SELECT id, row_number() OVER () FROM t WHERE id < 3 UNION ALL SELECT v, rank() OVER (ORDER BY k) FROM u ORDER BY 1, 2',
   'WITH c AS (SELECT id, sum(x) OVER (ORDER BY id) AS rs FROM t) SELECT * FROM c WHERE rs > 30 ORDER BY id',
   'CREATE VIEW wv AS SELECT id, rank() OVER (PARTITION BY g ORDER BY x) AS r FROM t',
   'SELECT * FROM wv ORDER BY id',
   'SELECT id, (SELECT count(*) OVER () FROM u LIMIT 1), max(id) OVER () FROM t ORDER BY id',
   'SELECT row_number() OVER (), count(*) OVER () FROM e',
   'SELECT row_number() OVER ()',
   'SELECT g, count(*), sum(count(*)) OVER (), rank() OVER (ORDER BY count(*) DESC, g) AS r FROM t GROUP BY g HAVING count(*) > 1 ORDER BY r',
   'SELECT sum(x) OVER (), count(*) FROM t',
   'SELECT g, avg(x) OVER (PARTITION BY g) FROM t GROUP BY g ORDER BY g',
   'SELECT row_number() FROM t',
   'SELECT abs(x) OVER () FROM t',
   'SELECT foo(x) OVER () FROM t',
   'SELECT count(DISTINCT x) OVER () FROM t',
   'SELECT lag() OVER () FROM t',
   'SELECT x FROM t GROUP BY rank() OVER ()',
   'SELECT x FROM t GROUP BY x HAVING rank() OVER () > 1',
   'SELECT id, sum(x) OVER (ROWS BETWEEN UNBOUNDED FOLLOWING AND CURRENT ROW) FROM t',
   'SELECT id, sum(x) OVER (ORDER BY id ROWS 1 FOLLOWING) FROM t',
   'SELECT id, first_value(id) OVER (ORDER BY x RANGE CURRENT ROW), last_value(id) OVER (ORDER BY x) FROM t ORDER BY id',
   'SELECT id, min(s) OVER (ORDER BY id ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING), max(y) OVER (PARTITION BY g) FROM t ORDER BY id',
   "SELECT id, avg(x) OVER (ORDER BY id), total(x) OVER (ORDER BY id ROWS 2 PRECEDING), string_agg(g, '-') OVER (ORDER BY id DESC) FROM t ORDER BY id",
   'SELECT id, percent_rank() OVER (PARTITION BY g ORDER BY x), cume_dist() OVER (PARTITION BY g ORDER BY x) FROM t ORDER BY id',
   'SELECT x AS window FROM t ORDER BY 1 LIMIT 1',
   'SELECT t.id FROM t window WHERE 0',
   'SELECT 1 WINDOW w AS ()',
   'SELECT id, rank() OVER win FROM t WINDOW win AS (ORDER BY g) ORDER BY id',
   'SELECT id, rank() OVER (ORDER BY g NULLS LAST), sum(x) OVER (ORDER BY x DESC NULLS FIRST) FROM t ORDER BY id',
   'SELECT id, sum(x) OVER (PARTITION BY g ORDER BY id RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW EXCLUDE CURRENT ROW) FROM t ORDER BY id',
   'SELECT id, count(*) OVER (ORDER BY x RANGE BETWEEN 0 PRECEDING AND 0 FOLLOWING) FROM t ORDER BY id']),
 ('lazyname', 'CREATE TABLE e(a,b);', ['SELECT abs(nosuch) FROM e', 'SELECT a FROM e WHERE nosuch = 1', 'SELECT a FROM e ORDER BY nosuch']),
 ('math2',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n",
  ['SELECT sinh(1), cosh(1), tanh(0.5), asinh(2), acosh(2), atanh(0.5), asinh(-2), tanh(-30)',
   "SELECT sqrt('16'), sqrt(' 16 '), sqrt('abc'), sqrt(x'10'), sqrt(NULL), ceil('1.5'), floor('7'), typeof(floor('7')), trunc(5)",
   'SELECT log(2, 8), log(10, 1000), log(1, 5), log(-2, 8), log(0), log10(-1), log2(0.5), ln(2.718281828459045)',
   "SELECT mod(-7, 3), mod(7, -3), mod(7, 0), mod(7.25, 0.5), mod('a', 2), pow(2, -1), pow(-8, 1.0/3), power(0, 0)",
   'SELECT acos(2), asin(-2), atan2(0, -1), atan2(-1, 0), degrees(1), radians(1), exp(710), exp(-1000)',
   'SELECT ceil(-0.5), floor(-0.5), trunc(-0.5), ceil(9223372036854775807), floor(1e300)',
   'SELECT sum(sqrt(x)) FROM t',
   'SELECT sqrt(1,2)',
   'SELECT pi(1)',
   'SELECT concat()',
   "SELECT concat_ws(',')",
   "SELECT concat(1, 2.5, x'41', NULL), concat_ws(NULL, 'a'), concat_ws('', 'a', 'b'), concat_ws(1, 2, 3)",
   "SELECT unhex('41 42', ' '), unhex('4 142', ' '), unhex('abc'), unhex(''), unhex(NULL), unhex('41', NULL), hex(unhex('DeadBeef'))"]),
 ('raise2',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  'CREATE TABLE log(m); CREATE TABLE c(id INTEGER PRIMARY KEY, p INTEGER REFERENCES t(id) ON DELETE CASCADE, v);',
  ['SELECT RAISE(IGNORE)',
   "SELECT RAISE(ABORT, 'x') FROM t WHERE 0",
   "INSERT INTO log VALUES(RAISE(FAIL, 'y'))",
   "SELECT raise(abort 'x')",
   "CREATE TRIGGER a1 AFTER INSERT ON t BEGIN INSERT INTO log VALUES('a1 ' || NEW.id); SELECT RAISE(IGNORE) WHERE NEW.x = 7; INSERT INTO log VALUES('a1b ' || NEW.id); END",
   'INSERT INTO t(id, x) VALUES(30, 7), (31, 8), (32, 7)',
   'SELECT * FROM log ORDER BY rowid',
   'SELECT id FROM t WHERE id >= 30 ORDER BY id',
   'CREATE TRIGGER b1 BEFORE UPDATE ON t WHEN NEW.x > 100 BEGIN SELECT RAISE(IGNORE); END',
   'UPDATE t SET x = x * 10',
   'SELECT id, x FROM t ORDER BY id',
   "CREATE TRIGGER f1 BEFORE INSERT ON log WHEN NEW.m = 'boom' BEGIN SELECT RAISE(FAIL, 'fail ' || 'msg ' || 42); END",
   "INSERT INTO log VALUES('ok1'), ('boom'), ('ok2')",
   'SELECT * FROM log ORDER BY rowid',
   "CREATE TRIGGER f2 BEFORE INSERT ON log WHEN NEW.m = 'ab' BEGIN SELECT RAISE(ABORT, NULL); END",
   "INSERT INTO log VALUES('ok3'), ('ab')",
   "INSERT OR FAIL INTO log VALUES('ok4'), ('ab')",
   "INSERT OR IGNORE INTO log VALUES('ok5'), ('ab')",
   'SELECT count(*) FROM log',
   "CREATE TRIGGER f3 BEFORE INSERT ON log WHEN NEW.m = 'rb' BEGIN SELECT RAISE(ROLLBACK, 'rolled'); END",
   "INSERT INTO log VALUES('rb')",
   'BEGIN',
   "INSERT INTO log VALUES('in tx')",
   "INSERT INTO log VALUES('rb')",
   "SELECT count(*) FROM log WHERE m = 'in tx'",
   'ROLLBACK',
   "INSERT INTO c VALUES(1, 1, 'x'), (2, 2, 'y'), (3, 1, 'z')",
   "CREATE TRIGGER cd BEFORE DELETE ON c WHEN OLD.v = 'z' BEGIN SELECT RAISE(IGNORE); END",
   'PRAGMA foreign_keys=ON',
   'DELETE FROM t WHERE id = 1',
   'SELECT * FROM c ORDER BY id',
   "CREATE TRIGGER nested AFTER INSERT ON log WHEN NEW.m = 'n' BEGIN INSERT INTO log VALUES('boom2'), ('after'); INSERT INTO log VALUES('tail'); END",
   "CREATE TRIGGER ig BEFORE INSERT ON log WHEN NEW.m = 'boom2' BEGIN SELECT RAISE(IGNORE); END",
   "INSERT INTO log VALUES('n')",
   'SELECT m FROM log WHERE rowid > 3 ORDER BY rowid',
   'CREATE TRIGGER sfrom AFTER INSERT ON log BEGIN SELECT 1 FROM t; END',
   'CREATE TRIGGER sel2 AFTER DELETE ON log BEGIN SELECT OLD.m, upper(OLD.m) WHERE OLD.m IS NOT NULL; END',
   "DELETE FROM log WHERE m = 'tail'"]),
 ('trigsub',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  "CREATE TABLE log(m, n); CREATE TABLE lim(g TEXT PRIMARY KEY, mx INTEGER); INSERT INTO lim VALUES('a', 3), ('b', 2);",
  ["CREATE TRIGGER cap BEFORE INSERT ON t WHEN (SELECT count(*) FROM t WHERE g = NEW.g) >= (SELECT mx FROM lim WHERE g = NEW.g) BEGIN SELECT RAISE(ABORT, 'group ' || NEW.g || ' full'); END",
   "INSERT INTO t(id, g) VALUES(40, 'c')",
   "INSERT INTO t(id, g) VALUES(41, 'b')",
   "INSERT INTO t(id, g) VALUES(42, 'a')",
   "CREATE TRIGGER chk BEFORE UPDATE OF x ON t BEGIN SELECT RAISE(FAIL, 'x too big for ' || g) FROM lim WHERE lim.g = NEW.g AND NEW.x > lim.mx * 100; END",
   'UPDATE t SET x = 250 WHERE id IN (1, 3, 5)',
   'SELECT id, x FROM t ORDER BY id',
   "CREATE TRIGGER cp AFTER INSERT ON lim BEGIN INSERT INTO log SELECT s, x FROM t WHERE g = NEW.g ORDER BY id; INSERT INTO log(m) SELECT 'cnt ' || count(*) FROM t WHERE g = NEW.g; END",
   "INSERT INTO lim VALUES('c', 9)",
   'SELECT * FROM log ORDER BY rowid',
   'CREATE TRIGGER del AFTER DELETE ON t WHEN EXISTS (SELECT 1 FROM lim WHERE g = OLD.g) BEGIN DELETE FROM log WHERE n IN (SELECT x FROM t WHERE g = OLD.g) OR m = OLD.s; UPDATE lim SET mx = (SELECT '
   'count(*) FROM t WHERE g = OLD.g) WHERE g = OLD.g; END',
   'DELETE FROM t WHERE id = 5',
   'SELECT * FROM log ORDER BY rowid',
   'SELECT * FROM lim ORDER BY g',
   'CREATE TRIGGER bad AFTER INSERT ON log BEGIN SELECT nosuch FROM t; END',
   "INSERT INTO log VALUES('z', 1)",
   'DROP TRIGGER bad',
   'CREATE TRIGGER bad2 AFTER INSERT ON log BEGIN INSERT INTO lim SELECT m, n FROM missing; END',
   "INSERT INTO log VALUES('z', 1)",
   'DROP TRIGGER bad2',
   "CREATE TRIGGER win AFTER INSERT ON log WHEN NEW.m = 'w' BEGIN INSERT INTO log SELECT 'rank', rank() OVER (ORDER BY x DESC) FROM t WHERE id < 3; END",
   "INSERT INTO log VALUES('w', 0)",
   'SELECT * FROM log ORDER BY rowid',
   "CREATE TRIGGER cte AFTER INSERT ON log WHEN NEW.m = 'c' BEGIN INSERT INTO log SELECT 'cte', v FROM (WITH RECURSIVE r(v) AS (SELECT 1 UNION ALL SELECT v + 1 FROM r WHERE v < 3) SELECT v FROM r); "
   'END',
   "INSERT INTO log VALUES('c', 0)",
   "SELECT * FROM log WHERE m = 'cte' ORDER BY rowid",
   "CREATE TRIGGER star AFTER INSERT ON log WHEN NEW.m = 's' BEGIN INSERT INTO lim SELECT * FROM (SELECT 'zz', 5); END",
   "INSERT INTO log VALUES('s', 0)",
   'SELECT * FROM lim ORDER BY g',
   "CREATE TRIGGER star3 AFTER INSERT ON log WHEN NEW.m = 's3' BEGIN INSERT INTO lim SELECT * FROM (SELECT 'zz3', 5, 6); END",
   "INSERT INTO log VALUES('s3', 0)",
   "CREATE TRIGGER star4 AFTER INSERT ON log WHEN NEW.m = 's4' BEGIN INSERT INTO lim(g) SELECT * FROM (SELECT 'zz4', 5); END",
   "INSERT INTO log VALUES('s4', 0)",
   'CREATE TABLE gone(a)',
   'CREATE TRIGGER usesgone AFTER INSERT ON lim BEGIN INSERT INTO log SELECT a, 1 FROM gone; END',
   'DROP TABLE gone',
   "INSERT INTO lim VALUES('q', 1)",
   'PRAGMA integrity_check']),
 ('instead2',
  "create table t(id integer primary key,g,x); insert into t values(1,'a',10),(2,'b',20),(3,'b',30); create view v as select id,g,x,x*2 as dbl from t; create table log(m);",
  ['create trigger a instead of insert on t begin select 1; end',
   'create trigger a before insert on v begin select 1; end',
   'create trigger a after delete on v begin select 1; end',
   'create trigger a instead of update of x on v begin select 1; end',
   'drop trigger a',
   "insert into v values(9,'z',1,2)",
   "create trigger vi instead of insert on v begin insert into log values('ins '||new.id||' '||quote(new.g)||' '||quote(new.dbl)); end",
   'insert into v(id) values(9),(10)',
   'select changes(), total_changes(), last_insert_rowid()',
   'insert into v(id) select id+100 from t',
   "insert into v values(9,'z',1,2) returning *",
   "insert into v values(9,'z',1)",
   'insert into v(id,nope) values(9,1)',
   'insert into v(rowid) values(9)',
   "create trigger vu instead of update on v when new.x<>old.x begin update t set x=new.x where id=old.id; insert into log values('upd '||old.id||' '||old.dbl||'>'||new.dbl); end",
   "update v set x=x+1 where g='b'",
   'select changes(), total_changes(), last_insert_rowid()',
   'update v set dbl=0',
   'update v set nope=0',
   "update or ignore v set x=x+1 where g='b' returning id, x",
   'delete from v',
   "create trigger vd instead of delete on v begin insert into log values('del '||old.id); end",
   'delete from v where id>1 returning id',
   'select * from log',
   'select * from t',
   'select name from sqlite_master order by name',
   'drop view v',
   'select name from sqlite_master order by name',
   'create view v2 as select * from t',
   'create trigger vi2 instead of insert on v2 begin insert into t values(new.id,new.g,new.x); end',
   "insert into v2 values(50,'q',1)",
   'insert into v2 default values',
   "insert into v2 values(50,'q',1) on conflict do nothing",
   "replace into v2 values(51,'q',1)",
   "insert or replace into v2 values(1,'q',1)",
   "insert into v2 values(1,'q',1)",
   'select * from t',
   'create trigger rr instead of delete on v2 begin select raise(ignore) where old.id=1; delete from t where id=old.id; end',
   'delete from v2',
   'select * from t',
   "create trigger ra instead of update on v2 begin select raise(abort, 'nope'); end",
   'update v2 set x=5',
   'select * from t']),
 ('instead3',
  "create table t(id integer primary key autoincrement,g,x); create table c(p references t(id) on delete cascade); insert into t values(1,'a',10); insert into c values(1); create view v as select * "
  'from t; create view w as select g, count(*) n from t group by g;',
  ['pragma foreign_keys=on',
   'create trigger vi instead of insert on v begin insert into t(g,x) values(new.g, new.x); end',
   "insert into v(g,x) values('n',1),('m',2)",
   'select * from t',
   'select * from sqlite_sequence',
   'create trigger vd instead of delete on v begin delete from t where id=old.id; end',
   'delete from v where id=1',
   'select count(*) from c',
   'create trigger wd instead of delete on w begin delete from t where g=old.g; end',
   "delete from w where n=1 and g='n'",
   'select * from t',
   'begin',
   "insert into v(g,x) values('z',9)",
   'rollback',
   'select * from t',
   'create trigger nested instead of update on w begin update v set x=99 where g=old.g; end',
   'create trigger vu instead of update on v begin update t set x=new.x where id=old.id; end',
   'update w set n=0',
   'select * from t',
   'create table s(a)',
   "create trigger st after insert on s begin insert into v(g,x) values('s', new.a); insert into v(g,x) select 'sel', new.a+1; end",
   'create table q(a)',
   'create trigger qt after delete on q begin delete from v where x = old.a; end',
   'insert into q values(99)',
   'delete from q',
   'insert into s values(5)',
   'select * from t',
   'select * from sqlite_sequence',
   'insert into s values(6) returning a',
   'create trigger bad instead of insert on v begin insert into v(g) values(new.g); end',
   "insert into v(g) values('rec')",
   'select count(*) from t']),
 ('instead4',
  "create table t(id integer primary key,g,x); insert into t values(1,'a',10); create view v as select * from t; create trigger vi instead of insert on v begin insert into t(g,x) values(new.g, "
  'new.x); end;',
  ['alter table t rename to t2',
   'select name, tbl_name, sql from sqlite_master order by name',
   "insert into v(g,x) values('n',1)",
   'alter table t2 rename column x to y',
   'select name, tbl_name, sql from sqlite_master order by name',
   'alter table t2 add column z',
   "insert into v values(7,'n',1,2)",
   'drop table t2',
   "insert into v(g,x) values('n',1)",
   'select name, tbl_name from sqlite_master order by name']),
 ('drop_a',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN a',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_b',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN b',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_c',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN c',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_d',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN d',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_e',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN e',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_f',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN f',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_h',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN h',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_zz',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN zz',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_C',
  "CREATE TABLE t(a integer primary key, b text  default 'x' , c /*hi*/ int check(c>0), d unique, e references p(id), f, h, constraint k check(h<>9));\n"
  'CREATE INDEX i on t(f); CREATE VIEW v as select h from t; CREATE TRIGGER tr after insert on t begin select new.b; end;\n'
  "INSERT INTO t VALUES(1,'p',1,1,1,1,1),(2,'q',2,2,2,2,2),(3,NULL,3,3,3,3,3);\n"
  'INSERT INTO t(c,d,f,h) SELECT 5, 100+value, value, value+1000 FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value<300) SELECT value FROM n);\n',
  ['ALTER TABLE t DROP COLUMN "C"',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t ORDER BY a',
   'INSERT INTO t(d) VALUES(9999)',
   'SELECT * FROM t WHERE d=9999',
   'PRAGMA table_info(t)']),
 ('drop_misc',
  'CREATE TABLE t(a,b,c); CREATE TABLE u(b); CREATE TRIGGER tu after insert on u begin select new.b; end; create view vu as select b from u; INSERT INTO t VALUES(1,2,3),(4,5,6);',
  ['ALTER TABLE t DROP b',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'SELECT * FROM t',
   'ALTER TABLE t ADD COLUMN z DEFAULT 7',
   'ALTER TABLE t DROP COLUMN a',
   'SELECT * FROM t',
   'SELECT sql FROM sqlite_schema ORDER BY name',
   'ALTER TABLE t DROP COLUMN z',
   'ALTER TABLE t DROP COLUMN c',
   'ALTER TABLE vu DROP COLUMN b',
   'ALTER TABLE nope DROP COLUMN b',
   'ALTER TABLE u DROP COLUMN b']),
 ('dropx',
  'create table t(a,b,c); create index ix on t(a) where b>0; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create index ix on t(a+b); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c, foreign key(b) references t(a)); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a primary key,b,c); create table ch(x references t(b)); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create trigger q after update of b on t begin select 1; end; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create trigger q after update on t begin select old.c; end; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create trigger q after update on t begin update t set c=1 where b=2; end; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create view v as select * from t; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create view v as select b from t; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create view v as select x.b from t, (select 1 as b) x; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create view v as select q.b from t as q; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a int,b int,c int) strict; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,  b  ,c, unique(a)); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,  b  ,c, unique(c,b)); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,  b  ,c, primary key(b,a)); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table "t x"(a,  "b"  ,c); insert into "t x" values(1,2,3)',
  ['ALTER TABLE "t x" DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM "t x"', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create index i on t(b); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create index i on t(a,b); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create view v as select a from t where b; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create trigger q after insert on t when new.b begin select 1; end; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create table u(b); create trigger q after insert on u begin insert into t(b) values(1); end; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create table u(b); create trigger q after insert on u begin select b from t; end; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c); create table u(b); create trigger q after insert on u begin select new.b; end; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b collate nocase,c); create table p(b primary key); create table r(x references p(b)); insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c, primary key(c)) without rowid; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('dropx',
  'create table t(a,b,c, primary key(a)) without rowid; insert into t values(1,2,3)',
  ['ALTER TABLE t DROP COLUMN b', 'SELECT sql FROM sqlite_schema ORDER BY name', 'SELECT * FROM t', 'PRAGMA integrity_check']),
 ('setrow',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n"
  'CREATE TABLE kv(k TEXT PRIMARY KEY, v, n);',
  ['UPDATE t SET (x, y) = (1, 2) WHERE id=3',
   'SELECT * FROM t ORDER BY id',
   "UPDATE t SET (x) = (x+1), (s, g) = (upper(s), g || '!') WHERE id < 3",
   'SELECT * FROM t ORDER BY id',
   'UPDATE t SET (x, y) = (1, 2, 3)',
   'UPDATE t SET (x, y) = (1)',
   'UPDATE t SET (x, nope) = (1, 2)',
   "INSERT INTO kv VALUES('a', 1, 0)",
   "INSERT INTO kv VALUES('a', 5, 0) ON CONFLICT(k) DO UPDATE SET (v, n) = (excluded.v, n + 1)",
   'SELECT * FROM kv',
   'CREATE TRIGGER tg AFTER UPDATE ON kv BEGIN UPDATE t SET (x, y) = (new.v, new.n) WHERE id = 1; END',
   'UPDATE kv SET v = 42',
   'SELECT * FROM t WHERE id = 1']),
 ('prepcounters',
  '\n'
  'CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, x INTEGER, y REAL, s TEXT);\n'
  "INSERT INTO t VALUES(1,'a',10,1.5,'Foo'),(2,'a',20,2.5,'bar'),(3,'b',30,NULL,'BAZ'),\n"
  " (4,'b',30,4.0,'qux '),(5,'c',NULL,5.5,'foo'),(6,'a',5,0.5,NULL);\n",
  ['UPDATE t SET x = x WHERE id < 3',
   'UPDATE t SET nope = 1',
   'UPDATE t SET x = x WHERE id < 3',
   'UPDATE nope SET x = 1',
   'UPDATE t SET x = x WHERE id < 3',
   'DELETE FROM nope',
   'UPDATE t SET x = x WHERE id < 3',
   'INSERT INTO nope VALUES(1)',
   'UPDATE t SET x = x WHERE id < 3',
   'INSERT INTO t(nope) VALUES(1)',
   'UPDATE t SET x = x WHERE id < 3',
   'UPDATE t SET x = nope',
   'UPDATE t SET x = x WHERE id < 3',
   'DELETE FROM t WHERE nope',
   'UPDATE t SET x = x WHERE id < 3',
   'INSERT INTO t VALUES(1)',
   'UPDATE t SET x = x WHERE id < 3',
   "INSERT INTO t VALUES(1,'a',1,1,'s')",
   'SELECT 1']),
 ('prepempty',
  'CREATE TABLE t(id INTEGER PRIMARY KEY, x); CREATE TABLE e(a,b); INSERT INTO t VALUES(1,1);',
  ['UPDATE t SET x = x',
   'UPDATE e SET a = nope',
   'UPDATE e SET a = 1 WHERE nope',
   'DELETE FROM e WHERE e.nope',
   'DELETE FROM e AS q WHERE q.a AND rowid AND true',
   'UPDATE t SET x = x',
   'INSERT INTO e SELECT 1 FROM t WHERE 0',
   'INSERT INTO e(a) SELECT 1,2 FROM t WHERE 0',
   'INSERT INTO e VALUES(1)',
   'INSERT INTO e(a,b) VALUES(1)',
   'INSERT INTO e SELECT * FROM t',
   'DELETE FROM e WHERE a = (SELECT nope FROM t)',
   'SELECT count(*) FROM e']),
 ('json1',
  "CREATE TABLE docs(id INTEGER PRIMARY KEY, body TEXT); INSERT INTO docs VALUES(1,'{\"a\":[10,20,{\"b\":\"hi\"}],\"k\":true}'),(2,'{\"a\":[30],\"k\":false}');",
  ["SELECT json(' { \"x\" : 1 , \"y\" : [ 2 , 3 ] } ')",
   "SELECT json_valid('{\"a\":1}'), json_valid('{bad'), json_valid(NULL)",
   "SELECT json_type('{\"a\":1,\"b\":true,\"c\":null,\"d\":[1],\"e\":\"hi\",\"f\":1.5}', '$.a'), json_type('{\"a\":1,\"b\":true}', '$.b'), json_type('{\"c\":null}', '$.c')",
   "SELECT json_extract('{\"a\":[10,20,{\"b\":\"hi\"}]}', '$.a[2].b'), json_extract('{\"a\":1,\"b\":2}', '$.a', '$.b')",
   "SELECT '{\"a\":1,\"b\":\"ok\"}' -> '$.a', '{\"a\":1,\"b\":\"ok\"}' ->> '$.b', '[10,20,30]' ->> 1, '[10,20,30]' ->> -1",
   "SELECT json_array(1, 'two', NULL, json('[3,4]')), json_object('x', 1, 'y', json('{\"z\":2}'))",
   "SELECT json_array_length('[1,2,3]'), json_array_length('{\"a\":[4,5]}', '$.a'), json_quote('hi\"there')",
   "SELECT json_set('{\"a\":1}', '$.a', 2, '$.b', 3), json_insert('{\"a\":1}', '$.a', 2, '$.b', 3), json_replace('{\"a\":1}', '$.a', 2, '$.b', 3)",
   "SELECT json_remove('[10,20,30]', '$[1]'), json_patch('{\"a\":1,\"b\":2}', '{\"b\":null,\"c\":3}')",
   "SELECT json_extract('[[1,2],[3,4]]', '$[#-1][0]'), json_extract('[10,20]', '$[0]'), json_set('[10,20]', '$[#]', 30)",
   "SELECT key, value, type, atom, fullkey, path FROM json_each('{\"a\":1,\"b\":\"two\"}') ORDER BY key",
   "SELECT key, value, type, fullkey, path FROM json_tree('{\"a\":[1,2]}') ORDER BY fullkey",
   "SELECT d.id, j.key, j.value FROM docs d, json_each(d.body, '$.a') j ORDER BY d.id, j.key",
   "SELECT json_group_array(id ORDER BY id DESC), json_group_object('k' || id, body ->> '$.k' ORDER BY id ASC) FROM docs"]),
 ('rowval',
  'CREATE TABLE pairs(a INT, b INT); INSERT INTO pairs VALUES(1,1),(1,2),(2,1),(2,3),(1,NULL);',
  ['SELECT (1, 2) = (1, 2), (1, 2) != (1, 3), (1, 2) < (1, 3), (1, 2) <= (1, 2), (2, 0) > (1, 9)',
   'SELECT (1, NULL) = (1, 2), (1, NULL) = (2, 2), (1, NULL) IS (1, NULL), (1, NULL) IS NOT (1, 2)',
   'SELECT (1, 2) IN ((1, 1), (1, 2)), (1, 3) NOT IN ((1, 1), (1, 2))',
   'SELECT a, b FROM pairs WHERE (a, b) > (1, 1) ORDER BY a, b',
   'SELECT a, b FROM pairs WHERE (a, b) IN (SELECT 1, 2 UNION ALL SELECT 2, 1) ORDER BY a, b']),
 ('alter_ctas',
  "CREATE TABLE t(id INTEGER PRIMARY KEY, x INT, s TEXT); CREATE INDEX idx_x ON t(x); INSERT INTO t VALUES(1, 10, 'a'),(2, 20, 'b');",
  ['CREATE TABLE cp AS SELECT id, x * 2 AS x2, s FROM t',
   'SELECT id, x2, s FROM cp ORDER BY id',
   'ALTER TABLE t RENAME COLUMN x TO z',
   'SELECT id, z, s FROM t WHERE z >= 10 ORDER BY id',
   'ALTER TABLE t RENAME COLUMN missing TO y',
   'ALTER TABLE t RENAME COLUMN z TO s']),
 ('update_from_rowset',
  "CREATE TABLE t(id INTEGER PRIMARY KEY, x INT, s TEXT); INSERT INTO t VALUES(1, 2, 'a'),(2, 5, 'b'),(3, 9, 'c'); CREATE TABLE src(id INT, dx INT, ns TEXT); INSERT INTO src VALUES(1, 10, 'A'),(2, 20, 'B');",
  ["UPDATE t SET x = t.x + s.dx, s = s.ns FROM src AS s WHERE t.id = s.id",
   "SELECT id, x, s FROM t ORDER BY id",
   "UPDATE t SET x = u.n FROM (SELECT 3 AS id, 99 AS n) AS u WHERE t.id = u.id",
   "UPDATE t SET (x, s) = (SELECT 77, 'Z') WHERE id = 1",
   "UPDATE t SET (x, s) = (SELECT 1, 'nope' WHERE 0) WHERE id = 2",
   "SELECT id, x, s FROM t ORDER BY id"]),
 ('generated_cols',
  "CREATE TABLE rect(w INT, h INT, area INT GENERATED ALWAYS AS (w * h) STORED, perim INT GENERATED ALWAYS AS (2 * (w + h)) VIRTUAL, tag TEXT AS (CAST(area AS TEXT) || ':' || CAST(perim AS TEXT)) VIRTUAL);",
  ["INSERT INTO rect VALUES(3, 4), (5, 6)",
   "SELECT w, h, area, perim, tag FROM rect ORDER BY w",
   "INSERT INTO rect(w, h, area) VALUES(1, 2, 3)",
   "UPDATE rect SET area = 99 WHERE w = 3",
   "UPDATE rect SET w = 10 WHERE h = 4",
   "SELECT w, h, area, perim, tag FROM rect ORDER BY w",
   "PRAGMA table_info(rect)",
   "PRAGMA table_xinfo(rect)"]),
 ('attach_temp',
  "CREATE TABLE m(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO m VALUES(1, 'main1'),(2, 'main2');",
  ["CREATE TEMP TABLE tmp(id INT, tv TEXT)",
   "INSERT INTO tmp VALUES(1, 'tmp1'), (2, 'tmp2')",
   "ATTACH ':memory:' AS aux",
   "CREATE TABLE aux.a(id INT, av TEXT)",
   "INSERT INTO aux.a SELECT id, v || '_aux' FROM main.m",
   "SELECT m.v, tmp.tv, a.av FROM main.m JOIN temp.tmp ON m.id = tmp.id JOIN aux.a ON m.id = a.id ORDER BY m.id",
   "CREATE TABLE aux.cp AS SELECT id, tv FROM temp.tmp",
   "SELECT id, tv FROM aux.cp ORDER BY id",
   "SELECT seq, name FROM (SELECT 0 AS seq, 'ok' AS name) LIMIT 1",
   "DETACH aux",
   "SELECT * FROM aux.a"]),
 ('ordered_agg',
  "CREATE TABLE t(id INTEGER PRIMARY KEY, g TEXT, s TEXT); INSERT INTO t VALUES(1,'a','z'),(2,'a','m'),(3,'a','a'),(4,'b','y'),(5,'b','x');",
  ["SELECT g, group_concat(s, ',' ORDER BY s ASC), group_concat(s, '-' ORDER BY s DESC) FROM t GROUP BY g ORDER BY g",
   "SELECT group_concat(s, '|' ORDER BY id DESC) FROM t"])]

FEATURE_UNSUPPORTED = [
    "CREATE VIRTUAL TABLE vt USING fts5(body)",
    "ANALYZE",
    "REINDEX",
]


def feature_cell(v):
    if v is None:
        return "n:"
    if isinstance(v, int):
        return f"i:{v}"
    if isinstance(v, float):
        return ("r", v)
    if isinstance(v, str):
        return "s:" + v.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t")
    return "b:" + bytes(v).hex()


def feature_cell_eq(a, b):
    if isinstance(b, tuple):
        if not a.startswith("r:"):
            return False
        try:
            x = float(a[2:].replace("Inf", "inf"))
        except ValueError:
            return False
        return x == b[1] or (x != x and b[1] != b[1]) or abs(x - b[1]) <= 1e-12 * max(1, abs(b[1]))
    if a.startswith("b:") and b.startswith("b:"):
        return a.lower() == b.lower()
    return a == b


def feature_same(actual, expected, ordered):
    if actual.startswith("E ") or expected[0] == "E":
        return actual.startswith("E ") and expected[0] == "E" and int(actual.split(" ", 2)[1]) == expected[1]
    if not actual.startswith("R "):
        return False
    body = actual[2:]
    rows = [] if body == "" else [r.split("\t") for r in body.split("\x1e")]
    want = expected[1]
    if len(rows) != len(want):
        return False
    if not ordered:
        key = lambda r: [str(c) for c in r]
        rows, want = sorted(rows, key=key), sorted(want, key=key)
    return all(len(a) == len(b) and all(feature_cell_eq(x, y) for x, y in zip(a, b)) for a, b in zip(rows, want))


def run_feature_case(worker, td, index, setup, stmts):
    reference = Path(td) / f"feature-{index}.oracle.db"
    path = Path(td) / f"feature-{index}.db"
    with closing(sqlite3.connect(reference)) as db:
        db.executescript(setup)
    shutil.copyfile(reference, path)
    proc = subprocess.Popen([worker, str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(sql):
        proc.stdin.write(sql.replace("\n", "\x1f") + "\n")
        proc.stdin.flush()
        if not select.select([proc.stdout], [], [], 20)[0]:
            raise AssertionError(f"worker timed out on {sql!r}")
        return proc.stdout.readline().rstrip("\n")

    try:
        first = proc.stdout.readline().rstrip("\n")
        assert first == "ready", first
        with closing(sqlite3.connect(reference, isolation_level=None)) as stock:
            for item in stmts:
                sql, ordered = (item, True) if isinstance(item, str) else item
                try:
                    expected = ("R", [[feature_cell(v) for v in row] for row in stock.execute(sql).fetchall()])
                except sqlite3.Error as error:
                    expected = ("E", (error.sqlite_errorcode or 1) & 255)
                actual = ask(sql)
                assert feature_same(actual, expected, ordered), (sql, actual[:300], str(expected)[:300])
                counters = "|".join(map(str, stock.execute("SELECT changes(), total_changes(), last_insert_rowid()").fetchone()))
                assert ask("counters") == counters, (sql, counters)
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]


def test_feature_corpus(sweat_bin, td):
    print("\n=== 2x. SQL Feature Corpus (std.sqlite vs stock SQLite) ===")
    worker, err = compile_sweat(sweat_bin, td, "feature_worker", FEATURE_WORKER_SWT)
    check(worker is not None, "feature corpus worker compiles (0 PT_INTERP)", err)
    if not worker:
        return
    groups = {}
    for index, (name, setup, stmts) in enumerate(FEATURE_CORPUS):
        try:
            run_feature_case(worker, td, index, setup, stmts)
        except AssertionError:
            groups.setdefault(name, []).append(traceback.format_exc())
        else:
            groups.setdefault(name, [])
    for name, failures in groups.items():
        check(not failures, f"feature corpus: {name}", "\n".join(failures)[-3000:])
    unsupported = [
        ("CREATE TABLE t(id INTEGER PRIMARY KEY, x, s TEXT); INSERT INTO t VALUES(1, 2, 'a');", sql)
        for sql in FEATURE_UNSUPPORTED
    ]
    rejected = []
    for index, (setup, sql) in enumerate(unsupported):
        path = Path(td) / f"unsupported-{index}.db"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(setup)
        proc = subprocess.Popen([worker, str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            out, _ = proc.communicate(sql + "\nSELECT * FROM t\n", timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
        lines = out.splitlines()
        if len(lines) != 3 or not lines[1].startswith("E 1 ") or lines[2] != "R i:1\ti:2\ts:a":
            rejected.append((sql, lines))
    check(not rejected, "unsupported SQL fails with SQLITE_ERROR and leaves data unchanged", str(rejected))


def test_pager_io_errors(sweat_bin, td):
    strace = shutil.which("strace")
    if not strace:
        print("  [SKIP] pager I/O error checks require strace")
        return
    binary, error = compile_sweat(sweat_bin, td, "pager_io", r'''module pager_io
use std.sqlite (Db, DbError, params0)
use std.env (args)
use std.io (println)
fn work(path: String, action: String, backup: String) io fails DbError -> Unit {
  let db = Db.open(path)?
  if action == "explicit" {
    db.begin()?
    db.exec("UPDATE t SET name='fresh' WHERE n=1")?
    db.commit()?
  } else if action == "auto" {
    db.exec("UPDATE t SET name='fresh' WHERE n=1")?
  } else if action == "backup" {
    db.backup_to(backup)?
  } else {
    let rows = db.query("SELECT name FROM t WHERE n=1", params0())?
    println(rows[0usize].text(0))
  }
  db.close()
}
fn main() io {
  let argv = args()
  match work(argv[1usize], argv[2usize], argv[3usize]) {
    .ok(_) {}
    .err(e) { println("DBERR " + String.from_int(e.code)); std.rt.exit(1i32) }
  }
}''')
    check(binary is not None, "pager I/O test program compiles", error)
    if not binary:
        return
    directory = Path(td)
    seed = directory / "pager-source.db"
    path = directory / "pager-test.db"
    journal = Path(str(path) + "-journal")
    backup = directory / "pager-copy.db"
    trace = directory / "pager-io.trace"
    with closing(sqlite3.connect(seed)) as db:
        db.executescript("CREATE TABLE t(n INTEGER PRIMARY KEY, name TEXT); INSERT INTO t VALUES(1,'seed');")
    original = seed.read_bytes()

    def invoke(action, *, fault=None, record=False):
        prefix = []
        if fault or record:
            prefix = [strace, "-qq", "-y", "-o", str(trace), "-e", "trace=fsync,pwrite64,unlinkat,ftruncate,pread64"]
            if fault:
                call, when = fault
                prefix += ["-e", f"inject={call}:error=EIO:when={when}"]
        return run_cmd([*prefix, binary, path, action, backup], timeout=20)

    def check_file(expected):
        result = invoke("read")
        with closing(sqlite3.connect(path)) as db:
            state = db.execute("SELECT name FROM t WHERE n=1").fetchone()
            integrity = db.execute("PRAGMA integrity_check").fetchone()
        return (result.returncode == 0 and result.stdout.strip() == expected and state == (expected,)
                and integrity == ("ok",) and not journal.exists())

    # Simulate failure to rewind a statement's journal. The handle must close
    # and reopening must recover only the data committed before the transaction.
    path.write_bytes(original)
    commands = "BEGIN\nUPDATE t SET n=2 WHERE n=1\nINSERT INTO t VALUES(3,'ok'),(2,'dup')\nSELECT * FROM t\n"
    worker, worker_error = compile_sweat(sweat_bin, td, "statement_io", LOCK_WORKER_SWT)
    check(worker is not None, "statement journal I/O worker compiles", worker_error)
    if worker:
        result = run_cmd([strace, "-qq", "-o", str(trace), "-e", "trace=ftruncate",
                          "-e", "inject=ftruncate:error=EIO:when=1", worker, path], input=commands, timeout=20)
        trace_text = trace.read_text()
        preserved = journal.exists()
        check(result.returncode == 0 and result.stdout.splitlines() == ["ready", "ok", "ok", "error 10", "error 21"]
              and "INJECTED" in trace_text and preserved and check_file("seed"),
              "failed statement journal truncation closes the handle and recovers the last commit",
              (result.stdout, trace_text, preserved))
        try:
            check_wal_io_errors(strace, worker, directory)
        except AssertionError:
            check(False, "WAL mode changes and checkpoints recover from I/O errors", traceback.format_exc())
        else:
            check(True, "WAL mode changes and checkpoints recover from I/O errors")
        try:
            check_wal_reset_crash(strace, worker, directory)
        except AssertionError:
            check(False, "WAL peer commits survive a crash during reset", traceback.format_exc())
        else:
            check(True, "WAL peer commits survive a crash during reset")

    baseline = invoke("explicit", record=True)
    calls = trace.read_text().splitlines()
    pages = [line for line in calls if line.startswith("pwrite64(")]
    writes = [n for n, line in enumerate(pages, 1) if f"<{path}>" in line]
    check(baseline.returncode == 0 and len(writes) >= 2 and check_file("fresh"),
          "normal commit updates multiple pages and opens with Python SQLite", baseline.stderr)
    if len(writes) < 2:
        return
    for action in ("explicit", "auto"):
        for call, when, expected in [("fsync", 1, "seed"), ("fsync", 2, "seed"),
                                     ("pwrite64", writes[-1], "seed"), ("fsync", 3, "seed"),
                                     ("unlinkat", 1, "seed"), ("fsync", 4, "fresh")]:
            path.write_bytes(original)
            result = invoke(action, fault=(call, when))
            recovery_available = journal.exists() == (expected == "seed")
            check(result.returncode == 1 and "DBERR 10" in result.stdout and recovery_available
                  and check_file(expected), f"{action} commit reports {call} error {when}, reopen yields {expected}",
                  result.stderr + result.stdout)
    for call in ("ftruncate", "fsync"):
        path.write_bytes(original)
        invoke("explicit", fault=("fsync", 3))
        result = invoke("read", fault=(call, 1))
        check(result.returncode == 1 and "DBERR 10" in result.stdout and journal.exists() and check_file("seed"),
              f"recovery retains the journal across a {call} failure", result.stderr + result.stdout)
    backup.write_bytes(b"previous backup")
    result = invoke("backup", fault=("fsync", 1))
    check(result.returncode == 1 and "DBERR 10" in result.stdout and backup.read_bytes() == b"previous backup"
          and not list(directory.glob("pager-copy.db.sweat_bak.*")), "backup sync failure preserves previous destination")
    copied = invoke("backup")
    with closing(sqlite3.connect(backup)) as db:
        state = db.execute("SELECT name FROM t").fetchone()
    check(copied.returncode == 0 and state == ("seed",) and (backup.stat().st_mode & 0o077) == 0,
          "backup publishes a private SQLite file readable by Python")

    # Interrupt each durability boundary of an in-place backup. Open the
    # failed destination first with each implementation on separate runs.
    backup.unlink()
    with closing(sqlite3.connect(backup)) as db:
        db.executescript("PRAGMA page_size=65536; CREATE TABLE t(n INTEGER PRIMARY KEY, name TEXT);"
                         "INSERT INTO t VALUES(1,'previous');")
    old_image = backup.read_bytes()
    old_inode = backup.stat().st_ino
    baseline = invoke("backup", record=True)
    calls = [line for line in trace.read_text().splitlines() if line.startswith("pwrite64(")]
    db_writes = [n for n, line in enumerate(calls, 1) if f"<{backup}>" in line]
    check(baseline.returncode == 0 and len(db_writes) >= 2, "in-place backup traces destination page writes")
    if len(db_writes) < 2:
        return
    for reader in ("stock", "sweat"):
        for call, when, value in (("fsync", 1, "previous"), ("fsync", 2, "previous"),
                                  ("pwrite64", db_writes[-1], "previous"), ("ftruncate", 1, "previous"),
                                  ("fsync", 3, "previous"), ("unlinkat", 1, "previous"), ("fsync", 4, "seed")):
            backup.write_bytes(old_image)
            result = invoke("backup", fault=(call, when))
            injected = "INJECTED" in trace.read_text()
            if reader == "sweat":
                first = run_cmd([binary, backup, "read", backup], timeout=20)
                sweat_ok = first.returncode == 0 and first.stdout.strip() == value
            else:
                sweat_ok = True
            with closing(sqlite3.connect(backup)) as stock:
                row = stock.execute("SELECT name FROM t").fetchone()
                integrity = stock.execute("PRAGMA integrity_check").fetchone()
                size = stock.execute("PRAGMA page_size").fetchone()
            check(result.returncode == 1 and "DBERR 10" in result.stdout and injected and sweat_ok
                  and row == (value,) and integrity == ("ok",) and backup.stat().st_ino == old_inode
                  and size == ((65536 if value == "previous" else 4096),),
                  f"{reader} recovers in-place backup after {call} error {when}", (result.stdout, row, integrity, size))
    backup.write_bytes(b"")
    result = invoke("backup", fault=("fsync", 3))
    with closing(sqlite3.connect(backup)) as stock:
        schema = stock.execute("SELECT name FROM sqlite_schema").fetchall()
    check(result.returncode == 1 and schema == [] and backup.stat().st_size == 0,
          "stock SQLite recovers an interrupted backup into an empty file")


def test_section3_crash_safety(sweat_bin, td):
    test_pager_io_errors(sweat_bin, td)
    print("\n=== 3. Crash Safety (SIGKILL Mid-Transaction + Hot-Journal Rollback) ===")
    worker_bin, err = compile_sweat(sweat_bin, td, "crash_worker", CRASH_WORKER_SWT)
    check(worker_bin is not None, "crash_worker compiles (0 PT_INTERP)", err)
    if not worker_bin:
        return

    db_path = os.path.join(td, "crash.db")
    r_init = run_cmd([worker_bin, "init", db_path], timeout=30)
    check(r_init.returncode == 0 and "INIT_OK" in r_init.stdout, "crash DB initialized", r_init.stdout + r_init.stderr)
    if r_init.returncode != 0:
        return

    def read_py_state():
        con = sqlite3.connect(db_path)
        ic = con.execute("PRAGMA integrity_check").fetchall()
        row = con.execute("SELECT COUNT(*), SUM(val), MIN(batch), MAX(batch) FROM ledger").fetchone()
        con.close()
        return ic == [("ok",)], row

    def read_sw_state():
        r = run_cmd([worker_bin, "verify", db_path], timeout=30)
        if r.returncode != 0:
            return False, None, r.stdout + r.stderr
        for line in r.stdout.splitlines():
            if line.startswith("VER|"):
                parts = line.split("|")
                return parts[1].lower() == "ok", (int(parts[2]), int(parts[3]), int(parts[4]), int(parts[5])), ""
        return False, None, r.stdout

    ok_py0, base_state = read_py_state()
    check(ok_py0 and base_state == (400, 400 * 401 // 2, 0, 0), "baseline state valid before crash tests", f"{base_state}")

    # 3a: Deterministic SIGKILL after READY_FOR_KILL marker (3 trials)
    marker_ok = True
    marker_detail = ""
    for trial in range(1, 4):
        p = subprocess.Popen([worker_bin, "tx_marker", db_path, str(trial)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        got_ready = False
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            line = p.stdout.readline()
            if not line:
                break
            if "READY_FOR_KILL" in line:
                got_ready = True
                break
        p.kill()
        p.wait(timeout=10)
        if not got_ready:
            marker_ok = False
            marker_detail = f"trial {trial}: never saw READY_FOR_KILL (stderr={p.stderr.read()!r})"
            break
        sw_ic, sw_st, sw_err = read_sw_state()
        py_ic, py_st = read_py_state()
        if not (sw_ic and py_ic and sw_st == base_state and py_st == base_state):
            marker_ok = False
            marker_detail = f"trial {trial}: sw=({sw_ic},{sw_st},{sw_err}) py=({py_ic},{py_st}) expected={base_state}"
            break
    check(marker_ok, "3a: Deterministic SIGKILL mid-tx -> hot-journal rollback restores exact pre-tx state (3 trials)", marker_detail)

    # 3b: Randomized-timing SIGKILL across 8 runs (pre-commit OR post-commit, NEVER partial)
    rng = random.Random(20261209)
    race_ok = True
    race_detail = ""
    cur_state = base_state
    pre_commits = 0
    post_commits = 0
    for trial in range(10, 18):
        p = subprocess.Popen([worker_bin, "tx_race", db_path, str(trial)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        delay = rng.uniform(0.0005, 0.035)
        time.sleep(delay)
        if p.poll() is None:
            p.kill()
        p.wait(timeout=10)

        # Compute exact expected post-tx state if this batch committed:
        # 400 original rows updated to val = id + trial*1000, batch = trial
        # 800 new rows inserted with val = 1..800, batch = trial
        # (Wait: any previously committed batch's 800 rows stay with their old batch & val!)
        prev_cnt, prev_sum, prev_minb, prev_maxb = cur_state
        # Previous sum of the 400 base rows had batch = prev_maxb
        old_base_sum = (400 * 401 // 2) + 400 * (prev_maxb * 1000)
        new_base_sum = (400 * 401 // 2) + 400 * (trial * 1000)
        post_cnt = prev_cnt + 800
        post_sum = prev_sum - old_base_sum + new_base_sum + (800 * 801 // 2)
        post_maxb = trial
        # min(batch) is trial if prev_cnt == 400, else the earliest committed extra rows' batch
        sw_ic, sw_st, sw_err = read_sw_state()
        py_ic, py_st = read_py_state()
        if not (sw_ic and py_ic and sw_st == py_st):
            race_ok = False
            race_detail = f"race trial {trial}: integrity/agreement failed sw=({sw_ic},{sw_st},{sw_err}) py=({py_ic},{py_st})"
            break
        if sw_st == cur_state:
            pre_commits += 1
        elif sw_st[0] == post_cnt and sw_st[1] == post_sum and sw_st[3] == post_maxb:
            post_commits += 1
            cur_state = sw_st
        else:
            race_ok = False
            race_detail = (
                f"race trial {trial}: PARTIAL OR CORRUPT STATE! got={sw_st}, "
                f"pre={cur_state}, exp_post_cnt={post_cnt}, exp_post_sum={post_sum}, exp_post_maxb={post_maxb}"
            )
            break
    check(
        race_ok,
        f"3b: Randomized SIGKILL (8 runs: {pre_commits} rolled-back, {post_commits} committed, 0 partial)",
        race_detail,
    )


# =============================================================================
# Section 4: Concurrency (two Sweat processes writing concurrently)
# =============================================================================

CONC_WORKER_SWT = r'''module main
use std.io (println)
use std.env (args)
use std.rt (exit)
use std.sqlite (Db, Value, DbError, params0)

fn run_worker(path: String, wid: Int, n_tx: Int) io fails DbError -> Unit {
  let db = Db.open(path)?
  db.set_busy_timeout(20000)
  var i = 0
  while i < n_tx {
    let seq0 = i * 2
    let seq1 = i * 2 + 1
    db.transaction(fn(tx: Db) io fails DbError -> Unit {
      let st = tx.prepare("INSERT INTO events(wid, seq, msg) VALUES (?, ?, ?)")?
      st.bind_int(1, wid)
      st.bind_int(2, seq0)
      st.bind_text(3, "w" + String.from_int(wid) + "_" + String.from_int(seq0))
      st.step()?
      st.reset()
      st.bind_int(1, wid)
      st.bind_int(2, seq1)
      st.bind_text(3, "w" + String.from_int(wid) + "_" + String.from_int(seq1))
      st.step()?
    })?
    i += 1
  }
  db.close()
  println("WORKER_OK_" + String.from_int(wid))
}

fn main() io -> Unit {
  let av = args()
  if av.len() < 4usize {
    exit(2i32)
  }
  let path = av[1usize]
  let wid = av[2usize].parse_int().unwrap_or(0)
  let n_tx = av[3usize].parse_int().unwrap_or(0)
  match run_worker(path, wid, n_tx) {
    .ok(_) {}
    .err(e) {
      println("CONC_ERR:" + String.from_int(e.code) + ":" + e.message)
      exit(1i32)
    }
  }
}
'''


LOCK_WORKER_SWT = r'''module lock_worker
use std.sqlite (Db, DbError, params0)
use std.io (println, read_line)
use std.env (args)
use std.time (sleep_ms)

fn command(db: Db, sql: String, path: String) io fails DbError -> String {
  if sql.starts_with("plan ") { return db.plan(sql.slice(5usize, sql.len()))? }
  if sql == "visits" { return String.from_int(db.stat_rows_visited()) }
  if sql.starts_with("headers ") {
    let stmt = db.prepare(sql.slice(8usize, sql.len()))?
    stmt.step()?
    var names: List[String] = List.empty()
    var i = 0
    while i < stmt.column_count() { (inout names).push(stmt.column_name(i)); i += 1 }
    return names.join("|")
  }
  if sql.starts_with("matrix ") {
    let rows = db.query(sql.slice(7usize, sql.len()), params0())?
    var values: List[String] = List.empty()
    for row in rows {
      var fields: List[String] = List.empty()
      var i = 0
      while i < row.len() {
        if row.is_null(i) { (inout fields).push("NULL") } else { (inout fields).push(row.text(i)) }
        i += 1
      }
      (inout values).push(fields.join(","))
    }
    return values.join("|")
  }
  if sql.starts_with("rows ") {
    let rows = db.query(sql.slice(5usize, sql.len()), params0())?
    var values: List[String] = List.empty()
    for row in rows { (inout values).push(row.text(0)) }
    return values.join("|")
  }
  if sql.starts_with("step ") {
    let st = db.prepare(sql.slice(5usize, sql.len()))?
    st.step()?
    return "ok"
  }
  if sql == "cached clock" {
    let date = db.prepare("SELECT strftime('%Y-%m-%d %H:%M:%f',arg) FROM ticks WHERE id=1")?
    date.step()?
    let first = date.row().text(0)
    sleep_ms(15u64)
    date.reset()
    date.step()?
    let second = date.row().text(0)
    if first == second { return "stale" }
    let put = db.prepare("INSERT INTO sampled(moment) VALUES(strftime('%Y-%m-%d %H:%M:%f','now'))")?
    put.step()?
    sleep_ms(15u64)
    put.reset()
    put.step()?
    let stamps = db.query("SELECT count(DISTINCT moment) FROM sampled", params0())?
    db.exec("DELETE FROM sampled; DELETE FROM stamped")?
    if stamps[0usize].int(0) == 2 { return "fresh" }
    return "stale"
  }
  if sql == "counters" {
    return String.from_int(db.changes()) + "|" + String.from_int(db.total_changes()) + "|" + String.from_int(db.last_insert_rowid())
  }
  if sql == "read" {
    let rows = db.query("SELECT n FROM t WHERE id=1", params0())?
    return String.from_int(rows[0usize].int(0))
  }
  if sql == "prepared" {
    let st = db.prepare("SELECT n FROM t WHERE id=1")?
    st.step()?
    return String.from_int(st.row().int(0))
  }
  if sql.starts_with("backup ") { db.backup_to(sql.slice(7usize, sql.len()))?; return "ok" }
  if sql == "backup" { db.backup_to(path + ".backup")?; return "ok" }
  if sql == "version" {
    let rows = db.query("PRAGMA user_version", params0())?
    return String.from_int(rows[0usize].int(0))
  }
  if sql == "begin" { db.begin()?; return "ok" }
  if sql == "commit" { db.commit()?; return "ok" }
  if sql == "rollback" { db.rollback()?; return "ok" }
  if sql == "active" { if db.in_transaction() { return "yes" }; return "no" }
  if sql == "open-close" { let other = Db.open(path)?; other.close(); return "ok" }
  db.exec(sql)?
  "ok"
}
fn run(path: String) io fails DbError -> Unit {
  let db = if args().len() > 2usize { Db.open_read_only(path)? } else { Db.open(path)? }
  db.set_busy_timeout(25)
  println("ready")
  loop {
    match read_line() {
      .ok(line) {
        match line {
          .some(sql) {
            match command(db, sql, path) {
              .ok(value) { println(value) }
              .err(e) { println("error " + String.from_int(e.code)) }
            }
          }
          .none { break }
        }
      }
      .err(_) { break }
    }
  }
  db.close()
}
fn main() io {
  match run(args()[1usize]) {
    .ok(_) {}
    .err(e) { println("error " + String.from_int(e.code)); std.rt.exit(1i32) }
  }
}
'''


@contextmanager
def lock_worker(argv, path, max_peak_kib=None, *, read_only=False, check_fds=False):
    cmd = [*argv, path]
    if read_only:
        cmd.append("readonly")
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def reply():
        if not select.select([proc.stdout], [], [], 10)[0]:
            raise AssertionError("SQLite worker timed out")
        return proc.stdout.readline().strip()

    def command(sql):
        proc.stdin.write(sql + "\n")
        proc.stdin.flush()
        return reply()

    try:
        assert reply() == "ready", "SQLite worker failed to open the database"
        if check_fds:
            descriptors = Path(f"/proc/{proc.pid}/fd")
            initial = len(list(descriptors.iterdir()))
        yield command
        if check_fds:
            assert len(list(descriptors.iterdir())) <= initial, "read-only refresh leaked a descriptor"
        if max_peak_kib is not None:
            status = Path(f"/proc/{proc.pid}/status").read_text().splitlines()
            peak_kib = int(next(line.split()[1] for line in status if line.startswith("VmHWM:")))
            assert peak_kib < max_peak_kib, (peak_kib, max_peak_kib)
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def check_lock_interop(argv, path):
    with closing(sqlite3.connect(path, isolation_level=None, timeout=0)) as stock:
        stock.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n INTEGER); INSERT INTO t VALUES(1,1);")

        def busy(sql):
            try:
                stock.execute(sql)
            except sqlite3.OperationalError as error:
                return error.sqlite_errorcode == sqlite3.SQLITE_BUSY
            return False

        with lock_worker(argv, path) as first, lock_worker(argv, path) as second:
            assert first("begin") == "ok"
            stock.execute("UPDATE t SET n=2")
            assert first("prepared") == "2" and second("begin") == "ok" and second("read") == "2"
            assert first("open-close") == "ok"
            stock.execute("BEGIN IMMEDIATE")
            stock.execute("UPDATE t SET n=3")
            assert first("UPDATE t SET n=9") == "error 5"
            assert first("active") == "yes" and first("read") == "2"
            assert busy("COMMIT")
            assert first("commit") == "ok" and busy("COMMIT")
            assert second("rollback") == "ok"
            stock.execute("COMMIT")
            assert first("read") == "3"

            stock.execute("BEGIN")
            assert stock.execute("SELECT n FROM t").fetchone() == (3,)
            assert first("BEGIN IMMEDIATE") == "ok"
            assert second("BEGIN IMMEDIATE") == "error 5" and second("active") == "no"
            assert first("UPDATE t SET n=4") == "ok"
            assert second("read") == "3" and first("read") == "4"
            assert first("COMMIT") == "error 5" and first("active") == "yes"
            assert second("read") == "error 5"
            stock.execute("ROLLBACK")
            assert first("commit") == "ok" and second("read") == "4"

            assert first("BEGIN EXCLUSIVE") == "ok"
            assert busy("SELECT n FROM t") and second("read") == "error 5"
            assert first("rollback") == "ok"
            stock.execute("BEGIN EXCLUSIVE")
            assert first("read") == "error 5"
            stock.execute("ROLLBACK")

            stock.execute("BEGIN")
            stock.execute("SELECT n FROM t").fetchone()
            assert first("UPDATE t SET n=5") == "error 5" and first("active") == "no"
            stock.execute("ROLLBACK")
            assert first("read") == "4"
            assert first("BEGIN DEFERRED TRANSACTION") == "ok"
            assert first("PRAGMA user_version=73") == "ok"
            assert second("version") == "0" and first("version") == "73"
            assert first("commit") == "ok"
            assert stock.execute("PRAGMA user_version").fetchone() == (73,)
            assert second("version") == "73"

            assert stock.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            stock.execute("UPDATE t SET n=6")
            # The worker was opened while the database used a rollback
            # journal. Its next write refreshes the header to WAL and commits
            # cleanly while concurrent readers remain unblocked.
            assert first("UPDATE t SET n=70") == "ok"
            assert second("read") == "70"
            assert first("PRAGMA wal_checkpoint") == "ok"
            assert second("BEGIN IMMEDIATE") == "ok"
            assert second("UPDATE t SET n=71") == "ok"
            assert first("read") == "70"
            assert second("commit") == "ok"
            assert first("read") == "71"
            assert stock.execute("SELECT n FROM t").fetchone() == (71,)
            # Concurrent WAL reader/writer: writer does not block reader,
            # two writers serialize on WAL_WRITE_LOCK.
            stock.execute("BEGIN IMMEDIATE")
            assert first("read") == "71"
            assert first("BEGIN IMMEDIATE") == "error 5"
            stock.execute("UPDATE t SET n=6")
            assert first("read") == "71"
            stock.execute("COMMIT")
            assert first("read") == "6"
            assert first("begin") == "ok" and first("read") == "6"
            assert stock.execute("BEGIN IMMEDIATE") is not None
            stock.execute("UPDATE t SET n=7")
            stock.execute("COMMIT")
            # Sweat keeps its open read snapshot at 6 until commit.
            assert first("read") == "6"
            assert first("commit") == "ok"
            assert first("read") == "7"
            assert stock.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
            stock.execute("UPDATE t SET n=8")
            assert first("read") == "8"
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_shared_revision(argv, path):
    revision = "rows PRAGMA sweat_change_counter"
    with closing(sqlite3.connect(path, isolation_level=None)) as stock:
        stock.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,1);")
        # Closing any descriptor to the database drops this process's POSIX
        # locks. Keep one descriptor for inspecting the file throughout.
        with path.open("rb") as main_file, lock_worker(argv, path) as reader, lock_worker(argv, path) as writer:
            def main_bytes():
                fd = main_file.fileno()
                return os.pread(fd, os.fstat(fd).st_size, 0)

            assert reader("headers PRAGMA sweat_change_counter") == "sweat_change_counter"
            assert reader("PRAGMA sweat_change_counter=123") == "error 1"
            first = reader(revision)
            assert first == writer(revision) == str(int.from_bytes(main_bytes()[24:28], "big"))
            assert reader("begin") == "ok"
            assert reader(revision) == first  # First read in a deferred transaction.
            assert writer("begin") == writer("UPDATE t SET n=2") == "ok"
            assert writer(revision) == first
            assert writer("commit") == "error 5"  # Rollback mode: reader still holds SHARED.
            assert reader("read") == "1" and reader("rollback") == "ok"
            assert writer("commit") == "ok"
            assert int(reader(revision)) == int(first) + 1 == int(writer(revision))
            assert writer("begin") == writer("UPDATE t SET n=3") == "ok"
            assert writer("rollback") == "ok"
            assert int(reader(revision)) == int(first) + 1

            assert stock.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            stock.execute("PRAGMA wal_autocheckpoint=0")
            # Stock SQLite initializes an empty index with szPage=0.
            # Reading it must not require recovery or a write lock.
            stock.executescript("BEGIN IMMEDIATE; UPDATE t SET n=3")
            with lock_worker(argv, path, read_only=True) as ro:
                empty = ro(revision)
                assert empty.isdigit() and reader(revision) == empty and reader("read") == "2"
                assert ro("read") == "2"
                assert writer("begin immediate") == "error 5"
                stock.execute("ROLLBACK")
                assert ro(revision) == reader(revision) == empty
            stock.execute("UPDATE t SET n=4")
            main = main_bytes()
            assert reader("begin") == "ok"
            pinned = reader(revision)
            assert pinned.isdigit() and writer(revision) == pinned
            # A stock writer need not touch page 1, even in the WAL itself.
            with lock_worker(argv, path, read_only=True) as ro:
                stock.execute("UPDATE t SET n=5")
                # The newest read mark may still point at the previous commit.
                # Sample before a read-write handle can update that mark.
                assert ro("begin") == "ok"
                new = ro(revision)
                assert new.isdigit() and new != pinned and new == writer(revision)
                assert writer("read") == ro("read") == "5"
                assert writer("UPDATE t SET n=6") == "ok"
                latest = writer(revision)
                assert ro(revision) == new and ro("read") == "5"
                assert ro("rollback") == "ok"
                assert ro(revision) == latest and ro("read") == "6"
            assert latest.isdigit() and latest not in (pinned, new)
            assert main_bytes() == main
            # A standalone copy without -shm uses the last complete commit.
            offline = path.with_suffix(".copy")
            offline.write_bytes(main)
            Path(str(offline) + "-wal").write_bytes(Path(str(path) + "-wal").read_bytes() + b"torn")
            with lock_worker(argv, offline, read_only=True, check_fds=True) as direct:
                for _ in range(10):
                    assert direct(revision) == latest and direct("read") == "6"
            assert not Path(str(offline) + "-shm").exists()
            with lock_worker(argv, offline) as recovered, lock_worker(argv, offline, read_only=True) as ro:
                assert recovered(revision) == ro(revision) == latest and ro("read") == "6"
            assert reader(revision) == pinned and reader("read") == "4"
            assert reader("commit") == "ok"
            assert reader(revision) == latest and reader("read") == "6"
            assert writer("begin") == writer("UPDATE t SET n=7") == "ok"
            assert reader(revision) == writer(revision) == latest
            assert writer("rollback") == "ok" and reader(revision) == latest
            busy, frames, copied = stock.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            assert busy == 0 and frames == copied > 0
            assert reader(revision) == writer(revision) == latest
            # SQLite can restart a fully checkpointed WAL on the first
            # cache spill, before it decides whether to commit or roll back.
            # The reader uses only the main file; a fresh process must agree.
            wal = Path(str(path) + "-wal")
            previous = wal.read_bytes()
            assert reader("begin") == "ok" and reader(revision) == latest
            stock.executescript("PRAGMA cache_size=4; PRAGMA cache_spill=ON; BEGIN IMMEDIATE;"
                                "UPDATE t SET n=99; INSERT INTO t VALUES(2,zeroblob(1000000))")
            # Check that the salts changed, not just the length of the WAL.
            spilled = wal.read_bytes()
            assert len(spilled) > len(previous) and spilled[16:24] != previous[16:24]
            with lock_worker(argv, path, read_only=True) as ro:
                assert ro("read") == writer("read") == "6"
                assert ro(revision) == writer(revision) == latest
                stock.execute("ROLLBACK")
                assert ro(revision) == writer(revision) == reader(revision) == latest
                assert ro("rows SELECT count(*) FROM t") == "1"
            assert reader("read") == "6" and reader("commit") == "ok"
            assert reader(revision) == latest
            # Reusing the same frame number after a restart is a new generation.
            stamps = set()
            for value in (7, 8):
                assert stock.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
                stock.execute("UPDATE t SET n=?", (value,))
                stamp = writer(revision)
                assert reader(revision) == stamp and stamp not in stamps and reader("read") == str(value)
                stamps.add(stamp)
            assert writer("rows PRAGMA wal_checkpoint(TRUNCATE)") == "0"
            assert writer("UPDATE t SET n=9") == "ok"
            with lock_worker(argv, path, read_only=True) as ro:
                assert ro("read") == "9" and ro(revision) == writer(revision)
            # Four older read marks can all be busy. A new reader can still
            # share one of them without adopting the older snapshot.
            with ExitStack() as stack:
                held = []
                for n in range(9, 13):
                    r = stack.enter_context(lock_worker(argv, path))
                    assert r("begin") == "ok" and r("read") == str(n)
                    held.append((r, r(revision), n))
                    stock.execute("UPDATE t SET n=?", (n + 1,))
                assert writer("read") == "13"
                with lock_worker(argv, path, read_only=True) as ro:
                    assert ro(revision) == writer(revision) and ro("read") == "13"
                assert writer("rows PRAGMA wal_checkpoint(TRUNCATE)") == "1"
                for r, stamp, n in held:
                    assert r(revision) == stamp and r("read") == str(n)
            assert reader("VACUUM") == "ok"
            assert writer("rows PRAGMA wal_checkpoint(TRUNCATE)") == "0"
            assert reader(revision) == writer(revision) and reader("read") == "13"

    # A stock last-close checkpoint can change only page 2 and remove
    # both sidecars. It must not overwrite a reader's pinned main file.
    cold = path.with_suffix(".cold")
    with closing(sqlite3.connect(cold, isolation_level=None)) as stock:
        stock.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,0);")
        assert stock.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
    os.utime(cold, (1, 1))
    with lock_worker(argv, cold, read_only=True) as ro:
        before = ro(revision)
        header = cold.read_bytes()[:100]
        with closing(sqlite3.connect(cold, isolation_level=None)) as stock:
            stock.execute("UPDATE t SET n=1")
        assert not Path(str(cold) + "-wal").exists()
        assert cold.read_bytes()[:100] == header
        os.utime(cold, (1, 1))  # Same timestamp, same header, different page 2.
        assert ro("begin") == "ok"
        stamp = ro(revision)
        assert stamp != before
        with closing(sqlite3.connect(cold, isolation_level=None)) as stock:
            stock.execute("UPDATE t SET n=2")
        assert ro(revision) == stamp and ro("read") == "1"
        with closing(sqlite3.connect(cold, isolation_level=None)) as stock:
            # Loading page two joined the new index at read mark zero.
            _, frames, copied = stock.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            assert frames > 0 and copied == 0
            assert ro("commit") == "ok"
            assert stock.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone() == (0, frames, frames)
        with lock_worker(argv, cold) as rw:
            assert ro("read") == "2" and ro(revision) == rw(revision) != stamp

    # With no shared index a direct reader cannot prevent an explicit
    # checkpoint. Refuse the new page instead of returning a mixed snapshot.
    with closing(sqlite3.connect(cold, isolation_level=None)) as stock:
        assert stock.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
    os.utime(cold, (1, 1))
    with lock_worker(argv, cold, read_only=True) as ro:
        assert ro("begin") == "ok"
        stamp = ro(revision)
        with closing(sqlite3.connect(cold, isolation_level=None)) as stock:
            stock.execute("UPDATE t SET n=3")
            assert stock.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()[0] == 0
            os.utime(cold, (1, 1))
            assert ro("read") == "error 5"
            assert ro("rollback") == "ok" and ro("read") == "3" and ro(revision) != stamp

    if len(argv) == 1 and shutil.which("strace"):
        # A request arriving during the previous worker's last-close
        # checkpoint should wait at PENDING, not fail partway through open.
        trace = path.with_suffix(".close.trace")
        cmd = ["strace", "-qq", "-o", trace, "-e", "trace=unlinkat",
               "-e", "inject=unlinkat:delay_enter=300ms:when=1", *argv, cold]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as closing_db:
            assert closing_db.stdout.readline().strip() == "ready"
            closing_db.stdin.write("UPDATE t SET n=4\n")
            closing_db.stdin.flush()
            assert closing_db.stdout.readline().strip() == "ok"
            closing_db.stdin.close()
            time.sleep(0.04)  # Overlap the delayed unlink.
            with lock_worker(argv, cold) as reopened:
                assert reopened("read") == "4"
            assert closing_db.wait(timeout=3) == 0


def check_empty_wal_revision(argv, path):
    # Change only a middle page, with identical file size and mtime. Closing
    # the last stock writer removes both sources of WAL generation numbers.
    revision = "rows PRAGMA sweat_change_counter"
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.executescript("PRAGMA page_size=1024; CREATE TABLE prefix(x);"
                         "INSERT INTO prefix VALUES(zeroblob(98000));"
                         "CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,40);"
                         "CREATE TABLE suffix(x); INSERT INTO suffix VALUES(zeroblob(98000));"
                         "PRAGMA journal_mode=WAL;")
    original = path.read_bytes()
    os.utime(path, (1, 1))
    with lock_worker(argv, path, read_only=True) as first, lock_worker(argv, path, read_only=True) as second:
        stamp = first(revision)
        assert stamp.isdigit() and stamp == second(revision)
        os.utime(path, (2, 2))
        assert first(revision) == stamp  # Metadata alone isn't a commit.
        os.utime(path, (1, 1))
        for n in (41, 42):
            with closing(sqlite3.connect(path, isolation_level=None)) as db:
                db.execute("UPDATE t SET n=?", (n,))
            os.utime(path, (1, 1))
            current = path.read_bytes()
            assert current != original and len(current) == len(original)
            assert current[:65536] == original[:65536] and current[-65536:] == original[-65536:]
            assert not Path(str(path) + "-wal").exists() and not Path(str(path) + "-shm").exists()
            assert first("begin") == second("begin") == "ok"
            assert second("read") == str(n)
            token = first(revision)
            assert token.isdigit() and token != stamp and token == second(revision)
            assert first("read") == str(n) and first(revision) == token
            assert first("commit") == second("commit") == "ok"
            stamp = token

        with lock_worker(argv, path) as writer:
            assert writer("begin") == writer("INSERT INTO t VALUES(2,zeroblob(200000))") == "ok"
            # First request for the token after dirtying and growing the pager.
            assert writer(revision) == first(revision) == stamp
            assert writer("rollback") == "ok"
            assert writer(revision) == stamp
            assert writer("UPDATE t SET n=43") == "ok"
            assert writer("rows PRAGMA wal_checkpoint(TRUNCATE)") == "0"
            os.utime(path, (1, 1))
            assert writer(revision) == first(revision) != stamp and first("read") == "43"


def check_wal_io_errors(strace, worker, directory):
    import resource

    trace = directory / "wal-io.trace"

    def exercise(action, fault=None):
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            path = Path(tmp) / "wal.db"
            wal = Path(str(path) + "-wal")
            write = action.startswith("writer ")

            def recover(expected):
                # Simulate loss of the shared index before last-close
                # cleanup can checkpoint or unlink the log.
                copy = path.with_suffix(f".{expected}")
                shutil.copyfile(path, copy)
                shutil.copyfile(wal, str(copy) + "-wal")
                with closing(sqlite3.connect(copy)) as recovered:
                    assert recovered.execute("SELECT n FROM t").fetchone() == (expected,)
                    assert recovered.execute("PRAGMA integrity_check").fetchone() == ("ok",)

            with closing(sqlite3.connect(path, isolation_level=None)) as db:
                db.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,50);")
                if action != "journal_mode=WAL":
                    db.execute("PRAGMA journal_mode=WAL")
            cmd = [strace, "-qq", "-y", "-o", trace, "-e", "trace=pwrite64,fsync,ftruncate"]
            if fault:
                op, when, *truncate = fault
                cmd.extend(["-e", f"inject={op}:error=EIO:when={when}"])
                if truncate:
                    cmd.extend(["-e", f"inject=ftruncate:error=EIO:when={truncate[0]}"])
            with lock_worker([*cmd, worker], path) as first, lock_worker([worker], path) as peer:
                assert first("UPDATE t SET n=51") == "ok" and peer("read") == "51"
                before = peer("rows PRAGMA sweat_change_counter")
                assert before.isdigit()
                if action == "writer restart":
                    assert first("matrix PRAGMA wal_checkpoint(PASSIVE)") == "0,2,2"
                if write:
                    result = first("UPDATE t SET n=53")
                else:
                    result = first("rows PRAGMA " + action)
                lines = trace.read_text().splitlines()
                if not fault:
                    if write:
                        assert result == "ok", result
                        # Restart syncs a new header before the commit frame.
                        # Also fail the truncate used to undo the final write.
                        syncs = [line for line in lines if line.startswith("fsync(")]
                        writes = [("fsync", i) for i, line in enumerate(syncs, 1) if f"<{wal}>" in line]
                        assert len(writes) >= 2
                        after = 1 + sum(line.startswith("ftruncate(") for line in lines)
                        count = 2 if action == "writer restart" else 1
                        return writes[-count:] + [(*writes[-1], after)]
                    assert result in ("0", "wal", "delete"), result
                    # Find the final page-one write and sync by descriptor,
                    # independent of previous journal and directory operations.
                    target = str(path) + ("-wal" if action.startswith("wal_checkpoint") else "")
                    ops = ["fsync"] if action.startswith("wal_checkpoint") else ["pwrite64", "fsync"]
                    faults = []
                    for op in ops:
                        calls = [line for line in lines if line.startswith(op + "(")]
                        faults.append((op, max(i for i, line in enumerate(calls, 1) if f"<{target}>" in line)))
                    return faults
                injected = [line for line in lines if "INJECTED" in line]
                assert result == "error 10" and len(injected) == 1 + len(truncate), (action, fault, result)
                if truncate:
                    assert injected[-1].startswith("ftruncate(") and f"<{wal}>" in injected[-1]
                if action.startswith("wal_checkpoint"):
                    assert wal.stat().st_size == 0
                    assert peer("matrix PRAGMA wal_checkpoint(PASSIVE)") == "0,0,0"
                # Even with the failed handle still open there must be no
                # lingering lock or dirty page that can undo a peer's commit.
                assert peer("read") == "51"
                if write:
                    assert peer("rows PRAGMA sweat_change_counter") == before
                    recover(51)
                    # A pinned reader prevents the peer from starting yet
                    # another generation that would mask stale index salts.
                    with lock_worker([worker], path, read_only=True) as reader:
                        assert reader("begin") == "ok" and reader("read") == "51"
                        assert peer("UPDATE t SET n=52") == "ok"
                        recover(52)
                        assert reader("read") == "51" and reader("commit") == "ok"
                else:
                    assert peer("UPDATE t SET n=52") == "ok"
                assert first("read") in ("52", "error 21")  # Closed on an uncertain commit.
            with closing(sqlite3.connect(path)) as db:
                assert db.execute("SELECT n FROM t").fetchone() == (52,)
                assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)

    for action in ("journal_mode=WAL", "journal_mode=DELETE", "wal_checkpoint(TRUNCATE)",
                   "writer restart", "writer append"):
        for fault in exercise(action):
            exercise(action, fault)

    # Force a real short first header write. The open peer keeps last-close
    # cleanup from hiding an unreadable WAL behind a successful checkpoint.
    path = directory / "short-header.db"
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,50);"
                         "PRAGMA journal_mode=WAL;")
    with lock_worker([worker], path) as peer:
        with subprocess.Popen([worker, path], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, restore_signals=False) as proc:
            resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (16, 16))
            output, _ = proc.communicate("UPDATE t SET n=51\n", timeout=10)
            assert proc.returncode == 0 and output.splitlines() == ["ready", "error 10"], output
        assert Path(str(path) + "-wal").stat().st_size == 0 and peer("read") == "50"
        assert peer("UPDATE t SET n=52") == "ok"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT n FROM t").fetchone() == (52,)


def check_wal_reset_crash(strace, worker, directory):
    # The idle peer keeps the index live across the crash. A subsequent
    # pinned reader prevents another restart from hiding stale index salts.
    revision = "rows PRAGMA sweat_change_counter"
    for command in ("PRAGMA wal_checkpoint(TRUNCATE)", "PRAGMA wal_checkpoint(RESTART)", "UPDATE t SET n=99"):
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            path = Path(tmp) / "reset.db"
            wal = Path(str(path) + "-wal")
            trace = Path(tmp) / "reset.trace"
            with closing(sqlite3.connect(path, isolation_level=None)) as db:
                db.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,50);"
                                 "PRAGMA journal_mode=WAL;")
            with lock_worker([worker], path) as peer:
                assert peer("UPDATE t SET n=51") == "ok"
                assert peer("matrix PRAGMA wal_checkpoint(PASSIVE)") == "0,2,2"
                committed = peer(revision)
                # Stop after changing the WAL file, before fsync returns.
                result = run_cmd([strace, "-qq", "-y", "-o", trace, "-e", "trace=fsync",
                                  "-e", "inject=fsync:signal=SIGKILL:when=1", worker, path],
                                 input=command + "\n", timeout=15)
                log = trace.read_text()
                assert result.returncode != 0 and "SIGKILL" in log and f"<{wal}>" in log, (command, log)
                with lock_worker([worker], path, read_only=True) as reader:
                    assert reader("begin") == "ok" and reader("read") == "51"
                    before = reader(revision)
                    assert before == committed
                    assert peer("UPDATE t SET n=52") == "ok"
                    after = peer(revision)
                    assert before.isdigit() and after.isdigit() and before != after
                    assert reader(revision) == before and reader("read") == "51"
                    assert peer("read") == "52"
                    # Recover without the index before last-close cleanup can
                    # backfill the peer's update and mask a broken WAL chain.
                    copy = path.with_suffix(".cold")
                    shutil.copyfile(path, copy)
                    shutil.copyfile(wal, str(copy) + "-wal")
                    with lock_worker([worker], copy, read_only=True) as cold:
                        assert cold("read") == "52" and cold(revision) == after, command
                    with closing(sqlite3.connect(copy)) as db:
                        assert db.execute("SELECT n FROM t").fetchone() == (52,), command
                        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
                    assert reader("commit") == "ok" and reader("read") == "52"


def wait_for_shared(main, pending):
    """Observe the worker's SHARED lock without changing the host's locks."""
    import fcntl

    # F_GETLK ignores this process's own POSIX locks. The worker uses OFD
    # locks, so a host SQLite connection can stay open during this probe.
    probe = struct.pack("hhqqi4x", fcntl.F_WRLCK, os.SEEK_SET, 1073741826, 1, 0)

    def shared():
        reply = fcntl.fcntl(main.fileno(), fcntl.F_GETLK, probe)
        return struct.unpack_from("h", reply)[0] == fcntl.F_RDLCK

    deadline = time.monotonic() + 2
    while not shared():
        assert not pending.done() and time.monotonic() < deadline, "worker did not retain SHARED"
        time.sleep(.002)
    # Let the worker reach the conflicting sidecar lock and retry it.
    time.sleep(.05)
    assert not pending.done() and shared(), "worker dropped SHARED while waiting for the WAL index"


def check_read_only_wal_recovery(argv, path):
    import fcntl

    # A crash can leave identical, checksummed index headers for an earlier
    # commit. Without another DMS holder the log is authoritative.
    revision = "rows PRAGMA sweat_change_counter"
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,50);"
                         "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; UPDATE t SET n=51;")
        with path.open("rb") as main, open(str(path) + "-shm", "rb") as shm, open(str(path) + "-wal", "rb") as wal:
            old = shm.read()
            assert old[:48] == old[48:96] and any(old[:48])
            db.execute("UPDATE t SET n=52")
            image, log = main.read(), wal.read()
            with lock_worker(argv, path, read_only=True) as live:
                token = live(revision)
                assert token.isdigit() and live("read") == "52"

    def restore(i, index):
        copy = path.with_suffix(f".{i}")
        sidecar = Path(str(copy) + "-shm")
        copy.write_bytes(image)
        Path(str(copy) + "-wal").write_bytes(log)
        sidecar.write_bytes(index)
        return copy, sidecar

    for i, index in enumerate((old, bytes(len(old)), old[:80])):
        copy, sidecar = restore(i, index)
        with lock_worker(argv, copy, read_only=True, check_fds=True) as ro:
            for _ in range(10):
                assert ro(revision) == token
        with lock_worker(argv, copy, read_only=True) as ro:
            assert ro("begin") == "ok" and ro(revision) == token
            assert ro("read") == "52" and ro("commit") == "ok"
            assert sidecar.read_bytes() == index and copy.read_bytes() == image
            # An idle read-only handle must leave the first writer free to
            # recover the index. Both then see the same committed end mark.
            with lock_worker(argv, copy) as writer:
                assert writer(revision) == token and writer("read") == "52"
                assert writer("UPDATE t SET n=53") == "ok"
                assert ro("read") == "53" and ro(revision) == writer(revision) != token
        with closing(sqlite3.connect(copy)) as db:
            assert db.execute("SELECT n FROM t").fetchone() == (53,)
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)

    # A first writer can die while holding DMS exclusive, before it has
    # invalidated a previous index. Waiting openers must check ownership again.
    def open_after_crash(copy, read_only):
        with lock_worker(argv, copy, read_only=read_only) as db:
            return db(revision), db("read")

    for ro in (True, False):
        copy, sidecar = restore(f"crash-{ro}", old)
        with ThreadPoolExecutor(max_workers=1) as pool, sidecar.open("r+b") as shm, copy.open("rb") as main:
            fcntl.lockf(shm, fcntl.LOCK_EX, 1, 128)
            try:
                reader = pool.submit(open_after_crash, copy, ro)
                wait_for_shared(main, reader)
            finally:
                fcntl.lockf(shm, fcntl.LOCK_UN, 1, 128)
            assert reader.result() == (token, "52")
        with closing(sqlite3.connect(copy)) as db:
            assert db.execute("SELECT n FROM t").fetchone() == (52,)


def check_wal_main_readers(argv, path):
    revision = "rows PRAGMA sweat_change_counter"
    wal = Path(str(path) + "-wal")
    with closing(sqlite3.connect(path, isolation_level=None)) as stock:
        stock.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,0);"
                            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
        with lock_worker(argv, path) as writer, lock_worker(argv, path, read_only=True) as reader:
            assert writer("PRAGMA busy_timeout=0") == "ok"
            for n, mode in enumerate(("RESTART", "TRUNCATE"), 1):
                checkpoint = f"matrix PRAGMA wal_checkpoint({mode})"
                # Pin only the main file, first with an empty WAL and then
                # with a nonempty WAL that has been fully checkpointed.
                assert writer("matrix PRAGMA wal_checkpoint(TRUNCATE)") == "0,0,0"
                assert reader("begin") == "ok" and reader(revision).isdigit()
                assert writer(checkpoint) == "0,0,0" and wal.stat().st_size == 0
                assert writer("rows PRAGMA journal_mode=DELETE") == "error 5"
                assert reader("commit") == "ok"
                stock.execute("UPDATE t SET n=?", (n,))
                assert stock.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone() == (0, 1, 1)
                stock.execute("BEGIN")
                assert stock.execute("SELECT n FROM t").fetchone() == (n,)
                assert reader("begin") == "ok"
                token = reader(revision)
                assert token.isdigit() and token == writer(revision)
                assert writer(checkpoint) == ("0,1,1" if mode == "RESTART" else "0,0,0")
                assert writer(revision) == token
                if mode == "TRUNCATE":
                    assert wal.stat().st_size == 0
                # Reuse the WAL before the reader fetches the table page.
                # Now a checkpoint would overwrite its snapshot and must wait.
                assert writer(f"UPDATE t SET n={n + 10}") == "ok"
                assert writer(checkpoint) == "1,2,0"
                assert stock.execute("SELECT n FROM t").fetchone() == (n,)
                stock.execute("COMMIT")
                assert reader("read") == str(n) and reader(revision) == token
                assert reader("commit") == "ok"
                assert reader("begin") == "ok" and reader("read") == str(n + 10)
                # This transaction needs the WAL even after backfill.
                assert writer("matrix PRAGMA wal_checkpoint(PASSIVE)") == "0,2,2"
                assert writer(checkpoint) == "1,2,2"
                assert reader("read") == str(n + 10) and reader(revision) != token
                assert reader("commit") == "ok"
                # RESTART can leave the previous generation's bytes on disk.
                assert writer("matrix PRAGMA wal_checkpoint(RESTART)") == "0,2,2"
                assert writer("matrix PRAGMA wal_checkpoint(TRUNCATE)") == "0,0,0"
                assert wal.stat().st_size == 0
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_wal_checkpoint_races(argv, path):
    import fcntl

    @contextmanager
    def exclude(shm, byte):
        fcntl.lockf(shm, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, byte)
        try:
            yield
        finally:
            fcntl.lockf(shm, fcntl.LOCK_UN, 1, byte)

    revision = "rows PRAGMA sweat_change_counter"
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,n); INSERT INTO t VALUES(1,50);"
                         "PRAGMA journal_mode=WAL;")
    os.utime(path, (1, 1))
    with lock_worker(argv, path) as worker, ThreadPoolExecutor(max_workers=1) as pool:
        assert worker("PRAGMA busy_timeout=2000") == "ok"
        assert worker("read") == "50"
        token = worker(revision)
        with open(str(path) + "-shm", "r+b", buffering=0) as shm, path.open("r+b") as main:
            fd = shm.fileno()
            # Pause after writing the second index header. A reader observing
            # a publication in progress must recheck before forcing recovery
            # and trying to evict another connection's read lock.
            with lock_worker(argv, path) as held:
                assert held("begin") == "ok" and held(revision) == token
                header = os.pread(fd, 96, 0)
                assert header[:48] == header[48:]
                with exclude(shm, 120):  # WAL_WRITE_LOCK
                    os.pwrite(fd, bytes(48), 48)
                    read = pool.submit(worker, revision)
                    time.sleep(.05)
                    os.pwrite(fd, header[48:], 48)
                assert read.result() == token and held("commit") == "ok"

            # The worker releases its read snapshot before waiting for CKPT.
            # A stock writer can commit in that window without touching page 1.
            with closing(sqlite3.connect(path, isolation_level=None)) as db:
                db.execute("PRAGMA wal_autocheckpoint=0")
                assert db.execute("SELECT n FROM t").fetchone() == (50,)
                with exclude(shm, 121):  # WAL_CKPT_LOCK
                    reset = pool.submit(worker, "matrix PRAGMA wal_checkpoint(TRUNCATE)")
                    wait_for_shared(main, reset)
                    db.execute("UPDATE t SET n=51")
                assert reset.result() == "0,0,0"
                os.utime(path, (1, 1))
                assert worker(revision) != token and worker("read") == "51"

                # Repeatedly race a stock WAL restart against passive
                # checkpoints. Each end mark belongs to just one generation.
                db.execute("PRAGMA synchronous=OFF")
                assert worker("PRAGMA synchronous=OFF") == "ok"

                def checkpoints():
                    for _ in range(300):
                        reply = worker("matrix PRAGMA wal_checkpoint(PASSIVE)")
                        busy, frames, copied = map(int, reply.split(","))
                        assert busy in (0, 1) and 0 <= copied <= frames, reply

                pending = pool.submit(checkpoints)
                for n in range(52, 352):
                    db.execute("UPDATE t SET n=?", (n,))
                    assert db.execute("SELECT n FROM t").fetchone() == (n,)
                pending.result()
                assert worker("read") == "351"

            # A journal mode switch must also refresh the schema and file
            # size after waiting. The second writer grows the database.
            with exclude(shm, 121):
                convert = pool.submit(worker, "rows PRAGMA journal_mode=DELETE")
                wait_for_shared(main, convert)
                with lock_worker(argv, path) as peer:
                    assert peer("CREATE TABLE extra(x); INSERT INTO extra VALUES(zeroblob(90000));"
                                "PRAGMA user_version=55; UPDATE t SET n=352") == "ok"
            assert convert.result() == "delete"
            assert worker("version") == "55" and worker("read") == "352"
            assert worker("rows SELECT length(x) FROM extra") == "90000"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT length(x) FROM extra").fetchone() == (90000,)


def check_wal_region_reuse(argv, path):
    # A 512-byte database needs more than one 32 KiB index region per
    # transaction here. Each reader keeps its mapping when it becomes the
    # next writer. TRUNCATE must never invalidate another handle's view.
    with closing(sqlite3.connect(path, isolation_level=None)) as stock:
        stock.executescript("PRAGMA page_size=512; CREATE TABLE t(id INTEGER PRIMARY KEY,n);"
                            "PRAGMA journal_mode=WAL;")
    with lock_worker(argv, path) as first, lock_worker(argv, path) as second:
        assert first("PRAGMA wal_autocheckpoint=0") == second("PRAGMA wal_autocheckpoint=0") == "ok"
        for i, mode in enumerate(("TRUNCATE", "RESTART", "PASSIVE", "TRUNCATE"), 1):
            writer, reader = (first, second) if i % 2 else (second, first)
            assert writer(f"INSERT INTO t VALUES({i},zeroblob(2300000))") == "ok"
            assert reader("rows SELECT sum(length(n)) FROM t") == str(2300000 * i)
            assert reader("rows PRAGMA sweat_change_counter") == writer("rows PRAGMA sweat_change_counter")
            assert Path(str(path) + "-shm").stat().st_size >= 65536
            assert writer(f"rows PRAGMA wal_checkpoint({mode})") == "0"
    with closing(sqlite3.connect(path)) as stock:
        assert stock.execute("SELECT sum(length(n)) FROM t").fetchone() == (9200000,)
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_wal_stock_reset(argv, path):
    # SQLite resets the end mark without clearing the hash tables. Three
    # generations of 2,950+ frames would overflow a stale 8,192-slot table.
    with ExitStack() as files, closing(sqlite3.connect(path, isolation_level=None)) as stock:
        stock.executescript("PRAGMA page_size=512; CREATE TABLE t(id INTEGER PRIMARY KEY,n);"
                            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;"
                            "INSERT INTO t VALUES(1,1);")
        # Keep the inspection descriptor until SQLite releases its POSIX locks.
        shm = files.enter_context(Path(str(path) + "-shm").open("rb"))

        def first_region():
            region = os.pread(shm.fileno(), 32768, 0)
            end, = struct.unpack_from("<I", region, 16)
            slots = struct.unpack_from("<8192H", region, 16384)
            return end, sorted(filter(None, slots))

        with lock_worker(argv, path) as writer:
            assert writer("PRAGMA wal_autocheckpoint=0") == "ok"
            for i in range(2, 5):
                assert stock.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
                assert writer(f"INSERT INTO t VALUES({i},zeroblob(1500000))") == "ok"
                assert stock.execute("SELECT sum(length(n)) FROM t").fetchone() == (1500000 * (i - 1) + 1,)
            # Leave a stock writer's uncommitted page spills in the same
            # region as a committed prefix. The next append must discard
            # only the unpublished suffix, even with an old reader pinned.
            assert stock.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
            stock.execute("UPDATE t SET n=2 WHERE id=1")
            stock.executescript("BEGIN; SELECT n FROM t WHERE id=1")
            subprocess.run([sys.executable, "-c", """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.executescript("PRAGMA cache_size=4; PRAGMA cache_spill=ON; BEGIN;"
                 "INSERT INTO t VALUES(99,zeroblob(2000000));")
os._exit(0)
""", path], check=True, timeout=15)
            before, spilled = first_region()
            assert 0 < before < len(spilled), "expected uncommitted stock SQLite spill frames"
            assert writer("UPDATE t SET n=3 WHERE id=1") == "ok"
            assert stock.execute("SELECT n FROM t WHERE id=1").fetchone() == (2,)
            stock.execute("COMMIT")
            assert stock.execute("SELECT n FROM t WHERE id=1").fetchone() == (3,)
            assert stock.execute("SELECT count(*) FROM t").fetchone() == (4,)
            end, slots = first_region()
            assert before < end < len(spilled) and slots == list(range(1, end + 1))
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_index_delete_splits(argv, directory):
    # Stock SQLite packs six dividers into a 512-byte root. Replacing
    # key 21 with its larger predecessor needs a split even during DELETE.
    # Also empty the predecessor leaf or force borrowing from either side.
    for count, wal in ((48, False), (200, True)):
        seed = directory / f"index-{count}.db"
        rows = [(i, f"X{i:03d}Z" + "y" * (20 if i % 3 == 0 else 90)) for i in range(1, count + 1)]
        with closing(sqlite3.connect(seed)) as db:
            db.executescript("PRAGMA page_size=512; CREATE TABLE t(id INTEGER PRIMARY KEY,k TEXT)")
            db.executemany("INSERT INTO t VALUES(?,?)", rows)
            db.execute("CREATE INDEX ix ON t(k)")
            db.commit()
            if wal:
                assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        original = seed.read_bytes()
        cases = [[(21, 21)], [(15, 19), (21, 21)], [(15, 20)], [(43, 48)]]
        for case, ranges in enumerate(cases):
            path = directory / f"split-{count}-{case}.db"
            path.write_bytes(original)
            removed = {i for lo, hi in ranges for i in range(lo, hi + 1)}
            with lock_worker(argv, path) as db:
                assert db("rows PRAGMA secure_delete=ON") == "1"
                for end in ("rollback", "commit"):
                    assert db("begin") == "ok"
                    for lo, hi in ranges:
                        assert db(f"DELETE FROM t WHERE id BETWEEN {lo} AND {hi}") == "ok"
                    assert db(end) == "ok"
                    if end == "rollback":
                        assert path.read_bytes() == original
                        assert db("rows SELECT count(*) FROM t") == str(count)
                if wal:
                    assert db("matrix PRAGMA wal_checkpoint(TRUNCATE)") == "0,0,0"
            image = path.read_bytes()
            for i in removed:
                marker = f"X{i:03d}Z".encode()
                assert original.count(marker) == 2 and marker not in image
            with closing(sqlite3.connect(path)) as db:
                assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
                assert db.execute("SELECT * FROM t INDEXED BY ix ORDER BY k").fetchall() == [
                    row for row in rows if row[0] not in removed]


def check_table_rebalance(argv, directory):
    # The middle row needs a leaf of its own. Exercise a root leaf, then
    # parents with room for one or neither of the two new dividers.
    for last in (3, 73, 74, 144):
        path = directory / f"three-{last}.db"
        rows = [(i, 170 if i < 4 else 384) for i in range(1, last + 1) if i != 2]
        with closing(sqlite3.connect(path)) as db:
            db.executescript("PRAGMA page_size=512; CREATE TABLE t(id INTEGER PRIMARY KEY,k BLOB)")
            db.executemany("INSERT INTO t VALUES(?,zeroblob(?))", rows)
            db.commit()
        original = path.read_bytes()
        with lock_worker(argv, path) as db:
            for end in ("rollback", "commit"):
                assert db("begin") == db("INSERT INTO t VALUES(2,zeroblob(409))") == db(end) == "ok"
                if end == "rollback":
                    assert path.read_bytes() == original
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert db.execute("SELECT id,length(k) FROM t ORDER BY id").fetchall() == sorted(rows + [(2, 409)])

    # Each row occupies one leaf. Leave just one leaf on an edge of
    # the tree, with a sibling that can either merge or lend a child.
    for count in (100, 142):
        seed = directory / f"branch-{count}.db"
        rows = [(i, f"row-{i:04d}:" + "x" * 375) for i in range(1, count + 1)]
        with closing(sqlite3.connect(seed)) as db:
            db.executescript("PRAGMA page_size=512; CREATE TABLE t(id INTEGER PRIMARY KEY,k TEXT)")
            db.executemany("INSERT INTO t VALUES(?,?)", rows)
            db.commit()
            root = db.execute("SELECT rootpage FROM sqlite_schema WHERE name='t'").fetchone()[0]
            if count == 142:
                assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        original = seed.read_bytes()
        page = original[(root - 1) * 512:root * 512]
        assert page[0] == 5
        for side, offset in (("left", int.from_bytes(page[12:14], "big")), ("right", 8)):
            child = int.from_bytes(page[offset:offset + 4], "big")
            branch = original[(child - 1) * 512:child * 512]
            assert branch[0] == 5
            n = int.from_bytes(branch[3:5], "big")
            ids = range(1, n + 1) if side == "left" else range(count - n + 1, count + 1)
            path = directory / f"shrink-{side}-{count}.db"
            path.write_bytes(original)
            with lock_worker(argv, path) as db:
                assert db("rows PRAGMA secure_delete=ON") == "1"
                assert db("PRAGMA cache_size=4") == "ok"
                for end in ("rollback", "commit"):
                    assert db("begin") == "ok"
                    assert db(f"DELETE FROM t WHERE id BETWEEN {ids[0]} AND {ids[-1]}") == "ok"
                    assert db(end) == "ok"
                    if end == "rollback":
                        assert path.read_bytes() == original
                if count == 142:
                    assert db("matrix PRAGMA wal_checkpoint(TRUNCATE)") == "0,0,0"
            image = path.read_bytes()
            assert all(f"row-{i:04d}:".encode() not in image for i in ids)
            with closing(sqlite3.connect(path)) as db:
                assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
                assert db.execute("SELECT * FROM t ORDER BY id").fetchall() == [r for r in rows if r[0] not in ids]

    # A schema row can fit in an ordinary leaf but overflow page one.
    path = directory / "schema-root.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("PRAGMA page_size=512; VACUUM")
    value = "x" * 370
    with lock_worker(argv, path) as db:
        assert db(f"CREATE TABLE foo(id INTEGER PRIMARY KEY,k TEXT DEFAULT '{value}')") == "ok"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        db.execute("INSERT INTO foo DEFAULT VALUES")
        db.commit()
    with lock_worker(argv, path) as db:
        assert db("rows SELECT k FROM foo") == value
        assert db("DROP TABLE foo") == "ok"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]


def check_secure_delete(argv, directory):
    directory.mkdir()
    check_index_delete_splits(argv, directory)
    check_table_rebalance(argv, directory)
    with lock_worker(argv, ":memory:") as db:
        assert db("rows PRAGMA secure_delete") == "0"
        assert db("ATTACH ':memory:' AS a") == "ok"
        assert db("rows PRAGMA secure_delete(ON)") == db("rows PRAGMA a.secure_delete") == "1"
        assert db("ATTACH ':memory:' AS b") == "ok"
        assert db("rows PRAGMA b.secure_delete") == db("rows PRAGMA temp.secure_delete") == "1"
        assert db("rows PRAGMA a.secure_delete=OFF") == "0"
        assert db("rows PRAGMA b.secure_delete=FAST") == "2"
        assert db("PRAGMA secure_delete=bogus") == "error 1"
        assert db("rows PRAGMA main.secure_delete") == "1"
        assert db("rows PRAGMA a.secure_delete") == "0" and db("rows PRAGMA b.secure_delete") == "2"
        assert db("rows PRAGMA secure_delete=false") == db("rows PRAGMA b.secure_delete") == "0"
        rev = db("rows PRAGMA a.sweat_change_counter")
        assert db("CREATE TABLE a.t(n)") == "ok"
        assert int(db("rows PRAGMA a.sweat_change_counter")) == int(rev) + 1

    marker = b"deleted-overflow-27d9!"
    indexed = "deleted-index-738a"
    payload = marker * 10000
    for size, action in [(512, "DELETE FROM t WHERE id=1"), (4096, "DROP TABLE t"),
                         (65536, "UPDATE t SET b=NULL,k='new' WHERE id=1"), (4096, "DELETE FROM t")]:
        path = directory / f"{size}-{action.split()[0]}.db"
        wal = action == "DELETE FROM t"
        with closing(sqlite3.connect(path, isolation_level=None)) as stock:
            stock.execute(f"PRAGMA page_size={size}")
            stock.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY,b BLOB,k TEXT); CREATE INDEX ix ON t(k);")
            stock.execute("INSERT INTO t VALUES(1,?,?)", (payload, indexed))
            stock.execute("INSERT INTO t VALUES(2,X'01','keep')")
            if wal:
                assert stock.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        original = path.read_bytes()
        assert original.count(marker) > 1000 and original.count(indexed.encode()) == 2
        with lock_worker(argv, path) as db, lock_worker(argv, path) as peer:
            assert db("rows PRAGMA secure_delete=1") == "1" and peer("rows PRAGMA secure_delete") == "0"
            assert db("PRAGMA cache_size=4") == "ok"
            assert db("begin") == db(action) == db("rollback") == "ok"
            assert path.read_bytes() == original
            assert db("SAVEPOINT s") == db(action) == db("ROLLBACK TO s") == db("RELEASE s") == "ok"
            assert db("rows SELECT length(b) FROM t WHERE id=1") == str(len(payload))
            assert db(action) == "ok"
            if wal:
                assert marker in path.read_bytes()  # Earlier images survive until checkpoint.
                assert db("rows PRAGMA wal_checkpoint(TRUNCATE)") == "0"
                assert Path(str(path) + "-wal").stat().st_size == 0
            data = path.read_bytes()
            assert marker not in data and indexed.encode() not in data
        with closing(sqlite3.connect(path)) as stock:
            assert stock.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            if action != "DROP TABLE t" and not wal:
                assert stock.execute("SELECT b,k FROM t WHERE id=2").fetchone() == (b"\x01", "keep")


def check_attached_commit(argv, directory):
    tracer = shutil.which("strace")
    if not tracer:
        return
    directory.mkdir()
    a, b = directory / "a", directory / "b"
    for path in (a, b):
        with closing(sqlite3.connect(path)) as stock:
            stock.executescript("CREATE TABLE t(n); INSERT INTO t VALUES(1);")
    writer = """import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("ATTACH ? AS sibling", (sys.argv[2],))
db.executescript("BEGIN; UPDATE main.t SET n=2; UPDATE sibling.t SET n=3; COMMIT;")
"""
    # Interrupt a stock writer exactly at its multi-file commit decision.
    run_cmd([tracer, "-qq", "-o", str(directory / "trace"), "-e", "trace=unlink,unlinkat",
             "-e", "inject=unlink,unlinkat:signal=SIGKILL:when=1", sys.executable, "-B", "-c", writer, a, b],
            timeout=10)
    master, = directory.glob("a-mj*")
    children = [Path(str(path) + "-journal") for path in (a, b)]
    files = {path: path.read_bytes() for path in (a, b, *children, master)}
    for committed in (False, True):
        if committed:
            for path, data in files.items():
                if path != master:
                    path.write_bytes(data)
            master.unlink(missing_ok=True)
        for path, new_value in ((a, 2), (b, 3)):
            expected = new_value if committed else 1
            with lock_worker(argv, path) as sweat:
                assert sweat("rows SELECT n FROM t") == str(expected)
            with closing(sqlite3.connect(path)) as stock:
                assert stock.execute("SELECT n FROM t").fetchone() == (expected,)
                assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert all(not journal.exists() for journal in children)


def check_stock_journals(argv, path):
    check_attached_commit(argv, path.with_suffix(".attached"))
    source = Path(str(path) + ".source")
    journal = Path(str(path) + "-journal")
    original_rows = [(i, i, "a" * 200) for i in range(1, 181)]
    with closing(sqlite3.connect(source, isolation_level=None)) as stock:
        stock.executescript("PRAGMA page_size=512; CREATE TABLE t(id INTEGER PRIMARY KEY,n INTEGER,pad TEXT); BEGIN;")
        stock.executemany("INSERT INTO t VALUES(?,?,?)", original_rows)
        stock.execute("COMMIT")
        stock.executescript("PRAGMA cache_size=4; PRAGMA synchronous=FULL; BEGIN IMMEDIATE; "
                            "UPDATE t SET n=200,pad=replace(pad,'a','b');")
        # The stock writer is idle. Capture exactly the pages and journal segments
        # another connection would see if it had to recover this transaction.
        snapshot = source.read_bytes()
        log = Path(str(source) + "-journal").read_bytes()
        stock.execute("ROLLBACK")
        assert snapshot != source.read_bytes()
    magic = bytes.fromhex("d9d505f920a163d7")
    assert sum(log[i:i+8] == magic for i in range(0, len(log), 512)) > 1
    path.write_bytes(snapshot)
    # Compare both multi-file commit decisions using the same spilled journal.
    super_path = path.with_name(path.name + "-mj0123459ab")
    name = os.fsencode(super_path)
    footer = struct.pack(">I", (1 << 30) // 512 + 1) + name + struct.pack(">II", len(name), sum(name)) + magic
    super_path.write_bytes(os.fsencode(journal) + b"\0")
    journal.write_bytes(log + footer)
    with lock_worker(argv, path) as sweat:
        assert sweat("read") == "1"
    assert not journal.exists() and super_path.exists()
    with closing(sqlite3.connect(path)) as stock:
        assert stock.execute("SELECT * FROM t ORDER BY id").fetchall() == original_rows
        stock.execute("UPDATE t SET n=77 WHERE id=1")
        stock.commit()
    committed_image = path.read_bytes()
    super_path.unlink()
    journal.write_bytes(log + footer)
    with lock_worker(argv, path) as sweat:
        assert sweat("read") == "77"
    assert path.read_bytes() == committed_image and not journal.exists()
    path.write_bytes(snapshot)
    damaged = log + footer[:-16] + struct.pack(">II", len(name), sum(name) + 1) + magic
    journal.write_bytes(damaged)
    refused = run_cmd([*argv, path], input="", timeout=10)
    assert refused.returncode == 1 and path.read_bytes() == snapshot and journal.read_bytes() == damaged
    journal.write_bytes(log)
    with lock_worker(argv, path) as sweat:
        assert sweat("read") == "1"
    assert not journal.exists()
    with closing(sqlite3.connect(path, isolation_level=None)) as stock:
        assert stock.execute("SELECT * FROM t ORDER BY id").fetchall() == original_rows
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        for mode, value in [("TRUNCATE", 4), ("PERSIST", 8)]:
            assert stock.execute("PRAGMA journal_mode=" + mode).fetchone() == (mode.lower(),)
            stock.execute("UPDATE t SET n=? WHERE id=1", (value,))
            assert journal.exists()
            with lock_worker(argv, path) as sweat:
                assert sweat("read") == str(value)
                assert sweat("UPDATE t SET n=n+1 WHERE id=1") == "ok"
            assert stock.execute("SELECT n FROM t WHERE id=1").fetchone() == (value + 1,)


def check_lock_page_boundary(argv, path):
    # Isolate the allocation boundary with a sparse logical page count.
    # The empty space stands in for table pages already in use.
    page_size = 65536
    pages_before_lock = (1 << 30) // page_size
    with closing(sqlite3.connect(path)) as db:
        db.executescript("PRAGMA page_size=65536; CREATE TABLE t(id INTEGER PRIMARY KEY,n INTEGER);")
    with path.open("r+b") as db:
        db.seek(28)
        db.write(struct.pack(">I", pages_before_lock))
        db.truncate(1 << 30)
    with lock_worker(argv, path) as sweat:
        assert sweat("CREATE TABLE allocated(id INTEGER PRIMARY KEY)") == "ok"
        assert sweat("INSERT INTO allocated VALUES(7)") == "ok"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT rootpage FROM sqlite_schema WHERE name='allocated'").fetchone() == (
            pages_before_lock + 2,)
        assert db.execute("SELECT id FROM allocated").fetchone() == (7,)
    with path.open("rb") as db:
        db.seek(1 << 30)
        assert db.read(page_size) == bytes(page_size)


def check_instead_of_triggers(argv, path):
    """INSTEAD OF triggers on views, including view writes from trigger bodies, against stock SQLite."""
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as db:
        db.executescript("""
            CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT, g, x);
            CREATE TABLE log(m);
            INSERT INTO t(g, x) VALUES('a', 10), ('b', 20), ('b', 30);
            CREATE VIEW v AS SELECT id, g, x, x * 2 AS dbl FROM t;
            CREATE VIEW w AS SELECT g, count(*) AS n FROM t GROUP BY g;
        """)
    shutil.copyfile(reference, path)
    script = [
        "CREATE TRIGGER bad INSTEAD OF INSERT ON t BEGIN SELECT 1; END",
        "CREATE TRIGGER bad BEFORE INSERT ON v BEGIN SELECT 1; END",
        "INSERT INTO v VALUES(9, 'z', 1, 2)", "DELETE FROM v",
        "CREATE TRIGGER vi INSTEAD OF INSERT ON v BEGIN INSERT INTO t(g, x) VALUES(NEW.g, NEW.x); "
        "INSERT INTO log VALUES('ins ' || quote(NEW.id) || ' ' || quote(NEW.dbl)); END",
        "INSERT INTO v(g, x) VALUES('c', 1), ('d', 2)", "INSERT INTO v(g, x) SELECT g || '2', x FROM t WHERE x > 15",
        "INSERT INTO v VALUES(9, 'e', 3, 4) RETURNING g, x", "INSERT INTO v(nope) VALUES(1)", "INSERT INTO v VALUES(1)",
        "INSERT INTO v(g) VALUES(1) ON CONFLICT DO NOTHING", "INSERT INTO v DEFAULT VALUES",
        "CREATE TRIGGER vu INSTEAD OF UPDATE OF x ON v WHEN NEW.x <> OLD.x BEGIN UPDATE t SET x = NEW.x WHERE id = OLD.id; "
        "INSERT INTO log VALUES('upd ' || OLD.id || ' ' || OLD.dbl || '>' || NEW.dbl); END",
        "UPDATE v SET x = x + 1 WHERE g = 'b'", "UPDATE v SET g = 'nope'", "UPDATE v SET dbl = 0", "UPDATE v SET nope = 0",
        "UPDATE OR IGNORE v SET x = x + 1 WHERE g = 'b' RETURNING id, x",
        "CREATE TRIGGER vd INSTEAD OF DELETE ON v BEGIN SELECT RAISE(IGNORE) WHERE OLD.id = 1; "
        "DELETE FROM t WHERE id = OLD.id; INSERT INTO log VALUES('del ' || OLD.id); END",
        "DELETE FROM v WHERE g = 'c' RETURNING id", "DELETE FROM v WHERE id < 2",
        "CREATE TRIGGER wu INSTEAD OF UPDATE ON w BEGIN UPDATE v SET x = 99 WHERE g = OLD.g; END",
        "UPDATE w SET n = 0 WHERE g LIKE 'b%'",
        "CREATE TRIGGER wd INSTEAD OF DELETE ON w BEGIN SELECT RAISE(ABORT, 'locked') WHERE OLD.g = 'a'; END",
        "DELETE FROM w", "BEGIN", "INSERT INTO v(g, x) VALUES('tx', 1)", "ROLLBACK",
        "CREATE TABLE s(a)",
        "CREATE TRIGGER st AFTER INSERT ON s BEGIN INSERT INTO v(g, x) VALUES('s', NEW.a); DELETE FROM v WHERE x = -NEW.a; END",
        "INSERT INTO s VALUES(5)", "INSERT INTO s VALUES(-99)",
        "DROP VIEW w",
    ]
    queries = ("SELECT group_concat(id || ':' || g || ':' || x, ',') FROM (SELECT * FROM t ORDER BY id)",
               "SELECT coalesce(group_concat(m, ','), '') FROM (SELECT m FROM log ORDER BY rowid)",
               "SELECT group_concat(name, ',') FROM (SELECT name FROM sqlite_schema ORDER BY name)",
               "SELECT coalesce(group_concat(name || '=' || seq), '') FROM sqlite_sequence")
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in script:
            try:
                stock.execute(sql).fetchall()
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            assert sweat(("step " if "RETURNING" in sql else "") + sql) == expected, (sql, expected)
            counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
            assert sweat("counters") == "|".join(map(str, counters)), (sql, counters)
            for query in queries:
                want = "|".join(str(v) for v in stock.execute(query).fetchone())
                assert sweat("rows " + query) == want, (sql, query)
    # Programs written by std.sqlite stay executable by stock SQLite.
    with closing(sqlite3.connect(path)) as actual, closing(sqlite3.connect(reference)) as stock:
        for conn in (actual, stock):
            conn.execute("INSERT INTO v(g, x) VALUES('reopened', 7)")
            conn.execute("UPDATE v SET x = 8 WHERE g = 'reopened'")
        for query in ("SELECT * FROM t ORDER BY id", "SELECT m FROM log ORDER BY rowid",
                      "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY name"):
            assert list(actual.execute(query)) == list(stock.execute(query)), query
        assert actual.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_drop_column(argv, path):
    """ALTER TABLE DROP COLUMN rewrites rows and schema text exactly like stock SQLite."""
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as db:
        db.executescript("""
            CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT DEFAULT 'x' , c /*c*/ INT CHECK(c > 0), d UNIQUE,
                           e REFERENCES p(id), f, h, CONSTRAINT k CHECK(h <> 9));
            CREATE INDEX tf ON t(f);
            CREATE VIEW v AS SELECT h FROM t;
            CREATE VIEW vq AS SELECT q.h, x.b FROM t AS q, (SELECT 1 AS b) x;
            CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT new.b; END;
            CREATE TRIGGER tu AFTER UPDATE OF e ON t BEGIN SELECT 1; END;
            CREATE TABLE w(x TEXT, k INT, y BLOB, z, PRIMARY KEY(k DESC, x)) WITHOUT ROWID;
            CREATE INDEX wz ON w(z);
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400)
            INSERT INTO t(b, c, d, e, f, h) SELECT 'b' || i, i, i, i, i % 7, 1000 + i FROM n;
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400)
            INSERT INTO w SELECT 'x' || i, i % 37, zeroblob(40 + i % 50), i FROM n;
        """)
    shutil.copyfile(reference, path)
    before = Path(path).read_bytes()
    with lock_worker(argv, path) as sweat:
        for sql in ("BEGIN", "ALTER TABLE t DROP COLUMN c", "ALTER TABLE w DROP COLUMN y", "ROLLBACK"):
            assert sweat(sql) == "ok", sql
    assert Path(path).read_bytes() == before
    assert not Path(str(path) + "-journal").exists()
    script = [
        "ALTER TABLE t DROP COLUMN a", "ALTER TABLE t DROP COLUMN d", "ALTER TABLE t DROP COLUMN zz",
        "ALTER TABLE t DROP COLUMN f", "ALTER TABLE t DROP COLUMN h", "ALTER TABLE t DROP COLUMN b",
        "ALTER TABLE v DROP COLUMN h", "ALTER TABLE nope DROP COLUMN h", "ALTER TABLE w DROP COLUMN k",
        "ALTER TABLE t DROP COLUMN \"C\"", "ALTER TABLE t DROP e", "ALTER TABLE w DROP COLUMN y",
        "INSERT INTO t(b, d, f, h) VALUES('new', -1, 0, 0)", "INSERT INTO w VALUES('new', 1, 2)",
        "DROP TRIGGER tr", "ALTER TABLE t DROP COLUMN b",
    ]
    queries = ("SELECT group_concat(replace(sql, char(10), '~'), ';') FROM (SELECT sql FROM sqlite_schema WHERE sql NOT NULL ORDER BY name)",
               "SELECT count(*) || ':' || total(f) || ':' || max(h) || ':' || total(d) FROM t",
               "SELECT count(*) || ':' || total(z) FROM w WHERE z BETWEEN 10 AND 200",
               "SELECT group_concat(name, ',') FROM pragma_table_info('w')")
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in script:
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            assert sweat(sql) == expected, (sql, expected)
            for query in queries[:3]:
                want = "|".join(str(v) for v in stock.execute(query).fetchone())
                assert sweat("rows " + query) == want, (sql, query)
        assert sweat("rows PRAGMA integrity_check") == "ok"
    with closing(sqlite3.connect(path)) as actual, closing(sqlite3.connect(reference)) as stock:
        assert actual.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        for query in ("SELECT * FROM t ORDER BY rowid", "SELECT * FROM w ORDER BY k DESC, x", queries[0], queries[3]):
            assert list(actual.execute(query)) == list(stock.execute(query)), query


def check_savepoints(argv, path):
    """SAVEPOINT / RELEASE / ROLLBACK TO against stock SQLite, including page splits and schema changes."""
    blob = "zeroblob(700)"
    script = [
        "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT, b BLOB)", "CREATE INDEX t_v ON t(v)",
        f"INSERT INTO t SELECT value, 'v' || value, {blob} FROM (WITH RECURSIVE s(value) AS (SELECT 1 UNION ALL SELECT value + 1 FROM s WHERE value < 40) SELECT value FROM s)",
        "RELEASE missing", "ROLLBACK TO missing",
        "SAVEPOINT outer_sp", f"INSERT INTO t SELECT value, 'w' || value, {blob} FROM (WITH RECURSIVE s(value) AS (SELECT 100 UNION ALL SELECT value + 1 FROM s WHERE value < 160) SELECT value FROM s)",
        "SAVEPOINT inner_sp", "DELETE FROM t WHERE id % 3 = 0", "CREATE TABLE extra(x)", "INSERT INTO extra VALUES(1)",
        "ROLLBACK TO inner_sp", "SELECT count(*) FROM extra", "UPDATE t SET v = upper(v) WHERE id < 20",
        "ROLLBACK TO INNER_SP", "SAVEPOINT inner_sp", "INSERT INTO t VALUES(500, 'x', NULL)", "RELEASE outer_sp",
        "ROLLBACK TO inner_sp", "BEGIN", "SAVEPOINT a", f"INSERT INTO t SELECT value, 'q', {blob} FROM (WITH RECURSIVE s(value) AS (SELECT 200 UNION ALL SELECT value + 1 FROM s WHERE value < 260) SELECT value FROM s)",
        "SAVEPOINT b", "DROP INDEX t_v", "ROLLBACK TO a", "SAVEPOINT a", "DELETE FROM t WHERE id > 120",
        "RELEASE a", "SAVEPOINT c", "INSERT INTO t VALUES(700, 'c', NULL)", "ROLLBACK", "SAVEPOINT x",
        "INSERT INTO t VALUES(800, 'x', NULL)", "ROLLBACK TRANSACTION TO SAVEPOINT x", "INSERT INTO t VALUES(801, 'y', NULL)",
        "RELEASE SAVEPOINT x", "SAVEPOINT tail", "INSERT INTO t VALUES(900, 'tail', NULL)", "COMMIT", "RELEASE tail",
    ]
    queries = ("SELECT count(*) || ':' || coalesce(sum(id), 0) || ':' || coalesce(group_concat(v), '') FROM (SELECT * FROM t ORDER BY id)",
               "SELECT group_concat(name) FROM (SELECT name FROM sqlite_schema ORDER BY name)",
               "SELECT count(*) FROM t WHERE v > 'v2'")
    with lock_worker(argv, path) as sweat, closing(sqlite3.connect(":memory:", isolation_level=None)) as stock:
        for sql in script:
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            assert sweat(sql) == expected, (sql, expected)
            counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
            assert sweat("counters") == "|".join(map(str, counters)), (sql, counters)
            for query in queries:
                try:
                    want = "|".join(str(v) for v in stock.execute(query).fetchone())
                except sqlite3.Error:
                    continue
                assert sweat("rows " + query) == want, (sql, query)
            assert sweat("rows PRAGMA integrity_check") == "ok", sql
    if str(path) == ":memory:":
        return
    with closing(sqlite3.connect(path)) as actual:
        assert actual.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert actual.execute("SELECT count(*), sum(id) FROM t").fetchone()[0] > 0
    before = Path(path).read_bytes()
    with lock_worker(argv, path) as sweat:
        for sql in ("SAVEPOINT s", "DELETE FROM t", "CREATE TABLE gone(x)", "ROLLBACK TO s", "RELEASE s"):
            assert sweat(sql) == "ok", sql
    assert Path(path).read_bytes() == before
    assert not Path(str(path) + "-journal").exists()


def check_statement_rollback(argv, path):
    """Compare each statement's result, transaction state and counters with SQLite."""
    with lock_worker(argv, path) as sweat, closing(sqlite3.connect(":memory:", isolation_level=None)) as stock:
        def rows(sql):
            expected = "|".join(str(row[0]) for row in stock.execute(sql))
            actual = sweat("rows " + sql)
            assert actual == expected, (sql, actual[:250], expected[:250])

        def execute(sql, prepared=False):
            try:
                stock.execute(sql).fetchall()
                expected = "ok"
            except sqlite3.Error as error:
                expected = f"error {error.sqlite_errorcode & 255}"
            actual = sweat(("step " if prepared else "") + sql)
            assert actual == expected, (sql[:240], actual, expected)
            assert sweat("active") == ("yes" if stock.in_transaction else "no"), sql
            counters = stock.execute("SELECT changes(), total_changes(), last_insert_rowid()").fetchone()
            assert sweat("counters") == "|".join(map(str, counters)), (sql[:240], sweat("counters"), counters)

        execute("CREATE TABLE t(id INTEGER PRIMARY KEY,n INTEGER NOT NULL DEFAULT 0)")
        execute("CREATE UNIQUE INDEX idx_n ON t(n)")
        select_rows = "SELECT printf('%d/%d',id,n) FROM t ORDER BY id"
        for mode in ("", "OR ABORT", "OR FAIL", "OR ROLLBACK", "OR IGNORE", "OR REPLACE"):
            for explicit in (False, True):
                execute("DELETE FROM t")
                execute("INSERT INTO t VALUES(8,8)")
                if explicit:
                    execute("BEGIN")
                execute("INSERT INTO t VALUES(9,9)", prepared=True)
                execute(f"INSERT {mode} INTO t VALUES(17,17),(18,8),(19,19)", prepared=True)
                rows(select_rows)
                if stock.in_transaction:
                    execute("COMMIT")
                rows(select_rows)

        for sql in (
            "INSERT INTO t SELECT id+20,CASE id WHEN 9 THEN 8 ELSE id+20 END FROM t ORDER BY id",
            "UPDATE t SET n=CASE id WHEN 8 THEN 11 ELSE 11 END",
            "UPDATE OR FAIL t SET n=11",
            "DELETE FROM t RETURNING abs(CASE id WHEN 9 THEN -9223372036854775808 ELSE 0 END)",
            "INSERT OR FAIL INTO t VALUES(15,15),(16,8) ON CONFLICT(n) DO UPDATE SET id=9",
            "INSERT INTO t VALUES(15,15),(16,8) ON CONFLICT(n) DO UPDATE SET n=11",
            "INSERT OR FAIL INTO t VALUES(15,15),('invalid',16)",
        ):
            execute("DELETE FROM t")
            execute("INSERT INTO t VALUES(8,8)")
            execute("BEGIN")
            execute("INSERT INTO t VALUES(9,9)")
            execute(sql)
            rows(select_rows)
            execute("ROLLBACK")
            rows(select_rows)

        for sql in (
            "INSERT INTO t VALUES(15,15),(16,8) ON CONFLICT(id) DO NOTHING",
            "INSERT OR IGNORE INTO t VALUES(16,8) ON CONFLICT(n) DO UPDATE SET n=11",
            "INSERT OR REPLACE INTO t VALUES(9,8) ON CONFLICT(n) DO UPDATE SET n=11",
            "INSERT INTO t VALUES(8,9) ON CONFLICT(n) DO UPDATE SET n=11",
            "INSERT INTO t VALUES(16,8) ON CONFLICT(n,id) DO NOTHING",
            "INSERT INTO t VALUES(16,8) ON CONFLICT(n,n) DO NOTHING",
            "INSERT INTO t VALUES(14,NULL),(15,15)",
            "INSERT OR REPLACE INTO t VALUES(14,NULL)",
            "UPDATE OR REPLACE t SET n=NULL",
            "UPDATE OR REPLACE t SET id=9 WHERE id IN (8,9)",
            "UPDATE OR FAIL t SET id=CASE id WHEN 8 THEN 17 ELSE NULL END",
            "INSERT OR ROLLBACK INTO t VALUES(12,12),(13,8) ON CONFLICT(n) DO UPDATE SET rowid=9",
        ):
            execute("DELETE FROM t")
            execute("INSERT INTO t VALUES(8,8),(9,9)")
            execute("BEGIN")
            execute(sql, prepared=True)
            rows(select_rows)
            if stock.in_transaction:
                execute("COMMIT")

        execute("CREATE TABLE keys(id INTEGER PRIMARY KEY,n TEXT UNIQUE)")
        execute("INSERT INTO keys(id,rowid,n) VALUES(5,6,'a')", prepared=True)
        execute("INSERT INTO keys(rowid,id,n) VALUES(7,8,'b')")
        execute("INSERT INTO keys(_rowid_,n) SELECT 90,'c'")
        execute("DELETE FROM keys WHERE id=90")
        execute("INSERT INTO keys(oid,n) VALUES(NULL,'c')")
        execute("UPDATE keys SET oid=25 WHERE n='b'")
        execute("UPDATE keys SET oid=1.5 WHERE n='b'")
        execute("INSERT INTO keys(rowid,n) VALUES('no','x')")
        execute("INSERT INTO keys VALUES(-9223372036854775808,'min')")
        execute("INSERT INTO keys VALUES(12,'min')")
        rows("SELECT printf('%d/%s',id,n) FROM keys ORDER BY id")
        execute("CREATE TABLE hidden(n TEXT)")
        execute("INSERT INTO hidden(rowid,n) VALUES(-3,'a'),(NULL,'b')")
        execute("INSERT INTO hidden(rowid,n) SELECT '5','c'")
        execute("UPDATE hidden SET _rowid_=NULL")
        execute("INSERT INTO hidden(rowid,n) VALUES(3.5,'x')", prepared=True)
        rows("SELECT printf('%d/%s',rowid,n) FROM hidden ORDER BY rowid")
        execute("CREATE TABLE maxpk(id INTEGER PRIMARY KEY)")
        execute("INSERT INTO maxpk VALUES(9223372036854775807)")
        # Both engines choose a free random positive ID. Compare the contract.
        stock.execute("INSERT INTO maxpk DEFAULT VALUES")
        assert sweat("INSERT INTO maxpk DEFAULT VALUES") == "ok"
        rows("SELECT count(*) FROM maxpk WHERE id>0 AND id<9223372036854775807")
        # Reestablish the same last_insert_rowid before comparing counters again.
        execute("INSERT INTO hidden(rowid,n) VALUES(23,'reset')")

        execute("CREATE TABLE seq_items(id INTEGER PRIMARY KEY AUTOINCREMENT,n TEXT NOT NULL UNIQUE)")
        seq_query = "SELECT printf('%s/%d',name,seq) FROM sqlite_sequence ORDER BY name"
        for sql in (
            "INSERT INTO seq_items(n) SELECT 'unused' WHERE 0",
            "INSERT INTO seq_items(n) VALUES('a'),('b')",
            "DELETE FROM seq_items WHERE n='b'",
            "INSERT INTO seq_items(n) VALUES('c')",
            "INSERT OR IGNORE INTO seq_items(n) VALUES(NULL),('a'),('d')",
            "BEGIN",
            "INSERT OR FAIL INTO seq_items(n) VALUES('e'),('a')",
            "INSERT INTO seq_items(n) VALUES('f'),('a')",
            "INSERT INTO seq_items(id,n) VALUES(55,'a') ON CONFLICT(n) DO UPDATE SET n='a'",
            "INSERT INTO seq_items(n) VALUES('g')",
            "ROLLBACK",
            "UPDATE seq_items SET id=40 WHERE n='a'",
            "INSERT INTO seq_items(n) VALUES('h')",
            "BEGIN",
            "INSERT INTO seq_items VALUES(9223372036854775807,'limit')",
            "INSERT INTO seq_items(n) VALUES('exhausted')",
            "DROP TABLE seq_items",
        ):
            execute(sql, prepared=sql.startswith("INSERT"))
            rows(seq_query)
            if not sql.startswith("DROP"):
                rows("SELECT printf('%d/%s',id,n) FROM seq_items ORDER BY id")

        # Free pages and then reuse them for overflow records and index splits.
        # A late duplicate must restore the previous statement's pages and schema.
        execute("CREATE TABLE bulk_t(id INTEGER PRIMARY KEY,k INTEGER,pad TEXT)")
        execute("CREATE INDEX bulk_k ON bulk_t(k)")
        populate = ",".join(f"({i},{i},hex(zeroblob(1024)))" for i in range(1, 43))
        execute("INSERT INTO bulk_t VALUES" + populate)
        execute("DELETE FROM bulk_t WHERE id>2")
        execute("BEGIN")
        execute("CREATE TABLE earlier(id INTEGER PRIMARY KEY)")
        execute("INSERT INTO earlier VALUES(7)")
        before = {name: sweat("rows PRAGMA " + name) for name in ("page_count", "freelist_count")}
        execute("INSERT INTO bulk_t VALUES" + populate[populate.index("(3,3,"):] + ",(2,2,'late')")
        assert before == {name: sweat("rows PRAGMA " + name) for name in before}
        rows("SELECT printf('%d/%d/%d',id,k,length(pad)) FROM bulk_t ORDER BY id")
        execute("INSERT INTO bulk_t VALUES(3,2,'duplicate')")
        execute("CREATE UNIQUE INDEX bad_idx ON bulk_t(k)")
        execute("COMMIT")
        rows("SELECT id FROM earlier")
        rows("SELECT id FROM bulk_t WHERE k=2 ORDER BY id")
        rows("PRAGMA integrity_check")
        if path != ":memory:":
            with closing(sqlite3.connect(path)) as reopened:
                assert reopened.execute("PRAGMA integrity_check").fetchone() == ("ok",)
                assert reopened.execute("SELECT * FROM bulk_t ORDER BY id").fetchall() == stock.execute(
                    "SELECT * FROM bulk_t ORDER BY id").fetchall()
                assert reopened.execute("SELECT id FROM earlier").fetchall() == [(7,)]
                assert reopened.execute("SELECT COUNT(*) FROM sqlite_schema WHERE name='bad_idx'").fetchone() == (0,)


def check_leaf_append_rollback(argv, directory):
    for page_size in (512, 4096, 65536):
        seed = directory / f"seed-{page_size}.db"
        with closing(sqlite3.connect(seed)) as stock:
            stock.executescript(f"PRAGMA page_size={page_size}; CREATE TABLE t(id INTEGER PRIMARY KEY, n TEXT UNIQUE);")
        images = []
        for abort in (False, True):
            path = directory / f"append-{page_size}-{abort}.db"
            shutil.copyfile(seed, path)
            with lock_worker(argv, path) as sweat:
                assert sweat("BEGIN") == "ok"
                assert sweat("INSERT INTO t VALUES(1,'before')") == "ok"
                if abort:
                    # Fail after the append and again after subsequent appends and splits.
                    sql = "INSERT INTO t VALUES(2,'undo') RETURNING abs(-9223372036854775808)"
                    assert sweat("step " + sql) == "error 1"
                    values = ",".join(f"({n},'{n:04d}" + "x" * 256 + "')" for n in range(2, 322))
                    assert sweat("INSERT INTO t VALUES" + values + ",(322,'before')") == "error 19"
                    assert sweat("rows SELECT n FROM t ORDER BY id") == "before"
                assert sweat("INSERT INTO t VALUES(4,'after')") == "ok"
                assert sweat("COMMIT") == "ok"
            with closing(sqlite3.connect(path)) as stock:
                assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
                assert stock.execute("SELECT n FROM t ORDER BY id").fetchall() == [("before",), ("after",)]
            images.append(path.read_bytes())
        assert images[0] == images[1], f"aborted writes changed the committed {page_size}-byte page image"


def check_fk_depth(argv, path):
    # Both backends must finish at SQLite's depth limit and roll back above it.
    with closing(sqlite3.connect(path)) as seed:
        seed.executescript("""
            CREATE TABLE chain(k INTEGER, id INTEGER, prev INTEGER, PRIMARY KEY(k,id),
                FOREIGN KEY(k,prev) REFERENCES chain(k,id) ON UPDATE CASCADE ON DELETE CASCADE);
            CREATE INDEX children ON chain(k,prev);
        """)
        seed.executemany("INSERT INTO chain VALUES(1,?,?)",
                         ((i, i - 1 if i > 1 else None) for i in range(1, 1002)))
        seed.commit()
    with lock_worker(argv, path) as sweat:
        assert sweat("PRAGMA foreign_keys=ON") == "ok"
        assert sweat("UPDATE chain SET k=2 WHERE id=1") == "error 1"
        assert sweat("DELETE FROM chain WHERE id=1") == "error 1"
        assert sweat("rows SELECT count(*) FROM chain WHERE k=1") == "1001"
        assert sweat("DELETE FROM chain WHERE id=1001") == "ok"
        assert sweat("UPDATE chain SET k=2 WHERE id=1") == "ok"
        assert sweat("rows SELECT count(*) FROM chain WHERE k=2") == "1000"
        assert sweat("DELETE FROM chain WHERE id=1") == "ok"
        assert sweat("rows SELECT count(*) FROM chain") == "0"
    with closing(sqlite3.connect(path)) as stock:
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_fk_triggers(argv):
    with tempfile.TemporaryDirectory() as directory:
        reference = Path(directory) / "stock.db"
        path = Path(directory) / "sweat.db"
        with closing(sqlite3.connect(reference)) as stock:
            stock.executescript("""
                CREATE TABLE parent(k INTEGER PRIMARY KEY);
                CREATE TABLE source(k);
                CREATE TABLE sink(k REFERENCES parent ON DELETE CASCADE);
                CREATE TRIGGER copy AFTER INSERT ON source BEGIN INSERT INTO sink VALUES(NEW.k); END;
                CREATE TABLE repairs(k REFERENCES parent);
                CREATE TRIGGER satisfy AFTER INSERT ON repairs BEGIN INSERT INTO parent VALUES(NEW.k); END;
            """)
        shutil.copyfile(reference, path)
        with lock_worker(argv, path) as sweat, closing(sqlite3.connect(reference, isolation_level=None)) as stock:
            for sql in ("PRAGMA foreign_keys=ON", "INSERT INTO source VALUES(4)",
                        "INSERT INTO repairs VALUES(4)", "INSERT INTO source VALUES(4)", "BEGIN",
                        "PRAGMA defer_foreign_keys=ON", "INSERT INTO source VALUES(5)", "COMMIT",
                        "INSERT INTO parent VALUES(5)", "COMMIT", "DELETE FROM parent WHERE k=5"):
                try:
                    stock.execute(sql)
                    expected = "ok"
                except sqlite3.Error as error:
                    expected = f"error {error.sqlite_errorcode & 255}"
                assert (got := sweat("step " + sql)) == expected, (sql, got, expected)
                assert sweat("active") == ("yes" if stock.in_transaction else "no")
                for table in ("source", "sink", "repairs", "parent"):
                    query = f"SELECT k FROM {table} ORDER BY k"
                    assert sweat("rows " + query) == "|".join(str(row[0]) for row in stock.execute(query)), (sql, table)
                counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
                assert sweat("counters") == "|".join(map(str, counters)), (sql, counters)
        with closing(sqlite3.connect(path)) as check:
            assert not check.execute("PRAGMA foreign_key_check").fetchall()
            assert check.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_foreign_keys(argv, path):
    check_fk_triggers(argv)
    if str(path) != ":memory:":
        check_fk_depth(argv, Path(str(path) + ".depth"))
    with lock_worker(argv, path) as sweat, closing(sqlite3.connect(":memory:", isolation_level=None)) as stock:
        def execute(sql, prepared=False):
            try:
                stock.execute(sql).fetchall()
                expected = "ok"
            except sqlite3.Error as exc:
                expected = "error " + str(exc.sqlite_errorcode & 255)
            actual = sweat(("step " if prepared else "") + sql)
            assert actual == expected, (sql, actual, expected)
            assert sweat("active") == ("yes" if stock.in_transaction else "no"), sql

        def rows(sql):
            expected = "|".join(str(x[0]) for x in stock.execute(sql))
            assert sweat("rows " + sql) == expected, sql

        def matrix(sql):
            expected = "|".join(",".join("NULL" if v is None else str(v) for v in row)
                                for row in stock.execute(sql))
            actual = sweat("matrix " + sql)
            assert actual == expected, (sql, actual, expected)

        execute("CREATE TABLE p(id INTEGER PRIMARY KEY,k TEXT COLLATE NOCASE UNIQUE)")
        execute("CREATE TABLE c(id INTEGER PRIMARY KEY,n REFERENCES p,k TEXT,tag TEXT,FOREIGN KEY(k) REFERENCES p(k))")
        execute("INSERT INTO c VALUES(1,91,NULL,'old')")
        execute("INSERT INTO c VALUES(0,88,'missing','old')")
        matrix("PRAGMA foreign_key_check(c)")
        execute("DELETE FROM c WHERE id=0")
        rows("PRAGMA foreign_keys")
        execute("BEGIN")
        execute("PRAGMA foreign_keys=ON")
        rows("PRAGMA foreign_keys")
        execute("COMMIT")
        execute("PRAGMA foreign_keys=ON")
        rows("PRAGMA foreign_keys")
        execute("UPDATE c SET tag='kept'")
        execute("UPDATE c SET n=n")
        execute("INSERT INTO p VALUES(7,'Alpha')")
        execute("INSERT INTO c VALUES(2,'007','aLPHA','ok')", True)
        execute("INSERT INTO c VALUES(3,NULL,NULL,'null')", True)
        execute("CREATE INDEX c_n ON c(n)")
        execute("CREATE INDEX c_k ON c(k COLLATE NOCASE DESC,id)")
        execute("UPDATE p SET k='ALPHA' WHERE id=7")
        execute("UPDATE p SET id=9 WHERE id=7")
        execute("UPDATE p SET k='beta' WHERE id=7")
        execute("DELETE FROM p WHERE id=7")
        execute("DELETE FROM p")
        execute("DROP TABLE p")
        for policy in ("", "OR ABORT", "OR FAIL", "OR IGNORE", "OR ROLLBACK", "OR REPLACE"):
            execute("BEGIN")
            execute("PRAGMA foreign_keys=OFF")
            rows("PRAGMA foreign_keys")
            execute(f"INSERT {policy} INTO c VALUES(4,7,'alpha','first'),(5,8,'alpha','bad')", True)
            rows("SELECT id FROM c ORDER BY id")
            execute("ROLLBACK")
        execute("INSERT INTO c VALUES(2,7,'alpha','same') ON CONFLICT(id) DO UPDATE SET n=12")
        execute("INSERT OR REPLACE INTO p VALUES(7,'Alpha')")
        execute("DELETE FROM c WHERE id=2")
        execute("UPDATE p SET k='beta' WHERE id=7")
        execute("DELETE FROM p WHERE id=7")
        execute("CREATE TABLE tree(id INTEGER PRIMARY KEY,parent REFERENCES tree)")
        execute("INSERT INTO tree VALUES(1,2),(2,2)")
        execute("INSERT INTO tree VALUES(3,3)")
        execute("DELETE FROM tree WHERE id IN (1,2,3)")
        execute("INSERT INTO tree VALUES(4,5),(5,5)")
        execute("DROP TABLE tree")
        matrix("PRAGMA foreign_key_list(c)")
        matrix("PRAGMA foreign_key_check(c)")
        execute("CREATE TABLE badname(n, FOREIGN KEY(missing) REFERENCES p(id))")
        execute("CREATE TABLE deferrable_child(x REFERENCES p(id) DEFERRABLE INITIALLY DEFERRED)")
        execute("INSERT INTO deferrable_child VALUES(9)")
        execute("CREATE TABLE cascaded(x REFERENCES p(id) ON DELETE CASCADE)")
        execute("INSERT INTO cascaded VALUES(7)")
        execute("PRAGMA defer_foreign_keys=ON")
        rows("PRAGMA defer_foreign_keys")
        execute("PRAGMA defer_foreign_keys=OFF")
        execute("CREATE TABLE fp(k INTEGER PRIMARY KEY, tag TEXT COLLATE NOCASE UNIQUE)")
        execute("CREATE TABLE fc(id INTEGER PRIMARY KEY,k REFERENCES fp(k) ON UPDATE CASCADE ON DELETE SET NULL)")
        execute("CREATE TABLE fd(id INTEGER PRIMARY KEY,k DEFAULT 0 REFERENCES fp(k) ON UPDATE SET DEFAULT ON DELETE SET DEFAULT)")
        execute("CREATE TABLE fs(id INTEGER PRIMARY KEY,k REFERENCES fp(k) ON DELETE CASCADE)")
        execute("CREATE TABLE fg(id INTEGER PRIMARY KEY,k REFERENCES fs(id) ON DELETE CASCADE)")
        execute("INSERT INTO fp VALUES(0,'z'),(1,'a'),(2,'b')")
        execute("INSERT INTO fc VALUES(7,'001'),(8,2)")
        execute("INSERT INTO fd VALUES(7,1),(8,2)")
        execute("INSERT INTO fs VALUES(7,1),(8,2)")
        execute("INSERT INTO fg VALUES(71,7),(81,8)")
        execute("BEGIN")
        execute("UPDATE fp SET k=9 WHERE k=1")
        matrix("SELECT * FROM fc ORDER BY id")
        matrix("SELECT * FROM fd ORDER BY id")
        execute("DELETE FROM fp WHERE k=2")
        matrix("SELECT * FROM fs ORDER BY id")
        matrix("SELECT * FROM fg ORDER BY id")
        matrix("SELECT * FROM fc ORDER BY id")
        execute("ROLLBACK")
        execute("INSERT OR REPLACE INTO fp VALUES(1,'a')")
        matrix("SELECT * FROM fc ORDER BY id")
        matrix("SELECT * FROM fd ORDER BY id")
        matrix("SELECT * FROM fs ORDER BY id")
        matrix("SELECT * FROM fg ORDER BY id")
        execute("DELETE FROM fp WHERE k=0")
        execute("CREATE TABLE fcomp(a TEXT COLLATE NOCASE,b INTEGER,PRIMARY KEY(b,a)) WITHOUT ROWID")
        execute("CREATE TABLE fchild(id INTEGER,x,y,PRIMARY KEY(id,x),FOREIGN KEY(x,y) REFERENCES fcomp(a,b) ON UPDATE CASCADE ON DELETE CASCADE) WITHOUT ROWID")
        execute("CREATE INDEX fchild_idx ON fchild(y)")
        execute("INSERT INTO fcomp VALUES('One',1)")
        execute("INSERT INTO fchild VALUES(8,'oNe','001'),(9,'ONE',1)")
        execute("UPDATE fcomp SET a='ONE'")
        matrix("SELECT * FROM fchild ORDER BY id")
        execute("UPDATE fcomp SET a='Two',b=8")
        matrix("SELECT * FROM fchild ORDER BY id")
        execute("DROP TABLE fcomp")
        matrix("SELECT * FROM fchild ORDER BY id")
        execute("UPDATE fchild SET y=1 WHERE id=8")
        execute("UPDATE fcomp SET a='Two',b=8")
        matrix("SELECT * FROM fchild ORDER BY id")
        execute("DROP TABLE fcomp")
        matrix("SELECT * FROM fchild ORDER BY id")
        execute("CREATE TABLE frest(k REFERENCES fp ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED)")
        execute("INSERT INTO frest VALUES(2)")
        execute("BEGIN")
        execute("DELETE FROM fp WHERE k=2")
        execute("PRAGMA defer_foreign_keys=ON")
        execute("DELETE FROM fp WHERE k=2")
        execute("COMMIT")
        execute("INSERT INTO fp VALUES(2,'repaired')")
        execute("COMMIT")
        rows("PRAGMA defer_foreign_keys")
        execute("CREATE TABLE expr_default(k DEFAULT (40+2) REFERENCES fp(k) ON DELETE SET DEFAULT)")
        execute("INSERT INTO fp VALUES(41,'p41'),(42,'p42')")
        execute("INSERT INTO expr_default VALUES(41)")
        execute("DELETE FROM fp WHERE k=41")
        matrix("SELECT * FROM expr_default")
        execute("PRAGMA defer_foreign_keys=ON")
        rows("SELECT 1")
        rows("PRAGMA defer_foreign_keys")
        rows("SELECT (SELECT count(*) FROM fp)")
        rows("PRAGMA defer_foreign_keys")
        execute("CREATE TABLE freal(k REAL UNIQUE)")
        execute("CREATE TABLE fprecise(k REFERENCES freal(k))")
        execute("INSERT INTO freal VALUES(9007199254740992)")
        execute("INSERT INTO fprecise VALUES(9007199254740992)")
        execute("INSERT INTO fprecise VALUES(9007199254740993)")
        execute("INSERT INTO fprecise VALUES('9007199254740993')")
        execute("CREATE TABLE fdefer(x REFERENCES fp(k) DEFERRABLE INITIALLY DEFERRED)")
        execute("BEGIN")
        execute("INSERT INTO fdefer VALUES(80),(90)")
        execute("DELETE FROM fdefer WHERE x=80")
        execute("COMMIT")
        execute("INSERT INTO fp VALUES(90,'new')")
        execute("COMMIT")
        execute("BEGIN")
        execute("DELETE FROM fp WHERE k=90")
        execute("COMMIT")
        execute("ROLLBACK")
        execute("BEGIN")
        execute("PRAGMA defer_foreign_keys=ON")
        execute("INSERT INTO fc VALUES(61,70)")
        execute("UPDATE fc SET k=NULL WHERE id=61")
        execute("COMMIT")
        execute("BEGIN")
        execute("INSERT INTO fdefer VALUES(999)")
        execute("PRAGMA defer_foreign_keys=OFF")
        execute("COMMIT")
        for name, first, second in (("ca", "CASCADE", "RESTRICT"), ("re", "RESTRICT", "CASCADE")):
            execute(f"CREATE TABLE p_{name}(k INTEGER PRIMARY KEY)")
            execute(f"CREATE TABLE c_{name}(x REFERENCES p_{name} ON DELETE {first},y REFERENCES p_{name} ON DELETE {second})")
            execute(f"INSERT INTO p_{name} VALUES(3)")
            execute(f"INSERT INTO c_{name} VALUES(3,3)")
            execute(f"DELETE FROM p_{name}")
            matrix(f"SELECT * FROM c_{name}")
        execute("CREATE TABLE fsource(k INTEGER PRIMARY KEY)")
        execute("CREATE TABLE fdrop(k REFERENCES fsource DEFERRABLE INITIALLY DEFERRED)")
        execute("INSERT INTO fsource VALUES(40)")
        execute("INSERT INTO fdrop VALUES(40)")
        execute("BEGIN")
        execute("DROP TABLE fsource")
        execute("COMMIT")
        execute("CREATE TABLE fsource(k INTEGER PRIMARY KEY)")
        execute("INSERT INTO fsource VALUES(40)")
        execute("COMMIT")
        execute("CREATE TABLE cycle(id INTEGER PRIMARY KEY,p REFERENCES cycle(id) ON DELETE CASCADE ON UPDATE CASCADE)")
        execute("INSERT INTO cycle VALUES(1,2),(2,1),(3,2)")
        execute("UPDATE cycle SET id=4 WHERE id=2")
        matrix("SELECT * FROM cycle ORDER BY id")
        execute("DELETE FROM cycle")
        matrix("SELECT * FROM cycle")
        rows("SELECT changes()")
        execute("CREATE TABLE multiparent(a TEXT COLLATE NOCASE,b INTEGER,PRIMARY KEY(a,b))")
        execute("CREATE TABLE multichild(x INTEGER,y TEXT,z,FOREIGN KEY(x,y) REFERENCES multiparent(b,a))")
        execute("CREATE TABLE implicit_fk(x,y,FOREIGN KEY(x,y) REFERENCES multiparent)")
        execute("INSERT INTO multiparent VALUES('alpHa',42),('beta',12)")
        matrix("PRAGMA foreign_key_list(multichild)")
        execute("INSERT INTO multichild VALUES(73,'ALPHA',0)")
        execute("INSERT INTO multichild VALUES('042','ALPHA',1),(NULL,'orphan',2),(12,NULL,3)")
        execute("INSERT INTO implicit_fk VALUES('aLphA','42')")
        execute("UPDATE multiparent SET a='ALPHA' WHERE b=42")
        execute("DELETE FROM multiparent WHERE a='alpha'")
        execute("DELETE FROM implicit_fk")
        execute("UPDATE multichild SET z=9")
        execute("UPDATE multichild SET x=19 WHERE x=42")
        execute("CREATE INDEX multichild_key ON multichild(y COLLATE NOCASE DESC,x)")
        execute("DELETE FROM multiparent WHERE b=42")
        execute("UPDATE multichild SET x=12,y='Beta' WHERE x=42")
        execute("DELETE FROM multiparent WHERE b=42")
        execute("DROP TABLE multiparent")
        matrix("PRAGMA foreign_key_check(multichild)")
        execute("DELETE FROM multichild WHERE x=12")
        execute("DROP TABLE multiparent")
        matrix("PRAGMA foreign_key_check(multichild)")
        execute("CREATE TABLE self_pair(a,b,c,d,UNIQUE(a,b),FOREIGN KEY(c,d) REFERENCES self_pair(a,b))")
        execute("INSERT INTO self_pair VALUES(1,2,3,4),(3,4,1,2)")
        execute("DELETE FROM self_pair WHERE a=1")
        execute("DELETE FROM self_pair")
        execute("CREATE TABLE half_parent(a,b,UNIQUE(a))")
        execute("CREATE TABLE half_child(a,b,FOREIGN KEY(a,b) REFERENCES half_parent(a,b))")
        execute("INSERT INTO half_child VALUES(NULL,NULL)")
        execute("CREATE TABLE dangling(x REFERENCES absent)")
        execute("INSERT INTO dangling VALUES(NULL)")
        execute("CREATE TABLE kp(a TEXT COLLATE NOCASE,b INTEGER,n TEXT UNIQUE,PRIMARY KEY(b,a DESC)) WITHOUT ROWID")
        execute("CREATE TABLE kc(y TEXT,x INTEGER,tag TEXT PRIMARY KEY,FOREIGN KEY(y,x) REFERENCES kp(a,b)) WITHOUT ROWID")
        execute("CREATE TABLE rc(x REFERENCES kp(n))")
        execute("CREATE TABLE kr(id TEXT PRIMARY KEY,n REFERENCES p(id)) WITHOUT ROWID")
        execute("INSERT INTO kp VALUES('a',17,'token'),('b',19,'other')")
        execute("INSERT INTO kc VALUES('A','017','one'),(NULL,18,'two')")
        execute("INSERT INTO kc VALUES('c',17,'bad')")
        execute("INSERT INTO rc VALUES('token')")
        execute("INSERT INTO kr VALUES('bad',215)")
        execute("UPDATE kc SET x=19 WHERE tag='one'")
        execute("UPDATE kc SET tag='renamed' WHERE tag='one'")
        execute("UPDATE kp SET a='A' WHERE b=17")
        execute("UPDATE kp SET b=18 WHERE b=17")
        execute("UPDATE kp SET n='other2' WHERE b=17")
        execute("INSERT OR REPLACE INTO kp VALUES('c',23,'token')")
        execute("INSERT INTO kc VALUES('B',19,'renamed') ON CONFLICT(tag) DO UPDATE SET x=excluded.x")
        execute("DELETE FROM kp WHERE b=17")
        execute("DROP TABLE kp")
        execute("CREATE INDEX kc_probe ON kc(x,y COLLATE NOCASE)")
        execute("DELETE FROM kp WHERE b=17")
        rows("SELECT tag FROM kc ORDER BY tag")
        execute("PRAGMA foreign_keys=OFF")
        execute("INSERT INTO kc VALUES('C',99,'legacy')")
        execute("PRAGMA foreign_keys=ON")
        matrix("PRAGMA foreign_key_check(kc)")
        execute("DELETE FROM rc")
        execute("DELETE FROM kc WHERE tag='renamed'")
        execute("DELETE FROM kp WHERE b=17")
        execute("DROP TABLE kp")
        matrix("PRAGMA foreign_key_check(kc)")
        execute("CREATE TABLE keyed_self(a TEXT,b INTEGER,u TEXT,v INTEGER,PRIMARY KEY(a,b),FOREIGN KEY(u,v) REFERENCES keyed_self) WITHOUT ROWID")
        execute("INSERT INTO keyed_self VALUES('A',1,'B',2),('B',2,'A',1)")
        execute("INSERT INTO keyed_self VALUES('C',3,'D',4),('D',4,'z',0)")
        execute("DELETE FROM keyed_self WHERE a='A'")
        execute("DELETE FROM keyed_self")
        rows("SELECT a FROM keyed_self")
        execute("CREATE TABLE badparent(k TEXT COLLATE NOCASE)")
        execute("CREATE UNIQUE INDEX wrong_collation ON badparent(k COLLATE BINARY)")
        execute("CREATE TABLE mismatch(x REFERENCES badparent(k))")
        execute("INSERT INTO mismatch VALUES('x')")
        execute("CREATE TABLE ep(k TEXT)")
        execute("CREATE UNIQUE INDEX ep_expr ON ep(lower(k))")
        execute("CREATE UNIQUE INDEX ep_partial ON ep(k) WHERE k IS NOT NULL")
        execute("CREATE TABLE ec(k REFERENCES ep(k))")
        execute("INSERT INTO ec VALUES('a')")
        execute("CREATE TABLE skipped_parent(k TEXT PRIMARY KEY)")
        execute("CREATE TABLE skipped_child(k TEXT REFERENCES skipped_parent(k),flag INTEGER)")
        execute("CREATE INDEX child_expr ON skipped_child(lower(k))")
        execute("CREATE INDEX child_partial ON skipped_child(k) WHERE flag=1")
        execute("INSERT INTO skipped_parent VALUES('A')")
        execute("INSERT INTO skipped_child VALUES('A',0)")
        execute("DELETE FROM skipped_parent")
        execute("CREATE TABLE added(id INTEGER PRIMARY KEY)")
        execute("INSERT INTO added VALUES(1)")
        execute("ALTER TABLE added ADD COLUMN invalid INTEGER REFERENCES p DEFAULT 1")
        execute("ALTER TABLE added ADD COLUMN optional INTEGER REFERENCES p")
        rows("SELECT id FROM c ORDER BY id")
        rows("SELECT id FROM p ORDER BY id")
        if str(path) != ":memory:":
            with lock_worker(argv, path) as second:
                assert second("rows PRAGMA foreign_keys") == "0"
                assert second("INSERT INTO c VALUES(8,90,NULL,'legacy')") == "ok"
                assert sweat("rows PRAGMA foreign_keys") == "1"
            with closing(sqlite3.connect(path)) as reader:
                assert reader.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_header_compatibility(argv, path):
    with closing(sqlite3.connect(path)) as stock:
        stock.executescript("""PRAGMA page_size=512; CREATE TABLE t(n INTEGER PRIMARY KEY);
            PRAGMA application_id=19731026; PRAGMA default_cache_size=137;
            PRAGMA user_version=19; INSERT INTO t VALUES(1);""")
    rowid_path = Path(str(path) + ".rowids")
    edges = sorted({-2**63, -1, 0, 1, 2**63 - 1,
                    *(2**bits + delta for bits in range(7, 57, 7) for delta in (-1, 0, 1))})
    with closing(sqlite3.connect(rowid_path)) as stock:
        stock.execute("CREATE TABLE ids(id INTEGER PRIMARY KEY)")
        stock.executemany("INSERT INTO ids VALUES(?)", [(v,) for v in edges])
        stock.commit()
    with lock_worker(argv, rowid_path) as sweat:
        expected = "|".join(map(str, edges))
        assert sweat("rows SELECT id FROM ids ORDER BY id") == expected
        assert sweat("DELETE FROM ids") == "ok"
        assert sweat("INSERT INTO ids VALUES" + ",".join(f"({v})" for v in edges)) == "ok"
    with closing(sqlite3.connect(rowid_path)) as stock:
        assert [row[0] for row in stock.execute("SELECT id FROM ids ORDER BY id")] == edges
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)

    hard_link = Path(str(path) + ".link")
    os.link(path, hard_link)
    with lock_worker(argv, path) as sweat:
        assert sweat("BEGIN") == "ok" and sweat("INSERT INTO t VALUES(2)") == "ok"
        assert sweat("backup " + str(path)) == "error 1"
        assert sweat("backup " + str(hard_link)) == "error 1"
        assert path.samefile(hard_link)
        # Grow sqlite_schema beyond page 1 and copy a transaction's uncommitted image.
        for i in range(20):
            assert sweat(f"CREATE TABLE tbl_{i}(key TEXT PRIMARY KEY, description TEXT)") == "ok"
        assert sweat("backup") == "ok" and sweat("COMMIT") == "ok"
        assert sweat("PRAGMA auto_vacuum=FULL") == "error 1"
        assert sweat("rows PRAGMA auto_vacuum") == "0"
    for filename in (path, Path(str(path) + ".backup")):
        with closing(sqlite3.connect(filename)) as stock:
            assert stock.execute("PRAGMA application_id").fetchone() == (19731026,)
            assert stock.execute("PRAGMA default_cache_size").fetchone() == (137,)
            assert stock.execute("PRAGMA user_version").fetchone() == (19,)
            assert stock.execute("SELECT * FROM t").fetchall() == [(1,), (2,)]
            assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)

    damaged = Path(str(path) + ".overlap")
    with closing(sqlite3.connect(path)) as stock:
        root = stock.execute("SELECT rootpage FROM sqlite_schema WHERE name='t'").fetchone()[0]
    image = bytearray(path.read_bytes())
    leaf = (root - 1) * 512
    assert image[leaf] == 13
    # The content starts one byte inside the pointer array. All offsets are in the page.
    cells = int.from_bytes(image[leaf + 3:leaf + 5], "big")
    image[leaf + 5:leaf + 7] = (8 + 2 * cells - 1).to_bytes(2, "big")
    damaged.write_bytes(image)
    with lock_worker(argv, damaged) as sweat:
        assert sweat("rows SELECT n FROM t ORDER BY n") == "error 11"
    assert damaged.read_bytes() == image

    for mode, code in (("FULL", "1"), ("INCREMENTAL", "2")):
        source = Path(str(path) + "." + mode)
        with closing(sqlite3.connect(source)) as stock:
            stock.executescript(f"PRAGMA auto_vacuum={mode}; CREATE TABLE t(n INTEGER); INSERT INTO t VALUES(1);")
        original = source.read_bytes()
        with lock_worker(argv, source) as sweat:
            assert sweat("rows PRAGMA auto_vacuum") == code
            assert sweat("rows SELECT n FROM t") == "1"
            assert sweat("BEGIN IMMEDIATE") == "error 1"
            assert sweat("step INSERT INTO t VALUES(2)") == "error 1"
            assert sweat("backup") == "ok"
        assert source.read_bytes() == original == Path(str(source) + ".backup").read_bytes()

    cli = shutil.which("sqlite3")
    if cli:
        source = Path(str(path) + ".reserved")
        subprocess.run([cli, source], input=".filectrl reserve_bytes 16\nVACUUM; CREATE TABLE t(n); INSERT INTO t VALUES(1);",
                       text=True, capture_output=True, check=True)
        original = source.read_bytes()
        assert original[20] == 16
        with lock_worker(argv, source) as sweat:
            assert sweat("rows SELECT n FROM t") == "1" and sweat("INSERT INTO t VALUES(2)") == "error 1"
        assert source.read_bytes() == original

    # Older Sweat releases stored the AUTOINCREMENT declaration on a rowid table
    # without creating sqlite_sequence. Construct that exact catalog state.
    legacy = Path(str(path) + ".legacy")
    with closing(sqlite3.connect(legacy)) as stock:
        stock.executescript("""CREATE TABLE t(id INTEGER PRIMARY KEY); INSERT INTO t VALUES(10);
            CREATE TABLE u(id INTEGER PRIMARY KEY); INSERT INTO u VALUES(26);
            PRAGMA writable_schema=ON;
            UPDATE sqlite_schema SET sql=replace(sql,'INTEGER PRIMARY KEY','INTEGER PRIMARY KEY AUTOINCREMENT') WHERE name IN ('t','u');
            PRAGMA writable_schema=OFF;""")
    with lock_worker(argv, legacy) as sweat:
        assert sweat("DELETE FROM u") == "ok" and sweat("INSERT INTO u DEFAULT VALUES") == "ok"
        assert sweat("rows SELECT id FROM u") == "27"
        assert sweat("step INSERT INTO t DEFAULT VALUES") == "ok"
        assert sweat("rows SELECT seq FROM sqlite_sequence WHERE name='t'") == "11"
        assert sweat("DELETE FROM t") == "ok"
    with closing(sqlite3.connect(legacy)) as stock:
        stock.execute("INSERT INTO t DEFAULT VALUES")
        assert stock.execute("SELECT id FROM t").fetchone() == (12,)
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_vacuum(argv, path):
    with closing(sqlite3.connect(path)) as stock:
        stock.executescript("""
            PRAGMA page_size=1024; PRAGMA application_id=12345; PRAGMA user_version=91;
            CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT, k TEXT, b BLOB);
            CREATE INDEX indexed ON t(length(k),id DESC) WHERE id%2=1;
            CREATE VIEW names AS SELECT id,k FROM t;
            CREATE TABLE history(n); CREATE TRIGGER log AFTER DELETE ON t BEGIN INSERT INTO history VALUES(old.id); END;
        """)
        stock.executemany("INSERT INTO t(k,b) VALUES(?,?)", [(str(i), bytes([i % 256])*1400) for i in range(900)])
        stock.execute("DELETE FROM t WHERE id%5<>1")
        stock.commit()
        rows = stock.execute("SELECT * FROM t ORDER BY id").fetchall()
        assert stock.execute("PRAGMA freelist_count").fetchone()[0] > 400
    original_size, inode = path.stat().st_size, path.stat().st_ino
    if len(argv) == 1 and shutil.which("strace"):
        trace = path.with_suffix(".trace")
        # A scratch write fails before the source file or its journal is touched.
        original = path.read_bytes()
        result = run_cmd(["strace", "-qq", "-o", str(trace), "-e", "trace=pwrite64",
                          "-e", "inject=pwrite64:error=ENOSPC:when=1", *argv, path],
                         input="VACUUM\nrows SELECT count(*) FROM t\n", timeout=20)
        assert result.stdout.splitlines() == ["ready", "error 10", str(len(rows))]
        assert "ENOSPC" in trace.read_text() and path.read_bytes() == original
        assert not Path(str(path) + "-journal").exists()
        result = run_cmd(["strace", "-qq", "-o", str(trace), "-e", "trace=ftruncate",
                          "-e", "inject=ftruncate:error=EIO:when=1", *argv, path],
                         input="VACUUM\n", timeout=20)
        assert result.stdout.splitlines() == ["ready", "error 10"] and "INJECTED" in trace.read_text()
        with closing(sqlite3.connect(path)) as stock:
            assert stock.execute("SELECT * FROM t ORDER BY id").fetchall() == rows
            assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert stock.execute("PRAGMA freelist_count").fetchone()[0] > 400
        assert path.stat().st_size == original_size

        # The compacted file is already smaller at journal deletion. A process
        # death here must also restore the truncated tail when stock SQLite opens it.
        result = run_cmd(["strace", "-qq", "-o", str(trace), "-e", "trace=unlinkat",
                          "-e", "inject=unlinkat:signal=SIGKILL:when=1", *argv, path],
                         input="VACUUM\n", timeout=20)
        assert result.returncode != 0 and "SIGKILL" in trace.read_text()
        assert Path(str(path) + "-journal").exists() and path.stat().st_size < original_size
        with closing(sqlite3.connect(path)) as stock:
            assert stock.execute("SELECT * FROM t ORDER BY id").fetchall() == rows
            assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert path.stat().st_size == original_size
    with lock_worker(argv, path) as sweat:
        assert sweat("BEGIN") == "ok" and sweat("VACUUM") == "error 1" and sweat("ROLLBACK") == "ok"
        with closing(sqlite3.connect(path, isolation_level=None)) as reader:
            reader.execute("BEGIN")
            assert reader.execute("SELECT count(*) FROM t").fetchone() == (len(rows),)
            assert sweat("VACUUM") == "error 5"
            reader.execute("COMMIT")
        assert sweat("VACUUM") == "ok"
        assert sweat("rows PRAGMA freelist_count") == "0"
    assert path.stat().st_ino == inode and path.stat().st_size < original_size * 0.7
    with closing(sqlite3.connect(path)) as stock:
        assert stock.execute("SELECT * FROM t ORDER BY id").fetchall() == rows
        assert stock.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        for key, val in [("page_size", 1024), ("application_id", 12345), ("user_version", 91)]:
            assert stock.execute("PRAGMA " + key).fetchone() == (val,)
        assert stock.execute("SELECT count(*) FROM names").fetchone()[0] == len(rows)
        assert stock.execute("INSERT INTO t DEFAULT VALUES").lastrowid == 901
    with lock_worker(argv, ":memory:") as sweat:
        assert sweat("CREATE TABLE unused(n)") == "ok"
        assert sweat("CREATE TABLE kept(n)") == "ok"
        assert sweat("INSERT INTO kept VALUES(42)") == "ok"
        assert sweat("DROP TABLE unused") == "ok"
        assert sweat("PRAGMA user_version=71") == "ok"
        assert sweat("VACUUM") == "ok"
        assert sweat("rows SELECT n FROM kept") == "42"
        assert sweat("INSERT INTO kept VALUES(43)") == "ok"
        assert sweat("rows SELECT n FROM kept ORDER BY n") == "42|43"
        assert sweat("VACUUM") == "ok" and sweat("version") == "71"
        assert sweat("BEGIN") == "ok" and sweat("UPDATE kept SET n=0") == "ok"
        assert sweat("ROLLBACK") == "ok" and sweat("rows SELECT n FROM kept ORDER BY n") == "42|43"


def check_vacuum_memory(argv, path):
    with closing(sqlite3.connect(path)) as stock:
        stock.executescript("""
            PRAGMA page_size=4096;
            CREATE TABLE t(id INTEGER PRIMARY KEY, data BLOB);
            WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c WHERE i<48000)
                INSERT INTO t SELECT i,zeroblob(900) FROM c;
            DELETE FROM t WHERE id>24000;
        """)
    original_size = path.stat().st_size
    with lock_worker(argv, path, max_peak_kib=original_size // 2048) as sweat:
        result = sweat("VACUUM")
        assert result == "ok", ("VACUUM", result)
    assert path.stat().st_size < original_size * 0.6
    with closing(sqlite3.connect(path)) as stock:
        assert stock.execute("SELECT count(*),max(id),sum(length(data)) FROM t").fetchone() == (24000,24000,21600000)
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_join_execution(argv, path):
    with closing(sqlite3.connect(path)) as stock:
        stock.executescript("""
            CREATE TABLE l(K INTEGER, x); CREATE TABLE r(k TEXT, y); CREATE TABLE extra(k, z);
            INSERT INTO l VALUES(2,'a'),(2,'b'),(3,'c'),(NULL,'d');
            INSERT INTO r VALUES('02','u'),('2','v'),('4','w'),(NULL,'n');
            INSERT INTO extra VALUES(2,'p'),('4','q'),(NULL,'z');
            CREATE INDEX lk ON l(k); CREATE INDEX rk ON r(k);
            CREATE TABLE empty(k, absent);
            CREATE TABLE strings(k TEXT COLLATE NOCASE, a); CREATE TABLE binary_strings(k TEXT, b);
            INSERT INTO strings VALUES('ab','left'); INSERT INTO binary_strings VALUES('AB','right'),('Z','other');
            INSERT INTO strings VALUES('q'||char(0)||'x','embedded');
            INSERT INTO binary_strings VALUES('Q'||char(0)||'y','same'),('Q'||char(0)||'yz','longer');
            CREATE TABLE pair_l(a INTEGER,b TEXT COLLATE RTRIM,v);
            CREATE TABLE pair_r(a TEXT,b BLOB,w);
            INSERT INTO pair_l VALUES(2,'x ','a'),(2,'x','b'),(NULL,'x','c');
            INSERT INTO pair_r VALUES('02','x','c'),('2','x ','d'),('2',NULL,'e'),('3','x','f');
        """)
        kinds = ["JOIN", "NATURAL JOIN", "NATURAL LEFT JOIN"]
        if sqlite3.sqlite_version_info >= (3, 39, 0):
            kinds += ["RIGHT OUTER JOIN", "FULL JOIN", "NATURAL RIGHT JOIN", "NATURAL FULL OUTER JOIN"]
        queries = []
        for kind in kinds:
            for left, right in (("l", "r"), ("r", "l")):
                source = f"{left} {kind} {right}"
                if not kind.startswith("NATURAL"):
                    source += " USING(k)"
                for projection in ("*", "l.*,r.*", "k,l.k,r.k,l.rowid,r.rowid", "k,x,y,k=2,k='02'"):
                    queries.append(f"SELECT {projection} FROM {source} ORDER BY l.rowid,r.rowid")
                queries.append(f"SELECT count(*),count(l.k),count(r.k),sum(k) FROM {source}")
        queries += ["SELECT * FROM l NATURAL JOIN empty",
                    "SELECT * FROM l NATURAL LEFT JOIN empty ORDER BY l.rowid",
                    "SELECT * FROM (SELECT k+0 AS k,x FROM l) q NATURAL LEFT JOIN r ORDER BY x,r.rowid",
                    "SELECT * FROM l CROSS JOIN (SELECT 5 AS other) ORDER BY l.rowid",
                    "SELECT l.x,r.y,extra.z FROM l JOIN r ON l.k=extra.k LEFT JOIN extra ON 1 ORDER BY l.rowid,r.rowid,extra.rowid"]
        if sqlite3.sqlite_version_info >= (3, 39, 0):
            queries += [
                "SELECT a,b,v,w FROM pair_l FULL JOIN pair_r USING(a,b) ORDER BY pair_l.rowid,pair_r.rowid",
                "SELECT hex(strings.k),hex(binary_strings.k) FROM strings NATURAL FULL JOIN binary_strings ORDER BY strings.rowid,binary_strings.rowid",
                "SELECT * FROM empty FULL JOIN r USING(k) ORDER BY r.rowid",
                "SELECT * FROM empty a FULL JOIN empty b USING(k)",
                "SELECT * FROM strings NATURAL FULL JOIN binary_strings ORDER BY k",
                "SELECT k,k='AB',k='ab',a,b FROM strings NATURAL RIGHT JOIN binary_strings ORDER BY k",
                "SELECT * FROM l RIGHT JOIN r USING(k) NATURAL FULL JOIN extra ORDER BY l.rowid,r.rowid,extra.rowid",
                "SELECT k,x,y FROM (SELECT * FROM l) q NATURAL FULL JOIN r ORDER BY x,y",
                "SELECT k,x,y FROM l FULL JOIN r USING(k) WHERE l.rowid IS NULL ORDER BY r.rowid",
                "SELECT k,x,y FROM l FULL JOIN r USING(k) WHERE r.rowid IS NULL ORDER BY l.rowid",
                "SELECT l.k,r.k,l.x,r.y FROM l FULL JOIN r ON l.rowid<r.rowid ORDER BY l.rowid,r.rowid",
                "SELECT k,x,y FROM l NATURAL RIGHT JOIN r UNION ALL SELECT 0,0,0 ORDER BY r.k,x,y",
                "SELECT k+1,x FROM l NATURAL RIGHT JOIN r UNION ALL SELECT 0,0 ORDER BY r.k+1,x",
                "SELECT k,x,y FROM l NATURAL FULL JOIN r WHERE EXISTS (SELECT 1 WHERE k=3)",
            ]
        invalid = ["SELECT k FROM l JOIN r ON l.k=r.k", "SELECT missing.* FROM l NATURAL JOIN empty",
                   "SELECT r.missing FROM empty JOIN r", "SELECT * FROM l JOIN r USING(missing)",
                   "SELECT * FROM l NATURAL LEFT JOIN r ON 1", "SELECT * FROM l NATURAL JOIN r USING(k)"]
        if sqlite3.sqlite_version_info >= (3, 39, 0):
            invalid += ["SELECT * FROM l CROSS JOIN r NATURAL RIGHT JOIN extra",
                        "SELECT * FROM l FULL JOIN r ON l.k=extra.k JOIN extra",
                        "SELECT * FROM l JOIN r ON l.x=k NATURAL FULL JOIN extra",
                        "SELECT l.k FROM l FULL JOIN r USING(k) UNION ALL SELECT 0 ORDER BY r.k"]
        with lock_worker(argv, path) as sweat:
            for sql in queries:
                stmt = stock.execute(sql)
                expected_names = "|".join(col[0] for col in stmt.description)
                expected = "|".join(",".join("NULL" if value is None else str(value) for value in row)
                                    for row in stmt)
                assert sweat("matrix " + sql) == expected, sql
                assert sweat("headers " + sql) == expected_names, sql
            for sql in invalid:
                try:
                    stock.execute(sql)
                except sqlite3.OperationalError as error:
                    assert error.sqlite_errorcode == sqlite3.SQLITE_ERROR
                else:
                    raise AssertionError(f"stock accepted {sql}")
                assert sweat("matrix " + sql) == "error 1", sql


def check_rename(argv, path):
    with closing(sqlite3.connect(path)) as stock:
        stock.executescript("""
            CREATE TABLE original(id INTEGER PRIMARY KEY AUTOINCREMENT, original TEXT UNIQUE);
            CREATE INDEX named ON original(original COLLATE NOCASE);
            CREATE TABLE child(n REFERENCES original(id));
            INSERT INTO original(original) VALUES('original'); DELETE FROM original;
        """)
    with lock_worker(argv, path) as sweat:
        assert sweat("BEGIN") == "ok"
        assert sweat('ALTER TABLE ORIGINAL RENAME TO "rollback"') == "ok"
        assert sweat("ROLLBACK") == "ok"
        assert sweat("INSERT INTO original(original) VALUES('original')") == "ok"
        assert sweat('ALTER TABLE original RENAME TO "new ""name"') == "ok"
        assert sweat('rows SELECT id FROM "new ""name"') == "2"
    with closing(sqlite3.connect(path)) as stock:
        assert stock.execute('PRAGMA foreign_key_list(child)').fetchone()[2] == 'new "name'
        assert stock.execute('SELECT * FROM "new ""name"').fetchall() == [(2, 'original')]
        assert stock.execute('INSERT INTO "new ""name" DEFAULT VALUES').lastrowid == 3
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert stock.execute("SELECT name FROM sqlite_schema WHERE type='index' ORDER BY name").fetchall() == [
            ('named',), ('sqlite_autoindex_new "name_1',)]

    seed = path.with_suffix(".seed")
    with closing(sqlite3.connect(seed)) as stock:
        stock.executescript("""
            CREATE TABLE original (id INTEGER PRIMARY KEY, original TEXT);
            CREATE TABLE sink (n TEXT); CREATE TABLE actions (n TEXT);
            CREATE VIEW items AS SELECT original.id, original.original AS original, 'original' AS literal
              FROM main.original /* original */ WHERE original.id > 0;
            CREATE VIEW aliased AS SELECT original.original FROM original AS original;
            CREATE VIEW joined AS SELECT original.id, s.n FROM original JOIN sink AS s ON s.n=original.original;
            CREATE VIEW paired AS SELECT original.id FROM original, sink AS s WHERE s.n=original.original;
            CREATE VIEW nested AS SELECT v.id FROM (SELECT original.id FROM original) AS v;
            CREATE VIEW correlated AS SELECT (SELECT (SELECT original.original)) AS val FROM original;
            CREATE VIEW shadow AS SELECT (SELECT original.n FROM sink AS original LIMIT 1) AS val FROM original;
            CREATE VIEW mixed AS SELECT original.id AS n FROM original UNION ALL
              SELECT original.id FROM original WHERE id<0 ORDER BY 1;
            CREATE VIEW masks AS WITH original(id) AS (VALUES(33)) SELECT original.id FROM original;
            CREATE VIEW lookup_cte AS WITH a AS (SELECT original.original FROM original), b(v) AS MATERIALIZED
              (SELECT original FROM a) SELECT v FROM b;
            CREATE VIEW later_cte AS WITH a AS (SELECT * FROM original), original(i) AS (SELECT 77) SELECT * FROM a;
            CREATE VIEW main_cte AS WITH original AS (SELECT id FROM main.original) SELECT id FROM original;
            CREATE VIEW recurse AS WITH RECURSIVE r(n) AS (VALUES(1) UNION ALL
              SELECT n+1 FROM r WHERE n < (SELECT max(id) FROM original)) SELECT n FROM r;
            CREATE TRIGGER own AFTER INSERT ON original WHEN new.id > 0
              BEGIN INSERT INTO sink VALUES(new.original); END;
            CREATE TRIGGER indirect AFTER INSERT ON actions WHEN EXISTS (SELECT 1 FROM original WHERE id=1) BEGIN
              INSERT INTO original(original) VALUES(new.n);
              UPDATE original SET original=upper(original.original) WHERE id=2;
              DELETE FROM original WHERE original.id<0 AND EXISTS(SELECT 1 FROM sink WHERE n=original.original);
              UPDATE sink SET n=(SELECT original.original FROM original WHERE original.id=2) WHERE n='absent';
              INSERT INTO sink SELECT original.original FROM original WHERE id=2;
            END;
            INSERT INTO original VALUES(1,'first');
        """)
    snapshot = seed.read_bytes()
    catalogs, results = [], []
    rename = 'ALTER TABLE original RENAME TO "weird ""table"'
    for engine in ("stock", "sweat"):
        target = path.with_suffix("." + engine)
        target.write_bytes(snapshot)
        if engine == "stock":
            with closing(sqlite3.connect(target)) as stock:
                stock.execute(rename)
        else:
            with lock_worker(argv, target) as sweat:
                assert sweat("BEGIN") == "ok" and sweat(rename) == "ok" and sweat("ROLLBACK") == "ok"
                assert target.read_bytes() == snapshot
                assert sweat(rename) == "ok"
        with closing(sqlite3.connect(target)) as stock:
            catalogs.append(stock.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name").fetchall())
            stock.execute("INSERT INTO actions VALUES('second')")
            results.append([stock.execute(f"SELECT * FROM {view} ORDER BY 1").fetchall()
                            for view in ("items", "aliased", "joined", "paired", "sink", "nested", "correlated",
                                         "shadow", "mixed", "masks", "lookup_cte", "later_cte", "main_cte", "recurse")])
            assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert catalogs[0] == catalogs[1] and results[0] == results[1]
    assert results[1][0] == [(1, "first", "original"), (2, "SECOND", "original")]

    # Renaming would capture an outer reference at an inner alias and change the view result.
    with closing(sqlite3.connect(seed)) as stock:
        stock.execute('CREATE VIEW unstable AS SELECT (SELECT original.id FROM (SELECT 99 AS id) AS "weird ""table") AS x FROM original')
        assert stock.execute("SELECT * FROM unstable").fetchall() == [(1,)]
    snapshot = seed.read_bytes()
    with lock_worker(argv, seed) as sweat:
        assert sweat("BEGIN") == "ok" and sweat(rename) == "error 1" and sweat("COMMIT") == "ok"
    assert seed.read_bytes() == snapshot
    with closing(sqlite3.connect(seed)) as stock:
        stock.execute("DROP VIEW unstable")
        stock.execute('CREATE VIEW unstable AS SELECT (SELECT "weird ""table".id FROM original) AS x FROM (SELECT 99 AS id) AS "weird ""table"')
        assert stock.execute("SELECT * FROM unstable").fetchall() == [(99,)]
    snapshot = seed.read_bytes()
    with lock_worker(argv, seed) as sweat:
        assert sweat(rename) == "error 1"
    assert seed.read_bytes() == snapshot

    # These schemas bind the same spelling to different sources by column
    # and to different compound members. Compare sqlite_schema, not just rows.
    complex_db = path.with_suffix(".bindings")
    with closing(sqlite3.connect(complex_db)) as stock:
        stock.executescript("""
            CREATE TABLE original(id INTEGER, x CHECK(original.x>=0), CHECK(original.id>0));
            CREATE INDEX qualified_predicate ON original(id) WHERE original.x IS NOT NULL;
            CREATE TABLE other(y, id2); INSERT INTO original VALUES(1,7),(2,8); INSERT INTO other VALUES(4,9);
            CREATE VIEW aliases AS SELECT x,original.y FROM original JOIN other AS original;
            CREATE VIEW correlated_alias AS
              SELECT (SELECT original.y FROM other AS original) AS z, original.x FROM original;
            CREATE VIEW qualified AS SELECT main.original.x,40+2 AS c FROM main.original;
            CREATE VIEW projected AS SELECT original.x,40+2 FROM original;
            CREATE VIEW derived AS SELECT x FROM projected;
            CREATE VIEW implicit_label AS SELECT original.x+1 FROM original;
            CREATE VIEW implicit_star AS SELECT * FROM implicit_label;
            CREATE VIEW ordered AS SELECT x FROM original UNION ALL SELECT y FROM other ORDER BY original.x;
            CREATE VIEW ordered_right AS SELECT y FROM other UNION ALL SELECT original.x FROM original
              ORDER BY original.x DESC NULLS FIRST LIMIT (SELECT count(*) FROM original);
            CREATE VIEW ordered_both AS SELECT original.x FROM original
              UNION ALL SELECT original.y FROM other AS original ORDER BY original.x;
            CREATE VIEW ordered_expr(k) AS SELECT original.x+1 FROM original UNION ALL
              SELECT other.y+1 FROM other ORDER BY (original.x+1) COLLATE binary;
            CREATE VIEW ordered_alias(k) AS SELECT original.y FROM other AS original
              UNION ALL SELECT x FROM original ORDER BY original.y;
            CREATE VIEW ordered_star AS SELECT * FROM original UNION ALL SELECT * FROM other ORDER BY original.x;
            CREATE VIEW ordered_join AS SELECT x FROM original CROSS JOIN other
              UNION ALL SELECT y FROM other ORDER BY original.x;
            CREATE VIEW ordered_join_expr(k) AS SELECT x+id2 FROM original JOIN other
              UNION ALL SELECT y FROM other ORDER BY original.x+other.id2;
            CREATE VIEW ordered_join_star AS SELECT original.* FROM original JOIN other
              UNION ALL SELECT * FROM other ORDER BY original.id;
            CREATE VIEW ordered_using AS SELECT x FROM original
              LEFT JOIN (SELECT y AS x FROM other) AS rhs USING(x) UNION ALL SELECT y FROM other ORDER BY original.x;
            CREATE VIEW ordered_cte AS WITH rhs(y) AS (SELECT * FROM (SELECT y FROM other))
              SELECT x FROM original JOIN rhs UNION ALL SELECT y FROM other ORDER BY original.x;
            CREATE VIEW ordered_inferred AS WITH rhs AS (SELECT id2 AS key FROM other)
              SELECT x+key AS v FROM original JOIN rhs UNION ALL SELECT 0 ORDER BY original.x+rhs.key;
            CREATE VIEW ordered_forward_cte AS WITH a AS (SELECT * FROM b), b AS (SELECT * FROM c),
              c AS (SELECT id2 AS key FROM other) SELECT x+key AS v FROM original JOIN a
              UNION ALL SELECT 0 ORDER BY original.x+a.key;
            CREATE VIEW ordered_columns AS SELECT x+id2 AS k FROM original JOIN wrapper
              UNION ALL SELECT 0 ORDER BY (original.x)+(wrapper.id2);
            CREATE VIEW wrapper AS SELECT * FROM stored;
            CREATE VIEW stored AS SELECT y,id2 FROM other;
            CREATE VIEW declared(other_column) AS SELECT y FROM other;
            CREATE VIEW twins AS SELECT y AS val,id2 AS VAL FROM other;
            CREATE VIEW order_twins AS SELECT x+"val:1" AS k FROM original JOIN twins
              UNION ALL SELECT 0 ORDER BY original.x+twins."val:1";
            CREATE VIEW order_twin_cte AS WITH c(k,k) AS (SELECT * FROM other)
              SELECT x+"k:1" AS value FROM original JOIN c UNION ALL SELECT 0 ORDER BY original.x+c."k:1";
            CREATE VIEW unrelated_natural AS SELECT * FROM other NATURAL LEFT JOIN declared;
            CREATE VIEW ordered_declared AS SELECT x+1 AS k FROM original JOIN declared
              UNION ALL SELECT 0 ORDER BY (original.x)+(01);
        """)
    snapshot = complex_db.read_bytes()
    expected = None
    for engine in ("stock", "sweat"):
        target = path.with_suffix(".bindings-" + engine)
        target.write_bytes(snapshot)
        if engine == "stock":
            with closing(sqlite3.connect(target)) as stock:
                stock.execute(rename)
        else:
            with lock_worker(argv, target) as sweat:
                assert sweat("BEGIN") == "ok" and sweat(rename) == "ok" and sweat("ROLLBACK") == "ok"
                assert target.read_bytes() == snapshot
                assert sweat(rename) == "ok"
        with closing(sqlite3.connect(target)) as stock:
            catalog = stock.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name").fetchall()
            observed = [(name, stock.execute(f'SELECT * FROM "{name}"').fetchall())
                        for kind, name, _, _ in catalog if kind == "view"]
            assert stock.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            try:
                stock.execute('INSERT INTO "weird ""table" VALUES(-1,1)')
            except sqlite3.IntegrityError as e:
                assert e.sqlite_errorname == "SQLITE_CONSTRAINT_CHECK"
            else:
                raise AssertionError("renamed CHECK lost its owner reference")
        if expected is None:
            expected = catalog, observed
        else:
            assert (catalog, observed) == expected

    for sql in ("SELECT original.x FROM original JOIN other AS original",
                "SELECT (SELECT original.x FROM other AS original) AS z FROM original",
                'SELECT implicit_label."original.x+1" FROM implicit_label'):
        with closing(sqlite3.connect(complex_db)) as stock:
            stock.execute("CREATE VIEW bound AS " + sql)
            assert stock.execute("SELECT * FROM bound").fetchall()
            try:
                stock.execute(rename)
            except sqlite3.OperationalError as e:
                assert e.sqlite_errorcode == sqlite3.SQLITE_ERROR
            else:
                raise AssertionError("stock SQLite accepted a shadowed table qualifier")
        before = complex_db.read_bytes()
        with lock_worker(argv, complex_db) as sweat:
            assert sweat("BEGIN") == "ok" and sweat(rename) == "error 1" and sweat("COMMIT") == "ok"
        assert complex_db.read_bytes() == before
        with closing(sqlite3.connect(complex_db)) as stock:
            stock.execute("DROP VIEW bound")

    # NATURAL JOIN uses implicit result names as join keys, even through a view.
    # Stock ALTER silently changes this join into a cross product.
    natural_db = path.with_suffix(".natural")
    with closing(sqlite3.connect(natural_db)) as stock:
        stock.executescript("""
            CREATE TABLE original(x); CREATE TABLE other(x);
            INSERT INTO original VALUES(1); INSERT INTO other VALUES(2);
            CREATE VIEW left_input AS SELECT original.x+1 FROM original;
            CREATE VIEW right_input AS SELECT original.x+1 FROM other AS original;
            CREATE VIEW wrapped AS SELECT * FROM left_input;
            CREATE VIEW combined AS SELECT * FROM wrapped NATURAL JOIN right_input;
        """)
        assert stock.execute("SELECT * FROM combined").fetchall() == []
    before = natural_db.read_bytes()
    with lock_worker(argv, natural_db) as sweat:
        assert sweat("BEGIN") == "ok" and sweat(rename) == "error 1" and sweat("COMMIT") == "ok"
    assert natural_db.read_bytes() == before
    with closing(sqlite3.connect(natural_db)) as stock:
        stock.execute(rename)
        assert stock.execute("SELECT * FROM combined").fetchall() == [(2, 3)]

    if sqlite3.sqlite_version_info >= (3, 39, 0):
        joins_db = path.with_suffix(".joins")
        with closing(sqlite3.connect(joins_db)) as stock:
            stock.executescript("""
                CREATE TABLE original(k,l); CREATE TABLE other(k,r); CREATE TABLE third(k,z);
                INSERT INTO original VALUES(2,11),(3,12); INSERT INTO other VALUES(3,20),(4,21);
                INSERT INTO third VALUES(2,30),(4,31);
                CREATE VIEW inner_joined AS SELECT original.*,r FROM original NATURAL INNER JOIN other;
                CREATE VIEW full_joined AS SELECT k,original.l,r FROM original NATURAL FULL OUTER JOIN other;
                CREATE VIEW chained AS SELECT k+1 AS n FROM original FULL JOIN other USING(k)
                  NATURAL RIGHT JOIN third UNION ALL SELECT 0 ORDER BY third.k+1;
                CREATE VIEW preserve_right AS SELECT k+1 AS n FROM other NATURAL RIGHT OUTER JOIN original
                  UNION ALL SELECT 0 ORDER BY original.k+1;
                CREATE VIEW qualified_star AS SELECT original.* FROM other FULL JOIN original USING(k)
                  UNION ALL SELECT 0,0 ORDER BY original.k;
                CREATE VIEW one AS SELECT k,original.l+1 FROM original;
                CREATE VIEW preserved AS SELECT * FROM one NATURAL JOIN other;
                CREATE VIEW same_labels AS
                  SELECT * FROM (SELECT original.l+1 FROM original) a
                  NATURAL LEFT JOIN (SELECT original.l+1 FROM original) b;
                CREATE VIEW left_alias AS SELECT original.r FROM original NATURAL LEFT JOIN other AS original;
                CREATE TABLE inbox(k); CREATE TABLE log(n);
                CREATE TRIGGER record AFTER INSERT ON inbox
                WHEN EXISTS(SELECT original.k FROM other FULL JOIN original ON other.k=original.k) BEGIN
                  INSERT INTO log SELECT k FROM other NATURAL RIGHT JOIN original WHERE k>=NEW.k;
                  SELECT original.k FROM original NATURAL FULL JOIN other;
                END;
            """)
        seed_bytes = joins_db.read_bytes()
        expected = None
        for engine in ("stock", "sweat"):
            target = path.with_suffix(".joins-" + engine)
            target.write_bytes(seed_bytes)
            if engine == "stock":
                with closing(sqlite3.connect(target)) as stock:
                    stock.execute(rename)
            else:
                with lock_worker(argv, target) as sweat:
                    assert sweat("BEGIN") == "ok" and sweat(rename) == "ok" and sweat("ROLLBACK") == "ok"
                    assert target.read_bytes() == seed_bytes
                    assert sweat(rename) == "ok"
            with closing(sqlite3.connect(target)) as stock:
                catalog = stock.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name").fetchall()
                rows = [(name, list(stock.execute(f'SELECT * FROM "{name}"')))
                        for kind, name, _, _ in catalog if kind == "view"]
                assert list(stock.execute("SELECT * FROM full_joined ORDER BY k")) == [(2,11,None),(3,12,20),(4,None,21)]
                stock.execute("INSERT INTO inbox VALUES(2)")
                assert list(stock.execute("SELECT n FROM log ORDER BY n")) == [(2,), (3,)]
                assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            if expected is None:
                expected = catalog, rows
            else:
                assert (catalog, rows) == expected

        # Stock can query this RIGHT join, but ALTER cannot bind the compound
        # ORDER term to its wildcard expansion. Both must preserve the catalog.
        with closing(sqlite3.connect(joins_db)) as stock:
            stock.execute("""CREATE VIEW cannot_alter AS SELECT * FROM other RIGHT JOIN original USING(k)
                          UNION ALL SELECT 0,0,0 ORDER BY original.k""")
            assert list(stock.execute("SELECT * FROM cannot_alter"))
            try:
                stock.execute(rename)
            except sqlite3.OperationalError as error:
                assert error.sqlite_errorcode == sqlite3.SQLITE_ERROR
            else:
                raise AssertionError("stock accepted an unresolved compound ordering term")
        before = joins_db.read_bytes()
        with lock_worker(argv, joins_db) as sweat:
            assert sweat("BEGIN") == "ok" and sweat(rename) == "error 1" and sweat("COMMIT") == "ok"
        assert joins_db.read_bytes() == before

        with closing(sqlite3.connect(joins_db)) as stock:
            stock.execute("DROP VIEW cannot_alter")
            stock.executescript('''
                CREATE VIEW stable_output AS SELECT "weird ""table".k+1 FROM other AS "weird ""table";
                CREATE VIEW moving_output AS SELECT original.k+1 FROM original;
                CREATE VIEW duplicate_inputs AS SELECT * FROM stable_output CROSS JOIN moving_output
                  NATURAL RIGHT JOIN stable_output AS rhs;
            ''')
            assert list(stock.execute("SELECT * FROM duplicate_inputs"))
            try:
                stock.execute(rename)
            except sqlite3.OperationalError as error:
                assert error.sqlite_errorcode == sqlite3.SQLITE_ERROR
            else:
                raise AssertionError("stock accepted an ambiguous NATURAL RIGHT JOIN key")
        before = joins_db.read_bytes()
        with lock_worker(argv, joins_db) as sweat:
            assert sweat(rename) == "error 1"
        assert joins_db.read_bytes() == before

        with lock_worker(argv, joins_db) as sweat:
            assert sweat("matrix SELECT * FROM original FULL JOIN other USING(k) ORDER BY k") == "2,11,NULL|3,12,20|4,NULL,21"

    alias_db = path.with_suffix(".target-alias")
    with closing(sqlite3.connect(alias_db)) as stock:
        stock.executescript("CREATE TABLE original(k); CREATE TABLE other(k); CREATE TABLE inbox(k);"
                            "INSERT INTO original VALUES(1); INSERT INTO other VALUES(7);")
        try:
            stock.execute("""CREATE TRIGGER use_alias AFTER INSERT ON inbox BEGIN
                          UPDATE original AS keep SET k=NEW.k;
                          DELETE FROM original AS new WHERE new.k<0;
                          UPDATE original AS original SET k=(SELECT original.k FROM other AS original);
                          END""")
        except sqlite3.OperationalError as error:
            if "syntax" not in str(error).lower():
                raise
            aliases_supported = False
        else:
            aliases_supported = True
    if aliases_supported:
        initial = alias_db.read_bytes()
        expected = None
        for engine in ("stock", "sweat"):
            target = path.with_suffix(".target-alias-" + engine)
            target.write_bytes(initial)
            if engine == "stock":
                with closing(sqlite3.connect(target)) as stock:
                    stock.execute(rename)
            else:
                with lock_worker(argv, target) as sweat:
                    assert sweat(rename) == "ok"
            with closing(sqlite3.connect(target)) as stock:
                definition = stock.execute("SELECT sql FROM sqlite_schema WHERE name='use_alias'").fetchone()
                stock.execute("INSERT INTO inbox VALUES(10)")
                assert list(stock.execute('SELECT * FROM "weird ""table"')) == [(7,)]
            if expected is None:
                expected = definition
            else:
                assert expected == definition
        for qualifier in ("original", "main.bound"):
            alias = "original" if qualifier == "original" else "bound"
            alias_db.write_bytes(initial)
            with closing(sqlite3.connect(alias_db)) as stock:
                stock.execute("DROP TRIGGER use_alias")
                stock.execute(f"CREATE TRIGGER use_alias AFTER INSERT ON inbox BEGIN UPDATE original AS {alias} SET k={qualifier}.k+1; END")
                stock.execute("INSERT INTO inbox VALUES(100)")
                stock.commit()
                assert list(stock.execute("SELECT * FROM original")) == [(2,)]
            before = alias_db.read_bytes()
            with lock_worker(argv, alias_db) as sweat:
                assert sweat("BEGIN") == "ok" and sweat(rename) == "error 1" and sweat("COMMIT") == "ok"
            assert alias_db.read_bytes() == before
            with closing(sqlite3.connect(alias_db)) as stock:
                stock.execute("INSERT INTO inbox VALUES(100)")
                assert list(stock.execute("SELECT * FROM original")) == [(3,)]
                if qualifier == "original":
                    stock.execute(rename)
                    try:
                        stock.execute("INSERT INTO inbox VALUES(100)")
                    except sqlite3.OperationalError as error:
                        assert error.sqlite_errorcode == sqlite3.SQLITE_ERROR
                    else:
                        raise AssertionError("stock failed to reproduce the rewritten trigger alias")

    for prior, destination in (("original", "new"), ("new", "renamed"), ("original", "old")):
        seed = path.with_suffix(".trigger-" + destination)
        with closing(sqlite3.connect(seed)) as stock:
            stock.executescript(f"""
                CREATE TABLE {prior}(n PRIMARY KEY); CREATE TABLE inbox(n); CREATE TABLE history(n);
                CREATE VIEW members AS SELECT n FROM {prior} WHERE n IN main.inbox;
                CREATE VIEW masked AS WITH {prior}(n) AS (SELECT 42) SELECT 42 IN {prior} AS flag;
                CREATE TRIGGER capture AFTER UPDATE ON inbox WHEN NEW.n != OLD.n BEGIN
                  INSERT INTO {prior} VALUES(NEW.n);
                  INSERT INTO history SELECT {prior}.n FROM {prior};
                  INSERT INTO history VALUES(OLD.n);
                  INSERT INTO {prior} SELECT NEW.n WHERE 1 ON CONFLICT(n) DO UPDATE SET n={prior}.n WHERE {prior}.n IS NOT NULL;
                END;
                INSERT INTO inbox VALUES('before');
            """)
        command = f'ALTER TABLE "{prior}" RENAME TO "{destination}"'
        snapshot = seed.read_bytes()
        expected = None
        for engine in ("stock", "sweat"):
            target = path.with_suffix(".pseudo-" + engine)
            target.write_bytes(snapshot)
            if engine == "stock":
                with closing(sqlite3.connect(target)) as stock:
                    stock.execute(command)
            else:
                with lock_worker(argv, target) as sweat:
                    assert sweat(command) == "ok"
            with closing(sqlite3.connect(target)) as stock:
                definition = stock.execute("SELECT sql FROM sqlite_schema WHERE name='capture'").fetchone()
                stock.execute("UPDATE inbox SET n='after'")
                rows = stock.execute("SELECT n FROM history ORDER BY rowid").fetchall()
                assert rows == [("after",), ("before",)]
                assert stock.execute("SELECT * FROM members").fetchall() == [("after",)]
                assert stock.execute("SELECT * FROM masked").fetchall() == [(1,)]
            if expected is None:
                expected = definition, rows
            else:
                assert (definition, rows) == expected

    # Stock SQLite can bind excluded.v to the stored row during ALTER. Keep
    # the original trigger and data when the rewrite would change its meaning.
    retained = path.with_suffix(".excluded")
    with closing(sqlite3.connect(retained)) as stock:
        stock.executescript("""
            CREATE TABLE t(n UNIQUE,v); CREATE TABLE q(n,v);
            CREATE TRIGGER apply AFTER INSERT ON q BEGIN
              INSERT INTO t VALUES(new.n,new.v) ON CONFLICT(n) DO UPDATE SET v=excluded.v;
            END;
            INSERT INTO q VALUES(1,'before');
        """)
    original = retained.read_bytes()
    comparison = path.with_suffix(".excluded-stock")
    comparison.write_bytes(original)
    with closing(sqlite3.connect(comparison)) as stock:
        stock.execute("ALTER TABLE t RENAME TO moved")
        stock.execute("INSERT INTO q VALUES(1,'after')")
        # SQLite versions may differ in which correlation name they preserve.
        definition = stock.execute("SELECT sql FROM sqlite_schema WHERE name='apply'").fetchone()[0]
        retained_excluded = "SET v=excluded.v" in definition
        assert stock.execute("SELECT v FROM moved").fetchone() == (("after" if retained_excluded else "before"),)
    with lock_worker(argv, retained) as sweat:
        assert sweat("BEGIN") == "ok" and sweat("ALTER TABLE t RENAME TO moved") == "error 1"
        assert sweat("COMMIT") == "ok"
    assert retained.read_bytes() == original
    with closing(sqlite3.connect(retained)) as stock:
        stock.execute("INSERT INTO q VALUES(1,'after')")
        assert stock.execute("SELECT v FROM t").fetchone() == ("after",)


def check_boolean_pattern_indexes(argv, path):
    reference = Path(str(path) + ".oracle")
    predicate = "k NOT GLOB '*[0-9]*' AND flag IS TRUE"
    with closing(sqlite3.connect(reference)) as stock:
        stock.executescript(f"""
            CREATE TABLE t(id INTEGER PRIMARY KEY,k TEXT COLLATE NOCASE,flag,esc);
            INSERT INTO t VALUES(1,'a',1,'!'),(2,'A',2,'æ'),(3,'a_3',0,'!'),(4,NULL,NULL,NULL);
            CREATE INDEX winners ON t((k LIKE 'a%' ESCAPE esc),+k COLLATE NOCASE) WHERE {predicate};
            CREATE INDEX plus_binary ON t(+k);
            CREATE TABLE names("true" TEXT COLLATE RTRIM,"false" NUMERIC);
            CREATE UNIQUE INDEX truth_value ON names((TRUE + FALSE));
            INSERT INTO names VALUES('7 ',2);
        """)
    shutil.copyfile(reference, path)
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        def execute(sql):
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as exc:
                expected = f"error {exc.sqlite_errorcode & 255}"
            assert (got := sweat("step " + sql)) == expected, (sql, got, expected)

        def compare(sql):
            expected = "|".join(str(row[0]) for row in stock.execute(sql))
            assert (got := sweat("rows " + sql)) == expected, (sql, got, expected)

        for sql in ("CREATE INDEX plus_nocase ON t(+k COLLATE NOCASE)",
                    "CREATE INDEX booleans ON t(TRUE,typeof(FALSE),flag IS TRUE)",
                    "CREATE INDEX complete ON t(k) WHERE TRUE",
                    "CREATE INDEX qualified ON t(length(k)+1) WHERE t.flag IS TRUE COLLATE NOCASE",
                    "CREATE TABLE rtrim_values(k TEXT COLLATE RTRIM)",
                    "INSERT INTO rtrim_values VALUES('1 '),('0 ')",
                    "CREATE INDEX rtruth ON rtrim_values(TRUE=k)",
                    "CREATE INDEX never ON t(k) WHERE FALSE",
                    "CREATE TABLE only_true(n)", "CREATE UNIQUE INDEX one ON only_true(TRUE)",
                    "INSERT INTO only_true VALUES(1)",
                    "INSERT INTO only_true VALUES(2) ON CONFLICT(TRUE) DO NOTHING",
                    "INSERT INTO only_true VALUES(3) ON CONFLICT(1) DO NOTHING",
                    "INSERT INTO names VALUES(5,4) ON CONFLICT(\"true\" + \"false\") DO NOTHING",
                    "CREATE UNIQUE INDEX plain_true ON names(TRUE)",
                    "INSERT INTO names VALUES('7',8) ON CONFLICT(\"true\") DO NOTHING",
                    "INSERT INTO t VALUES(5,'1',1,'!'),(6,'a_','1','!')",
                    "UPDATE t SET flag=+TRUE,k=CAST(X'61007a' AS TEXT) WHERE id=3",
                    "BEGIN", "DELETE FROM t WHERE id=1", "ROLLBACK"):
            execute(sql)
        for term in ("k=TRUE", "TRUE=k", "+k='a'", "'A'=+k", "+k COLLATE BINARY='a'",
                     "+k BETWEEN 'a' AND 'a'", f"like('a%',k,esc)=1 AND {predicate}",
                     f"k LIKE 'a%' ESCAPE esc AND {predicate}", "flag IS TRUE", "flag IS FALSE",
                     "k LIKE 'aæ_' ESCAPE 'æ'", "glob('a[^x-z]',k)=1"):
            compare("SELECT id FROM t WHERE " + term + " ORDER BY id")
        assert "plus_nocase" in sweat("plan SELECT id FROM t WHERE +k='a'")
        assert "plus_binary" in sweat("plan SELECT id FROM t WHERE +k COLLATE BINARY='a'")
        assert "winners" in sweat(f"plan SELECT id FROM t WHERE like('a%',k,esc)=1 AND {predicate}")
        assert "winners" not in sweat(f"plan SELECT id FROM t WHERE like('a%',k,'!')=1 AND {predicate}")
        compare("SELECT quote(k) FROM rtrim_values WHERE TRUE=k ORDER BY k")
        compare("SELECT quote(k) FROM rtrim_values WHERE +TRUE=k ORDER BY k")
        compare("SELECT 2 IS TRUE COLLATE NOCASE")
        compare("SELECT a.id FROM t AS a WHERE length(a.k)+1=2 AND a.flag IS TRUE COLLATE NOCASE ORDER BY a.id")
        assert "qualified" in sweat("plan SELECT a.id FROM t AS a WHERE length(a.k)+1=2 AND a.flag IS TRUE COLLATE NOCASE")
        execute("CREATE INDEX invalid_qualified ON t(t.k+1)")
        execute("CREATE INDEX invalid_predicate ON t(k) WHERE other.flag IS TRUE")
        compare("SELECT n FROM only_true ORDER BY n")
        compare("SELECT TRUE || '/' || FALSE FROM names ORDER BY 1")
        execute("CREATE TABLE patterns(p,v,e)")
        execute("CREATE UNIQUE INDEX m ON patterns(v NOT LIKE p ESCAPE e)")
        execute("INSERT INTO patterns VALUES('aæ_','a_','æ')")
        execute("INSERT INTO patterns VALUES('q','q','!') ON CONFLICT(NOT like(p,v,e)) DO NOTHING")
        execute("INSERT INTO patterns VALUES('q','q','!') ON CONFLICT(NOT like(p,v,'!')) DO NOTHING")
        for value in ("NULL", "'q'", "X'71'"):
            execute(f"INSERT INTO patterns VALUES('q',{value},'too long')")
        execute("INSERT INTO patterns VALUES(substr(printf('%050001d',0),1,50001),NULL,NULL)")
        compare("SELECT printf('%d/%s',rowid,p) FROM patterns ORDER BY rowid")
    with closing(sqlite3.connect(reference)) as stock, closing(sqlite3.connect(path)) as actual:
        assert actual.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        for table, index, where in (("t", "winners", predicate), ("t", "booleans", "1"),
                                    ("names", "truth_value", "1"), ("patterns", "m", "1")):
            sql = f"SELECT rowid FROM {table} INDEXED BY {index} WHERE {where} ORDER BY rowid"
            assert list(stock.execute(sql)) == list(actual.execute(sql)), index


def check_conversion_indexes(argv, path):
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as stock:
        stock.executescript("""
            CREATE TABLE t(id INTEGER PRIMARY KEY, v, n);
            INSERT INTO t VALUES(1,'a'||char(0)||'b',-1),(2,X'32',1114112),
                (3,X'C080',55296),(4,X'80',NULL),(5,1e999,2),(6,-1e999,3),
                (7,X'FFBFBFBFBFBFBFBF',65),(8,' -2 ',1),(9,1.2345,0);
            CREATE INDEX original ON t(sign(v),quote(v)) WHERE unicode(v) IS NOT NULL;
        """)
    shutil.copyfile(reference, path)
    definitions = {
        "codepoints": "unicode(v),hex(char(n,0,n))",
        "numbers": "round(v,2),sign(v),quote(v)",
        "blobs": "zeroblob(id%4)",
        "hints": "likelihood(v,0.125),likely(n),unlikely(n IS NULL)",
        "choices": "iif(n<0,v,n=0,quote(v)),if(n>2,char(n),n IS NULL,-1,n)",
        "formatted": "format('%!6.2s/%#Q/%w/%p',v,v,v,n),printf('%0g',round(n,2))",
    }
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in [*(f"CREATE INDEX {name} ON t({terms})" for name, terms in definitions.items()),
                    "BEGIN", "UPDATE t SET n=1114111 WHERE id=1", "DELETE FROM t WHERE id=2", "ROLLBACK",
                    "UPDATE t SET v=CAST(X'0001' AS TEXT) WHERE id=4",
                    "INSERT INTO t VALUES(10,'it''s',-9223372036854775808)", "DELETE FROM t WHERE id=6"]:
            stock.execute(sql)
            assert sweat(sql) == "ok", sql
        # A format beyond the local field limit must leave existing index entries intact.
        assert sweat("CREATE INDEX too_wide ON t(format('%100001s',v))") == "error 18"
        assert sweat("rows SELECT count(*) FROM sqlite_schema WHERE name='too_wide'") == "0"
        for expr in ("quote(v)", "hex(char(n,0,n))", "sign(v)", "unicode(v)", "round(v,2)", "zeroblob(id%4)"):
            sql = f"SELECT typeof({expr})||'/'||hex({expr}) FROM t ORDER BY id"
            assert sweat("rows " + sql) == "|".join(row[0] for row in stock.execute(sql)), expr
    with closing(sqlite3.connect(path)) as actual, closing(sqlite3.connect(reference)) as stock:
        assert actual.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        actual.text_factory = stock.text_factory = bytes
        for name, terms in definitions.items():
            sql = f"SELECT {terms} FROM t INDEXED BY {name} ORDER BY {terms},id"
            assert actual.execute(sql).fetchall() == stock.execute(sql).fetchall(), name


def check_rowid_index_bindings(argv, path):
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as stock:
        stock.executescript("""
            CREATE TABLE t(k TEXT,n);
            INSERT INTO t(rowid,k,n) VALUES(-1,'q',1),(1,'a',2),(2,'q',3);
            CREATE UNIQUE INDEX positive ON t(k) WHERE main.t.oid > 0;
            CREATE INDEX odd ON t(n+1) WHERE _rowid_%2 = 1;
        """)
    shutil.copyfile(reference, path)
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        def check(sql, query=False):
            try:
                result = stock.execute(sql).fetchall()
                expected = "|".join(str(v) for v, in result) if query else "ok"
            except sqlite3.Error as exc:
                expected = f"error {exc.sqlite_errorcode & 255}"
            got = sweat(("rows " if query else "step ") + sql)
            assert got == expected, (sql, got, expected)

        statements = (
            "CREATE INDEX mixed ON t(lower(k)) WHERE main.t._rowid_%2=0 AND t.oid>0",
            "CREATE INDEX invalid ON t(main.t.k+1)",
            "CREATE INDEX hidden ON t(rowid+1)",
            "CREATE INDEX nulls ON t(k) WHERE temp.t.k IS NULL",
            "CREATE INDEX invalid ON t(k) WHERE other.unknown.k IS NULL",
            "CREATE TABLE checked(k CHECK(other.checked.k>0))",
            "INSERT INTO checked VALUES(-1)", "INSERT INTO checked VALUES(1)",
            "CREATE TABLE empty(k)",
            "INSERT INTO t(rowid,k,n) VALUES(3,'q',8)",
            "INSERT INTO main.t AS x(rowid,k,n) VALUES(3,'q',8) ON CONFLICT(main.x.k) WHERE main.x._rowid_>0 DO UPDATE SET n=main.x.n+excluded.n",
            "INSERT INTO t AS x(rowid,k,n) VALUES(3,'q',8) ON CONFLICT(main.t.k) WHERE x.rowid>0 DO NOTHING",
            "INSERT INTO t AS x(rowid,k,n) VALUES(3,'q',8) ON CONFLICT(x.k) WHERE main.t.rowid>0 DO NOTHING",
            "INSERT INTO t AS x(rowid,k,n) VALUES(8,'new',0) ON CONFLICT(x.rowid) DO UPDATE SET n=main.excluded.n",
            "INSERT INTO t AS x(rowid,k,n) VALUES(8,'new',0) ON CONFLICT(x.rowid) DO UPDATE SET n=t.n",
            "INSERT INTO t AS excluded(rowid,k,n) VALUES(2,'q',8) ON CONFLICT(main.excluded.rowid) DO UPDATE SET n=main.excluded.n+1",
            "UPDATE t SET rowid=4 WHERE rowid=-1",
            "UPDATE t SET rowid=-3 WHERE rowid=2",
            "UPDATE t SET rowid=4 WHERE rowid=-1",
            "INSERT INTO t(rowid,k,n) VALUES(8,'q',9) ON CONFLICT(k) WHERE oid>0 DO UPDATE SET _rowid_=-4",
            "INSERT INTO t(rowid,k,n) VALUES(6,'q',3),(7,'b',9)",
            "CREATE INDEX even ON t(k) WHERE main.t.rowid%2=0",
            "BEGIN", "UPDATE t SET rowid=10 WHERE rowid=1", "DELETE FROM t WHERE rowid=6", "ROLLBACK",
            "CREATE TABLE named(id INTEGER PRIMARY KEY,rowid TEXT,k)",
            "CREATE UNIQUE INDEX wrapped ON named(id+1) WHERE main.named._rowid_%2=0",
            "CREATE INDEX shadowed ON named(rowid+1) WHERE rowid IS NOT NULL",
            "INSERT INTO named VALUES(2,'s',5)",
            "INSERT INTO named AS x VALUES(2,'z',7) ON CONFLICT(main.x.oid+1) WHERE x.id%2=0 DO UPDATE SET k=x.k+excluded.k",
            "INSERT INTO named AS x VALUES(2,'z',7) ON CONFLICT(x.rowid+1) WHERE x.id%2=0 DO NOTHING",
            "INSERT INTO named AS x VALUES(2,'z',7) ON CONFLICT(x.id+1) WHERE x.rowid%2=0 DO NOTHING",
            "CREATE UNIQUE INDEX folded ON named(lower(rowid))",
            "INSERT INTO named AS x VALUES(9,'S',7) ON CONFLICT(lower(main.x.rowid)) DO UPDATE SET k=x.k+1",
            "CREATE TABLE keyed(rowid TEXT PRIMARY KEY,k) WITHOUT ROWID",
            "CREATE UNIQUE INDEX mag ON keyed(k) WHERE main.keyed.rowid IS NOT NULL",
            "CREATE INDEX hidden_key ON keyed(k) WHERE oid>0",
            "INSERT INTO keyed VALUES('a',1)",
            "INSERT INTO keyed AS x VALUES('b',1) ON CONFLICT(x.k) WHERE main.x.rowid IS NOT NULL DO UPDATE SET rowid=excluded.rowid",
            "INSERT INTO keyed AS x VALUES('b',2) ON CONFLICT(main.x.rowid) DO UPDATE SET k=main.x.k+excluded.k",
        )
        for sql in statements:
            check(sql)
        for sql in (
            "SELECT main.x.oid||'/'||main.x.k||'/'||main.x.n FROM main.t AS x ORDER BY x.rowid",
            "SELECT main.x.oid FROM t AS x WHERE main.x.k='q' AND main.x.oid>0 ORDER BY 1",
            "SELECT main.x.oid FROM t AS x WHERE main.x.n+1=10 AND main.x.oid%2=1 ORDER BY 1",
            "SELECT main.t.k FROM t AS x",
            "SELECT other.t.k FROM t",
            "SELECT k FROM other.t",
            "SELECT main.x.k FROM (SELECT k FROM t) AS x",
            "SELECT main.x.k FROM (SELECT k FROM empty) AS x WHERE 0",
            "SELECT main.empty.k FROM empty AS y",
            "SELECT main.y.k FROM empty AS y WHERE 0",
            "SELECT main.x.rowid||'/'||main.x.oid||'/'||x.k FROM named AS x ORDER BY x.id",
            "SELECT main.keyed.rowid||'/'||k FROM keyed ORDER BY 1",
        ):
            check(sql, query=True)
        assert "positive" in sweat("plan SELECT main.x.k FROM t AS x WHERE main.x.k='q' AND main.x.rowid>0")
        assert "odd" in sweat("plan SELECT main.x.oid FROM t AS x WHERE main.x.n+1=10 AND main.x.oid%2=1")
    with closing(sqlite3.connect(reference)) as stock, closing(sqlite3.connect(path)) as actual:
        assert actual.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        for index, predicate in (("positive", "oid>0"), ("odd", "_rowid_%2=1"),
                                 ("mixed", "main.t._rowid_%2=0 AND t.oid>0"), ("even", "main.t.rowid%2=0")):
            sql = f"SELECT rowid FROM t INDEXED BY {index} WHERE {predicate} ORDER BY rowid"
            assert list(actual.execute(sql)) == list(stock.execute(sql)), index


def check_local_timezone(argv, path):
    # Give both engines the same process timezone without changing the test runner's environment.
    dates = ("2024-01-02 00:00:00Z", "2024-07-01 09:15:00+05:45", "2024-03-10 02:10:00.125",
             "2024-11-03 01:30:00", "1900-07-01", "2100-03-01")
    queries = [
        f"SELECT strftime('%Y-%m-%d %H:%M:%f','{date}',{mods})"
        for date in dates
        for mods in ("'localtime'", "'utc'", "'localtime','utc'", "'localtime','localtime'", "'utc','utc'")
    ]
    queries += ["SELECT datetime('2024-05-01',CAST(X'6c6f63616c74696d650078' AS BLOB))",
                "SELECT coalesce(datetime('bad','localtime'),'null')"]
    oracle = ("import json,sqlite3,sys;db=sqlite3.connect(':memory:');"
              "print(json.dumps([db.execute(q).fetchone()[0] for q in json.load(sys.stdin)]))")
    tzdir = path.parent / (path.name + ".zones")
    tzdir.mkdir()
    shutil.copyfile("/usr/share/zoneinfo/Asia/Kathmandu", tzdir / "Fixture")
    for timezone in ("UTC", "America/New_York", "Europe/Berlin", "Australia/Lord_Howe",
                     "UTC-5:45", "EST5EDT,M3.2.0/2,M11.1.0/2", ":Fixture"):
        env = dict(os.environ, TZ=timezone)
        worker_env = ["env", "TZ=" + timezone]
        if timezone == ":Fixture":
            env["TZDIR"] = str(tzdir)
            worker_env.append("TZDIR=" + str(tzdir))
        output = subprocess.check_output([sys.executable, "-c", oracle], env=env, text=True, input=json.dumps(queries))
        with lock_worker([*worker_env, *argv], path) as sweat:
            for query, expected in zip(queries, json.loads(output), strict=True):
                assert sweat("rows " + query) == expected, (timezone, query, expected)


def check_timediff(argv, path):
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        assert sweat("rows SELECT timediff('2024-02-29','2023-02-28')") == "+0001-00-01 00:00:00.000"
        if sqlite3.sqlite_version_info < (3, 43, 0):
            return
        pairs = [
            ("'2023-03-15'", "'2023-02-15'"),
            ("'2023-03-30'", "'2023-01-31'"),
            ("'2024-02-29'", "'2023-02-28'"),
            ("'2024-02-29 23:59:59.999'", "'2024-03-01'"),
            ("'1900-02-28 04:03:02.650'", "'2000-02-29 04:03:02.124'"),
            ("'2024-01-01T23:30:45.537+02:00'", "'2023-12-31 18:00:00.001Z'"),
            ("'0001-01-01'", "'-0001-12-31 23:59:59.999'"),
            ("0", "'9999-12-31 23:59:59.999'"),
            ("2451544.500001", "2451544.5"),
            ("'2000-01-01'", "2451544.5"),
            ("'2024-02-31'", "'2024-03-01'"),
            ("'2001-01-01 24:00:00'", "'2001-01-02'"),
            ("NULL", "'2024-01-01'"),
            ("'2024-01-01'", "'localtime'"),
            ("'unixepoch'", "0"),
        ]
        for a, b in pairs:
            for left, right in ((a, b), (b, a)):
                sql = f"SELECT quote(timediff({left},{right}))"
                actual = sweat("rows " + sql)
                assert actual == stock.execute(sql).fetchone()[0], (sql, actual)
        for sql in (
            "SELECT timediff('now','now')",
            "SELECT timediff(date('now'),date('now'))",
        ):
            assert sweat("rows " + sql) == stock.execute(sql).fetchone()[0]
        for sql in (
            "SELECT timediff() WHERE 0",
            "SELECT timediff('2000-01-01')",
            "SELECT timediff('2000-01-01','2000-01-02','utc')",
            "CREATE TABLE elapsed(a,b, CHECK(timediff(a,b) IS NULL OR a IS NOT NULL))",
            "CREATE INDEX span ON elapsed(timediff(a,b))",
            "CREATE INDEX missing_arg ON elapsed(timediff(a))",
            "INSERT INTO elapsed VALUES('2024-02-29','2023-02-28')",
            "INSERT INTO elapsed VALUES('now','2023-02-28')",
            "UPDATE elapsed SET b='NoW'",
            "INSERT INTO elapsed VALUES('2000-01-01','subsecond')",
            "INSERT INTO elapsed VALUES(NULL,'now')",
            "INSERT INTO elapsed VALUES('invalid','now')",
        ):
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as exc:
                expected = f"error {exc.sqlite_errorcode & 255}"
            actual = sweat("step " + sql)
            assert actual == expected, (sql, actual, expected)
        sql = "SELECT quote(timediff(a,b)) FROM elapsed ORDER BY rowid"
        assert sweat("rows " + sql) == "|".join(v for v, in stock.execute(sql))
    with closing(sqlite3.connect(path)) as saved:
        assert saved.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_date_indexes(argv, path):
    check_timediff(argv, Path(str(path) + ".timediff"))
    check_local_timezone(argv, Path(str(path) + ".localtime"))
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as stock:
        stock.executescript("""
            CREATE TABLE events(id INTEGER PRIMARY KEY,ts,mod,fmt);
            INSERT INTO events VALUES(1,'2024-02-29T23:15:43.678-04:30','start of month','%F'),
                                     (2,'-0001-12-31','+1 day','%Y/%G/%g'),
                                     (3,2451544.50000001,'subsecond',NULL);
            CREATE INDEX months ON events(date(ts,'start of month'));
            CREATE INDEX days ON events(julianday(ts,mod),unixepoch(ts,mod));
        """)
    shutil.copyfile(reference, path)
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        def check(sql, query=False):
            try:
                result = stock.execute(sql).fetchall()
                expected = "|".join(str(v) for v, in result) if query else "ok"
            except sqlite3.Error as exc:
                expected = f"error {exc.sqlite_errorcode & 255}"
            got = sweat(("rows " if query else "step ") + sql)
            assert got == expected, (sql, got, expected)

        for sql in (
            "CREATE INDEX stamp ON events(strftime(fmt,ts,mod),time(ts)) WHERE datetime(ts) IS NOT NULL",
            "CREATE INDEX bad_clock ON events(CURRENT_TIMESTAMP)",
            "CREATE INDEX bad_clock ON events(time(CURRENT_DATE))",
            "CREATE INDEX misused ON events(ts) WHERE CURRENT_TIME IS NOT NULL",
            "CREATE INDEX implicit ON events(datetime())",
            "CREATE INDEX explicit ON events(unixepoch('NoW'))",
            "UPDATE events SET ts='now' WHERE id=1",
            "INSERT INTO events VALUES(4,0,'unixepoch','%s')",
            "INSERT INTO events VALUES(5,'unreadable','utc','%F')",
            "INSERT INTO events VALUES(15,'12:30:14.'||replace(hex(zeroblob(200)),'0','9'),'auto','%F')",
            "INSERT INTO events VALUES(16,'12:30:14.'||replace(hex(zeroblob(200)),'0','9'),'start of month','%F')",
            "INSERT INTO events VALUES(6,NULL,'localtime',NULL)",
            "BEGIN", "INSERT INTO events VALUES(7,'2000-02-29','+1 day','%Y')",
            "INSERT OR FAIL INTO events VALUES(8,0,'auto','%F'),(9,'2020-01-01','localtime',NULL)",
            "COMMIT",
            "INSERT INTO events VALUES(8,'2020-10-31','utc','%Y')",
            "INSERT INTO events VALUES(8,'SUBSECOND','weekday 0','%G')",
            "CREATE TABLE audit(k,ts,modifier,CHECK(date(ts,modifier) IS NULL OR ts IS NOT NULL))",
            "INSERT INTO audit VALUES(1,'2001-01-02','start of month')",
            "UPDATE audit SET ts='now',modifier=NULL",
            "INSERT INTO audit VALUES(2,NULL,'utc')",
            "CREATE TABLE constant_clock(k CHECK(CURRENT_DATE IS NOT NULL AND date(CURRENT_DATE) IS NOT NULL))",
            "INSERT INTO constant_clock VALUES(1)",
            "CREATE TABLE guarded(k,ts,mod,fmt)",
            "CREATE INDEX expression ON guarded(CASE WHEN k THEN datetime(ts,mod) END)",
            "CREATE INDEX formatter ON guarded(strftime(fmt,ts,mod))",
            "CREATE INDEX conditional ON guarded(k) WHERE k AND date(ts,mod) IS NOT NULL",
            "INSERT INTO guarded VALUES(0,'now','utc',NULL)",
            "UPDATE guarded SET k=1",
            "INSERT INTO guarded VALUES(0,'now',NULL,'%bad')",
            "INSERT INTO guarded VALUES(1,'invalid','utc','%F')",
            "INSERT INTO guarded VALUES(1,'2024-01-31','invalid','%F')",
            "INSERT INTO guarded VALUES(1,1e99,'utc','%F')",
            "INSERT INTO guarded VALUES(1,X'6e6f7700626164','start of year','%F')",
            "INSERT INTO guarded VALUES(1,'2024-02-29'||char(0)||'x','start of month'||char(0)||'x','%Y'||char(0)||'x')",
            "CREATE TABLE fresh(k)",
            "CREATE INDEX empty_clock ON fresh(julianday())",
            "INSERT INTO fresh VALUES(1)",
            "DROP INDEX empty_clock",
            "CREATE INDEX no_format ON fresh(strftime())",
            "INSERT INTO fresh VALUES(1)",
            "CREATE TABLE uniq(ts)",
            "CREATE UNIQUE INDEX bucket ON uniq(date(ts,'start of month'))",
            "INSERT INTO uniq VALUES('2024-02-01')",
            "INSERT INTO uniq VALUES('2024-02-29') ON CONFLICT(date(uniq.ts,'start of month')) DO NOTHING",
        ):
            check(sql)
        for query in (
            "SELECT id FROM events WHERE date(ts,'start of month')='2024-03-01' ORDER BY id",
            "SELECT quote(date(ts,mod))||'/'||quote(datetime(ts,mod))||'/'||typeof(unixepoch(ts,mod)) FROM events ORDER BY id",
            "SELECT quote(strftime(fmt,ts,mod)) FROM events ORDER BY id",
            "SELECT id FROM events ORDER BY id", "SELECT count(*) FROM fresh",
            "SELECT count(*) FROM constant_clock", "SELECT quote(ts) FROM audit ORDER BY k",
        ):
            check(query, query=True)
        assert "months" in sweat("plan SELECT id FROM events WHERE date(ts,'start of month')='2024-03-01'")
    with closing(sqlite3.connect(reference)) as stock, closing(sqlite3.connect(path)) as actual:
        assert actual.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        for index, key, predicate in (
            ("months", "date(ts,'start of month')", "1"),
            ("days", "julianday(ts,mod),unixepoch(ts,mod)", "1"),
            ("stamp", "strftime(fmt,ts,mod),time(ts)", "datetime(ts) IS NOT NULL"),
        ):
            sql = f"SELECT id,{key} FROM events INDEXED BY {index} WHERE {predicate} ORDER BY {key},id"
            assert list(actual.execute(sql)) == list(stock.execute(sql)), index


def check_scalar_indexes(argv, path):
    check_date_indexes(argv, Path(str(path) + ".dates"))
    check_rowid_index_bindings(argv, Path(str(path) + ".rowid"))
    check_conversion_indexes(argv, Path(str(path) + ".conversions"))
    check_boolean_pattern_indexes(argv, Path(str(path) + ".patterns"))
    reference = Path(str(path) + ".oracle")
    key = "CASE k WHEN 'a' THEN n*2+z WHEN 'b' THEN -z ELSE abs(n-3) END"
    predicate = "NOT (n BETWEEN 7 AND 15) AND (z IN (0,1,2) OR k IS NULL)"
    with closing(sqlite3.connect(reference)) as stock:
        stock.executescript(f"""
            CREATE TABLE t(id INTEGER PRIMARY KEY,k TEXT COLLATE NOCASE,n NUMERIC,z);
            INSERT INTO t VALUES(1,'A',4,1),(2,'b',8,3),(3,NULL,5,0),(4,'Z',2.5,1);
            CREATE UNIQUE INDEX chosen ON t(({key}) DESC) WHERE {predicate};
            CREATE INDEX arithmetic ON t((n+z)*2, k COLLATE NOCASE);
        """)
    shutil.copyfile(reference, path)
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in (
            "CREATE INDEX folded ON t(coalesce(lower(k),hex(n)) COLLATE RTRIM)",
            "CREATE INDEX boundaries ON t(CASE WHEN z=n THEN 'same' WHEN n>k THEN 'big' END)",
            "CREATE INDEX ints ON t(abs(z))", "CREATE INDEX labels ON t(coalesce(k,''))",
            "CREATE INDEX plain_names ON t(k)",
            "CREATE INDEX fragments ON t(substr(trim(k),1,2), instr(k,'a'))",
            "CREATE INDEX chosen_text ON t(iif(z=0,replace(k,'a','x'),substring(k,-2)))",
            "CREATE INDEX by_cast ON t(CAST(n AS TEXT), CAST(k AS INTEGER))",
            "CREATE INDEX by_shift ON t(n << z)",
            "CREATE INDEX mixed_key ON t(max(k COLLATE RTRIM,'a') COLLATE RTRIM)",
            "CREATE INDEX by_max ON t(max(k COLLATE RTRIM,'a'), nullif(k,'a'))",
            "BEGIN", "INSERT INTO t VALUES(5,'c',4,0),(6,'a',3,3)",
            "UPDATE t SET n=5 WHERE id=5", "ROLLBACK",
            "INSERT INTO t VALUES(5,'a',4,1)",
            f"INSERT INTO t VALUES(5,'a',4,1) ON CONFLICT({key}) WHERE {predicate} DO UPDATE SET n=6",
            "INSERT INTO t VALUES(11,'007',7,2)", "INSERT INTO t VALUES(5,'B','8','2')", "INSERT INTO t VALUES(6,'0',NULL,0)",
            "UPDATE t SET n=n+1,z=1 WHERE id=3", "DELETE FROM t WHERE id=2",
            "BEGIN", "INSERT INTO t VALUES(7,'non',3,0),(8,'a',2,-9223372036854775808)", "COMMIT",
            "INSERT INTO t VALUES(9,'',9223372036854775807,2), (10,'',4.5,X'32')",
        ):
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as error:
                expected = f"error {error.sqlite_errorcode & 255}"
            assert (got := sweat("step " + sql)) == expected, (sql, got, expected)
            for where in ("1", f"({key})=9 AND {predicate}", "(n+z)*2>5", "(n+z)*2='10'",
                          "coalesce(lower(k),hex(n)) COLLATE RTRIM='a '", "abs(z)=2", "n=k", "k=z", "coalesce(k,'')=CAST(7 AS INTEGER)", "k=CAST(7 AS INTEGER)"):
                query = "SELECT id FROM t WHERE " + where + " ORDER BY id"
                assert sweat("rows " + query) == "|".join(str(row[0]) for row in stock.execute(query)), (sql, query)
        assert "chosen" in sweat(f"plan SELECT id FROM t WHERE ({key})=9 AND {predicate}")
        assert "SCAN" in sweat(f"plan SELECT id FROM t WHERE ({key})=9")
        assert "arithmetic" in sweat("plan SELECT id FROM t WHERE (n+z)*2=10")
        for expr, index in (("substr(trim(k),1,2)", "fragments"), ("iif(z=0,replace(k,'a','x'),substring(k,-2))", "chosen_text"),
                            ("max(k COLLATE RTRIM,'a')", "mixed_key")):
            query = f"SELECT id FROM t WHERE {expr}='a'"
            assert index in sweat("plan " + query), query
            assert sweat("rows " + query + " ORDER BY id") == "|".join(str(r[0]) for r in stock.execute(query + " ORDER BY id")), query
        assert "SCAN" in sweat("plan SELECT id FROM t WHERE coalesce(k,'')=CAST(7 AS INTEGER)")
        assert "SCAN" in sweat("plan SELECT id FROM t WHERE (z+n)*2=10")
        for term in ("CAST(k AS TEXT)='a'", "+k='a'", "upper(k COLLATE NOCASE)='a'",
                     "lower(k) BETWEEN 'A' COLLATE NOCASE AND 'A' COLLATE NOCASE",
                     "max(k COLLATE RTRIM,'a') COLLATE BINARY='a'",
                     "(CASE WHEN z=n THEN k ELSE k COLLATE NOCASE END)='a'"):
            query = f"SELECT id FROM t WHERE {term} ORDER BY id"
            assert sweat("rows " + query) == "|".join(str(r[0]) for r in stock.execute(query)), query
        for op in ("<<", ">>"):
            for count in (-9223372036854775808, -65, -64, -63, -1, 0, 1, 63, 64, 65):
                query = f"SELECT -3 {op} {count}"
                assert sweat("rows " + query) == str(stock.execute(query).fetchone()[0]), query
        assert sweat("CREATE TABLE quoted(n)") == "ok"
        assert sweat("CREATE UNIQUE INDEX quoted_key ON quoted(('n'))") == "ok"
        assert sweat("INSERT INTO quoted VALUES(1),(2)") == "ok"
        assert sweat("step INSERT INTO quoted VALUES(2) ON CONFLICT('n') DO NOTHING") == "error 1"
        assert sweat("step INSERT INTO quoted VALUES(2) ON CONFLICT(n) DO NOTHING") == "ok"
        assert sweat('CREATE TABLE precision("" REAL)') == "ok"
        assert sweat('INSERT INTO precision VALUES(9007199254740992)') == "ok"
        assert sweat('CREATE INDEX exact ON precision("") WHERE ""<9007199254740993') == "ok"
        assert sweat('rows SELECT rowid FROM precision WHERE ""<9007199254740993') == "1"
        for sql in ("CREATE INDEX unbound ON t(n+:p)", "CREATE INDEX nondet ON t(random())",
                    "CREATE INDEX absent ON t(z+missing)", "CREATE INDEX sub ON t((SELECT 1)+z)"):
            assert sweat(sql) == "error 1", sql
    with closing(sqlite3.connect(path)) as db, closing(sqlite3.connect(reference)) as stock:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        for index, expr, where in (("chosen", key, predicate), ("arithmetic", "(n+z)*2", "1"),
                                   ("folded", "coalesce(lower(k),hex(n))", "1"),
                                   ("boundaries", "CASE WHEN z=n THEN 'same' WHEN n>k THEN 'big' END", "1")):
            query = f"SELECT id,typeof({expr}),{expr} FROM t INDEXED BY {index} WHERE {where} ORDER BY id"
            assert list(db.execute(query)) == list(stock.execute(query)), index


def check_expression_indexes(argv, path):
    check_scalar_indexes(argv, Path(str(path) + ".scalar"))
    reference = Path(str(path) + ".ref")
    predicate = "(flag>2 OR n IS NULL) AND k IS NOT NULL"
    for target in (path, reference):
        with closing(sqlite3.connect(target)) as stock:
            stock.executescript(f"""CREATE TABLE t(id INTEGER PRIMARY KEY,k TEXT COLLATE NOCASE,flag,n);
                INSERT INTO t VALUES(1,'a',3,71),(2,'A',1,2),(3,NULL,4,7),(4,'é',NULL,NULL);
                CREATE UNIQUE INDEX active_name ON t(lower(k) COLLATE BINARY) WHERE {predicate};""")
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in (
            "CREATE INDEX sizes ON t(length(k), typeof(n) DESC) WHERE (n>0 AND flag>=1) OR n IS NULL",
            "CREATE INDEX capitals ON t(upper(k) COLLATE RTRIM)",
            "INSERT INTO t VALUES(5,'A',0,NULL)",
            f"INSERT INTO t VALUES(5,'A',0,NULL) ON CONFLICT(lower(k)) WHERE {predicate} DO UPDATE SET k='abc'",
            "INSERT INTO t VALUES(5,'A',NULL,0)",
            "INSERT INTO t VALUES(6,'ABC',4,3) ON CONFLICT(k) DO NOTHING",
            "BEGIN", "UPDATE t SET flag=5 WHERE id=5", "DELETE FROM t WHERE id=4", "ROLLBACK",
            "UPDATE t SET k=CAST(X'C3A90042' AS TEXT) WHERE id=2", "DELETE FROM t WHERE id=3",
        ):
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as error:
                expected = f"error {error.sqlite_errorcode & 255}"
            assert (got := sweat("step " + sql)) == expected, (sql, got, expected)
            for where in ("lower(k)='a'", "k='A'", "lower(k)='a' AND n IS NULL AND k IS NOT NULL",
                          f"lower(k)='a' AND {predicate}", "upper(k) COLLATE RTRIM='A '",
                          "length(k)=1 AND (n>0 AND flag>=1 OR n IS NULL)",
                          "length(k)='1' AND (n>0 AND flag>=1 OR n IS NULL)"):
                query = "SELECT id FROM t WHERE " + where + " ORDER BY id"
                assert sweat("rows " + query) == "|".join(str(row[0]) for row in stock.execute(query)), (sql, query)
        assert "active_name" in sweat("plan SELECT id FROM t WHERE lower(k)='a' AND " + predicate)
        assert "SCAN" in sweat("plan SELECT id FROM t WHERE lower(k)='a' AND flag=1")
        assert "SCAN" in sweat("plan SELECT id FROM t WHERE k='A' AND " + predicate)
    with closing(sqlite3.connect(path)) as db, closing(sqlite3.connect(reference)) as stock:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        for index, where in (("active_name", predicate), ("sizes", "(n>0 AND flag>=1) OR n IS NULL"),
                             ("capitals", "1")):
            sql = f"SELECT id,hex(k),n FROM t INDEXED BY {index} WHERE {where} ORDER BY id"
            assert list(db.execute(sql)) == list(stock.execute(sql))


def check_partial_indexes(argv, path):
    check_expression_indexes(argv, Path(str(path) + ".expressions"))
    reference = Path(str(path) + ".reference")
    for target in (path, reference):
        with closing(sqlite3.connect(target)) as db:
            db.executescript("""
                CREATE TABLE t(id INTEGER PRIMARY KEY,k TEXT COLLATE NOCASE,active INTEGER);
                INSERT INTO t VALUES(1,'dup',NULL),(2,'DUP',1),(3,'extra',0),(4,NULL,NULL);
                CREATE UNIQUE INDEX active_key ON t(k DESC) WHERE active IS NOT NULL;
            """)
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        statements = [
            "CREATE UNIQUE INDEX idle_key ON t(k COLLATE BINARY) WHERE active IS NULL",
            "INSERT INTO t VALUES(5,'DUP',NULL)",
            "INSERT INTO t VALUES(6,'dup',NULL)",
            "INSERT INTO t VALUES(6,'dup',2)",
            "INSERT INTO t VALUES(6,'DuP',2) ON CONFLICT(k) DO NOTHING",
            "INSERT INTO t VALUES(6,'DuP',2) ON CONFLICT(k) WHERE active IS NOT NULL DO NOTHING",
            "INSERT INTO t VALUES(6,'dup',NULL) ON CONFLICT(k) WHERE active IS NULL DO UPDATE SET k='replaced'",
            "BEGIN",
            "UPDATE t SET active=1 WHERE id=5",
            "UPDATE t SET active=NULL WHERE id=2",
            "DELETE FROM t WHERE id=5",
            "UPDATE t SET active=NULL WHERE id=2",
            "INSERT OR REPLACE INTO t VALUES(6,'extra',1)",
            "ROLLBACK",
            "DELETE FROM t WHERE id=2",
            "UPDATE t SET active=1 WHERE id=5",
            "INSERT INTO t VALUES(7,NULL,NULL),(8,NULL,NULL)",
            "INSERT INTO t VALUES(7,'DUP',2) ON CONFLICT DO NOTHING",
            "BEGIN",
            "INSERT INTO t VALUES(9,'other',1),(10,'dup',1)",
            "COMMIT",
            "CREATE INDEX live_names ON t(k) WHERE k NOTNULL",
            "CREATE UNIQUE INDEX high_key ON t(k) WHERE active >= 2.0",
            "INSERT INTO t VALUES(9,'unique','3')",
            "INSERT INTO t VALUES(10,'UNIQUE',2) ON CONFLICT(k) WHERE active>=2.00 DO NOTHING",
            "INSERT INTO t VALUES(10,'UNIQUE',2) ON CONFLICT(k) WHERE active>=2.0 DO NOTHING",
            "CREATE INDEX low_key ON t(active) WHERE k<'Z'",
            "UPDATE OR REPLACE t SET active=3 WHERE id=7",
            "UPDATE t SET k='z' WHERE id=9",
            "DELETE FROM t WHERE id=8",
            "CREATE TABLE overlap(k TEXT, flag INTEGER)",
            "CREATE UNIQUE INDEX full_key ON overlap(k)",
            "CREATE UNIQUE INDEX part_key ON overlap(k COLLATE NOCASE) WHERE flag=1",
            "INSERT INTO overlap VALUES('x',1)",
            "INSERT INTO overlap VALUES('X',1) ON CONFLICT(k) WHERE flag=1 DO NOTHING",
            "DROP INDEX full_key",
            "CREATE UNIQUE INDEX full_key ON overlap(k)",
            "INSERT INTO overlap VALUES('X',1) ON CONFLICT(k) WHERE flag=1 DO NOTHING",
        ]
        checks = ("SELECT printf('%d/%s/%s',id,k,active) FROM t ORDER BY id",
                  "SELECT id FROM t WHERE k='dUp' ORDER BY id",
                  "SELECT id FROM t WHERE k='dUp' AND active IS NULL ORDER BY id",
                  "SELECT id FROM t WHERE k='dUp' AND active IS NOT NULL ORDER BY id",
                  "SELECT id FROM t WHERE k COLLATE BINARY='DUP' AND active IS NULL ORDER BY id",
                  "SELECT id FROM t WHERE active IS NOT NULL OR k='dup' ORDER BY id",
                  "SELECT id FROM t WHERE k='z' AND active>=2.0 ORDER BY id",
                  "SELECT id FROM t WHERE k='dup' AND active>=1 ORDER BY id",
                  "SELECT id FROM t WHERE active>=1 AND k<'Z' ORDER BY id")
        for sql in statements:
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as error:
                expected = f"error {error.sqlite_errorcode & 255}"
            assert (actual := sweat("step " + sql)) == expected, (sql, actual, expected)
            for query in checks:
                expected_rows = "|".join(str(row[0]) for row in stock.execute(query))
                assert sweat("rows " + query) == expected_rows, (sql, query, expected_rows)

    with lock_worker(argv, path) as reopened:
        assert reopened("INSERT INTO t VALUES(10,'dup',1)") == "error 19"
        assert reopened("VACUUM") == "ok"
    with closing(sqlite3.connect(path)) as actual, closing(sqlite3.connect(reference)) as stock:
        assert actual.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        for index, condition in (("active_key", "active IS NOT NULL"), ("idle_key", "active IS NULL"),
                                 ("live_names", "k IS NOT NULL"), ("high_key", "active >= 2.0"),
                                 ("low_key", "k<'Z'")):
            sql = f"SELECT id,k FROM t INDEXED BY {index} WHERE {condition} ORDER BY id"
            assert list(actual.execute(sql)) == list(stock.execute(sql))



def check_trigger_ddl(argv, path):
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as db:
        db.executescript("""
            CREATE TABLE items(k TEXT);
            CREATE TABLE audit(msg TEXT);
            CREATE TABLE old(k);
            CREATE TRIGGER old_update AFTER UPDATE ON old BEGIN SELECT 1; END;
        """)
    shutil.copyfile(reference, path)
    create = ('create trigger if not exists "New audit" after insert on items '
              "when NEW.k IS NOT NULL begin "
              "insert into audit values(CASE WHEN NEW.k='x' THEN 'x;end' ELSE upper(NEW.k) END); "
              "insert into audit values(NEW.rowid || ':' || NEW.k); end")
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in (
            create, "INSERT INTO items VALUES('x'),(NULL)", create,
            create.replace("if not exists ", ""), "DROP TRIGGER IF EXISTS missing", "DROP TRIGGER missing",
            "BEGIN", 'DROP TRIGGER "nEw AuDit"', "INSERT INTO items VALUES('quiet')", "ROLLBACK",
            "INSERT INTO items VALUES('y')", "BEGIN", 'DROP TRIGGER "New audit"', "COMMIT",
            "INSERT INTO items VALUES('silent')", "BEGIN", create, "ROLLBACK", "INSERT INTO items VALUES('none')",
            'DROP TRIGGER old_update', "INSERT INTO old VALUES('available')", create,
            "CREATE TRIGGER self_insert AFTER INSERT ON items BEGIN INSERT INTO items VALUES(NEW.k || ':nested'); END",
            "INSERT INTO items VALUES('recursive')", "DROP TRIGGER self_insert",
            "CREATE TRIGGER nested_to_old AFTER INSERT ON audit BEGIN INSERT INTO old VALUES(NEW.msg); END",
            "INSERT INTO audit VALUES('nested')", "DROP TRIGGER nested_to_old",
            "CREATE TRIGGER cross_update AFTER INSERT ON items BEGIN INSERT INTO audit VALUES(NEW.k); UPDATE items SET k=NULL; END",
            "INSERT INTO items VALUES('cross')", "DROP TRIGGER cross_update",
        ):
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            assert sweat(sql) == expected, sql
            counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
            assert sweat("counters") == "|".join(map(str, counters)), (sql, counters)
            for query in ("SELECT sql FROM sqlite_schema WHERE type='trigger' ORDER BY name",
                          "SELECT coalesce(k,'<null>') FROM items ORDER BY rowid",
                          "SELECT msg FROM audit ORDER BY rowid"):
                assert sweat("rows " + query) == "|".join(str(row[0]) for row in stock.execute(query)), (sql, query)
        # A rejected body must neither add catalog rows nor restrict subsequent writes.
        for sql in (
            "CREATE TRIGGER no BEFORE INSERT ON items BEGIN VACUUM; END",
            "CREATE TRIGGER no AFTER INSERT ON items BEGIN INSERT INTO audit VALUES(NEW.missing); END",
            "CREATE TRIGGER no AFTER INSERT ON items BEGIN INSERT INTO missing VALUES(NEW.k); END",
        ):
            assert sweat(sql) == "error 1", sql
            assert sweat("rows SELECT count(*) FROM sqlite_schema WHERE name='no'") == "0"
        # Internal action semicolons and quoted END text must leave the outer statement boundary intact.
        batch = 'DROP TRIGGER "New audit"; ' + create + "; INSERT INTO items VALUES('batch')"
        stock.executescript(batch)
        assert sweat(batch) == "ok"
    with closing(sqlite3.connect(path)) as actual, closing(sqlite3.connect(reference)) as stock:
        for conn in (actual, stock):
            conn.execute("INSERT INTO items VALUES('reopened')")
        assert list(actual.execute("SELECT msg FROM audit ORDER BY rowid")) == list(stock.execute("SELECT msg FROM audit ORDER BY rowid"))
        assert actual.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_trigger_storage(argv, path):
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as db:
        db.executescript("""
            CREATE TABLE source(id INTEGER PRIMARY KEY AUTOINCREMENT, k TEXT, n INTEGER);
            CREATE TABLE aut_a(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT UNIQUE);
            CREATE TABLE aut_b(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);
            CREATE TABLE keyed(k TEXT COLLATE NOCASE, n INTEGER, v TEXT, PRIMARY KEY(n DESC,k)) WITHOUT ROWID;
            CREATE INDEX keyed_by_v ON keyed(v);
            CREATE TABLE input(k TEXT COLLATE NOCASE, n INTEGER, rowid TEXT, PRIMARY KEY(n,k DESC)) WITHOUT ROWID;
            CREATE TRIGGER two_sinks AFTER INSERT ON source WHEN NEW.n>=0 BEGIN
              INSERT INTO aut_a(v) VALUES(NEW.k);
              INSERT INTO aut_b(v) VALUES(NEW.k);
            END;
            CREATE TRIGGER keyed_sink AFTER INSERT ON source BEGIN
              INSERT INTO keyed(k,n,v) VALUES(NEW.k,NEW.n,NEW.id);
              INSERT INTO aut_a(v) VALUES(NEW.k||':'||NEW.n);
            END;
        """)
    shutil.copyfile(reference, path)
    queries = ("SELECT rowid||':'||name||':'||seq FROM sqlite_sequence ORDER BY rowid",
               "SELECT id||':'||k||':'||n FROM source ORDER BY id",
               "SELECT id||':'||v FROM aut_a ORDER BY id", "SELECT id||':'||v FROM aut_b ORDER BY id",
               "SELECT k||':'||n||':'||v FROM keyed ORDER BY n,k",
               "SELECT k||':'||n||':'||rowid FROM input ORDER BY n,k")
    def compare(sql):
        try:
            stock.execute(sql).fetchall()
            expected = "ok"
        except sqlite3.Error as error:
            expected = "error " + str(error.sqlite_errorcode & 255)
        assert sweat(("step " if sql.startswith("INSERT") else "") + sql) == expected, sql
        counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
        actual = sweat("counters")
        assert actual == "|".join(map(str, counters)), (sql, actual, counters)
        for query in queries:
            actual = sweat("rows " + query)
            expected_rows = "|".join(row[0] for row in stock.execute(query))
            assert actual == expected_rows, (sql, query, actual, expected_rows)
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in (
            "INSERT INTO source(k,n) SELECT 'unused',42 WHERE 0",
            "INSERT INTO source(k,n) VALUES('quiet',-1),('a',1),('b',2)",
            "INSERT OR IGNORE INTO source(k,n) VALUES('A',1),('a',3)",
            "INSERT OR FAIL INTO source(k,n) VALUES('c',4),('a',5)",
            "DELETE FROM aut_b", "INSERT OR REPLACE INTO source(k,n) VALUES('d',6)",
            "BEGIN", "INSERT INTO source(k,n) VALUES('e',7),('a',8)", "ROLLBACK",
            "CREATE TRIGGER keyed_owner AFTER INSERT ON input WHEN NEW.n > 0 BEGIN "
            "INSERT INTO keyed(k,n,v) VALUES(NEW.k,NEW.n,NEW.rowid); "
            "INSERT INTO aut_b(v) VALUES(NEW.rowid); END",
            "INSERT INTO input VALUES('first',10,'one'),('quiet',0,'two')",
            "INSERT OR IGNORE INTO input VALUES('FIRST',10,'three'),('a',1,'four')",
            "INSERT INTO input VALUES('FIRST',10,'new') ON CONFLICT(n,k) DO UPDATE SET rowid='updated'",
            "INSERT OR REPLACE INTO input VALUES('FIRST',10,'five')",
            "BEGIN", "INSERT INTO input VALUES('z',11,'six')", "ROLLBACK",
            "INSERT INTO aut_b(id,v) VALUES(9223372036854775807,'max')",
            "INSERT INTO input VALUES('full',12,'boom')",
        ):
            compare(sql)
        assert sweat("CREATE TRIGGER bad AFTER INSERT ON input BEGIN INSERT INTO aut_b(v) VALUES(NEW._rowid_); END") == "error 1"
        assert sweat("CREATE TRIGGER bad AFTER INSERT ON input BEGIN INSERT INTO keyed(oid) VALUES(1); END") == "error 1"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_trigger_events(argv, path):
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as db:
        db.executescript("""
            CREATE TABLE src(id INTEGER PRIMARY KEY, value TEXT COLLATE NOCASE, other);
            CREATE TABLE keyed(k TEXT, n INTEGER, PRIMARY KEY(n DESC,k)) WITHOUT ROWID;
            CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT);
            CREATE TABLE audit_child(id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT);
            CREATE TABLE guarded(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT NOT NULL DEFAULT 'fallback' UNIQUE);
            CREATE TABLE before_log(id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT);
            CREATE TABLE replace_parent(k INTEGER PRIMARY KEY);
            CREATE TABLE feedback(id INTEGER PRIMARY KEY, p REFERENCES replace_parent(k) ON DELETE SET NULL, v);
            CREATE TABLE removed(id INTEGER PRIMARY KEY, p REFERENCES replace_parent(k) ON DELETE CASCADE, v);
            CREATE TABLE hit(msg TEXT UNIQUE);
            CREATE TABLE parent(k INTEGER PRIMARY KEY);
            CREATE TABLE child(k INTEGER PRIMARY KEY REFERENCES parent(k) ON UPDATE CASCADE ON DELETE CASCADE);
            CREATE TABLE grand(k INTEGER PRIMARY KEY REFERENCES child(k) ON UPDATE CASCADE ON DELETE CASCADE);
            INSERT INTO parent VALUES(7);
            INSERT INTO child VALUES(7);
            INSERT INTO grand VALUES(7);
            INSERT INTO src VALUES(1,'a',0),(2,'b',0),(3,NULL,0);
            INSERT INTO keyed VALUES('a',1),('b',2);
            CREATE TRIGGER source_old AFTER DELETE ON src WHEN OLD.id<>3
            BEGIN INSERT INTO audit(msg) VALUES('delete:'||OLD.rowid||':'||OLD.value); END;
        """)
    shutil.copyfile(reference, path)
    queries = ("SELECT id||':'||ifnull(value,'null')||':'||other FROM src ORDER BY id",
               "SELECT k||':'||n FROM keyed ORDER BY n,k", "SELECT id||':'||msg FROM audit ORDER BY id",
               "SELECT msg FROM hit ORDER BY msg", "SELECT name||':'||seq FROM sqlite_sequence ORDER BY rowid",
               "SELECT k FROM child ORDER BY k", "SELECT k FROM grand ORDER BY k",
               "SELECT id||':'||v FROM guarded ORDER BY id", "SELECT id||':'||msg FROM before_log ORDER BY id",
               "SELECT id||':'||ifnull(p,'null')||':'||v FROM feedback", "SELECT id||':'||v FROM removed")
    statements = [
        "CREATE TRIGGER preview BEFORE INSERT ON guarded BEGIN INSERT INTO before_log(msg) VALUES("
        "'insert:'||NEW.rowid||':'||NEW.id||':'||typeof(NEW.v)||':'||ifnull(NEW.v,'null')); END",
        "CREATE TRIGGER saved AFTER INSERT ON guarded BEGIN INSERT INTO before_log(msg) VALUES("
        "'saved:'||NEW.id||':'||NEW.v); END",
        "CREATE TRIGGER inspect UPDATE OF v ON guarded BEGIN INSERT INTO before_log(msg) VALUES("
        "'update:'||OLD.id||':'||OLD.v||':'||NEW.id||':'||ifnull(NEW.v,'null')); END",
        "CREATE TRIGGER guard_delete BEFORE DELETE ON guarded BEGIN INSERT INTO before_log(msg) VALUES("
        "'delete:'||OLD.id||':'||OLD.v); END",
        "INSERT INTO guarded(v) SELECT 1 WHERE 0", "INSERT INTO guarded(v) VALUES(18)",
        "INSERT INTO guarded VALUES('3','orig')", "INSERT OR IGNORE INTO guarded(v) VALUES(NULL)",
        "INSERT OR REPLACE INTO guarded(v) VALUES(NULL)", "INSERT INTO guarded(v) VALUES(NULL)",
        "UPDATE OR IGNORE guarded SET v=NULL WHERE id=3", "UPDATE OR REPLACE guarded SET v=NULL WHERE id=3",
        "INSERT INTO guarded VALUES(3,'upsert') ON CONFLICT(id) DO UPDATE SET v=excluded.v",
        "INSERT INTO guarded VALUES(3,'dupe') ON CONFLICT DO NOTHING", "BEGIN",
        "UPDATE OR FAIL guarded SET v='same'", "ROLLBACK", "DELETE FROM guarded WHERE id=3",
        "CREATE TRIGGER up AFTER UPDATE OF VaLuE,other,missing ON src WHEN NEW.value='A' AND OLD.id>0 "
        "BEGIN INSERT INTO audit(msg) VALUES('up:'||OLD.id||':'||NEW.id||':'||OLD.value||':'||NEW.value); "
        "INSERT INTO hit SELECT NEW.value; END",
        "CREATE TRIGGER row_event AFTER UPDATE OF _rowid_ ON src BEGIN "
        "INSERT INTO audit(msg) VALUES('rowid:'||OLD._rowid_||':'||NEW._rowid_); END",
        "CREATE TRIGGER all_events AFTER UPDATE ON src BEGIN "
        "INSERT INTO audit(msg) VALUES('all:'||OLD.rowid||':'||NEW.rowid); END",
        "CREATE TRIGGER keyed_update AFTER UPDATE OF n ON keyed BEGIN "
        "INSERT INTO audit(msg) VALUES('key:'||OLD.k||':'||OLD.n||':'||NEW.k||':'||NEW.n); END",
        "CREATE TRIGGER keyed_delete AFTER DELETE ON keyed BEGIN "
        "INSERT INTO audit(msg) VALUES('keydel:'||OLD.k||':'||OLD.n); END",
        "CREATE TRIGGER keyed_preview BEFORE UPDATE OF n ON keyed WHEN OLD.n<>NEW.n BEGIN "
        "INSERT INTO audit(msg) VALUES('before-key:'||OLD.k||':'||OLD.n||':'||NEW.k||':'||NEW.n); END",
        "CREATE TRIGGER keyed_gone BEFORE DELETE ON keyed BEGIN "
        "INSERT INTO audit(msg) VALUES('before-keydel:'||OLD.k||':'||OLD.n); END",
        "CREATE TRIGGER keyed_candidate BEFORE INSERT ON keyed BEGIN "
        "INSERT INTO audit(msg) VALUES('before-keyins:'||NEW.k||':'||NEW.n); END",
        "UPDATE src SET value=value WHERE 0", "UPDATE src SET rowid=4 WHERE id=1",
        "UPDATE src SET _rowid_=1 WHERE id=4", "UPDATE src SET value=value WHERE id=1",
        "UPDATE OR IGNORE src SET other=2 WHERE id=1", "BEGIN",
        "UPDATE src SET value='a' WHERE id<=2", "ROLLBACK",
        "UPDATE OR FAIL src SET value='a' WHERE id=2",
        "INSERT OR IGNORE INTO src VALUES(1,'a',5) ON CONFLICT(id) DO UPDATE SET value=excluded.value",
        "INSERT INTO src VALUES(4,'z',1) ON CONFLICT(id) DO UPDATE SET value=excluded.value",
        "UPDATE keyed SET k='changed',n=n+10 WHERE n=1",
        "INSERT INTO keyed VALUES('changed',11) ON CONFLICT DO UPDATE SET n=12",
        "DELETE FROM keyed WHERE n=12", "BEGIN", "DELETE FROM src WHERE id=1", "ROLLBACK",
        "DELETE FROM src WHERE id>=3", "DELETE FROM src WHERE id=1",
        "PRAGMA foreign_keys=ON",
    ]
    for name in ("parent", "child", "grand"):
        statements += [
            f"CREATE TRIGGER bu_{name} BEFORE UPDATE ON {name} BEGIN INSERT INTO audit(msg) "
            f"VALUES('{name}:bu:'||OLD.k||':'||NEW.k); END",
            f"CREATE TRIGGER bd_{name} BEFORE DELETE ON {name} BEGIN INSERT INTO audit(msg) "
            f"VALUES('{name}:bd:'||OLD.k); END",
            f"CREATE TRIGGER u_{name} AFTER UPDATE OF k ON {name} BEGIN INSERT INTO audit(msg) "
            f"VALUES('{name}:u:'||OLD.k||':'||NEW.k); END",
            f"CREATE TRIGGER d_{name} AFTER DELETE ON {name} BEGIN INSERT INTO audit(msg) "
            f"VALUES('{name}:d:'||OLD.k); END",
        ]
    statements += [
        "CREATE TRIGGER child_seq AFTER UPDATE ON grand BEGIN INSERT INTO audit_child(msg) VALUES(NEW.k); END",
        "UPDATE parent SET k=k WHERE 0", "UPDATE parent SET k=8 WHERE k=7", "DELETE FROM parent WHERE k=8",
        "INSERT INTO parent VALUES(9)", "INSERT INTO child VALUES(9)", "INSERT INTO grand VALUES(9)",
        "DROP TABLE parent",
        "INSERT INTO replace_parent VALUES(1),(2)", "INSERT INTO feedback VALUES(10,1,'old')",
        "INSERT INTO removed VALUES(20,2,'old')", "CREATE TRIGGER side_effect BEFORE UPDATE ON feedback "
        "BEGIN INSERT INTO replace_parent VALUES(1); END",
        "CREATE TRIGGER observe AFTER UPDATE ON feedback BEGIN INSERT INTO audit(msg) VALUES("
        "'feedback:'||OLD.p||':'||ifnull(NEW.p,'null')||':'||OLD.v||':'||NEW.v); END",
        "CREATE TRIGGER remove_row BEFORE UPDATE ON removed BEGIN INSERT INTO replace_parent VALUES(2); END",
        "UPDATE OR REPLACE feedback SET v='changed'", "UPDATE OR REPLACE removed SET v='gone'",
    ]
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in statements:
            try:
                stock.execute(sql).fetchall()
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            actual = sweat(sql)
            assert actual == expected, (sql, actual, expected)
            counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
            actual = sweat("counters")
            assert actual == "|".join(map(str, counters)), (sql, actual, counters)
            for query in queries:
                expected_rows = "|".join(str(r[0]) for r in stock.execute(query))
                actual = sweat("rows " + query)
                assert actual == expected_rows, (sql, query, actual, expected_rows)
        for sql in ("CREATE TRIGGER bad AFTER DELETE ON src BEGIN INSERT INTO audit(msg) VALUES(NEW.id); END",
                    "CREATE TRIGGER bad AFTER INSERT ON src BEGIN INSERT INTO audit(msg) VALUES(OLD.id); END",
                    "CREATE TRIGGER bad AFTER UPDATE ON src BEGIN INSERT INTO main.audit(msg) VALUES(1); END",
                    "CREATE TRIGGER bad AFTER UPDATE ON src BEGIN INSERT INTO audit(msg) VALUES(main.OLD.id); END",
                    "CREATE TRIGGER bad AFTER UPDATE ON keyed BEGIN INSERT INTO audit(msg) VALUES(OLD.rowid); END"):
            assert sweat(sql) == "error 1", sql
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_trigger_dml_bodies(argv, path):
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as db:
        db.executescript("""
            CREATE TABLE requests(id INTEGER PRIMARY KEY, k TEXT COLLATE NOCASE, n INTEGER, note);
            CREATE TABLE data(id INTEGER PRIMARY KEY, k TEXT COLLATE NOCASE, n INTEGER, "true");
            CREATE INDEX data_by_k ON data(k);
            CREATE TABLE keyed(k TEXT, n INTEGER, v, PRIMARY KEY(n DESC,k)) WITHOUT ROWID;
            CREATE TABLE marks(msg TEXT);
            CREATE TABLE many(id INTEGER PRIMARY KEY, v UNIQUE);
            CREATE TABLE made(id INTEGER PRIMARY KEY AUTOINCREMENT, v);
            CREATE TABLE parent(id INTEGER PRIMARY KEY);
            CREATE TABLE child(id INTEGER PRIMARY KEY, p REFERENCES parent(id) ON DELETE CASCADE ON UPDATE CASCADE);
            INSERT INTO data VALUES(1,'A',10,3),(2,'a',20,4),(3,'b',30,5),(4,'z',40,6);
            INSERT INTO keyed VALUES('A',1,0),('a',2,1),('b',3,2);
            INSERT INTO many VALUES(1,1),(2,2),(3,3);
            INSERT INTO parent VALUES(1),(2); INSERT INTO child VALUES(11,1),(12,2);
            CREATE TABLE linked(k INTEGER PRIMARY KEY);
            CREATE TABLE leaf(k REFERENCES linked(k) ON DELETE CASCADE);
            INSERT INTO linked VALUES(2); INSERT INTO leaf VALUES(2);
            CREATE TABLE feedback_parent(id INTEGER PRIMARY KEY);
            CREATE TABLE feedback(id INTEGER PRIMARY KEY, p REFERENCES feedback_parent(id) ON DELETE SET NULL, note);
            INSERT INTO feedback_parent VALUES(1),(2); INSERT INTO feedback VALUES(1,1,'a'),(2,2,'b');
            CREATE TABLE removal(id INTEGER PRIMARY KEY, p REFERENCES feedback_parent(id) ON DELETE CASCADE, note);
            INSERT INTO removal VALUES(1,1,'a'),(2,2,'b');
            CREATE TRIGGER stock AFTER DELETE ON requests BEGIN
              UPDATE keyed SET v=OLD.note WHERE keyed.k=OLD.k;
              DELETE FROM data WHERE data.n<OLD.n;
            END;
        """)
    shutil.copyfile(reference, path)
    queries = ("SELECT id||':'||k||':'||n||':'||note FROM requests ORDER BY id",
               "SELECT id||':'||k||':'||n||':'||[true] FROM data ORDER BY id",
               "SELECT n||':'||k||':'||v FROM keyed ORDER BY n,k", "SELECT msg FROM marks ORDER BY rowid",
               "SELECT id||':'||v FROM many ORDER BY id", "SELECT name||':'||seq FROM sqlite_sequence ORDER BY rowid",
               "SELECT id FROM parent ORDER BY id", "SELECT id||':'||p FROM child ORDER BY id",
               "SELECT id||':'||ifnull(p,'null')||':'||note FROM feedback ORDER BY id",
               "SELECT id||':'||p||':'||note FROM removal ORDER BY id", "SELECT v FROM made ORDER BY id")
    statements = [
        "CREATE TRIGGER act AFTER INSERT ON requests WHEN NEW.note='go' BEGIN "
        "UPDATE data AS d SET n=d.n+NEW.n, [true]=true+1 WHERE d.k=NEW.k; "
        "UPDATE keyed SET v=main.keyed.v+NEW.n WHERE NEW.k=keyed.k; "
        "INSERT INTO marks VALUES('done:'||NEW.id); "
        "DELETE FROM data AS tmp WHERE tmp.id>NEW.n; END",
        "CREATE TRIGGER rewrite BEFORE UPDATE ON requests WHEN NEW.note='mutate' BEGIN "
        "UPDATE keyed AS r SET n=r.n+10 WHERE r.k=OLD.k; DELETE FROM keyed WHERE keyed.v=NEW.n; END",
        "INSERT INTO requests VALUES(1,'a',3,'go'),(2,'b',4,'skip')",
        "BEGIN", "UPDATE requests SET note='mutate',n=99 WHERE id=1",
        "DELETE FROM requests WHERE id=1", "ROLLBACK", "DELETE FROM requests WHERE id=1",
        "CREATE TRIGGER shadow AFTER UPDATE ON requests WHEN NEW.note='alias' BEGIN "
        "UPDATE data AS new SET n=NEW.n+NEW.id WHERE new.k='B'; "
        "UPDATE data AS OLD SET n=OLD.n+NEW.n WHERE main.old.id=3; END",
        "UPDATE requests SET note='alias' WHERE id=2",
        "CREATE TRIGGER reject_rows AFTER INSERT ON requests WHEN NEW.note='clash' BEGIN "
        "INSERT INTO marks VALUES('start:'||NEW.id); UPDATE many SET v=NEW.n; END",
        "INSERT INTO requests VALUES(3,'x',6,'clash')", "INSERT OR FAIL INTO requests VALUES(3,'x',6,'clash')",
        "INSERT OR IGNORE INTO requests VALUES(4,'x',7,'clash')",
        "BEGIN", "INSERT OR ROLLBACK INTO requests VALUES(5,'x',8,'clash')",
        "CREATE TRIGGER empty AFTER UPDATE ON requests BEGIN UPDATE made SET v=NEW.n WHERE id=0; END",
        "UPDATE requests SET n=0 WHERE 0", "PRAGMA foreign_keys=ON",
        "CREATE TRIGGER parents AFTER UPDATE ON requests WHEN NEW.note='parents' BEGIN "
        "UPDATE parent SET id=id+10 WHERE id=NEW.id; DELETE FROM parent WHERE id<NEW.id; END",
        "CREATE TRIGGER foreign_body AFTER UPDATE ON child BEGIN INSERT INTO made(v) VALUES('child:'||OLD.p); "
        "DELETE FROM linked WHERE k=OLD.p; INSERT INTO marks VALUES('finished:'||OLD.p); END",
        "CREATE TRIGGER ended AFTER DELETE ON leaf BEGIN INSERT INTO marks VALUES('leaf:'||OLD.k); END",
        "UPDATE requests SET note='parents' WHERE 0",
        "UPDATE requests SET note='parents' WHERE id=2",
        "CREATE TRIGGER feedback_del BEFORE DELETE ON feedback BEGIN DELETE FROM feedback_parent WHERE id=OLD.p; END",
        "CREATE TRIGGER feedback_up BEFORE UPDATE OF note ON feedback BEGIN DELETE FROM feedback_parent WHERE id=OLD.p; END",
        "CREATE TRIGGER removal_up BEFORE UPDATE OF note ON removal BEGIN DELETE FROM feedback_parent WHERE id=OLD.p; END",
        "CREATE TRIGGER log_del AFTER DELETE ON feedback BEGIN INSERT INTO marks VALUES('deleted:'||OLD.p); END",
        "INSERT INTO feedback VALUES(1,1,'new') ON CONFLICT(id) DO UPDATE SET note='changed'",
        "DELETE FROM feedback WHERE id=2",
        "INSERT INTO feedback_parent VALUES(3)", "INSERT INTO removal VALUES(3,3,'c')",
        "INSERT INTO removal VALUES(3,3,'d') ON CONFLICT(id) DO UPDATE SET note='changed'",
    ]
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in statements:
            try:
                stock.execute(sql).fetchall()
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            actual = sweat(sql)
            assert actual == expected, (sql, actual, expected)
            counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
            actual = sweat("counters")
            assert actual == "|".join(map(str, counters)), (sql, actual, counters)
            for query in queries:
                expected_rows = "|".join(str(r[0]) for r in stock.execute(query))
                actual = sweat("rows " + query)
                assert actual == expected_rows, (sql, query, actual, expected_rows)
        for body in ("UPDATE data SET missing=NEW.n", "UPDATE data SET n=note",
                     "UPDATE data AS d SET n=data.n", "UPDATE main.data SET n=1",
                     "DELETE FROM data WHERE main.OLD.id=1", "DELETE FROM data RETURNING id",
                     "UPDATE data SET n=sum(n)"):
            sql = "CREATE TRIGGER nope AFTER UPDATE ON requests BEGIN " + body + "; END"
            assert sweat(sql) == "error 1", sql
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_statement_clock(argv, path):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE ticks(id INTEGER PRIMARY KEY, arg TEXT);
            CREATE TABLE sampled(id INTEGER PRIMARY KEY, moment TEXT);
            CREATE TABLE stamped(id INTEGER, before TEXT, during TEXT, day TEXT, clock TEXT, stamp TEXT);
            CREATE TABLE seasons(instant TEXT, local TEXT, utc TEXT);
            CREATE TRIGGER timestamped AFTER INSERT ON sampled WHEN CURRENT_DATE IS NOT NULL BEGIN
              INSERT INTO stamped VALUES(NEW.id,NEW.moment,strftime('%Y-%m-%d %H:%M:%f','now'),
                                         CURRENT_DATE,CURRENT_TIME,CURRENT_TIMESTAMP);
            END;
            CREATE TRIGGER converted AFTER UPDATE ON ticks WHEN NEW.id=1 BEGIN
              INSERT INTO seasons VALUES(NEW.arg,datetime(NEW.arg,'localtime'),datetime(NEW.arg,'utc'));
            END;
        """)
        db.executemany("INSERT INTO ticks VALUES(?,'now')", ((i,) for i in range(1, 1025)))
        comparison = "SELECT count(DISTINCT strftime('%Y-%m-%d %H:%M:%f',arg)) FROM ticks"
        nested = ("SELECT count(*) FROM ticks t WHERE strftime('%Y-%m-%d %H:%M:%f',arg) <> "
                  "(SELECT strftime('%Y-%m-%d %H:%M:%f',t.arg))")
        assert db.execute(comparison).fetchone() == (1,) and db.execute(nested).fetchone() == (0,)
        db.commit()
    env = dict(os.environ, TZ="America/New_York")
    # Stock SQLite uses the process timezone for both winter and summer instants.
    expected = subprocess.check_output([sys.executable, "-c",
        "import sqlite3; d=sqlite3.connect(':memory:'); "
        "print('|'.join(','.join(d.execute(\"SELECT datetime(?,'localtime'), datetime(?,'utc')\",(v,v)).fetchone()) "
        "for v in ('2024-01-15 12:00:00','2024-07-15 12:00:00')))"], env=env, text=True).strip()
    with lock_worker(["env", "TZ=America/New_York", *argv], path) as sweat:
        assert sweat("rows " + comparison) == "1"
        assert sweat("rows " + nested) == "0"
        assert sweat("cached clock") == "fresh"
        assert sweat("INSERT INTO sampled SELECT id,strftime('%Y-%m-%d %H:%M:%f',arg) FROM ticks") == "ok"
        assert sweat("rows SELECT count(DISTINCT before) FROM stamped") == "1"
        assert sweat("rows SELECT count(*) FROM stamped WHERE before=during AND day=substr(before,1,10) "
                     "AND clock=substr(before,12,8) AND stamp=substr(before,1,19)") == "1024"
        for when in ("2024-01-15 12:00:00", "2024-07-15 12:00:00"):
            assert sweat(f"UPDATE ticks SET arg='{when}' WHERE id=1") == "ok"
        assert sweat("matrix SELECT local,utc FROM seasons ORDER BY rowid") == expected


def check_nested_trigger_execution(argv, path):
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as db:
        db.executescript("""
            CREATE TABLE src(id INTEGER PRIMARY KEY);
            CREATE TABLE middle(id INTEGER);
            CREATE TABLE leaf(id INTEGER);
            CREATE TABLE blocked(id INTEGER UNIQUE);
            CREATE TABLE trace(msg TEXT);
            INSERT INTO blocked VALUES(2);
            CREATE TRIGGER src_insert AFTER INSERT ON src BEGIN
              INSERT INTO trace VALUES('src:before');
              INSERT INTO middle VALUES(NEW.id);
              INSERT INTO trace VALUES('src:after');
            END;
            CREATE TRIGGER middle_insert AFTER INSERT ON middle BEGIN
              INSERT INTO trace VALUES('middle:before');
              INSERT INTO leaf VALUES(NEW.id);
              INSERT INTO trace VALUES('middle:after');
              INSERT INTO blocked VALUES(NEW.id);
            END;
            CREATE TRIGGER leaf_insert AFTER INSERT ON leaf BEGIN
              INSERT INTO src VALUES(NEW.id+100);
              INSERT INTO trace VALUES('leaf:'||NEW.id);
            END;
        """)
    shutil.copyfile(reference, path)
    queries = (
        "SELECT id FROM src ORDER BY id",
        "SELECT id FROM middle ORDER BY rowid",
        "SELECT id FROM leaf ORDER BY rowid",
        "SELECT msg FROM trace ORDER BY rowid",
        "SELECT id FROM blocked ORDER BY rowid",
    )
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in ("INSERT INTO src VALUES(1)", "INSERT INTO src VALUES(2)",
                    "BEGIN", "INSERT INTO src VALUES(3)", "ROLLBACK",
                    "INSERT INTO src VALUES(4)"):
            try:
                stock.execute(sql).fetchall()
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            actual = sweat(sql)
            assert actual == expected, (sql, actual, expected)
            counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
            assert sweat("counters") == "|".join(map(str, counters)), (sql, counters)
            for query in queries:
                expected_rows = "|".join(str(row[0]) for row in stock.execute(query))
                actual_rows = sweat("rows " + query)
                assert actual_rows == expected_rows, (sql, query, actual_rows, expected_rows)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_trigger_depth_limit(argv, path):
    for depth in (128, 129):
        reference = Path(f"{path}.{depth}.oracle")
        sweat_path = Path(f"{path}.{depth}")
        with closing(sqlite3.connect(reference)) as db:
            for i in range(depth + 1):
                db.execute(f"CREATE TABLE chain_{i}(v)")
            for i in range(depth):
                db.execute(
                    f"CREATE TRIGGER chain_trigger_{i} AFTER INSERT ON chain_{i} "
                    f"BEGIN INSERT INTO chain_{i + 1} VALUES(NEW.v); END"
                )
        shutil.copyfile(reference, sweat_path)
        statement = "INSERT INTO chain_0 VALUES(1)"
        with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(
                argv, sweat_path) as sweat:
            try:
                stock.execute(statement)
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            actual = sweat(statement)
            if depth == 128:
                assert actual == expected == "ok", (depth, actual, expected)
            else:
                assert expected == "ok" and actual == "error 1", (depth, actual, expected)
            for i in range(depth + 1):
                query = f"SELECT count(*) FROM chain_{i}"
                stock_count = stock.execute(query).fetchone()[0]
                sweat_count = int(sweat("rows " + query))
                assert sweat_count == (stock_count if depth == 128 else 0), (depth, i, sweat_count, stock_count)


def check_insert_triggers(argv, path):
    check_nested_trigger_execution(argv, Path(str(path) + ".nested"))
    check_trigger_depth_limit(argv, Path(str(path) + ".depth"))
    check_statement_clock(argv, Path(str(path) + ".clock"))
    check_trigger_dml_bodies(argv, Path(str(path) + ".bodies"))
    check_trigger_events(argv, Path(str(path) + ".events"))
    check_trigger_storage(argv, Path(str(path) + ".storage"))
    check_trigger_ddl(argv, Path(str(path) + ".ddl"))
    check_instead_of_triggers(argv, Path(str(path) + ".instead"))
    check_drop_column(argv, Path(str(path) + ".dropcol"))
    reference = Path(str(path) + ".oracle")
    with closing(sqlite3.connect(reference)) as db:
        db.executescript("""
            CREATE TABLE src(id INTEGER PRIMARY KEY AUTOINCREMENT, n TEXT);
            CREATE TABLE dst(id INTEGER PRIMARY KEY, v TEXT UNIQUE, b BLOB, k TEXT DEFAULT 'd');
            CREATE TRIGGER record AFTER INSERT ON src FOR EACH ROW BEGIN
              INSERT INTO dst(v,id,b) SELECT NEW.n, NEW.rowid, X'0041';
            END;
            CREATE TABLE recur(k); CREATE TRIGGER self AFTER INSERT ON recur BEGIN INSERT INTO recur VALUES(NEW.k); END;
            CREATE TABLE guard(k TEXT COLLATE NOCASE, flag INTEGER, "true" INTEGER);
            CREATE TABLE trace(msg TEXT);
            CREATE TABLE hits(k TEXT UNIQUE);
            CREATE TRIGGER first AFTER INSERT ON guard WHEN NEW.flag AND NEW.k IS NOT NULL BEGIN
              INSERT INTO trace VALUES('first:' || upper(NEW.k));
            END;
            CREATE TRIGGER second AFTER INSERT ON guard WHEN NEW.flag IN (1,2) AND NEW.k='A' BEGIN
              INSERT INTO trace(msg) SELECT 'second:' || (NEW.rowid+10) || ':' || TRUE;
              INSERT INTO hits VALUES(lower(NEW.k));
              INSERT INTO trace VALUES(CASE WHEN NEW.flag=1 THEN 'one' ELSE 'two' END || ':' || (NEW.flag IS TRUE));
            END;
            CREATE TABLE parents(id INTEGER PRIMARY KEY);
            CREATE TABLE children(k INTEGER REFERENCES parents(id));
            CREATE TABLE requests(k INTEGER);
            CREATE TRIGGER add_child AFTER INSERT ON requests WHEN NEW.k IS NOT NULL BEGIN
              INSERT INTO trace VALUES('fk:' || NEW.k);
              INSERT INTO children VALUES(NEW.k);
            END;
            CREATE TABLE missing_child(k REFERENCES missing_parent);
            CREATE TABLE invalid_request(k);
            CREATE TRIGGER invalid_fk AFTER INSERT ON invalid_request WHEN NEW.k IS NOT NULL
              BEGIN INSERT INTO missing_child VALUES(NEW.k); END;
            CREATE TABLE bad(k);
            CREATE TRIGGER unsupported AFTER INSERT ON bad WHEN EXISTS(SELECT 1)
              BEGIN INSERT INTO trace VALUES(NEW.k); END;
            CREATE TABLE unknown(k);
            CREATE TRIGGER unresolved AFTER INSERT ON unknown BEGIN
              INSERT INTO trace VALUES(NEW.k);
              INSERT INTO hits VALUES(k);
            END;
        """)
    shutil.copyfile(reference, path)
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        for sql in (
            "INSERT INTO src(n) VALUES('a'),('b')", "BEGIN",
            "INSERT INTO src(n) VALUES('c'),('b')", "INSERT OR FAIL INTO src(n) VALUES('d'),('b'),('e')",
            "ROLLBACK", "INSERT OR IGNORE INTO src(n) VALUES('a'),('f')",
            "INSERT INTO src VALUES(1,'a') ON CONFLICT(id) DO UPDATE SET n='h'",
            "UPDATE src SET n='x' WHERE id=1", "DELETE FROM src WHERE id=1",
            "INSERT OR REPLACE INTO src(n) VALUES('a')", "BEGIN",
            "INSERT OR ROLLBACK INTO src(n) VALUES('w'),('a')",
            "INSERT INTO src(n) VALUES('q') RETURNING id",
            "INSERT INTO guard VALUES('a',1,99),('b',1,99),('A',NULL,99),(NULL,1,99)",
            "INSERT OR IGNORE INTO guard VALUES('A',2,99),('A',0,99)",
            "INSERT INTO guard VALUES('A',1,99)",
            "INSERT OR FAIL INTO guard VALUES('A',1,99)",
            "BEGIN", "INSERT OR REPLACE INTO guard VALUES('A',2,99)",
            "INSERT OR ROLLBACK INTO guard VALUES('A',2,99)",
            "INSERT INTO recur VALUES(7)",
            "PRAGMA foreign_keys=ON", "INSERT INTO parents VALUES(1)", "INSERT INTO requests VALUES(1)",
            "INSERT INTO requests VALUES(NULL)", "INSERT INTO requests VALUES(99)",
            "INSERT OR IGNORE INTO requests VALUES(1),(99)", "INSERT INTO requests VALUES(1)",
            "INSERT INTO invalid_request VALUES(NULL)", "INSERT INTO invalid_request SELECT 2 WHERE 0",
        ):
            try:
                stock.execute(sql).fetchall()
                expected = "ok"
            except sqlite3.Error as error:
                expected = "error " + str(error.sqlite_errorcode & 255)
            assert sweat(("step " if sql.startswith("INSERT") else "") + sql) == expected, sql
            counters = stock.execute("SELECT changes(),total_changes(),last_insert_rowid()").fetchone()
            assert sweat("counters") == "|".join(map(str, counters)), (sql, counters)
            for query in ("SELECT id||v||hex(b)||k FROM dst ORDER BY id", "SELECT id||n FROM src ORDER BY id",
                          "SELECT rowid||':'||msg FROM trace ORDER BY rowid", "SELECT rowid||':'||k FROM hits ORDER BY rowid",
                          "SELECT rowid||':'||quote(k)||':'||quote(flag) FROM guard ORDER BY rowid",
                          "SELECT rowid||':'||quote(k) FROM requests ORDER BY rowid",
                          "SELECT rowid||':'||k FROM children ORDER BY rowid",
                          "SELECT rowid||':'||k FROM recur ORDER BY rowid"):
                rows = "|".join(row[0] for row in stock.execute(query))
                actual = sweat("rows " + query)
                assert actual == rows, (sql, query, actual, rows)
        # A subquery in WHEN is supported; an unresolved body column fails before any row is written.
        assert sweat("INSERT INTO bad VALUES(7)") == "ok"
        assert sweat("rows SELECT count(*) FROM bad") == "1"
        assert sweat("rows SELECT count(*) FROM trace WHERE msg=7") == "1"
        assert sweat("INSERT INTO unknown VALUES(7)") == "error 1"
        assert sweat("rows SELECT count(*) FROM unknown") == "0"
        assert sweat("DROP TABLE src") == "ok"
        assert sweat("DROP TABLE guard") == "ok"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM sqlite_schema WHERE name IN ('record','first','second')").fetchone() == (0,)
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_schema_limits(argv, path):
    check_insert_triggers(argv, Path(str(path) + ".trigger"))
    check_partial_indexes(argv, Path(str(path) + ".partial"))
    with closing(sqlite3.connect(path)) as stock:
        stock.executescript("""
            CREATE TABLE plain(id INTEGER PRIMARY KEY);
            CREATE TABLE checked(n INTEGER CHECK(n>0)); INSERT INTO checked VALUES(2);
            CREATE TABLE tabcheck(n INTEGER, CHECK(n>0)); INSERT INTO tabcheck VALUES(2);
            CREATE TABLE seq(id INTEGER PRIMARY KEY AUTOINCREMENT); INSERT INTO seq DEFAULT VALUES;
            CREATE TABLE partial(n INTEGER); INSERT INTO partial VALUES(2),(5);
            CREATE INDEX partial_n ON partial(n) WHERE n>3;
            CREATE TABLE expr(n INTEGER); CREATE INDEX expr_n ON expr(unhex(n)); INSERT INTO expr VALUES(2);
            CREATE TABLE events(n INTEGER); CREATE TABLE history(n INTEGER);
            CREATE TRIGGER log_insert AFTER INSERT ON events BEGIN INSERT INTO history VALUES(new.n); END;
        """)
    original = path.read_bytes()
    with lock_worker(argv, path) as sweat:
        assert sweat("rows PRAGMA foreign_keys") == "0"
        assert sweat("PRAGMA foreign_keys=OFF") == "ok"
        assert sweat("BEGIN") == "ok" and sweat("ALTER TABLE events RENAME TO renamed") == "ok"
        assert sweat("ROLLBACK") == "ok"
        assert sweat("PRAGMA foreign_keys=ON") == "ok" and sweat("rows PRAGMA foreign_keys") == "1"
        assert sweat("PRAGMA foreign_keys=OFF") == "ok"
        for sql in ("CREATE TABLE bad(n INTEGER CHECK(missing>0))", "CREATE TABLE bad(id TEXT PRIMARY KEY AUTOINCREMENT)",
                    "CREATE TABLE bad(n TEXT) WITHOUT ROWID", "CREATE INDEX bad ON plain(id) WHERE random()>0",
                    "ALTER TABLE plain ADD COLUMN x INTEGER CHECK(sum(x)>0)"):
            assert sweat(sql) == "error 1", sql
        for sql in ("step INSERT INTO expr VALUES(10)", "UPDATE expr SET rowid=10", "DELETE FROM expr"):
            assert sweat(sql) == "error 1", sql
        assert sweat("rows SELECT n FROM partial WHERE n=2") == "2"
        assert sweat("rows SELECT n FROM checked") == "2"
        assert path.read_bytes() == original
        assert sweat("step INSERT INTO events VALUES(10)") == "ok"
        assert sweat("rows SELECT n FROM history") == "10"
        assert sweat("step INSERT INTO partial VALUES(10)") == "ok"
        assert sweat("UPDATE partial SET n=3 WHERE n=10") == "ok"
        assert sweat("DELETE FROM partial WHERE n=3") == "ok"
        for name in ("checked", "tabcheck"):
            assert sweat("step INSERT INTO " + name + " VALUES(-1)") == "error 19"
            assert sweat("step INSERT INTO " + name + " VALUES(10)") == "ok"
            assert sweat("UPDATE " + name + " SET n=0") == "error 19"
            assert sweat("DELETE FROM " + name + " WHERE n=10") == "ok"
        assert sweat("DELETE FROM seq") == "ok" and sweat("INSERT INTO seq DEFAULT VALUES") == "ok"
        assert sweat("rows SELECT id FROM seq") == "2"
        assert sweat("INSERT INTO plain VALUES(7)") == "ok"
    with closing(sqlite3.connect(path)) as stock:
        assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert stock.execute("SELECT * FROM plain").fetchall() == [(7,)]
    check_without_rowid_reads(argv, Path(str(path) + ".without-rowid"))
    check_without_rowid_writes(argv, Path(str(path) + ".without-writes"))
    check_rowid_autoindexes(argv, Path(str(path) + ".autoindexes"))


def check_rowid_autoindexes(argv, directory):
    directory.mkdir()
    ddl = "CREATE TABLE t(a TEXT UNIQUE,b TEXT PRIMARY KEY DESC,c,UNIQUE(b DESC))"
    rows = [(f"u{i:03}", f"k{(i * 13) % 71:03}", i) for i in range(71)]

    def seed(path, indexes, data):
        # Earlier writers recorded this DDL while building the PK first and
        # allocating a separate root for every redundant UNIQUE constraint.
        with closing(sqlite3.connect(path)) as stock:
            stock.execute("CREATE TABLE t(a TEXT,b TEXT,c)")
            stock.executemany("INSERT INTO t VALUES(?,?,?)", data)
            for i, definition in enumerate(indexes, 1):
                stock.execute(f"CREATE UNIQUE INDEX historical_{i} ON t({definition})")
            stock.execute("PRAGMA writable_schema=ON")
            stock.execute("UPDATE sqlite_schema SET sql=? WHERE name='t'", (ddl,))
            for i in range(1, len(indexes) + 1):
                stock.execute("UPDATE sqlite_schema SET name=?,sql=NULL WHERE name=?",
                              (f"sqlite_autoindex_t_{i}", f"historical_{i}"))
            stock.commit()

    for source in ("stock", "sweat", "legacy"):
        path = directory / (source + ".db")
        if source == "stock":
            with closing(sqlite3.connect(path)) as stock:
                stock.execute(ddl)
                stock.executemany("INSERT INTO t VALUES(?,?,?)", rows)
                stock.commit()
        elif source == "legacy":
            seed(path, ("b", "a", "b"), rows)
        with lock_worker(argv, path) as sweat:
            if source == "sweat":
                assert sweat(ddl) == "ok"
                for a, b, c in rows:
                    assert sweat(f"INSERT INTO t VALUES('{a}','{b}',{c})") == "ok"
            original = path.read_bytes()
            for a, b, c in rows[::11]:
                assert sweat(f"rows SELECT c FROM t WHERE a='{a}'") == str(c)
                assert sweat(f"rows SELECT c FROM t WHERE b='{b}'") == str(c)
            assert path.read_bytes() == original
            assert sweat("BEGIN") == "ok"
            assert sweat("step INSERT INTO t VALUES('temp','temporary',99)") == "ok"
            assert sweat("ROLLBACK") == "ok" and path.read_bytes() == original
            assert sweat("INSERT INTO t VALUES('u000','extra',99)") == "error 19"
            assert path.read_bytes() == original
            assert sweat("step INSERT INTO t VALUES('ok','last',99)") == "ok"
            assert sweat("UPDATE t SET b='moved' WHERE a='u010'") == "ok"
            assert sweat("DELETE FROM t WHERE b='k000'") == "ok"
        with closing(sqlite3.connect(path)) as stock:
            assert stock.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            details = []
            for ordinal in (1, 2):
                name = f"sqlite_autoindex_t_{ordinal}"
                details.append(stock.execute(f"PRAGMA index_xinfo({name})").fetchone()[2:5])
            assert details == [("a", 0, "BINARY"), ("b", 1, "BINARY")]
            assert stock.execute("SELECT b FROM t WHERE a='u010'").fetchall() == [("moved",)]
            assert stock.execute("SELECT a FROM t WHERE b='last'").fetchall() == [("ok",)]
            assert stock.execute("SELECT count(*) FROM t").fetchone() == (71,)

    # A historical binary UNIQUE index can contain values that violate the
    # declared NOCASE uniqueness. Failed conversion must roll back its new roots.
    collision = directory / "legacy-collation.db"
    collision_ddl = "CREATE TABLE t(a TEXT,b TEXT,c,UNIQUE(a COLLATE nocase))"
    with closing(sqlite3.connect(collision)) as stock:
        stock.executescript("CREATE TABLE t(a TEXT UNIQUE,b TEXT,c); "
                            "INSERT INTO t VALUES('T','old',1),('t','old',2); PRAGMA writable_schema=ON")
        stock.execute("UPDATE sqlite_schema SET sql=? WHERE name='t'", (collision_ddl,))
        stock.commit()
    original = collision.read_bytes()
    with lock_worker(argv, collision) as sweat:
        assert sweat("rows SELECT count(*) FROM t") == "2"
        assert sweat("BEGIN") == "ok"
        assert sweat("step INSERT OR FAIL INTO t VALUES('x','new',3)") == "error 19"
        assert sweat("rows SELECT count(*) FROM t") == "2"
        assert sweat("COMMIT") == "ok"
    assert collision.read_bytes() == original

    invalid = directory / "unrecognized.db"
    seed(invalid, ("c", "a", "b"), rows)
    original = invalid.read_bytes()
    worker = subprocess.run([*argv, invalid], input="INSERT INTO t VALUES('bad','bad',-1)\n",
                            text=True, capture_output=True, timeout=10)
    assert "ready" not in worker.stdout.splitlines() and invalid.read_bytes() == original


def check_without_rowid_writes(argv, directory):
    directory.mkdir()
    # The smallest index records need a padding byte on leaf pages.
    tiny = directory / "tiny.db"
    with closing(sqlite3.connect(tiny)) as db:
        db.executescript("PRAGMA page_size=512; CREATE TABLE t(k INTEGER PRIMARY KEY) WITHOUT ROWID;"
                         "CREATE TABLE u(k TEXT PRIMARY KEY) WITHOUT ROWID;")
    with lock_worker(argv, tiny) as sweat:
        assert sweat("INSERT INTO u VALUES(''),('a'),('b')") == "ok"
        assert sweat("DELETE FROM u WHERE k='a'") == "ok"
        extra = ",".join(f"({n})" for n in range(3, 200))
        for statement, count in (("INSERT INTO t VALUES(0),(1),(2)", 3),
                                 ("INSERT INTO t VALUES" + extra, 200),
                                 ("DELETE FROM t WHERE k>=2", 2), ("VACUUM", 2)):
            assert sweat(statement) == "ok"
            with closing(sqlite3.connect(tiny)) as stock:
                assert stock.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
                assert stock.execute("SELECT * FROM t ORDER BY k").fetchall() == [(n,) for n in range(count)]
                assert stock.execute("SELECT * FROM u ORDER BY k").fetchall() == [("",), ("b",)]
    ddl = ("CREATE TABLE w(v TEXT,a INT,b TEXT,payload BLOB,"
           "PRIMARY KEY(b COLLATE nocase DESC,a)) WITHOUT ROWID")
    for size, created_by_stock in ((512, True), (4096, False)):
        path = directory / f"keyed-{size}.db"
        reference = directory / f"stock-{size}.db"
        for name in (path, reference):
            with closing(sqlite3.connect(name)) as conn:
                conn.executescript(f"PRAGMA page_size={size}; CREATE TABLE plain(n)")
                if created_by_stock:
                    conn.execute(ddl)
        with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
            def compare(sql):
                try:
                    stock.execute(sql).fetchall()
                    expected = "ok"
                except sqlite3.Error as error:
                    expected = f"error {error.sqlite_errorcode & 255}"
                actual = sweat(sql)
                assert actual == expected, (size, sql, actual, expected)

            if not created_by_stock:
                compare(ddl)
            statements = (
                "INSERT INTO plain VALUES(5)",
                "INSERT INTO w VALUES('v',1,'t',X'AA'),('s',2,'T',X'BB')",
                "CREATE UNIQUE INDEX w_v ON w(v)",
                "CREATE INDEX w_b ON w(b COLLATE nocase DESC)",
                "CREATE INDEX w_diff ON w(b COLLATE binary,a DESC)",
                "INSERT INTO w VALUES('other',1,'T',NULL)",
                "INSERT INTO w VALUES('s',-2,'t',NULL)",
                "INSERT OR IGNORE INTO w VALUES('s',8,'t',NULL),('z',8,'t',NULL)",
                "INSERT OR REPLACE INTO w VALUES('s',1,'T',NULL)",
                "UPDATE w SET a=1 WHERE v='z'",
                "UPDATE OR IGNORE w SET a=1 WHERE v='z'",
                "UPDATE OR REPLACE w SET a=1,v='xx' WHERE v='z'",
                "DELETE FROM w WHERE a=1",
                "INSERT INTO w(v,b) VALUES('nil','t')",
                "INSERT INTO w(rowid,a,b) VALUES(2,3,'q')",
            )
            for sql in statements:
                compare(sql)
            for i in range(96):
                compare(f"INSERT INTO w VALUES('v{i}',{i},'b{i % 9}',zeroblob({550 if i % 18 == 0 else 10}))")
            assert sweat("counters").split("|")[-1] == "1"
            for sql in ("BEGIN", "UPDATE w SET a=a+200 WHERE a%5=0", "DELETE FROM w WHERE a%4=2", "ROLLBACK",
                        "UPDATE w SET a=a+200 WHERE a%5=0", "DELETE FROM w WHERE a%4=2"):
                compare(sql)
            # Reopen stock-created records that predate the new column and
            # verify the implicit index ordinals, key collations, and directions.
            for table, constraints in (
                ("uxfirst", "a TEXT UNIQUE,b TEXT PRIMARY KEY DESC,c,UNIQUE(c COLLATE nocase DESC,b)"),
                ("pkfirst", "a TEXT PRIMARY KEY DESC,b TEXT UNIQUE,c,UNIQUE(c COLLATE nocase DESC,b)"),
                ("merged", "a TEXT,b TEXT,c,UNIQUE(a ASC),PRIMARY KEY(a DESC),UNIQUE(b)"),
                ("repeatpk", "a TEXT,b TEXT,c,PRIMARY KEY(a,a),UNIQUE(a),UNIQUE(b)"),
                ("repeatunique", "a TEXT,b TEXT,c,UNIQUE(a,a),PRIMARY KEY(a,a),UNIQUE(b)"),
            ):
                create = f"CREATE TABLE {table}({constraints}) WITHOUT ROWID"
                if created_by_stock:
                    with closing(sqlite3.connect(path)) as other:
                        other.execute(create)
                    stock.execute(create)
                else:
                    compare(create)
                for sql in (
                    f"INSERT INTO {table} VALUES('one','left','a'),('two','right','b')",
                    f"INSERT INTO {table} VALUES('one','right','mixed') ON CONFLICT DO UPDATE SET c=excluded.c",
                    f"INSERT INTO {table} VALUES('one','right','b') ON CONFLICT(a) DO UPDATE SET c=excluded.c",
                    f"INSERT INTO {table} VALUES('other','right','d') ON CONFLICT(b) DO UPDATE SET b='new'",
                    f"INSERT INTO {table} VALUES('one','new','x') ON CONFLICT(a) DO UPDATE SET b=excluded.b",
                    f"INSERT INTO {table} VALUES('two','other','z') ON CONFLICT(b) DO NOTHING",
                    f"INSERT INTO {table} VALUES('two','new','q') ON CONFLICT(b) DO NOTHING",
                    f"INSERT INTO {table} VALUES('one','new','q') ON CONFLICT(a) DO UPDATE SET a=NULL",
                    f"ALTER TABLE {table} ADD COLUMN d TEXT DEFAULT 'old'",
                    f"UPDATE {table} SET d='kept' WHERE c='b'",
                    f"DELETE FROM {table} WHERE d='old' AND b='new'",
                ):
                    compare(sql)
                    query = f"SELECT coalesce(a,'NULL')||':'||coalesce(b,'NULL')||':'||c FROM {table} ORDER BY a,b"
                    expected = "|".join(r[0] for r in stock.execute(query))
                    assert sweat("rows " + query) == expected, (sql, expected)
            for sql in (
                "CREATE TABLE mix(a TEXT,b TEXT,PRIMARY KEY(a COLLATE nocase,a)) WITHOUT ROWID",
                "INSERT INTO mix VALUES('x','old')",
                "INSERT INTO mix VALUES('x','new') ON CONFLICT(a,a COLLATE nocase) DO UPDATE SET b=excluded.b",
                "INSERT INTO mix VALUES('x','new') ON CONFLICT(a COLLATE nocase,a COLLATE nocase) DO NOTHING",
                "CREATE TABLE shadow(id TEXT PRIMARY KEY, rowid INTEGER CHECK(rowid>0)) WITHOUT ROWID",
                "INSERT INTO shadow VALUES('a',-1)", "INSERT INTO shadow VALUES('a',10)",
                "CREATE TABLE badcheck(id PRIMARY KEY, CHECK(rowid>0)) WITHOUT ROWID",
                "CREATE UNIQUE INDEX w_expr ON w(lower(v) || ':' || a) WHERE v IS NOT NULL",
                "UPDATE w SET v=upper(v) WHERE a%7=0",
                "INSERT INTO w VALUES ('TeSt',13,'new',NULL)",
                "INSERT INTO w VALUES ('test',13,'other',NULL)",
                "INSERT INTO w VALUES ('test',13,'other',NULL) "
                "ON CONFLICT(lower(v) || ':' || a) WHERE v IS NOT NULL DO UPDATE SET b=excluded.b",
            ):
                compare(sql)
            sql = "INSERT INTO shadow VALUES('b',20) RETURNING rowid"
            assert sweat("rows " + sql) == str(stock.execute(sql).fetchone()[0])
            compare("CREATE TABLE dupkey(a PRIMARY KEY,b PRIMARY KEY) WITHOUT ROWID")
            compare("CREATE TABLE dupkey(a PRIMARY KEY,b,PRIMARY KEY(a,b)) WITHOUT ROWID")
            assert sweat("rows PRAGMA integrity_check") == "ok"
        with closing(sqlite3.connect(path)) as actual, closing(sqlite3.connect(reference)) as stock:
            assert actual.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            for table in ("uxfirst", "pkfirst", "merged", "repeatpk", "repeatunique"):
                schema = "SELECT name,sql FROM sqlite_schema WHERE tbl_name=? ORDER BY name"
                assert actual.execute(schema, (table,)).fetchall() == stock.execute(schema, (table,)).fetchall()
                rows = f"SELECT * FROM {table} ORDER BY a,b"
                assert actual.execute(rows).fetchall() == stock.execute(rows).fetchall()
            for index in ("w_v", "w_b", "w_diff"):
                sql = f"SELECT * FROM w INDEXED BY {index} ORDER BY b COLLATE nocase DESC,a"
                assert actual.execute(sql).fetchall() == stock.execute(sql).fetchall(), (size, index)


def check_without_rowid_reads(argv, directory):
    directory.mkdir()
    for size in (512, 4096, 65536):
        path = directory / f"keyed-{size}.db"
        with closing(sqlite3.connect(path)) as stock:
            stock.executescript(f"""
                PRAGMA page_size={size};
                CREATE TABLE ordinary(n);
                CREATE TABLE blank(k TEXT PRIMARY KEY) WITHOUT ROWID;
                CREATE TABLE keyed(x TEXT, a INT, pad, b TEXT, PRIMARY KEY(b COLLATE NOCASE DESC,a)) WITHOUT ROWID;
                CREATE INDEX keyed_x ON keyed(x);
                CREATE TABLE repeat_key(id TEXT, rowid TEXT, n INTEGER,
                    PRIMARY KEY(id, id COLLATE NOCASE, n, n)) WITHOUT ROWID;
                INSERT INTO repeat_key VALUES('Tea','named',3),('TEA','other',1);
            """)
            stock.executemany("INSERT INTO keyed VALUES(?,?,?,?)", [
                (str(i), i, "é" * (size if i == 30 else 12), "b" + str(i % 7))
                for i in range(250)])
            stock.execute("ALTER TABLE keyed ADD COLUMN extra TEXT DEFAULT 'v'")
            stock.commit()
        queries = (
            "SELECT x||':'||a||':'||b||':'||extra FROM keyed ORDER BY a",
            "SELECT sum(a) FROM keyed",
            "SELECT x FROM keyed WHERE b='b2' ORDER BY a",
            "SELECT id FROM (SELECT a AS id FROM keyed) WHERE id BETWEEN 22 AND 24 ORDER BY id",
            "SELECT length(pad) FROM keyed WHERE a=30",
            "SELECT id||':'||rowid||':'||n FROM repeat_key ORDER BY n",
            "PRAGMA integrity_check",
        )
        with lock_worker(argv, path) as sweat, closing(sqlite3.connect(path)) as stock:
            expected = {sql: "|".join(str(r[0]) for r in stock.execute(sql)) for sql in queries}
            for a in (*range(0, 250, 11), 250, 800, -3):
                predicate = f"b COLLATE NOCASE='B{a % 7}' AND a='{a}'"
                for sql in (f"SELECT x FROM keyed WHERE {predicate}",
                            f"SELECT count(*) FROM keyed WHERE {predicate}"):
                    assert "USING PRIMARY KEY" in sweat("plan " + sql)
                    assert sweat("rows " + sql) == "|".join(str(r[0]) for r in stock.execute(sql))
            # A collation-compatible leading key can seek across leaf and interior pages.
            for value in ("'B0'", "'B5'", "'b99'", "NULL"):
                pred = f"b COLLATE NOCASE={value}"
                assert "USING PRIMARY KEY" in sweat("plan SELECT a FROM keyed WHERE " + pred)
                for sql in (f"SELECT coalesce(sum(a),0) FROM keyed WHERE {pred}",
                            f"SELECT x FROM keyed WHERE {pred} ORDER BY a DESC",
                            f"SELECT count(*) FROM keyed WHERE {pred} GROUP BY b"):
                    assert (rows := sweat("rows " + sql)) == "|".join(str(r[0]) for r in stock.execute(sql)), (sql, rows)
            pred = "b COLLATE NOCASE='B2'"
            before = int(sweat("visits"))
            assert sweat("rows SELECT a FROM keyed WHERE " + pred + " LIMIT 1 OFFSET 2") == "16"
            assert int(sweat("visits")) - before == 3
            assert sweat("BEGIN") == "ok"
            assert sweat("DELETE FROM keyed WHERE " + pred) == "ok"
            assert sweat("rows SELECT count(*) FROM keyed WHERE " + pred) == "0"
            assert sweat("ROLLBACK") == "ok"
            assert "SCAN" in sweat("plan SELECT x FROM keyed WHERE b='B0' AND a=0")
            before = int(sweat("visits"))
            assert sweat("rows SELECT x FROM keyed WHERE b COLLATE NOCASE='B0' AND a=0") == "0"
            assert int(sweat("visits")) - before == 1
            for sql, rows in expected.items():
                assert (actual := sweat("rows " + sql)) == rows, (size, sql, actual, rows)
            for name in ("rowid", "_rowid_", "oid"):
                assert sweat("rows SELECT keyed." + name + " FROM keyed") == "error 1"
            for sql in ("SELECT rowid FROM blank", "SELECT 1 FROM blank WHERE oid=0",
                        "SELECT count(_rowid_) FROM blank", "SELECT k FROM blank ORDER BY blank.oid"):
                assert sweat("rows " + sql) == "error 1", sql
            assert sweat("rows SELECT k AS rowid FROM blank ORDER BY rowid") == ""
            for cols in ("a PRIMARY KEY PRIMARY KEY", "a PRIMARY KEY, b PRIMARY KEY",
                         "a INTEGER PRIMARY KEY, b, PRIMARY KEY(b)", "a,b,PRIMARY KEY(a),PRIMARY KEY(b)"):
                assert sweat(f"CREATE TABLE invalid({cols})") == "error 1", cols
            assert sweat("CREATE TABLE repeated(i INTEGER, label, PRIMARY KEY(i,i))") == "ok"
            assert sweat("INSERT INTO repeated VALUES(11,'first'),(NULL,'second')") == "ok"
            assert sweat("INSERT INTO ordinary VALUES(44)") == "ok"
            assert sweat("VACUUM") == "ok"
        with closing(sqlite3.connect(path)) as stock:
            for sql, rows in expected.items():
                assert "|".join(str(r[0]) for r in stock.execute(sql)) == rows, (size, sql)
            assert stock.execute("SELECT n FROM ordinary").fetchall() == [(44,)]
            assert stock.execute("SELECT rowid,i,label FROM repeated ORDER BY rowid").fetchall() == [
                (1, 11, "first"), (2, None, "second")]
            assert stock.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def check_check_constraints(argv, path):
    reference = Path(str(path) + ".ref")
    with closing(sqlite3.connect(reference, isolation_level=None)) as stock, lock_worker(argv, path) as sweat:
        statements = [
            "CREATE TABLE t(id INTEGER PRIMARY KEY,k TEXT UNIQUE,n INTEGER CHECK(n>=0) CHECK(n<50),"
            "CONSTRAINT named CHECK(length(k)>0 AND (n IS NULL OR n>=id)))",
            "INSERT INTO t VALUES(1,'a',4),(2,'b',NULL)",
            "BEGIN", "INSERT INTO t VALUES(3,'c',5),(4,'d',1)",
            "INSERT OR FAIL INTO t VALUES(3,'c',5),(4,'d',1)",
            "INSERT OR IGNORE INTO t VALUES(4,'d',2),(5,'e',7)",
            "INSERT OR REPLACE INTO t VALUES(1,'a',-2)", "COMMIT",
            "UPDATE OR IGNORE t SET n=2", "UPDATE t SET id=33 WHERE id=1",
            "INSERT INTO t VALUES(1,'a',3) ON CONFLICT(id) DO UPDATE SET n=-2",
            "INSERT INTO t VALUES(1,'a',3) ON CONFLICT(id) DO UPDATE SET n=11",
            "ALTER TABLE t ADD COLUMN x INTEGER DEFAULT 8 CHECK(x>=n)",
            "ALTER TABLE t ADD COLUMN x INTEGER DEFAULT 15 CHECK(x>=n)",
            "UPDATE t SET x=1 WHERE id=1", "UPDATE t SET x=NULL",
            "BEGIN", "INSERT OR ROLLBACK INTO t(id,k,n) VALUES(6,'f',7),(7,'g',1)",
            "CREATE TABLE booleans(value, true INTEGER, CHECK(value IS TRUE))",
            "INSERT INTO booleans VALUES(2,2)", "INSERT INTO booleans VALUES(2,1)",
            "CREATE TABLE guarded(v INTEGER CHECK(ifnull(1, abs(-9223372036854775808))))",
            "INSERT INTO guarded VALUES(0)",
            "CREATE TABLE invalid(n CHECK((SELECT 1)))",
            "CREATE TABLE invalid(n CHECK(?))", "CREATE TABLE invalid(n CHECK(abs(n,n)))",
        ]
        statements.extend([
            "CREATE TABLE trimmed(v TEXT CHECK(trim(v,'ê🍋')=replace(v,'é','é')))",
            "INSERT INTO trimmed VALUES('é'),('x'),(NULL)",
            "INSERT INTO trimmed VALUES('êx'),('🍋')",
            "CREATE TABLE sides(v TEXT CHECK(ltrim(v,'é')=rtrim(v,'ê')))",
            "INSERT INTO sides VALUES('è'),('🍋x🍋'),('')",
            "INSERT INTO sides VALUES('éx')",
            "CREATE TABLE replacements(v CHECK(replace(v,'',NULL)='expected'))",
            "INSERT INTO replacements VALUES('expected')", "INSERT INTO replacements VALUES('different')",
        ])
        if sqlite3.sqlite_version_info >= (3, 43, 0):
            statements.extend(["CREATE TABLE bytesized(v CHECK(octet_length(v)=4))",
                               "INSERT INTO bytesized VALUES('🍋'),(x'61006200'),(NULL)",
                               "INSERT INTO bytesized VALUES('é')"])
        for sql in statements:
            try:
                stock.execute(sql)
                expected = "ok"
            except sqlite3.Error as error:
                expected = f"error {error.sqlite_errorcode & 255}"
            observed = sweat(sql)
            assert observed == expected, (sql, observed, expected)
            current = stock.execute("SELECT id,n FROM t ORDER BY id").fetchall()
            got = sweat("rows SELECT id||':'||coalesce(n,'null') FROM t ORDER BY id")
            assert got == "|".join(f"{rid}:{'null' if n is None else n}" for rid, n in current), (sql, got, current)
    with closing(sqlite3.connect(path)) as actual, closing(sqlite3.connect(reference)) as ref:
        assert actual.execute("SELECT * FROM t ORDER BY id").fetchall() == ref.execute("SELECT * FROM t ORDER BY id").fetchall()
        assert actual.execute("SELECT * FROM booleans").fetchall() == [(2, 2)]
        assert actual.execute("SELECT * FROM guarded").fetchall() == [(0,)]
        assert actual.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        try:
            actual.execute("INSERT INTO t VALUES(100,'no',101,1)")
        except sqlite3.IntegrityError as error:
            assert error.sqlite_errorname == "SQLITE_CONSTRAINT_CHECK"
        else:
            raise AssertionError("stored CHECK constraints were lost")
        actual.rollback()
        actual.executescript("PRAGMA ignore_check_constraints=ON; INSERT INTO t VALUES(100,'old',101,1);")
    with lock_worker(argv, path) as sweat:
        assert sweat("rows PRAGMA integrity_check") == "CHECK constraint failed in t"
        assert sweat("rows PRAGMA quick_check") == "CHECK constraint failed in t"
        assert sweat("DELETE FROM t WHERE id=100") == "ok"
        assert sweat("rows PRAGMA integrity_check") == "ok"


def check_live_backup(argv, directory):
    directory.mkdir()
    for src_size, dst_size in ((512, 65536), (65536, 512), (4096, 4096)):
        src, dst = (directory / f"{name}-{src_size}.db" for name in ("src", "dst"))
        for path, size, value, table in ((src, src_size, 10, "fresh"), (dst, dst_size, 20, "old")):
            with closing(sqlite3.connect(path)) as db:
                db.executescript(f"PRAGMA page_size={size}; CREATE TABLE t(id INTEGER PRIMARY KEY,n INTEGER);"
                                 f"INSERT INTO t VALUES(1,{value}); CREATE TABLE {table}(n);"
                                 f"INSERT INTO {table} VALUES({value});")
        original = dst.read_bytes()
        # Identical counters and schema cookies make a straight copy invisible to idle clients.
        assert src.read_bytes()[24:28] == original[24:28] and src.read_bytes()[40:44] == original[40:44]
        identity = dst.stat()
        with lock_worker(argv, src) as source, lock_worker(argv, dst) as idle, closing(
                sqlite3.connect(dst, isolation_level=None, timeout=0)) as stock:
            command = "backup " + str(dst)
            select = "SELECT n FROM t WHERE id=1"
            assert idle("prepared") == "20" and stock.execute(select).fetchone() == (20,)
            def update_and_undo():
                assert idle("begin") == "ok"
                assert idle("UPDATE t SET n=40") == "ok"
                assert idle("UPDATE t SET n=41") == "ok"
                assert idle("rollback") == "ok"

            update_and_undo()  # Populate the spare at the destination's original page size.
            for start in ("BEGIN", "BEGIN IMMEDIATE"):
                stock.execute(start)
                assert stock.execute(select).fetchone() == (20,)
                assert source(command) == "error 5" and dst.read_bytes() == original
                stock.execute("ROLLBACK")
            assert idle("begin") == "ok" and idle("read") == "20"
            assert source(command) == "error 5" and idle("rollback") == "ok"
            assert source(command) == "ok"
            assert dst.stat().st_ino == identity.st_ino and dst.stat().st_mode == identity.st_mode
            assert stock.execute(select).fetchone() == (10,) and idle("prepared") == "10"
            assert stock.execute("SELECT * FROM fresh").fetchone() == (10,)
            assert idle("rows SELECT n FROM fresh") == "10"
            assert stock.execute("PRAGMA page_size").fetchone() == (src_size,)
            update_and_undo()  # The idle worker now needs the source's page size.
            assert idle("read") == "10" and stock.execute(select).fetchone() == (10,)
            assert idle("UPDATE t SET n=30") == "ok" and stock.execute(select).fetchone() == (30,)
            stock.execute("UPDATE t SET n=31")
            assert idle("read") == "31" and source("read") == "10"
        with closing(sqlite3.connect(dst)) as reopened:
            assert reopened.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert reopened.execute(select).fetchone() == (31,)
    with lock_worker(argv, src) as source:
        empty = directory / "empty"
        empty.touch()
        inode = empty.stat().st_ino
        assert source("backup " + str(empty)) == "ok" and empty.stat().st_ino == inode
        with closing(sqlite3.connect(empty)) as db:
            assert db.execute(select).fetchone() == (10,)
        alias = directory / "alias"
        os.link(empty, alias)
        assert source("backup " + str(alias)) == "error 1" and alias.stat().st_ino == inode
        for ending in ("-journal", "-wal", "-shm"):
            absent = directory / "absent"
            sidecar = directory / ("absent" + ending)
            sidecar.touch()
            assert source("backup " + str(absent)) == "error 5" and not absent.exists()
            sidecar.unlink()
        # Moving an idle database must not permit acknowledged writes to a detached file.
        moved = directory / "moved"
        with lock_worker(argv, dst) as stale:
            assert stale("read") == "31"
            dst.rename(moved)
            assert source("backup " + str(dst)) == "ok"
            assert stale("UPDATE t SET n=77") == "error 10"
            assert not Path(str(dst) + "-journal").exists()
        assert not Path(str(moved) + "-journal").exists()
        with closing(sqlite3.connect(moved)) as db:
            assert db.execute(select).fetchone() == (31,)
        with closing(sqlite3.connect(dst)) as db:
            assert db.execute(select).fetchone() == (10,)
        link = directory / "link"
        link.symlink_to(dst)
        assert source("backup " + str(link)) == "error 14" and link.is_symlink()
        with closing(sqlite3.connect(dst)) as db:
            assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            assert source("backup " + str(dst)) == "error 1" and db.execute(select).fetchone() == (10,)


def test_mixed_locking(sweat_bin, td):
    targets = [("x86_64", [])]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu:
        targets.append(("aarch64", [qemu]))
    for target, prefix in targets:
        binary, error = compile_sweat(sweat_bin, td, "lock_worker_" + target, LOCK_WORKER_SWT,
                                      ["--target", target])
        check(binary is not None, f"{target} rollback-journal lock worker compiles", error)
        if binary:
            try:
                argv = [*prefix, binary]
                check_lock_interop(argv, Path(td) / f"locking-{target}.db")
                check_stock_journals(argv, Path(td) / f"recovery-{target}.db")
                check_lock_page_boundary(argv, Path(td) / f"boundary-{target}.db")
            except AssertionError:
                check(False, f"{target} SQLite mixed locking, journal recovery and lock-page allocation", traceback.format_exc())
            else:
                check(True, f"{target} SQLite mixed locking, journal recovery and lock-page allocation")
            try:
                check_shared_revision(argv, Path(td) / f"revision-{target}.db")
                check_empty_wal_revision(argv, Path(td) / f"empty-wal-{target}.db")
                check_read_only_wal_recovery(argv, Path(td) / f"read-only-wal-{target}.db")
                check_wal_main_readers(argv, Path(td) / f"main-readers-{target}.db")
                check_wal_checkpoint_races(argv, Path(td) / f"checkpoint-races-{target}.db")
                check_wal_region_reuse(argv, Path(td) / f"region-reuse-{target}.db")
                check_wal_stock_reset(argv, Path(td) / f"stock-reset-{target}.db")
                check_secure_delete(argv, Path(td) / f"scrub-{target}")
            except AssertionError:
                check(False, f"{target} committed SQLite revisions and secure deletion", traceback.format_exc())
            else:
                check(True, f"{target} committed SQLite revisions and secure deletion")
            try:
                check_join_execution(argv, Path(td) / f"joins-{target}.db")
            except AssertionError:
                check(False, f"{target} SQLite join rows, columns and diagnostics", traceback.format_exc())
            else:
                check(True, f"{target} SQLite join rows, columns and diagnostics")
            try:
                check_rename(argv, Path(td) / f"rename-{target}.db")
                check_vacuum(argv, Path(td) / f"compact-{target}.db")
                if not prefix:
                    check_vacuum_memory(argv, Path(td) / "compact-memory.db")
                check_check_constraints(argv, Path(td) / f"checks-{target}.db")
                check_schema_limits(argv, Path(td) / f"schema-limits-{target}.db")
            except AssertionError:
                check(False, f"{target} SQLite unsupported schema operations preserve data", traceback.format_exc())
            else:
                check(True, f"{target} SQLite unsupported schema operations preserve data")
            try:
                check_live_backup(argv, Path(td) / f"live-backup-{target}")
            except AssertionError:
                check(False, f"{target} live backup preserves inode, locks, schema and existing clients", traceback.format_exc())
            else:
                check(True, f"{target} live backup preserves inode, locks, schema and existing clients")
            append_dir = Path(td) / ("leaf-append-" + target)
            append_dir.mkdir()
            try:
                check_leaf_append_rollback(argv, append_dir)
            except AssertionError:
                check(False, f"{target} byte-exact statement rollback after leaf inserts and splits", traceback.format_exc())
            else:
                check(True, f"{target} byte-exact statement rollback after leaf inserts and splits")
            try:
                check_header_compatibility(argv, Path(td) / f"header-{target}.db")
            except AssertionError:
                check(False, f"{target} SQLite file-header compatibility", traceback.format_exc())
            else:
                check(True, f"{target} SQLite file-header compatibility")
            for storage, path in [("memory", ":memory:"), ("disk", Path(td) / f"statements-{target}.db")]:
                try:
                    fk_path = ":memory:" if storage == "memory" else Path(td) / f"fk-{target}.db"
                    check_foreign_keys(argv, fk_path)
                    check_statement_rollback(argv, path)
                    check_savepoints(argv, ":memory:" if storage == "memory" else Path(td) / f"savepoints-{target}.db")
                except AssertionError:
                    check(False, f"{target} {storage} statement rollback, savepoints, conflict policies and foreign keys", traceback.format_exc())
                else:
                    check(True, f"{target} {storage} statement rollback, savepoints, conflict policies and foreign keys")


def test_worker_stack(sweat_bin, td):
    source = (Path(__file__).parent / "fixtures/sqlite_worker.swt").read_text()
    targets = [("x86_64", [])]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu:
        targets.append(("aarch64", [qemu]))
    for arch, prefix in targets:
        for mode in ("release", "no-opt"):
            work = Path(td) / f"worker-{arch}-{mode}"
            work.mkdir()
            binary, error = compile_sweat(sweat_bin, work, "sqlite_worker", source,
                                          ["--target", arch, "--" + mode])
            name = f"{arch} {mode} schema reload, trigger and nested SELECT on a default worker stack"
            if not binary:
                check(False, name, error)
                continue
            r = run_cmd([*prefix, binary], cwd=work, timeout=30)
            check(r.returncode == 0 and r.stdout == "SQLITE_WORKER_OK\n", name,
                  f"rc={r.returncode} {r.stdout} {r.stderr}")


def test_section4_concurrency(sweat_bin, td):
    test_worker_stack(sweat_bin, td)
    test_mixed_locking(sweat_bin, td)
    print("\n=== 4. Concurrency (Two Sweat Processes Inserting Concurrently) ===")
    worker_bin, err = compile_sweat(sweat_bin, td, "conc_worker", CONC_WORKER_SWT)
    check(worker_bin is not None, "conc_worker compiles (0 PT_INTERP)", err)
    if not worker_bin:
        return

    db_path = os.path.join(td, "conc.db")
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, wid INTEGER, seq INTEGER, msg TEXT)")
    con.execute("CREATE INDEX idx_ev_wid ON events(wid)")
    con.commit()
    con.close()

    n_tx = 120  # 240 rows per worker, 480 total rows across 240 concurrent transactions
    p1 = subprocess.Popen([worker_bin, db_path, "1", str(n_tx)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([worker_bin, db_path, "2", str(n_tx)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out1, err1 = p1.communicate(timeout=60)
    out2, err2 = p2.communicate(timeout=60)

    check(
        p1.returncode == 0 and p2.returncode == 0 and "WORKER_OK_1" in out1 and "WORKER_OK_2" in out2,
        "4: Both concurrent Sweat writer processes completed cleanly",
        f"p1=({p1.returncode},{out1!r},{err1!r}) p2=({p2.returncode},{out2!r},{err2!r})",
    )

    con = sqlite3.connect(db_path)
    ic = con.execute("PRAGMA integrity_check").fetchall()
    tot = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    w1 = con.execute("SELECT COUNT(*), COUNT(DISTINCT seq), SUM(seq) FROM events WHERE wid = 1").fetchone()
    w2 = con.execute("SELECT COUNT(*), COUNT(DISTINCT seq), SUM(seq) FROM events WHERE wid = 2").fetchone()
    con.close()

    exp_per = n_tx * 2
    exp_sum = exp_per * (exp_per - 1) // 2
    check(ic == [("ok",)], "4: Concurrent DB passes PRAGMA integrity_check == 'ok'", f"ic={ic}")
    check(
        tot == exp_per * 2 and w1 == (exp_per, exp_per, exp_sum) and w2 == (exp_per, exp_per, exp_sum),
        f"4: Exact concurrent counts & sequences ({tot} rows)",
        f"tot={tot}/{exp_per*2} w1={w1} w2={w2} exp={(exp_per, exp_per, exp_sum)}",
    )


# =============================================================================
# Section 5: Corruption fuzz (>= 320 variants) + SQL parser hardening
# =============================================================================

CORRUPT_RUNNER_SWT = r'''module main
use std.io (println)
use std.env (args)
use std.sqlite (Db, DbError, params0)

fn probe_one(path: String) io -> Unit {
  match Db.open(path) {
    .ok(db) {
      let _ = db.query("SELECT type, name, rootpage FROM sqlite_master", params0())
      let _ = db.query("SELECT COUNT(*) FROM items", params0())
      let _ = db.query("SELECT * FROM items LIMIT 5", params0())
      let _ = db.query("SELECT * FROM items WHERE cat = 3 LIMIT 5", params0())
      let _ = db.query("PRAGMA integrity_check", params0())
      db.close()
      println("PROBED:" + path)
    }
    .err(e) {
      println("OPEN_ERR:" + String.from_int(e.code) + ":" + path)
    }
  }
}

fn main() io -> Unit {
  let av = args()
  var i: USize = 1usize
  while i < av.len() {
    probe_one(av[i])
    i += 1usize
  }
}
'''

PARSER_HARDEN_SWT = r'''module main
use std.io (println)
use std.env (args)
use std.fs (read_to_string)
use std.rt (exit, to_u64)
use std.sqlite (Db, Value, DbError, params0)

fn main() io -> Unit {
  let av = args()
  if av.len() < 2usize {
    exit(2i32)
  }
  let db = match Db.open_memory() {
    .ok(d) { d }
    .err(e) {
      println("OPEN_ERR:" + e.message)
      exit(1i32)
      return
    }
  }
  match db.exec("CREATE TABLE t (a INTEGER, b TEXT); INSERT INTO t VALUES (1, 'ok')") {
    .ok(_) {}
    .err(e) {
      println("INIT_ERR:" + e.message)
      exit(1i32)
    }
  }

  var passed = 0
  var failed = 0
  var idx: USize = 1usize
  while idx < av.len() {
    let p = av[idx]
    let sql = match read_to_string(p) {
      .ok(s) { s }
      .err(e) {
        println("READ_ERR:" + p + ":" + e.message)
        exit(2i32)
        ""
      }
    }
    match db.query(sql, params0()) {
      .ok(_) {
        println("UNEXPECTED_OK:" + p)
        failed += 1
      }
      .err(e) {
        if e.code > 0 {
          passed += 1
        } else {
          println("BAD_ERR_CODE:" + p + ":" + String.from_int(e.code))
          failed += 1
        }
      }
    }
    idx += 1usize
  }

  /* Verify DB is still healthy after hostile SQL */
  match db.query_one("SELECT a + 1, b FROM t", params0()) {
    .ok(opt) {
      match opt {
        .some(r) {
          if r.int(0) == 2 && r.text(1) == "ok" {
            println("HEALTHY_AFTER")
          } else {
            println("UNHEALTHY_DATA")
            failed += 1
          }
        }
        .none {
          println("UNHEALTHY_NONE")
          failed += 1
        }
      }
    }
    .err(e) {
      println("UNHEALTHY_ERR:" + e.message)
      failed += 1
    }
  }
  db.close()
  println("PARSER_HARDEN:passed=" + String.from_int(passed) + ":failed=" + String.from_int(failed))
  if failed > 0 {
    exit(1i32)
  }
}
'''


def generate_corrupted_dbs(seed_bytes, out_dir, page_size=4096):
    rng = random.Random(0x50117E)
    paths = []
    n_pages = len(seed_bytes) // page_size

    def save(tag, data):
        p = os.path.join(out_dir, f"c_{len(paths):03d}_{tag}.db")
        with open(p, "wb") as f:
            f.write(data)
        paths.append(p)

    # 1. Header mutations (60 variants)
    header_targets = [0, 5, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 68, 92, 96]
    for i in range(60):
        buf = bytearray(seed_bytes)
        if i < len(header_targets):
            off = header_targets[i]
            buf[off] ^= rng.randint(1, 255)
            if off + 1 < 100 and i % 2 == 0:
                buf[off + 1] = rng.choice([0, 1, 0xFF])
        else:
            for _ in range(rng.randint(1, 6)):
                off = rng.randint(0, 99)
                buf[off] ^= rng.randint(1, 255)
        save(f"hdr_{i}", buf)

    # 2. B-tree page header & cell pointer flips (80 variants)
    for i in range(80):
        buf = bytearray(seed_bytes)
        pg = rng.randint(0, max(0, n_pages - 1))
        base = pg * page_size + (100 if pg == 0 else 0)
        for _ in range(rng.randint(1, 4)):
            off = base + rng.randint(0, min(128, page_size - (100 if pg == 0 else 0) - 1))
            if off < len(buf):
                buf[off] ^= rng.randint(1, 255)
        save(f"btree_{i}", buf)

    # 3. Truncated files (30 variants)
    trunc_lens = [0, 1, 2, 15, 16, 17, 50, 99, 100, 101, 107, 108, 120, 512, 1024, 4095, 4096, 4097, 4104, 8191, 8192]
    for i, tl in enumerate(trunc_lens):
        save(f"trunc_{tl}", seed_bytes[: min(tl, len(seed_bytes))])
    for i in range(9):
        tl = rng.randint(100, max(101, len(seed_bytes) - 1))
        save(f"trunc_r{i}", seed_bytes[:tl])

    # 4. Non-SQLite / garbage files (20 variants)
    save("zeros_4k", b"\x00" * 4096)
    save("ff_4k", b"\xff" * 4096)
    save("ascii", b"not a sqlite database at all\n" * 200)
    save("magic_only_zeros", b"SQLite format 3\x00" + b"\x00" * (4096 - 16))
    save("magic_only_ff", b"SQLite format 3\x00" + b"\xff" * (4096 - 16))
    for i in range(15):
        save(f"rand_{i}", rng.randbytes(rng.choice([32, 100, 512, 4096, 8192])))

    # 5. Out-of-range page numbers (45 variants)
    # Locate page types across seed_bytes
    interior_pages = []
    leaf_pages = []
    for pg in range(n_pages):
        base = pg * page_size + (100 if pg == 0 else 0)
        pt = seed_bytes[base]
        if pt in (2, 5):
            interior_pages.append((pg, base))
        elif pt in (10, 13):
            leaf_pages.append((pg, base))

    for i in range(45):
        buf = bytearray(seed_bytes)
        bad_pg = rng.choice([0, n_pages + 1, n_pages + 500, 0x00FFFFFF, 0x7FFFFFFF, 0xFFFFFFFF])
        if i % 3 == 0:
            # Corrupt freelist trunk page number in header (offset 32..36) & count (36..40)
            struct.pack_into(">I", buf, 32, bad_pg)
            struct.pack_into(">I", buf, 36, rng.choice([1, 10, 0xFFFFFF]))
        elif i % 3 == 1 and interior_pages:
            pg, base = interior_pages[i % len(interior_pages)]
            # Corrupt rightmost child pointer (base + 8..12) or a cell's left child pointer
            if i % 2 == 0:
                struct.pack_into(">I", buf, base + 8, bad_pg)
            else:
                ncells = struct.unpack_from(">H", buf, base + 3)[0]
                if ncells > 0:
                    cptr = struct.unpack_from(">H", buf, base + 12)[0]
                    if cptr + 4 <= page_size:
                        struct.pack_into(">I", buf, pg * page_size + cptr, bad_pg)
        else:
            # Corrupt last 4 bytes of a large leaf cell (overflow pointer) or page 1 sqlite_master rootpage
            if leaf_pages:
                pg, base = leaf_pages[i % len(leaf_pages)]
                off = pg * page_size + rng.randint(100, page_size - 4)
                struct.pack_into(">I", buf, off, bad_pg)
        save(f"badpg_{i}", buf)

    # 6. Cycles in overflow chains & freelist chains (30 variants)
    # Read actual freelist trunk page if present
    fl_trunk = struct.unpack_from(">I", seed_bytes, 32)[0]
    for i in range(15):
        buf = bytearray(seed_bytes)
        target_pg = fl_trunk if (1 <= fl_trunk <= n_pages) else min(2, n_pages)
        struct.pack_into(">I", buf, 32, target_pg)
        struct.pack_into(">I", buf, 36, 100)
        off = (target_pg - 1) * page_size
        if i % 2 == 0:
            # Self-cycle: trunk -> trunk
            struct.pack_into(">I", buf, off, target_pg)
        else:
            # 2-page cycle: trunk -> next -> trunk
            other = (target_pg % n_pages) + 1
            struct.pack_into(">I", buf, off, other)
            struct.pack_into(">I", buf, (other - 1) * page_size, target_pg)
        save(f"fl_cycle_{i}", buf)

    # Overflow cycles: find pages that look like overflow pages (not btree page type 2/5/10/13)
    ov_pages = [
        pg + 1
        for pg in range(1, n_pages)
        if seed_bytes[pg * page_size] not in (2, 5, 10, 13)
    ]
    for i in range(15):
        buf = bytearray(seed_bytes)
        if ov_pages:
            p1 = ov_pages[i % len(ov_pages)]
            off1 = (p1 - 1) * page_size
            if i % 2 == 0 or len(ov_pages) < 2:
                struct.pack_into(">I", buf, off1, p1)
            else:
                p2 = ov_pages[(i + 1) % len(ov_pages)]
                struct.pack_into(">I", buf, off1, p2)
                struct.pack_into(">I", buf, (p2 - 1) * page_size, p1)
        else:
            # Force a self-pointing page at page 2
            if n_pages >= 2:
                struct.pack_into(">I", buf, page_size, 2)
        save(f"ov_cycle_{i}", buf)

    # 7. Huge cell counts, bad cell offsets, overlapping cells, bad varints/serial types (55 variants)
    for i in range(55):
        buf = bytearray(seed_bytes)
        pg = rng.randint(0, max(0, n_pages - 1))
        base = pg * page_size + (100 if pg == 0 else 0)
        mode = i % 5
        if mode == 0:
            # Huge cell count (0xFFFF or 5000)
            struct.pack_into(">H", buf, base + 3, rng.choice([5000, 0x7FFF, 0xFFFF]))
        elif mode == 1:
            # Cell content start = 0 or out of bounds or < header
            struct.pack_into(">H", buf, base + 5, rng.choice([0, 1, 50, page_size - 1, 0xFFFF]))
        elif mode == 2:
            # Corrupt cell pointer array entries to point past page end or into header
            hdr_sz = 12 if buf[base] in (2, 5) else 8
            for k in range(min(8, (page_size - (base - pg * page_size) - hdr_sz) // 2)):
                struct.pack_into(">H", buf, base + hdr_sz + k * 2, rng.choice([0, 3, page_size - 1, 0xFFFF]))
        elif mode == 3:
            # Corrupt freeblock list into a cycle or out-of-bounds offset
            struct.pack_into(">H", buf, base + 1, 200)
            if pg * page_size + 204 <= len(buf):
                struct.pack_into(">H", buf, pg * page_size + 200, 200)
                struct.pack_into(">H", buf, pg * page_size + 202, 0xFFFF)
        else:
            # Flood cell content area with 0xFF (max varints / huge serial types)
            start = pg * page_size + page_size // 2
            end = min(len(buf), start + 256)
            buf[start:end] = b"\xff" * (end - start)
        save(f"cell_{i}", buf)

    return paths


def test_section5_fuzz_and_parser(sweat_bin, td):
    print("\n=== 5. Corruption Fuzz (>= 320 Variants) & SQL Parser Hardening ===")
    corrupt_bin, err = compile_sweat(sweat_bin, td, "corrupt_runner", CORRUPT_RUNNER_SWT)
    check(corrupt_bin is not None, "corrupt_runner compiles (0 PT_INTERP)", err)
    if not corrupt_bin:
        return

    # Create a rich seed DB with tables, index, overflow pages, and freelist pages
    seed_db = os.path.join(td, "fuzz_seed.db")
    con = sqlite3.connect(seed_db)
    con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, cat INTEGER, body TEXT, raw BLOB)")
    con.execute("CREATE INDEX idx_cat ON items(cat)")
    for i in range(1, 220):
        body = ("X" * 6000) if i in (10, 20, 150) else f"item_{i}"
        raw = (b"\xab" * 5500) if i in (15, 160) else b"ok"
        con.execute("INSERT INTO items VALUES (?, ?, ?, ?)", (i, i % 10, body, raw))
    con.execute("DELETE FROM items WHERE id <= 60")
    con.commit()
    con.close()

    with open(seed_db, "rb") as f:
        seed_bytes = f.read()

    fuzz_dir = os.path.join(td, "corrupt_dbs")
    os.makedirs(fuzz_dir, exist_ok=True)
    variants = generate_corrupted_dbs(seed_bytes, fuzz_dir)
    check(len(variants) >= 300, f"5a: Generated >= 300 corrupted DB variants (count={len(variants)})")

    crashes = []
    timeouts = []
    batch_size = 32
    for start in range(0, len(variants), batch_size):
        batch = variants[start : start + batch_size]
        try:
            r = run_cmd([corrupt_bin] + batch, timeout=20)
            if r.returncode != 0:
                # Re-run individually to pinpoint exact failing variant(s)
                for vp in batch:
                    try:
                        ri = run_cmd([corrupt_bin, vp], timeout=5)
                        if ri.returncode != 0:
                            crashes.append((os.path.basename(vp), ri.returncode, ri.stderr[-200:]))
                    except subprocess.TimeoutExpired:
                        timeouts.append(os.path.basename(vp))
        except subprocess.TimeoutExpired:
            for vp in batch:
                try:
                    ri = run_cmd([corrupt_bin, vp], timeout=5)
                    if ri.returncode != 0:
                        crashes.append((os.path.basename(vp), ri.returncode, ri.stderr[-200:]))
                except subprocess.TimeoutExpired:
                    timeouts.append(os.path.basename(vp))

    detail_fuzz = ""
    if crashes:
        detail_fuzz += "crashes: " + ", ".join(f"{n}(rc={rc})" for n, rc, _ in crashes[:10])
    if timeouts:
        detail_fuzz += " timeouts: " + ", ".join(timeouts[:10])
    check(
        len(crashes) == 0 and len(timeouts) == 0,
        f"5a: Corruption fuzz ({len(variants)} variants: 0 signals, 0 panics, 0 timeouts)",
        detail_fuzz,
    )

    # --- 5b: SQL parser hardening ---
    ph_dir = os.path.join(td, "hostile_sql")
    os.makedirs(ph_dir, exist_ok=True)
    hostile_cases = [
        ("parens_100k.sql", "SELECT " + ("(" * 100000) + "1" + (")" * 100000)),
        ("not_20k.sql", "SELECT " + ("NOT " * 20000) + "1"),
        ("subq_2k.sql", ("SELECT (" * 2000) + "1" + (")" * 2000)),
        ("long_sum.sql", "SELECT " + "+".join(["1"] * 300000) + " FROM no_such_tbl"),
        ("long_unterm_str.sql", "SELECT '" + ("a" * 1000000)),
        ("long_ident.sql", "SELECT " + ("x" * 200000) + " FROM t"),
        ("in_list_50k.sql", "SELECT 1 IN (" + ",".join(["1"] * 50000) + " FROM"),
        ("unterm_comment.sql", "SELECT /* " + ("*" * 50000)),
        ("garbage_tokens.sql", "SELECT ))))) ((((( @@@ ### $$$ !!! ~~~"),
        ("bad_keywords.sql", "CREATE TABLE INSERT UPDATE DELETE FROM WHERE GROUP BY HAVING"),
        ("bad_number.sql", "SELECT 0xZZZZ, 1e99999999999999999999999999"),
        ("huge_param_idx.sql", "SELECT ?999999999"),
        ("binary_garbage.sql", "SELECT \x01\x02\x03\x7f\xfe\xff FROM t"),
        ("unclosed_bracket.sql", "SELECT [unclosed FROM t"),
        ("select_star_no_from.sql", "SELECT *"),
        ("trailing_garbage.sql", "SELECT 1 AS a b c d e"),
    ]
    hostile_paths = []
    for fname, content in hostile_cases:
        hp = os.path.join(ph_dir, fname)
        with open(hp, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write(content)
        hostile_paths.append(hp)

    ok_ph, out_ph, err_ph = compile_and_run(
        sweat_bin, td, "parser_harden", PARSER_HARDEN_SWT, args=hostile_paths, timeout=30
    )
    check(
        ok_ph and "HEALTHY_AFTER" in out_ph and "failed=0" in out_ph,
        f"5b: SQL parser hardening ({len(hostile_cases)} hostile cases incl. 100k parens -> clean DbError)",
        err_ph or out_ph,
    )


# =============================================================================
# Section 6: Query planner (100k-row table, db.plan, EXPLAIN QUERY PLAN, stat_rows_visited)
# =============================================================================

PLANNER_SWT = r'''module main
use std.io (println)
use std.env (args)
use std.rt (exit)
use std.sqlite (Db, Value, DbError, params0)

fn run_planner(db_path: String) io fails DbError -> Unit {
  let db = Db.open(db_path)?
  db.exec("CREATE TABLE big (id INTEGER PRIMARY KEY, k INTEGER, v TEXT)")?
  db.begin()?
  let st = db.prepare("INSERT INTO big(id, k, v) VALUES (?, ?, ?)")?
  var i = 1
  while i <= 100000 {
    st.bind_int(1, i)
    st.bind_int(2, (i * 7919) % 100000)
    st.bind_text(3, "v_" + String.from_int(i))
    st.step()?
    st.reset()
    i += 1
  }
  db.commit()?
  db.exec("CREATE INDEX idx_big_k ON big(k)")?

  let p_pk = db.plan("SELECT v FROM big WHERE id = 50000")?
  let p_idx = db.plan("SELECT v FROM big WHERE k = 50000")?
  let p_rng = db.plan("SELECT v FROM big WHERE k BETWEEN 1000 AND 1050")?
  let p_scan = db.plan("SELECT v FROM big WHERE v = 'v_50000'")?

  println("PLAN_PK|" + p_pk)
  println("PLAN_IDX|" + p_idx)
  println("PLAN_RNG|" + p_rng)
  println("PLAN_SCAN|" + p_scan)

  let eqp = db.query("EXPLAIN QUERY PLAN SELECT v FROM big WHERE k = 50000", params0())?
  if eqp.len() > 0usize {
    println("EQP_IDX|" + eqp[0usize].text(3))
  }

  let v0 = db.stat_rows_visited()
  let r_pk = db.query("SELECT v FROM big WHERE id = 50000", params0())?
  let v1 = db.stat_rows_visited()
  let pk_vis = v1 - v0

  let r_idx = db.query("SELECT v FROM big WHERE k = 50000", params0())?
  let v2 = db.stat_rows_visited()
  let idx_vis = v2 - v1

  let r_scan = db.query("SELECT v FROM big WHERE v = 'v_50000'", params0())?
  let v3 = db.stat_rows_visited()
  let scan_vis = v3 - v2

  println("RES_PK|" + r_pk[0usize].text(0))
  println("RES_IDX|" + String.from_u64(std.rt.to_u64(r_idx.len())))
  println("RES_SCAN|" + r_scan[0usize].text(0))
  println("VIS|" + String.from_int(pk_vis) + "|" + String.from_int(idx_vis) + "|" + String.from_int(scan_vis))
  db.close()
}

fn main() io -> Unit {
  let av = args()
  if av.len() < 2usize { exit(2i32) }
  match run_planner(av[1usize]) {
    .ok(_) {}
    .err(e) {
      println("PLAN_ERR:" + String.from_int(e.code) + ":" + e.message)
      exit(1i32)
    }
  }
}
'''


def test_section6_planner(sweat_bin, td):
    print("\n=== 6. Query Planner (100k Rows: db.plan, EXPLAIN QUERY PLAN, stat_rows_visited) ===")
    db_path = os.path.join(td, "planner_100k.db")
    ok, out, err = compile_and_run(
        sweat_bin, td, "planner_test", PLANNER_SWT, args=[db_path], timeout=120, extra_args=["--release"]
    )
    check(ok, "6: Planner 100k-row test compiles (--release, 0 PT_INTERP) and runs", err)
    if not ok:
        return

    kv = {}
    for line in out.splitlines():
        if "|" in line:
            k, v = line.split("|", 1)
            kv[k] = v

    p_pk = kv.get("PLAN_PK", "")
    p_idx = kv.get("PLAN_IDX", "")
    p_rng = kv.get("PLAN_RNG", "")
    p_scan = kv.get("PLAN_SCAN", "")
    eqp_idx = kv.get("EQP_IDX", "")

    check(
        "SEARCH" in p_pk.upper() and ("PRIMARY KEY" in p_pk.upper() or "ROWID" in p_pk.upper()),
        f"6: db.plan PK lookup uses INTEGER PRIMARY KEY ({p_pk!r})",
    )
    check(
        "SEARCH" in p_idx.upper() and "INDEX" in p_idx.upper() and "idx_big_k" in p_idx,
        f"6: db.plan indexed point lookup uses idx_big_k ({p_idx!r})",
    )
    check(
        "SEARCH" in p_rng.upper() and "INDEX" in p_rng.upper() and "idx_big_k" in p_rng,
        f"6: db.plan indexed range scan uses idx_big_k ({p_rng!r})",
    )
    check("SCAN" in p_scan.upper() and "big" in p_scan, f"6: db.plan unindexed lookup uses SCAN ({p_scan!r})")
    check(
        "SEARCH" in eqp_idx.upper() and "idx_big_k" in eqp_idx,
        f"6: EXPLAIN QUERY PLAN agrees on index lookup ({eqp_idx!r})",
    )
    check(
        kv.get("RES_PK") == "v_50000" and kv.get("RES_IDX") == "1" and kv.get("RES_SCAN") == "v_50000",
        "6: Lookup results exact on 100k-row table",
        f"kv={kv}",
    )

    vis = kv.get("VIS", "999999|999999|0").split("|")
    pk_vis, idx_vis, scan_vis = int(vis[0]), int(vis[1]), int(vis[2])
    check(
        pk_vis <= 50 and idx_vis <= 50 and scan_vis >= 90000 and idx_vis * 100 < scan_vis,
        f"6: stat_rows_visited: pk={pk_vis}, idx={idx_vis} << scan={scan_vis}",
        f"pk_vis={pk_vis} idx_vis={idx_vis} scan_vis={scan_vis}",
    )


# =============================================================================
# Section 7: Performance table vs Python sqlite3
# =============================================================================

BENCH_SWT = r'''module main
use std.io (println)
use std.env (args)
use std.time (monotonic_ms)
use std.rt (exit)
use std.sqlite (Db, Value, DbError, params0)

fn run_bench(db_path: String) io fails DbError -> Unit {
  let db = Db.open(db_path)?
  db.exec("CREATE TABLE bench (id INTEGER PRIMARY KEY, k INTEGER, grp INTEGER, val INTEGER)")?

  /* 1. 100k-row insert in one transaction (prepared stmt) */
  let t0 = monotonic_ms()
  db.begin()?
  let st_ins = db.prepare("INSERT INTO bench(id, k, grp, val) VALUES (?, ?, ?, ?)")?
  var i = 1
  while i <= 100000 {
    st_ins.bind_int(1, i)
    st_ins.bind_int(2, (i * 7919) % 100000)
    st_ins.bind_int(3, i % 100)
    st_ins.bind_int(4, (i * 13) % 1000)
    st_ins.step()?
    st_ins.reset()
    i += 1
  }
  db.commit()?
  let t1 = monotonic_ms()

  db.exec("CREATE INDEX idx_bench_k ON bench(k)")?

  /* 2. 100k indexed point lookups (prepared, rebind) */
  let t2 = monotonic_ms()
  let st_lkp = db.prepare("SELECT val FROM bench WHERE k = ?")?
  var sum_lkp = 0
  var q = 0
  while q < 100000 {
    st_lkp.bind_int(1, q)
    while st_lkp.next()? {
      sum_lkp += st_lkp.int(0)
    }
    st_lkp.reset()
    q += 1
  }
  let t3 = monotonic_ms()

  /* 3. Range scan over indexed column */
  let t4 = monotonic_ms()
  var rng_cnt = 0
  var rng_sum = 0
  match db.query_one("SELECT COUNT(*), SUM(val) FROM bench WHERE k BETWEEN 20000 AND 40000", params0())? {
    .some(r) {
      rng_cnt = r.int(0)
      rng_sum = r.int(1)
    }
    .none {}
  }
  let t5 = monotonic_ms()

  /* 4. GROUP BY aggregate over 100k rows */
  let t6 = monotonic_ms()
  let grp_rows = db.query("SELECT grp, COUNT(*), SUM(val) FROM bench GROUP BY grp ORDER BY grp", params0())?
  var grp_hash = 0
  for r in grp_rows {
    grp_hash += (r.int(0) + 1) * r.int(1) + r.int(2)
  }
  let t7 = monotonic_ms()

  db.close()
  println("TIME|insert_100k|" + String.from_u64(t1 - t0))
  println("TIME|lookup_100k|" + String.from_u64(t3 - t2))
  println("TIME|range_scan|" + String.from_u64(t5 - t4))
  println("TIME|group_by_100k|" + String.from_u64(t7 - t6))
  println("CHK|sum_lkp|" + String.from_int(sum_lkp))
  println("CHK|rng_cnt|" + String.from_int(rng_cnt))
  println("CHK|rng_sum|" + String.from_int(rng_sum))
  println("CHK|grp_hash|" + String.from_int(grp_hash))
}

fn main() io -> Unit {
  let av = args()
  if av.len() < 2usize { exit(2i32) }
  match run_bench(av[1usize]) {
    .ok(_) {}
    .err(e) {
      println("BENCH_ERR:" + String.from_int(e.code) + ":" + e.message)
      exit(1i32)
    }
  }
}
'''


def test_section7_perf(sweat_bin, td):
    print("\n=== 7. Performance Table vs Python sqlite3 (100k Rows) ===")
    sw_db = os.path.join(td, "bench_sweat.db")
    py_db = os.path.join(td, "bench_py.db")

    ok, out, err = compile_and_run(
        sweat_bin, td, "bench_sqlite", BENCH_SWT, args=[sw_db], timeout=180, extra_args=["--release"]
    )
    check(ok, "7: Benchmark Sweat binary compiles (--release, 0 PT_INTERP) and runs", err)
    if not ok:
        return

    sw_times = {}
    sw_chk = {}
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) == 3 and parts[0] == "TIME":
            sw_times[parts[1]] = max(0.001, float(int(parts[2])))
        elif len(parts) == 3 and parts[0] == "CHK":
            sw_chk[parts[1]] = int(parts[2])

    # Run identical benchmark in Python sqlite3
    con = sqlite3.connect(py_db)
    con.execute("CREATE TABLE bench (id INTEGER PRIMARY KEY, k INTEGER, grp INTEGER, val INTEGER)")

    t0 = time.perf_counter()
    con.execute("BEGIN")
    cur = con.cursor()
    for i in range(1, 100001):
        cur.execute("INSERT INTO bench(id, k, grp, val) VALUES (?, ?, ?, ?)", (i, (i * 7919) % 100000, i % 100, (i * 13) % 1000))
    con.commit()
    t1 = time.perf_counter()

    con.execute("CREATE INDEX idx_bench_k ON bench(k)")

    t2 = time.perf_counter()
    sum_lkp = 0
    for q in range(100000):
        for (v,) in cur.execute("SELECT val FROM bench WHERE k = ?", (q,)):
            sum_lkp += v
    t3 = time.perf_counter()

    t4 = time.perf_counter()
    rng_cnt, rng_sum = con.execute("SELECT COUNT(*), SUM(val) FROM bench WHERE k BETWEEN 20000 AND 40000").fetchone()
    t5 = time.perf_counter()

    t6 = time.perf_counter()
    grp_rows = con.execute("SELECT grp, COUNT(*), SUM(val) FROM bench GROUP BY grp ORDER BY grp").fetchall()
    grp_hash = sum((g + 1) * c + s for g, c, s in grp_rows)
    t7 = time.perf_counter()
    con.close()

    py_times = {
        "insert_100k": (t1 - t0) * 1000.0,
        "lookup_100k": (t3 - t2) * 1000.0,
        "range_scan": (t5 - t4) * 1000.0,
        "group_by_100k": (t7 - t6) * 1000.0,
    }
    py_chk = {
        "sum_lkp": sum_lkp,
        "rng_cnt": rng_cnt,
        "rng_sum": rng_sum,
        "grp_hash": grp_hash,
    }

    print("\n  Workload             |  Sweat (ms) | Python sqlite3 (ms) | Ratio (Sw/Py)")
    print("  ---------------------+-------------+---------------------+--------------")
    for name in ("insert_100k", "lookup_100k", "range_scan", "group_by_100k"):
        sw_ms = sw_times.get(name, -1.0)
        py_ms = py_times[name]
        ratio = sw_ms / py_ms if py_ms > 0 else 0.0
        print(f"  {name:<20} | {sw_ms:11.1f} | {py_ms:19.1f} | {ratio:12.2f}x")
    print()

    check(
        sw_chk == py_chk,
        "7: Benchmark checksums match Python sqlite3 exactly",
        f"sweat={sw_chk} vs sqlite3={py_chk}",
    )


# =============================================================================
# Section 8: Invariants (0 heap leaks, examples/hello 840 B x64 & 792 B a64)
# =============================================================================

LEAK_TEST_SWT = r'''module main
use std.io (println)
use std.env (args)
use std.rt (heap_live_count, exit, to_u8)
use std.sqlite (Db, Value, DbError, params0, params1, params2)

fn make_text(n: Int) -> String {
  var b: Bytes = Bytes.empty()
  var i = 0
  while i < n {
    (inout b).push(to_u8(65 + (i % 26)))
    i += 1
  }
  b.as_string()
}

fn exercise_sqlite(db_path: String, bak_path: String) io fails DbError -> Unit {
  /* In-memory DB: DDL, prepared stmts, queries, joins, error paths, tx rollback */
  let mdb = Db.open_memory()?
  mdb.exec("CREATE TABLE a (id INTEGER PRIMARY KEY, k TEXT UNIQUE, v INTEGER, bl BLOB)")?
  mdb.exec("CREATE INDEX idx_a_v ON a(v)")?
  mdb.begin()?
  let st = mdb.prepare("INSERT INTO a(k, v, bl) VALUES (?, ?, ?)")?
  var i = 0
  while i < 100 {
    st.bind_text(1, "key_" + String.from_int(i))
    st.bind_int(2, i * 3)
    st.bind_blob(3, Bytes.from_string("blob_" + String.from_int(i)))
    st.step()?
    st.reset()
    i += 1
  }
  match mdb.exec("INSERT INTO a(k,v) VALUES('new',14),('key_1',15)") {
    .ok(_) { fail DbError(code: 1, message: "expected UNIQUE conflict") }
    .err(e) { if e.code != 19 { fail e } }
  }
  mdb.commit()?
  let _ = mdb.query("SELECT id, k, v, bl FROM a WHERE v > ? ORDER BY v DESC LIMIT 20", params1(Value.int(50)))?
  let _ = mdb.query_one("SELECT COUNT(*), SUM(v), GROUP_CONCAT(k, ',') FROM a", params0())?
  let _ = mdb.plan("SELECT * FROM a WHERE v = 30")?
  let _ = mdb.query("SELECT * FROM no_such_table", params0())
  let _ = mdb.execute("INSERT INTO a(k, v) VALUES ('key_0', 1)", params0())
  let _ = mdb.transaction(fn(tx: Db) io fails DbError -> Unit {
    let _ = tx.execute("UPDATE a SET v = v + 1 WHERE id <= 5", params0())?
    fail DbError(code: 1, message: "abort_for_leak_test")
  })
  mdb.close()

  /* File DB: overflow rows, deletes (freelist), backup_to, reopen */
  let fdb = Db.open(db_path)?
  fdb.exec("CREATE TABLE f (id INTEGER PRIMARY KEY, body TEXT, raw BLOB)")?
  fdb.begin()?
  let fst = fdb.prepare("INSERT INTO f(body, raw) VALUES (?, ?)")?
  var j = 0
  while j < 40 {
    if j % 10 == 0 {
      fst.bind_text(1, make_text(6000))
      fst.bind_blob(2, make_text(5500).as_bytes())
    } else {
      fst.bind_text(1, "small_" + String.from_int(j))
      fst.bind_null(2)
    }
    fst.step()?
    fst.reset()
    j += 1
  }
  fdb.commit()?
  let _ = fdb.execute("DELETE FROM f WHERE id <= 15", params0())?
  let _ = fdb.query("PRAGMA integrity_check", params0())?
  fdb.backup_to(bak_path)?
  fdb.close()

  let fdb2 = Db.open(db_path)?
  let _ = fdb2.query("SELECT id, length(body) FROM f ORDER BY id", params0())?
  fdb2.close()
}

fn run_with_paths(db_path: String, bak_path: String) io -> Unit {
  let base = heap_live_count()
  match exercise_sqlite(db_path, bak_path) {
    .ok(_) {}
    .err(e) {
      println("LEAK_RUN_ERR:" + String.from_int(e.code) + ":" + e.message)
      exit(1i32)
    }
  }
  let after = heap_live_count()
  println("HEAP_BASE=" + String.from_u64(base))
  println("HEAP_AFTER=" + String.from_u64(after))
  if after != base {
    exit(2i32)
  }
}

fn main() io -> Unit {
  let av = args()
  if av.len() < 3usize { exit(2i32) }
  let p1 = av[1usize]
  let p2 = av[2usize]
  run_with_paths(p1, p2)
}
'''


def test_arm64_snapshot_build(sweat_bin, td):
    """SQLite alone needs XXH64, but an explicit codec import needs all of std.compress."""
    fixture = Path(__file__).parent / "fixtures" / "sqlite_snapshots.swt"
    work = Path(td) / "arm64-revision"
    work.mkdir()
    source = work / "worker.swt"
    peaks = []
    workers = []
    for name in ("sqlite", "with-compress"):
        text = fixture.read_text()
        if name == "with-compress":
            text = text.replace("use std.env", "use std.compress (crc32)\nuse std.env")
            text = text.replace("fn main() io {", "fn main() io {\n  assert crc32(Bytes.empty()) == 0u32")
        source.write_text(text)
        worker = work / name
        result = run_cmd([sweat_bin, "build", source, "--target", "aarch64-linux", "--no-cache",
                          "--release", "--strip", "--timings", "-o", worker])
        check(result.returncode == 0, f"8: ARM64 revision worker builds ({name})", result.stderr)
        if result.returncode:
            return
        workers.append(worker)
        peaks.append(json.loads(result.stdout)["arena_peak_bytes"])

    # Avoid wall-clock limits on shared runners. With deferred stdlib bodies
    # and in-place AST growth, the extra codec source, tokens and global tables
    # still cost over 1 MiB (~1.15 MiB) in this same build.
    check(peaks[1] - peaks[0] > 512 * 1024,
          "8: SQLite-only ARM64 builds skip codec tables and bodies", peaks)
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if not qemu:
        return
    # Closing the last writer checkpoints the WAL. Both builds must hash
    # the same main file, including data beyond the first 64 KiB chunk.
    stamps = []
    for sql in ("PRAGMA journal_mode=WAL; CREATE TABLE items(id INTEGER PRIMARY KEY, n, payload);"
                "INSERT INTO items VALUES(1,5,zeroblob(150000));",
                "UPDATE items SET payload=CAST(zeroblob(149999)||x'01' AS BLOB);"):
        with closing(sqlite3.connect(work / "snapshots.sqlite")) as db:
            db.executescript(sql)
        pair = [run_cmd([qemu, worker, "revision"], cwd=work, timeout=30) for worker in workers]
        check(all(r.returncode == 0 and r.stdout.startswith("5 ") for r in pair)
              and pair[0].stdout == pair[1].stdout,
              "8: ARM64 committed revision matches with and without codecs", pair)
        stamps.append(pair[0].stdout)
    check(stamps[0] != stamps[1], "8: ARM64 revision reflects the checkpointed update")


def test_section8_invariants(sweat_bin, td):
    print("\n=== 8. Invariants (0 Heap Leaks, examples/hello 840 B x64 & 792 B A64) ===")
    test_arm64_snapshot_build(sweat_bin, td)
    leak_db = os.path.join(td, "leak.db")
    leak_bak = os.path.join(td, "leak_bak.db")
    ok, out, err = compile_and_run(sweat_bin, td, "leak_test", LEAK_TEST_SWT, args=[leak_db, leak_bak], timeout=60)
    check(ok, "8: std.sqlite heap_live_count() returns to baseline (0 heap leaks)", err or out)

    # Verify examples/hello --strip exact size: 840 B (x86-64) & 792 B (AArch64)
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    hello_dir = os.path.join(repo_root, "examples", "hello")
    hello_x64 = os.path.join(td, "hello_x64")
    hello_a64 = os.path.join(td, "hello_a64")

    r_x64 = run_cmd([sweat_bin, "build", hello_dir, "-o", hello_x64, "--strip", "--human"])
    check(r_x64.returncode == 0, "8: examples/hello builds for x86-64 --strip", r_x64.stderr)
    if r_x64.returncode == 0:
        sz_x64 = os.path.getsize(hello_x64)
        ok_pie, pie_err = assert_zero_libc_pie(hello_x64)
        check(
            sz_x64 == 840 and ok_pie,
            f"8: examples/hello x86-64 --strip == 840 B & 0 PT_INTERP (got {sz_x64} B)",
            pie_err,
        )

    r_a64 = run_cmd([sweat_bin, "build", hello_dir, "--target", "aarch64-linux", "-o", hello_a64, "--strip", "--human"])
    check(r_a64.returncode == 0, "8: examples/hello builds for aarch64-linux --strip", r_a64.stderr)
    if r_a64.returncode == 0:
        sz_a64 = os.path.getsize(hello_a64)
        ok_pie, pie_err = assert_zero_libc_pie(hello_a64)
        check(
            sz_a64 == 792 and ok_pie,
            f"8: examples/hello AArch64 --strip == 792 B & 0 PT_INTERP (got {sz_a64} B)",
            pie_err,
        )


def test_wal_and_cache_size(sweat_bin, td):
    print("\n=== 3b. Full WAL Read/Write (GAP-20), Rollback Modes, Checkpoints, Crash Recovery & Stock Interop ===")
    wal_prog = r'''module wal_check
use std.sqlite (Db, Value, WalCheckpointMode)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count)

fn run_phase(mode: String, path: String) io {
  let empty: List[Value] = List.empty()
  if mode == "write" {
    var db = Db.open(path) else { println("ERR open"); return }
    let jm0 = db.query("PRAGMA journal_mode", empty) else { println("ERR jm0"); return }
    assert jm0[0usize].text(0) == "delete"
    assert db.journal_mode() == "delete"
    let cs0 = db.query("PRAGMA cache_size", empty) else { println("ERR cs0"); return }
    assert cs0[0usize].int(0) == -2000
    let ac0 = db.query("PRAGMA wal_autocheckpoint", empty) else { println("ERR ac0"); return }
    assert ac0[0usize].int(0) == 1000
    db.exec("PRAGMA wal_autocheckpoint = 0") else { println("ERR ac"); return }
    db.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT)") else { println("ERR ct"); return }
    db.exec("BEGIN") else { return }
    var i = 1
    while i <= 180 {
      db.exec("INSERT INTO items VALUES (" + String.from_int(i) + ", 'row_" + String.from_int(i) + "_0123456789abcdefghijklmnopqrstuvwxyz0123456789')") else { println("ERR ins"); return }
      i += 1
    }
    db.exec("COMMIT") else { println("ERR cm"); return }
    /* Page cache tuning & eviction */
    db.exec("PRAGMA cache_size = 4") else { println("ERR cs4"); return }
    let cs1 = db.query("PRAGMA cache_size", empty) else { return }
    assert cs1[0usize].int(0) == 4
    let r = db.query("SELECT count(*), sum(id) FROM items", empty) else { println("ERR sel"); return }
    assert r[0usize].int(0) == 180 && r[0usize].int(1) == 16290
    assert db.cached_pages() <= 5
    db.exec("PRAGMA cache_size = -16") else { return }
    let cs2 = db.query("PRAGMA cache_size", empty) else { return }
    assert cs2[0usize].int(0) == -16
    /* SQLite reports -1 for both frame counts without a WAL. */
    let ck1 = db.query("PRAGMA wal_checkpoint(PASSIVE)", empty) else { println("ERR ck1"); return }
    assert ck1[0usize].int(0) == 0 && ck1[0usize].int(1) == -1 && ck1[0usize].int(2) == -1
    db.exec("INSERT INTO items VALUES (181, 'after_passive')") else { return }
    let ck2 = db.query("PRAGMA wal_checkpoint(TRUNCATE)", empty) else { println("ERR ck2"); return }
    assert ck2[0usize].int(0) == 0 && ck2[0usize].int(1) == -1 && ck2[0usize].int(2) == -1
    for k in [WalCheckpointMode.passive, WalCheckpointMode.full, WalCheckpointMode.restart, WalCheckpointMode.truncate] {
      let counts = db.wal_checkpoint(k) else { println("ERR checkpoint"); return }
      let (frames, copied) = counts
      assert frames == -1i32 && copied == -1i32
    }
    db.exec("INSERT INTO items VALUES (182, 'final_rb')") else { return }
    db.close()
    assert db.journal_mode() == "" && db.wal_checkpoint(WalCheckpointMode.passive).is_err()
    let mem = Db.open_memory() else { return }
    let mjm = mem.query("PRAGMA journal_mode=WAL", empty) else { return }
    assert mjm[0usize].text(0) == "memory" && mem.journal_mode() == "memory"
    mem.close()
    println("WRITE_OK")
  } else if mode == "wal_rw" {
    var db = Db.open(path) else { println("ERR openW"); return }
    let jm = db.query("PRAGMA journal_mode = WAL", empty) else { println("ERR jmW"); return }
    assert jm[0usize].text(0) == "wal" && db.journal_mode() == "wal"
    db.exec("PRAGMA wal_autocheckpoint = 0") else { return }
    db.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT)") else { println("ERR ctW"); return }
    db.exec("BEGIN") else { return }
    var i = 1
    while i <= 60 {
      db.exec("INSERT INTO items VALUES (" + String.from_int(i) + ", 'wal_" + String.from_int(i) + "_0123456789abcdefghijklmnopqrstuvwxyz')") else { return }
      i += 1
    }
    db.exec("COMMIT") else { return }
    /* Transaction ROLLBACK leaves WAL untouched. */
    db.exec("BEGIN") else { return }
    db.exec("INSERT INTO items VALUES (999, 'rolled_back')") else { return }
    db.exec("ROLLBACK") else { return }
    /* SAVEPOINT rollback and release in WAL mode. */
    db.exec("BEGIN") else { return }
    db.exec("INSERT INTO items VALUES (61, 'kept_before_sp')") else { return }
    db.exec("SAVEPOINT sp1") else { return }
    db.exec("INSERT INTO items VALUES (62, 'discarded_sp1')") else { return }
    db.exec("SAVEPOINT sp2") else { return }
    db.exec("INSERT INTO items VALUES (63, 'discarded_sp2')") else { return }
    db.exec("ROLLBACK TO sp1") else { return }
    db.exec("INSERT INTO items VALUES (64, 'after_sp1')") else { return }
    db.exec("RELEASE sp1") else { return }
    db.exec("COMMIT") else { return }
    let r = db.query("SELECT count(*), max(id) FROM items", empty) else { return }
    assert r[0usize].int(0) == 62 && r[0usize].int(1) == 64
    /* Backup from active WAL database must include uncheckpointed frames. */
    db.backup_to(path + ".bak") else { println("ERR bak"); return }
    /* All 4 checkpoint modes. */
    let ckp = db.query("PRAGMA wal_checkpoint(PASSIVE)", empty) else { println("ERR ckp"); return }
    assert ckp[0usize].int(0) == 0 && ckp[0usize].int(1) > 0 && ckp[0usize].int(2) == ckp[0usize].int(1)
    db.exec("INSERT INTO items VALUES (65, 'after_passive')") else { return }
    let ckf = db.query("PRAGMA wal_checkpoint(FULL)", empty) else { println("ERR ckf"); return }
    assert ckf[0usize].int(0) == 0 && ckf[0usize].int(1) > 0 && ckf[0usize].int(2) == ckf[0usize].int(1)
    db.exec("INSERT INTO items VALUES (66, 'after_full')") else { return }
    let ckr = db.query("PRAGMA wal_checkpoint(RESTART)", empty) else { println("ERR ckr"); return }
    assert ckr[0usize].int(0) == 0 && ckr[0usize].int(1) > 0 && ckr[0usize].int(2) == ckr[0usize].int(1)
    db.exec("INSERT INTO items VALUES (67, 'after_restart')") else { return }
    let ckt = db.query("PRAGMA wal_checkpoint(TRUNCATE)", empty) else { println("ERR ckt"); return }
    assert ckt[0usize].int(0) == 0 && ckt[0usize].int(1) == 0 && ckt[0usize].int(2) == 0
    let (lf, cf) = db.wal_checkpoint(WalCheckpointMode.truncate) else { return }
    assert lf == 0i32 && cf == 0i32
    /* Auto-checkpoint fires once wal_autocheckpoint frames accumulate. */
    db.exec("PRAGMA wal_autocheckpoint = 4") else { return }
    var j = 68
    while j <= 80 {
      db.exec("INSERT INTO items VALUES (" + String.from_int(j) + ", 'auto_" + String.from_int(j) + "')") else { return }
      j += 1
    }
    let ra = db.query("SELECT count(*), max(id) FROM items", empty) else { return }
    assert ra[0usize].int(0) == 78 && ra[0usize].int(1) == 80
    db.exec("VACUUM") else { println("ERR vac"); return }
    let rv = db.query("SELECT count(*), max(id) FROM items", empty) else { return }
    assert rv[0usize].int(0) == 78 && rv[0usize].int(1) == 80
    db.close()
    println("WAL_RW_OK")
  } else if mode == "wal_append" {
    var db = Db.open(path) else { println("ERR openWA"); return }
    assert db.journal_mode() == "wal"
    db.exec("PRAGMA wal_autocheckpoint = 0") else { return }
    db.exec("INSERT INTO items VALUES (10, 'from_sweat_1')") else { println("ERR insWA1"); return }
    db.exec("INSERT INTO items VALUES (11, 'from_sweat_2')") else { println("ERR insWA2"); return }
    db.exec("BEGIN") else { return }
    db.exec("INSERT INTO items VALUES (12, 'rb_sweat')") else { return }
    db.exec("ROLLBACK") else { return }
    let r = db.query("SELECT count(*), max(id) FROM items", empty) else { println("ERR selWA"); return }
    println("COUNT=" + String.from_int(r[0usize].int(0)) + " MAX=" + String.from_int(r[0usize].int(1)))
    db.close()
    println("WAL_APPEND_OK")
  } else if mode == "wal_multireg" {
    var db = Db.open(path) else { println("ERR openMR"); return }
    assert db.journal_mode() == "wal"
    db.exec("PRAGMA wal_autocheckpoint = 0") else { return }
    db.exec("CREATE TABLE big(id INTEGER PRIMARY KEY, body TEXT)") else { return }
    db.exec("BEGIN") else { return }
    var pad = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    var big_s = pad + pad + pad + pad + pad
    var big_row = big_s + big_s + big_s + big_s
    var i = 1
    while i <= 2200 {
      db.exec("INSERT INTO big VALUES (" + String.from_int(i) + ", '" + big_row + "')") else { println("ERR mr ins"); return }
      i += 1
    }
    db.exec("COMMIT") else { return }
    let ck = db.query("PRAGMA wal_checkpoint(PASSIVE)", empty) else { println("ERR mr ck"); return }
    assert ck[0usize].int(0) == 0 && ck[0usize].int(1) > 4062 && ck[0usize].int(2) == ck[0usize].int(1)
    println("MR_FRAMES=" + String.from_int(ck[0usize].int(1)))
    db.close()
    println("MR_OK")
  } else if mode == "wal_crash_init" {
    var db = Db.open(path) else { return }
    let _ = db.query("PRAGMA journal_mode = WAL", empty) else { return }
    db.exec("PRAGMA wal_autocheckpoint = 0") else { return }
    db.exec("CREATE TABLE c(id INTEGER PRIMARY KEY, val INTEGER, batch INTEGER, pad TEXT)") else { return }
    db.exec("BEGIN") else { return }
    var i = 1
    while i <= 200 {
      db.exec("INSERT INTO c VALUES (" + String.from_int(i) + ", " + String.from_int(i) + ", 0, 'base_0123456789abcdef0123456789abcdef')") else { return }
      i += 1
    }
    db.exec("COMMIT") else { return }
    db.close()
    println("INIT_OK")
  } else if mode == "wal_crash_race" {
    let batch = args()[3usize]
    var db = Db.open(path) else { return }
    db.exec("PRAGMA wal_autocheckpoint = 0") else { return }
    db.exec("BEGIN") else { return }
    var i = 1
    while i <= 200 {
      db.exec("UPDATE c SET val = " + String.from_int(i + 1000) + ", batch = " + batch + " WHERE id = " + String.from_int(i)) else { return }
      i += 1
    }
    var j = 1
    while j <= 400 {
      db.exec("INSERT INTO c(val, batch, pad) VALUES (" + String.from_int(j) + ", " + batch + ", 'extra_0123456789abcdef0123456789abcdef')") else { return }
      j += 1
    }
    db.exec("COMMIT") else { return }
    db.close()
  } else if mode == "verify" {
    var db = Db.open(path) else { println("ERR open2"); return }
    let jm = db.query("PRAGMA journal_mode", empty) else { return }
    assert jm[0usize].text(0) == "wal" && db.journal_mode() == "wal"
    println("JMAPI=" + db.journal_mode())
    let r = db.query("SELECT count(*), max(id) FROM items", empty) else { println("ERR sel2"); return }
    println("COUNT=" + String.from_int(r[0usize].int(0)) + " MAX=" + String.from_int(r[0usize].int(1)))
    db.close()
  } else if mode == "setmode" {
    var db = Db.open(path) else { println("ERR openM"); return }
    let target = args()[3usize]
    let sr = db.query("PRAGMA journal_mode = " + target, empty) else { println("ERR setM"); return }
    println("SETRET=" + sr[0usize].text(0))
    println("JMAPI=" + db.journal_mode())
    db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)") else { println("ERR ctM"); return }
    db.exec("INSERT INTO t VALUES (1, 'x'), (2, 'y')") else { println("ERR insM"); return }
    db.exec("BEGIN") else { println("ERR beginM"); return }
    db.exec("INSERT INTO t VALUES (3, 'z')") else { println("ERR insM3"); return }
    db.exec("ROLLBACK") else { println("ERR rbM"); return }
    let r = db.query("SELECT count(*) FROM t", empty) else { println("ERR selM"); return }
    println("COUNT=" + String.from_int(r[0usize].int(0)))
    db.close()
    println("MODE_OK")
  } else if mode == "read_only" {
    let db = Db.open_read_only(path) else { println("ERR open"); return }
    assert db.journal_mode() == "wal"
    for sql in ["INSERT INTO items VALUES (90, 'new')", "CREATE TABLE extra(id INTEGER)", "BEGIN IMMEDIATE", "BEGIN EXCLUSIVE", "PRAGMA user_version=7", "PRAGMA journal_mode=DELETE", "PRAGMA wal_checkpoint(TRUNCATE)", "PRAGMA wal_checkpoint(PASSIVE)"] {
      match db.exec(sql) {
        .ok(_) { println("UNEXPECTED " + sql); return }
        .err(e) { assert e.code == 10 }
      }
    }
    assert db.wal_checkpoint(WalCheckpointMode.truncate).is_err()
    assert db.journal_mode() == "wal"
    let r = db.query("SELECT count(*), max(id) FROM items", empty) else { println("ERR select"); return }
    assert r[0usize].int(0) == 3 && r[0usize].int(1) == 3
    db.close()
    println("RO_OK")
  } else if mode == "bad" {
    match Db.open(path) {
      .ok(db) { db.close(); println("UNEXPECTED open") }
      .err(e) { println("BAD=" + String.from_int(e.code)) }
    }
  } else if mode == "to_delete" {
    var db = Db.open(path) else { println("ERR open3"); return }
    db.set_busy_timeout(150)
    match db.query("PRAGMA journal_mode = DELETE", empty) {
      .ok(jm) {
        assert jm[0usize].text(0) == "delete"
        println("JMAPI=" + db.journal_mode())
        assert db.journal_mode() == "delete"
        db.close()
        println("DELETE_OK")
      }
      .err(e) {
        println("DEL_ERR=" + String.from_int(e.code))
        db.close()
      }
    }
  } else if mode == "wal_keep_open_ckpt" {
    var db = Db.open(path) else { return }
    db.set_busy_timeout(0)
    let ck = db.query("PRAGMA wal_checkpoint(PASSIVE)", empty) else { println("ERR ck"); return }
    println("CK=" + String.from_int(ck[0usize].int(0)) + "," + String.from_int(ck[0usize].int(1)) + "," + String.from_int(ck[0usize].int(2)))
    db.close()
  }
}

fn main() io {
  let argv = args()
  let before = heap_live_count()
  run_phase(argv[1usize], argv[2usize])
  let after = heap_live_count()
  assert after == before
}
'''
    bin_path, err = compile_sweat(sweat_bin, td, "wal_check", wal_prog)
    check(bin_path is not None, "3b: full WAL & cache_size worker compiles (0 PT_INTERP)", err)
    if not bin_path:
        return
    # 1. Rollback mode baseline + cache_size + (-1, -1) checkpoint outside WAL
    db_path = os.path.join(td, "rb_baseline.db")
    r1 = run_cmd([bin_path, "write", db_path])
    check(r1.returncode == 0 and "WRITE_OK" in r1.stdout,
          "3b: rollback write, cache_size, wal_autocheckpoint default 1000, (-1,-1) checkpoints & 0 leaks",
          r1.stdout + r1.stderr)
    check(not os.path.exists(db_path + "-wal") and not os.path.exists(db_path + "-journal"),
          "3b: no dangling -wal/-journal after rollback-mode writes", db_path)
    with closing(sqlite3.connect(db_path)) as c:
        jm = c.execute("PRAGMA journal_mode").fetchone()
        assert c.execute("PRAGMA wal_checkpoint").fetchone() == (0, -1, -1)
        cnt = c.execute("SELECT count(*), max(id) FROM items").fetchone()
        ic = c.execute("PRAGMA integrity_check").fetchall()
        check(jm == ("delete",) and cnt == (182, 182) and ic == [("ok",)],
              "3b: stock Python sqlite3 reads Sweat rollback DB cleanly (delete mode)", str((jm, cnt, ic)))

    # 2. Full WAL R/W created by Sweat: multi-tx, ROLLBACK, SAVEPOINT, backup_to, 4 checkpoints, autocheckpoint, VACUUM
    sw_wal = os.path.join(td, "sweat_wal.db")
    rw = run_cmd([bin_path, "wal_rw", sw_wal])
    check(rw.returncode == 0 and "WAL_RW_OK" in rw.stdout,
          "3b: Sweat PRAGMA journal_mode=WAL R/W, ROLLBACK, SAVEPOINT, backup, 4 checkpoints, autocheckpoint, VACUUM & 0 leaks",
          rw.stdout + rw.stderr)
    check(not os.path.exists(sw_wal + "-wal") and not os.path.exists(sw_wal + "-shm"),
          "3b: clean close of last WAL connection removes -wal/-shm sidecars")
    with closing(sqlite3.connect(sw_wal)) as c:
        hdr = Path(sw_wal).read_bytes()[18:20]
        jm = c.execute("PRAGMA journal_mode").fetchone()
        cnt = c.execute("SELECT count(*), max(id) FROM items").fetchone()
        ic = c.execute("PRAGMA integrity_check").fetchall()
        check(hdr == b"\x02\x02" and jm == ("wal",) and cnt == (78, 80) and ic == [("ok",)],
              "3b: stock sqlite3 verifies Sweat WAL DB header (2,2), rows & integrity_check=ok",
              str((hdr, jm, cnt, ic)))
    with closing(sqlite3.connect(sw_wal + ".bak")) as cb:
        bcnt = cb.execute("SELECT count(*), max(id) FROM items").fetchone()
        bic = cb.execute("PRAGMA integrity_check").fetchall()
        check(bcnt == (62, 64) and bic == [("ok",)],
              "3b: WAL backup_to includes committed uncheckpointed frames & integrity_check=ok",
              str((bcnt, bic)))

    # 3. Rollback mode switching (TRUNCATE/PERSIST/OFF/MEMORY/DELETE)
    for mode_name in ("TRUNCATE", "PERSIST", "OFF", "MEMORY", "DELETE"):
        mode_path = os.path.join(td, "mode_" + mode_name.lower() + ".db")
        rm = run_cmd([bin_path, "setmode", mode_path, mode_name])
        journal = Path(mode_path + "-journal")
        sidecar_ok = ((mode_name == "TRUNCATE" and journal.exists() and journal.stat().st_size == 0)
                      or (mode_name == "PERSIST" and journal.exists() and journal.stat().st_size > 0)
                      or (mode_name in ("OFF", "MEMORY", "DELETE") and not journal.exists()))
        with closing(sqlite3.connect(mode_path)) as c:
            rows = c.execute("SELECT * FROM t ORDER BY id").fetchall()
            ic = c.execute("PRAGMA integrity_check").fetchall()
        check(rm.returncode == 0 and "MODE_OK" in rm.stdout
              and ("SETRET=" + mode_name.lower()) in rm.stdout
              and ("JMAPI=" + mode_name.lower()) in rm.stdout and "COUNT=2" in rm.stdout
              and sidecar_ok and rows == [(1, "x"), (2, "y")] and ic == [("ok",)],
              f"3b: journal_mode={mode_name} reported truthfully with stock sidecar semantics + rollback",
              rm.stdout + rm.stderr + str((sidecar_ok, rows, ic)))

    # 4. Stock WAL fixture -> Sweat read, read-only guard, live concurrent snapshot isolation, Sweat append, checkpoint respect
    wal_path = os.path.join(td, "stock_wal.db")
    stock = sqlite3.connect(wal_path, isolation_level=None)
    check(stock.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",), "3b: stock fixture is WAL")
    stock.execute("PRAGMA wal_autocheckpoint = 0")
    stock.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT)")
    stock.execute("BEGIN")
    for i in (1, 2, 3):
        stock.execute("INSERT INTO items VALUES (?, ?)", (i, f"stock_wal_{i}"))
    stock.execute("COMMIT")
    files = [open(wal_path + suffix, "rb") for suffix in ("", "-wal", "-shm")]

    def snapshot():
        return [os.pread(f.fileno(), os.fstat(f.fileno()).st_size, 0) for f in files]

    before = snapshot()
    r2 = run_cmd([bin_path, "verify", wal_path])
    check(r2.returncode == 0 and "JMAPI=wal" in r2.stdout and "COUNT=3 MAX=3" in r2.stdout,
          "3b: Sweat reads live stock WAL DB with journal_mode()=wal", r2.stdout + r2.stderr)
    ro = run_cmd([bin_path, "read_only", wal_path], timeout=10)
    check(ro.returncode == 0 and ro.stdout == "RO_OK\n",
          "3b: read-only WAL connection reads cleanly and rejects writes/checkpoints", ro.stdout + ro.stderr)
    # Torn-WAL crash copy saved before further writes (without -shm).
    torn_db = os.path.join(td, "wal_torn.db")
    Path(torn_db).write_bytes(before[0])
    Path(torn_db + "-wal").write_bytes(before[1])
    with open(torn_db + "-wal", "ab") as wf:
        wf.write(b"\xde\xad\xbe\xef" * 600)

    # Stock holds an open read snapshot while Sweat commits new frames!
    stock.execute("BEGIN")
    snap_before = stock.execute("SELECT count(*), max(id) FROM items").fetchone()
    ra = run_cmd([bin_path, "wal_append", wal_path])
    snap_during = stock.execute("SELECT count(*), max(id) FROM items").fetchone()
    # While stock holds snapshot at 3, Sweat PASSIVE checkpoint must not backfill past it.
    rck = run_cmd([bin_path, "wal_keep_open_ckpt", wal_path])
    stock.execute("COMMIT")
    after_commit = stock.execute("SELECT count(*), max(id) FROM items").fetchone()
    ic_after = stock.execute("PRAGMA integrity_check").fetchall()
    check(ra.returncode == 0 and "WAL_APPEND_OK" in ra.stdout and "COUNT=5 MAX=11" in ra.stdout
          and snap_before == (3, 3) and snap_during == (3, 3)
          and after_commit == (5, 11) and ic_after == [("ok",)],
          "3b: stock WAL snapshot isolated while Sweat appends writes, then stock sees all rows + integrity_check=ok",
          ra.stdout + ra.stderr + str((snap_before, snap_during, after_commit, rck.stdout, ic_after)))
    check(rck.returncode == 0 and rck.stdout.startswith("CK=0,"),
          "3b: PASSIVE checkpoint respects active stock reader mark", rck.stdout + rck.stderr)
    stock.close()
    for f in files:
        f.close()

    # 5. Torn-WAL crash recovery: Sweat recovers committed frames, ignores torn tail, and appends cleanly
    r4 = run_cmd([bin_path, "verify", torn_db])
    check(r4.returncode == 0 and "COUNT=3 MAX=3" in r4.stdout,
          "3b: Sweat recovers stock WAL committed frames and ignores torn crash tail", r4.stdout + r4.stderr)
    r4w = run_cmd([bin_path, "wal_append", torn_db])
    with closing(sqlite3.connect(torn_db)) as c:
        tcnt = c.execute("SELECT count(*), max(id) FROM items").fetchone()
        tic = c.execute("PRAGMA integrity_check").fetchall()
    check(r4w.returncode == 0 and "WAL_APPEND_OK" in r4w.stdout and tcnt == (5, 11) and tic == [("ok",)],
          "3b: Sweat writes cleanly on recovered torn WAL and stock verifies integrity_check=ok",
          r4w.stdout + r4w.stderr + str((tcnt, tic)))

    # 6. WAL -> DELETE transition (both active WAL with sidecars and clean sidecar-free WAL)
    r3 = run_cmd([bin_path, "to_delete", wal_path])
    check(r3.returncode == 0 and "DELETE_OK" in r3.stdout and "JMAPI=delete" in r3.stdout
          and not os.path.exists(wal_path + "-wal") and not os.path.exists(wal_path + "-shm")
          and not os.path.exists(wal_path + "-journal"),
          "3b: DELETE converts WAL database cleanly (header 1,1, no sidecars)", r3.stdout + r3.stderr)
    with closing(sqlite3.connect(wal_path)) as c:
        hdr_del = Path(wal_path).read_bytes()[18:20]
        check(hdr_del == b"\x01\x01" and c.execute("PRAGMA journal_mode").fetchone() == ("delete",)
              and c.execute("SELECT count(*) FROM items").fetchone() == (5,)
              and c.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
              "3b: stock sqlite3 confirms DELETE conversion (1,1) and integrity_check=ok")
    active_del = os.path.join(td, "active_to_delete.db")
    active_del_copy = os.path.join(td, "active_to_delete_copy.db")
    with closing(sqlite3.connect(active_del)) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA wal_autocheckpoint=0")
        c.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT)")
        c.execute("INSERT INTO items VALUES (1, 'a'), (2, 'b')")
        c.commit()
        rd_open = c.execute("SELECT count(*) FROM items").fetchone()
        # Use a child process to copy db + -wal + -shm so we do not open/close
        # another fd in this process (which would drop SQLite's POSIX locks).
        subprocess.check_call([
            sys.executable, "-c",
            "import pathlib, sys; src, dst = sys.argv[1], sys.argv[2]; "
            "[pathlib.Path(dst + s).write_bytes(pathlib.Path(src + s).read_bytes()) for s in ('', '-wal', '-shm')]",
            active_del, active_del_copy,
        ])
        # While stock sqlite3 holds the DB open, WAL->DELETE must return SQLITE_BUSY (code 5).
        r3busy = run_cmd([bin_path, "to_delete", active_del])
        c_check = (rd_open, r3busy.returncode, r3busy.stdout)
    check(r3busy.returncode == 0 and "DEL_ERR=5" in r3busy.stdout,
          "3b: DELETE returns SQLITE_BUSY while another connection holds WAL DB open", str(c_check))
    r3a = run_cmd([bin_path, "to_delete", active_del_copy])
    check(r3a.returncode == 0 and "DELETE_OK" in r3a.stdout
          and not os.path.exists(active_del_copy + "-wal") and not os.path.exists(active_del_copy + "-shm"),
          "3b: DELETE checkpoints and converts uncheckpointed WAL DB with -wal/-shm sidecars cleanly",
          r3a.stdout + r3a.stderr)
    with closing(sqlite3.connect(active_del_copy)) as c:
        check(Path(active_del_copy).read_bytes()[18:20] == b"\x01\x01"
              and c.execute("PRAGMA journal_mode").fetchone() == ("delete",)
              and c.execute("SELECT count(*) FROM items").fetchone() == (2,)
              and c.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
              "3b: stock sqlite3 verifies active-sidecar WAL->DELETE conversion")

    # 7. Multi-region -shm (> 4062 frames) with 512-byte pages
    mr_db = os.path.join(td, "wal_multireg.db")
    with closing(sqlite3.connect(mr_db)) as c:
        c.execute("PRAGMA page_size=512")
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("CREATE TABLE seed(x)")
        c.commit()
    rmr = run_cmd([bin_path, "wal_multireg", mr_db])
    with closing(sqlite3.connect(mr_db)) as c:
        mcnt = c.execute("SELECT count(*), max(id) FROM big").fetchone()
        mic = c.execute("PRAGMA integrity_check").fetchall()
    check(rmr.returncode == 0 and "MR_OK" in rmr.stdout and mcnt == (2200, 2200) and mic == [("ok",)],
          "3b: multi-region -shm (>4062 frames) written/checkpointed by Sweat and verified by stock sqlite3",
          rmr.stdout + rmr.stderr + str((mcnt, mic)))

    # 8. Randomized SIGKILL crash recovery in WAL mode
    cr_db = os.path.join(td, "wal_crash.db")
    rci = run_cmd([bin_path, "wal_crash_init", cr_db])
    check(rci.returncode == 0 and "INIT_OK" in rci.stdout, "3b: WAL crash recovery fixture initialized", rci.stdout + rci.stderr)
    rng = random.Random(20261223)
    with closing(sqlite3.connect(cr_db)) as c:
        cur_state = c.execute("SELECT count(*), sum(val), max(batch) FROM c").fetchone()
    crash_ok = True
    crash_detail = ""
    pre_c = 0
    post_c = 0
    for trial in range(1, 7):
        p = subprocess.Popen([bin_path, "wal_crash_race", cr_db, str(trial)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(rng.uniform(0.0005, 0.04))
        if p.poll() is None:
            p.kill()
        p.wait(timeout=10)
        with closing(sqlite3.connect(cr_db)) as c:
            py_ic = c.execute("PRAGMA integrity_check").fetchall()
            py_st = c.execute("SELECT count(*), sum(val), max(batch) FROM c").fetchone()
        # Sweat must agree with stock sqlite3 and see no partial state
        sw_ok = run_cmd([bin_path, "bad", cr_db])
        if py_ic != [("ok",)] or sw_ok.stdout == "BAD=11\n":
            crash_ok = False
            crash_detail = f"trial {trial}: ic={py_ic} st={py_st} sw={sw_ok.stdout!r}"
            break
        if py_st == cur_state:
            pre_c += 1
        elif py_st[0] == cur_state[0] + 400 and py_st[2] == trial:
            post_c += 1
            cur_state = py_st
        else:
            crash_ok = False
            crash_detail = f"trial {trial}: partial state {py_st} vs {cur_state}"
            break
    check(crash_ok, f"3b: WAL SIGKILL crash recovery (6 trials: {pre_c} pre, {post_c} post, 0 partial)", crash_detail)

    # 9. Sidecar safety: symlinks, fifos, dirs, corrupt WAL header rejected
    bad = os.path.join(td, "bad_wal.db")
    Path(bad).write_bytes(before[0])
    for suffix in ("-wal", "-shm"):
        sidecar = Path(bad + suffix)
        for kind in ("symlink", "fifo", "directory"):
            if sidecar.exists() or sidecar.is_symlink():
                if sidecar.is_dir() and not sidecar.is_symlink():
                    sidecar.rmdir()
                else:
                    sidecar.unlink()
            if kind == "symlink":
                sidecar.symlink_to(torn_db)
            elif kind == "directory":
                sidecar.mkdir()
            else:
                os.mkfifo(sidecar)
            rejected = run_cmd([bin_path, "bad", bad], timeout=5)
            check(rejected.returncode == 0 and rejected.stdout == "BAD=10\n",
                  f"3b: {suffix} {kind} rejected before database reads", rejected.stdout + rejected.stderr)
            if kind == "directory":
                sidecar.rmdir()
            else:
                sidecar.unlink()
    for bogus in (b"bad", b"\0" * 32, before[1][:24] + b"\0" * 8):
        Path(bad + "-wal").write_bytes(bogus)
        rejected = run_cmd([bin_path, "bad", bad])
        check(rejected.returncode == 0 and rejected.stdout == "BAD=11\n",
              "3b: corrupt WAL header never falls back to stale pages", rejected.stdout + rejected.stderr)
    # AArch64 (QEMU when available): full WAL R/W + stock sqlite3 verification.
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu:
        a64_bin, a64_err = compile_sweat(sweat_bin, td, "wal_check_a64", wal_prog, ["--target", "aarch64"])
        check(a64_bin is not None, "3b: aarch64 WAL worker compiles", a64_err)
        if a64_bin:
            a64_db = os.path.join(td, "wal_a64.db")
            r64 = run_cmd([qemu, a64_bin, "wal_rw", a64_db])
            with closing(sqlite3.connect(a64_db)) as c:
                cnt64 = c.execute("SELECT count(*), max(id) FROM items").fetchone()
                ic64 = c.execute("PRAGMA integrity_check").fetchall()
            check(r64.returncode == 0 and "WAL_RW_OK" in r64.stdout and cnt64 == (78, 80) and ic64 == [("ok",)],
                  "3b: aarch64/QEMU full WAL R/W, checkpoints & integrity_check=ok",
                  r64.stdout + r64.stderr + str((cnt64, ic64)))


def main():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_compiler = os.path.join(repo_root, "build", "sweat-stage2")

    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=default_compiler)
    ap.add_argument("--section", type=int, default=0, help="Run only a specific section (1-8), or 0 for all")
    args = ap.parse_args()
    sweat_bin = os.path.abspath(args.compiler)
    if not os.path.exists(sweat_bin):
        print(f"Compiler not found: {sweat_bin}", file=sys.stderr)
        sys.exit(2)

    sections = [
        (1, test_section1_semantics),
        (2, test_read_only),
        (2, test_section2_interop),
        (2, test_feature_corpus),
        (3, test_section3_crash_safety),
        (3, test_wal_and_cache_size),
        (4, test_section4_concurrency),
        (5, test_section5_fuzz_and_parser),
        (6, test_section6_planner),
        (7, test_section7_perf),
        (8, test_section8_invariants),
    ]

    with tempfile.TemporaryDirectory(prefix="sweat_t2_sqlite_") as td:
        for num, fn in sections:
            if args.section == 0 or args.section == num:
                fn(sweat_bin, td)

    print(f"\n=== SUMMARY: {PASS} passed, {FAIL} failed ===")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
