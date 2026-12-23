"""ssqlite tests. Run from the repository root after building build/ssqlite."""
import csv
import io
import json
import sqlite3
import subprocess
import tempfile
from pathlib import Path

BIN = "build/ssqlite"


def run(args, data=b""):
    return subprocess.run([BIN, *args], input=data, capture_output=True, timeout=30)


def check(args, data, expected, rc=0):
    result = run(args, data)
    assert result.returncode == rc, (args, result.returncode, result.stderr)
    assert result.stdout == expected, (args, result.stdout, expected)
    if rc == 0:
        assert not result.stderr, (args, result.stderr)


def reject(args, data, rc, needle):
    result = run(args, data)
    assert result.returncode == rc, (args, result.returncode, result.stdout, result.stderr)
    assert needle in result.stderr, (args, result.stderr)


SETUP = ("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, val REAL, data BLOB); "
         "INSERT INTO t VALUES(1,'alice',1.5,X'00FF41'),(2,'bob',2.0,NULL),(3,NULL,2.25,NULL); ")


def tests(tmp):
    for flag in ("--help", "--version"):
        assert b"ssqlite" in subprocess.check_output([BIN, flag])
    assert subprocess.check_output([BIN, "--version"]).strip() == b"ssqlite 0.1.0"

    # Default TSV output on :memory:, including NULLs, reals and blobs.
    check([":memory:", "-c", SETUP + "SELECT id,name,val,data FROM t ORDER BY id;"], b"",
          b"1\talice\t1.5\tX'00FF41'\n2\tbob\t2.0\t\n3\t\t2.25\t\n")
    # Positional SQL and bare stdin (default :memory:).
    check([":memory:", "SELECT 41+1 AS x;"], b"", b"42\n")
    check([], b"SELECT 1+1 AS two;\n", b"2\n")
    # Repeatable -c units execute in order.
    check([":memory:", "-c", "CREATE TABLE t(a); INSERT INTO t VALUES('one');",
           "-c", "INSERT INTO t VALUES('two'); SELECT a FROM t;"], b"", b"one\ntwo\n")

    # CSV (RFC 4180, CRLF) with and without headers.
    check([":memory:", "--csv", "--header", "-c",
           "CREATE TABLE t(id INTEGER, name TEXT); INSERT INTO t VALUES(1,'a,b'),(2,'say \"hi\"');"
           " SELECT * FROM t ORDER BY id;"], b"",
          b'id,name\r\n1,"a,b"\r\n2,"say ""hi"""\r\n')
    check([":memory:", "--csv", "-c", "SELECT 1 AS a, 'x,y' AS b;"], b"", b'1,"x,y"\r\n')
    # TSV header flag.
    check([":memory:", "--header", "-c", "SELECT 1 AS a, 2 AS b;"], b"", b"a\tb\n1\t2\n")
    check([":memory:", "-c", "SELECT 1 AS a, 2 AS b;"], b"", b"1\t2\n")

    # JSON and NDJSON output.
    check([":memory:", "--json", "-c",
           "CREATE TABLE t(id INTEGER, name TEXT, val REAL);"
           " INSERT INTO t VALUES(1,'alice',1.5),(2,NULL,2.0); SELECT * FROM t ORDER BY id;"], b"",
          b'[{"id":1,"name":"alice","val":1.5},{"id":2,"name":null,"val":2.0}]\n')
    check([":memory:", "--ndjson", "-c",
           "CREATE TABLE t(id INTEGER, name TEXT); INSERT INTO t VALUES(1,'alice'),(2,'bob');"
           " SELECT * FROM t ORDER BY id;"], b"",
          b'{"id":1,"name":"alice"}\n{"id":2,"name":"bob"}\n')
    check([":memory:", "--json", "-c", "CREATE TABLE t(a); SELECT a FROM t;"], b"", b"[]\n")
    check([":memory:", "--ndjson", "-c", "CREATE TABLE t(a); SELECT a FROM t;"], b"", b"")
    check([":memory:", "--csv", "--header", "-c", "CREATE TABLE t(a); SELECT a FROM t;"], b"", b"a\r\n")

    # Table output (headers on by default for --table).
    check([":memory:", "--table", "-c",
           "CREATE TABLE t(id INTEGER, name TEXT); INSERT INTO t VALUES(1,'alice'),(22,'bo');"
           " SELECT * FROM t ORDER BY id;"], b"",
          b"| id | name  |\n| -- | ----- |\n| 1  | alice |\n| 22 | bo    |\n")
    check([":memory:", "--table", "--no-header", "-c",
           "CREATE TABLE t(id INTEGER, name TEXT); INSERT INTO t VALUES(1,'alice'); SELECT * FROM t;"],
          b"", b"| 1  | alice |\n")
    check([":memory:", "--table", "-c", "CREATE TABLE t(id INTEGER, name TEXT); SELECT * FROM t;"],
          b"", b"| id | name |\n| -- | ---- |\n")

    # UPDATE / DELETE / transactions.
    check([":memory:", "-c",
           "CREATE TABLE t(a INTEGER); INSERT INTO t VALUES(1),(2),(3);"
           " UPDATE t SET a=a+10 WHERE a=2; DELETE FROM t WHERE a=3; SELECT a FROM t ORDER BY a;"],
          b"", b"1\n12\n")
    check([":memory:", "-c",
           "CREATE TABLE t(a); BEGIN; INSERT INTO t VALUES(1); ROLLBACK; SELECT count(*) FROM t;"
           " BEGIN; INSERT INTO t VALUES(2); COMMIT; SELECT a FROM t;"], b"", b"0\n2\n")

    # -f script files (separate and = forms).
    script = tmp / "script.sql"
    script.write_text("CREATE TABLE t(a);\nINSERT INTO t VALUES('fromfile');\nSELECT a FROM t;\n")
    check([":memory:", "-f", str(script)], b"", b"fromfile\n")
    setup_only = tmp / "setup.sql"
    setup_only.write_text("CREATE TABLE t(a);\nINSERT INTO t VALUES('fromfile');\n")
    check([":memory:", f"--file={setup_only}", "-c", "SELECT a FROM t;"], b"", b"fromfile\n")
    reject([":memory:", "-f", str(tmp / "missing.sql")], b"", 1, b"cannot read")

    # stdin scripts: dot-commands, comments, semicolons/quotes inside strings.
    dot_script = (
        "CREATE TABLE t(a TEXT);\n"
        "INSERT INTO t VALUES('x;y'),('it''s'),('a--b');\n"
        "-- comment ; with semicolon\n"
        "/* block ; comment */ INSERT INTO t VALUES('z');\n"
        ".tables\n"
        ".schema t\n"
        ".mode csv\n"
        ".headers on\n"
        "SELECT a FROM t;\n"
        ".quit\n"
        "SELECT 999;\n"
    )
    check([":memory:"], dot_script.encode(),
          b"t\nCREATE TABLE t(a TEXT)\na\r\nx;y\r\nit's\r\na--b\r\nz\r\n")
    check([":memory:"], b"SELECT 1;\n.exit\nSELECT 2;\n", b"1\n")
    check([":memory:"], b".schema nope\nSELECT 1;\n", b"1\n")
    check([":memory:"], b".tables\n", b"")
    check([":memory:"], b"/* ' ; */ SELECT 5;\n-- ' ;\nSELECT 6;\n", b"5\n6\n")
    check([":memory:", "-c", 'CREATE TABLE "weird;name"(a); INSERT INTO "weird;name" VALUES(7);'
                             ' SELECT a FROM "weird;name";'], b"", b"7\n")
    check([":memory:"], b"CREATE TABLE t(a);\nINSERT INTO t VALUES(1);\n.mode table\nSELECT a FROM t;\n",
          b"| a |\n| - |\n| 1 |\n")
    check([":memory:"], b"CREATE TABLE t(a);\nINSERT INTO t VALUES(1);\n"
                         b".mode csv\n.headers on\nSELECT a FROM t;\n.headers off\nSELECT a FROM t;\n",
          b"a\r\n1\r\n1\r\n")
    reject([":memory:"], b".bogus\n", 1, b"unknown dot-command")

    # Persistent .db file across invocations.
    db = tmp / "persist.db"
    check([str(db)], b"CREATE TABLE t(a TEXT, b INTEGER); INSERT INTO t VALUES('one',1);", b"")
    check([str(db), "SELECT a,b FROM t;"], b"", b"one\t1\n")

    # Errors: SQL syntax/constraint carry the statement index; exit 1.
    reject([":memory:", "-c", "CREATE TABLE t(a); INSERT INTO t VALUES(1); SELEC 2;"],
           b"", 1, b"statement 3")
    reject([":memory:", "-c",
            "CREATE TABLE t(id INTEGER PRIMARY KEY); INSERT INTO t VALUES(1); INSERT INTO t VALUES(1);"],
           b"", 1, b"constraint")

    # Usage errors: exit 2.
    reject(["--bogus"], b"", 2, b"unknown option")
    reject([":memory:", "-c"], b"", 2, b"expected SQL")
    reject([":memory:", "SELECT 1", "extra"], b"", 2, b"expected at most")
    reject(["--readonly", ":memory:", "-c", "SELECT 1;"], b"", 2, b"readonly")

    interop(tmp, db)


def interop(tmp, persist_db):
    # Python sqlite3 reads a database created by ssqlite.
    con = sqlite3.connect(persist_db)
    assert con.execute("SELECT a,b FROM t").fetchall() == [("one", 1)]
    con.close()

    # ssqlite reads a database created by Python sqlite3.
    pydb = tmp / "py.db"
    con = sqlite3.connect(pydb)
    con.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, label TEXT, price REAL, data BLOB)")
    con.executemany("INSERT INTO items VALUES(?,?,?,?)",
                    [(1, "widget", 1.5, b"\x00\xffA"), (2, "gadget, pro", 2.0, None),
                     (3, None, 2.25, b"hi")])
    con.commit()
    con.close()
    result = run(["--json", str(pydb), "SELECT id,label,price,data FROM items ORDER BY id"])
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [
        {"id": 1, "label": "widget", "price": 1.5, "data": "X'00FF41'"},
        {"id": 2, "label": "gadget, pro", "price": 2.0, "data": None},
        {"id": 3, "label": None, "price": 2.25, "data": "X'6869'"},
    ]
    result = run(["--csv", "--header", str(pydb), "SELECT label FROM items ORDER BY id"])
    assert result.returncode == 0, result.stderr
    rows = list(csv.reader(io.StringIO(result.stdout.decode())))
    assert rows == [["label"], ["widget"], ["gadget, pro"], [""]], rows

    # Read-only mode: reads succeed, writes fail with exit 1.
    check(["--readonly", str(pydb), "-c", "SELECT count(*) FROM items;"], b"", b"3\n")
    reject(["--readonly", str(pydb), "-c", "INSERT INTO items VALUES(9,'x',1,NULL);"],
           b"", 1, b"readonly")

    # Unicode round-trip through ssqlite into Python sqlite3.
    ssdb = tmp / "ss.db"
    check([str(ssdb), "-c", "CREATE TABLE t(a TEXT, b INTEGER); INSERT INTO t VALUES('héllo',42);"],
          b"", b"")
    con = sqlite3.connect(ssdb)
    assert con.execute("SELECT a,b FROM t").fetchall() == [("héllo", 42)]
    con.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        tests(Path(directory))
        print("ssqlite tests passed")
