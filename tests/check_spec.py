#!/usr/bin/env python3
"""Verify Sweat SPEC.md examples against docs/grammar.lark and docs/diagnostics.md."""

import re
import sys
from pathlib import Path
from lark import Lark, Token
from lark.lexer import Lexer

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "SPEC.md"
GRAMMAR_PATH = ROOT / "docs/grammar.lark"
DIAG_PATH = ROOT / "docs/diagnostics.md"

KEYWORDS = {
    "module": "MODULE", "use": "USE", "as": "AS", "pub": "PUB", "pkg": "PKG",
    "fn": "FN", "struct": "STRUCT", "enum": "ENUM", "trait": "TRAIT",
    "impl": "IMPL", "type": "TYPE", "const": "CONST", "extern": "EXTERN",
    "export": "EXPORT", "test": "TEST", "unsafe": "UNSAFE",
    "resource": "RESOURCE", "if": "IF", "else": "ELSE", "match": "MATCH",
    "while": "WHILE", "for": "FOR", "loop": "LOOP", "in": "IN",
    "break": "BREAK", "continue": "CONTINUE", "return": "RETURN",
    "fail": "FAIL", "let": "LET", "var": "VAR", "inout": "INOUT",
    "ref": "REF", "spawn": "SPAWN", "scope": "SCOPE", "with": "WITH",
    "select": "SELECT", "default": "DEFAULT", "requires": "REQUIRES",
    "ensures": "ENSURES", "example": "EXAMPLE", "assert": "ASSERT",
    "async": "ASYNC", "io": "IO", "fails": "FAILS", "effect": "EFFECT",
    "dyn": "DYN", "where": "WHERE", "true": "TRUE", "false": "FALSE",
    "pass": "PASS", "self": "SELF", "Self": "CAPSELF",
}

MULTI_OPS = [
    ("..=", "DOTDOTEQ"), ("..", "DOTDOT"), ("->", "ARROW"), ("==", "EQEQ"),
    ("!=", "BANGEQ"), ("<=", "LE"), (">=", "GE"), ("&&", "ANDAND"),
    ("||", "OROR"), ("<<", "LSHIFT"), (">>", "RSHIFT"), ("+=", "PLUSEQ"),
    ("-=", "MINUSEQ"), ("*=", "STAREQ"), ("/=", "SLASHEQ"), ("%=", "PERCENTEQ"),
]

SINGLE_OPS = {
    ";": "TYPESEMI", "=": "EQ", "<": "LT", ">": "GT", "!": "BANG",
    "&": "AMP", "|": "PIPE", "^": "CARET", "+": "PLUS", "-": "MINUS",
    "*": "STAR", "/": "SLASH", "%": "PERCENT", ".": "DOT", "?": "QMARK",
    ":": "COLON", ",": "COMMA", "(": "LPAR", ")": "RPAR", "{": "LBRACE",
    "}": "RBRACE", "[": "LSQB", "]": "RSQB", "@": "AT",
}

INT_SUFFIXES = ("i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "usize", "isize")
FLOAT_SUFFIXES = ("f32", "f64")


REFLECTION_TOKENS = {
    "embed_str": "EMBED_STR", "embed_bytes": "EMBED_BYTES",
    **{key: "REFL_" + key.upper() for key in ("variants", "methods", "params", "attributes", "dump")},
    "field": "FIELD_READ", "field_type": "FIELD_TYPE", "field_offset": "FIELD_OFFSET",
    "type_of": "TYPE_OF", "compile_error": "COMPILE_ERROR", "field_names": "FIELD_NAMES",
    **dict.fromkeys(("size_of", "align_of", "type_name", "field_count", "layout_hash"), "REFLECT"),
}

GRAMMAR_CASES = [
    ("enum reflection", 'fn f() {\n  comptime for v in @variants(Color) {\n    print(v)\n  }\n}\n', True),
    ("method selectors", 'fn f() {\n  let items = @params(Service, "get")\n  let tags = @attributes(Service)\n}\n', True),
    ("named update", 'fn f(p: Point) io {\n  let copy = Point(..p, x: @dump(5))\n}\n', True),
    ("asset paths", 'fn f() {\n  let b = @embed_bytes("hello", "gzip")\n  let s = @embed_str("hello")\n}\n', True),
    ("dynamic path", 'fn f() {\n  let b = @embed_bytes(path)\n}\n', False),
    ("missing method", 'fn f() {\n  let p = @params(Service)\n}\n', False),
    ("static field iteration", 'fn f(x: Point) {\n  comptime for key in @field_names(Point) {\n'
     '    let value: @field_type(Point, key) = @field(x, key)\n  }\n}\n', True),
    ("type function", "pub comptime fn Wide(A: type, B: type) -> type { if A == B { A } else { List[B] } }\n", True),
    ("incomplete type function", "comptime fn Missing(T: type) -> type { if true { T } }\n", False),
    ("static branch", 'fn f(x: Int) -> @type_of(x) {\n  comptime if @field_offset(Point, "x") == 0 {\n'
     '    x\n  } else {\n    @compile_error("layout")\n  }\n}\n', True),
    ("missing selector", 'fn f() {\n  let x = @field_offset(Point)\n}\n', False),
    ("doc on module", "/// Module doc.\nmodule m\n", True),
    ("doc on item", "/// Item doc.\nfn f() -> Unit {}\n", True),
    ("orphan doc", "/// orphan\n", False),
    ("doc on variant", "enum E {\n  /// First.\n  a\n  /// Second.\n  b(x: Int)\n}\n", True),
    ("extern member doc and vis",
     'extern "C" {\n  /// Write.\n  pub fn write(fd: I32) -> ISize\n'
     '  /// Pair.\n  pub(pkg) struct P {\n    a: Int\n  }\n}\n', True),
    ("ensures field named result",
     "fn f(s: S) -> Int {\n  ensures s.result == 0 && s.old == result\n  0\n}\n", True),
    ("io as variant", "enum E {\n  io\n}\n", False),
    ("Self as fn name", "fn Self() -> Unit {}\n", False),
    ("Self as let binding", "fn f() -> Unit {\n  let Self = 1\n}\n", False),
    ("io as param", "fn f(io: Int) -> Unit {}\n", False),
    ("io as field", "struct S {\n  io: Int\n}\n", False),
    ("io as path and effect", "use std.io\n\nfn f() io -> Unit {\n  io.println(Self.x)\n}\n", True),
    ("tuple index", "fn f() -> Unit {\n  let x = t.0\n}\n", False),
    ("typed param with where", "pub param MAX_BUF: U32 = 4096u32 where MAX_BUF > 0u32 && MAX_BUF <= 65536u32\n", True),
    ("param as identifier", "fn f(param: Int) -> Int {\n  let x = param\n  x\n}\n", True),
]


def lex_sweat(src: str):
    """Normative Sweat lexer implementing SPEC.md sections 5 and 6."""
    src = src.replace("\r\n", "\n").replace("\r", "\n")
    tokens = []
    i = 0
    n = len(src)
    line = 1
    col = 1

    paren_depth = 0
    brace_stack = [0]
    line_has_non_doc = False
    last_tok_type = None
    in_ensures = False

    def emit(ttype, val, l=line, c=col):
        nonlocal line_has_non_doc, last_tok_type, in_ensures
        if (ttype == "LPAR" and len(tokens) >= 2 and tokens[-2].type == "RPAR"
                and tokens[-1].type == "IDENT" and tokens[-1].value == "drops"):
            tokens[-1] = Token.new_borrow_pos("DROPS", "drops", tokens[-1])
        tokens.append(Token(ttype, val, line=l, column=c))
        if ttype != "DOC":
            line_has_non_doc = True
        last_tok_type = ttype
        if ttype == "ENSURES":
            in_ensures = True
        elif ttype == "SEMI":
            in_ensures = False

    def maybe_emit_semi(l, c):
        if (
            line_has_non_doc
            and paren_depth == brace_stack[-1]
            and last_tok_type not in ("LBRACE", "RBRACE", "SEMI")
        ):
            emit("SEMI", "SEMI", l, c)

    while i < n:
        ch = src[i]
        if ch == " ":
            i += 1
            col += 1
            continue
        if ch in "\t\v\f":
            raise SyntaxError(f"E0001 at {line}:{col}: forbidden whitespace")
        if ch == "\n":
            maybe_emit_semi(line, col)
            line_has_non_doc = False
            i += 1
            line += 1
            col = 1
            continue
        if src.startswith("///", i):
            start_col = col
            j = src.find("\n", i)
            if j == -1:
                j = n
            emit("DOC", src[i:j], line, start_col)
            col += j - i
            i = j
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            if j == -1:
                j = n
            col += j - i
            i = j
            continue
        if src.startswith("/*", i):
            depth = 1
            i += 2
            col += 2
            while i < n and depth > 0:
                if src.startswith("/*", i):
                    depth += 1
                    i += 2
                    col += 2
                elif src.startswith("*/", i):
                    depth -= 1
                    i += 2
                    col += 2
                elif src[i] == "\n":
                    i += 1
                    line += 1
                    col = 1
                else:
                    i += 1
                    col += 1
            if depth != 0:
                raise SyntaxError("E0007 unclosed block comment")
            continue
        if ch == "b" and i + 1 < n and src[i + 1] in ('"', "#"):
            start_line, start_col, start_i = line, col, i
            i += 1
            col += 1
            hashes = 0
            while i < n and src[i] == "#":
                hashes += 1
                i += 1
                col += 1
            if i >= n or src[i] != '"':
                raise SyntaxError("E0005 invalid byte string")
            i += 1
            col += 1
            while i < n:
                if src[i] == '"' and (hashes == 0 or src[i + 1 : i + 1 + hashes] == "#" * hashes):
                    i += 1 + hashes
                    col += 1 + hashes
                    break
                if hashes == 0 and src[i] == "\\":
                    i += 2
                    col += 2
                    continue
                if src[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            emit("BYTES", src[start_i:i], start_line, start_col)
            continue
        if ch == "#":
            start_line, start_col, start_i = line, col, i
            hashes = 0
            while i < n and src[i] == "#":
                hashes += 1
                i += 1
                col += 1
            if i >= n or src[i] != '"':
                raise SyntaxError(f"E0005 reserved # at {start_line}:{start_col}")
            i += 1
            col += 1
            while i < n:
                if src[i] == '"' and src[i + 1 : i + 1 + hashes] == "#" * hashes:
                    i += 1 + hashes
                    col += 1 + hashes
                    break
                if src[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            emit("STRING", src[start_i:i], start_line, start_col)
            continue
        if ch == '"':
            start_line, start_col, start_i = line, col, i
            i += 1
            col += 1
            while i < n and src[i] != '"':
                if src[i] == "\\":
                    i += 2
                    col += 2
                    continue
                if src[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            if i >= n:
                raise SyntaxError("E0007 unclosed string")
            i += 1
            col += 1
            emit("STRING", src[start_i:i], start_line, start_col)
            continue
        if ch == "'":
            start_line, start_col, start_i = line, col, i
            i += 1
            col += 1
            if i < n and src[i] == "\\":
                i += 2
                col += 2
                if src[i - 1] == "u" and i < n and src[i] == "{":
                    while i < n and src[i] != "}":
                        i += 1
                        col += 1
                    i += 1
                    col += 1
            elif i < n:
                i += 1
                col += 1
            if i >= n or src[i] != "'":
                raise SyntaxError(f"E0007 unclosed char at {start_line}:{start_col}")
            i += 1
            col += 1
            emit("CHAR", src[start_i:i], start_line, start_col)
            continue
        if ch.isdigit():
            start_line, start_col, start_i = line, col, i
            is_float = False
            if src.startswith(("0x", "0X"), i):
                i += 2
                while i < n and src[i] in "0123456789abcdefABCDEF_":
                    i += 1
            elif src.startswith(("0b", "0B"), i):
                i += 2
                while i < n and src[i] in "01_":
                    i += 1
            else:
                while i < n and (src[i].isdigit() or src[i] == "_"):
                    i += 1
                if i + 1 < n and src[i] == "." and src[i + 1].isdigit():
                    is_float = True
                    i += 1
                    while i < n and (src[i].isdigit() or src[i] == "_"):
                        i += 1
                    if i < n and src[i] in "eE":
                        i += 1
                        if i < n and src[i] in "+-":
                            i += 1
                        while i < n and (src[i].isdigit() or src[i] == "_"):
                            i += 1
            if i < n and (src[i].isalpha() or src[i] == "_"):
                suf_start = i
                while i < n and (src[i].isalnum() or src[i] == "_"):
                    i += 1
                suf = src[suf_start:i]
                if suf in FLOAT_SUFFIXES:
                    is_float = True
                elif suf not in INT_SUFFIXES:
                    raise SyntaxError(f"Bad numeric suffix {suf}")
            col += i - start_i
            emit("FLOAT" if is_float else "INT", src[start_i:i], start_line, start_col)
            continue
        if ch.isalpha() or ch == "_":
            start_line, start_col, start_i = line, col, i
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
            word = src[start_i:i]
            col += i - start_i
            # After `.`, `result` and `old` name a field or method, not the contextual keyword.
            ens_kw = in_ensures and last_tok_type != "DOT"
            if last_tok_type == "AT" and word in REFLECTION_TOKENS:
                emit(REFLECTION_TOKENS[word], word, start_line, start_col)
            elif word == "comptime" and re.match(r"\s*(?:if\b|for\b|fn\b|\{)", src[i:]):
                emit("COMPTIME", word, start_line, start_col)
            elif word == "param" and len(brace_stack) == 1 and last_tok_type in (None, "SEMI", "PUB", "RPAR") and re.match(r"\s*[A-Za-z_][A-Za-z0-9_]*\s*:", src[i:]):
                emit("PARAM", word, start_line, start_col)
            elif ens_kw and word == "result":
                emit("RESULT", word, start_line, start_col)
            elif ens_kw and word == "old":
                emit("OLD", word, start_line, start_col)
            elif word in KEYWORDS:
                emit(KEYWORDS[word], word, start_line, start_col)
            else:
                emit("IDENT", word, start_line, start_col)
            continue
        matched = False
        for op, ttype in MULTI_OPS:
            if src.startswith(op, i):
                emit(ttype, op, line, col)
                i += len(op)
                col += len(op)
                matched = True
                break
        if matched:
            continue
        if ch in SINGLE_OPS:
            ttype = SINGLE_OPS[ch]
            if ch in ("(", "["):
                paren_depth += 1
                emit(ttype, ch, line, col)
            elif ch in (")", "]"):
                paren_depth -= 1
                if paren_depth < 0:
                    raise SyntaxError(f"E0204 negative paren depth at {line}:{col}")
                emit(ttype, ch, line, col)
            elif ch == "{":
                brace_stack.append(paren_depth)
                emit(ttype, ch, line, col)
            elif ch == "}":
                maybe_emit_semi(line, col)
                if len(brace_stack) <= 1:
                    raise SyntaxError(f"E0204 unmatched }} at {line}:{col}")
                brace_stack.pop()
                emit(ttype, ch, line, col)
            else:
                emit(ttype, ch, line, col)
            i += 1
            col += 1
            continue
        raise SyntaxError(f"Unexpected char {ch!r} at {line}:{col}")

    maybe_emit_semi(line, col)
    return tokens


class SweatLexer(Lexer):
    def __init__(self, lexer_conf):
        pass

    def lex(self, data):
        return iter(lex_sweat(data))


def main():
    grammar_text = GRAMMAR_PATH.read_text(encoding="utf-8")
    spec_text = SPEC_PATH.read_text(encoding="utf-8")

    # Verify docs/grammar.lark matches copy in SPEC.md
    m_gram = re.search(r"```lark\n(.*?)\n```", spec_text, re.DOTALL)
    assert m_gram, "Missing lark block in SPEC.md"
    if m_gram.group(1) + "\n" != grammar_text:
        print("FAIL: docs/grammar.lark does not match SPEC.md section 8", file=sys.stderr)
        return 1

    parser = Lark(
        grammar_text,
        parser="earley",
        lexer=SweatLexer,
        ambiguity="explicit",
        start=["file", "snippet"],
    )

    # Parse every ```sweat block in SPEC.md
    pos = 0
    total = 0
    failed = 0
    while True:
        m = re.search(r"```sweat\n(.*?)\n```", spec_text[pos:], re.DOTALL)
        if not m:
            break
        total += 1
        start_line = spec_text[: pos + m.start()].count("\n") + 1
        code = m.group(1)
        try:
            tree = parser.parse(code, start="file")
            ambigs = list(tree.find_data("_ambig"))
            if ambigs:
                print(f"AMBIG block #{total} (line {start_line}): {len(ambigs)} ambiguities")
                failed += 1
        except Exception as e:
            print(f"FAIL block #{total} (line {start_line}): {e}")
            failed += 1
        pos += m.end()

    print(f"Verified {total} SPEC.md sweat blocks: {total - failed} passed, {failed} failed.")

    # Grammar regression cases for docs/AUDIT.md findings 1.2-1.5.
    gfailed = 0
    for name, code, want_ok in GRAMMAR_CASES:
        try:
            tree = parser.parse(code, start="file")
            ok = True
            if list(tree.find_data("_ambig")):
                print(f"AMBIG grammar case {name!r}")
                gfailed += 1
                continue
        except Exception:
            ok = False
        if ok != want_ok:
            print(f"FAIL grammar case {name!r}: expected {'accept' if want_ok else 'reject'}")
            gfailed += 1
    print(f"Verified {len(GRAMMAR_CASES)} grammar cases: {len(GRAMMAR_CASES) - gfailed} passed, {gfailed} failed.")
    return 1 if failed or gfailed else 0


if __name__ == "__main__":
    sys.exit(main())
