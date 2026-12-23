#include "tree_sitter/parser.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

enum TokenType {
  EOL,
  NL,
  WS,
  SHORT_GUARD,
  BLOCK_COMMENT,
  POSTFIX_OPERATOR,
  HEADER_LINE,
  BARE_START,
  LOOP_BARE_START,
  BARE_END,
  BARE_MACRO_PLACEHOLDER,
  INVALID_ELSE,
  MACRO_EOL,
  MULTILINE_STRING,
  LITERAL_NL,
  MULTILINE_RAW_STRING,
  MULTILINE_BYTE_STRING,
  STMT_END,
  COMPTIME_KW,
  COMPTIME_FN_KW,
  HANDLE_KW,
  MACRO_KW,
  PARAM_KW,
  ERROR_KW,
  MUT_KW,
  MULTISHOT_KW,
  MACRO_BARE_END,
  COMPTIME_BLOCK_KW,
  ZERO_NAME,
  TEMPLATE_ZERO_NAME,
};

typedef struct {
  bool in_short;
  bool line_dirty;
  bool comment_only;
} Scanner;

void *tree_sitter_sweat_external_scanner_create(void) { return calloc(1, sizeof(Scanner)); }
void tree_sitter_sweat_external_scanner_destroy(void *payload) { free(payload); }

unsigned tree_sitter_sweat_external_scanner_serialize(void *payload, char *buffer) {
  if (buffer != NULL) {
    unsigned char state = 0;
    if (payload != NULL) {
      Scanner *scanner = (Scanner *)payload;
      if (scanner->in_short) state |= 1;
      if (scanner->line_dirty) state |= 2;
      if (scanner->comment_only) state |= 4;
    }
    buffer[0] = (char)state;
  }
  return 1;
}

void tree_sitter_sweat_external_scanner_deserialize(void *payload, const char *buffer, unsigned length) {
  if (payload != NULL) {
    Scanner *scanner = (Scanner *)payload;
    unsigned char state = (length > 0 && buffer != NULL) ? (unsigned char)buffer[0] : 0;
    scanner->in_short = (state & 1) != 0;
    scanner->line_dirty = (state & 2) != 0;
    scanner->comment_only = (state & 4) != 0;
  }
}

static bool is_newline(int32_t c) { return c == '\n' || c == '\r'; }
static bool is_hspace(int32_t c) { return c == ' ' || c == '\t' || c == '\f' || c == '\v'; }
static bool is_ident_start(int32_t c) {
  return c == '_' || c == '$' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
static bool is_ident_cont(int32_t c) {
  return is_ident_start(c) || (c >= '0' && c <= '9');
}
static bool is_word_start(int32_t c) {
  return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool emit(TSLexer *lexer, unsigned symbol) {
  lexer->mark_end(lexer);
  lexer->result_symbol = symbol;
  return true;
}

static void consume_newline(TSLexer *lexer) {
  if (lexer->lookahead == '\r') {
    lexer->advance(lexer, false);
    if (lexer->lookahead == '\n') {
      lexer->advance(lexer, false);
    }
  } else if (lexer->lookahead == '\n') {
    lexer->advance(lexer, false);
  }
}

// Consume a line comment body after `//` up to the next line break.
static void skip_line_comment_rest(TSLexer *lexer) {
  while (!lexer->eof(lexer) && !is_newline(lexer->lookahead)) {
    lexer->advance(lexer, false);
  }
}

// Consume a (possibly nested) block comment after `/*`.  Reports whether a
// physical line break was seen and whether the comment was closed.
static bool skip_block_comment_rest(TSLexer *lexer, bool *has_newline) {
  bool newline = false;
  size_t depth = 1;
  int prev = 0;
  while (!lexer->eof(lexer) && depth > 0) {
    int32_t c = lexer->lookahead;
    if (is_newline(c)) newline = true;
    if (prev == '/' && c == '*') {
      depth++;
      prev = 0;
    } else if (prev == '*' && c == '/') {
      depth--;
      prev = 0;
    } else {
      prev = c;
    }
    lexer->advance(lexer, false);
  }
  if (has_newline != NULL) *has_newline = newline;
  return depth == 0;
}

// 0 = not a block comment, 1 = unclosed, 2 = complete (possibly nested).
static int scan_block_comment(TSLexer *lexer, bool *has_newline) {
  *has_newline = false;
  lexer->advance(lexer, false);
  if (lexer->lookahead != '*') {
    return 0;
  }
  lexer->advance(lexer, false);
  return skip_block_comment_rest(lexer, has_newline) ? 2 : 1;
}

// Consume a leading `else` keyword in the lookahead (token end must already
// be marked).  Returns true only for the complete keyword.
static bool peek_else_keyword(TSLexer *lexer) {
  lexer->advance(lexer, false);
  if (lexer->eof(lexer) || lexer->lookahead != 'l') return false;
  lexer->advance(lexer, false);
  if (lexer->eof(lexer) || lexer->lookahead != 's') return false;
  lexer->advance(lexer, false);
  if (lexer->eof(lexer) || lexer->lookahead != 'e') return false;
  lexer->advance(lexer, false);
  return lexer->eof(lexer) || !is_ident_cont(lexer->lookahead);
}

// Look ahead past horizontal whitespace and comments.  Returns true if the
// next significant item is a boundary (or, for allow_any, any item at all).
// When reject_comment_newline is set, a block comment spanning a physical
// line is not accepted.
static bool lookahead_boundary(TSLexer *lexer, bool allow_any, bool reject_comment_newline) {
  for (;;) {
    if (lexer->eof(lexer)) {
      return true;
    }
    int32_t c = lexer->lookahead;
    if (is_newline(c)) {
      return true;
    }
    if (is_hspace(c)) {
      lexer->advance(lexer, false);
      continue;
    }
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) {
        return allow_any;
      }
      if (lexer->lookahead == '/') {
        lexer->advance(lexer, false);
        skip_line_comment_rest(lexer);
        return true;
      }
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        bool has_newline = false;
        if (!skip_block_comment_rest(lexer, &has_newline)) {
          return false;
        }
        if (has_newline && reject_comment_newline) {
          return false;
        }
        continue;
      }
      return allow_any;
    }
    if (allow_any) {
      return true;
    }
    if (c == ';' || c == '}' || c == ')' || c == ',' || c == ']') {
      return true;
    }
    if (c == 'e') {
      return peek_else_keyword(lexer);
    }
    return false;
  }
}

// True when the lookahead is at a valid end boundary for a bare control body
// or macro argument.  Unlike lookahead_boundary, closing delimiters `)`, `]`
// and `,` do not end an ordinary bare body.
static bool bare_end_trailing(TSLexer *lexer) {
  for (;;) {
    if (lexer->eof(lexer)) return true;
    int32_t c = lexer->lookahead;
    if (is_newline(c)) return true;
    if (is_hspace(c)) {
      lexer->advance(lexer, false);
      continue;
    }
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return true;
      if (lexer->lookahead == '/') {
        lexer->advance(lexer, false);
        skip_line_comment_rest(lexer);
        continue;
      }
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        if (!skip_block_comment_rest(lexer, NULL)) return false;
        continue;
      }
      return false;
    }
    if (c == ';' || c == '}') return true;
    if (c == 'e') return peek_else_keyword(lexer);
    return false;
  }
}

// After a block comment in a short function, decide whether only comments,
// horizontal whitespace, or the line end follow.  Such a trailing comment may
// span physical lines without extending the short body.
static bool short_trailing_after_comment(TSLexer *lexer) {
  for (;;) {
    if (lexer->eof(lexer)) return true;
    int32_t c = lexer->lookahead;
    if (is_newline(c)) return true;
    if (is_hspace(c)) {
      lexer->advance(lexer, false);
      continue;
    }
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return true;
      if (lexer->lookahead == '/') {
        lexer->advance(lexer, false);
        skip_line_comment_rest(lexer);
        continue;
      }
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        if (!skip_block_comment_rest(lexer, NULL)) return false;
        continue;
      }
      return false;
    }
    return false;
  }
}

static bool is_disallowed_bare_keyword(const char *w) {
  return strcmp(w, "if") == 0 || strcmp(w, "else") == 0 ||
         strcmp(w, "while") == 0 || strcmp(w, "for") == 0 ||
         strcmp(w, "match") == 0 || strcmp(w, "loop") == 0 ||
         strcmp(w, "scope") == 0 || strcmp(w, "with") == 0 ||
         strcmp(w, "select") == 0 || strcmp(w, "unsafe") == 0 ||
         strcmp(w, "let") == 0 || strcmp(w, "var") == 0 ||
         strcmp(w, "assert") == 0 || strcmp(w, "fail") == 0 ||
         strcmp(w, "fn") == 0 || strcmp(w, "pub") == 0 ||
         strcmp(w, "struct") == 0 || strcmp(w, "enum") == 0 ||
         strcmp(w, "trait") == 0 || strcmp(w, "impl") == 0 ||
         strcmp(w, "effect") == 0 || strcmp(w, "extern") == 0 ||
         strcmp(w, "export") == 0 || strcmp(w, "test") == 0 ||
         strcmp(w, "type") == 0 || strcmp(w, "const") == 0 ||
         strcmp(w, "resource") == 0 || strcmp(w, "module") == 0 ||
         strcmp(w, "use") == 0 || strcmp(w, "dyn") == 0 ||
         strcmp(w, "inout") == 0 || strcmp(w, "ref") == 0 ||
         strcmp(w, "in") == 0 || strcmp(w, "io") == 0 ||
         strcmp(w, "as") == 0 || strcmp(w, "pkg") == 0 ||
         strcmp(w, "true") == 0 || strcmp(w, "false") == 0 ||
         strcmp(w, "pass") == 0 || strcmp(w, "spawn") == 0 ||
         strcmp(w, "default") == 0 || strcmp(w, "ensures") == 0 ||
         strcmp(w, "example") == 0 || strcmp(w, "requires") == 0 ||
         strcmp(w, "where") == 0 || strcmp(w, "fails") == 0 ||
         strcmp(w, "async") == 0 || strcmp(w, "Self") == 0;
}

static bool scan_postfix_operator(TSLexer *lexer) {
  int32_t c = lexer->lookahead;
  if (c != '+' && c != '-') {
    return false;
  }
  lexer->advance(lexer, false);
  if (lexer->eof(lexer) || lexer->lookahead != c) {
    return false;
  }
  lexer->advance(lexer, false);
  lexer->mark_end(lexer);
  if (!lookahead_boundary(lexer, false, false)) {
    return false;
  }
  lexer->result_symbol = POSTFIX_OPERATOR;
  return true;
}


typedef struct {
  bool ok;
  bool has_newline;
  bool is_bytes;
  bool is_raw;
  bool triple;
  size_t hashes;
} LitScan;

static void advance_lit_newline(TSLexer *lexer, bool *has_newline) {
  if (lexer->lookahead == '\r') {
    lexer->advance(lexer, false);
    if (!lexer->eof(lexer) && lexer->lookahead == '\n') lexer->advance(lexer, false);
    *has_newline = true;
  } else if (lexer->lookahead == '\n') {
    lexer->advance(lexer, false);
    *has_newline = true;
  }
}

// Scan one string literal starting at the current lookahead without emitting.
// The caller must treat a false return as a failed external scan (the lexer
// restores the position for the internal lexer).
static LitScan scan_literal_lookahead(TSLexer *lexer) {
  LitScan r = {false, false, false, false, false, 0};
  int32_t c = lexer->lookahead;
  bool is_bytes = false;
  bool is_raw = false;
  size_t hashes = 0;
  if (c == 'r' || c == 'b') {
    lexer->advance(lexer, false);
    if (lexer->eof(lexer)) return r;
    while (!lexer->eof(lexer) && lexer->lookahead == '#') {
      hashes++;
      lexer->advance(lexer, false);
    }
    if (lexer->eof(lexer) || lexer->lookahead != '"') return r;
    is_bytes = (c == 'b');
    is_raw = (c == 'r') || hashes > 0;
  } else if (c == '#') {
    while (!lexer->eof(lexer) && lexer->lookahead == '#') {
      hashes++;
      lexer->advance(lexer, false);
    }
    if (lexer->eof(lexer) || lexer->lookahead != '"') return r;
    is_raw = true;
  } else if (c != '"') {
    return r;
  }
  r.hashes = hashes;
  r.is_bytes = is_bytes;
  r.is_raw = is_raw;
  lexer->advance(lexer, false);  // opening quote
  if (lexer->eof(lexer)) return r;
  bool triple = false;
  if (!is_bytes && lexer->lookahead == '"') {
    lexer->advance(lexer, false);
    if (lexer->eof(lexer)) {
      if (hashes == 0) { r.ok = true; return r; }
      return r;
    }
    if (lexer->lookahead == '"') {
      lexer->advance(lexer, false);
      triple = true;
    } else if (hashes == 0) {
      r.ok = true;
      return r;
    } else {
      size_t hh = 0;
      while (hh < hashes && !lexer->eof(lexer) && lexer->lookahead == '#') {
        hh++;
        lexer->advance(lexer, false);
      }
      if (hh == hashes) { r.ok = true; return r; }
    }
  }
  r.triple = triple;
  while (!lexer->eof(lexer)) {
    int32_t ch = lexer->lookahead;
    if (triple && ch == '"') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return r;
      if (lexer->lookahead == '"') {
        lexer->advance(lexer, false);
        if (lexer->eof(lexer)) return r;
        if (lexer->lookahead == '"') {
          lexer->advance(lexer, false);
          if (hashes == 0 && !lexer->eof(lexer) && lexer->lookahead == '"') {
            continue;
          }
          size_t hh = 0;
          while (hh < hashes && !lexer->eof(lexer) && lexer->lookahead == '#') {
            hh++;
            lexer->advance(lexer, false);
          }
          if (hh == hashes) { r.ok = true; return r; }
        }
      }
      continue;
    }
    if (!triple && ch == '"') {
      lexer->advance(lexer, false);
      if (hashes == 0) { r.ok = true; return r; }
      size_t hh = 0;
      while (hh < hashes && !lexer->eof(lexer) && lexer->lookahead == '#') {
        hh++;
        lexer->advance(lexer, false);
      }
      if (hh == hashes) { r.ok = true; return r; }
      continue;
    }
    if (!is_raw && ch == '\\') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return r;
      if (is_newline(lexer->lookahead)) {
        advance_lit_newline(lexer, &r.has_newline);
      } else {
        lexer->advance(lexer, false);
      }
      continue;
    }
    if (is_newline(ch)) {
      advance_lit_newline(lexer, &r.has_newline);
      continue;
    }
    lexer->advance(lexer, false);
  }
  return r;
}

static bool skip_bare_char_literal(TSLexer *lexer) {
  if (lexer->lookahead != '\'') return false;
  lexer->advance(lexer, false);
  while (!lexer->eof(lexer)) {
    int32_t c = lexer->lookahead;
    if (c == '\\') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return false;
      bool nl = false;
      if (is_newline(lexer->lookahead)) advance_lit_newline(lexer, &nl);
      else lexer->advance(lexer, false);
      continue;
    }
    if (c == '\'') {
      lexer->advance(lexer, false);
      return true;
    }
    if (is_newline(c)) {
      bool nl = false;
      advance_lit_newline(lexer, &nl);
      continue;
    }
    lexer->advance(lexer, false);
  }
  return false;
}

// 1 = whitespace/comments skipped, 2 = consumed a non-comment '/', 0 = fail.
static int skip_bare_space(TSLexer *lexer) {
  for (;;) {
    if (lexer->eof(lexer)) return 1;
    int32_t c = lexer->lookahead;
    if (is_hspace(c) || is_newline(c)) {
      if (is_newline(c)) {
        bool nl = false;
        advance_lit_newline(lexer, &nl);
      } else {
        lexer->advance(lexer, false);
      }
      continue;
    }
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return 2;
      if (lexer->lookahead == '/') {
        lexer->advance(lexer, false);
        skip_line_comment_rest(lexer);
        continue;
      }
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        skip_block_comment_rest(lexer, NULL);
        continue;
      }
      return 2;
    }
    return 1;
  }
}

static bool skip_bare_index(TSLexer *lexer) {
  size_t depth = 0;
  while (!lexer->eof(lexer)) {
    int32_t c = lexer->lookahead;
    if (c == '[') {
      depth++;
      lexer->advance(lexer, false);
      continue;
    }
    if (c == ']') {
      depth--;
      lexer->advance(lexer, false);
      if (depth == 0) return true;
      continue;
    }
    if (c == '\'') {
      if (!skip_bare_char_literal(lexer)) return false;
      continue;
    }
    if (c == '"' || c == 'r' || c == 'b' || c == '#') {
      LitScan ls = scan_literal_lookahead(lexer);
      if (ls.ok) continue;
      continue;
    }
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return false;
      if (lexer->lookahead == '/') {
        lexer->advance(lexer, false);
        skip_line_comment_rest(lexer);
        continue;
      }
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        skip_block_comment_rest(lexer, NULL);
      }
      continue;
    }
    lexer->advance(lexer, false);
  }
  return false;
}

// After a bare `x++`/`x--` update the compiler requires a newline, `;`,
// `}`/EOF, or an immediately following `else`.  Block comments are skipped,
// but a line break inside a block comment is not itself a statement end.
static bool bare_update_boundary(TSLexer *lexer) {
  for (;;) {
    if (lexer->eof(lexer)) return true;
    int32_t c = lexer->lookahead;
    if (is_hspace(c)) {
      lexer->advance(lexer, false);
      continue;
    }
    if (is_newline(c)) return true;
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return true;
      if (lexer->lookahead == '/') return true;
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        skip_block_comment_rest(lexer, NULL);
        continue;
      }
      return false;
    }
    if (c == ';' || c == '}' || c == ')' || c == ',' || c == ']') return true;
    if (c == 'e') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer) || lexer->lookahead != 'l') return false;
      lexer->advance(lexer, false);
      if (lexer->eof(lexer) || lexer->lookahead != 's') return false;
      lexer->advance(lexer, false);
      if (lexer->eof(lexer) || lexer->lookahead != 'e') return false;
      lexer->advance(lexer, false);
      return lexer->eof(lexer) || !is_ident_cont(lexer->lookahead);
    }
    return false;
  }
}

static bool scan_bare_place_tail(TSLexer *lexer) {
  for (;;) {
    int st = skip_bare_space(lexer);
    if (st == 0) return false;
    if (st == 2) {
      return !lexer->eof(lexer) && lexer->lookahead == '=';
    }
    if (lexer->eof(lexer)) return false;
    int32_t c = lexer->lookahead;
    if (c == '.') {
      lexer->advance(lexer, false);
      st = skip_bare_space(lexer);
      if (st != 1) return false;
      if (lexer->eof(lexer) || !is_ident_start(lexer->lookahead)) return false;
      while (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) {
        lexer->advance(lexer, false);
      }
      continue;
    }
    if (c == '[') {
      if (!skip_bare_index(lexer)) return false;
      continue;
    }
    break;
  }
  int st = skip_bare_space(lexer);
  if (st == 0) return false;
  if (st == 2) {
    return !lexer->eof(lexer) && lexer->lookahead == '=';
  }
  if (lexer->eof(lexer)) return false;
  int32_t c = lexer->lookahead;
  if (c == '=') {
    lexer->advance(lexer, false);
    if (!lexer->eof(lexer) && lexer->lookahead == '=') return false;
    return true;
  }
  if (c == '+' || c == '-' || c == '*' || c == '%') {
    lexer->advance(lexer, false);
    if (lexer->eof(lexer)) return false;
    int32_t d = lexer->lookahead;
    if ((c == '+' || c == '-') && d == c) {
      lexer->advance(lexer, false);
      return bare_update_boundary(lexer);
    }
    return d == '=';
  }
  return false;
}

static bool scan_bare_macro_placeholder(TSLexer *lexer) {
  if (lexer->lookahead != '$') {
    return false;
  }
  lexer->advance(lexer, false);
  while (!lexer->eof(lexer) && is_hspace(lexer->lookahead)) {
    lexer->advance(lexer, false);
  }
  if (lexer->eof(lexer) || !(lexer->lookahead == '_' ||
      (lexer->lookahead >= 'A' && lexer->lookahead <= 'Z') ||
      (lexer->lookahead >= 'a' && lexer->lookahead <= 'z'))) {
    return false;
  }
  while (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) {
    lexer->advance(lexer, false);
  }
  lexer->mark_end(lexer);
  lexer->result_symbol = BARE_MACRO_PLACEHOLDER;
  return true;
}

// Skip horizontal whitespace and comments without crossing a line break.
// Does not change the token end already marked by the caller.
static int peek_nonspace(TSLexer *lexer) {
  for (;;) {
    if (lexer->eof(lexer)) return 0;
    int32_t c = lexer->lookahead;
    if (is_hspace(c)) {
      lexer->advance(lexer, false);
      continue;
    }
    if (is_newline(c)) return c;
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return '/';
      if (lexer->lookahead == '/') {
        lexer->advance(lexer, false);
        skip_line_comment_rest(lexer);
        continue;
      }
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        skip_block_comment_rest(lexer, NULL);
        continue;
      }
      return '/';
    }
    return c;
  }
}

// Skip horizontal whitespace, line breaks and comments.  Used for contextual
// modes such as `mut`, whose grammar positions are all inside parentheses, so
// a newline there does not insert a statement separator in the compiler.
static int peek_nonspace_any(TSLexer *lexer) {
  for (;;) {
    if (lexer->eof(lexer)) return 0;
    int32_t c = lexer->lookahead;
    if (is_hspace(c) || is_newline(c)) {
      lexer->advance(lexer, false);
      continue;
    }
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return '/';
      if (lexer->lookahead == '/') {
        lexer->advance(lexer, false);
        skip_line_comment_rest(lexer);
        continue;
      }
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        skip_block_comment_rest(lexer, NULL);
        continue;
      }
      return '/';
    }
    return c;
  }
}

// Consume a complete word and mark its end.  The caller returns false on a
// failed context check, which resets the lexer for the internal tokens.
static bool scan_context_word(TSLexer *lexer, const char *word) {
  for (const char *p = word; *p; p++) {
    if (lexer->eof(lexer) || lexer->lookahead != (unsigned char)*p) return false;
    lexer->advance(lexer, false);
  }
  if (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) return false;
  lexer->mark_end(lexer);
  return true;
}

static bool peek_keyword_after(TSLexer *lexer, const char *word) {
  int c = peek_nonspace(lexer);
  if (c == 0 || is_newline(c) || c != (unsigned char)word[0]) return false;
  for (const char *p = word; *p; p++) {
    if (lexer->eof(lexer) || lexer->lookahead != (unsigned char)*p) return false;
    lexer->advance(lexer, false);
  }
  return lexer->eof(lexer) || !is_ident_cont(lexer->lookahead);
}

// After `comptime` followed by a physical line break, allow continuation for
// expression starts and the `if`/`for` compound forms.  Statement/declaration
// keywords that cannot begin a comptime expression are left as identifiers.
// Returns 1 for a continuation expression and 2 for a `{` block.
static int scan_word(TSLexer *lexer, char *word, int cap) {
  int n = 0;
  while (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) {
    if (n < cap - 1) word[n++] = (char)lexer->lookahead;
    lexer->advance(lexer, false);
  }
  word[n] = 0;
  return n;
}

static int peek_comptime_continuation(TSLexer *lexer) {
  int c = peek_nonspace_any(lexer);
  if (c == 0) return 0;
  if (c == '{') return 2;
  if (c == '(' || c == '[' || c == '@' || c == '!' || c == '-' ||
      c == '"' || c == '\'' || c == '#' || (c >= '0' && c <= '9')) {
    return 1;
  }
  if (!is_word_start(c)) {
    // Tokens excluded by the compiler's `comptime` expression-start check
    // remain identifiers.  Other punctuation is a `comptime` continuation
    // whose invalid operand is then rejected by the grammar.
    if (c == ',' || c == ')' || c == ']' || c == '}' || c == ':') {
      return 0;
    }
    if (c == '.' || c == '=') {
      lexer->advance(lexer, false);
      int d = lexer->eof(lexer) ? 0 : lexer->lookahead;
      return d == c ? 1 : 0;
    }
    return 1;
  }
  char word[16];
  scan_word(lexer, word, (int)sizeof(word));
  if (strcmp(word, "if") == 0 || strcmp(word, "for") == 0) return 1;
  static const char *const disallowed[] = {
    "while", "match", "loop", "scope", "with", "select", "unsafe", "handle",
    "let", "var", "return", "break", "continue", "assert", "fail", "fn",
    "struct", "enum", "trait", "impl", "type", "const", "param", "macro",
    "error", "use", "module", "extern", "export", "test", "resource",
    "effect", "mut", "multishot", "inout", "else", "where", "requires",
    "ensures", "example", "fails", "async", "pkg", "pub", "as", "in",
    "default", "pass", "dyn",
  };
  for (size_t i = 0; i < sizeof(disallowed) / sizeof(disallowed[0]); i++) {
    if (strcmp(word, disallowed[i]) == 0) return 0;
  }
  return 1;
}

// At a parenthesized item signature, look ahead to see whether a top-level
// `=` follows the closing parameter list.  If not, the construct is an item
// macro invocation (`m(args)`) rather than a short function declaration, so
// the zero-width short guard must not be emitted.  The token end must already
// be marked by the caller.
static bool signature_has_top_level_eq(TSLexer *lexer) {
  size_t paren = 0;
  size_t bracket = 0;
  for (;;) {
    if (lexer->eof(lexer)) return false;
    int32_t c = lexer->lookahead;
    if (c == '\'') {
      if (!skip_bare_char_literal(lexer)) return false;
      continue;
    }
    if (c == '"' || c == 'r' || c == 'b' || c == '#') {
      LitScan ls = scan_literal_lookahead(lexer);
      if (!ls.ok && lexer->eof(lexer)) return false;
      continue;
    }
    if (c == '/') {
      lexer->advance(lexer, false);
      if (lexer->eof(lexer)) return false;
      if (lexer->lookahead == '/') {
        lexer->advance(lexer, false);
        skip_line_comment_rest(lexer);
        continue;
      }
      if (lexer->lookahead == '*') {
        lexer->advance(lexer, false);
        if (!skip_block_comment_rest(lexer, NULL)) return false;
        continue;
      }
      continue;
    }
    if (c == '(') {
      paren++;
      lexer->advance(lexer, false);
      continue;
    }
    if (c == ')') {
      if (paren > 0) paren--;
      lexer->advance(lexer, false);
      continue;
    }
    if (c == '[') {
      bracket++;
      lexer->advance(lexer, false);
      continue;
    }
    if (c == ']') {
      if (bracket > 0) bracket--;
      lexer->advance(lexer, false);
      continue;
    }
    if (paren == 0 && bracket == 0) {
      if (is_newline(c) || c == '{' || c == '}' || c == ';') return false;
      if (c == '=') {
        lexer->advance(lexer, false);
        if (!lexer->eof(lexer) && (lexer->lookahead == '=' || lexer->lookahead == '>')) {
          continue;
        }
        return true;
      }
    }
    lexer->advance(lexer, false);
  }
}

bool tree_sitter_sweat_external_scanner_scan(void *payload, TSLexer *lexer, const bool *valid_symbols) {
  Scanner *scanner = (Scanner *)payload;
  if (scanner == NULL) {
    return false;
  }

  int32_t c = lexer->lookahead;
  bool at_eof = lexer->eof(lexer);
  // Both EOL and SHORT_GUARD are valid together only in error recovery.
  // Never emit a zero-width guard there.
  bool error_recovery = valid_symbols[SHORT_GUARD] && valid_symbols[EOL];
  bool guard_state = valid_symbols[SHORT_GUARD] && !valid_symbols[EOL];

  // Recognize a zero-initialized name only at a complete statement boundary.
  // Inspect trivia without consuming it. In particular, a following minus,
  // call or subscript needs `;` even in a short function.
  if (!error_recovery && is_ident_start(c) &&
      (valid_symbols[ZERO_NAME] || valid_symbols[TEMPLATE_ZERO_NAME])) {
    if (c == '$') {
      if (!scan_bare_macro_placeholder(lexer)) return false;
    } else {
      char word[16];
      scan_word(lexer, word, (int)sizeof(word));
      if (is_disallowed_bare_keyword(word) || !strcmp(word, "self") ||
          !strcmp(word, "return") || !strcmp(word, "break") || !strcmp(word, "continue")) return false;
      lexer->mark_end(lexer);
    }
    bool gap = is_hspace(lexer->lookahead) || lexer->lookahead == '/';
    int next = peek_nonspace(lexer);
    bool end = !next || is_newline(next) || next == ';' || next == '}' || next == ')' || next == ',';
    bool adjacent = gap && (is_ident_start(next) || (next >= '0' && next <= '9') ||
                            next == '!' || next == '~' || next == '"' || next == '\'' || next == '@');
    if (end || (adjacent && (scanner->in_short || valid_symbols[TEMPLATE_ZERO_NAME]))) {
      lexer->result_symbol = valid_symbols[ZERO_NAME] && (end || scanner->in_short) ? ZERO_NAME : TEMPLATE_ZERO_NAME;
      return true;
    }
    return c == '$' && valid_symbols[BARE_MACRO_PLACEHOLDER];
  }

  // Start of a control header: record that the header/body line has begun.
  if (!error_recovery && valid_symbols[HEADER_LINE]) {
    if (!scanner->in_short) scanner->line_dirty = false;
    scanner->comment_only = false;
    lexer->mark_end(lexer);
    lexer->result_symbol = HEADER_LINE;
    return true;
  }

  if (!error_recovery && valid_symbols[MACRO_EOL]) {
    if (is_newline(c)) {
      consume_newline(lexer);
      scanner->line_dirty = true;
      return emit(lexer, MACRO_EOL);
    }
    if (at_eof || c == '}') {
      lexer->mark_end(lexer);
      lexer->result_symbol = MACRO_EOL;
      return true;
    }
  }

  // End of a braced-block statement at a physical newline, a closing brace,
  // or EOF.  The parser only has this token valid when a statement may end,
  // so newlines inside parentheses/brackets are ignored.  The token consumes
  // the intervening whitespace/line-break gap (but not comments or the next
  // token) and is suppressed when the next significant token is `else`.
  if (!error_recovery && valid_symbols[STMT_END]) {
    bool boundary = at_eof || c == '}' || (!scanner->in_short && is_newline(c));
    if (boundary) {
      if (!is_newline(c)) {
        lexer->mark_end(lexer);
        lexer->result_symbol = STMT_END;
        return true;
      }
      bool suppress = false;
      bool marked = false;
      bool consumed_newline = false;
      for (;;) {
        if (lexer->eof(lexer)) {
          if (!marked) { lexer->mark_end(lexer); marked = true; }
          break;
        }
        int32_t d = lexer->lookahead;
        if (is_hspace(d) || is_newline(d)) {
          if (is_newline(d)) consumed_newline = true;
          lexer->advance(lexer, false);
          continue;
        }
        if (d == '/') {
          // Stop the gap before a comment so the comment remains an extra.
          if (!marked) { lexer->mark_end(lexer); marked = true; }
          lexer->advance(lexer, false);
          if (lexer->eof(lexer)) break;
          if (lexer->lookahead == '/') {
            lexer->advance(lexer, false);
            skip_line_comment_rest(lexer);
            continue;
          }
          if (lexer->lookahead == '*') {
            lexer->advance(lexer, false);
            skip_block_comment_rest(lexer, NULL);
            continue;
          }
          break;
        }
        if (!marked) { lexer->mark_end(lexer); marked = true; }
        if (d == 'e') suppress = peek_else_keyword(lexer);
        break;
      }
      if (consumed_newline) scanner->line_dirty = true;
      if (suppress && valid_symbols[NL]) {
        scanner->comment_only = false;
        lexer->result_symbol = NL;
        return true;
      }
      lexer->result_symbol = STMT_END;
      return true;
    }
  }

  if (!error_recovery && valid_symbols[MACRO_BARE_END]) {
    if (scanner->line_dirty && !scanner->comment_only) {
      return false;
    }
    bool ok = false;
    bool marked = false;
    if (at_eof || is_newline(c) || c == ';' || c == '}' || c == ')' || c == ',') {
      ok = true;
    } else if (c == 'e') {
      lexer->mark_end(lexer);
      marked = true;
      if (peek_else_keyword(lexer)) {
        ok = true;
      } else {
        return false;
      }
    }
    if (ok) {
      if (!marked) lexer->mark_end(lexer);
      lexer->result_symbol = MACRO_BARE_END;
      return true;
    }
  }
  // End of a bare control body.  These are zero-width tokens emitted before
  // the following boundary/newline so that physical-line checks see the body
  // before the newline is consumed as an extra.  Whitespace/comments are
  // left to their normal extras handling so that a following expression
  // continuation or tail statement is not cut off prematurely.
  if (!error_recovery && valid_symbols[BARE_END]) {
    if (scanner->line_dirty && !scanner->comment_only) {
      return false;
    }
    bool ok = false;
    bool marked = false;
    if (at_eof || is_newline(c) || c == ';' || c == '}') {
      ok = true;
    } else if (c == 'e') {
      lexer->mark_end(lexer);
      marked = true;
      if (peek_else_keyword(lexer)) {
        ok = true;
      } else {
        return false;
      }
    }
    if (ok) {
      if (!marked) lexer->mark_end(lexer);
      lexer->result_symbol = BARE_END;
      return true;
    }
  }
  if (scanner->line_dirty && scanner->comment_only &&
      !is_hspace(c) && !is_newline(c) && !at_eof && c != '/') {
    scanner->comment_only = false;
  }

  if (is_hspace(c)) {
    if (!valid_symbols[WS]) {
      return false;
    }
    do {
      lexer->advance(lexer, false);
    } while (is_hspace(lexer->lookahead));
    return emit(lexer, WS);
  }

  if (!error_recovery && valid_symbols[LITERAL_NL] && is_newline(c)) {
    consume_newline(lexer);
    scanner->line_dirty = true;
    scanner->comment_only = false;
    return emit(lexer, LITERAL_NL);
  }

  if (is_newline(c)) {
    if (scanner->in_short) {
      if (!valid_symbols[EOL]) {
        return false;
      }
      if (scanner->line_dirty) {
        return false;
      }
      scanner->in_short = false;
      consume_newline(lexer);
      scanner->line_dirty = true;
      scanner->comment_only = false;
      return emit(lexer, EOL);
    }
    if (guard_state) {
      return false;
    }
    if (valid_symbols[EOL] && valid_symbols[SHORT_GUARD]) {
      consume_newline(lexer);
      scanner->line_dirty = true;
      scanner->comment_only = false;
      return emit(lexer, EOL);
    }
    if (valid_symbols[NL]) {
      consume_newline(lexer);
      scanner->line_dirty = true;
      scanner->comment_only = false;
      return emit(lexer, NL);
    }
    return false;
  }

  if (at_eof) {
    if (scanner->in_short) {
      if (scanner->line_dirty) {
        return false;
      }
      scanner->in_short = false;
      if (valid_symbols[EOL]) {
        return emit(lexer, EOL);
      }
    }
    return false;
  }

  if (!error_recovery &&
      (valid_symbols[MULTILINE_STRING] || valid_symbols[MULTILINE_RAW_STRING] ||
       valid_symbols[MULTILINE_BYTE_STRING]) &&
      (c == 'r' || c == 'b' || c == '#' || c == '"')) {
    LitScan ls = scan_literal_lookahead(lexer);
    if (ls.ok && !ls.is_bytes && ls.triple && valid_symbols[MULTILINE_STRING]) {
      if (ls.has_newline) {
        scanner->line_dirty = true;
        scanner->comment_only = false;
      }
      lexer->mark_end(lexer);
      lexer->result_symbol = MULTILINE_STRING;
      return true;
    }
    if (ls.ok && ls.has_newline) {
      unsigned sym = 0;
      if (ls.is_bytes && valid_symbols[MULTILINE_BYTE_STRING]) {
        sym = MULTILINE_BYTE_STRING;
      } else if (!ls.is_bytes && ls.is_raw && valid_symbols[MULTILINE_RAW_STRING]) {
        sym = MULTILINE_RAW_STRING;
      }
      if (sym != 0) {
        scanner->line_dirty = true;
        scanner->comment_only = false;
        lexer->mark_end(lexer);
        lexer->result_symbol = sym;
        return true;
      }
    }
    return false;
  }

  if (!error_recovery && valid_symbols[POSTFIX_OPERATOR] && (c == '+' || c == '-')) {
    if (scan_postfix_operator(lexer)) {
      return true;
    }
    return false;
  }

  if (!error_recovery && valid_symbols[BARE_MACRO_PLACEHOLDER] && c == '$') {
    if (scan_bare_macro_placeholder(lexer)) {
      return true;
    }
    return false;
  }

  if (guard_state) {
    if (c == ':' || c == '!') {
      return false;
    }
    if (c != '/') {
      if (c == '(') {
        lexer->mark_end(lexer);
        if (!signature_has_top_level_eq(lexer)) {
          return false;
        }
        scanner->in_short = true;
        scanner->line_dirty = false;
        scanner->comment_only = false;
        lexer->result_symbol = SHORT_GUARD;
        return true;
      }
      scanner->in_short = true;
      scanner->line_dirty = false;
      scanner->comment_only = false;
      return emit(lexer, SHORT_GUARD);
    }
    lexer->mark_end(lexer);
    bool has_newline = false;
    int kind = scan_block_comment(lexer, &has_newline);
    if (kind == 0) {
      scanner->in_short = true;
      scanner->line_dirty = false;
      scanner->comment_only = false;
      lexer->result_symbol = SHORT_GUARD;
      return true;
    }
    if (kind != 2) {
      return false;
    }
    lexer->mark_end(lexer);
    if (has_newline) {
      while (is_hspace(lexer->lookahead)) {
        lexer->advance(lexer, false);
      }
      if (lexer->lookahead != ':') {
        return false;
      }
    }
    if (!valid_symbols[BLOCK_COMMENT]) {
      return false;
    }
    if (has_newline) {
      scanner->line_dirty = true;
    }
    lexer->result_symbol = BLOCK_COMMENT;
    return true;
  }

  if (c == '/') {
    bool has_newline = false;
    int kind = scan_block_comment(lexer, &has_newline);
    if (kind == 2) {
      bool short_trailing = false;
      if (scanner->in_short && has_newline) {
        short_trailing = short_trailing_after_comment(lexer);
        if (!short_trailing) {
          scanner->in_short = false;
          return false;
        }
      }
      if (valid_symbols[BLOCK_COMMENT]) {
        lexer->mark_end(lexer);
        if (has_newline && !(scanner->in_short && short_trailing)) {
          bool trailing = bare_end_trailing(lexer);
          if (!scanner->line_dirty) scanner->comment_only = trailing;
          scanner->line_dirty = true;
        }
        lexer->result_symbol = BLOCK_COMMENT;
        return true;
      }
    } else if (kind == 0 && scanner->line_dirty && scanner->comment_only &&
               !lexer->eof(lexer) && lexer->lookahead != '/') {
      scanner->comment_only = false;
    }
  }

  // Contextual keywords.  The compiler lexes these as identifiers except
  // when the following token selects the keyword form.  Emitting them only in
  // that shape keeps them usable as short-function and binding names.
  if (!error_recovery) {
    if (valid_symbols[PARAM_KW] && c == 'p' &&
        scan_context_word(lexer, "param")) {
      int n = peek_nonspace(lexer);
      if (n == '(') {
        if (!signature_has_top_level_eq(lexer)) return false;
      } else if (n == 0 || is_newline(n) || !is_word_start(n)) {
        return false;
      }
      lexer->result_symbol = PARAM_KW;
      return true;
    }
    if (valid_symbols[ERROR_KW] && c == 'e' &&
        scan_context_word(lexer, "error")) {
      int n = peek_nonspace(lexer);
      if (n != 0 && !is_newline(n) && is_word_start(n)) {
        lexer->advance(lexer, false);
        while (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) {
          lexer->advance(lexer, false);
        }
        int after = peek_nonspace(lexer);
        if (after != '=' && after != ':' && after != '-') {
          lexer->result_symbol = ERROR_KW;
          return true;
        }
      }
      return false;
    }
    if (valid_symbols[HANDLE_KW] && c == 'h' &&
        scan_context_word(lexer, "handle")) {
      if (peek_nonspace(lexer) == '{') {
        lexer->result_symbol = HANDLE_KW;
        return true;
      }
      return false;
    }
    if ((valid_symbols[COMPTIME_KW] || valid_symbols[COMPTIME_FN_KW] ||
         valid_symbols[COMPTIME_BLOCK_KW]) &&
        c == 'c' && scan_context_word(lexer, "comptime")) {
      if (valid_symbols[COMPTIME_FN_KW] &&
          peek_keyword_after(lexer, "fn")) {
        lexer->result_symbol = COMPTIME_FN_KW;
        return true;
      }
      if (valid_symbols[COMPTIME_KW] || valid_symbols[COMPTIME_BLOCK_KW]) {
        int n = peek_nonspace(lexer);
        bool ok = true;
        bool block_kw = false;
        if (n == 0) ok = false;
        else if (is_newline(n)) {
          int cont = peek_comptime_continuation(lexer);
          if (cont == 2) {
            if (valid_symbols[COMPTIME_BLOCK_KW]) block_kw = true;
            else ok = false;
          } else if (cont == 1) {
            if (!valid_symbols[COMPTIME_KW]) ok = false;
          } else {
            ok = false;
          }
        } else if (n == ',' || n == ')' || n == ']' ||
                 n == '}' || n == ':' || n == '.' || n == '=') {
          if (n == '=') {
            lexer->advance(lexer, false);
            int d = lexer->eof(lexer) ? 0 : lexer->lookahead;
            if (d != '=') ok = false;
          } else {
            ok = false;
          }
        } else if (n == '/') {
          // peek_nonspace already consumed a non-comment `/`.
          int d = lexer->eof(lexer) ? 0 : lexer->lookahead;
          if (d == '=') ok = false;
        } else if (n == '+' || n == '-' || n == '*' || n == '%') {
          lexer->advance(lexer, false);
          int d = lexer->eof(lexer) ? 0 : lexer->lookahead;
          if (d == '=') ok = false;
          else if ((n == '+' || n == '-') && d == n) {
            lexer->advance(lexer, false);
            int e = peek_nonspace(lexer);
            if (e == 0 || is_newline(e) || e == ';' || e == ',' ||
                e == ')' || e == ']' || e == '}') ok = false;
          }
        }
        if (ok) {
          lexer->result_symbol = block_kw ? COMPTIME_BLOCK_KW : COMPTIME_KW;
          return true;
        }
      }
      return false;
    }
    if ((valid_symbols[MACRO_KW] || valid_symbols[MUT_KW] ||
         valid_symbols[MULTISHOT_KW]) && c == 'm') {
      lexer->advance(lexer, false);
      int second = lexer->eof(lexer) ? 0 : lexer->lookahead;
      if (second == 'a') {
        lexer->advance(lexer, false);
        if (lexer->eof(lexer) || lexer->lookahead != 'c') return false;
        lexer->advance(lexer, false);
        if (lexer->eof(lexer) || lexer->lookahead != 'r') return false;
        lexer->advance(lexer, false);
        if (lexer->eof(lexer) || lexer->lookahead != 'o') return false;
        lexer->advance(lexer, false);
        if (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) return false;
        lexer->mark_end(lexer);
        if (!valid_symbols[MACRO_KW]) return false;
        int n = peek_nonspace(lexer);
        if (n == 0 || is_newline(n) || !is_word_start(n)) return false;
        lexer->advance(lexer, false);
        while (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) {
          lexer->advance(lexer, false);
        }
        if (peek_nonspace(lexer) != '(') return false;
        lexer->result_symbol = MACRO_KW;
        return true;
      }
      if (second == 'u') {
        lexer->advance(lexer, false);
        int third = lexer->eof(lexer) ? 0 : lexer->lookahead;
        if (third == 't') {
          lexer->advance(lexer, false);
          if (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) return false;
          lexer->mark_end(lexer);
          if (!valid_symbols[MUT_KW]) return false;
          int n = peek_nonspace_any(lexer);
          if (n == '(' || (n != 0 && is_word_start(n))) {
            lexer->result_symbol = MUT_KW;
            return true;
          }
          return false;
        }
        if (third == 'l') {
          static const char rest[] = "ltishot";
          for (const char *p = rest; *p; p++) {
            if (lexer->eof(lexer) || lexer->lookahead != (unsigned char)*p) return false;
            lexer->advance(lexer, false);
          }
          if (!lexer->eof(lexer) && is_ident_cont(lexer->lookahead)) return false;
          lexer->mark_end(lexer);
          if (!valid_symbols[MULTISHOT_KW]) return false;
          lexer->result_symbol = MULTISHOT_KW;
          return true;
        }
      }
      return false;
    }
  }

  // Start of a bare body, after any same-line whitespace/comment extras.
  // Only an identifier/keyword start can begin an allowed bare statement;
  // this keeps `{` (braced block) and continuation operators (`==`, etc.)
  // available to the ordinary lexer.
  if (!error_recovery && (valid_symbols[BARE_START] || valid_symbols[LOOP_BARE_START])) {
    if (scanner->line_dirty || !is_ident_start(c)) {
      return false;
    }
    lexer->mark_end(lexer);
    char word[16];
    scan_word(lexer, word, (int)sizeof(word));
    if (valid_symbols[LOOP_BARE_START] &&
        (strcmp(word, "if") == 0 || strcmp(word, "while") == 0 ||
         strcmp(word, "for") == 0)) {
      lexer->result_symbol = LOOP_BARE_START;
      return true;
    }
    if (valid_symbols[LOOP_BARE_START] &&
        (strcmp(word, "simd") == 0 || strcmp(word, "par") == 0)) {
      // A prefixed nested loop (`simd for`/`par for`/`par simd for`) may
      // also start a bare loop body, but only when the whole prefix is
      // on the header line: skip horizontal whitespace only, never a
      // newline or a comment.  Otherwise fall through so the word can
      // still begin an ordinary bare assignment.
      char next_word[16];
      bool prefixed = false;
      while (!lexer->eof(lexer) && is_hspace(lexer->lookahead)) {
        lexer->advance(lexer, false);
      }
      scan_word(lexer, next_word, (int)sizeof(next_word));
      if (strcmp(next_word, "for") == 0) {
        prefixed = true;
      } else if (strcmp(word, "par") == 0 && strcmp(next_word, "simd") == 0) {
        while (!lexer->eof(lexer) && is_hspace(lexer->lookahead)) {
          lexer->advance(lexer, false);
        }
        scan_word(lexer, next_word, (int)sizeof(next_word));
        prefixed = strcmp(next_word, "for") == 0;
      }
      if (prefixed) {
        lexer->result_symbol = LOOP_BARE_START;
        return true;
      }
    }
    if (!valid_symbols[BARE_START] || is_disallowed_bare_keyword(word)) {
      return false;
    }
    if (word[0] != '$' && strcmp(word, "return") != 0 &&
        strcmp(word, "break") != 0 && strcmp(word, "continue") != 0) {
      if (!scan_bare_place_tail(lexer)) {
        return false;
      }
    }
    lexer->result_symbol = BARE_START;
    return true;
  }

  return false;
}
