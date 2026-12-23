; Comments
(doc_comment) @comment.documentation
(line_comment) @comment
(block_comment) @comment

; Attributes
(attribute
  "@" @punctuation.special
  name: (_) @attribute)

; Declarations
(module_declaration
  name: (scoped_identifier) @module)

(function_signature
  name: (identifier) @function)

(short_function_declaration
  name: (identifier) @function)

(param_short_function_declaration
  name: (identifier) @function)

(type_function_declaration
  name: (identifier) @type.definition)

(struct_declaration
  name: (identifier) @type.definition)

(enum_declaration
  name: (identifier) @type.definition)

(error_declaration
  name: (identifier) @type.definition)

(trait_declaration
  name: (identifier) @type.definition)

(type_alias_declaration
  name: (identifier) @type.definition)

(effect_declaration
  name: (identifier) @type.definition)

(macro_declaration
  name: (identifier) @function.macro)

(macro_invocation
  name: (identifier) @function.macro)

(item_macro_invocation
  name: (identifier) @function.macro)

(macro_short_function_declaration
  name: (identifier) @function)

(const_declaration
  name: (identifier) @constant)

(enum_variant
  name: (identifier) @constructor)

(field_declaration
  name: (identifier) @property)

(parameter
  name: (identifier) @variable.parameter)

(short_parameter
  name: (identifier) @variable.parameter)

(short_parameter_untyped
  name: (identifier) @variable.parameter)

(short_parameter_mode_typed
  name: (identifier) @variable.parameter)

(macro_parameters
  (identifier) @variable.parameter)

(short_binding_statement
  name: (identifier) @variable)

(var_statement
  name: (identifier) @variable)

(let_statement
  pattern: (pattern (identifier) @variable))

; Calls & fields
(postfix_expression
  function: (primary_expression (identifier) @function.call))

(postfix_expression
  field: (identifier) @property)

(named_argument
  name: (identifier) @variable.parameter)

; Types
((identifier) @type.builtin
  (#match? @type.builtin "^(Int|I8|I16|I32|I64|ISize|U8|U16|U32|U64|USize|F32|F64|Bool|Char|String|Bytes|Unit|Never|RawPtr|IoError|List|Option|Result|Box|Weak|Map|Set|Deque|BinaryHeap)$"))

(type_path
  (scoped_identifier) @type)

; Literals
(integer_literal) @number
(float_literal) @number.float
(boolean_literal) @boolean
(char_literal) @character
(string_literal) @string
(raw_string_literal) @string
(multiline_string_literal) @string
(byte_string_literal) @string
(escape_sequence) @string.escape

(string_interpolation
  "{" @punctuation.special
  "}" @punctuation.special)

; Effects
[
  "unsafe"
  "async"
  "io"
  "fails"
  "drops"
] @keyword.modifier

; Keywords.  The "for" capture also matches the single-token contextual
; prefixes (`simd for`, `par for`, `par simd for` -- see FOR_PREFIX in
; grammar.js), so a whole prefix highlights as one keyword; elsewhere
; `par`/`simd` stay ordinary identifiers.
[
  "module"
  "use"
  "as"
  "fn"
  "struct"
  "enum"
  "error"
  "trait"
  "impl"
  "for"
  "type"
  "const"
  "let"
  "var"
  "effect"
  "macro"
  "extern"
  "export"
  "resource"
  "test"
  "where"
  "requires"
  "ensures"
  "example"
  "assert"
  "comptime"
  "param"
  "asm!"
] @keyword

[
  "pub"
  "pkg"
  "ref"
  "inout"
  "mut"
  "multishot"
  "dyn"
] @keyword.modifier

[
  "if"
  "else"
  "match"
  "while"
  "loop"
  "in"
  "break"
  (continue_statement)
  "return"
  "fail"
  "try"
  "with"
  "scope"
  "select"
  "default"
  "spawn"
  "perform"
  "handle"
] @keyword.control

[
  "self"
  "Self"
] @variable.builtin

; Statement-only postfix updates
(postfix_statement
  operator: (postfix_operator) @operator)

; Operators & punctuation
[
  "->"
  ".."
  "..="
  "=="
  "!="
  "<="
  ">="
  "&&"
  "||"
  "+="
  "-="
  "*="
  "/="
  "%="
  ":="
  "<<"
  ">>"
  "="
  "+"
  "-"
  "*"
  "/"
  "%"
  "<"
  ">"
  "!"
  "&"
  "|"
  "^"
  "?"
] @operator

[
  "("
  ")"
  "["
  "]"
  "{"
  "}"
] @punctuation.bracket

[
  "."
  ","
  ":"
  ";"
] @punctuation.delimiter

(type_query "@" @punctuation.special)
(reflection_expression "@" @punctuation.special)
[
  "type_of" "field_type" "field" "field_offset" "field_count" "field_names"
  "embed_str" "embed_bytes" "params" "attributes" "dump" "variants" "methods"
  "type_name" "size_of" "align_of" "layout_hash" "compile_error"
] @function.builtin
