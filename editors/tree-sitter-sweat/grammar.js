/**
 * @file Tree-sitter grammar for Sweat (.swt)
 * @license MIT
 */

/// <reference types="tree-sitter-cli/dsl" />
// @ts-check

const PREC = {
  ELSE: 1,
  OR: 2,
  AND: 3,
  COMPARE: 4,
  RANGE: 5,
  BIT_OR: 6,
  BIT_XOR: 7,
  BIT_AND: 8,
  SHIFT: 9,
  ADD: 10,
  MUL: 11,
  UNARY: 12,
  POSTFIX: 13,
};

const STRING_ESCAPE = /\\([\\"nrt0]|u\{[0-9A-Fa-f]{1,6}\})/;

// Keywords reserved by the compiler lexer.  They are valid only where the
// grammar has a literal token; anywhere an identifier is expected they must
// not be accepted as names (contextual words such as `comptime`, `handle`,
// `macro`, `param`, `error`, `mut`, `val`, and `old`/`result` are not here;
// the GAP-22 names `scope`/`dyn`/`pkg` stay reserved for their literal
// rules and are aliased to identifiers in _name -- see _ctx_name below).
const RESERVED_WORDS = [
  'as', 'async', 'assert', 'break', 'const', 'continue', 'default', 'defer',
  'effect', 'else', 'enum', 'ensures', 'example', 'export', 'extern', 'fail',
  'fails', 'false', 'fn', 'for', 'if', 'impl', 'in', 'inout', 'io', 'let',
  'loop', 'match', 'module', 'pkg', 'pub', 'ref', 'requires',
  'resource', 'return', 'scope', 'select', 'self', 'Self', 'spawn', 'struct',
  'test', 'trait', 'true', 'type', 'unsafe', 'use', 'var', 'where', 'while', 'with',
];

const PARAM_MODE = $ => choice('ref', 'inout', alias($._mut_kw, 'mut'));
// Contextual loop prefixes are a single token including `for`, so the
// whole sequence must stay on one physical line (only `[ \t]+` between
// words and no extras can intervene inside a token).  Aliased to `for`
// so prefixed and plain loops share one shape.  Elsewhere `par`/`simd`
// lex as ordinary identifiers: this token is valid only where a `for`
// expression may start, and it loses to the identifier token when the
// following words are not `for` on the same line.  The trailing
// whitespace class is the word boundary after `for` (tree-sitter token
// regexes have no assertions); a valid loop always has whitespace
// there, and consuming one character is harmless (`_header_line`
// follows the token).
const FOR_PREFIX = $ => alias(token(choice(
  /par[ \t]+simd[ \t]+for[ \t\r\n]/,
  /(?:par|simd)[ \t]+for[ \t\r\n]/,
)), 'for');
const NAME = $ => choice($._name, alias($._bare_macro_placeholder, $.identifier));
// A template may contain adjacent short statements before the call site is known.
const TEMPLATE_VAR = $ => alias($._template_zero_var, $.var_statement);

module.exports = grammar({
  name: 'sweat',

  extras: $ => [
    $.line_comment,
    $.doc_comment,
    $.block_comment,
    $._nl,
    $._ws,
  ],

  word: $ => $.identifier,

  reserved: {
    global: $ => [...RESERVED_WORDS, $.legacy_pass_keyword],
  },

  externals: $ => [
    $._eol,
    $._nl,
    $._ws,
    $._short_guard,
    $._block_comment,
    $.postfix_operator,
    $._header_line,
    $._bare_start,
    $._loop_bare_start,
    $._bare_end,
    $._bare_macro_placeholder,
    $._invalid_else,
    $._macro_eol,
    $.multiline_string_literal,
    $._literal_nl,
    $._multiline_raw_string,
    $._multiline_byte_string,
    $._stmt_end,
    $._comptime_kw,
    $._comptime_fn_kw,
    $._handle_kw,
    $._macro_kw,
    $._param_kw,
    $._error_kw,
    $._mut_kw,
    $._multishot_kw,
    $._macro_bare_end,
    $._comptime_block_kw,
    $._zero_name,
    $._template_zero_name,
  ],

  conflicts: $ => [
    [$.type_path],
    [$._constructor_pattern, $._literal],
    [$.effect_list],
    [$._path_segment, $.primary_expression],
    [$.effect, $.unsafe_expression],
    [$.primary_expression, $._constructor_pattern],
    [$.if_expression],
    [$.where_clause],
    [$.effect, $._path_segment],
    [$._bare_expression, $._expression],
    [$._nested_bare_expression, $._nested_expression],
    [$.while_expression],
    [$.for_expression],
    [$.macro_short_function_declaration, $.primary_expression],
    [$.effect, $._path_segment, $.primary_expression],
    [$.error_declaration],
    [$._macro_if_expression],
    [$._macro_while_expression],
    [$._macro_for_expression],
    [$._macro_if_expression, $.if_expression],
    [$._loop_body, $._macro_loop_body],
    [$._nested_if_expression],
    [$.scope_expression, $._ctx_name],
    [$.dyn_type, $._ctx_name],
    [$._nested_while_expression],
    [$._nested_for_expression],
  ],

  rules: {
    source_file: $ => seq(
      optional($.module_declaration),
      repeat($.use_declaration),
      repeat($._item),
    ),

    module_declaration: $ => seq(
      repeat($.attribute),
      'module',
      field('name', $.scoped_identifier),
    ),

    use_declaration: $ => seq(
      repeat($.attribute),
      optional($.visibility),
      'use',
      choice(
        seq(field('path', $.scoped_identifier), 'as', field('alias', $._name)),
        seq(field('path', $.scoped_identifier), '(', commaSep1($.use_item), optional(','), ')'),
        field('path', $.scoped_identifier),
        seq(field('path', $.string_literal), 'as', field('alias', $._name)),
      ),
    ),

    use_item: $ => seq(
      field('name', $._path_segment),
      optional(seq('as', field('alias', $._name))),
    ),

    attribute: $ => seq(
      '@',
      field('name', $._path_segment),
      optional(seq('(', optional($.attribute_arguments), ')')),
    ),

    attribute_arguments: $ => commaSep1(choice(
      seq($._attribute_identifier, '=', choice($.string_literal, $._attribute_identifier, $.integer_literal, $.boolean_literal)),
      seq($._attribute_identifier, '(', optional($.attribute_arguments), ')'),
      $._attribute_identifier,
      $.string_literal,
      $.integer_literal,
    )),

    _attribute_identifier: $ => choice(
      $.identifier,
      alias('io', $.identifier),
      alias('Self', $.identifier),
      alias('unsafe', $.identifier),
      alias('test', $.identifier),
    ),

    visibility: $ => seq(
      'pub',
      optional(seq('(', 'pkg', ')')),
    ),

    _item: $ => seq(
      repeat($.attribute),
      choice(
        $.test_declaration,
        $.export_declaration,
        $.extern_block,
        seq(
          optional(seq($.visibility, repeat($.attribute))),
          choice(
            $.function_declaration,
            $.comptime_function_declaration,
            $.short_function_declaration,
            $.param_short_function_declaration,
            $.struct_declaration,
            $.enum_declaration,
            $.error_declaration,
            $.trait_declaration,
            $.impl_declaration,
            $.type_alias_declaration,
            $.type_function_declaration,
            $.const_declaration,
            $.param_declaration,
            $.static_declaration,
            $.effect_declaration,
            $.macro_declaration,
            $.macro_invocation,
            $.item_macro_invocation,
          ),
        ),
      ),
    ),

    function_declaration: $ => seq(
      $.function_signature,
      field('body', $.block),
    ),

    comptime_function_declaration: $ => seq(
      alias($._comptime_fn_kw, 'comptime'),
      $.function_signature,
      field('body', $.block),
    ),

    short_function_declaration: $ => seq(
      field('name', $._name),
      $._short_guard,
      field('parameters', choice($.short_parameters, alias($._unary_short_parameter, $.short_parameter))),
      optional(seq('->', field('return_type', $._type))),
      '=',
      field('body', $.short_function_body),
    ),

    param_short_function_declaration: $ => seq(
      field('name', alias($._param_kw, $.identifier)),
      field('parameters', choice(
        $.short_parameters,
        $.short_parameter_untyped,
        $.short_parameter_mode_typed,
      )),
      $._short_guard,
      optional(seq('->', field('return_type', $._type))),
      '=',
      field('body', $.short_function_body),
    ),

    short_parameter_untyped: $ => seq(
      optional(choice('ref', 'inout')),
      field('name', NAME($)),
    ),

    short_parameter_mode_typed: $ => seq(
      choice('ref', 'inout'),
      field('name', NAME($)),
      ':',
      field('type', $._type),
    ),

    short_parameters: $ => seq(
      '(',
      $._short_guard,
      optional(seq(commaSep1($.short_parameter), optional(','))),
      ')',
    ),

    _unary_short_parameter: $ => seq(
      optional(choice('ref', 'inout')),
      field('name', NAME($)),
      optional(seq(':', field('type', $._type))),
    ),

    short_parameter: $ => seq(
      optional(PARAM_MODE($)),
      field('name', NAME($)),
      optional(seq(':', field('type', $._type))),
    ),

    short_function_body: $ => seq(
      $._short_body_unit,
      repeat(seq(';', $._short_body_unit)),
      optional(';'),
      $._eol,
    ),

    _short_body_unit: $ => choice(
      $._short_semi_required,
      seq(
        $._short_self_terminating,
        repeat($._short_self_terminating),
        optional($._short_semi_required),
      ),
    ),

    _short_self_terminating: $ => prec(1, choice(
      $.let_statement,
      $.var_statement,
      TEMPLATE_VAR($),
      $.short_binding_statement,
      $.assignment_statement,
      $.if_expression,
      $.match_expression,
      $.while_expression,
      $.for_expression,
      $.loop_expression,
      $.scope_expression,
      $.with_expression,
      $.select_expression,
      $.unsafe_expression,
      $.handle_expression,
      $.comptime_expression,
      $.postfix_statement,
    )),

    _short_semi_required: $ => prec(1, choice(
      $.return_statement,
      $.fail_statement,
      $.break_statement,
      $.continue_statement,
      $.assert_statement,
      $.defer_statement,
      $.perform_expression,
      $.closure_expression,
      $.else_expression,
      $.binary_expression,
      $.unary_expression,
      $.postfix_expression,
      $.macro_invocation,
      $.primary_expression,
    )),

    function_signature: $ => seq(
      'fn',
      field('name', NAME($)),
      optional($.type_parameters),
      optional(seq('(', optional($.parameters), ')')),
      optional($.effect_list),
      optional(seq('->', field('return_type', $._type))),
      optional($.where_clause),
    ),

    test_declaration: $ => seq(
      'test',
      field('name', $.string_literal),
      field('body', $.block),
    ),

    export_declaration: $ => seq(
      'export',
      optional($.string_literal),
      $.function_signature,
      field('body', $.block),
    ),

    struct_declaration: $ => seq(
      optional('resource'),
      'struct',
      field('name', NAME($)),
      optional($.type_parameters),
      optional($.where_clause),
      '{',
      repeat($._struct_member),
      '}',
    ),

    _struct_member: $ => seq(
      repeat($.attribute),
      optional($.visibility),
      choice(
        $.function_declaration,
        seq(
          alias($._struct_field_declaration, $.field_declaration),
          optional(choice(',', ';')),
        ),
      ),
    ),

    _struct_field_declaration: $ => seq(
      field('name', NAME($)),
      ':',
      field('type', $._type),
      optional(seq('=', field('default', $._expression))),
    ),

    field_declaration: $ => seq(
      field('name', NAME($)),
      ':',
      field('type', $._type),
    ),

    error_declaration: $ => seq(
      alias($._error_kw, 'error'),
      field('name', NAME($)),
      optional($.type_parameters),
      optional($.where_clause),
      optional(seq('{', repeat($._struct_member), '}')),
    ),

    enum_declaration: $ => seq(
      optional('resource'),
      'enum',
      field('name', NAME($)),
      optional($.type_parameters),
      optional($.where_clause),
      '{',
      repeat($.enum_variant),
      '}',
    ),

    enum_variant: $ => seq(
      repeat($.attribute),
      field('name', NAME($)),
      optional(seq(
        '(',
        choice(
          commaSep1($.field_declaration),
          commaSep1($._type),
        ),
        optional(','),
        ')',
      )),
    ),

    trait_declaration: $ => seq(
      optional('unsafe'),
      'trait',
      field('name', NAME($)),
      optional($.type_parameters),
      optional(seq(':', $.trait_bounds)),
      optional($.where_clause),
      '{',
      repeat($._trait_member),
      '}',
    ),

    _trait_member: $ => seq(
      repeat($.attribute),
      optional($.visibility),
      choice(
        $.associated_type,
        seq($.function_signature, optional(choice(';', field('body', $.block)))),
      ),
    ),

    associated_type: $ => seq(
      'type',
      field('name', NAME($)),
      optional(seq('=', field('type', $._type))),
    ),

    impl_declaration: $ => seq(
      optional('unsafe'),
      'impl',
      optional($.type_parameters),
      choice(
        seq(field('trait', $._type), 'for', field('type', $._type)),
        field('type', $._type),
      ),
      optional($.where_clause),
      '{',
      repeat($._impl_member),
      '}',
    ),

    _impl_member: $ => seq(
      repeat($.attribute),
      optional($.visibility),
      choice($.associated_type, $.function_declaration),
    ),

    type_function_declaration: $ => seq(
      alias($._comptime_fn_kw, 'comptime'), 'fn', field('name', NAME($)),
      '(', commaSep1(seq(NAME($), ':', 'type')), optional(','), ')',
      '->', 'type', field('body', $.type_block),
    ),

    type_block: $ => seq('{', choice($._type, $.type_if), optional(';'), '}'),

    type_if: $ => seq(
      'if', field('condition', $._expression), $.type_block,
      'else', choice($.type_block, $.type_if),
    ),

    type_alias_declaration: $ => seq(
      'type',
      field('name', NAME($)),
      optional($.type_parameters),
      '=',
      field('type', $._type),
    ),

    const_declaration: $ => seq('const', $._typed_initializer),

    param_declaration: $ => seq(
      alias($._param_kw, 'param'),
      $._typed_initializer,
      optional(seq('where', field('condition', $._expression))),
    ),

    static_declaration: $ => seq(
      'var',
      field('name', NAME($)),
      ':',
      field('type', $._type),
      optional(seq('=', field('value', $._expression))),
    ),

    _typed_initializer: $ => seq(
      field('name', NAME($)),
      ':',
      field('type', $._type),
      '=',
      field('value', $._expression),
    ),

    effect_declaration: $ => seq(
      'effect',
      field('name', NAME($)),
      optional($.type_parameters),
      '{',
      repeat(seq(optional($.visibility), $.function_signature)),
      '}',
    ),

    macro_declaration: $ => seq(
      alias($._macro_kw, 'macro'),
      field('name', NAME($)),
      optional(seq('(', optional($.macro_parameters), ')')),
      field('body', alias($._macro_block, $.block)),
    ),

    _macro_item: $ => seq(
      repeat($.attribute),
      optional(seq($.visibility, repeat($.attribute))),
      choice(
        $.function_declaration,
        $.comptime_function_declaration,
        $.param_short_function_declaration,
        $.struct_declaration,
        $.enum_declaration,
        $.error_declaration,
        $.trait_declaration,
        $.impl_declaration,
        $.type_alias_declaration,
        $.type_function_declaration,
        $.const_declaration,
        $.param_declaration,
        $.effect_declaration,
        $.macro_declaration,
      ),
    ),

    _macro_block: $ => seq(
      '{',
      repeat($.contract_clause),
      repeat(seq(choice($._statement, TEMPLATE_VAR($), $.block, $.macro_short_function_declaration, $._macro_item), optional(';'))),
      '}',
    ),

    macro_short_function_declaration: $ => seq(
      repeat($.attribute),
      optional(seq($.visibility, repeat($.attribute))),
      field('name', NAME($)),
      field('parameters', choice($.macro_short_parameters, alias($._unary_short_parameter, $.short_parameter))),
      optional(seq('->', field('return_type', $._type))),
      '=',
      field('body', $.macro_short_function_body),
    ),

    macro_short_parameters: $ => seq(
      '(',
      optional(seq(commaSep1($.short_parameter), optional(','))),
      ')',
    ),

    macro_short_function_body: $ => seq(
      $._short_body_unit,
      repeat(seq(';', $._short_body_unit)),
      optional(';'),
      $._macro_eol,
    ),

    macro_parameters: $ => seq(commaSep1(NAME($)), optional(',')),

    extern_block: $ => seq(
      'extern',
      field('abi', $.string_literal),
      '{',
      repeat($._extern_member),
      '}',
    ),

    _extern_member: $ => seq(
      repeat($.attribute),
      optional($.visibility),
      choice(
        seq(
          'fn',
          field('name', $._name),
          '(',
          optional(seq(commaSep1($.field_declaration), optional(seq(',', '...')))),
          optional(','),
          ')',
          optional(seq('->', field('return_type', $._type))),
        ),
        alias($._extern_struct_declaration, $.struct_declaration),
      ),
    ),

    _extern_struct_declaration: $ => seq(
      'struct',
      field('name', NAME($)),
      '{',
      repeat(seq(
        repeat($.attribute),
        optional($.visibility),
        $.field_declaration,
      )),
      '}',
    ),

    type_parameters: $ => seq('[', commaSep1($.type_parameter), optional(','), ']'),

    type_parameter: $ => choice(
      seq('effect', $._name),
      seq($._name, optional(seq(':', $.trait_bounds))),
    ),

    trait_bounds: $ => sep1($.type_path, '+'),

    where_clause: $ => seq('where', commaSep1($.where_predicate), optional(',')),

    where_predicate: $ => seq($._type, ':', $.trait_bounds),

    parameters: $ => seq(commaSep1($.parameter), optional(',')),

    parameter: $ => seq(
      optional(PARAM_MODE($)),
      choice(
        'self',
        seq(field('name', NAME($)), ':', field('type', $._type)),
      ),
    ),

    effect_list: $ => seq(
      $.effect,
      repeat(seq(optional(','), $.effect)),
      optional(','),
    ),

    effect: $ => choice(
      'unsafe',
      'async',
      'io',
      seq('fails', field('error_type', $._type)),
      seq('drops', '(', 'io', ')'),
      $._path_segment,
    ),

    _type: $ => choice(
      $.type_query,
      $.function_type,
      $.array_type,
      $.tuple_type,
      $.dyn_type,
      $.type_path,
    ),

    function_type: $ => seq(
      'fn',
      '(',
      optional(seq(commaSep1($._type), optional(','))),
      ')',
      optional($.effect_list),
      '->',
      $._type,
    ),

    array_type: $ => seq('[', $._type, ';', $._nested_expression, ']'),

    tuple_type: $ => seq('(', commaSep1($._type), optional(','), ')'),

    dyn_type: $ => seq('dyn', choice($.function_type, $.type_path)),

    type_path: $ => seq(
      $.scoped_identifier,
      optional($.generic_arguments),
    ),

    generic_arguments: $ => seq('[', commaSep1(choice($._type, 'async')), optional(','), ']'),

    scoped_identifier: $ => sep1($._path_segment, '.'),

    _path_segment: $ => choice($._name, 'io', 'Self'),

    block: $ => seq(
      '{',
      repeat($.contract_clause),
      repeat(seq($._statement, optional($._stmt_end), optional(';'))),
      '}',
    ),

    contract_clause: $ => choice(
      seq('requires', $._expression),
      seq('ensures', $._expression),
      seq('example', choice($.block, $._expression)),
    ),

    _statement: $ => choice(
      $.let_statement,
      $.var_statement,
      $.short_binding_statement,
      $.return_statement,
      $.fail_statement,
      $.break_statement,
      $.continue_statement,
      $.assert_statement,
      $.defer_statement,
      $.assignment_statement,
      $.postfix_statement,
      $._expression,
    ),

    let_statement: $ => seq(
      'let',
      field('pattern', $.pattern),
      optional(seq(':', field('type', $._type))),
      '=',
      field('value', $._expression),
    ),

    var_statement: $ => seq(
      'var',
      choice(field('name', alias($._zero_name, $.identifier)), seq(
        field('name', NAME($)),
        optional(seq(':', field('type', $._type))),
        '=',
        field('value', $._expression),
      )),
    ),

    _template_zero_var: $ => seq('var', field('name', alias($._template_zero_name, $.identifier))),

    short_binding_statement: $ => seq(
      field('name', choice($._name, alias($._bare_macro_placeholder, $.identifier))),
      ':=',
      field('value', $._expression),
    ),

    return_statement: $ => prec.right(seq('return', optional($._expression))),

    fail_statement: $ => prec.right(seq('fail', $._expression)),

    break_statement: $ => prec.right(seq('break', optional($._expression))),

    continue_statement: _ => 'continue',

    postfix_statement: $ => prec.right(PREC.POSTFIX, seq(
      field('target', $._bare_expression),
      field('operator', $.postfix_operator),
    )),

    _bare_expression: $ => choice(
      $.binary_expression,
      $.unary_expression,
      $.postfix_expression,
      $.perform_expression,
      $.closure_expression,
      $.primary_expression,
    ),

    bare_assignment_statement: $ => prec.right(seq(
      field('left', $._bare_expression),
      choice(
        seq(field('operator', '='), field('right', $._bare_expression)),
        repeat1(seq(
          field('operator', choice('+=', '-=', '*=', '/=', '%=')),
          field('right', $._bare_expression),
        )),
      ),
    )),

    bare_return_statement: $ => prec.right(seq('return', choice(
      seq($._bare_expression, $._bare_end),
      $._bare_end,
    ))),

    bare_break_statement: _ => 'break',

    bare_body: $ => seq(
      $._bare_start,
      choice(
        seq($.bare_assignment_statement, $._bare_end),
        seq($.postfix_statement, $._bare_end),
        $.bare_return_statement,
        seq($.bare_break_statement, $._bare_end),
        seq($.continue_statement, $._bare_end),
        seq(alias($._bare_macro_placeholder, $.identifier), $._bare_end),
      ),
    ),

    _loop_body: $ => choice(
      $.block,
      $.bare_body,
      seq($._loop_bare_start, choice($.if_expression, $.while_expression, $.for_expression)),
    ),

    _macro_bare_body: $ => seq(
      $._bare_start,
      choice(
        seq($.bare_assignment_statement, $._macro_bare_end),
        seq($.postfix_statement, $._macro_bare_end),
        seq('return', choice(
          seq($._bare_expression, $._macro_bare_end),
          $._macro_bare_end,
        )),
        seq($.bare_break_statement, $._macro_bare_end),
        seq($.continue_statement, $._macro_bare_end),
        seq(alias($._bare_macro_placeholder, $.identifier), $._macro_bare_end),
      ),
    ),

    _macro_loop_body: $ => choice(
      $.block,
      alias($._macro_bare_body, $.bare_body),
      seq($._loop_bare_start, choice(
        alias($._macro_if_expression, $.if_expression),
        alias($._macro_while_expression, $.while_expression),
        alias($._macro_for_expression, $.for_expression),
      )),
    ),

    _macro_if_expression: $ => seq(
      'if',
      $._header_line,
      choice(
        seq('let', $.pattern, '=', $._expression),
        $._expression,
      ),
      choice(
        seq(
          field('consequence', $.block),
          optional(seq('else', $._header_line, field('alternative', choice(
            alias($._macro_if_expression, $.if_expression), $.block, alias($._macro_bare_body, $.bare_body))))),
        ),
        seq(
          field('consequence', alias($._macro_bare_body, $.bare_body)),
          optional(';'),
          optional(seq('else', $._header_line, field('alternative', choice(
            alias($._macro_if_expression, $.if_expression), $.block, alias($._macro_bare_body, $.bare_body))))),
        ),
      ),
    ),

    _macro_while_expression: $ => seq(
      'while',
      $._header_line,
      choice(
        seq('let', $.pattern, '=', $._expression),
        $._expression,
      ),
      field('body', $._macro_loop_body),
      optional(seq('else', $._invalid_else)),
    ),

    _macro_for_expression: $ => seq(
      choice('for', FOR_PREFIX($)),
      $._header_line,
      field('pattern', $.pattern),
      'in',
      field('iterator', $._for_iterator),
      field('body', $._macro_loop_body),
      optional(seq('else', $._invalid_else)),
    ),

    _for_iterator: $ => choice($._expression, seq('inout', $._for_place)),

    _for_place: $ => choice(
      alias($._for_place_atom, $.primary_expression),
      alias($._for_place_postfix, $.postfix_expression),
    ),

    _for_place_atom: $ => choice(
      $._path_segment,
      'self',
      seq('(', $._for_place, ')'),
    ),

    _for_place_postfix: $ => prec.left(choice(
      seq(field('object', $._for_place), '[', field('index', $._nested_expression), ']'),
      seq(field('object', $._for_place), '.', field('field', $._path_segment)),
    )),

    macro_invocation: $ => prec(PREC.POSTFIX, seq(
      field('name', choice($._name, alias($._bare_macro_placeholder, $.identifier))),
      '!',
      '(',
      optional(seq(commaSep1($._macro_argument), optional(','))),
      ')',
    )),

    item_macro_invocation: $ => seq(
      field('name', choice($._name, alias($._bare_macro_placeholder, $.identifier))),
      '(',
      optional(seq(commaSep1($._macro_argument), optional(','))),
      ')',
    ),

    _macro_argument: $ => seq(
      $._macro_short_body_unit,
      repeat(seq(';', $._macro_short_body_unit)),
      optional(';'),
    ),

    _macro_short_body_unit: $ => choice(
      $._macro_short_semi_required,
      seq(
        $._macro_short_self_terminating,
        repeat($._macro_short_self_terminating),
        optional($._macro_short_semi_required),
      ),
    ),

    _macro_short_self_terminating: $ => prec(1, choice(
      $.let_statement,
      $.var_statement,
      TEMPLATE_VAR($),
      $.short_binding_statement,
      $.assignment_statement,
      alias($._macro_if_expression, $.if_expression),
      $.match_expression,
      alias($._macro_while_expression, $.while_expression),
      alias($._macro_for_expression, $.for_expression),
      $.loop_expression,
      $.scope_expression,
      $.with_expression,
      $.select_expression,
      $.unsafe_expression,
      $.handle_expression,
      $.comptime_expression,
      $.postfix_statement,
    )),

    _macro_short_semi_required: $ => prec(1, choice(
      $.return_statement,
      $.fail_statement,
      $.break_statement,
      $.continue_statement,
      $.assert_statement,
      $.defer_statement,
      $.perform_expression,
      $.closure_expression,
      $.else_expression,
      $.binary_expression,
      $.unary_expression,
      $.postfix_expression,
      $.macro_invocation,
      $.primary_expression,
    )),

    _macro_statement: $ => choice(
      $.return_statement,
      $.break_statement,
      $.continue_statement,
      $.assignment_statement,
      $.postfix_statement,
      $.let_statement,
      $.var_statement,
      $.short_binding_statement,
    ),

    assert_statement: $ => seq('assert', $._expression),
    defer_statement: $ => seq('defer', $._statement),

    assignment_statement: $ => prec.right(seq(
      field('left', $._expression),
      choice(
        seq(field('operator', '='), field('right', $._expression)),
        repeat1(seq(
          field('operator', choice('+=', '-=', '*=', '/=', '%=')),
          field('right', $._expression),
        )),
      ),
    )),

    _expression: $ => choice(
      $.macro_invocation,
      $.if_expression,
      $.match_expression,
      $.while_expression,
      $.for_expression,
      $.loop_expression,
      $.scope_expression,
      $.with_expression,
      $.select_expression,
      $.unsafe_expression,
      $.comptime_expression,
      $.handle_expression,
      $.perform_expression,
      $.closure_expression,
      $.binary_expression,
      $.unary_expression,
      $.else_expression,
      $.postfix_expression,
      $.primary_expression,
    ),

    // Expressions inside `()`/`[]` suppress newline statement separators in
    // the compiler lexer, so a `comptime` block may start on the next line
    // there.  Crossing a `{...}` returns to statement-depth expressions.
    _nested_expression: $ => choice(
      $.macro_invocation,
      alias($._nested_if_expression, $.if_expression),
      alias($._nested_match_expression, $.match_expression),
      alias($._nested_while_expression, $.while_expression),
      alias($._nested_for_expression, $.for_expression),
      $.loop_expression,
      $.scope_expression,
      alias($._nested_with_expression, $.with_expression),
      $.select_expression,
      $.unsafe_expression,
      alias($._nested_comptime_expression, $.comptime_expression),
      $.handle_expression,
      alias($._nested_perform_expression, $.perform_expression),
      alias($._nested_closure_expression, $.closure_expression),
      alias($._nested_binary_expression, $.binary_expression),
      alias($._nested_unary_expression, $.unary_expression),
      alias($._nested_else_expression, $.else_expression),
      alias($._nested_postfix_expression, $.postfix_expression),
      $.primary_expression,
    ),

    _nested_bare_expression: $ => choice(
      alias($._nested_binary_expression, $.binary_expression),
      alias($._nested_unary_expression, $.unary_expression),
      alias($._nested_postfix_expression, $.postfix_expression),
      alias($._nested_perform_expression, $.perform_expression),
      alias($._nested_closure_expression, $.closure_expression),
      $.primary_expression,
    ),

    _nested_comptime_expression: $ => seq(
      alias(choice($._comptime_kw, $._comptime_block_kw), 'comptime'),
      field('body', choice($.block, $._nested_expression)),
    ),

    _nested_if_expression: $ => seq(
      'if',
      $._header_line,
      choice(
        seq('let', $.pattern, '=', $._nested_expression),
        $._nested_expression,
      ),
      choice(
        seq(
          field('consequence', $.block),
          optional(seq('else', $._header_line, field('alternative', choice(
            alias($._nested_if_expression, $.if_expression), $.block, $.bare_body)))),
        ),
        seq(
          field('consequence', $.bare_body),
          optional(';'),
          optional(seq('else', $._header_line, field('alternative', choice(
            alias($._nested_if_expression, $.if_expression), $.block, $.bare_body)))),
        ),
      ),
    ),

    _nested_match_expression: $ => seq(
      'match',
      field('value', $._nested_expression),
      '{',
      repeat($.match_arm),
      '}',
    ),

    _nested_while_expression: $ => seq(
      'while',
      $._header_line,
      choice(
        seq('let', $.pattern, '=', $._nested_expression),
        $._nested_expression,
      ),
      field('body', $._loop_body),
      optional(seq('else', $._invalid_else)),
    ),

    _nested_for_expression: $ => seq(
      choice('for', FOR_PREFIX($)),
      $._header_line,
      field('pattern', $.pattern),
      'in',
      field('iterator', $._nested_for_iterator),
      field('body', $._loop_body),
      optional(seq('else', $._invalid_else)),
    ),

    _nested_for_iterator: $ => choice(
      $._nested_expression,
      seq('inout', $._for_place),
    ),

    _nested_with_expression: $ => seq(
      'with', $._nested_expression, 'as', $.pattern, field('body', $.block),
    ),

    _nested_perform_expression: $ => seq('perform', $._nested_expression),

    _nested_closure_expression: $ => prec.right(seq(
      'fn',
      '(',
      optional(seq(commaSep1($.closure_parameter), optional(','))),
      ')',
      optional($.effect_list),
      optional(seq('->', $._type)),
      choice($.block, $._nested_expression),
    )),

    _nested_else_expression: $ => prec.right(PREC.ELSE, seq(
      $._nested_bare_expression,
      'else',
      choice($.block, $._nested_expression),
    )),

    _nested_binary_expression: $ => choice(
      ...binaryOperatorRules($, $._nested_expression),
    ),

    _nested_unary_expression: $ => prec.right(PREC.UNARY, seq(
      field('operator', choice('!', '-', 'ref', 'spawn', 'try')),
      field('operand', $._nested_expression),
    )),

    _nested_postfix_expression: $ => choice(
      prec.left(PREC.POSTFIX, seq(
        field('function', $._nested_expression),
        '(',
        optional(seq(commaSep1($.argument), optional(','))),
        ')',
      )),
      prec.left(PREC.POSTFIX, seq(
        field('object', $._nested_expression),
        '[',
        field('index', $._nested_expression),
        ']',
      )),
      prec.left(PREC.POSTFIX, seq(
        field('object', $._nested_expression),
        '.',
        choice(
          field('field', $._path_segment),
          $.generic_arguments,
        ),
      )),
      prec.left(PREC.POSTFIX, seq($._nested_expression, '?')),
    ),

    if_expression: $ => seq(
      'if',
      $._header_line,
      choice(
        seq('let', $.pattern, '=', $._expression),
        $._expression,
      ),
      choice(
        seq(
          field('consequence', $.block),
          optional(seq('else', $._header_line, field('alternative', choice($.if_expression, $.block, $.bare_body)))),
        ),
        seq(
          field('consequence', $.bare_body),
          optional(';'),
          optional(seq('else', $._header_line, field('alternative', choice($.if_expression, $.block, $.bare_body)))),
        ),
      ),
    ),

    match_expression: $ => seq(
      'match',
      field('value', $._expression),
      '{',
      repeat($.match_arm),
      '}',
    ),

    match_arm: $ => seq(
      field('pattern', $.pattern),
      optional(seq('if', field('guard', $._expression))),
      field('body', $.block),
    ),

    while_expression: $ => seq(
      'while',
      $._header_line,
      choice(
        seq('let', $.pattern, '=', $._expression),
        $._expression,
      ),
      field('body', $._loop_body),
      optional(seq('else', $._invalid_else)),
    ),

    for_expression: $ => seq(
      choice('for', FOR_PREFIX($)),
      $._header_line,
      field('pattern', $.pattern),
      'in',
      field('iterator', $._for_iterator),
      field('body', $._loop_body),
      optional(seq('else', $._invalid_else)),
    ),

    loop_expression: $ => seq('loop', field('body', $.block)),

    scope_expression: $ => seq('scope', optional(seq('|', $._name, '|')), field('body', $.block)),

    with_expression: $ => seq('with', $._expression, 'as', $.pattern, field('body', $.block)),

    select_expression: $ => seq(
      'select',
      '{',
      repeat($.select_arm),
      '}',
    ),

    select_arm: $ => choice(
      seq('default', $.block),
      seq($.pattern, '=', $._expression, $.block),
      seq($._expression, $.block),
    ),

    unsafe_expression: $ => seq('unsafe', field('body', $.block)),



    type_query: $ => choice(
      seq('@', 'type_of', '(', $._nested_expression, ')'),
      seq('@', 'field_type', '(', $._type, ',', $._field_key, ')'),
      seq('@', 'element_type', '(', $._type, ')'),
    ),

    _field_key: $ => choice($.string_literal, $._name),

    reflection_expression: $ => choice(
      seq('@', choice('type_name', 'size_of', 'align_of', 'field_count', 'field_names', 'layout_hash', 'len_of', 'variants', 'methods'), '(', $._type, ')'),
      seq('@', 'params', '(', $._type, ',', $._field_key, ')'),
      seq('@', 'attributes', '(', $._type, optional(seq(',', $._field_key)), ')'),
      seq('@', 'embed_str', '(', $.string_literal, ')'),
      seq('@', 'embed_bytes', '(', $.string_literal, optional(seq(',', $.string_literal)), ')'),
      seq('@', 'dump', '(', $._nested_expression, ')'),
      seq('@', 'field_offset', '(', $._type, ',', $._field_key, ')'),
      seq('@', 'field', '(', $._nested_expression, ',', $._field_key, ')'),
      seq('@', 'compile_error', '(', $.string_literal, ')'),
    ),

    comptime_expression: $ => seq(alias($._comptime_kw, 'comptime'), field('body', choice($.block, $._expression))),

    handle_expression: $ => prec.right(seq(
      alias($._handle_kw, 'handle'),
      field('body', $.block),
      repeat1(seq(
        'with',
        optional(alias($._multishot_kw, 'multishot')),
        field('effect', $._type),
        optional(alias($._multishot_kw, 'multishot')),
        field('handler', $.handler_block),
      )),
    )),

    handler_block: $ => seq('{', repeat($.handler_clause), '}'),

    handler_clause: $ => seq(
      optional('fn'),
      field('name', $._path_segment),
      '(',
      optional(seq(commaSep1($.closure_parameter), optional(','))),
      ')',
      optional(seq('->', $._type)),
      field('body', $.block),
    ),

    perform_expression: $ => seq('perform', $._expression),

    closure_expression: $ => prec.right(seq(
      'fn',
      '(',
      optional(seq(commaSep1($.closure_parameter), optional(','))),
      ')',
      optional($.effect_list),
      optional(seq('->', $._type)),
      choice($.block, $._expression),
    )),

    closure_parameter: $ => seq(
      optional(PARAM_MODE($)),
      NAME($),
      optional(seq(':', $._type)),
    ),

    else_expression: $ => prec.right(PREC.ELSE, seq(
      $._bare_expression,
      'else',
      choice($.block, $._expression),
    )),

    binary_expression: $ => choice(
      ...binaryOperatorRules($, $._expression),
    ),

    unary_expression: $ => prec.right(PREC.UNARY, seq(
      field('operator', choice('!', '-', 'ref', 'spawn', 'try')),
      field('operand', $._expression),
    )),

    postfix_expression: $ => choice(
      prec.left(PREC.POSTFIX, seq(
        field('function', $._expression),
        '(',
        optional(seq(commaSep1($.argument), optional(','))),
        ')',
      )),
      prec.left(PREC.POSTFIX, seq(
        field('object', $._expression),
        '[',
        field('index', $._nested_expression),
        ']',
      )),
      prec.left(PREC.POSTFIX, seq(
        field('object', $._expression),
        '.',
        choice(
          field('field', $._path_segment),
          $.generic_arguments,
        ),
      )),
      prec.left(PREC.POSTFIX, seq($._expression, '?')),
    ),

    argument: $ => choice(
      $.named_argument,
      seq('..', $._nested_expression),
      seq(optional(choice('inout', alias($._mut_kw, 'mut'))), $._nested_expression),
    ),

    named_argument: $ => seq(
      field('name', $._name),
      ':',
      field('value', $._nested_expression),
    ),

    primary_expression: $ => choice(
      $.reflection_expression,
      $._name,
      alias($._bare_macro_placeholder, $.identifier),
      'self',
      'Self',
      alias('io', $.identifier),
      // `old` and `result` are keywords only inside `ensures`; elsewhere
      // they are ordinary identifiers (SPEC 6.3).
      $.asm_expression,
      $._literal,
      seq('(', ')'),
      seq('(', choice('inout', alias($._mut_kw, 'mut')), $._nested_expression, ')'),
      seq('(', $._nested_expression, ')'),
      seq('(', $._nested_expression, ',', commaSep1($._nested_expression), optional(','), ')'),
      $.array_literal,
    ),

    asm_expression: $ => seq('asm!', '(', optional(commaSep1($._nested_expression)), ')'),

    array_literal: $ => seq(
      '[',
      optional(choice(
        seq($._nested_expression, ';', $._nested_expression),
        seq(commaSep1($._nested_expression), optional(',')),
      )),
      ']',
    ),

    pattern: $ => sep1($._constructor_pattern, '|'),

    _constructor_pattern: $ => choice(
      seq(
        '.',
        field('variant', $._name),
        optional(seq(
          '(',
          choice(
            commaSep1(seq($._name, ':', $.pattern)),
            commaSep1($.pattern),
          ),
          optional(','),
          ')',
        )),
      ),
      $._literal,
      seq('-', $.integer_literal),
      choice($._name, alias($._bare_macro_placeholder, $.identifier)),
      seq('(', commaSep1($.pattern), optional(','), ')'),
    ),

    _literal: $ => choice(
      $.integer_literal,
      $.float_literal,
      $.string_literal,
      alias($._raw_string_inline, $.raw_string_literal),
      alias($._multiline_raw_string, $.raw_string_literal),
      $.multiline_string_literal,
      alias($._byte_string_inline, $.byte_string_literal),
      alias($._multiline_byte_string, $.byte_string_literal),
      $.char_literal,
      $.boolean_literal,
    ),

    boolean_literal: _ => choice('true', 'false'),

    // The compiler has no octal literal: `0o...` is rejected (E0008,
    // unknown suffix after `0`), so there is deliberately no 0o alternative.
    integer_literal: _ => token(choice(
      /0[xX][0-9A-Fa-f][0-9A-Fa-f_]*(i8|i16|i32|i64|u8|u16|u32|u64|usize|isize)?/,
      /0[bB][01][01_]*(i8|i16|i32|i64|u8|u16|u32|u64|usize|isize)?/,
      /[0-9][0-9_]*(i8|i16|i32|i64|u8|u16|u32|u64|usize|isize)?/,
    )),

    // SPEC.md requires a dot, but the compiler lexer also accepts a
    // suffix-only float (`1f64`): scan_number leaves the digits decimal
    // and a following f32/f64 suffix marks the literal floating. Match
    // the compiler; a bare exponent (`1e5`) is not a source float.
    float_literal: _ => token(choice(
      /[0-9][0-9_]*\.[0-9][0-9_]*([eE][+-]?[0-9_]+)?(f32|f64)?/,
      /[0-9][0-9_]*(f32|f64)/,
    )),

    char_literal: $ => seq(
      "'",
      choice(
        /\\([\\'nrt0]|u\{[0-9A-Fa-f]{1,6}\})/,
        /[^'\\\r\n]/,
        $._literal_nl,
      ),
      "'",
    ),

    _byte_string_inline: _ => token(seq(
      'b',
      choice(
        hashDelimitedString(),
        seq('"', repeat(choice(STRING_ESCAPE, /[^"\\\r\n]+/)), '"'),
      ),
    )),

    _raw_string_inline: _ => token(choice(
      seq(optional('r'), hashDelimitedString()),
      /r"[^"\r\n]*"/,
    )),

    string_literal: $ => seq(
      '"',
      repeat(choice(
        $.escape_sequence,
        $.string_interpolation,
        $.string_content,
        $._literal_nl,
      )),
      '"',
    ),

    string_content: _ => token.immediate(prec(1, /[^"\\{}\r\n]+/)),

    escape_sequence: _ => token.immediate(choice(
      STRING_ESCAPE,
      '{{',
      '}}',
    )),

    string_interpolation: $ => seq(
      '{',
      $._expression,
      '}',
    ),

    _name: $ => choice($.identifier, alias($._ctx_name, $.identifier)),

    // GAP-22 contextual names: `scope`/`dyn`/`pkg` stay in
    // RESERVED_WORDS (so the `scope { }`, `dyn Trait`, and `pub(pkg)`
    // literal rules keep their keyword tokens), but every _name
    // position also accepts them as identifiers, like `io`/`Self` in
    // _path_segment.
    _ctx_name: $ => choice('scope', 'dyn', 'pkg'),

    identifier: _ => /\$?[A-Za-z_][A-Za-z0-9_]*/,

    legacy_pass_keyword: _ => 'pass',

    doc_comment: _ => token(prec(2, /\/\/\/[^\r\n]*/)),

    line_comment: _ => token(prec(1, /\/\/[^\r\n]*/)),

    block_comment: $ => $._block_comment,
  },
});

// Tree-sitter tokens cannot backreference the opening delimiter. Cover one
// to eight hashes (the compiler lexer accepts any count; the external
// scanner already handles arbitrary counts for multiline raw/byte strings,
// so only this inline pattern is capped). An interior quote can be
// followed only by a shorter run of hashes.
function hashDelimitedString() {
  return choice(...[1, 2, 3, 4, 5, 6, 7, 8].map(count => {
    const hashes = '#'.repeat(count);
    return new RegExp(`${hashes}"[^"\\r\\n]*("#{0,${count - 1}}([^"#\\r\\n][^"\\r\\n]*)?)*"${hashes}`);
  }));
}

/**
 * Comparison (`== != < <= > >=`) and range (`.. ..=`) operators are
 * non-associative in the compiler (chained comparisons are E0210).
 * Tree-sitter's DSL has no `prec.nonassoc` (verified: the CLI raises
 * `TypeError: prec.nonassoc is not a function`), so they keep `prec.left`
 * here and chained forms parse left-associatively for highlighting;
 * the compiler remains the authority that rejects them. Revisit if a
 * future tree-sitter adds nonassociative precedence.
 *
 * @param {GrammarSymbols<string>} $
 * @param {RuleOrLiteral} operand
 */
function binaryOperatorRules($, operand) {
  return [
    ['||', PREC.OR],
    ['&&', PREC.AND],
    ['==', PREC.COMPARE],
    ['!=', PREC.COMPARE],
    ['<', PREC.COMPARE],
    ['<=', PREC.COMPARE],
    ['>', PREC.COMPARE],
    ['>=', PREC.COMPARE],
    ['..', PREC.RANGE],
    ['..=', PREC.RANGE],
    ['|', PREC.BIT_OR],
    ['^', PREC.BIT_XOR],
    ['&', PREC.BIT_AND],
    ['<<', PREC.SHIFT],
    ['>>', PREC.SHIFT],
    ['+', PREC.ADD],
    ['-', PREC.ADD],
    ['*', PREC.MUL],
    ['/', PREC.MUL],
    ['%', PREC.MUL],
  ].map(([op, p]) =>
    prec.left(/** @type {number} */ (p), seq(
      field('left', operand),
      field('operator', /** @type {string} */ (op)),
      field('right', operand),
    ))
  );
}

/**
 * @param {RuleOrLiteral} rule
 * @param {string} separator
 */
function sep1(rule, separator) {
  return seq(rule, repeat(seq(separator, rule)));
}

/**
 * @param {RuleOrLiteral} rule
 */
function commaSep1(rule) {
  return sep1(rule, ',');
}
