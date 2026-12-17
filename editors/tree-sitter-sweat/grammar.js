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

module.exports = grammar({
  name: 'sweat',

  extras: $ => [
    /\s/,
    $.line_comment,
    $.doc_comment,
    $.block_comment,
  ],

  word: $ => $.identifier,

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
      optional($.visibility),
      'use',
      choice(
        seq(field('path', $.scoped_identifier), 'as', field('alias', $.identifier)),
        seq(field('path', $.scoped_identifier), '(', commaSep1($.use_item), optional(','), ')'),
        field('path', $.scoped_identifier),
        seq(field('path', $.string_literal), 'as', field('alias', $.identifier)),
      ),
    ),

    use_item: $ => seq(
      field('name', $._path_segment),
      optional(seq('as', field('alias', $.identifier))),
    ),

    attribute: $ => seq(
      '@',
      field('name', $._path_segment),
      optional(seq('(', optional($.attribute_arguments), ')')),
    ),

    attribute_arguments: $ => commaSep1(choice(
      seq($.identifier, '=', choice($.string_literal, $.identifier, $.integer_literal, $.boolean_literal)),
      seq($.identifier, '(', optional($.attribute_arguments), ')'),
      $.identifier,
      $.string_literal,
      $.integer_literal,
    )),

    visibility: $ => seq(
      'pub',
      optional(seq('(', 'pkg', ')')),
    ),

    _item: $ => seq(
      repeat($.attribute),
      choice(
        $.test_declaration,
        $.bench_declaration,
        $.export_declaration,
        $.extern_block,
        seq(
          optional($.visibility),
          choice(
            $.function_declaration,
            $.struct_declaration,
            $.enum_declaration,
            $.error_declaration,
            $.trait_declaration,
            $.impl_declaration,
            $.type_alias_declaration,
            $.type_function_declaration,
            $.const_declaration,
            $.static_declaration,
            $.effect_declaration,
            $.macro_declaration,
          ),
        ),
      ),
    ),

    function_declaration: $ => seq(
      $.function_signature,
      field('body', $.block),
    ),

    function_signature: $ => seq(
      'fn',
      field('name', $.identifier),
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

    bench_declaration: $ => seq(
      'bench',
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
      field('name', $.identifier),
      optional($.type_parameters),
      optional($.where_clause),
      '{',
      repeat($._struct_member),
      '}',
    ),

    _struct_member: $ => seq(
      repeat($.attribute),
      optional($.visibility),
      choice($.function_declaration, seq($.field_declaration, optional(','))),
    ),

    field_declaration: $ => seq(
      field('name', $.identifier),
      ':',
      field('type', $._type),
    ),

    error_declaration: $ => seq(
      'error',
      field('name', $.identifier),
      optional($.type_parameters),
      optional($.where_clause),
      optional(seq('{', repeat($._struct_member), '}')),
    ),

    enum_declaration: $ => seq(
      optional('resource'),
      'enum',
      field('name', $.identifier),
      optional($.type_parameters),
      optional($.where_clause),
      '{',
      repeat($.enum_variant),
      '}',
    ),

    enum_variant: $ => seq(
      repeat($.attribute),
      field('name', $.identifier),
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
      field('name', $.identifier),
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
        seq($.function_signature, optional(field('body', $.block))),
      ),
    ),

    associated_type: $ => seq(
      'type',
      field('name', $.identifier),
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
      'comptime', 'fn', field('name', $.identifier),
      '(', commaSep1(seq($.identifier, ':', 'type')), optional(','), ')',
      '->', 'type', field('body', $.type_block),
    ),

    type_block: $ => seq('{', choice($._type, $.type_if), optional(';'), '}'),

    type_if: $ => seq(
      'if', field('condition', $._expression), $.type_block,
      'else', choice($.type_block, $.type_if),
    ),

    type_alias_declaration: $ => seq(
      'type',
      field('name', $.identifier),
      optional($.type_parameters),
      '=',
      field('type', $._type),
    ),

    const_declaration: $ => seq(
      'const',
      field('name', $.identifier),
      ':',
      field('type', $._type),
      '=',
      field('value', $._expression),
    ),

    static_declaration: $ => seq(
      choice('static', 'var'),
      field('name', $.identifier),
      ':',
      field('type', $._type),
      '=',
      field('value', $._expression),
    ),

    effect_declaration: $ => seq(
      'effect',
      field('name', $.identifier),
      optional($.type_parameters),
      '{',
      repeat(seq(optional($.visibility), $.function_signature)),
      '}',
    ),

    macro_declaration: $ => seq(
      'macro',
      field('name', $.identifier),
      optional(seq('(', optional($.parameters), ')')),
      field('body', $.block),
    ),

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
          field('name', $.identifier),
          '(',
          optional(seq(commaSep1($.field_declaration), optional(seq(',', '...')))),
          optional(','),
          ')',
          optional(seq('->', field('return_type', $._type))),
        ),
        $.struct_declaration,
      ),
    ),

    type_parameters: $ => seq('[', commaSep1($.type_parameter), optional(','), ']'),

    type_parameter: $ => choice(
      seq('effect', $.identifier),
      seq($.identifier, optional(seq(':', $.trait_bounds))),
    ),

    trait_bounds: $ => sep1($.type_path, '+'),

    where_clause: $ => seq('where', commaSep1($.where_predicate), optional(',')),

    where_predicate: $ => seq($._type, ':', $.trait_bounds),

    parameters: $ => seq(commaSep1($.parameter), optional(',')),

    parameter: $ => seq(
      optional(choice('ref', 'inout')),
      choice(
        'self',
        seq(field('name', $.identifier), ':', field('type', $._type)),
      ),
    ),

    effect_list: $ => repeat1($.effect),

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

    array_type: $ => seq('[', $._type, ';', $._expression, ']'),

    tuple_type: $ => seq('(', commaSep1($._type), optional(','), ')'),

    dyn_type: $ => seq('dyn', choice($.function_type, $.type_path)),

    type_path: $ => seq(
      $.scoped_identifier,
      optional($.generic_arguments),
    ),

    generic_arguments: $ => seq('[', commaSep1(choice($._type, 'async')), optional(','), ']'),

    scoped_identifier: $ => sep1($._path_segment, '.'),

    _path_segment: $ => choice($.identifier, 'io', 'Self'),

    block: $ => seq(
      '{',
      repeat($.contract_clause),
      repeat($._statement),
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
      $.return_statement,
      $.fail_statement,
      $.break_statement,
      $.continue_statement,
      $.assert_statement,
      $.assignment_statement,
      $._expression,
    ),

    let_statement: $ => seq(
      choice('let', 'val'),
      field('pattern', $.pattern),
      optional(seq(':', field('type', $._type))),
      '=',
      field('value', $._expression),
    ),

    var_statement: $ => seq(
      'var',
      field('name', $.identifier),
      optional(seq(':', field('type', $._type))),
      '=',
      field('value', $._expression),
    ),

    return_statement: $ => prec.right(seq('return', optional($._expression))),

    fail_statement: $ => prec.right(seq('fail', $._expression)),

    break_statement: $ => prec.right(seq('break', optional($._expression))),

    continue_statement: _ => 'continue',

    assert_statement: $ => seq('assert', $._expression),

    assignment_statement: $ => prec.right(seq(
      field('left', $._expression),
      field('operator', choice('=', '+=', '-=', '*=', '/=', '%=')),
      field('right', $._expression),
    )),

    _expression: $ => choice(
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

    if_expression: $ => seq(
      'if',
      choice(
        seq('let', $.pattern, '=', $._expression),
        $._expression,
      ),
      field('consequence', $.block),
      optional(seq('else', field('alternative', choice($.if_expression, $.block)))),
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
      choice(
        seq('let', $.pattern, '=', $._expression),
        $._expression,
      ),
      field('body', $.block),
    ),

    for_expression: $ => seq(
      'for',
      field('pattern', $.pattern),
      'in',
      field('iterator', $._expression),
      field('body', $.block),
    ),

    loop_expression: $ => seq('loop', field('body', $.block)),

    scope_expression: $ => seq('scope', optional(seq('|', $.identifier, '|')), field('body', $.block)),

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

    comptime_expression: $ => seq('comptime', field('body', choice($.block, $.if_expression, $.for_expression))),

    type_query: $ => choice(
      seq('@', 'type_of', '(', $._expression, ')'),
      seq('@', 'field_type', '(', $._type, ',', $._field_key, ')'),
    ),

    _field_key: $ => choice($.string_literal, $.identifier),

    reflection_expression: $ => choice(
      seq('@', choice('type_name', 'size_of', 'align_of', 'field_count', 'field_names', 'layout_hash', 'variants', 'methods'), '(', $._type, ')'),
      seq('@', 'params', '(', $._type, ',', $._field_key, ')'),
      seq('@', 'attributes', '(', $._type, optional(seq(',', $._field_key)), ')'),
      seq('@', 'embed_str', '(', $.string_literal, ')'),
      seq('@', 'embed_bytes', '(', $.string_literal, optional(seq(',', $.string_literal)), ')'),
      seq('@', 'dump', '(', $._expression, ')'),
      seq('@', 'field_offset', '(', $._type, ',', $._field_key, ')'),
      seq('@', 'field', '(', $._expression, ',', $._field_key, ')'),
      seq('@', 'compile_error', '(', $.string_literal, ')'),
    ),

    handle_expression: $ => seq('handle', $._expression, field('body', $.block)),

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
      optional(choice('ref', 'inout')),
      $.identifier,
      optional(seq(':', $._type)),
    ),

    else_expression: $ => prec.right(PREC.ELSE, seq(
      $._expression,
      'else',
      choice($.block, $._expression),
    )),

    binary_expression: $ => choice(
      ...[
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
          field('left', $._expression),
          field('operator', /** @type {string} */ (op)),
          field('right', $._expression),
        ))
      ),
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
        field('index', $._expression),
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
      seq('..', $._expression),
      seq(optional('inout'), $._expression),
    ),

    named_argument: $ => seq(
      field('name', $.identifier),
      ':',
      field('value', $._expression),
    ),

    primary_expression: $ => choice(
      $.reflection_expression,
      $.identifier,
      'self',
      'Self',
      'result',
      seq('old', '(', $._expression, ')'),
      $.asm_expression,
      $._literal,
      seq('(', ')'),
      seq('(', 'inout', $._expression, ')'),
      seq('(', $._expression, ')'),
      seq('(', $._expression, ',', commaSep1($._expression), optional(','), ')'),
      $.array_literal,
    ),

    asm_expression: $ => seq('asm!', '(', optional(commaSep1($._expression)), ')'),

    array_literal: $ => seq(
      '[',
      optional(choice(
        seq($._expression, ';', $._expression),
        seq(commaSep1($._expression), optional(',')),
      )),
      ']',
    ),

    pattern: $ => sep1($._constructor_pattern, '|'),

    _constructor_pattern: $ => choice(
      seq(
        '.',
        field('variant', $.identifier),
        optional(seq(
          '(',
          choice(
            commaSep1(seq($.identifier, ':', $.pattern)),
            commaSep1($.pattern),
          ),
          optional(','),
          ')',
        )),
      ),
      $._literal,
      seq('-', $.integer_literal),
      $.identifier,
      seq('(', commaSep1($.pattern), optional(','), ')'),
    ),

    _literal: $ => choice(
      $.integer_literal,
      $.float_literal,
      $.string_literal,
      $.raw_string_literal,
      $.multiline_string_literal,
      $.byte_string_literal,
      $.char_literal,
      $.boolean_literal,
    ),

    boolean_literal: _ => choice('true', 'false'),

    integer_literal: _ => token(choice(
      /0[xX][0-9A-Fa-f][0-9A-Fa-f_]*(i8|i16|i32|i64|u8|u16|u32|u64|usize|isize)?/,
      /0[bB][01][01_]*(i8|i16|i32|i64|u8|u16|u32|u64|usize|isize)?/,
      /0[oO][0-7][0-7_]*(i8|i16|i32|i64|u8|u16|u32|u64|usize|isize)?/,
      /[0-9][0-9_]*(i8|i16|i32|i64|u8|u16|u32|u64|usize|isize)?/,
    )),

    float_literal: _ => token(
      /[0-9][0-9_]*\.[0-9][0-9_]*([eE][+-]?[0-9_]+)?(f32|f64)?/,
    ),

    char_literal: _ => token(seq(
      "'",
      choice(
        /\\([\\"'nrt0]|u\{[0-9A-Fa-f]+\})/,
        /[^'\\]/,
      ),
      "'",
    )),

    byte_string_literal: _ => token(seq(
      'b"',
      repeat(choice(
        /\\([\\"'nrt0]|x[0-9A-Fa-f]{2})/,
        /[^"\\]+/,
      )),
      '"',
    )),

    raw_string_literal: _ => token(choice(
      /r###"[^"]*("([^#]|#[^#]|##[^#])[^"]*)*"###/,
      /r##"[^"]*("([^#]|#[^#])[^"]*)*"##/,
      /r#"[^"]*("[^#][^"]*)*"#/,
      /r"[^"]*"/,
    )),

    multiline_string_literal: _ => token(seq(
      '"""',
      repeat(choice(/[^"]+/, /"[^"]/, /""[^"]/)),
      '"""',
    )),

    string_literal: $ => seq(
      '"',
      repeat(choice(
        $.escape_sequence,
        $.string_interpolation,
        $.string_content,
      )),
      '"',
    ),

    string_content: _ => token.immediate(prec(1, /[^"\\{}]+/)),

    escape_sequence: _ => token.immediate(choice(
      /\\([\\"'nrt0]|u\{[0-9A-Fa-f]+\})/,
      '{{',
      '}}',
    )),

    string_interpolation: $ => seq(
      '{',
      $._expression,
      '}',
    ),

    identifier: _ => /[A-Za-z_][A-Za-z0-9_]*/,

    doc_comment: _ => token(prec(2, /\/\/\/[^\n]*/)),

    line_comment: _ => token(prec(1, /\/\/[^\n]*/)),

    block_comment: _ => token(seq(
      '/*',
      /[^*]*\*+([^/*][^*]*\*+)*/,
      '/',
    )),
  },
});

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
