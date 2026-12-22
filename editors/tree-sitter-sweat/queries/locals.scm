; Scopes
[
  (source_file)
  (block)
  (bare_body)
  (function_declaration)
  (short_function_declaration)
  (param_short_function_declaration)
  (macro_short_function_declaration)
  (closure_expression)
  (match_arm)
  (for_expression)
  (while_expression)
  (if_expression)
  (scope_expression)
  (with_expression)
] @local.scope

; Definitions
(parameter
  name: (identifier) @local.definition.parameter)

(short_parameter
  name: (identifier) @local.definition.parameter)

(short_parameter_untyped
  name: (identifier) @local.definition.parameter)

(short_parameter_mode_typed
  name: (identifier) @local.definition.parameter)

(closure_parameter
  (identifier) @local.definition.parameter)

(let_statement
  pattern: (pattern (identifier) @local.definition.var))

(var_statement
  name: (identifier) @local.definition.var)

(short_binding_statement
  name: (identifier) @local.definition.var)

(for_expression
  pattern: (pattern (identifier) @local.definition.var))

(function_signature
  name: (identifier) @local.definition.function)

(short_function_declaration
  name: (identifier) @local.definition.function)

(macro_short_function_declaration
  name: (identifier) @local.definition.function)

(param_short_function_declaration
  name: (identifier) @local.definition.function)

(struct_declaration
  name: (identifier) @local.definition.type)

(enum_declaration
  name: (identifier) @local.definition.type)

(trait_declaration
  name: (identifier) @local.definition.type)

(type_alias_declaration
  name: (identifier) @local.definition.type)

; References
(identifier) @local.reference
