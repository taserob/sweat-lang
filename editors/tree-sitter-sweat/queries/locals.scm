; Scopes
[
  (source_file)
  (block)
  (function_declaration)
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

(closure_parameter
  (identifier) @local.definition.parameter)

(let_statement
  pattern: (pattern (identifier) @local.definition.var))

(var_statement
  name: (identifier) @local.definition.var)

(for_expression
  pattern: (pattern (identifier) @local.definition.var))

(function_signature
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
