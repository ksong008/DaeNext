pub const PARSER_AST_BASIC: &str = "config/parser/ast_basic.json";
pub const SCHEMA_DEFAULT_PATCH: &str = "config/schema/default_patch.json";
pub const INCLUDE_MERGER: &str = "config/include/merger.json";
pub const MARSHAL_EXAMPLE_ROUNDTRIP: &str = "config/marshal/example_roundtrip.json";
pub const OUTLINE_EXPORT_OUTLINE: &str = "config/outline/export_outline.json";

pub const CONFIG_GOLDEN_FIXTURES: &[&str] = &[
    PARSER_AST_BASIC,
    SCHEMA_DEFAULT_PATCH,
    INCLUDE_MERGER,
    MARSHAL_EXAMPLE_ROUNDTRIP,
    OUTLINE_EXPORT_OUTLINE,
];

#[cfg(test)]
#[path = "fixtures/tests.rs"]
mod tests;
