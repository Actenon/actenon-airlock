//! SQL guard: decides from the AST, never from keywords in text.
//!
//! Functions are allowlisted. A denylist cannot name every file, network or
//! extension function, and a user-defined function can write from a `SELECT`.

use std::collections::BTreeSet;
use std::ops::ControlFlow;

use serde::Deserialize;
use sqlparser::ast::{
    Expr, ObjectName, ObjectNamePart, Query, SetExpr, Statement, TableFactor, Visit, Visitor,
};
use sqlparser::dialect::{Dialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};

use crate::error::{Error, Result};

const MAX_SQL_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialect {
    Postgres,
    Mysql,
    Sqlite,
}

impl SqlDialect {
    pub const ALL: [SqlDialect; 3] = [Self::Postgres, Self::Mysql, Self::Sqlite];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Sqlite => "sqlite",
        }
    }

    fn parser(self) -> &'static dyn Dialect {
        match self {
            Self::Postgres => &PostgreSqlDialect {},
            Self::Mysql => &MySqlDialect {},
            Self::Sqlite => &SQLiteDialect {},
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SqlGuard<'a> {
    pub dialect: SqlDialect,
    /// Write verbs permitted besides `SELECT`. Empty means read-only.
    pub write_verbs: &'a [String],
    /// Functions permitted besides the built-in side-effect-free set.
    pub allow_functions: &'a [String],
}

const WRITE_VERBS: [&str; 4] = ["INSERT", "UPDATE", "DELETE", "MERGE"];

/// Built-ins without side effects, file access or network access.
const SAFE_FUNCTIONS: &[&str] = &[
    // Aggregates and windows
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "total",
    "group_concat",
    "string_agg",
    "array_agg",
    "json_agg",
    "jsonb_agg",
    "json_object_agg",
    "jsonb_object_agg",
    "json_group_array",
    "json_group_object",
    "bool_and",
    "bool_or",
    "every",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "variance",
    "var_pop",
    "var_samp",
    "percentile_cont",
    "percentile_disc",
    "mode",
    "row_number",
    "rank",
    "dense_rank",
    "percent_rank",
    "cume_dist",
    "ntile",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "nth_value",
    // Strings
    "lower",
    "upper",
    "length",
    "char_length",
    "character_length",
    "octet_length",
    "trim",
    "ltrim",
    "rtrim",
    "btrim",
    "substr",
    "substring",
    "replace",
    "concat",
    "concat_ws",
    "left",
    "right",
    "lpad",
    "rpad",
    "reverse",
    "instr",
    "locate",
    "position",
    "strpos",
    "split_part",
    "initcap",
    "ascii",
    "chr",
    "char",
    "unicode",
    "hex",
    "md5",
    "sha1",
    "sha2",
    "sha256",
    "quote",
    "quote_literal",
    "quote_ident",
    "format",
    "printf",
    "regexp_replace",
    "regexp_match",
    "regexp_matches",
    "regexp_substr",
    "regexp_like",
    "starts_with",
    "to_char",
    "to_number",
    "like",
    "glob",
    // Numbers
    "abs",
    "ceil",
    "ceiling",
    "floor",
    "round",
    "trunc",
    "truncate",
    "mod",
    "power",
    "pow",
    "sqrt",
    "exp",
    "ln",
    "log",
    "log2",
    "log10",
    "sign",
    "greatest",
    "least",
    "width_bucket",
    "div",
    // Dates
    "now",
    "current_date",
    "current_time",
    "current_timestamp",
    "localtime",
    "localtimestamp",
    "date",
    "time",
    "datetime",
    "julianday",
    "strftime",
    "unixepoch",
    "date_trunc",
    "date_part",
    "extract",
    "age",
    "to_date",
    "to_timestamp",
    "make_date",
    "date_add",
    "date_sub",
    "datediff",
    "timestampdiff",
    "date_format",
    "year",
    "month",
    "day",
    "hour",
    "minute",
    "second",
    "week",
    "quarter",
    "dayofweek",
    "dayofmonth",
    "dayofyear",
    "last_day",
    "curdate",
    "curtime",
    "unix_timestamp",
    "from_unixtime",
    "str_to_date",
    // Conditionals, JSON, arrays
    "coalesce",
    "nullif",
    "ifnull",
    "iif",
    "if",
    "cast",
    "typeof",
    "pg_typeof",
    "json_extract",
    "json_extract_path",
    "json_extract_path_text",
    "jsonb_extract_path",
    "jsonb_extract_path_text",
    "json_unquote",
    "json_array",
    "json_object",
    "json_build_object",
    "jsonb_build_object",
    "json_build_array",
    "jsonb_build_array",
    "json_array_length",
    "jsonb_array_length",
    "json_type",
    "json_typeof",
    "jsonb_typeof",
    "json_valid",
    "to_json",
    "to_jsonb",
    "row_to_json",
    "json_each",
    "json_tree",
    "json_array_elements",
    "jsonb_array_elements",
    "json_array_elements_text",
    "jsonb_array_elements_text",
    "jsonb_each",
    "json_each_text",
    "jsonb_each_text",
    "jsonb_object_keys",
    "json_object_keys",
    "array_length",
    "array_position",
    "array_to_string",
    "string_to_array",
    "unnest",
    "cardinality",
    "generate_series",
    "any_value",
];

/// Catalog relations that expose password hashes or remote credentials.
const SENSITIVE_RELATIONS: &[&str] = &[
    "pg_authid",
    "pg_shadow",
    "pg_user_mapping",
    "pg_user_mappings",
    "pg_foreign_server",
    "pg_subscription",
    "pg_file_settings",
    "pg_hba_file_rules",
];

/// What a query does, independent of any policy.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SqlFacts {
    pub verbs: BTreeSet<String>,
    /// Functions outside the built-in safe set.
    pub functions: BTreeSet<String>,
    /// Constructs refused in every mode.
    pub hazards: BTreeSet<String>,
}

pub fn analyse(sql: &str, dialect: SqlDialect) -> Result<SqlFacts> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(Error::new("SQL_DENIED", "SQL text is too long"));
    }
    let mut facts = SqlFacts::default();
    // MySQL treats `\'` as an escaped quote only in some sql_modes, so where a
    // string ends depends on server configuration that is not visible here.
    if sql.contains('\0') || (dialect == SqlDialect::Mysql && sql.contains('\\')) {
        facts.hazards.insert("ambiguous escape character".into());
    }
    let tokens = Tokenizer::new(dialect.parser(), sql)
        .tokenize()
        .map_err(|error| Error::new("SQL_DENIED", format!("SQL does not tokenize: {error}")))?;
    // Engines disagree on nesting and on executable `/*! */` comments.
    let comment = tokens.iter().any(|token| {
        matches!(
            token,
            Token::Whitespace(
                Whitespace::SingleLineComment { .. } | Whitespace::MultiLineComment(_)
            )
        )
    });
    if comment {
        facts.hazards.insert("SQL comment".into());
    }
    let statements = Parser::new(dialect.parser())
        .with_recursion_limit(64)
        .with_tokens(tokens)
        .parse_statements()
        .map_err(|error| Error::new("SQL_DENIED", format!("SQL does not parse: {error}")))?;
    if statements.len() != 1 {
        facts
            .hazards
            .insert(format!("{} statements in one query", statements.len()));
    }
    let _ = statements.visit(&mut Collector { facts: &mut facts });
    Ok(facts)
}

pub fn validate_verbs(verbs: &[String]) -> Result<()> {
    for verb in verbs {
        if !WRITE_VERBS.contains(&verb.as_str()) {
            crate::fail!(
                "INVALID_POLICY",
                "write_verbs may only contain {WRITE_VERBS:?}, not '{verb}'"
            );
        }
    }
    Ok(())
}

impl SqlGuard<'_> {
    pub fn check(&self, sql: &str) -> Result<()> {
        let facts = analyse(sql, self.dialect)?;
        if let Some(hazard) = facts.hazards.first() {
            crate::fail!("SQL_DENIED", "SQL is not allowed: {hazard}");
        }
        for verb in &facts.verbs {
            if verb != "SELECT" && !self.write_verbs.contains(verb) {
                crate::fail!("SQL_DENIED", "{verb} is not allowed by this SQL policy");
            }
        }
        for function in &facts.functions {
            if !self.allow_functions.contains(function) {
                crate::fail!("SQL_DENIED", "function {function} is not on the allowlist");
            }
        }
        Ok(())
    }
}

struct Collector<'a> {
    facts: &'a mut SqlFacts,
}

impl Collector<'_> {
    fn hazard(&mut self, what: impl Into<String>) {
        self.facts.hazards.insert(what.into());
    }

    fn function(&mut self, name: &ObjectName) {
        match plain_name(name) {
            Some(function) if SAFE_FUNCTIONS.contains(&function.as_str()) => {}
            Some(function) => {
                self.facts.functions.insert(function);
            }
            None => {
                self.facts.functions.insert(name.to_string());
            }
        }
    }

    fn body(&mut self, body: &SetExpr) {
        match body {
            SetExpr::Select(select) => {
                if select.into.is_some() {
                    self.hazard("SELECT INTO");
                }
            }
            SetExpr::SetOperation { left, right, .. } => {
                self.body(left);
                self.body(right);
            }
            // Statements reach pre_visit_statement; the rest are reads.
            SetExpr::Query(_)
            | SetExpr::Values(_)
            | SetExpr::Insert(_)
            | SetExpr::Update(_)
            | SetExpr::Delete(_)
            | SetExpr::Merge(_)
            | SetExpr::Table(_) => {}
        }
    }
}

/// The lower-case name when it can only mean a built-in; `public.lower` and
/// `"LOWER"` name something else.
fn plain_name(name: &ObjectName) -> Option<String> {
    let mut parts = Vec::new();
    for part in &name.0 {
        let ObjectNamePart::Identifier(ident) = part else {
            return None;
        };
        let lower = ident.value.to_ascii_lowercase();
        if ident.quote_style.is_some() && lower != ident.value {
            return None;
        }
        parts.push(lower);
    }
    match parts.as_slice() {
        [function] => Some(function.clone()),
        [schema, function] if schema == "pg_catalog" => Some(function.clone()),
        _ => None,
    }
}

impl Visitor for Collector<'_> {
    type Break = ();

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<()> {
        let verb = match statement {
            Statement::Query(_) => "SELECT".to_string(),
            other => other
                .to_string()
                .split_whitespace()
                .next()
                .unwrap_or("UNKNOWN")
                .to_ascii_uppercase(),
        };
        self.facts.verbs.insert(verb);
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        if !query.locks.is_empty() {
            self.hazard("row locking");
        }
        if query.for_clause.is_some()
            || query.settings.is_some()
            || query.format_clause.is_some()
            || !query.pipe_operators.is_empty()
        {
            self.hazard("non-standard query clause");
        }
        self.body(&query.body);
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<()> {
        let name = relation
            .0
            .last()
            .map(|part| part.to_string().to_ascii_lowercase())
            .unwrap_or_default();
        let name = name.trim_matches(['"', '`', '[', ']', '\'']);
        // SQLite exposes PRAGMAs as `pragma_*` tables.
        if SENSITIVE_RELATIONS.contains(&name) || name.starts_with("pragma_") {
            self.hazard(format!("relation {name}"));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, table: &TableFactor) -> ControlFlow<()> {
        match table {
            TableFactor::Table {
                name, args: Some(_), ..
            }
            | TableFactor::Function { name, .. } => self.function(name),
            TableFactor::Table { .. }
            | TableFactor::Derived { .. }
            | TableFactor::NestedJoin { .. }
            | TableFactor::UNNEST { .. }
            // Its expression is visited as an ordinary function call.
            | TableFactor::TableFunction { .. } => {}
            _ => self.hazard("unsupported table expression"),
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
        if let Expr::Function(function) = expr {
            self.function(&function.name);
        }
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(dialect: SqlDialect) -> SqlGuard<'static> {
        SqlGuard {
            dialect,
            write_verbs: &[],
            allow_functions: &[],
        }
    }

    #[test]
    fn read_only_refuses_every_write_and_escape() {
        for sql in [
            "SELECT 1; DROP TABLE users;--",
            "SELECT 1; SELECT 2",
            "WITH d AS (DELETE FROM invoices RETURNING *) SELECT * FROM d",
            "WITH i AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM i",
            "WITH u AS (UPDATE t SET a = 1 RETURNING *) SELECT * FROM u",
            "SELECT * FROM (WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d) x",
            "SEL/**/ECT 1",
            "SELECT 1 /*! ; DROP TABLE t */",
            "SELECT 1 -- hi",
            "COPY users TO PROGRAM 'id'",
            "COPY users FROM '/etc/passwd'",
            "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
            "DETACH DATABASE pwn",
            "PRAGMA writable_schema = 1",
            "SELECT * FROM pragma_database_list",
            "SELECT * FROM pragma_table_info('users')",
            "LOAD 'evil.so'",
            "SELECT load_extension('/tmp/evil')",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_catalog.pg_read_file('/etc/passwd')",
            "SELECT \"pg_read_file\"('/etc/passwd')",
            "SELECT * FROM pg_ls_dir('.')",
            "SELECT lo_import('/etc/passwd')",
            "SELECT count(*) FILTER (WHERE pg_sleep(9) IS NULL) FROM t",
            "SELECT 1 FROM t ORDER BY pg_read_file('/etc/passwd')",
            "SELECT public.lower('x')",
            "SELECT * INTO pwned FROM users",
            "SELECT * FROM users UNION SELECT * INTO x FROM y",
            "SELECT * FROM users FOR UPDATE",
            "SELECT * FROM pg_catalog.pg_shadow",
            "EXPLAIN ANALYZE DELETE FROM t",
            "SET ROLE postgres",
            "DO $$ BEGIN PERFORM 1; END $$",
            "CALL do_it()",
            "BEGIN",
            "VACUUM",
            "SELECT 1\0",
            "",
            ";",
            "not sql at all",
        ] {
            for dialect in SqlDialect::ALL {
                assert!(guard(dialect).check(sql).is_err(), "{dialect:?} {sql:?}");
            }
        }
        let quote = "SELECT '\\'; DROP TABLE t; SELECT '";
        assert!(guard(SqlDialect::Mysql).check(quote).is_err());
    }

    #[test]
    fn read_only_allows_real_queries() {
        for sql in [
            "SELECT id, lower(name) FROM users WHERE id = $1 ORDER BY name LIMIT 10",
            "WITH r AS (SELECT * FROM t) SELECT count(*), max(a) FROM r GROUP BY b HAVING count(*) > 1",
            "SELECT * FROM a JOIN b ON a.id = b.a_id WHERE b.note = 'DELETE; DROP TABLE x; --'",
            "SELECT a FROM t UNION ALL SELECT b FROM u",
            "SELECT CASE WHEN a IS NULL THEN 0 ELSE CAST(a AS INTEGER) END FROM t",
        ] {
            guard(SqlDialect::Postgres).check(sql).unwrap();
        }
        guard(SqlDialect::Sqlite)
            .check("SELECT * FROM users WHERE id = ?")
            .unwrap();
        guard(SqlDialect::Mysql)
            .check("SELECT `id` FROM `users` WHERE id = ?")
            .unwrap();
    }

    #[test]
    fn write_mode_is_limited_to_named_verbs() {
        let verbs = ["INSERT".to_string()];
        let guard = SqlGuard {
            write_verbs: &verbs,
            ..guard(SqlDialect::Postgres)
        };
        guard.check("INSERT INTO t (a) VALUES ($1)").unwrap();
        for sql in [
            "DELETE FROM t",
            "DROP TABLE t",
            "WITH d AS (DELETE FROM t RETURNING *) INSERT INTO u SELECT * FROM d",
            "INSERT INTO t VALUES (1); INSERT INTO t VALUES (2)",
            "INSERT INTO t SELECT pg_read_file('/etc/passwd')",
        ] {
            assert!(guard.check(sql).is_err(), "{sql}");
        }
        assert!(validate_verbs(&["DROP".to_string()]).is_err());
    }
}
