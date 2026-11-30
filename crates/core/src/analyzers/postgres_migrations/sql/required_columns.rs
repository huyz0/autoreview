use std::collections::BTreeMap;
use std::ops::Range;

use super::{Token, Tokens};

type Table = Vec<String>;
pub(crate) type ExistingTables = BTreeMap<Table, Range<usize>>;

pub(crate) struct Addition {
    pub column: Range<usize>,
    pub prior_table: Range<usize>,
}

pub(crate) fn existing_tables(schema: &str) -> ExistingTables {
    let mut tables = BTreeMap::new();
    for stmt in &statements(schema) {
        if let Some((table, end)) = created_table(stmt) {
            tables.insert(table, stmt[0].start..end);
        } else {
            changed_tables(stmt, &mut tables);
        }
    }
    tables
}

pub(crate) fn required_additions(source: &str, tables: &mut ExistingTables) -> Vec<Addition> {
    let mut findings = Vec::new();
    for stmt in &statements(source) {
        if let Some((table, actions)) = alter_table(stmt) {
            if let Some(anchor) = tables.get(&table) {
                for action in split_actions(actions) {
                    if required_addition(action) {
                        if let (Some(start), Some(end)) = (action.first(), action.last()) {
                            findings.push(Addition {
                                column: start.start..end.end,
                                prior_table: anchor.clone(),
                            });
                        }
                    }
                }
            }
        }
        changed_tables(stmt, tables);
    }
    findings
}

fn required_addition(action: &[Token<'_>]) -> bool {
    let Some(action) = strip_words(action, &["add"]) else {
        return false;
    };
    let rest = strip_words(action, &["column"]).unwrap_or(action);
    if starts_words(rest, &["if", "not", "exists"])
        || [
            "constraint",
            "primary",
            "unique",
            "foreign",
            "check",
            "exclude",
        ]
        .iter()
        .any(|word| starts_words(rest, &[*word]))
    {
        return false;
    }
    let [name, typ, ..] = rest else { return false };
    if identifier(name).is_none()
        || [
            "serial",
            "serial2",
            "serial4",
            "serial8",
            "smallserial",
            "bigserial",
        ]
        .iter()
        .any(|word| word_eq(typ, word))
    {
        return false;
    }
    let mut depth: usize = 0;
    let mut previous = None;
    let mut required = false;
    for token in &rest[2..] {
        match token.text {
            "(" => {
                depth += 1;
                previous = None;
            }
            ")" => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if word_eq(token, "default")
                    || word_eq(token, "generated")
                    || word_eq(token, "identity")
                {
                    return false;
                }
                required |=
                    previous.is_some_and(|prev| word_eq(prev, "not")) && word_eq(token, "null");
                previous = Some(token);
            }
            _ => {}
        }
    }
    required
}

fn changed_tables(stmt: &[Token<'_>], tables: &mut ExistingTables) {
    if starts_words(stmt, &["set", "search_path"])
        || starts_words(stmt, &["set", "local", "search_path"])
        || starts_words(stmt, &["set", "schema"])
        || starts_words(stmt, &["reset", "search_path"])
    {
        tables.retain(|name, _| name.len() > 1);
    } else if let Some(rest) = strip_words(stmt, &["drop", "table"]) {
        let rest = strip_words(rest, &["if", "exists"]).unwrap_or(rest);
        for item in split_actions(rest) {
            if let Some((name, _)) = table_name(item) {
                tables.remove(&name);
            }
        }
    } else if let Some((mut table, actions)) = alter_table(stmt) {
        let renamed = strip_words(actions, &["rename", "to"])
            .and_then(|rest| rest.first().and_then(identifier));
        let schema = strip_words(actions, &["set", "schema"])
            .and_then(|rest| rest.first().and_then(identifier));
        if let Some(anchor) = (renamed.is_some() || schema.is_some())
            .then(|| tables.remove(&table))
            .flatten()
        {
            if let Some(name) = renamed {
                *table.last_mut().expect("parsed table name") = name;
            }
            if let Some(name) = schema {
                table = vec![name, table.pop().expect("parsed table name")];
            }
            tables.insert(table, anchor);
        }
    }
}

fn created_table(stmt: &[Token<'_>]) -> Option<(Table, usize)> {
    let rest = strip_words(stmt, &["create"])?;
    let rest = strip_words(rest, &["unlogged"]).unwrap_or(rest);
    let rest = strip_words(rest, &["table"])?;
    let rest = strip_words(rest, &["if", "not", "exists"]).unwrap_or(rest);
    let (name, tail) = table_name(rest)?;
    if tail.first().is_none_or(|token| token.text == ".") {
        return None;
    }
    Some((name, rest[rest.len() - tail.len() - 1].end))
}

fn alter_table<'a, 's>(stmt: &'a [Token<'s>]) -> Option<(Table, &'a [Token<'s>])> {
    let rest = strip_words(stmt, &["alter", "table"])?;
    let rest = strip_words(rest, &["if", "exists"]).unwrap_or(rest);
    let rest = strip_words(rest, &["only"]).unwrap_or(rest);
    table_name(rest)
}

fn table_name<'a, 's>(tokens: &'a [Token<'s>]) -> Option<(Table, &'a [Token<'s>])> {
    let (token, rest) = tokens.split_first()?;
    let first = identifier(token)?;
    match rest {
        [dot, next, remaining @ ..] if dot.text == "." => {
            Some((vec![first, identifier(next)?], remaining))
        }
        _ => Some((vec![first], rest)),
    }
}

fn identifier(token: &Token<'_>) -> Option<String> {
    let text = token.text;
    if let Some(quoted) = text.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(quoted.replace("\"\"", "\""));
    }
    text.chars()
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_alphabetic())
        .then(|| text.to_ascii_lowercase())
}

fn word_eq(token: &Token<'_>, word: &str) -> bool {
    token.text.eq_ignore_ascii_case(word)
}

fn starts_words(tokens: &[Token<'_>], words: &[&str]) -> bool {
    tokens.get(..words.len()).is_some_and(|prefix| {
        prefix
            .iter()
            .zip(words)
            .all(|(token, word)| word_eq(token, word))
    })
}

fn strip_words<'a, 's>(tokens: &'a [Token<'s>], words: &[&str]) -> Option<&'a [Token<'s>]> {
    starts_words(tokens, words).then(|| &tokens[words.len()..])
}

fn statements(source: &str) -> Vec<Vec<Token<'_>>> {
    let mut statements = vec![Vec::new()];
    for token in (Tokens { source, at: 0 }) {
        if token.text == ";" {
            statements.push(Vec::new());
        } else if let Some(statement) = statements.last_mut() {
            statement.push(token);
        }
    }
    statements
}

fn split_actions<'a, 's>(tokens: &'a [Token<'s>]) -> impl Iterator<Item = &'a [Token<'s>]> {
    let mut depth: usize = 0;
    tokens.split(move |token| {
        match token.text {
            "(" => depth += 1,
            ")" => depth = depth.saturating_sub(1),
            "," if depth == 0 => return true,
            _ => {}
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_baseline_identity_and_a_required_column_with_no_default() {
        let mut tables = existing_tables(
            "CREATE TABLE public.jobs (id bigint); CREATE TABLE public.old (id bigint);",
        );
        let migration = r#"
          ALTER TABLE public.jobs
            ADD COLUMN stage varchar(128) NOT NULL,
            ADD COLUMN timeout numeric(2, 1) NOT NULL DEFAULT 1,
            ADD COLUMN label text CHECK (label is not null),
            ADD COLUMN sibling bigint GENERATED ALWAYS AS (id + 1) STORED NOT NULL,
            ADD COLUMN sequence bigserial NOT NULL,
            ADD COLUMN IF NOT EXISTS state text NOT NULL;
          CREATE TABLE public.new_table (id bigint);
          ALTER TABLE public.new_table ADD COLUMN state text NOT NULL;
          ALTER TABLE other.jobs ADD COLUMN state text NOT NULL;
          DROP TABLE public.old;
          CREATE TABLE public.old (id bigint);
          ALTER TABLE public.old ADD COLUMN state text NOT NULL;
          ALTER TABLE public.jobs RENAME TO work;
          ALTER TABLE public.work ADD COLUMN state text NOT NULL;
        "#;
        let findings = required_additions(migration, &mut tables);
        let columns: Vec<_> = findings
            .into_iter()
            .map(|finding| &migration[finding.column])
            .collect();
        assert_eq!(
            columns,
            [
                "ADD COLUMN stage varchar(128) NOT NULL",
                "ADD COLUMN state text NOT NULL"
            ]
        );
    }
}
