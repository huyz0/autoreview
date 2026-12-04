use std::path::Path;

use super::read_snapshot_file;

pub(super) fn links_str(root: &Path, directory: &Path) -> bool {
    read_snapshot_file(root, &directory.join("dune")).is_some_and(|source| declares_str(&source))
}

// A sole ordinary library or executable with default module selection owns
// the directory's sources. More elaborate stanzas require the Dune module graph.
fn declares_str(source: &str) -> bool {
    let mut tokens = source.lines().flat_map(|line| {
        let code = line.split_once(';').map_or(line, |(code, _)| code);
        tokens(code)
    });
    if tokens.next() != Some("(") {
        return false;
    }
    let library = match tokens.next() {
        Some("library") => true,
        Some("executable") => false,
        _ => return false,
    };

    let mut name = None;
    let mut public_name = None;
    let mut libraries = None;
    let mut wrapped = None;
    loop {
        match tokens.next() {
            Some(")") => break,
            Some("(") => {}
            _ => return false,
        }
        let Some(field) = tokens.next() else {
            return false;
        };
        let mut values = Vec::new();
        loop {
            match tokens.next() {
                Some(")") => break,
                Some(value) if atom(value) => values.push(value),
                _ => return false,
            }
        }
        let valid = match (field, values.as_slice()) {
            ("name", [value])
                if value.as_bytes()[0].is_ascii_alphabetic()
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    && !value.eq_ignore_ascii_case("str") =>
            {
                name.replace(*value).is_none()
            }
            ("public_name", [value]) if !value.eq_ignore_ascii_case("str") => {
                public_name.replace(*value).is_none()
            }
            ("wrapped", [value @ ("true" | "false")]) if library => {
                wrapped.replace(*value).is_none()
            }
            ("libraries", values) => libraries.replace(values.contains(&"str")).is_none(),
            _ => false,
        };
        if !valid {
            return false;
        }
    }
    name.is_some() && libraries == Some(true) && tokens.next().is_none()
}

fn atom(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn tokens(mut line: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        line = line.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
        let first = line.as_bytes().first()?;
        let end = if matches!(first, b'(' | b')') {
            1
        } else {
            line.bytes()
                .position(|byte| byte.is_ascii_whitespace() || matches!(byte, b'(' | b')'))
                .unwrap_or(line.len())
        };
        let (token, rest) = line.split_at(end);
        line = rest;
        Some(token)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_str_only_for_a_single_stanza_with_default_source_selection() {
        for (source, expected) in [
            ("(library (name demo) (libraries str))", true),
            (
                "; header\n(executable (name demo) (libraries unix str))",
                true,
            ),
            ("(library (name demo) (libraries another-str))", false),
            ("(library (name str) (libraries str))", false),
            (
                "(library (name demo) (libraries str) (modules Only))",
                false,
            ),
            (
                "(library (name demo) (libraries str)) (library (name other))",
                false,
            ),
            (
                "(include other.dune) (library (name demo) (libraries str))",
                false,
            ),
            (
                "(library (name demo) (libraries (select x from (str -> y))))",
                false,
            ),
            ("(library (name demo) (libraries str)", false),
            ("(library (name demo) (libraries str) stray", false),
        ] {
            assert_eq!(declares_str(source), expected, "{source}");
        }
    }
}
