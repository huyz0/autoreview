#[derive(Clone)]
pub(super) struct Input {
    pub field: String,
    pub declarations: Vec<(u32, u32)>,
}

pub(super) fn first_input(script: &str, resolve: impl Fn(&str) -> Option<Input>) -> Option<Input> {
    expressions(script).find_map(|expression| {
        let mut parser = Parser {
            remaining: expression,
            resolve: &resolve,
        };
        let result = parser.expression(0, 0)?;
        parser.remaining.trim().is_empty().then_some(result.input)?
    })
}

fn expressions(mut script: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        let (_, input) = script.split_once("${{")?;
        let mut rest = input;
        while let Some(next) = rest.find(['\'', '}']) {
            rest = &rest[next..];
            if let Some(next) = rest.strip_prefix("}}") {
                let length = input.len() - rest.len();
                script = next;
                return Some(&input[..length]);
            }
            if rest.starts_with('\'') {
                (_, rest) = quoted(rest)?;
            } else {
                rest = &rest[1..];
            }
        }
        None
    })
}

fn quoted(input: &str) -> Option<(&str, &str)> {
    let text = input.strip_prefix('\'')?;
    let mut remaining = text;
    loop {
        let next = remaining.find('\'')?;
        let end = text.len() - remaining.len() + next;
        let after = &text[end + 1..];
        if let Some(rest) = after.strip_prefix('\'') {
            // GitHub escapes a quote by doubling it in an expression string.
            remaining = rest;
        } else {
            return Some((&text[..end], after));
        }
    }
}

#[derive(Default)]
struct Value<'a> {
    input: Option<Input>,
    truth: Option<bool>,
    selection: Option<Selection<'a>>,
    path: Option<String>,
}

enum Selection<'a> {
    Property(&'a str),
    Index,
}

#[derive(Clone, Copy)]
enum Operator {
    Or,
    And,
    Comparison,
}

impl<'a> Value<'a> {
    fn combine(self, right: Self, operator: Operator) -> Self {
        match operator {
            Operator::Comparison => Self::default(),
            Operator::And => match self.truth {
                Some(true) => right,
                Some(false) => self,
                // A falsy left operand contributes no arbitrary text.
                None => Self {
                    input: right.input,
                    truth: right.truth.filter(|truth| !truth),
                    ..Self::default()
                },
            },
            Operator::Or => match self.truth {
                Some(true) => self,
                Some(false) => right,
                None => Self {
                    input: self.input.or(right.input),
                    truth: right.truth.filter(|truth| *truth),
                    ..Self::default()
                },
            },
        }
    }
}

struct Parser<'a, F> {
    remaining: &'a str,
    resolve: &'a F,
}

impl<'a, F: Fn(&str) -> Option<Input>> Parser<'a, F> {
    fn expression(&mut self, precedence: u8, depth: u8) -> Option<Value<'a>> {
        let mut value = self.prefix(depth)?;
        while let Some((token, operator, strength)) = self.operator() {
            if strength < precedence {
                break;
            }
            self.take(token);
            let operand = self.expression(strength + 1, depth + 1)?;
            value = value.combine(operand, operator);
        }
        Some(value)
    }

    fn operator(&self) -> Option<(&'static str, Operator, u8)> {
        let input = self.remaining.trim_start();
        [
            ("||", Operator::Or, 1),
            ("&&", Operator::And, 2),
            ("==", Operator::Comparison, 3),
            ("!=", Operator::Comparison, 3),
            ("<=", Operator::Comparison, 4),
            (">=", Operator::Comparison, 4),
            ("<", Operator::Comparison, 4),
            (">", Operator::Comparison, 4),
        ]
        .into_iter()
        .find(|(token, _, _)| input.starts_with(token))
    }

    fn prefix(&mut self, depth: u8) -> Option<Value<'a>> {
        if depth >= 64 {
            return None;
        }
        if !self.remaining.trim_start().starts_with("!=") && self.take("!") {
            let operand = self.prefix(depth + 1)?;
            return Some(Value {
                truth: operand.truth.map(|truth| !truth),
                ..Value::default()
            });
        }
        if self.take("(") {
            let mut value = self.expression(0, depth + 1)?;
            if !self.take(")") {
                return None;
            }
            if let Some(path) = &mut value.path {
                self.selectors(path, depth)?;
                value.input = (self.resolve)(path);
            }
            return Some(value);
        }
        if let Some((literal, tail)) = quoted(self.remaining.trim_start()) {
            self.remaining = tail;
            return Some(Value {
                truth: Some(!literal.is_empty()),
                selection: Some(Selection::Property(literal)),
                ..Value::default()
            });
        }
        if let Some(number) = self.number() {
            return Some(Value {
                truth: Some(number != 0.0),
                selection: (number >= 0.0 && number.fract() == 0.0).then_some(Selection::Index),
                ..Value::default()
            });
        }
        let word = self.word()?.to_ascii_lowercase();
        if self.take("(") {
            return self.call(&word, depth);
        }
        if matches!(word.as_str(), "true" | "false" | "null") {
            return Some(Value {
                truth: Some(word == "true"),
                ..Value::default()
            });
        }
        let mut path = word;
        self.selectors(&mut path, depth)?;
        Some(Value {
            input: (self.resolve)(&path),
            path: Some(path),
            ..Value::default()
        })
    }

    fn call(&mut self, name: &str, depth: u8) -> Option<Value<'a>> {
        let mut arguments = Vec::new();
        if !self.take(")") {
            loop {
                arguments.push(self.expression(0, depth + 1)?);
                if self.take(")") {
                    break;
                }
                if !self.take(",") {
                    return None;
                }
            }
        }
        // A JSON parser can return controlled data after a property selection.
        self.selectors(&mut String::new(), depth)?;
        let input = match name {
            "format" => format_input(&arguments),
            "join" if matches!(arguments.first()?.selection, Some(Selection::Property(_))) => None,
            "join" | "tojson" | "fromjson" => arguments.into_iter().find_map(|value| value.input),
            "contains" | "startswith" | "endswith" | "hashfiles" | "success" | "failure"
            | "cancelled" | "always" => None,
            _ => return None,
        };
        Some(Value {
            input,
            ..Value::default()
        })
    }

    fn selectors(&mut self, path: &mut String, depth: u8) -> Option<()> {
        loop {
            if self.take(".") {
                if self.take("*") {
                    path.push_str("[]");
                } else {
                    let property = self.word()?;
                    path.push('.');
                    path.push_str(&property.to_ascii_lowercase());
                }
            } else if self.take("[") {
                let selection = if self.take("*") {
                    Some(Selection::Index)
                } else {
                    self.expression(0, depth + 1)?.selection
                };
                if !self.take("]") {
                    return None;
                }
                match selection {
                    Some(Selection::Index) => path.push_str("[]"),
                    Some(Selection::Property(property)) if is_property(property) => {
                        path.push('.');
                        path.push_str(&property.to_ascii_lowercase());
                    }
                    _ => path.push_str("[?]"),
                }
            } else {
                return Some(());
            }
        }
    }

    fn take(&mut self, token: &str) -> bool {
        if let Some(tail) = self.remaining.trim_start().strip_prefix(token) {
            self.remaining = tail;
            true
        } else {
            false
        }
    }

    fn word(&mut self) -> Option<&'a str> {
        let input = self.remaining.trim_start();
        if !input
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            return None;
        }
        let end = input
            .bytes()
            .position(|b| !word_byte(b))
            .unwrap_or(input.len());
        self.remaining = &input[end..];
        Some(&input[..end])
    }

    fn number(&mut self) -> Option<f64> {
        let input = self.remaining.trim_start();
        let unsigned = input.strip_prefix('-').unwrap_or(input);
        if !unsigned.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return None;
        }
        if let Some(digits) = unsigned
            .strip_prefix("0x")
            .or_else(|| unsigned.strip_prefix("0X"))
        {
            let end = digits.bytes().take_while(u8::is_ascii_hexdigit).count();
            let magnitude = u64::from_str_radix(&digits[..end], 16).ok()? as f64;
            self.remaining = &digits[end..];
            return Some(if input.starts_with('-') {
                -magnitude
            } else {
                magnitude
            });
        }
        let end = input
            .bytes()
            .take_while(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
            .count();
        let value = input[..end].parse().ok()?;
        self.remaining = &input[end..];
        Some(value)
    }
}

fn word_byte(ch: u8) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-')
}

fn is_property(property: &str) -> bool {
    !property.is_empty() && property.bytes().all(word_byte)
}

fn format_input(arguments: &[Value<'_>]) -> Option<Input> {
    let (template, values) = arguments.split_first()?;
    if let Some(Selection::Property(mut text)) = template.selection {
        while let Some((_, tail)) = text.split_once('{') {
            if let Some(escaped) = tail.strip_prefix('{') {
                text = escaped;
                continue;
            }
            let (index, remainder) = tail.split_once('}')?;
            if let Some(input) = index
                .parse::<usize>()
                .ok()
                .and_then(|index| values.get(index))
                .and_then(|value| value.input.as_ref())
            {
                return Some(input.clone());
            }
            text = remainder;
        }
        None
    } else {
        arguments.iter().find_map(|value| value.input.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::{first_input, Input};

    #[test]
    fn untrusted_text_must_reach_the_expression_result() {
        let resolve = |field: &str| {
            matches!(
                field,
                "github.event.issue.title" | "github.event.commits[].message"
            )
            .then(|| Input {
                field: field.to_owned(),
                declarations: Vec::new(),
            })
        };
        for expression in [
            "github.event.issue.title || 'fallback'",
            "other && github.event.issue.title || 'fallback'",
            "github.event['issue']['Title']",
            "(github.event.issue).title",
            "github.event.commits[0].message",
            "join(github.event.commits.*.message, ' ') ",
            "format('quote '' followed by }} {0}', github.event.issue.title)",
            "fromJSON(github.event.issue.title).label",
        ] {
            let script = format!("before ${{{{ {expression} }}}} after");
            assert!(first_input(&script, resolve).is_some(), "{expression}");
        }
        for expression in [
            "github.event.issue.title && 'present'",
            "github.event.issue.title && yes || no",
            "other || github.event.issue.title && 'present'",
            "github.event.issue.title == 'allowed'",
            "!(github.event.issue.title || 'fallback')",
            "contains(github.event.issue.title, 'x')",
            "true || github.event.issue.title",
            "false && github.event.issue.title",
            "format('fixed', contains(github.event.issue.title, 'x'))",
            "format('fixed', github.event.issue.title)",
            "format('{{0}} {1}', github.event.issue.title, 'fixed')",
            "join('fixed', github.event.issue.title)",
            "'github.event.issue.title'",
            "github.event.commits.invalid.message",
            "github.event.issue.title = 'invalid'",
            "github.event.issue[unresolved_key]",
        ] {
            let script = format!("before ${{{{ {expression} }}}} after");
            assert!(first_input(&script, resolve).is_none(), "{expression}");
        }
    }
}
