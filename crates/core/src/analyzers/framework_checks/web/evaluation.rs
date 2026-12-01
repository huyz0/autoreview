use tree_sitter::Node;

use super::ambient::Ambient;
pub(in crate::analyzers::framework_checks) use super::ambient::Environment;
use super::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::string_flow::meaningful_children;

pub(in crate::analyzers::framework_checks) fn has_hint(
    source: &str,
    environment: Environment,
) -> bool {
    source.contains("eval")
        || source.contains("Function")
        || matches!(environment, Environment::Browser)
            && (source.contains("setTimeout") || source.contains("setInterval"))
}

pub(in crate::analyzers::framework_checks) struct Evaluation<'a, 'tree, 'source> {
    pub calls: &'a NodeCalls<'tree, 'source>,
    pub ambient: &'a Ambient<'a, 'tree, 'source>,
    pub writes: &'a BindingWrites<'source>,
    pub environment: Environment,
}

impl<'tree, 'source> Evaluation<'_, 'tree, 'source> {
    pub fn code_arguments(&self, invocation: Node<'tree>) -> Option<Vec<Node<'tree>>> {
        let callee = match invocation.kind() {
            "call_expression" => invocation.child_by_field_name("function")?,
            "new_expression" => invocation.child_by_field_name("constructor")?,
            _ => return None,
        };
        let method = self.method(callee)?;
        if invocation.kind() == "new_expression" && method != "Function" {
            return None;
        }
        let mut args = meaningful_children(invocation.child_by_field_name("arguments")?);
        if method == "Function" {
            let args: Vec<_> = args.collect();
            // Both formal parameter syntax and the body are parsed as program text.
            return (!args.is_empty() && !args.iter().any(|arg| arg.kind() == "spread_element"))
                .then_some(args);
        }
        // Timer delay and callback arguments, and eval's extra arguments, are data.
        let first = args.next()?;
        (first.kind() != "spread_element").then(|| vec![first])
    }

    fn method(&self, mut value: Node<'tree>) -> Option<&'source str> {
        for _ in 0..12 {
            value = unparenthesized(value)?;
            if value.kind() == "sequence_expression" {
                let mut items = meaningful_children(value);
                let candidate = items.next_back()?;
                if !items.all(|item| {
                    matches!(item.kind(), "number" | "string" | "true" | "false" | "null")
                }) {
                    return None;
                }
                value = candidate;
                continue;
            }
            if let Some(name) = self.ambient.name(value) {
                let supported = matches!(name, "eval" | "Function")
                    || matches!(self.environment, Environment::Browser)
                        && matches!(name, "setTimeout" | "setInterval");
                return supported.then_some(name);
            }
            value = self.calls.stable_initializer(value, self.writes)?;
        }
        None
    }
}
