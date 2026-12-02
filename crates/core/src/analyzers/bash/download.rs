use std::collections::HashSet;

use autoreview_schema::{AgentFinding, Location, Side};
use tree_sitter::Node;

use super::{location, Rule, TOOL};
use crate::analyzers::framework_checks::{children, descendants, text};

pub(super) const DOWNLOAD_EXECUTION: Rule = Rule {
    id: "bash-download-output-executed",
    category: "security",
    subcategory: "execution.untrusted-code",
    tool: TOOL,
    title: "Shell executes downloaded content directly",
    reference: "https://curl.se/docs/manpage.html#Output",
    enabled_by: "Shell source",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>, findings: &mut Vec<AgentFinding>) {
    if !source.contains("curl") && !source.contains("wget") {
        return;
    }

    let mut shadowed = HashSet::new();
    let mut path_overridden = false;
    for node in descendants(root) {
        match node.kind() {
            "function_definition" => {
                if let Some(name) = node.child_by_field_name("name") {
                    shadowed.insert(text(name, source));
                }
            }
            "variable_assignment"
                if node
                    .child_by_field_name("name")
                    .is_some_and(|name| text(name, source) == "PATH") =>
            {
                path_overridden = true
            }
            "command" => {
                let mut argv = arguments(node).into_iter();
                let name = match raw_command_name(node, source) {
                    Some("builtin" | "command") => argv.next().and_then(|arg| literal(arg, source)),
                    direct => direct,
                };
                match name {
                    Some("source" | "." | "hash") => return,
                    Some("alias") => {
                        for arg in argv {
                            let word = text(arg, source).trim_start_matches(['\'', '"']);
                            if !matches!(arg.kind(), "raw_string") && word.contains(['$', '`']) {
                                return;
                            }
                            if let Some((name, _)) = word.split_once('=') {
                                shadowed.insert(name);
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let script = Script {
        source,
        shadowed,
        path_overridden,
    };
    for node in descendants(root) {
        match node.kind() {
            "pipeline"
                if node
                    .parent()
                    .is_none_or(|parent| parent.kind() != "redirected_statement") =>
            {
                let stages: Vec<_> = children(node)
                    .filter(|child| child.kind() != "comment")
                    .collect();
                for pair in stages.windows(2) {
                    if script.download(pair[0]) && script.stdin_shell(pair[1]) {
                        let mut finding = finding(path, pair[1]);
                        finding.related_locations = Some(vec![Location {
                            path: path.into(),
                            range: location(pair[0]),
                            snippet: "Download command".into(),
                            side: Side::New,
                        }]);
                        findings.push(finding);
                    }
                }
            }
            "command"
                if node
                    .parent()
                    .is_none_or(|parent| parent.kind() != "redirected_statement") =>
            {
                if let Some(producer) = script.substitution_sink(node) {
                    let mut finding = finding(path, node);
                    if producer != node {
                        finding.related_locations = Some(vec![Location {
                            path: path.into(),
                            range: location(producer),
                            snippet: "Download assigned before evaluation".into(),
                            side: Side::New,
                        }]);
                    }
                    findings.push(finding);
                }
            }
            _ => {}
        }
    }
}

fn finding(path: &str, sink: Node<'_>) -> AgentFinding {
    DOWNLOAD_EXECUTION.finding(
        path,
        location(sink),
        "Shell code input comes from downloaded content",
        "Download the artifact separately, verify a pinned checksum or signature, and then run the verified local file.".into(),
    )
}

struct Script<'s> {
    source: &'s str,
    shadowed: HashSet<&'s str>,
    path_overridden: bool,
}

impl Script<'_> {
    fn executable(&self, word: &str, expected: &str) -> bool {
        if word == expected {
            return !self.path_overridden && !self.shadowed.contains(expected);
        }
        word.strip_prefix("/usr/bin/")
            .or_else(|| word.strip_prefix("/bin/"))
            == Some(expected)
    }

    fn download(&self, node: Node<'_>) -> bool {
        let Some(name) = command_name(node, self.source) else {
            return false;
        };
        let Some(args) = arguments(node)
            .into_iter()
            .map(|arg| literal(arg, self.source))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        if args.is_empty() {
            return false;
        }
        if self.executable(name, "curl") {
            let mut args = args.iter();
            let mut urls = 0;
            while let Some(arg) = args.next().copied() {
                match arg {
                    "-o" | "--output" if args.next().copied() == Some("-") => {}
                    "--output=-"
                    | "--fail"
                    | "--fail-with-body"
                    | "--silent"
                    | "--show-error"
                    | "--location"
                    | "--insecure"
                    | "--verbose"
                    | "--disable"
                    | "--no-progress-meter" => {}
                    "--" if args.len() == 1 && args.next().is_some_and(|url| http_url(url)) => {
                        urls += 1
                    }
                    option
                        if option.strip_prefix('-').is_some_and(|flags| {
                            !flags.is_empty()
                                && flags.bytes().all(|flag| b"fSsLkvq".contains(&flag))
                        }) => {}
                    url if http_url(url) => urls += 1,
                    _ => return false,
                }
            }
            urls == 1
        } else if self.executable(name, "wget") {
            let mut output = false;
            let mut urls = 0;
            let mut args = args.iter();
            while let Some(arg) = args.next().copied() {
                match arg {
                    "-O" | "--output-document" if args.next().copied() == Some("-") => {
                        output = true
                    }
                    "-O-" | "-qO-" | "--output-document=-" => output = true,
                    "-q" | "--quiet" => {}
                    "--" if args.len() == 1 && args.next().is_some_and(|url| http_url(url)) => {
                        urls += 1
                    }
                    url if http_url(url) => urls += 1,
                    _ => return false,
                }
            }
            output && urls == 1
        } else {
            false
        }
    }

    fn shell_arguments<'t>(&self, node: Node<'t>) -> Option<Vec<Node<'t>>> {
        let command = command_name(node, self.source)?;
        let mut args = arguments(node);
        let target = if self.executable(command, "sudo") {
            let shell = *args.first()?;
            args.remove(0);
            literal(shell, self.source)?
        } else {
            command
        };
        ["bash", "sh", "dash"]
            .into_iter()
            .any(|shell| self.executable(target, shell))
            .then_some(args)
    }

    fn stdin_shell(&self, node: Node<'_>) -> bool {
        let Some(args) = self.shell_arguments(node) else {
            return false;
        };
        let mut reads_stdin = false;
        let mut args = args.into_iter();
        while let Some(argument) = args.next() {
            match literal(argument, self.source) {
                Some("--" | "-") => return reads_stdin || args.len() == 0,
                Some("/dev/stdin") => return true,
                Some(option) => {
                    let Some(flags) = option.strip_prefix('-') else {
                        return false;
                    };
                    if flags.is_empty() || !flags.bytes().all(|flag| b"sexu".contains(&flag)) {
                        return false;
                    }
                    reads_stdin |= flags.contains('s');
                }
                None => return false,
            }
        }
        true
    }

    fn substitution_sink<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        if command_name(node, self.source) == Some("eval") && !self.shadowed.contains("eval") {
            let args = arguments(node);
            let [arg] = args.as_slice() else {
                return None;
            };
            if self.command_output(*arg) {
                return Some(node);
            }
            return self.assigned_download(node, *arg);
        }
        let executes = match self.shell_arguments(node)?.as_slice() {
            [arg]
                if arg.kind() == "process_substitution"
                    && text(*arg, self.source).starts_with("<(") =>
            {
                only_child(*arg).is_some_and(|download| self.download(download))
            }
            [flag, argument] if literal(*flag, self.source) == Some("-c") => {
                self.command_output(*argument)
            }
            _ => false,
        };
        executes.then_some(node)
    }

    fn assigned_download<'t>(&self, sink: Node<'t>, argument: Node<'t>) -> Option<Node<'t>> {
        if !matches!(sink.parent()?.kind(), "program" | "compound_statement") {
            return None;
        }
        let argument = if argument.kind() == "string" {
            only_child(argument)?
        } else {
            argument
        };
        if !matches!(argument.kind(), "simple_expansion" | "expansion") {
            return None;
        }
        let name = only_child(argument).filter(|name| name.kind() == "variable_name")?;
        let bare = text(name, self.source);
        let expansion = text(argument, self.source);
        let exact_name = expansion
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
            .or_else(|| expansion.strip_prefix('$'));
        if exact_name != Some(bare) {
            return None;
        }
        let mut prior = sink.prev_named_sibling()?;
        while prior.kind() == "comment" {
            prior = prior.prev_named_sibling()?;
        }
        if prior.kind() != "variable_assignment" {
            return None;
        }
        let lhs = prior.child_by_field_name("name")?;
        let input = prior.child_by_field_name("value")?;
        let op = &self.source[lhs.end_byte()..input.start_byte()];
        (text(lhs, self.source) == bare && op == "=" && self.command_output(input)).then_some(prior)
    }

    fn command_output(&self, value: Node<'_>) -> bool {
        let substitution = if value.kind() == "string" {
            only_child(value)
        } else {
            Some(value)
        };
        substitution
            .filter(|node| node.kind() == "command_substitution")
            .and_then(only_child)
            .is_some_and(|download| self.download(download))
    }
}

fn http_url(value: &str) -> bool {
    value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .is_some_and(|host| !host.is_empty())
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|child| child.kind() != "comment");
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}

fn command_name<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    if children(node).any(|child| child.kind().contains("redirect")) {
        return None;
    }
    raw_command_name(node, source)
}

fn raw_command_name<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    if node.kind() != "command" {
        return None;
    }
    literal(only_child(node.child_by_field_name("name")?)?, source)
}

fn arguments(node: Node<'_>) -> Vec<Node<'_>> {
    node.children_by_field_name("argument", &mut node.walk())
        .collect()
}

fn literal<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    let word = text(node, source);
    match node.kind() {
        "word" if !word.contains(['\\', '$', '`', '*', '?', '[', '{', '}']) => Some(word),
        "raw_string" => word.strip_prefix('\'')?.strip_suffix('\''),
        "string" if children(node).all(|child| child.kind() == "string_content") => {
            word.strip_prefix('"')?.strip_suffix('"')
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(source: &str) -> Vec<u32> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let mut findings = Vec::new();
        inspect("download.sh", source, tree.root_node(), &mut findings);
        findings
            .into_iter()
            .map(|item| item.location.range.start_line)
            .collect()
    }

    #[test]
    fn checks_download_output_only_in_executable_shell_input() {
        let source = r#"curl -fsSL https://example.invalid/artifact | /bin/bash -x | tee status.log
curl https://example.invalid/artifact | sudo /bin/bash
bash <(curl -s https://example.invalid/artifact)
/bin/bash -c "$(curl https://example.invalid/artifact)"
eval "$(curl https://example.invalid/artifact)"
wget -qO- https://example.invalid/artifact | sh
curl -o saved.sh https://example.invalid/artifact | bash
curl https://example.invalid/artifact | tee saved.sh
curl https://example.invalid/artifact | bash -c 'cat'
curl https://example.invalid/artifact | bash local.sh
curl https://example.invalid/artifact | bash - local.sh
printf '%s' 'curl https://example.invalid/artifact | bash'
curl https://example.invalid/artifact | bash < local.sh
wget https://example.invalid/artifact | bash
"#;
        assert_eq!(read(source), [1, 2, 3, 4, 5, 6]);
        assert!(read(
            "curl() { printf '%s' safe; }\ncurl https://example.invalid/artifact | bash\n"
        )
        .is_empty());
        assert!(read(
            "source config.sh >/dev/null\ncurl https://example.invalid/artifact | bash\n"
        )
        .is_empty());
    }

    #[test]
    fn connects_only_an_adjacent_simple_assignment_to_eval() {
        let source = r#"saved=$(curl https://example.invalid/artifact)
eval "${saved}"
saved="$(curl https://example.invalid/artifact)"
# Only a comment separates the uses.
eval $saved
saved=$(curl https://example.invalid/artifact)
saved='literal'
eval "$saved"
saved=$(curl https://example.invalid/artifact)
eval saved
saved=$(curl https://example.invalid/artifact | tr '\n' ' ')
eval "$saved"
"#;
        assert_eq!(read(source), [2, 5]);
    }
}
