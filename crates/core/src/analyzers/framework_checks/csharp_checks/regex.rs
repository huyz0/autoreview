use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, identifier, location, member_owner, names::Names, strip_parens, Rule,
};

const NAMESPACE: &str = "System.Text.RegularExpressions";
const REGEX: &[&str] = &["Regex"];

pub(in crate::analyzers::framework_checks) const INFINITE_TIMEOUT: Rule = Rule {
    id: "csharp-regex-infinite-match-timeout",
    category: "performance",
    subcategories: &["runtime.execution"],
    title: "Regex explicitly disables the match timeout",
    message: "Pass a finite timeout that fits the pattern and expected input size.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.text.regularexpressions.regex.infinitematchtimeout",
};

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    syntax: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("InfiniteMatchTimeout") {
        return Vec::new();
    }
    let names = Names::in_directory(NAMESPACE, workspace, Path::new(path), syntax, source);
    descendants(syntax)
        .filter_map(|creation| {
            let ty = names.new_type(creation, source, REGEX)?;
            let timeout = timeout_argument(creation, source)?;
            let owner = member_owner(timeout, "InfiniteMatchTimeout", source)?;
            names.resolves(owner, source, REGEX, true).then(|| {
                INFINITE_TIMEOUT.finding(
                    location(path, timeout, source),
                    vec![location(path, ty, source)],
                )
            })
        })
        .collect()
}

fn timeout_argument<'tree>(creation: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let arguments = creation.child_by_field_name("arguments")?;
    let mut args = children(arguments).filter(|node| node.kind() == "argument");
    for parameter in ["pattern", "options"] {
        let argument = args.next()?;
        if argument
            .child_by_field_name("name")
            .is_some_and(|name| identifier(name, source) != parameter)
        {
            return None;
        }
    }
    let argument = args.next()?;
    if args.next().is_some()
        || argument
            .child_by_field_name("name")
            .is_some_and(|name| identifier(name, source) != "matchTimeout")
    {
        return None;
    }
    children(argument)
        .filter(|node| !node.is_extra())
        .next_back()
        .map(strip_parens)
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn checks_only_the_standard_constructor_timeout() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"using System;
using System.Text.RegularExpressions;
class Worker {
    void Read(string pattern) {
        _ = new Regex(pattern, RegexOptions.None, Regex.InfiniteMatchTimeout);
        _ = new Regex(pattern, RegexOptions.None, matchTimeout: Regex.InfiniteMatchTimeout);
        _ = new Regex(pattern, RegexOptions.None, TimeSpan.FromSeconds(1));
        _ = Regex.InfiniteMatchTimeout;
    }
}
"#;
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let findings = inspect(directory.path(), "Program.cs", source, tree.root_node());
        assert_eq!(
            findings
                .into_iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            [5, 6],
        );
    }
}
