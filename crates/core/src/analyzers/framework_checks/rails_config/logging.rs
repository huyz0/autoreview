use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, constant,
    controller::{controller_directory, framework_base, framework_base_shadowed, superclass},
    defines_constant, location, member, text, Rule,
};
use crate::analyzers::dataflow_check::RailsRequestSources;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "rails-logs-unfiltered-request-parameters",
    category: "security",
    subcategories: &["secrets.logging"],
    title: "Rails logger receives the complete unfiltered request parameters",
    message: "Log only the request fields needed for diagnosis. If a full parameter collection is necessary, use request.filtered_parameters.",
    reference: "https://guides.rubyonrails.org/configuring.html#config-filter-parameters",
};

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !["Rails", "logger", "params"]
        .iter()
        .all(|name| source.contains(name))
        || controller_directory(Path::new(path)).is_none()
        || defines_constant(root, source, "Rails")
        || framework_base_shadowed(root, source)
    {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for class in children(root).filter(|node| node.kind() == "class") {
        if !superclass(class).is_some_and(|parent| framework_base(parent, source)) {
            continue;
        }
        let Some(body) = class.child_by_field_name("body") else {
            continue;
        };
        for method in children(body) {
            let Some(params) = RailsRequestSources::for_method(path, method, source) else {
                continue;
            };
            let Some(body) = method.child_by_field_name("body") else {
                continue;
            };
            for call in children(body) {
                if log_message(call, source)
                    .is_some_and(|argument| logs_whole_collection(argument, source, &params))
                {
                    let mut anchor = location(path, call, source);
                    anchor.snippet = "Rails logger receives unfiltered request parameters".into();
                    findings.push(RULE.finding(anchor, Vec::new()));
                }
            }
        }
    }
    findings
}

fn log_message<'tree>(call: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if call.kind() != "call" || call.child_by_field_name("operator")?.kind() != "." {
        return None;
    }
    let (owner, getter) = member(call.child_by_field_name("receiver")?, source)?;
    let method = text(call.child_by_field_name("method")?, source);
    if getter != "logger"
        || !constant(owner, source, "Rails")
        || !matches!(method, "info" | "warn" | "error" | "fatal" | "unknown")
    {
        return None;
    }
    match (
        call.child_by_field_name("arguments"),
        call.child_by_field_name("block"),
    ) {
        (Some(args), None) => single_expression(args),
        (None, Some(block)) if block.child_by_field_name("parameters").is_none() => {
            single_expression(block.child_by_field_name("body")?)
        }
        _ => None,
    }
}

fn single_expression(node: Node<'_>) -> Option<Node<'_>> {
    let mut expressions = children(node).filter(|child| !child.is_extra());
    let expression = expressions.next()?;
    expressions.next().is_none().then_some(expression)
}

fn logs_whole_collection(node: Node<'_>, source: &str, params: &RailsRequestSources<'_>) -> bool {
    let unfiltered = |node| {
        params.is_params(node)
            || member(node, source)
                .is_some_and(|(receiver, method)| method == "inspect" && params.is_params(receiver))
    };
    unfiltered(node)
        || (node.kind() == "string"
            && children(node)
                .filter(|part| part.kind() == "interpolation")
                .filter_map(single_expression)
                .any(unfiltered))
}

#[cfg(test)]
mod tests {
    use autoreview_langsupport::{parser_for, Language};

    use super::*;

    #[test]
    fn requires_rails_logger_and_the_whole_bound_request_collection() {
        let source = r##"class AuditController < ActionController::Base
  def index
    Rails.logger.info(params)
    Rails.logger.warn("request: #{params.inspect}")
    Rails.logger.error { params }
    Rails.logger.fatal do
      "#{params.inspect}"
    end
    Rails.logger.info(request.filtered_parameters)
    Rails.logger.info(params[:status])
    Rails.logger.debug(params)
    custom.logger.info(params)
  end
  def local_params
    params = {}
    Rails.logger.info(params)
  end
  def argument_params(params)
    Rails.logger.info(params.inspect)
  end
end
"##;
        let mut parser = parser_for(Language::Ruby).unwrap();
        let path = "app/controllers/audit_controller.rb";
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let lines: Vec<_> = inspect(path, source, tree.root_node())
            .into_iter()
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(lines, [3, 4, 5, 6]);
        assert!(inspect("examples/audit_controller.rb", source, tree.root_node()).is_empty());
        for replacement in [
            "Rails = LoggerContainer",
            "ActionController::Base = Controller",
        ] {
            let source = format!("{replacement}\n{source}");
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error());
            assert!(inspect(path, &source, tree.root_node()).is_empty());
        }
    }
}
