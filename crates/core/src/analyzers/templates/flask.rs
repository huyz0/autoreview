use std::{
    collections::BTreeMap,
    ops::Range,
    path::{Component, Path, PathBuf},
};

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{AgentFinding, Location, Side};
use tree_sitter::{Node, Parser};

use super::{read_snapshot_file, source_lines, Rule, TOOL};
use crate::analyzers::framework_checks::{children, descendants, python::PythonBindings, text};

mod request_output;
mod syntax;
pub(in crate::analyzers) use request_output::{SAFE as REQUEST_SAFE, UNQUOTED as REQUEST_UNQUOTED};

pub(in crate::analyzers) const AUTOESCAPE_DISABLED: Rule = Rule {
    id: "flask-jinja-template-autoescape-block-disabled",
    category: "security",
    subcategory: "output.html",
    tool: TOOL,
    title: "Flask Jinja template disables escaping around variable output",
    reference: "https://flask.palletsprojects.com/en/stable/templating/#controlling-autoescaping",
    enabled_by: "Conventional Flask template with a bound literal render target",
};

pub(in crate::analyzers) const UNESCAPED_SUFFIX: Rule = Rule {
    id: "flask-jinja-request-output-unescaped-template-suffix",
    title: "Flask renders a request parameter in an HTML response without default autoescaping",
    reference: "https://flask.palletsprojects.com/en/stable/templating/#jinja-setup",
    enabled_by: "Conventional Flask route returning a bound .j2, .jinja, or .jinja2 template",
    ..AUTOESCAPE_DISABLED
};

#[derive(Default)]
pub(super) struct Projects(BTreeMap<PathBuf, Option<App>>);

struct App {
    constructor: Location,
    renders: BTreeMap<String, Render>,
}

struct Render {
    proof: [Location; 2],
    standard_request: Option<[Location; 2]>,
    default_unescaped: bool,
}

pub(super) struct Ownership {
    proof: [Location; 3],
    standard_request: Option<[Location; 3]>,
    default_unescaped: bool,
}

pub(super) fn has_template_syntax(path: &Path, source: &str) -> bool {
    path.components()
        .any(|part| part.as_os_str() == "templates")
        && ["{{", "{%", "{#"].iter().any(|tag| source.contains(tag))
}

pub(super) fn masked_document(source: &str) -> Option<Vec<u8>> {
    let template = syntax::inspect(source)?;
    Some(super::attributes::masked_outputs(source, &template.tags))
}

pub(super) fn is_app_path(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "app.py")
}

pub(super) fn is_unescaped_template_path(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("j2" | "jinja" | "jinja2")
    ) && path.ancestors().skip(1).any(|directory| {
        directory
            .file_name()
            .is_some_and(|name| name == "templates")
    })
}

impl Projects {
    fn app(&mut self, root: &Path, path: &Path) -> Option<&App> {
        self.0
            .entry(path.to_owned())
            .or_insert_with(|| inspect_app(root, path))
            .as_ref()
    }

    pub(super) fn changed_templates(&mut self, root: &Path, changed: &[String]) -> Vec<String> {
        let mut candidates = Vec::new();
        for path in changed
            .iter()
            .map(Path::new)
            .filter(|path| is_app_path(path))
        {
            let Some(template_root) = path.parent().map(|directory| directory.join("templates"))
            else {
                continue;
            };
            let Some(app) = self.app(root, path) else {
                continue;
            };
            candidates.extend(app.renders.keys().map(|name| {
                template_root
                    .join(name)
                    .to_string_lossy()
                    .replace('\\', "/")
            }));
        }
        candidates
    }

    pub(super) fn evidence(&mut self, root: &Path, template: &Path) -> Option<Ownership> {
        if !matches!(template.extension()?.to_str()?, "html" | "htm")
            && !is_unescaped_template_path(template)
        {
            return None;
        }
        let templates = template.ancestors().skip(1).find(|directory| {
            directory
                .file_name()
                .is_some_and(|name| name == "templates")
        })?;
        let relative = template
            .strip_prefix(templates)
            .ok()?
            .to_str()?
            .replace('\\', "/");
        let app_path = templates.parent()?.join("app.py");
        let app = self.app(root, &app_path)?;
        let render = app.renders.get(&relative)?;
        let with_app = |[render, registration]: &[Location; 2]| {
            [
                app.constructor.clone(),
                render.clone(),
                registration.clone(),
            ]
        };
        Some(Ownership {
            proof: with_app(&render.proof),
            standard_request: render.standard_request.as_ref().map(with_app),
            default_unescaped: render.default_unescaped,
        })
    }
}

fn inspect_app(root: &Path, path: &Path) -> Option<App> {
    let source = read_snapshot_file(root, path)?;
    if !source.contains("Flask") || !source.contains("render_template") {
        return None;
    }
    let path = path.to_str()?.replace('\\', "/");
    let tree = parser_for(Language::Python)?.parse(&source, None)?;
    let syntax = tree.root_node();
    if syntax.has_error() {
        return None;
    }
    let bindings = PythonBindings::new(syntax, &source, root, &path);
    let mut factories = descendants(syntax).filter(|call| {
        call.kind() == "call"
            && call
                .child_by_field_name("function")
                .and_then(|callee| bindings.resolve(callee))
                .is_some_and(|target| matches!(target.as_str(), "flask.Flask" | "flask.app.Flask"))
    });
    let constructor = factories.next()?;
    if factories.next().is_some() {
        return None;
    }
    let assignment = constructor
        .parent()
        .filter(|node| node.kind() == "assignment")?;
    if assignment.child_by_field_name("right")? != constructor
        || assignment.parent()?.parent()? != syntax
    {
        return None;
    }
    let owner = assignment
        .child_by_field_name("left")
        .filter(|node| node.kind() == "identifier")?;
    let args = constructor.child_by_field_name("arguments")?;
    let mut args = children(args).filter(|child| !child.is_extra());
    if text(args.next()?, &source) != "__name__" || args.next().is_some() {
        return None;
    }
    let name = text(owner, &source);
    if descendants(syntax)
        .any(|node| node != assignment && changes_template_binding(node, name, &source))
    {
        return None;
    }
    let mut renders = BTreeMap::new();
    let standard_context = ![
        "before_render_template",
        "context_processor",
        "request_class",
        "update_template_context",
        "template_global",
        "template_filter",
        "register_blueprint",
    ]
    .iter()
    .any(|hook| source.contains(hook));
    let standard_html_response = ![
        "select_jinja_autoescape",
        "create_jinja_environment",
        "create_global_jinja_loader",
        "response_class",
        "before_request",
        "after_request",
        "after_this_request",
        "wsgi_app",
        "app_context",
    ]
    .iter()
    .any(|hook| source.contains(hook))
        && descendants(syntax)
            .filter(|node| {
                node.kind() == "identifier" && *node != owner && text(*node, &source) == name
            })
            .all(|node| is_route_receiver(node, &source));
    for call in descendants(syntax).filter(|node| node.kind() == "call") {
        let Some(target) = call
            .child_by_field_name("function")
            .and_then(|callee| bindings.resolve(callee))
        else {
            continue;
        };
        if !matches!(
            target.as_str(),
            "flask.render_template" | "flask.templating.render_template"
        ) {
            continue;
        }
        let Some(registration) = std::iter::successors(call.parent(), Node::parent)
            .find(|node| node.kind() == "function_definition")
            .and_then(|function| bindings.flask_requesting_registration(function, constructor))
        else {
            continue;
        };
        let Some(args) = call.child_by_field_name("arguments") else {
            continue;
        };
        let mut args = children(args).filter(|arg| !arg.is_extra());
        let Some(arg) = args.next().filter(|arg| arg.kind() == "string") else {
            continue;
        };
        let Some(template) = plain_template_name(text(arg, &source)) else {
            continue;
        };
        let name = Path::new(template);
        if !name
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            continue;
        }
        let standard_request = standard_context
            && args.all(|arg| {
                arg.kind() == "keyword_argument"
                    && arg.child_by_field_name("name").is_some_and(|name| {
                        let name = text(name, &source);
                        name.is_ascii() && name != "request"
                    })
            });
        let default_unescaped = match name.extension().and_then(|ext| ext.to_str()) {
            Some("html" | "htm") => false,
            Some("j2" | "jinja" | "jinja2")
                if standard_request
                    && standard_html_response
                    && call
                        .parent()
                        .is_some_and(|node| node.kind() == "return_statement") =>
            {
                true
            }
            _ => continue,
        };
        let proof = [
            evidence(
                &path,
                &source,
                call.byte_range(),
                "Flask renders this template",
            ),
            evidence(
                &path,
                &source,
                registration.byte_range(),
                "Flask route registration",
            ),
        ];
        let render = renders
            .entry(template.to_owned())
            .or_insert_with(|| Render {
                proof: proof.clone(),
                standard_request: None,
                default_unescaped,
            });
        if standard_request && render.standard_request.is_none() {
            render.standard_request = Some(proof);
        }
    }
    (!renders.is_empty()).then(|| App {
        constructor: evidence(
            &path,
            &source,
            constructor.byte_range(),
            "Flask application uses its default template root",
        ),
        renders,
    })
}

fn is_route_receiver(node: Node<'_>, source: &str) -> bool {
    let Some(attribute) = node.parent().filter(|parent| {
        parent.kind() == "attribute" && parent.child_by_field_name("object") == Some(node)
    }) else {
        return false;
    };
    let Some(member) = attribute.child_by_field_name("attribute") else {
        return false;
    };
    matches!(
        text(member, source),
        "route" | "get" | "post" | "put" | "delete" | "patch" | "add_url_rule"
    ) && attribute.parent().is_some_and(|parent| {
        parent.kind() == "call" && parent.child_by_field_name("function") == Some(attribute)
    })
}

fn changes_template_binding(node: Node<'_>, app: &str, source: &str) -> bool {
    if node.kind() == "attribute" {
        return node
            .child_by_field_name("object")
            .is_some_and(|object| text(object, source) == app)
            && node
                .child_by_field_name("attribute")
                .is_some_and(|attribute| {
                    matches!(
                        text(attribute, source),
                        "jinja_options" | "jinja_env" | "jinja_loader" | "template_folder"
                    )
                });
    }
    if !matches!(node.kind(), "assignment" | "augmented_assignment") {
        return false;
    }
    let Some(left) = node.child_by_field_name("left") else {
        return false;
    };
    text(left, source) == app
        || node
            .child_by_field_name("right")
            .is_some_and(|right| text(right, source) == app)
}

fn plain_template_name(value: &str) -> Option<&str> {
    let quote = value
        .chars()
        .next()
        .filter(|first| matches!(first, '\'' | '"'))?;
    let name = value.strip_prefix(quote)?.strip_suffix(quote)?;
    (!name.is_empty() && !name.contains(['"', '\'', '\\', '\n', '\r', '\0'])).then_some(name)
}

fn evidence(path: &str, source: &str, range: Range<usize>, snippet: &str) -> Location {
    Location {
        path: path.into(),
        range: source_lines(source, &range),
        snippet: snippet.into(),
        side: Side::New,
    }
}

pub(super) fn inspect(
    path: &str,
    source: &str,
    ownership: Ownership,
    html: &mut Parser,
) -> Vec<AgentFinding> {
    let Some(template) = syntax::inspect(source) else {
        return Vec::new();
    };
    if ownership.default_unescaped {
        return ownership.standard_request.map_or_else(Vec::new, |proof| {
            request_output::findings(path, source, &template, html, &proof, true)
        });
    }
    let mut findings: Vec<_> = template.blocks
        .iter()
        .cloned()
        .map(|(start, output)| {
            let mut finding = AUTOESCAPE_DISABLED.finding(
                path,
                source_lines(source, &start),
                "Jinja autoescape false block",
                "Keep Jinja HTML autoescaping enabled around variable output or escape the value explicitly.".into(),
            );
            let mut related = vec![evidence(path, source, output, "Variable rendered with autoescaping disabled")];
            related.extend(ownership.proof.iter().cloned());
            finding.related_locations = Some(related);
            finding
        })
        .collect();
    if let Some(standard_request) = ownership.standard_request {
        findings.extend(request_output::findings(
            path,
            source,
            &template,
            html,
            &standard_request,
            false,
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_default_unescaped_suffix_only_for_direct_stock_html_responses() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::create_dir(root.join("templates")).unwrap();
        let app = r#"from flask import Flask, render_template
app = Flask(__name__)
@app.get("/")
def html():
    return render_template("view.html.j2")
@app.get("/plain")
def plain():
    return render_template("plain.jinja"), {"Content-Type": "text/plain"}
@app.get("/escaped")
def escaped():
    return render_template("escaped.jinja2")
@app.get("/normal")
def normal():
    return render_template("normal.html")
"#;
        let display = "<p>{{ request.args.get('display') }}</p>";
        for name in ["view.html.j2", "plain.jinja", "normal.html"] {
            std::fs::write(root.join("templates").join(name), display).unwrap();
        }
        std::fs::write(
            root.join("templates/escaped.jinja2"),
            format!("{{% autoescape true %}}{display}{{% endautoescape %}}"),
        )
        .unwrap();
        let run = |paths: &[String]| {
            super::super::run(root, paths)
                .unwrap()
                .findings
                .into_iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(UNESCAPED_SUFFIX.id))
                .collect::<Vec<_>>()
        };
        std::fs::write(root.join("app.py"), app).unwrap();
        for paths in [vec!["app.py".into()], vec!["templates/view.html.j2".into()]] {
            let hits = run(&paths);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].location.path, "templates/view.html.j2");
            let related = hits[0].related_locations.as_ref().unwrap();
            assert_eq!(
                related
                    .iter()
                    .map(|site| site.range.start_line)
                    .collect::<Vec<_>>(),
                [2, 5, 3]
            );
        }
        std::fs::write(root.join("app.py"), format!("{app}\ncustomize(app)\n")).unwrap();
        assert!(run(&["app.py".into()]).is_empty());
    }

    #[test]
    fn checks_a_bound_flask_template_and_honors_escape_scopes() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let selected = "templates/mail.html";
        let unrendered = "templates/unrendered.html";
        std::fs::create_dir(root.join("templates")).unwrap();
        std::fs::write(
            root.join("app.py"),
            r#"from flask import Flask, render_template
app = Flask(__name__)
@app.get("/")
def view():
    return render_template("mail.html")
"#,
        )
        .unwrap();
        let source = r#"{% autoescape false %}
  {% autoescape true %}{{ nested }}{% endautoescape %}
  {{ escaped|e }}
  {{ content }}
{% endautoescape %}
{% raw %}{% autoescape false %}{{ ignored }}{% endautoescape %}{% endraw %}
{# {% autoescape false %}{{ ignored }}{% endautoescape %} #}
{% filter escape %}{% autoescape false %}{{ ignored }}{% endautoescape %}{% endfilter %}
{% autoescape false %}{{ "constant" }}{% endautoescape %}
"#;
        for relative in [selected, unrendered] {
            std::fs::write(root.join(relative), source).unwrap();
        }
        let report = super::super::run(root, &[selected.into(), unrendered.into()]).unwrap();
        let hits: Vec<_> = report
            .findings
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(AUTOESCAPE_DISABLED.id))
            .collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location.path, selected);
        assert_eq!(hits[0].location.range.start_line, 1);
        let evidence = hits[0].related_locations.as_ref().unwrap();
        assert_eq!(evidence[0].range.start_line, 4);
        assert_eq!(evidence[1].path, "app.py");
        assert_eq!(evidence[2].range.start_line, 5);
        assert_eq!(evidence[3].range.start_line, 3);
        let app_only = super::super::run(root, &["app.py".into()]).unwrap();
        assert_eq!(
            app_only
                .findings
                .iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(AUTOESCAPE_DISABLED.id))
                .count(),
            1,
        );
    }
}
