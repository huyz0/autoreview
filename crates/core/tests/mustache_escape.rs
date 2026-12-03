use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

#[test]
fn reports_only_identity_overrides_of_the_shared_mustache_escaper() {
    let path = "templates.js";
    let source = r#"import MustacheEngine from "mustache";
const identity = (value) => (value);
MustacheEngine.escape = identity;
const engine = require("mustache");
engine["escape"] = function (value) { return value; };
Mustache.escape = value => value;
Mustache.render(template, model);

MustacheEngine.escape = value => safeEscape(value);
MustacheEngine.render(template, model, {}, { escape: identity });
const unrelated = { escape: identity };
unrelated.escape = identity;
function other(Mustache) { Mustache.escape = identity; }
const lookalike = require("other");
lookalike.escape = identity;
const decoration = {};
decoration.escapeMarkup = false;
"#;
    let repo = init_repo(&[(path, source)]);
    let mut hits: Vec<_> = run_framework_checks(repo.path(), &[path.into()])
        .into_iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("mustache-identity-escape-override")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    hits.sort_unstable();
    assert_eq!(hits, [3, 5, 6]);
}
