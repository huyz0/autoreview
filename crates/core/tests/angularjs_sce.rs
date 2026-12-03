use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

#[test]
fn reports_sce_changes_only_on_resolved_angularjs_provider_bindings() {
    let path = "app.js";
    let source = r#"angular.module('legacy', []).config(function ($sceProvider) {
  $sceProvider.enabled(false);
  $sceProvider.enabled(true);
  function example($sceProvider) { $sceProvider.enabled(false); }
});
import framework from 'angular';
const app = framework.module('aliased', []);
app.config(['$sceDelegateProvider', (sce) => {
  sce.trustedResourceUrlList(['https://**.example.test']);
  sce.trustedResourceUrlList(['https://assets.example.test/**', 'self']);
  sce.bannedResourceUrlList(['**']);
  sce.resourceUrlWhitelist(['**']);
}]);
function mock(angular) {
  angular.module('fake', []).config(function ($sceProvider) { $sceProvider.enabled(false); });
}
app.config(['anotherProvider', ($sceProvider) => $sceProvider.enabled(false)]);
app.config(function ($sceProvider) {
  $sceProvider = other;
  $sceProvider.enabled(false);
});
"#;
    let repo = init_repo(&[(path, source)]);
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.into()])
        .into_iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id?;
            id.starts_with("angularjs-")
                .then_some((finding.location.range.start_line, id))
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            (2, "angularjs-sce-disabled".into()),
            (9, "angularjs-resource-url-unbounded-trust".into()),
            (12, "angularjs-resource-url-unbounded-trust".into()),
        ]
    );
}
