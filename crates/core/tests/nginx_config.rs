use autoreview_core::analyzers::nginx;
use autoreview_test_support::init_repo;

#[test]
fn respects_nginx_header_inheritance_and_ignores_directive_text_inside_values() {
    let path = "nginx.conf";
    let source = r#"# ssl_protocols TLSv1;
http {
  add_header X-Frame-Options "DENY" always;
  ssl_protocols TLSv1.2 TLSv1.3;
  server {
    ssl_protocols
      TLSv1 TLSv1.2;
    location /overridden {
      add_header Cache-Control "max-age=60; {literal} #" always;
    }
    location /merge {
      add_header_inherit merge;
      add_header Cache-Control private;
      location /merge/nested { add_header Pragma "no-cache"; }
    }
    location /preserved {
      add_header x-frame-options DENY always;
      add_header Cache-Control private;
    }
    location /unproven {
      include /etc/nginx/security-headers.conf;
      add_header Cache-Control private;
      return 200 ${status};
    }
    location /disabled {
      add_header_inherit off;
    }
  }
}
"#;
    let repo = init_repo(&[(path, source)]);
    let mut actual: Vec<_> = nginx::run(repo.path(), &[path.into()])
        .into_iter()
        .map(|hit| (hit.location.range.start_line, hit.source.rule_id.unwrap()))
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            (6, "nginx-legacy-ssl-protocols".into()),
            (9, "nginx-security-header-inheritance".into()),
            (26, "nginx-security-header-inheritance".into()),
        ]
    );
}

#[test]
fn does_not_make_findings_from_an_unparseable_partial_block() {
    let path = "nginx.conf";
    let repo = init_repo(&[(path, "server { ssl_protocols TLSv1;")]);
    assert!(nginx::run(repo.path(), &[path.into()]).is_empty());
}
