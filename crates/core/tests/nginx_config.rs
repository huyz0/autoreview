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

#[test]
fn distinguishes_empty_configured_headers_from_inherited_protection() {
    let path = "nginx.conf";
    let source = r#"http {
  add_header X-Frame-Options "" always;
  add_header X-Content-Type-Options nosniff always;
  server {
    add_header X-Content-Type-Options "" always;
  }
  server {
    add_header X-Content-Type-Options nosniff always;
  }
}
"#;
    let repo = init_repo(&[(path, source)]);
    let findings = nginx::run(repo.path(), &[path.into()]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].location.range.start_line, 5);
    assert!(findings[0].message.contains("x-content-type-options"));
    assert!(!findings[0].message.contains("x-frame-options"));
}

#[test]
fn reports_an_inherited_off_mode_even_if_the_child_has_no_header_directive() {
    let path = "nginx.conf";
    let source = r#"http {
  add_header_inherit off;
  add_header X-Frame-Options DENY always;
  server {}
  server {
    add_header_inherit on;
  }
}
"#;
    let repo = init_repo(&[(path, source)]);
    let findings = nginx::run(repo.path(), &[path.into()]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].location.range.start_line, 4);
}

#[test]
fn reports_only_relative_redirect_rewrites_in_explicit_plain_http_servers() {
    let path = "nginx.conf";
    let source = r#"http {
  server {
    listen 80;
    location / {
      if ($http_accept ~ "yaml") {
        rewrite ^/(.*)$ /c/$1 redirect;
      }
      if ($http_accept ~ "json") {
        rewrite ^/(.*)$ /c/$1 permanent;
      }
      rewrite ^/(.*)$ https://$host/c/$1 redirect;
      rewrite ^/(.*)$ /c/$1 last;
    }
  }
  server {
    listen 443 ssl;
    location / { rewrite ^/(.*)$ /c/$1 redirect; }
  }
  server {
    listen 80 ssl;
    location / { rewrite ^/(.*)$ /c/$1 redirect; }
  }
  server {
    listen unix:/tmp/example:80;
    location / { rewrite ^/(.*)$ /c/$1 redirect; }
  }
}
"#;
    let repo = init_repo(&[(path, source)]);
    let findings: Vec<_> = nginx::run(repo.path(), &[path.into()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("nginx-http-relative-redirect"))
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(findings, [6, 9]);
}

#[test]
fn reports_static_alias_prefix_boundary_mismatch_and_keeps_controls_clean() {
    let path = "nginx.conf";
    let source = r#"server {
  listen 80;
  location /i { alias /data/images/; }
  location /i/ { alias /data/images/; }
  location /i { alias /data/images; }
  location ~ /images/(.*) { alias /data/images/$1; }
  location /dynamic/$name { alias /data/images/; }
  location = /exact { alias /data/exact/; }
  location /included { include aliases.conf; alias /data/images/; }
  location /fm/ {
    alias /srv/fm/dist/;
    location ~ /([^/]+\.php)$ { try_files /$1 =404; }
  }
}
"#;
    let repo = init_repo(&[(path, source)]);
    let findings: Vec<_> = nginx::run(repo.path(), &[path.into()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("nginx-alias-path-boundary"))
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(findings, [3]);
}
