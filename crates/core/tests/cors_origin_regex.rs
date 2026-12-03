use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "typescript-cors-origin-regex-wildcard";

#[test]
fn flags_wildcard_dots_in_proven_cors_origin_options() {
    assert_findings(
        r#"import cors from 'cors';
import { NestFactory as Factory } from '@nestjs/core';

class AppModule {}
Factory.create(AppModule, { cors: { origin: /^https:\/\/api.example\.test$/ } }); // finding
cors({ origin: /^https:\/\/docs.example.test$/ }); // finding
cors({ origin: [/^(http|https):\/\/(alpha|beta).docs.example.test$/] }); // finding

cors({ origin: /^https:\/\/docs\.example\.test$/ });
cors({ origin: /^https:\/\/docs[.]example[.]test$/ });
cors({ origin: /^https:\/\/(?:[a-z]+\.)?example\.test$/ });
cors({ origin: /^https:\/\/docs\.example\.test\/file.name$/ });
cors({ origin: /^https:\/\/docs\.example\.test[\/]file.name$/ });
cors({ origin: /^https:\/\/docs.example.test$/m });
Factory.create(AppModule, { cors: { origin: /^https:\/\/api\.example\.test$/ } });
"#,
    );
}

#[test]
fn ignores_unrelated_regexes_and_unproven_cors_apis() {
    assert_findings(
        r#"import cors from 'cors';
import libraryCors from './lookalike';
import { NestFactory } from '@nestjs/core';

class AppModule {}
const unrelated = /^https:\/\/docs.example.test$/;
libraryCors({ origin: /^https:\/\/docs.example.test$/ });

function shadowedCors(cors: (options: unknown) => unknown) {
  cors({ origin: /^https:\/\/docs.example.test$/ });
}

function shadowedFactory(NestFactory: { create(...args: unknown[]): unknown }) {
  return NestFactory.create(AppModule, { cors: { origin: /^https:\/\/api.example.test$/ } });
}

let configure = cors;
configure = libraryCors;
configure({ origin: /^https:\/\/docs.example.test$/ });

const enforced = { origin: /^https:\/\/docs\.example\.test$/ };
cors({ origin: /^https:\/\/docs.example.test$/, ...enforced });
"#,
    );
}

fn assert_findings(source: &str) {
    let repo = tempfile::tempdir().unwrap();
    let path = "app.ts";
    fs::write(repo.path().join(path), source).unwrap();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(index, _)| (index + 1) as u32)
        .collect();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
}
