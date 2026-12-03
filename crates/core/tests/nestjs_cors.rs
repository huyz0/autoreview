use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "typescript-nestjs-permissive-cors";

#[test]
fn checks_nest_factory_app_and_decorator_without_flagging_fixed_origins() {
    let source = r#"
import { Controller, Header } from '@nestjs/common';
import { NestFactory as Factory } from '@nestjs/core';

class AppModule {}

async function bootstrap() {
  const configured = await Factory.create(AppModule, { cors: true }); // finding
  const wildcard = await Factory.create(AppModule, { cors: { origin: '*' } }); // finding
  const defaults = await Factory.create(AppModule);
  defaults.enableCors(); // finding
  const explicit = await Factory.create(AppModule);
  explicit.enableCors({ origin: '*' }); // finding

  await Factory.create(AppModule, { cors: false });
  await Factory.create(AppModule, { cors: { origin: ['https://example.test'] } });
  const fixed = await Factory.create(AppModule);
  fixed.enableCors({ origin: 'https://example.test' });
  const enforcedOptions = { cors: false };
  await Factory.create(AppModule, { cors: true, ...enforcedOptions });
}

@Controller()
class AppController {
  @Header('Access-Control-Allow-Origin', '*') // finding
  standard() {}

  @Header('access-control-allow-origin', '*') // finding
  lowercase() {}

  @Header('Access-Control-Allow-Origin', 'https://example.test')
  fixed() {}

  @Header('Cache-Control', '*')
  unrelatedHeader() {}
}
"#;
    assert_findings(source);
}

#[test]
fn ignores_lookalike_apis_and_reassigned_apps() {
    let source = r#"
import { NestFactory } from '@nestjs/core';
import { Header } from './lookalike';

class AppModule {}

async function bootstrap() {
  let app = await NestFactory.create(AppModule);
  const custom = { enableCors(_options?: unknown) {} };
  app = custom as typeof app;
  app.enableCors({ origin: '*' });
  custom.enableCors({ origin: '*' });
}

async function reflectedOverride() {
  const app = await NestFactory.create(AppModule);
  const alias = app;
  Object.assign(alias, { enableCors() {} });
  app.enableCors();
}

async function shadow(NestFactory: { create(...args: unknown[]): unknown }) {
  await NestFactory.create(AppModule, { cors: true });
}

class CustomController {
  @Header('Access-Control-Allow-Origin', '*')
  index() {}
}
"#;
    assert_findings(source);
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
    let mut matches: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    matches.sort_unstable();
    assert_eq!(matches, expected);
}
