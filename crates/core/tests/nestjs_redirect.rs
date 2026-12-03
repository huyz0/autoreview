use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "typescript-nestjs-request-derived-redirect";

#[test]
fn checks_request_derived_urls_returned_by_nest_redirect_handlers() {
    let source = r#"
import { Controller, Query, Param, Redirect } from '@nestjs/common';

@Controller()
class DocsController {
  @Redirect('https://docs.example.test', 302)
  docs(@Query('destination') input: string) {
    if (input) {
      return { url: input }; // finding
    }
  }

  @Redirect('https://docs.example.test', 302)
  reference(@Param('section') section: string) {
    const first = section;
    const second = first;
    return { statusCode: 302, url: second }; // finding
  }

  @Redirect('https://docs.example.test', 302)
  fixed(@Query('destination') input: string) {
    return { url: 'https://docs.example.test/reference' };
  }

  @Redirect('/docs')
  fixedOrigin(@Query('section') input: string) {
    return { url: 'https://docs.example.test/reference/' + input };
  }

  @Redirect('/docs')
  exactAllowlist(@Query('destination') input: string) {
    const approved = ['/docs', '/reference'];
    if (!approved.includes(input)) return { url: '/docs' };
    return { url: input };
  }
}
"#;
    assert_findings(source);
}

#[test]
fn resolves_aliased_decorators_and_checks_only_the_handler_return() {
    let source = r#"
import { Query as RequestQuery, Redirect as NestRedirect } from '@nestjs/common';
import { Query as FakeQuery, Redirect as FakeRedirect } from './lookalike';

class Controller {
  @NestRedirect('/docs')
  aliased(@RequestQuery('destination') input: string) {
    const destination = input;
    return { url: destination }; // finding
  }

  @FakeRedirect('/docs')
  wrongSink(@RequestQuery('destination') input: string) {
    return { url: input };
  }

  @NestRedirect('/docs')
  wrongSource(@FakeQuery('destination') input: string) {
    return { url: input };
  }

  @NestRedirect('/docs')
  callback(@RequestQuery('destination') input: string) {
    const createResponse = () => {
      return { url: input };
    };
    return { url: '/docs' };
  }

  @NestRedirect('/docs')
  override(@RequestQuery('destination') input: string) {
    const fallback = { url: '/docs' };
    return { url: input, ...fallback };
  }
}
"#;
    assert_findings(source);
}

fn assert_findings(source: &str) {
    let repo = tempfile::tempdir().unwrap();
    let path = "controller.ts";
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
