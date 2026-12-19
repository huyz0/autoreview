use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "web-window-message-data-before-origin-check";

#[test]
fn finds_data_reads_in_resolved_window_message_listeners() {
    assert_findings(
        "window-listeners.ts",
        r#"function showMessage(event: MessageEvent) {
  console.log(event.data); // finding
}
const browserWindow = window;
browserWindow.addEventListener('message', showMessage);

window.addEventListener('message', event => {
  console.log(event['data']); // finding
});

window.addEventListener('message', event => {
  if (event.origin !== 'https://partner.example.test') {
    console.log(event.data); // finding
  }
});

window.addEventListener('message', event => {
  console.log(event.data); // finding
  if (event.origin !== 'https://partner.example.test') return;
});

function register(previousEvent: MessageEvent) {
  window.addEventListener('message', event => {
    if (previousEvent.origin === 'https://partner.example.test') {
      console.log(event.data); // finding
    }
  });
}
"#,
    );
}

#[test]
fn keeps_data_behind_an_exact_origin_check_clean() {
    assert_findings(
        "checked-window.js",
        r#"window.addEventListener('message', event => {
  console.log('Message received');
});

window.addEventListener('message', event => {
  if (event.origin === 'https://partner.example.test') {
    console.log(event.data);
  }
});

window.addEventListener('message', event => {
  if ('https://partner.example.test' !== event.origin) return;
  console.log(event.data);
});

window.addEventListener('message', event => {
  if (event.origin !== 'https://partner.example.test') {
    console.log('Ignoring the message');
    throw new Error('Unexpected origin');
  }
  console.log(event.data);
});

window.addEventListener('message', event => {
  if (event.origin !== 'https://partner.example.test') {
    console.log('Ignoring the message');
  } else {
    console.log(event.data);
  }
});
"#,
    );
}

#[test]
fn accepts_computed_origins_and_combined_guards() {
    assert_findings(
        "computed-origin.js",
        r#"const frame = document.querySelector('iframe');
const origin = new URL(frame.src).origin;
window.addEventListener('message', event => {
  if (event.origin !== origin || event.source !== frame.contentWindow) return;
  console.log(event.data);
});

window.addEventListener('message', event => {
  if (event.origin === window.location.origin && event.isTrusted) {
    console.log(event.data);
  }
});

window.addEventListener('message', event => {
  if (event.origin !== location.origin) {
    return;
  }
  console.log(event.data);
});
"#,
    );
    assert_findings(
        "weak-combined.js",
        r#"const frame = document.querySelector('iframe');
window.addEventListener('message', event => {
  if (event.origin !== frame.src && event.source !== frame.contentWindow) return;
  console.log(event.data); // finding
});

window.addEventListener('message', event => {
  if (event.origin === 'https://partner.example.test' || event.isTrusted) {
    console.log(event.data); // finding
  }
});

window.addEventListener('message', event => {
  if (event.origin !== event.origin) return;
  console.log(event.data); // finding
});
"#,
    );
}

#[test]
fn excludes_worker_port_lookalike_and_changed_window_receivers() {
    assert_findings(
        "other-receivers.js",
        r#"const worker = new Worker('/worker.js');
worker.addEventListener('message', event => {
  console.log(event.data);
});

const { port1 } = new MessageChannel();
port1.addEventListener('message', event => {
  console.log(event.data);
});

function attach(window) {
  window.addEventListener('message', event => {
    console.log(event.data);
  });
}

let target = window;
target = worker;
target.addEventListener('message', event => {
  console.log(event.data);
});
"#,
    );
    assert_findings(
        "replaced-window.js",
        r#"window.addEventListener = function subscribe() {};
window.addEventListener('message', event => {
  console.log(event.data);
});
"#,
    );
}

fn assert_findings(path: &str, source: &str) {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join(path), source).unwrap();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("// finding").then_some(index as u32 + 1))
        .collect();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected, "{path}");
}
