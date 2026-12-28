//! The environment a test gets. A test runs code from the reviewed change
//! and its output goes into the report and to the model, so it must not
//! see tokens and passwords from the shell autoreview was started in.
//! Only the variables listed here pass, plus the ones named in the
//! `execution.passEnv` setting.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};

use super::cargo_settings::has_secret;

pub type Variables = Vec<(OsString, OsString)>;

/// Variables that build tools need to find themselves and each other.
/// Left out on purpose, because they can hold a password or a token:
/// proxy and package index URLs (`HTTPS_PROXY`, `GOPROXY`,
/// `PIP_INDEX_URL`), `NIX_CONFIG`, `NODE_OPTIONS`, `MAVEN_OPTS`. For those of
/// Cargo see `passes`.
/// `CARGO_BUILD_BUILD_DIR` is left out because both sides would share it,
/// and `RUSTC_WRAPPER` because its server can't be reached from the sandbox.
const PASSED: &[&str] = &[
    // The system.
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TZ", "LANG", "LANGUAGE", "NO_COLOR", "TMPDIR",
    // Windows.
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERNAME", "USERPROFILE", "APPDATA",
    "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    // Compilers and libraries.
    "CC", "CXX", "AR", "LD", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "CPATH",
    "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH", "LD_LIBRARY_PATH", "PKG_CONFIG", "PKG_CONFIG_PATH",
    "PKG_CONFIG_FOR_TARGET", "PKG_CONFIG_PATH_FOR_TARGET",
    "LIBCLANG_PATH", "PROTOC", "OPENSSL_DIR", "OPENSSL_LIB_DIR", "OPENSSL_INCLUDE_DIR", "SDKROOT", "DEVELOPER_DIR", "MACOSX_DEPLOYMENT_TARGET",
    "HOMEBREW_PREFIX", "NIX_CC", "NIX_BINTOOLS", "NIX_CFLAGS_COMPILE", "NIX_LDFLAGS", "NIX_PROFILES", "NIX_STORE",
    // Certificates, as file names.
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    // Rust.
    "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "RUSTFLAGS", "RUSTC_BOOTSTRAP", "CARGO_BUILD_TARGET",
    // Go.
    "GOROOT", "GOPATH", "GOMODCACHE", "GOFLAGS", "GOEXPERIMENT", "GOOS", "GOARCH", "GOAMD64", "GOARM64", "GOWORK",
    "GOENV_ROOT", "GOENV_VERSION",
    // Python.
    "PYTHONPATH", "VIRTUAL_ENV", "CONDA_PREFIX", "PYENV_ROOT", "PYENV_VERSION", "UV_PYTHON_INSTALL_DIR",
    // JavaScript.
    "NVM_DIR", "NVM_BIN", "VOLTA_HOME", "FNM_DIR", "FNM_MULTISHELL_PATH", "N_PREFIX", "PNPM_HOME",
    "COREPACK_HOME", "BUN_INSTALL", "DENO_DIR", "NODE_PATH", "NODENV_ROOT", "NODENV_VERSION",
    "PLAYWRIGHT_BROWSERS_PATH",
    // Java and Kotlin.
    "JAVA_HOME", "MAVEN_HOME", "MAVEN_USER_HOME", "M2_HOME", "GRADLE_HOME", "GRADLE_USER_HOME", "KOTLIN_HOME",
    "KONAN_DATA_DIR", "ANDROID_HOME", "ANDROID_SDK_ROOT",
    // Version managers.
    "ASDF_DIR", "ASDF_DATA_DIR", "MISE_DATA_DIR", "MISE_CONFIG_DIR",
];

const PASSED_PREFIXES: &[&str] = &[
    "LC_", "CGO_", "CARGO_TARGET_", "BINDGEN_EXTRA_CLANG_ARGS", "NIX_CC_WRAPPER_", "NIX_BINTOOLS_WRAPPER_",
    "NIX_PKG_CONFIG_WRAPPER_",
];

/// Compiler settings for one target, such as `CC_x86_64_unknown_linux_gnu`.
/// Others that begin so, such as `CC_TEST_REPORTER_ID`, can be secret.
const PASSED_FOR_TARGETS: &[&str] = &["CC_", "CXX_", "AR_", "CFLAGS_", "CXXFLAGS_"];

/// A value shorter than this is too common a string to look for in output.
const MIN_REDACTED: usize = 6;

/// How long a part of a longer value has to be.
const PART: usize = 8;

/// Windows does not tell `Path` from `PATH`.
fn same_name(a: &str, b: &str) -> bool {
    if cfg!(windows) { a.eq_ignore_ascii_case(b) } else { a == b }
}

fn passes(name: &str, value: &OsStr) -> bool {
    // These two flags swap in files from outside the checkout.
    if name == "GOFLAGS" {
        let value = value.to_string_lossy();
        return !value.contains("-modfile") && !value.contains("-overlay");
    }
    // The address of a registry, which its packages name.
    if name.starts_with("CARGO_REGISTRIES_") && name.ends_with("_INDEX") {
        return value.to_str().is_some_and(|address| !has_secret(address));
    }
    PASSED.iter().any(|passed| same_name(passed, name))
        || PASSED_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        || PASSED_FOR_TARGETS
            .iter()
            .filter_map(|prefix| name.strip_prefix(prefix))
            .any(|target| !target.contains(|c: char| c.is_ascii_uppercase()))
        // The version of one tool, such as `MISE_NODE_VERSION`.
        || (name.ends_with("_VERSION") && (name.starts_with("ASDF_") || name.starts_with("MISE_")))
}

/// What a test gets: the listed variables of `parent`, then those named in
/// `pass_env`, then `own`, which wins over both.
pub fn build(parent: impl Iterator<Item = (OsString, OsString)>, pass_env: &[String], own: Variables) -> Variables {
    let is_own = |name: &str| own.iter().any(|(own, _)| own.to_str().is_some_and(|own| same_name(own, name)));
    let mut variables: Variables = parent
        .filter(|(name, value)| {
            name.to_str().is_some_and(|name| {
                !is_own(name) && (passes(name, value) || pass_env.iter().any(|passed| same_name(passed, name)))
            })
        })
        .collect();
    variables.extend(own);
    variables
}

/// Takes the values of the `pass_env` variables out of a test's output and
/// puts `[NAME]` there. The user chose to hand them to the test, not to the
/// report or the model.
///
/// Test runners seldom print a long value as it is: they shorten it, print
/// only where it differs, color a part of it or escape its quotes and line
/// ends. So any part of `PART` characters counts, colors are dropped, and
/// backslashes make no difference.
pub fn redact(output: &str, variables: &Variables, pass_env: &[String]) -> String {
    let mut secrets: Vec<(&str, Vec<char>)> = variables
        .iter()
        .filter_map(|(name, value)| Some((name.to_str()?, value.to_str()?)))
        .filter(|(name, _)| pass_env.iter().any(|passed| same_name(passed, name)))
        .map(|(name, value)| (name, value.trim().chars().filter(|c| *c != '\\').collect()))
        .filter(|(_, value): &(_, Vec<char>)| value.len() >= MIN_REDACTED)
        .collect();
    if secrets.is_empty() {
        return output.to_string();
    }
    // The longest first: where two match, its name is the better one.
    secrets.sort_by_key(|(_, value)| std::cmp::Reverse(value.len()));
    let output = without_colors(output);
    let text: Vec<char> = output.chars().filter(|c| *c != '\\').collect();
    let mut found: Vec<Option<&str>> = vec![None; text.len()];
    for (name, value) in &secrets {
        let parts: HashSet<&[char]> = value.windows(PART).filter(|part| is_telling(part)).collect();
        let wholes = text.windows(value.len()).map(|window| (window, window == value.as_slice()));
        let pieces = text.windows(PART).map(|window| (window, parts.contains(window)));
        for (at, (window, _)) in wholes.enumerate().chain(pieces.enumerate()).filter(|(_, (_, matches))| *matches) {
            found[at..at + window.len()].iter_mut().for_each(|found| *found = found.or(Some(name)));
        }
    }
    let mut redacted = String::with_capacity(output.len());
    let (mut at, mut before) = (0, None);
    for c in output.chars() {
        let here = found.get(at).copied().flatten();
        match here {
            Some(name) if before != here => redacted.push_str(&format!("[{name}]")),
            Some(_) => {}
            None => redacted.push(c),
        }
        // A backslash has no place of its own in `found`.
        before = here;
        at += usize::from(c != '\\');
    }
    redacted
}

/// Whether a part of a value says anything about it. Indentation and lines
/// such as `--------` are in every output.
fn is_telling(part: &[char]) -> bool {
    let distinct: HashSet<_> = part.iter().filter(|c| !c.is_whitespace()).collect();
    distinct.len() >= 4 && !part.contains(&'\n')
}

/// `text` without the terminal's color codes, such as `ESC[31m`.
fn without_colors(text: &str) -> String {
    let mut parts = text.split("\u{1b}[");
    let mut plain = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let code = part.find(|c: char| !c.is_ascii_digit() && c != ';').filter(|end| part[*end..].starts_with('m'));
        plain.push_str(code.map_or(part, |end| &part[end + 1..]));
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variables(pairs: &[(&str, &str)]) -> Variables {
        pairs.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect()
    }

    fn names(variables: &Variables) -> Vec<&str> {
        variables.iter().map(|(name, _)| name.to_str().unwrap()).collect()
    }

    #[test]
    fn only_listed_and_named_variables_pass() {
        let parent = variables(&[
            ("PATH", "/bin"),
            ("LC_ALL", "C"),
            ("MISE_NODE_VERSION", "22"),
            ("MISE_GITHUB_TOKEN", "ghp_y"),
            ("CARGO_REGISTRY_TOKEN", "cio"),
            ("CARGO_REGISTRIES_OURS_TOKEN", "cio"),
            ("CARGO_REGISTRIES_OURS_INDEX", "sparse+https://example.com/index/"),
            ("CARGO_REGISTRIES_THEIRS_INDEX", "https://me:secret@example.com/index"),
            ("CC_wasm32_wasip1", "clang"),
            ("CC_TEST_REPORTER_ID", "abc"),
            ("GITHUB_TOKEN", "ghp_x"),
            ("ANTHROPIC_API_KEY", "sk-x"),
            ("HTTPS_PROXY", "http://user:password@proxy"),
            ("DATABASE_URL", "postgres://localhost/test"),
        ]);
        let built = build(parent.into_iter(), &["DATABASE_URL".to_string()], Vec::new());
        assert_eq!(names(&built), ["PATH", "LC_ALL", "MISE_NODE_VERSION", "CARGO_REGISTRIES_OURS_INDEX", "CC_wasm32_wasip1", "DATABASE_URL"]);
    }

    #[test]
    fn autoreviews_own_values_win() {
        let parent = variables(&[("CARGO_TARGET_DIR", "/shared"), ("PATH", "/bin")]);
        let own = variables(&[("CARGO_TARGET_DIR", "/scratch")]);
        let built = build(parent.into_iter(), &["CARGO_TARGET_DIR".to_string()], own);
        assert_eq!(built, variables(&[("PATH", "/bin"), ("CARGO_TARGET_DIR", "/scratch")]));
    }

    #[test]
    fn go_flags_that_swap_in_other_files_do_not_pass() {
        for (flags, kept) in [("-tags=sqlite", 1), ("-modfile=/tmp/go.mod", 0), ("-v -overlay=/tmp/o.json", 0)] {
            assert_eq!(build(variables(&[("GOFLAGS", flags)]).into_iter(), &[], Vec::new()).len(), kept, "{flags}");
        }
    }

    #[test]
    fn passed_values_are_taken_out_of_the_output() {
        let passed = variables(&[("KEY", "abcdef"), ("LONG_KEY", "abcdef-123"), ("DEBUG", "1"), ("PATH", "/usr/bin"), ("PEM", "--begin--\nsecret line\n")]);
        let named = ["KEY".to_string(), "LONG_KEY".to_string(), "DEBUG".to_string(), "PEM".to_string()];
        assert_eq!(
            redact("got abcdef-123 and abcdef, 1 of 1, /usr/bin, '--begin--\\nsecret line\\n'", &passed, &named),
            "got [LONG_KEY] and [KEY], 1 of 1, /usr/bin, '[PEM]\\n[PEM]\\n'"
        );
    }

    /// What pytest, vitest, Rust and Go print for a value that differs from
    /// what the test expected.
    #[test]
    fn parts_and_other_spellings_of_a_value_are_taken_out() {
        for (value, output, expected) in [
            ("key-0123456789-é-abcdefghij", "assert 'key-012345...bcdefghij' == 'x'", "assert '[V]...[V]' == 'x'"),
            ("key-0123456789-é-abcdefghij", "expected 'key-0123456789-é…' to be 'x'", "expected '[V]…' to be 'x'"),
            ("sk_test_0123secret", "\u{1b}[31m\"sk_test_\u{1b}[7m0123secret\u{1b}[27m\"", "\"[V]\""),
            ("db://app@host/x?password=0123", "- ?password=other\n+ ?password=0123", "- [V]other\n+ [V]"),
            ("{\"user\":\"admin\",\"password\":\"hunter2\"}", r#"left: "{\"user\":\"admin\",\"password\":\"hunter2\"}""#, "left: \"[V]\""),
            (r"pa\ss-word", r"'pa\\ss-word' or pa\ss-word", "'[V]' or [V]"),
            (r"--begin--\nsecret line\n", "--begin--\nsecret line\n", "[V]\n[V]\n"),
            ("{\n        \"password\": \"0123\"\n}", "if n:\n        for i\n        \"password\": \"0123\"\n}", "if n:\n        for i\n    [V]\n}"),
            ("--------\nsecret line\n--------", "--------\nsecret line", "--------\n[V]"),
            ("111111111111", "got 111111111111, not 11111111", "got [V], not 11111111"),
            ("key-0123456789", r"C:\key é … key-012 \u{1b}[31 \", r"C:\key é … key-012 \u{1b}[31 \"),
        ] {
            assert_eq!(redact(output, &variables(&[("V", value)]), &["V".to_string()]), expected);
        }
    }

    #[test]
    fn a_long_output_does_not_take_long() {
        let passed = variables(&[("KEY", &"key-0123456789 ".repeat(100))]);
        let output = "test some::name ... ok\n".repeat(50_000);
        let started = std::time::Instant::now();
        assert_eq!(redact(&output, &passed, &["KEY".to_string()]), output);
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
