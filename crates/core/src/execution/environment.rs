//! The environment a test gets. A test runs code from the reviewed change
//! and its output goes into the report and to the model, so it must not
//! see tokens and passwords from the shell autoreview was started in.
//! Only the variables listed here pass, plus the ones named in the
//! `execution.passEnv` setting.

use std::ffi::{OsStr, OsString};

pub type Variables = Vec<(OsString, OsString)>;

/// Variables that build tools need to find themselves and each other.
/// Left out on purpose, because they can hold a password or a token:
/// proxy and package index URLs (`HTTPS_PROXY`, `GOPROXY`,
/// `PIP_INDEX_URL`), `NIX_CONFIG`, `NODE_OPTIONS`, `MAVEN_OPTS`.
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

/// Replaces the values of the `pass_env` variables in a test's output with
/// `[NAME]`. The user chose to hand them to the test, not to the report or
/// the model. This goes line by line: a value such as a key can have its
/// line ends escaped in the variable and not in the output, or the other
/// way round.
pub fn redact(output: &str, variables: &Variables, pass_env: &[String]) -> String {
    let mut secrets: Vec<(&str, &str)> = variables
        .iter()
        .filter_map(|(name, value)| Some((name.to_str()?, value.to_str()?)))
        .filter(|(name, _)| pass_env.iter().any(|passed| same_name(passed, name)))
        .flat_map(|(name, value)| value.split(['\n', '\r']).map(move |line| (name, line)))
        .flat_map(|(name, line)| line.split("\\n").map(move |line| (name, line)))
        .flat_map(|(name, line)| line.split("\\r").map(move |line| (name, line.trim())))
        .filter(|(_, line)| line.len() >= MIN_REDACTED)
        .collect();
    // A value that contains another one goes first, or its rest would stay.
    secrets.sort_by_key(|(_, value)| std::cmp::Reverse(value.len()));
    let whole = secrets.iter().fold(output.to_string(), |text, (name, value)| text.replace(value, &format!("[{name}]")));
    secrets.iter().fold(whole, |text, (name, value)| redact_shortened(&text, name, value))
}

/// pytest and vitest print a long value as its start, an ellipsis and its
/// end. Replaces those parts too, where they touch the ellipsis.
fn redact_shortened(text: &str, name: &str, value: &str) -> String {
    let cuts: Vec<usize> = value.char_indices().map(|(at, _)| at).collect();
    let label = format!("[{name}]");
    let mut redacted = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((at, mark)) = ["...", "…"].iter().filter_map(|mark| Some((rest.find(mark)?, mark))).min() {
        let (before, after) = (&rest[..at], &rest[at + mark.len()..]);
        // The longest part that matches is the last cut for a start and the
        // first one for an end.
        let start = cuts.iter().rev().find(|&&cut| cut >= MIN_REDACTED && before.ends_with(&value[..cut]));
        let end = cuts.iter().find(|&&cut| value.len() - cut >= MIN_REDACTED && after.starts_with(&value[cut..]));
        redacted.push_str(&before[..at - start.unwrap_or(&0)]);
        redacted.push_str(if start.is_some() { &label } else { "" });
        redacted.push_str(mark);
        redacted.push_str(if end.is_some() { &label } else { "" });
        rest = &after[end.map_or(0, |cut| value.len() - cut)..];
    }
    redacted.push_str(rest);
    redacted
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
            ("CC_wasm32_wasip1", "clang"),
            ("CC_TEST_REPORTER_ID", "abc"),
            ("GITHUB_TOKEN", "ghp_x"),
            ("ANTHROPIC_API_KEY", "sk-x"),
            ("HTTPS_PROXY", "http://user:password@proxy"),
            ("DATABASE_URL", "postgres://localhost/test"),
        ]);
        let built = build(parent.into_iter(), &["DATABASE_URL".to_string()], Vec::new());
        assert_eq!(names(&built), ["PATH", "LC_ALL", "MISE_NODE_VERSION", "CC_wasm32_wasip1", "DATABASE_URL"]);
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

    #[test]
    fn a_value_with_escaped_line_ends_is_found_after_the_test_unescapes_it() {
        let passed = variables(&[("PEM", "--begin--\\nsecret line\\n")]);
        assert_eq!(redact("--begin--\nsecret line\n", &passed, &["PEM".to_string()]), "[PEM]\n[PEM]\n");
    }

    #[test]
    fn the_ends_of_a_shortened_value_are_taken_out() {
        let passed = variables(&[("KEY", "key-0123456789-é-abcdefghij")]);
        for (output, expected) in [
            ("assert 'key-012345...bcdefghij' == 'x'", "assert '[KEY]...[KEY]' == 'x'"),
            ("expected 'key-0123456789-é…' to be 'x'", "expected '[KEY]…' to be 'x'"),
            ("... key-0123 and ...é-abcdefghij...", "... key-0123 and ...[KEY]..."),
            ("waiting... done…", "waiting... done…"),
            ("key...hij", "key...hij"),
        ] {
            assert_eq!(redact(output, &passed, &["KEY".to_string()]), expected);
        }
    }
}
