use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use anyhow::{ensure, Context};
use autoreview_langsupport::{language_for_path, parser_for, Language};

type FindingLine = (PathBuf, usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactFixtureResult {
    pub expected: usize,
    pub actual: usize,
    pub missing: Vec<(PathBuf, usize)>,
    pub unexpected: Vec<(PathBuf, usize)>,
}

impl ExactFixtureResult {
    pub fn passed(&self) -> bool {
        self.missing.is_empty() && self.unexpected.is_empty()
    }
}

pub(super) fn run(
    tests: &Path,
    repo: &Path,
    rule: &str,
    language: Language,
    typescript_only: bool,
) -> anyhow::Result<Option<ExactFixtureResult>> {
    let manifest = tests.join("expectations.yaml");
    match manifest.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        result => ensure!(
            result?.is_file(),
            "fixture expectations must be a regular file"
        ),
    }
    let root = tests.canonicalize()?;
    ensure!(
        root.starts_with(repo.canonicalize()?),
        "fixture directory must be inside the repository"
    );
    let manifest_contents = std::fs::read_to_string(&manifest)?;
    let fixtures: BTreeMap<String, Vec<usize>> = serde_yaml::from_str(&manifest_contents)
        .with_context(|| format!("parse {}", manifest.display()))?;

    let mut expected = Vec::new();
    let mut paths = BTreeMap::new();
    for (name, lines) in &fixtures {
        let relative = Path::new(name);
        ensure!(
            !name.is_empty()
                && !name.contains(['\\', ':'])
                && name
                    .split('/')
                    .all(|part| !part.is_empty() && part != "." && part != "..")
                && relative
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))),
            "fixture path must be relative to tests/ and use forward slashes: {name}"
        );
        let path = root.join(relative);
        let canonical = path
            .canonicalize()
            .with_context(|| format!("open fixture {name}"))?;
        ensure!(
            canonical.starts_with(&root) && path.symlink_metadata()?.is_file(),
            "fixture must be a regular file inside tests/: {name}"
        );
        let actual_language = language_for_path(relative)
            .filter(|actual| actual.matches_rule_language(language))
            .filter(|actual| !typescript_only || *actual != Language::Tsx)
            .with_context(|| format!("fixture {name} does not match the rule language"))?;
        let source = std::fs::read_to_string(&path)?;
        let tree = parser_for(actual_language)
            .and_then(|mut parser| parser.parse(&source, None))
            .with_context(|| format!("cannot parse fixture {name}"))?;
        ensure!(
            !tree.root_node().has_error(),
            "syntax error in fixture {name}"
        );
        let last_line = source.lines().count();
        for &line in lines {
            ensure!(
                (1..=last_line).contains(&line),
                "invalid expected line {name}:{line}"
            );
            expected.push((relative.to_owned(), line));
        }
        ensure!(
            paths.insert(canonical, relative).is_none(),
            "the same fixture was listed more than once: {name}"
        );
    }
    ensure!(
        !expected.is_empty(),
        "fixture expectations need at least one expected finding"
    );

    let names: Vec<_> = fixtures.keys().map(String::as_str).collect();
    let matches = super::scan_matches(rule, &names, tests)?;
    let actual = matches
        .iter()
        .map(|item| {
            let name = item["file"]
                .as_str()
                .context("ast-grep finding has no file")?;
            let path = tests.join(name).canonicalize()?;
            let relative = paths
                .get(&path)
                .with_context(|| format!("ast-grep reported an unlisted fixture: {name}"))?;
            let line = item["range"]["start"]["line"]
                .as_u64()
                .and_then(|line| usize::try_from(line).ok())
                .and_then(|line| line.checked_add(1))
                .context("ast-grep finding has no valid start line")?;
            Ok((relative.to_path_buf(), line))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(Some(compare(expected, actual)))
}

fn compare(expected: Vec<FindingLine>, actual: Vec<FindingLine>) -> ExactFixtureResult {
    let mut result = ExactFixtureResult {
        expected: expected.len(),
        actual: actual.len(),
        missing: Vec::new(),
        unexpected: Vec::new(),
    };
    // Count occurrences so an extra match on the same line still fails the bench.
    let mut differences = BTreeMap::<FindingLine, isize>::new();
    for spot in expected {
        *differences.entry(spot).or_default() += 1;
    }
    for spot in actual {
        *differences.entry(spot).or_default() -= 1;
    }
    for (spot, difference) in differences {
        if difference > 0 {
            result
                .missing
                .extend(std::iter::repeat_n(spot, difference.unsigned_abs()));
        } else if difference < 0 {
            result
                .unexpected
                .extend(std::iter::repeat_n(spot, difference.unsigned_abs()));
        }
    }
    result
}
