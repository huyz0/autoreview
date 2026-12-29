//! Which model of the change was which one before.

use std::collections::BTreeMap;

use super::links::Model;

/// Each model of `after` with the one that it was, if it is not new.
pub(super) fn pairs<'a>(after: &'a [Model], before: &'a [Model]) -> Vec<(&'a Model, Option<&'a Model>)> {
    let mut found = vec![None; after.len()];
    let mut taken = vec![false; before.len()];
    // First what did not change, then by file and name, then by the same text elsewhere, then a model that
    // moved to another file, then the only one left of a file, with a new name. Of several that moved, those
    // go together that have the most of their paths in common, from the end.
    let unchanged = |model: &Model| Some((Some(model.file.clone()), Some(format!("{} {}", model.digest, model.name.as_deref().unwrap_or_default()))));
    let whole = |model: &Model| Some((Some(model.file.clone()), model.name.clone()));
    let same = |model: &Model| Some(model.digest.clone());
    let alone = |model: &Model| Some((Some(model.file.clone()), None));
    let named = |model: &Model| model.name.clone();
    match_by(&unchanged, true, after, before, &mut found, &mut taken);
    match_by(&whole, true, after, before, &mut found, &mut taken);
    for (key, in_order) in [(&same as &dyn Fn(&Model) -> Option<String>, true), (&named, false)] {
        for parts in (0..=MOST_PARTS).rev() {
            let at_end = |model: &Model| Some((Some(end(&model.file, parts)?.to_owned()), Some(key(model)?)));
            match_by(&at_end, in_order, after, before, &mut found, &mut taken);
        }
    }
    match_by(&alone, false, after, before, &mut found, &mut taken);
    after.iter().zip(found).map(|(model, old)| (model, old.map(|at: usize| &before[at]))).collect()
}

/// The most parts of two paths that are compared.
const MOST_PARTS: usize = 8;

/// The last parts of a path, if it has as many.
fn end(path: &str, parts: usize) -> Option<&str> {
    if parts == 0 {
        return Some("");
    }
    let mut slashes = path.rmatch_indices('/').map(|(at, _)| at + 1).chain(std::iter::once(0));
    slashes.nth(parts - 1).map(|at| &path[at..])
}

type Key = Option<(Option<String>, Option<String>)>;

/// Pairs what has the same key and no partner yet: one by one in their order,
/// or only a single one with a single one.
fn match_by(key: &dyn Fn(&Model) -> Key, in_order: bool, after: &[Model], before: &[Model], found: &mut [Option<usize>], taken: &mut [bool]) {
    let mut groups: BTreeMap<_, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
    for (at, model) in after.iter().enumerate().filter(|(at, _)| found[*at].is_none()) {
        if let Some(key) = key(model) {
            groups.entry(key).or_default().0.push(at);
        }
    }
    for (at, model) in before.iter().enumerate().filter(|(at, _)| !taken[*at]) {
        if let Some(key) = key(model) {
            groups.entry(key).or_default().1.push(at);
        }
    }
    for (new, old) in groups.into_values() {
        if in_order || (new.len(), old.len()) == (1, 1) {
            for (new, old) in new.into_iter().zip(old) {
                found[new] = Some(old);
                taken[old] = true;
            }
        }
    }
}
