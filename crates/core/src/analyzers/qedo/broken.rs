//! Links from a model to its code that a change breaks. Then the tests that Qedo
//! makes from the model no longer fit the code, and nobody may notice.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use autoreview_schema::{AgentFinding, Severity};

use super::links::{Action, Code, Links, Mapping, Model, Unread};
use super::{finding, plain, some, Gap, Review};

/// Code that belonged to a model before the change is not found any more.
pub const RULE: &str = "qedo-link-broken";

/// What Qedo says about code with syntax that it does not know. The code can be
/// right, and only too new for its parser.
const UNPARSED: &str = "cannot parse attachment source";
/// What it says about a link that somebody took out.
const REMOVED: [&str; 3] = ["the mapping has no line for ", "the comment names no method", "no @location declarations"];

const ADVICE: &str = "Until the model names the right code, tests that Qedo makes from it do not cover this code. Correct the name in the model, or remove the link if the code is meant to be gone.";

/// Something that says which code belongs to a model: the model itself, or a mapping
/// file.
struct Place<'a> {
    file: Option<&'a str>,
    links: &'a Mapping,
}

fn places(model: &Model) -> Vec<Place<'_>> {
    let own = Place { file: None, links: &model.own };
    let files = model.mappings.iter().map(|mapping| Place { file: Some(&mapping.file), links: &mapping.links });
    std::iter::once(own).chain(files).filter(|place| *place.links != Mapping::default()).collect()
}

/// An action, and the language of its code. A model can have code in several.
type Key<'a> = (&'a str, &'a str);

fn found(model: &Model) -> BTreeMap<Key<'_>, (Option<&str>, &Code)> {
    let mut found = BTreeMap::new();
    for place in places(model) {
        for action in &place.links.actions {
            if let Some(code) = &action.code {
                let language = code.file.rsplit('.').next().unwrap_or_default();
                found.entry((action.name.as_str(), language)).or_insert((place.file, code));
            }
        }
    }
    found
}

/// Why code is not found any more, from one place after the change.
#[derive(Clone)]
struct Reason<'a> {
    /// The mapping file.
    file: Option<&'a str>,
    /// The action, if the others of this place can be right.
    action: Option<&'a Action>,
    why: Cow<'a, str>,
}

impl Reason<'_> {
    /// Whether it is about code that is wrong, and not a link that was taken out.
    fn is_wrong(&self) -> bool {
        !REMOVED.iter().any(|removed| self.why.starts_with(removed))
    }
}

/// What this place says about an action that it does not find.
fn says<'a>(place: &Place<'a>, name: &str) -> Option<Reason<'a>> {
    let file = place.file;
    if let Some(why) = &place.links.link_error {
        return Some(Reason { file, action: None, why: why.into() });
    }
    let action = place.links.actions.iter().find(|action| action.name == name)?;
    Some(Reason { file, action: Some(action), why: action.error.as_deref()?.into() })
}

fn name_of(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or(file)
}

/// Compares these models, each with what it was before the change. Gives the files
/// about which there is a finding.
pub(super) fn add<'a>(review: &mut Review, root: &Path, sides: &Sides<'a>, wanted: impl Fn(&Model, &Model) -> bool) -> BTreeSet<&'a str> {
    let mut told = BTreeSet::new();
    // New ones that find their code. If they have the text of a model that moved, that
    // one can be here.
    let copies: BTreeSet<_> = sides.pairs.iter().filter(|(model, old)| old.is_none() && !found(model).is_empty()).map(|(model, _)| &model.digest).collect();
    let mapped = sides.after.models.iter().flat_map(|model| model.mappings.iter().map(move |mapping| ((mapping.file.as_str(), model.name.as_deref()), (mapping.file.as_str(), model))));
    let old_files = sides.before.errors.iter().map(|error| &error.file).chain(sides.before.models.iter().flat_map(|model| &model.mappings).map(|mapping| &mapping.file));
    let mut errors: BTreeMap<_, Vec<_>> = BTreeMap::new();
    sides.after.errors.iter().for_each(|error| errors.entry(name_of(&error.file)).or_default().push(error));
    let context = Context { errors, old_files: old_files.map(String::as_str).collect(), mapped: mapped.collect() };
    for (model, old) in sides.pairs.iter().filter_map(|(model, old)| Some((*model, (*old)?))) {
        // Without a model, there are no links. That is told elsewhere.
        let is_copy = model.file != old.file && copies.contains(&old.digest);
        if !model.errors.is_empty() || !wanted(model, old) || is_copy || is_other(model, old) {
            continue;
        }
        let now = found(model);
        let mut lost: BTreeMap<Option<&str>, Vec<(Key, &Code, Reason)>> = BTreeMap::new();
        let mut unparsed = false;
        for (key, (file, code)) in found(old) {
            if now.contains_key(&key) {
                continue;
            }
            let Some(reason) = context.reason(model, old, file, key.0) else { continue };
            if reason.why.contains(UNPARSED) {
                unparsed = true;
            } else {
                lost.entry(reason.file).or_default().push((key, code, reason));
            }
        }
        if unparsed {
            let detail = format!("Qedo cannot parse code that belongs to {}, so some of its links were not checked.", model.shown());
            review.gaps.push(Gap { reason: "model_unreadable", path: Some(model.file.clone()), detail });
        }
        for (file, lost) in lost {
            told.extend(file);
            review.findings.push(broken(root, model, &lost));
        }
    }
    told
}

/// Whether the change put another model in the place of the old one.
fn is_other(model: &Model, old: &Model) -> bool {
    let names = |model: &Model| -> BTreeSet<String> { places(model).iter().flat_map(|place| &place.links.actions).map(|action| action.name.clone()).collect() };
    let (now, then) = (names(model), names(old));
    // If its links cannot be read at all, there are no actions to compare.
    model.name != old.name && !now.is_empty() && now.intersection(&then).count() * 2 < then.len()
}

/// The models of both checkouts, and which was which.
pub(super) struct Sides<'a> {
    pub after: &'a Links,
    pub before: &'a Links,
    pub pairs: &'a [(&'a Model, Option<&'a Model>)],
}

struct Context<'a> {
    /// What Qedo cannot read after the change, by the names of the files without folders.
    errors: BTreeMap<&'a str, Vec<&'a Unread>>,
    /// Mapping files and files with errors from before the change.
    old_files: BTreeSet<&'a str>,
    /// A mapping file and its model, by the file and the name of the model.
    mapped: BTreeMap<(&'a str, Option<&'a str>), (&'a str, &'a Model)>,
}

impl<'a> Context<'a> {
    /// Why an action has lost the code that `file` or the model itself gave to it. None
    /// if somebody took the link out.
    fn reason(&self, model: &'a Model, old: &Model, file: Option<&str>, action: &str) -> Option<Reason<'a>> {
        let now = places(model);
        let wrong = |place| says(place, action).filter(Reason::is_wrong);
        let same = now.iter().find(|place| place.file == file).and_then(wrong);
        // One in the place of the old one. What it says about this action is better than a
        // word about all of them.
        let then: Vec<_> = places(old).iter().map(|place| place.file).collect();
        let new = || now.iter().filter(|place| !then.contains(&place.file)).filter_map(wrong);
        let of_action = same.clone().into_iter().chain(new()).find(|reason| reason.action.is_some());
        of_action.or(same).or_else(|| self.alone(model, old, file?)).or_else(|| new().next())
    }

    /// If the mapping file is not one of this model any more, also if both moved.
    fn alone(&self, model: &Model, old: &Model, file: &str) -> Option<Reason<'a>> {
        let taken = self.mapped.get(&(file, model.name.as_deref())).copied().filter(|(_, other)| other.file != model.file);
        if let Some((file, other)) = taken {
            return Some(Reason { file: Some(file), action: None, why: format!("the mapping now belongs to the model {}", other.shown()).into() });
        }
        let errors = || self.errors.get(name_of(file)).into_iter().flatten();
        let moved = errors().filter(|error| model.file != old.file && !self.old_files.contains(error.file.as_str()));
        // The nearest, if there are several.
        let near = |file: &str| file.split('/').zip(model.file.split('/')).take_while(|(one, other)| one == other).count();
        let error = errors().find(|error| error.file == file).or_else(|| moved.max_by_key(|error| near(&error.file)))?;
        Some(Reason { file: Some(&error.file), action: None, why: error.message.as_str().into() })
    }
}

fn broken(root: &Path, model: &Model, lost: &[(Key, &Code, Reason)]) -> AgentFinding {
    let (key, code, first) = &lost[0];
    let by = first.file.map(|file| format!(", as {} says", plain(file))).unwrap_or_default();
    let why = plain(&first.why);
    let shown = model.shown();
    let Some(action) = first.action else {
        let code: Vec<_> = lost.iter().map(|(_, code, _)| format!("{}.{} in {}", code.host, code.method, plain(&code.file))).collect();
        let message = format!("Before this change, Qedo found the code of the model {shown}{by}: {}. Now it does not: {why}. {ADVICE}", some(&code));
        return finding(root, model, RULE, Severity::Medium, format!("Model {} has lost its code", model.title()), message, model.line, None);
    };
    let mut message = format!(
        "The action {} of the model {shown} belongs to {}.{} in {}{by}. Since this change Qedo does not find it: {why}. {ADVICE}",
        key.0,
        code.host,
        code.method,
        plain(&code.file)
    );
    let others: BTreeSet<_> = lost[1..].iter().map(|((name, _), ..)| (*name).to_owned()).filter(|name| name != key.0).collect();
    if !others.is_empty() {
        message += &format!("\n\nAlso without their code since this change: {}.", some(&others.into_iter().collect::<Vec<_>>()));
    }
    let title = format!("Model {} has lost the code of {}", model.title(), key.0);
    // One in the comments of another file.
    let place = Model { file: action.file.clone().unwrap_or_else(|| model.file.clone()), ..model.clone() };
    finding(root, &place, RULE, Severity::Medium, title, message, action.line, None)
}
