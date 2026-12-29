//! What `qedo links` prints: the models of a checkout.

use std::collections::BTreeSet;

use serde::Deserialize;

use super::outcome::short;
use super::plain;

/// The format that is read here.
const VERSION: u64 = 1;

#[derive(Debug, Default, Deserialize)]
pub(super) struct Links {
    pub models: Vec<Model>,
    /// Files that Qedo cannot read.
    pub errors: Vec<Unread>,
}

#[derive(Debug, Deserialize)]
pub(super) struct Unread {
    pub file: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Model {
    pub name: Option<String>,
    pub file: String,
    pub line: u32,
    /// Of the model and all files that it reads.
    pub digest: String,
    #[serde(default)]
    pub reads: Vec<String>,
    /// Why Qedo cannot read it, as when it names a file outside of the checkout.
    #[serde(default)]
    pub errors: Vec<String>,
    /// If the file has several models, or this one is in the comments of code: the
    /// text of this one, and its first line in the file if it is there.
    pub text: Option<String>,
    pub text_line: Option<u32>,
    /// How it says which code belongs to it, such as `annotations`.
    #[serde(default)]
    pub link: Option<String>,
    /// What it says itself about code.
    #[serde(flatten)]
    pub own: Mapping,
    /// What mapping files say.
    #[serde(default)]
    pub mappings: Vec<MappingFile>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub(super) struct MappingFile {
    pub file: String,
    #[serde(flatten)]
    pub links: Mapping,
}

/// Which code belongs to a model.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Mapping {
    #[serde(default)]
    pub actions: Vec<Action>,
    /// Why Qedo cannot tell.
    #[serde(default)]
    pub link_error: Option<String>,
}

impl Mapping {
    pub fn says_something(&self) -> bool {
        !self.actions.is_empty() || self.link_error.is_some()
    }
}

/// An action with its method, or with the reason why there is none.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub(super) struct Action {
    pub name: String,
    pub line: u32,
    /// Where `line` is, if not in the file of the model.
    pub file: Option<String>,
    pub code: Option<Code>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub(super) struct Code {
    pub file: String,
    #[serde(rename = "type")]
    pub host: String,
    pub method: String,
}

/// What Qedo says about code with syntax that it does not know.
const CUT: &str = "may miss comments from here on";

/// Without the numbers of lines and columns. Others can be of names.
fn without_places(text: &str) -> Vec<&str> {
    let mut last = "";
    let place = |word: &str| word.trim_end_matches([':', ',']).chars().all(|c| c.is_ascii_digit());
    text.split_whitespace().filter(|word| !(matches!(std::mem::replace(&mut last, word), "line" | "column") && place(word))).collect()
}

impl Unread {
    /// What it says, apart from the lines.
    pub fn words(&self) -> Vec<&str> {
        without_places(&self.message)
    }

    /// Whether Qedo did not see all comments of this file.
    pub fn is_cut(&self) -> bool {
        self.message.contains(CUT)
    }
}

impl Model {
    /// Whether it is written in the comments of code. Its text has other lines.
    pub fn in_comments(&self) -> bool {
        !self.file.ends_with(".qed")
    }

    /// Whether some of its comments can be in one of these files, which Qedo did not
    /// see to the end.
    pub fn is_in(&self, cut: &BTreeSet<&str>) -> bool {
        self.in_comments() && (cut.contains(self.file.as_str()) || self.reads.iter().any(|file| cut.contains(file.as_str())))
    }

    // The name of a file can have any letters.
    pub fn title(&self) -> String {
        match &self.name {
            Some(name) => format!("\"{}\"", plain(&short(name.clone()))),
            None => plain(&self.file),
        }
    }

    pub fn shown(&self) -> String {
        match &self.name {
            Some(_) => format!("{} in {}", self.title(), plain(&self.file)),
            None => self.title(),
        }
    }
}

pub(super) fn parse(output: &[u8]) -> anyhow::Result<Links> {
    let document: serde_json::Value = serde_json::from_slice(output)?;
    let version = &document["version"];
    anyhow::ensure!(version.as_u64() == Some(VERSION), "it prints version {version} of the list, and this autoreview reads version {VERSION}");
    Ok(serde_json::from_value(document)?)
}
