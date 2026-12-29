//! What `qedo links` prints: the models of a checkout.

use serde::Deserialize;

use super::outcome::short;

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
    /// If the file has several models: the text of this one, and its first line.
    pub text: Option<String>,
    pub text_line: Option<u32>,
}

impl Model {
    pub fn title(&self) -> String {
        match &self.name {
            Some(name) => format!("\"{}\"", short(name.clone())),
            None => self.file.clone(),
        }
    }

    pub fn shown(&self) -> String {
        match &self.name {
            Some(_) => format!("{} in {}", self.title(), self.file),
            None => self.file.clone(),
        }
    }
}

pub(super) fn parse(output: &[u8]) -> anyhow::Result<Links> {
    let document: serde_json::Value = serde_json::from_slice(output)?;
    let version = &document["version"];
    anyhow::ensure!(version.as_u64() == Some(VERSION), "it prints version {version} of the list, and this autoreview reads version {VERSION}");
    Ok(serde_json::from_value(document)?)
}
