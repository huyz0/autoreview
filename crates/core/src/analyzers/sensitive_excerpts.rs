use std::collections::BTreeMap;

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

#[derive(Default)]
pub(super) struct SensitiveExcerpts(BTreeMap<String, Vec<LocationRange>>);

impl SensitiveExcerpts {
    pub(super) fn add(&mut self, path: &str, range: LocationRange) {
        self.0.entry(path.to_owned()).or_default().push(range);
    }

    /// Whether credential data stands in lines `first` to `last` of `path`.
    pub(super) fn covers(&self, path: &str, first: u32, last: u32) -> bool {
        self.0.get(path).is_some_and(|ranges| {
            ranges.iter().any(|range| range.start_line <= last && first <= range.end_line.unwrap_or(range.start_line))
        })
    }

    pub(super) fn redact(&self, findings: &mut [AgentFinding]) {
        self.redact_with_details(findings, false);
    }

    pub(super) fn redact_details(&self, findings: &mut [AgentFinding]) {
        self.redact_with_details(findings, true);
    }

    fn redact_with_details(&self, findings: &mut [AgentFinding], omit_details: bool) {
        if self.0.is_empty() {
            return;
        }
        let overlaps = |location: &Location| {
            if omit_details && location.side == Side::Old {
                return false;
            }
            let start = location.range.start_line;
            self.covers(&location.path, start, location.range.end_line.unwrap_or(start))
        };
        for finding in findings {
            if overlaps(&finding.location)
                || finding.related_locations.iter().flatten().any(overlaps)
            {
                finding.location.snippet =
                    "Source excerpt omitted because it overlaps credential data [redacted]".into();
                for location in finding.related_locations.iter_mut().flatten() {
                    location.snippet = "Related source excerpt omitted".into();
                }
                finding.suggestion = None;
                finding.suggested_patch = None;
                if omit_details {
                    finding.title = "Finding on a line containing credential data".into();
                    finding.message =
                        "Source details omitted because this finding overlaps credential data."
                            .into();
                    if let Some(meta) = &mut finding.meta {
                        meta.retain(|key, _| matches!(key.as_str(), "rulePackId" | "subcategory"));
                    }
                    finding.tags = None;
                }
            }
        }
    }
}

pub(super) fn jwt_credential_claim_name(name: &str) -> bool {
    let normalized: String = name
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect();
    matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "passphrase"
            | "passwordhash"
            | "privatekey"
            | "clientsecret"
            | "secretkey"
            | "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "authtoken"
            | "sessiontoken"
    )
}
