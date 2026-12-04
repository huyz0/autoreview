use std::collections::{hash_map::Entry, HashMap};

use super::{issue, line_range, Location, Resolved, Review, Rule, Service, Side, TOOL};

pub(in crate::analyzers) const DUPLICATE_ENVIRONMENT: Rule = Rule {
    id: "docker-compose-duplicate-environment-name",
    category: "design",
    subcategory: "maintainability.configuration",
    tool: TOOL,
    title: "Compose service declares an environment name more than once",
    reference: "https://docs.docker.com/reference/compose-file/services/#environment",
    enabled_by: "Docker Compose file",
};

pub(super) fn check<'a>(service: &Service<'a>, value: Resolved<'a>, review: &mut Review) {
    match service.aliases.field(value, "environment") {
        Ok(Some(environment)) if environment.node.is_sequence() => {
            inspect_list(service, environment, review)
        }
        Ok(Some(environment)) if !environment.node.is_mapping() && !environment.node.is_null() => {
            incomplete(service, environment.node.line, review);
        }
        Err(_) => incomplete(service, service.key.line, review),
        _ => {}
    }
}

fn inspect_list<'a>(service: &Service<'a>, environment: Resolved<'a>, review: &mut Review) {
    let mut first = HashMap::new();
    for entry in environment.node.sequence() {
        let Ok(resolved) = service.aliases.resolve(environment.child(entry)) else {
            incomplete(service, entry.line, review);
            continue;
        };
        let Some(name) = resolved.node.string_text().and_then(literal_name) else {
            incomplete(service, entry.line, review);
            continue;
        };
        let earlier = match first.entry(name) {
            Entry::Vacant(slot) => {
                slot.insert(entry.line);
                continue;
            }
            Entry::Occupied(slot) => *slot.get(),
        };
        let mut hit = DUPLICATE_ENVIRONMENT.finding(
            service.path,
            line_range(entry.line),
            name,
            format!("Service {} declares {name} more than once. Keep the intended entry or consolidate the values into one declaration.", service.name),
        );
        hit.related_locations = Some(vec![Location {
            path: service.path.into(),
            range: line_range(earlier),
            snippet: format!("First declaration of {name}"),
            side: Side::New,
        }]);
        review.findings.push(hit);
    }
}

fn literal_name(entry: &str) -> Option<&str> {
    let name = entry.split_once('=').map_or(entry, |(name, _)| name);
    let mut chars = name.bytes();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == b'_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == b'_'))
    .then_some(name)
}

fn incomplete(service: &Service<'_>, line: u32, review: &mut Review) {
    let mut limitation = issue(
        service.path,
        Some(line),
        "unresolved_environment_name",
        &format!(
            "Could not resolve an environment name for service {}",
            service.name
        ),
    );
    limitation.rule = Some(DUPLICATE_ENVIRONMENT.id.into());
    review.coverage.push(limitation);
}

#[cfg(test)]
mod tests {
    use super::super::{inspect, ServicePolicies};
    use super::*;

    #[test]
    fn checks_list_names_per_service_and_links_the_first_entry() {
        let source = r#"services:
  api:
    environment:
      - &mode MODE=old-value
      - FLAG=yes
      - MODE
      - *mode
  web:
    environment: [MODE, FLAG]
  mapped:
    environment: {MODE: ready}
  inline:
    environment: [A=first, B=other, A=last]
  unresolved:
    environment: ['${NAME}=value']
"#;
        let mut review = Review::default();
        inspect(
            "compose.yaml",
            source,
            ServicePolicies::default(),
            &mut review,
        );
        assert_eq!(review.findings.len(), 3, "{:#?}", review.findings);
        let locations: Vec<_> = review
            .findings
            .iter()
            .map(|hit| {
                assert_eq!(
                    hit.source.rule_id.as_deref(),
                    Some(DUPLICATE_ENVIRONMENT.id)
                );
                assert!(!hit.message.contains("old-value"));
                (
                    hit.location.range.start_line,
                    hit.related_locations.as_ref().unwrap()[0].range.start_line,
                )
            })
            .collect();
        assert_eq!(locations, [(6, 4), (7, 4), (13, 13)]);
        assert_eq!(review.coverage.len(), 1);
        assert_eq!(
            review.coverage[0].rule.as_deref(),
            Some(DUPLICATE_ENVIRONMENT.id)
        );
    }
}
