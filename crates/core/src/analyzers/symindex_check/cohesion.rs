use std::collections::{BTreeMap, BTreeSet, HashSet};

use autoreview_schema::{
    AgentFinding, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
};
use autoreview_symindex::{MethodDecl, TypeDecl};

use super::path_str;

const MIN_METHODS_PER_GROUP: usize = 3;
const MIN_FIELDS_PER_GROUP: usize = 2;

pub(super) fn finding(declaration: &TypeDecl) -> Option<AgentFinding> {
    let methods: Vec<_> = declaration
        .methods
        .iter()
        .filter(|method| !method.own_field_accesses.is_empty())
        .collect();
    if methods.len() < 2 * MIN_METHODS_PER_GROUP || methods.len() * 2 < declaration.methods.len() {
        return None;
    }
    let groups = state_groups(&methods);
    let separate: Vec<_> = groups
        .iter()
        .filter(|group| {
            group.methods.len() >= MIN_METHODS_PER_GROUP && group.fields >= MIN_FIELDS_PER_GROUP
        })
        .collect();
    if separate.len() < 2 {
        return None;
    }
    let related = separate
        .iter()
        .flat_map(|group| {
            group.methods.iter().map(|&index| {
                let method = methods[index];
                Location {
                    path: path_str(&method.file),
                    range: LocationRange {
                        start_line: method.start_line,
                        end_line: Some(method.end_line),
                        ..Default::default()
                    },
                    snippet: method.name.clone(),
                    side: Side::New,
                }
            })
        })
        .collect();
    Some(AgentFinding {
        source: FindingSource {
            kind: FindingSourceKind::Analyzer, tool: "autoreview-symindex".into(),
            rule_id: Some("low-cohesion-disjoint-field-groups".into()), aspect: None, backend: None,
        },
        category: "design".into(),
        severity: Severity::Low,
        confidence: 0.65,
        title: "Methods operate on separate groups of fields".into(),
        message: format!(
            "{} has {} substantial method groups with no shared field access in the symbol index. Review whether those groups have separate responsibilities or are connected through method calls.",
            declaration.name, separate.len()
        ),
        location: Location {
            path: path_str(&declaration.file),
            range: LocationRange { start_line: declaration.start_line, ..Default::default() },
            snippet: declaration.name.clone(),
            side: Side::New,
        },
        related_locations: Some(related),
        suggestion: None,
        tags: None,
        meta: None,
        suggested_patch: None,
    })
}

struct Group {
    methods: Vec<usize>,
    fields: usize,
}

fn state_groups(methods: &[&MethodDecl]) -> Vec<Group> {
    let mut accessors = BTreeMap::<&str, Vec<usize>>::new();
    for (index, method) in methods.iter().enumerate() {
        for access in &method.own_field_accesses {
            accessors.entry(&access.field_name).or_default().push(index);
        }
    }
    let mut seen = HashSet::new();
    let mut groups = Vec::new();
    for start in 0..methods.len() {
        if !seen.insert(start) {
            continue;
        }
        let mut fields = BTreeSet::new();
        let mut members = vec![start];
        let mut cursor = 0;
        while let Some(&index) = members.get(cursor) {
            for access in &methods[index].own_field_accesses {
                let name = access.field_name.as_str();
                if fields.insert(name) {
                    members.extend(
                        accessors[name]
                            .iter()
                            .copied()
                            .filter(|&other| seen.insert(other)),
                    );
                }
            }
            cursor += 1;
        }
        groups.push(Group {
            methods: members,
            fields: fields.len(),
        });
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_disjoint_state_when_each_group_has_multiple_methods_and_fields() {
        let source = r#"class Example {
  int invoices, invoiceLimit;
  int tickets, ticketLimit;
  int invoiceTotal() { return this.invoices + this.invoiceLimit; }
  void addInvoice() { this.invoices++; }
  void resetInvoiceLimit() { this.invoiceLimit = 0; }
  int ticketTotal() { return this.tickets + this.ticketLimit; }
  void addTicket() { this.tickets++; }
  void resetTicketLimit() { this.ticketLimit = 0; }
}"#;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Example.java");
        std::fs::write(&path, source).unwrap();
        let index = autoreview_symindex::build_index(root.path());
        let hit = finding(&index.types[0]).expect("the two groups have disjoint field references");
        assert_eq!(hit.related_locations.unwrap().len(), 6);
        std::fs::write(
            &path,
            source.replace(
                "return this.invoices + this.invoiceLimit;",
                "return this.invoices + this.invoiceLimit + this.tickets;",
            ),
        )
        .unwrap();
        let connected = autoreview_symindex::build_index(root.path());
        assert!(finding(&connected.types[0]).is_none());
    }
}
