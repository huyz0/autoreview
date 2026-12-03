use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use autoreview_langsupport::Language;
use autoreview_schema::{Location, LocationRange, Side};

use crate::analyzers::artifact_policy::read_snapshot_file;
use crate::analyzers::framework_checks::python::{django_imported_view, PythonBindings};

pub(in crate::analyzers::dataflow_check) struct View {
    pub function: String,
    pub registration: Location,
}

#[derive(Default)]
pub(in crate::analyzers::dataflow_check) struct Views {
    by_file: BTreeMap<String, Vec<View>>,
    changed: BTreeSet<String>,
}

impl Views {
    pub(in crate::analyzers::dataflow_check) fn for_path(&self, path: &str) -> &[View] {
        self.by_file.get(path).map_or(&[], Vec::as_slice)
    }

    pub(in crate::analyzers::dataflow_check) fn changed_dependencies(
        &self,
    ) -> impl Iterator<Item = &String> {
        self.changed.iter()
    }
}

pub(in crate::analyzers::dataflow_check) fn discover(
    root: &Path,
    changes: &[String],
    conventional: &BTreeSet<PathBuf>,
) -> Views {
    let mut views = Views::default();
    let Ok(root) = root.canonicalize() else {
        return views;
    };
    let mut candidates: BTreeSet<_> = changes
        .iter()
        .filter(|path| path.ends_with(".py"))
        .map(PathBuf::from)
        .collect();
    if candidates.is_empty() {
        return views;
    }
    candidates.extend(
        conventional
            .iter()
            .filter(|path| path.ends_with("urls.py"))
            .cloned(),
    );
    let Some(mut parser) = autoreview_langsupport::parser_for(Language::Python) else {
        return views;
    };
    for candidate in candidates {
        let Some(source) = read_snapshot_file(&root, &candidate)
            .filter(|source| source.contains("urlpatterns") && source.contains("django"))
        else {
            continue;
        };
        let path = candidate.to_string_lossy().replace('\\', "/");
        let Some(tree) = parser
            .parse(&source, None)
            .filter(|tree| !tree.root_node().has_error())
        else {
            continue;
        };
        let bindings = PythonBindings::new(tree.root_node(), &source, &root, &path);
        let changed = changes.contains(&path);
        for view in bindings.django_views(tree.root_node()) {
            let target = if view.external {
                django_imported_view(&root, &candidate, &view.target)
            } else {
                Some((path.clone(), view.target))
            };
            let Some((file, function)) = target else {
                continue;
            };
            if changed {
                views.changed.insert(file.clone());
            }
            views.by_file.entry(file).or_default().push(View {
                function,
                registration: Location {
                    path: path.clone(),
                    range: LocationRange {
                        start_line: view.location.start_position().row as u32 + 1,
                        end_line: Some(view.location.end_position().row as u32 + 1),
                        ..Default::default()
                    },
                    snippet: "Django URL pattern registers this view".into(),
                    side: Side::New,
                },
            });
        }
    }
    if !views.by_file.is_empty()
        && changes.iter().any(|path| {
            path.ends_with(".py")
                && read_snapshot_file(&root, Path::new(path))
                    .is_some_and(|source| source.contains("django") && source.contains("Model"))
        })
    {
        let changed: BTreeSet<_> = changes.iter().map(String::as_str).collect();
        for view in views
            .by_file
            .keys()
            .filter(|view| !changed.contains(view.as_str()))
        {
            let Some(source) = read_snapshot_file(&root, Path::new(view))
                .filter(|source| source.contains("raw") || source.contains("extra"))
            else {
                continue;
            };
            let Some(tree) = parser
                .parse(&source, None)
                .filter(|tree| !tree.root_node().has_error())
            else {
                continue;
            };
            let bindings = PythonBindings::new(tree.root_node(), &source, &root, view);
            let mut pending = vec![tree.root_node()];
            while let Some(node) = pending.pop() {
                if node.kind() == "call"
                    && node
                        .child_by_field_name("function")
                        .and_then(|callee| bindings.django_sql_model(callee))
                        .is_some_and(|model| changed.contains(model.path.as_str()))
                {
                    views.changed.insert(view.clone());
                    break;
                }
                pending.extend(node.named_children(&mut node.walk()));
            }
        }
    }
    views
}
