use tree_sitter::Node;

use super::{node_text, unquoted};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Variable {
    NoCache,
    CacheDirectory,
    XdgCacheHome,
    Home,
    ExtraIndex,
    NoIndex,
}

impl Variable {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        match name {
            "PIP_NO_CACHE_DIR" => Some(Self::NoCache),
            "PIP_CACHE_DIR" => Some(Self::CacheDirectory),
            "XDG_CACHE_HOME" => Some(Self::XdgCacheHome),
            "HOME" => Some(Self::Home),
            "PIP_EXTRA_INDEX_URL" => Some(Self::ExtraIndex),
            "PIP_NO_INDEX" => Some(Self::NoIndex),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Setting<'source> {
    Literal(&'source str),
    Unknown,
}

impl<'source> Setting<'source> {
    pub(super) fn literal(self) -> Option<&'source str> {
        match self {
            Self::Literal(value) => Some(value),
            Self::Unknown => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct PipEnvironment<'tree> {
    variables: [Option<Node<'tree>>; 6],
    build_arguments: u8,
    pub(super) root_home: bool,
}

impl<'tree> PipEnvironment<'tree> {
    pub(super) fn observe(&mut self, instruction: Node<'tree>, source: &str) {
        if instruction.kind() == "arg_instruction" {
            if let Some(variable) = instruction
                .child_by_field_name("name")
                .and_then(|name| Variable::from_name(node_text(name, source)))
            {
                self.build_arguments |= 1 << variable as usize;
            }
            return;
        }
        for pair in instruction.named_children(&mut instruction.walk()) {
            if let Some(variable) = pair
                .child_by_field_name("name")
                .and_then(|name| Variable::from_name(node_text(name, source)))
            {
                self.variables[variable as usize] = Some(pair);
            }
        }
    }

    pub(super) fn value<'source>(
        &self,
        variable: Variable,
        source: &'source str,
    ) -> Option<Setting<'source>> {
        if let Some(pair) = self.variables[variable as usize] {
            return Some(Setting::Literal(
                pair.child_by_field_name("value")
                    .map_or("", |value| unquoted(node_text(value, source))),
            ));
        }
        (self.build_arguments & (1 << variable as usize) != 0).then_some(Setting::Unknown)
    }

    pub(super) fn clear_variables(&mut self) {
        self.variables.fill(None);
    }

    pub(super) fn overlay_variables(&mut self, pending: Self) {
        for (current, next) in self.variables.iter_mut().zip(pending.variables) {
            *current = next.or(*current);
        }
        self.build_arguments |= pending.build_arguments;
    }
}

pub(super) fn official_python_image(image: &str) -> bool {
    matches!(
        image.split([':', '@']).next(),
        Some(
            "python"
                | "docker.io/library/python"
                | "index.docker.io/library/python"
                | "library/python"
        )
    )
}
