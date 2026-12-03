use tree_sitter::Node;

use super::node_text;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum ShellMode {
    #[default]
    Default,
    WindowsDefault,
    Posix {
        pipefail: bool,
        known_pipefail_support: bool,
    },
    Opaque,
}

impl ShellMode {
    pub(super) fn is_explicit(self) -> bool {
        matches!(self, Self::Posix { .. } | Self::Opaque)
    }

    pub(super) fn pipeline_settings(self) -> Option<(bool, bool)> {
        match self {
            Self::Default => Some((false, false)),
            Self::Posix {
                pipefail,
                known_pipefail_support,
            } => Some((pipefail, known_pipefail_support)),
            Self::WindowsDefault | Self::Opaque => None,
        }
    }

    pub(super) fn is_default_posix(self) -> bool {
        self == Self::Default
    }
}

pub(super) fn override_from(instruction: Node<'_>, source: &str) -> Option<ShellMode> {
    if instruction.kind() != "shell_instruction" {
        return None;
    }
    let mut cursor = instruction.walk();
    let array = instruction
        .named_children(&mut cursor)
        .find(|node| node.kind() == "json_string_array")?;
    let mut cursor = array.walk();
    let mut words = array
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "json_string")
        .peekable();
    words.peek()?;
    let argv = words
        .map(|node| serde_json::from_str::<String>(node_text(node, source)))
        .collect::<Result<Vec<_>, _>>();
    Some(
        argv.ok()
            .and_then(|words| parse_shell(&words))
            .unwrap_or(ShellMode::Opaque),
    )
}

fn parse_shell(argv: &[String]) -> Option<ShellMode> {
    let (program, options) = argv.split_first()?;
    let name = program
        .strip_prefix("/bin/")
        .or_else(|| program.strip_prefix("/usr/bin/"))
        .unwrap_or(program);
    let known_pipefail_support = match name {
        "bash" | "zsh" => true,
        "sh" | "ash" | "dash" => false,
        _ => return None,
    };
    let mut pipefail = false;
    let mut options = options.iter().map(String::as_str).peekable();
    while let Some(option) = options.next() {
        if name == "bash" && matches!(option, "--noprofile" | "--norc" | "--posix") {
            continue;
        }
        let enable = option.starts_with('-');
        let flags = option.strip_prefix(['-', '+'])?;
        let prefix = flags.strip_suffix(['c', 'o']).unwrap_or(flags);
        if !prefix
            .bytes()
            .all(|flag| matches!(flag, b'e' | b'E' | b'f' | b'u' | b'v' | b'x'))
        {
            return None;
        }
        if flags.ends_with('o') {
            match options.next()? {
                "pipefail" => pipefail = enable,
                "errexit" | "nounset" | "xtrace" | "noglob" | "verbose" | "errtrace" => {}
                _ => return None,
            }
        } else if enable && flags.ends_with('c') && options.peek().is_none() {
            return Some(ShellMode::Posix {
                pipefail,
                known_pipefail_support,
            });
        } else if flags.is_empty() || flags.ends_with('c') {
            return None;
        }
    }
    None
}
