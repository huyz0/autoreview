use std::{
    collections::{BTreeMap, HashSet},
    str::Chars,
};

use yaml_rust2::{
    parser::{Event, Parser},
    scanner::TScalarStyle,
    Yaml,
};

enum Value {
    Text(String),
    Mapping(Vec<(Node, Node)>),
    Sequence(Vec<Node>),
    Alias(usize),
    Unsupported,
}

pub(super) struct Node {
    value: Value,
    pub(super) line: u32,
    pub(super) end_line: u32,
    anchor: usize,
    tagged: bool,
    merge_key: bool,
    plain_scalar: bool,
    quoted_scalar: bool,
}

impl Node {
    pub(super) fn text(&self) -> Option<&str> {
        match &self.value {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(super) fn string_text(&self) -> Option<&str> {
        let text = self.text()?;
        if self.plain_scalar
            && (text.eq_ignore_ascii_case("null")
                || !matches!(Yaml::from_str(text), Yaml::String(_)))
        {
            return None;
        }
        Some(text)
    }

    pub(super) fn is_tagged(&self) -> bool {
        self.tagged
    }

    pub(super) fn is_plain_scalar(&self) -> bool {
        self.plain_scalar
    }

    pub(super) fn has_unique_direct_fields(&self) -> bool {
        let mut seen = HashSet::new();
        self.is_mapping()
            && !self.is_tagged()
            && self.fields().iter().all(|(key, _)| {
                !key.is_merge_key() && key.text().is_some_and(|key| seen.insert(key))
            })
    }

    pub(super) fn is_quoted_scalar(&self) -> bool {
        self.quoted_scalar
    }

    pub(super) fn boolean(&self) -> Option<bool> {
        if !self.plain_scalar {
            return None;
        }
        match self.text()? {
            "true" | "True" | "TRUE" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => Some(true),
            "false" | "False" | "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => Some(false),
            _ => None,
        }
    }

    pub(super) fn is_null(&self) -> bool {
        self.plain_scalar && matches!(self.text(), Some("" | "~" | "null" | "Null" | "NULL"))
    }

    pub(super) fn fields(&self) -> &[(Node, Node)] {
        match &self.value {
            Value::Mapping(fields) => fields,
            _ => &[],
        }
    }

    pub(super) fn is_mapping(&self) -> bool {
        matches!(self.value, Value::Mapping(_))
    }

    pub(super) fn is_sequence(&self) -> bool {
        matches!(self.value, Value::Sequence(_))
    }

    pub(super) fn is_merge_key(&self) -> bool {
        self.merge_key
    }

    pub(super) fn field(&self, name: &str) -> Option<(&Node, &Node)> {
        let mut matches = self
            .fields()
            .iter()
            .filter(|(key, _)| key.text() == Some(name));
        let (key, value) = matches.next()?;
        matches.next().is_none().then_some((key, value))
    }

    pub(super) fn sequence(&self) -> &[Node] {
        match &self.value {
            Value::Sequence(nodes) => nodes,
            _ => &[],
        }
    }
}

fn parse_node(parser: &mut Parser<Chars<'_>>, depth: usize) -> Option<Node> {
    if depth >= 64 {
        return None;
    }
    let (event, marker) = parser.next_token().ok()?;
    let plain_scalar = matches!(&event, Event::Scalar(_, TScalarStyle::Plain, _, None));
    let quoted_scalar = matches!(
        &event,
        Event::Scalar(
            _,
            TScalarStyle::SingleQuoted | TScalarStyle::DoubleQuoted,
            _,
            None
        )
    );
    let merge_key =
        matches!(&event, Event::Scalar(text, TScalarStyle::Plain, _, None) if text == "<<");
    let (value, anchor, tagged) = match event {
        Event::Scalar(text, _, anchor, None) => (Value::Text(text), anchor, false),
        Event::MappingStart(anchor, tag) => {
            let mut fields = Vec::new();
            while parser.peek().ok()?.0 != Event::MappingEnd {
                fields.push((
                    parse_node(parser, depth + 1)?,
                    parse_node(parser, depth + 1)?,
                ));
            }
            parser.next_token().ok()?;
            (Value::Mapping(fields), anchor, tag.is_some())
        }
        Event::SequenceStart(anchor, tag) => {
            let mut nodes = Vec::new();
            while parser.peek().ok()?.0 != Event::SequenceEnd {
                nodes.push(parse_node(parser, depth + 1)?);
            }
            parser.next_token().ok()?;
            (Value::Sequence(nodes), anchor, tag.is_some())
        }
        Event::Alias(anchor) => (Value::Alias(anchor), 0, false),
        Event::Scalar(..) => (Value::Unsupported, 0, true),
        _ => return None,
    };
    let line = marker.line() as u32;
    let end_line = (parser.peek().ok()?.1.line() as u32)
        .saturating_sub(1)
        .max(line);
    Some(Node {
        value,
        line,
        end_line,
        anchor,
        tagged,
        merge_key,
        plain_scalar,
        quoted_scalar,
    })
}

pub(super) fn document(source: &str) -> Option<Node> {
    let mut stream = documents(source);
    let root = stream.next()?.ok()?;
    stream.next().is_none().then_some(root)
}

pub(super) fn documents(source: &str) -> impl Iterator<Item = Result<Node, u32>> + '_ {
    let mut parser = Parser::new_from_str(source);
    let mut started = parser
        .next_token()
        .is_ok_and(|(event, _)| event == Event::StreamStart);
    std::iter::from_fn(move || {
        if !started {
            return None;
        }
        match parser.next_token() {
            Ok((Event::DocumentStart, mark)) => {
                let result = parse_node(&mut parser, 0)
                    .filter(|_| {
                        parser
                            .next_token()
                            .is_ok_and(|(event, _)| event == Event::DocumentEnd)
                    })
                    .ok_or(mark.line() as u32);
                started = result.is_ok();
                Some(result)
            }
            Ok((Event::StreamEnd, _)) => {
                started = false;
                None
            }
            Ok((_, mark)) => {
                started = false;
                Some(Err(mark.line() as u32))
            }
            Err(error) => {
                started = false;
                Some(Err(error.marker().line() as u32))
            }
        }
    })
}

#[derive(Clone)]
pub(super) struct Resolved<'a> {
    pub(super) node: &'a Node,
    pub(super) evidence: Vec<&'a Node>,
}

impl<'a> Resolved<'a> {
    pub(super) fn new(node: &'a Node) -> Self {
        Self {
            node,
            evidence: Vec::new(),
        }
    }

    pub(super) fn child(&self, node: &'a Node) -> Self {
        Self {
            node,
            evidence: self.evidence.clone(),
        }
    }
}

pub(super) struct Aliases<'a> {
    anchors: BTreeMap<usize, &'a Node>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Unresolved;

impl<'a> Aliases<'a> {
    pub(super) fn new(root: &'a Node) -> Self {
        let mut anchors = BTreeMap::new();
        let mut nodes = vec![root];
        while let Some(node) = nodes.pop() {
            if node.anchor != 0 {
                anchors.insert(node.anchor, node);
            }
            nodes.extend(node.sequence());
            nodes.extend(node.fields().iter().flat_map(|(key, value)| [key, value]));
        }
        Self { anchors }
    }

    pub(super) fn resolve(&self, value: Resolved<'a>) -> Result<Resolved<'a>, Unresolved> {
        self.resolve_with_budget(value, &mut 64)
    }

    pub(super) fn field(
        &self,
        value: Resolved<'a>,
        name: &str,
    ) -> Result<Option<Resolved<'a>>, Unresolved> {
        self.lookup(value, name, &mut 64)
    }

    fn resolve_with_budget(
        &self,
        mut value: Resolved<'a>,
        budget: &mut usize,
    ) -> Result<Resolved<'a>, Unresolved> {
        while let Value::Alias(anchor) = value.node.value {
            *budget = budget.checked_sub(1).ok_or(Unresolved)?;
            value.evidence.push(value.node);
            value.node = self.anchors.get(&anchor).copied().ok_or(Unresolved)?;
        }
        status(!value.node.tagged)?;
        Ok(value)
    }

    fn lookup(
        &self,
        value: Resolved<'a>,
        name: &str,
        budget: &mut usize,
    ) -> Result<Option<Resolved<'a>>, Unresolved> {
        *budget = budget.checked_sub(1).ok_or(Unresolved)?;
        let value = self.resolve_with_budget(value, budget)?;
        let Value::Mapping(fields) = &value.node.value else {
            return Err(Unresolved);
        };
        let find = |matches_key: &dyn Fn(&Node) -> bool| {
            let mut matches = fields.iter().filter(|(key, _)| matches_key(key));
            let found = matches.next();
            status(matches.next().is_none())?;
            Ok(found)
        };
        if let Some((key, node)) = find(&|key| key.text() == Some(name))? {
            let mut child = value.child(node);
            child.evidence.push(key);
            return self.resolve_with_budget(child, budget).map(Some);
        }
        let Some((key, source)) = find(&Node::is_merge_key)? else {
            return Ok(None);
        };
        let mut merged = value.child(source);
        merged.evidence.push(key);
        let merged = self.resolve_with_budget(merged, budget)?;
        if let Value::Sequence(sequence) = &merged.node.value {
            for node in sequence {
                if let Some(found) = self.lookup(merged.child(node), name, budget)? {
                    return Ok(Some(found));
                }
            }
            Ok(None)
        } else {
            self.lookup(merged, name, budget)
        }
    }
}

fn status(supported: bool) -> Result<(), Unresolved> {
    supported.then_some(()).ok_or(Unresolved)
}
