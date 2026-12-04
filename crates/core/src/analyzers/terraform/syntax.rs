use anyhow::{Context, Result};
use tree_sitter::{Node, Parser};

#[derive(Clone, Copy)]
pub(super) enum Format {
    Hcl,
    Json,
}

impl Format {
    pub(super) fn for_path(path: &str) -> Option<Self> {
        if path.ends_with(".tf") {
            Some(Self::Hcl)
        } else if path.ends_with(".tf.json") {
            Some(Self::Json)
        } else {
            None
        }
    }

    pub(super) fn parser(self) -> Result<Parser> {
        let mut parser = Parser::new();
        let language = match self {
            Self::Hcl => tree_sitter_hcl::LANGUAGE,
            Self::Json => tree_sitter_json::LANGUAGE,
        };
        parser
            .set_language(&language.into())
            .context("could not load Terraform grammar")?;
        Ok(parser)
    }
}

pub(super) struct Source<'source> {
    pub format: Format,
    pub text: &'source str,
}

#[derive(Clone, Copy)]
pub(super) struct Field<'tree> {
    pub site: Node<'tree>,
    pub key: Node<'tree>,
    pub value: Node<'tree>,
}

pub(super) struct Resource<'tree> {
    pub kind: Node<'tree>,
    pub name: Node<'tree>,
    pub body: Node<'tree>,
    pub site: Node<'tree>,
}

impl Source<'_> {
    pub(super) fn valid_document(&self, root: Node<'_>) -> bool {
        if root.has_error() {
            return false;
        }
        match self.format {
            Format::Hcl => named(root).all(|node| node.kind() == "body"),
            Format::Json => {
                named(root)
                    .next()
                    .is_some_and(|node| node.kind() == "object")
                    && serde_json::from_str::<serde::de::IgnoredAny>(self.text).is_ok()
            }
        }
    }

    pub(super) fn resources<'tree>(&self, root: Node<'tree>) -> Vec<Resource<'tree>> {
        self.declarations(root, "resource")
    }

    pub(super) fn data_sources<'tree>(&self, root: Node<'tree>) -> Vec<Resource<'tree>> {
        self.declarations(root, "data")
    }

    pub(super) fn provider_bodies<'tree>(
        &self,
        root: Node<'tree>,
        label: &str,
    ) -> Vec<Node<'tree>> {
        match self.format {
            Format::Hcl => named(root)
                .filter(|node| node.kind() == "body")
                .flat_map(named)
                .filter_map(|block| {
                    let mut parts = hcl_block_parts(block, self, "provider")?
                        .filter(|node| !matches!(node.kind(), "block_start" | "block_end"));
                    if self.key_name(parts.next()?).as_deref() != Some(label) {
                        return None;
                    }
                    let body = parts.next().filter(|node| node.kind() == "body")?;
                    parts.next().is_none().then_some(body)
                })
                .collect(),
            Format::Json => named(root)
                .flat_map(json_members)
                .filter(|field| self.key_name(field.key).as_deref() == Some("provider"))
                .flat_map(|field| objects(field.value))
                .flat_map(json_members)
                .filter(|field| self.key_name(field.key).as_deref() == Some(label))
                .flat_map(|field| objects(field.value))
                .collect(),
        }
    }

    fn declarations<'tree>(&self, root: Node<'tree>, kind: &str) -> Vec<Resource<'tree>> {
        match self.format {
            Format::Hcl => named(root)
                .filter(|node| node.kind() == "body")
                .flat_map(named)
                .filter_map(|block| {
                    let mut parts = hcl_block_parts(block, self, kind)?;
                    let label = parts.next()?;
                    let name = parts.next()?;
                    if !matches!(name.kind(), "identifier" | "string_lit") {
                        return None;
                    }
                    // Empty HCL declarations have no body node. The block itself
                    // still exposes an empty set of attributes and nested blocks.
                    let body = parts.find(|node| node.kind() == "body").unwrap_or(block);
                    Some(Resource {
                        kind: label,
                        name,
                        body,
                        site: block,
                    })
                })
                .collect(),
            Format::Json => named(root)
                .flat_map(json_members)
                .filter(|field| self.key_name(field.key).as_deref() == Some(kind))
                .flat_map(|field| objects(field.value))
                .flat_map(json_members)
                .flat_map(|field| {
                    objects(field.value)
                        .flat_map(json_members)
                        .flat_map(move |named_resource| {
                            objects(named_resource.value).map(move |body| Resource {
                                kind: field.key,
                                name: named_resource.key,
                                body,
                                site: named_resource.site,
                            })
                        })
                })
                .collect(),
        }
    }

    pub(super) fn labeled_hcl_block<'tree>(
        &self,
        root: Node<'tree>,
        kind: &str,
        label: &str,
    ) -> Option<Node<'tree>> {
        let mut matches = named(root)
            .filter(|node| node.kind() == "body")
            .flat_map(named)
            .filter_map(|block| {
                let mut parts = hcl_block_parts(block, self, kind)?
                    .filter(|node| !matches!(node.kind(), "block_start" | "block_end"));
                if self.string(parts.next()?).as_deref() != Some(label) {
                    return None;
                }
                let body = parts.next().filter(|node| node.kind() == "body");
                Some(body.filter(|_| parts.next().is_none()))
            });
        let body = matches.next()?;
        matches.next().is_none().then_some(body).flatten()
    }

    pub(super) fn field<'tree>(&self, body: Node<'tree>, name: &str) -> Option<Field<'tree>> {
        let mut matched = self
            .fields(body)
            .filter(|field| self.key_name(field.key).as_deref() == Some(name));
        let field = matched.next()?;
        matched.next().is_none().then_some(field)
    }

    pub(super) fn has_field(&self, body: Node<'_>, name: &str) -> bool {
        self.fields(body)
            .any(|field| self.key_name(field.key).as_deref() == Some(name))
    }

    pub(super) fn fields<'tree>(&self, body: Node<'tree>) -> impl Iterator<Item = Field<'tree>> {
        let format = self.format;
        named(body).filter_map(move |node| match format {
            Format::Hcl => hcl_attribute(node),
            Format::Json => json_pair(node),
        })
    }

    pub(super) fn blocks<'tree>(&self, body: Node<'tree>, name: &str) -> Vec<Node<'tree>> {
        match self.format {
            Format::Hcl => named(body)
                .filter_map(|block| {
                    hcl_block_parts(block, self, name)?.find(|node| node.kind() == "body")
                })
                .collect(),
            Format::Json => self
                .field(body, name)
                .into_iter()
                .flat_map(|field| objects(field.value))
                .collect(),
        }
    }

    pub(super) fn single_label_block_names<'tree>(
        &self,
        body: Node<'tree>,
        name: &str,
    ) -> Vec<Node<'tree>> {
        match self.format {
            Format::Hcl => named(body)
                .filter_map(|block| {
                    let mut parts = hcl_block_parts(block, self, name)?
                        .filter(|part| !matches!(part.kind(), "block_start" | "block_end"));
                    let label = parts.next()?;
                    self.string(label)?;
                    match (parts.next(), parts.next()) {
                        (None, None) => Some(label),
                        (Some(body), None) if body.kind() == "body" => Some(label),
                        _ => None,
                    }
                })
                .collect(),
            Format::Json => self.field(body, name).into_iter()
                .flat_map(|field| objects(field.value))
                .filter_map(|object| {
                    let mut entries = json_members(object);
                    let field = entries.next()?;
                    (field.value.kind() == "object" && entries.next().is_none()).then_some(field.key)
                })
                .collect(),
        }
    }

    pub(super) fn block<'tree>(&self, body: Node<'tree>, name: &str) -> Option<Node<'tree>> {
        match self.blocks(body, name).as_slice() {
            [block] => Some(*block),
            _ => None,
        }
    }

    pub(super) fn complete_blocks<'tree>(
        &self,
        body: Node<'tree>,
        name: &str,
    ) -> Option<Vec<Node<'tree>>> {
        match self.format {
            Format::Hcl => {
                if self.has_field(body, name)
                    || named(body).any(|block| {
                        hcl_block_parts(block, self, "dynamic")
                            .and_then(|mut parts| self.key_name(parts.next()?))
                            .as_deref()
                            == Some(name)
                    })
                {
                    return None;
                }
                named(body)
                    .filter_map(|block| {
                        let mut parts = hcl_block_parts(block, self, name)?
                            .filter(|node| !matches!(node.kind(), "block_start" | "block_end"));
                        Some(match parts.next() {
                            Some(body) if body.kind() == "body" && parts.next().is_none() => {
                                Some(body)
                            }
                            None => Some(block),
                            _ => None,
                        })
                    })
                    .collect()
            }
            Format::Json => {
                if self.has_field(body, "dynamic") {
                    return None;
                }
                match self.field(body, name) {
                    Some(field) if field.value.kind() == "object" => Some(vec![field.value]),
                    Some(field) if field.value.kind() == "array" => named(field.value)
                        .map(|item| (item.kind() == "object").then_some(item))
                        .collect(),
                    None if !self.has_field(body, name) => Some(Vec::new()),
                    _ => None,
                }
            }
        }
    }

    pub(super) fn has_block(&self, body: Node<'_>, name: &str) -> bool {
        match self.format {
            Format::Hcl => named(body).any(|block| hcl_block_parts(block, self, name).is_some()),
            Format::Json => self.has_field(body, name),
        }
    }

    pub(super) fn dynamic_blocks<'tree>(&self, body: Node<'tree>, name: &str) -> Vec<Node<'tree>> {
        match self.format {
            Format::Hcl => named(body)
                .filter_map(|block| {
                    let mut parts = hcl_block_parts(block, self, "dynamic")?;
                    let label = self.key_name(parts.next()?)?;
                    if label != name {
                        return None;
                    }
                    parts.find(|node| node.kind() == "body")
                })
                .collect(),
            Format::Json => self
                .blocks(body, "dynamic")
                .into_iter()
                .flat_map(|container| self.blocks(container, name))
                .collect(),
        }
    }

    pub(super) fn map_fields<'tree>(&self, expression: Node<'tree>) -> Vec<Field<'tree>> {
        let object = unwrap(expression);
        if object.kind() != "object" {
            return Vec::new();
        }
        match self.format {
            Format::Hcl => named(object)
                .filter(|node| node.kind() == "object_elem")
                .filter_map(|site| {
                    Some(Field {
                        site,
                        key: site.child_by_field_name("key")?,
                        value: site.child_by_field_name("val")?,
                    })
                })
                .collect(),
            Format::Json => json_members(object).collect(),
        }
    }

    /// Distinguishes a missing field from nonliteral object keys or competing fields.
    pub(super) fn direct_map_field<'tree>(
        &self,
        object: Node<'tree>,
        name: &str,
    ) -> Option<Option<Field<'tree>>> {
        if !self.is_object(object) {
            return None;
        }
        let mut result = None;
        for field in self.map_fields(object) {
            if self.key_name(field.key)? == name && result.replace(field).is_some() {
                return None;
            }
        }
        Some(result)
    }

    pub(super) fn is_object(&self, expression: Node<'_>) -> bool {
        unwrap(expression).kind() == "object"
    }

    pub(super) fn key_name(&self, key: Node<'_>) -> Option<String> {
        let raw = self.spelling(key);
        if matches!(self.format, Format::Hcl)
            && raw
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            && !raw.is_empty()
        {
            return Some(raw.to_owned());
        }
        match self.format {
            Format::Hcl => self.string(key),
            Format::Json => serde_json::from_str(raw).ok(),
        }
    }

    pub(super) fn string(&self, expression: Node<'_>) -> Option<String> {
        self.template_text(expression)
            .filter(|value| !value.contains("${") && !value.contains("%{"))
    }

    pub(super) fn template_text(&self, expression: Node<'_>) -> Option<String> {
        let node = unwrap(expression);
        if !matches!(node.kind(), "string_lit" | "quoted_template" | "string") {
            return None;
        }
        serde_json::from_str(self.spelling(node)).ok()
    }

    pub(super) fn nested_hcl_bodies<'tree>(
        &self,
        body: Node<'tree>,
    ) -> impl Iterator<Item = Node<'tree>> {
        let hcl = matches!(self.format, Format::Hcl);
        named(body)
            .filter(move |node| hcl && node.kind() == "block")
            .filter_map(|node| named(node).find(|part| part.kind() == "body"))
    }

    pub(super) fn nonempty_literal_string(&self, expression: Node<'_>) -> bool {
        let node = unwrap(expression);
        if matches!(node.kind(), "quoted_template" | "heredoc_template") {
            let mut nonempty = false;
            for part in named(node) {
                match part.kind() {
                    "template_interpolation" | "template_directive" => return false,
                    "template_literal" => nonempty |= !self.spelling(part).trim().is_empty(),
                    _ => {}
                }
            }
            nonempty
        } else {
            self.string(node).is_some_and(|value| !value.is_empty())
        }
    }

    pub(super) fn could_be_nonempty_string(&self, expression: Node<'_>) -> bool {
        if let Some(value) = self.string(expression) {
            return !value.trim().is_empty();
        }
        let expression = unwrap(expression);
        match self.format {
            Format::Json => expression.kind() == "string",
            Format::Hcl => {
                matches!(
                    expression.kind(),
                    "quoted_template"
                        | "heredoc_template"
                        | "variable_expr"
                        | "function_call"
                        | "conditional"
                ) || (expression.kind() == "expression"
                    && named(expression)
                        .next()
                        .is_some_and(|part| part.kind() == "variable_expr"))
            }
        }
    }

    pub(super) fn static_document_text(&self, expression: Node<'_>) -> Option<String> {
        let node = unwrap(expression);
        if node.kind() != "heredoc_template" {
            return self.string(node);
        }
        if !self.nonempty_literal_string(node) {
            return None;
        }
        let (_, content) = self.spelling(node).split_once('\n')?;
        Some(content.rsplit_once('\n')?.0.to_owned())
    }

    pub(super) fn sequence<'tree>(&self, expression: Node<'tree>) -> Option<Vec<Node<'tree>>> {
        let node = unwrap(expression);
        match node.kind() {
            "tuple" => Some(
                named(node)
                    .filter(|item| item.kind() == "expression")
                    .collect(),
            ),
            "array" => Some(named(node).collect()),
            _ => None,
        }
    }

    pub(super) fn literal_collection_nonempty(&self, expression: Node<'_>) -> Option<bool> {
        let value = unwrap(expression);
        if value.kind() == "object" {
            Some(!self.map_fields(value).is_empty())
        } else if value.kind() == "function_call" {
            let first = self.call_argument(value, "toset")?;
            self.sequence(first).map(|elements| !elements.is_empty())
        } else {
            self.sequence(value).map(|elements| !elements.is_empty())
        }
    }

    pub(super) fn literal_sequence<'tree>(
        &self,
        expression: Node<'tree>,
    ) -> Option<Vec<Node<'tree>>> {
        let items = self
            .call_argument(expression, "toset")
            .or_else(|| self.call_argument(expression, "tolist"))
            .unwrap_or(expression);
        self.sequence(items)
    }

    pub(super) fn sequence_contains_string(&self, expression: Node<'_>, expected: &str) -> bool {
        self.literal_sequence(expression).is_some_and(|items| {
            items
                .into_iter()
                .any(|item| self.string(item).as_deref() == Some(expected))
        })
    }

    pub(super) fn call_argument<'tree>(
        &self,
        expression: Node<'tree>,
        name: &str,
    ) -> Option<Node<'tree>> {
        let node = unwrap(expression);
        if node.kind() != "function_call" {
            return None;
        }
        let mut parts = named(node);
        if self.spelling(parts.next()?) != name {
            return None;
        }
        let mut args = named(parts.next()?);
        let first = args.next()?;
        args.next().is_none().then_some(first)
    }

    pub(super) fn call_arguments<'tree>(
        &self,
        expression: Node<'tree>,
    ) -> Option<Vec<Node<'tree>>> {
        let node = unwrap(expression);
        if node.kind() != "function_call" {
            return None;
        }
        let mut parts = named(node);
        let name = self.spelling(parts.next()?);
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return None;
        }
        Some(
            parts
                .next()
                .map(|args| named(args).collect())
                .unwrap_or_default(),
        )
    }

    pub(super) fn unsigned_integer(&self, expression: Node<'_>) -> Option<u64> {
        self.spelling(unwrap(expression)).parse().ok()
    }

    pub(super) fn signed_integer(&self, expression: Node<'_>) -> Option<i64> {
        self.spelling(unwrap(expression)).parse().ok()
    }

    pub(super) fn boolean(&self, expression: Node<'_>) -> Option<bool> {
        let node = unwrap(expression);
        match (node.kind(), self.spelling(node)) {
            ("bool_lit" | "true", "true") => Some(true),
            ("bool_lit" | "false", "false") => Some(false),
            _ => None,
        }
    }

    pub(super) fn coerced_boolean(&self, expression: Node<'_>) -> Option<bool> {
        self.boolean(expression)
            .or_else(|| match self.string(expression).as_deref() {
                Some("true") => Some(true),
                Some("false") => Some(false),
                _ => None,
            })
    }

    pub(super) fn is_null(&self, expression: Node<'_>) -> bool {
        matches!(unwrap(expression).kind(), "null_lit" | "null")
    }

    pub(super) fn is_numeric_literal(&self, expression: Node<'_>) -> bool {
        let raw = self.spelling(unwrap(expression));
        raw.starts_with(|ch: char| ch.is_ascii_digit() || ch == '-') && raw.parse::<f64>().is_ok()
    }

    pub(super) fn reference_text(&self, expression: Node<'_>) -> Option<String> {
        let raw = self.spelling(unwrap(expression));
        match self.format {
            Format::Hcl => Some(raw.to_owned()),
            Format::Json => {
                let text: String = serde_json::from_str(raw).ok()?;
                Some(
                    text.strip_prefix(concat!("$", "{"))?
                        .strip_suffix('}')?
                        .trim()
                        .to_owned(),
                )
            }
        }
    }

    fn spelling(&self, node: Node<'_>) -> &str {
        node.utf8_text(self.text.as_bytes()).unwrap_or_default()
    }
}

fn hcl_block_parts<'tree>(
    block: Node<'tree>,
    source: &Source<'_>,
    name: &str,
) -> Option<impl Iterator<Item = Node<'tree>>> {
    if block.kind() != "block" {
        return None;
    }
    let mut parts = named(block);
    (source.spelling(parts.next()?) == name).then_some(parts)
}

fn hcl_attribute(node: Node<'_>) -> Option<Field<'_>> {
    if node.kind() != "attribute" {
        return None;
    }
    let mut children = named(node);
    Some(Field {
        site: node,
        key: children.next()?,
        value: children.next()?,
    })
}

fn json_members(object: Node<'_>) -> impl Iterator<Item = Field<'_>> {
    named(object)
        .filter(move |_| object.kind() == "object")
        .filter_map(json_pair)
}

fn json_pair(site: Node<'_>) -> Option<Field<'_>> {
    if site.kind() != "pair" {
        return None;
    }
    Some(Field {
        site,
        key: site.child_by_field_name("key")?,
        value: site.child_by_field_name("value")?,
    })
}

fn objects(value: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let elements: Vec<_> = match value.kind() {
        "object" => vec![value],
        "array" => named(value)
            .filter(|node| node.kind() == "object")
            .collect(),
        _ => Vec::new(),
    };
    elements.into_iter()
}

fn unwrap(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "expression" | "literal_value" | "collection_value" | "template_expr"
    ) {
        let mut children = named(node);
        let (Some(inner), None) = (children.next(), children.next()) else {
            break;
        };
        node = inner;
    }
    node
}

fn named(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|part| !part.is_extra())
        .collect::<Vec<_>>()
        .into_iter()
}
