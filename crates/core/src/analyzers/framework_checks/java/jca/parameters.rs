use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{
    children, descendants, jdk,
    transport::{arguments, constructor_of, local_origin, one_argument},
    Hierarchy, Java,
};
use super::{CIPHER, CIPHER_REFERENCE};
use crate::analyzers::framework_checks::Rule;

const IV_SPEC: &str = "javax.crypto.spec.IvParameterSpec";
const GCM_SPEC: &str = "javax.crypto.spec.GCMParameterSpec";

const CBC: Rule = Rule {
    id: "java-aes-cbc-fixed-encryption-iv",
    category: "security",
    subcategories: &["crypto.randomness"],
    title: "JCA AES-CBC encryption uses a predictable fixed IV",
    message: "Generate a fresh, unpredictable IV for each encryption and store it alongside the ciphertext.",
    reference: CIPHER_REFERENCE,
};
const GCM: Rule = Rule {
    id: "java-aes-gcm-fixed-encryption-nonce",
    category: "security",
    subcategories: &["crypto.randomness"],
    title: "JCA AES-GCM encryption uses a fixed nonce",
    message: "Use a fresh nonce for every encryption with the same key. Store the nonce alongside the ciphertext.",
    reference: CIPHER_REFERENCE,
};
pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] = [&CBC, &GCM];

pub(in crate::analyzers::framework_checks::java) fn findings(
    java: &Java<'_>,
    types: &Hierarchy,
) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| {
            node.kind() == "method_invocation"
                && !node.has_error()
                && java.field(*node, "name") == Some("init")
        })
        .filter_map(|init| inspect(java, types, init))
        .collect()
}

fn inspect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    init: Node<'tree>,
) -> Option<AgentFinding> {
    let args = init.child_by_field_name("arguments")?;
    let mut operands = arguments(init)?;
    let mode = operands.next()?;
    operands.next()?;
    let spec = operands.next()?;
    if operands.count() > 1
        || mode.kind() != "field_access"
        || java.field(mode, "field") != Some("ENCRYPT_MODE")
        || !jdk::standard_receiver(java, types, mode.child_by_field_name("object")?, CIPHER)
    {
        return None;
    }
    let (factory, factory_binding) =
        local_origin(java, init.child_by_field_name("object")?, false)?;
    if factory.kind() != "method_invocation"
        || java.field(factory, "name") != Some("getInstance")
        || !jdk::standard_receiver(java, types, factory.child_by_field_name("object")?, CIPHER)
    {
        return None;
    }
    let (spec, spec_binding) = local_origin(java, spec, false)?;
    let transformation = jdk::literal(java, one_argument(factory)?)?.to_ascii_uppercase();
    let (rule, required_bytes, input, cwe, spec_type) = match transformation.as_str() {
        "AES/CBC/PKCS5PADDING" | "AES/CBC/NOPADDING"
            if constructor_of(java, types, spec, IV_SPEC) =>
        {
            (&CBC, 16, one_argument(spec)?, "CWE-329", IV_SPEC)
        }
        "AES/GCM/NOPADDING" if constructor_of(java, types, spec, GCM_SPEC) => {
            let mut parts = arguments(spec)?;
            let bits = integer(java, parts.next()?)?;
            let bytes = parts.next()?;
            if !matches!(bits, 96 | 104 | 112 | 120 | 128) || parts.next().is_some() {
                return None;
            }
            (&GCM, 12, bytes, "CWE-323", GCM_SPEC)
        }
        _ => return None,
    };
    let (bytes, binding) = local_origin(java, input, true)?;
    let byte_origin = if constant_array(java, bytes, binding, required_bytes) {
        binding.unwrap_or(bytes)
    } else if rule.id == GCM.id {
        constant_string_bytes(java, types, bytes, required_bytes)?
    } else {
        return None;
    };
    let mut site = java.location(init.child_by_field_name("name")?);
    site.snippet = if rule.id == CBC.id {
        "Initialize AES-CBC encryption with a fixed IV"
    } else {
        "Initialize AES-GCM encryption with a fixed nonce"
    }
    .into();
    let mut related: Vec<autoreview_schema::Location> = Vec::new();
    let cipher_import = factory
        .child_by_field_name("object")
        .and_then(|owner| jdk::binding_import(java, owner, CIPHER))
        .or_else(|| {
            mode.child_by_field_name("object")
                .and_then(|owner| jdk::binding_import(java, owner, CIPHER))
        });
    let spec_import = spec
        .child_by_field_name("type")
        .and_then(|owner| jdk::binding_import(java, owner, spec_type));
    for (node, caption) in [
        (Some(args), "Encryption mode and parameters passed here"),
        (
            Some(factory_binding.unwrap_or(factory)),
            "JCA cipher transformation",
        ),
        (
            Some(spec_binding.unwrap_or(spec)),
            "Encryption parameters constructed here",
        ),
        (Some(binding.unwrap_or(bytes)), "Fixed bytes supplied here"),
        (Some(byte_origin), "Fixed value defined here"),
        (cipher_import, "JCA Cipher import"),
        (spec_import, "JCA parameter specification import"),
    ] {
        let Some(node) = node else {
            continue;
        };
        let mut location = java.location(node);
        if location.range == site.range || related.iter().any(|other| other.range == location.range)
        {
            continue;
        }
        location.snippet = caption.into();
        related.push(location);
    }
    let mut finding = rule.finding(site, related);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!([cwe]));
    }
    Some(finding)
}

fn constant_array(
    java: &Java<'_>,
    array: Node<'_>,
    binding: Option<Node<'_>>,
    length: usize,
) -> bool {
    if array.kind() == "array_initializer" {
        return binding
            .and_then(|binding| binding.parent())
            .and_then(|declaration| declaration.child_by_field_name("type"))
            .is_some_and(|typ| {
                typ.kind() == "array_type"
                    && java.field(typ, "element") == Some("byte")
                    && java.field(typ, "dimensions") == Some("[]")
            })
            && fixed_elements(java, array, length);
    }
    if array.kind() != "array_creation_expression" || java.field(array, "type") != Some("byte") {
        return false;
    }
    let mut dimensions =
        children(array).filter(|node| matches!(node.kind(), "dimensions" | "dimensions_expr"));
    let Some(dimension) = dimensions.next() else {
        return false;
    };
    if dimensions.next().is_some() {
        return false;
    }
    match (dimension.kind(), array.child_by_field_name("value")) {
        ("dimensions", Some(elements)) if java.text(dimension) == "[]" => {
            fixed_elements(java, elements, length)
        }
        ("dimensions_expr", None) => {
            children(dimension)
                .find(|node| !node.is_extra())
                .and_then(|size| integer(java, size))
                == i32::try_from(length).ok()
        }
        _ => false,
    }
}

fn fixed_elements(java: &Java<'_>, initializer: Node<'_>, length: usize) -> bool {
    let mut count = 0;
    for element in children(initializer).filter(|node| !node.is_extra()) {
        let fixed =
            if element.kind() == "cast_expression" && java.field(element, "type") == Some("byte") {
                element
                    .child_by_field_name("value")
                    .and_then(|value| integer(java, value))
                    .is_some()
            } else {
                integer(java, element).is_some_and(|value| i8::try_from(value).is_ok())
            };
        if !fixed {
            return false;
        }
        count += 1;
    }
    count == length
}

fn integer(java: &Java<'_>, node: Node<'_>) -> Option<i32> {
    let source = java.text(node);
    match node.kind() {
        "decimal_integer_literal" => source.parse().ok(),
        "hex_integer_literal" => i32::from_str_radix(source.get(2..)?, 16).ok(),
        "unary_expression" if source.starts_with('-') => {
            let mut operands = children(node).filter(|part| !part.is_extra());
            let operand = operands.next()?;
            if operands.next().is_some() || operand.kind() != "decimal_integer_literal" {
                return None;
            }
            java.text(operand).parse::<i32>().ok()?.checked_neg()
        }
        _ => None,
    }
}

fn constant_string_bytes<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    conversion: Node<'tree>,
    length: usize,
) -> Option<Node<'tree>> {
    if conversion.kind() != "method_invocation"
        || java.field(conversion, "name") != Some("getBytes")
    {
        return None;
    }
    let (literal, origin) = local_origin(java, conversion.child_by_field_name("object")?, false)?;
    let value = jdk::literal(java, literal)?;
    if !value.is_ascii() || value.len() != length {
        return None;
    }
    let mut args = arguments(conversion)?;
    if let Some(charset) = args.next() {
        let utf8 = jdk::literal(java, charset)
            .is_some_and(|value| value.eq_ignore_ascii_case("UTF-8"))
            || (charset.kind() == "field_access"
                && java.field(charset, "field") == Some("UTF_8")
                && jdk::standard_receiver(
                    java,
                    types,
                    charset.child_by_field_name("object")?,
                    "java.nio.charset.StandardCharsets",
                ));
        if !utf8 || args.next().is_some() {
            return None;
        }
    }
    Some(origin.unwrap_or(literal))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_fixed_parameters_only_for_the_matching_cipher_in_encrypt_mode() {
        let root = tempfile::tempdir().unwrap();
        let path = "Parameters.java";
        let source = r#"import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import java.nio.charset.StandardCharsets;
class Parameters {
    void cbc(SecretKey key) throws Exception {
        var cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        byte[] iv = {(byte) 1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
    }
    void gcm(SecretKey key) throws Exception {
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        String value = "fixed-nonce!";
        var spec = new GCMParameterSpec(128, value.getBytes(StandardCharsets.UTF_8));
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        cipher.init(Cipher.DECRYPT_MODE, key, spec);
    }
    void generated(SecretKey key) throws Exception {
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
    }
    void zeroes(SecretKey key) throws Exception {
        var cipher = Cipher.getInstance("AES/CBC/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[16]), new SecureRandom());
    }
}
"#;
        std::fs::write(root.path().join(path), source).unwrap();
        let actual: Vec<_> = super::super::super::run(root.path(), &[path.into()])
            .into_iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id?;
                RULES
                    .iter()
                    .any(|rule| id == rule.id)
                    .then_some((finding.location.range.start_line, id))
            })
            .collect();
        assert_eq!(
            actual,
            [
                (11, CBC.id.to_owned()),
                (17, GCM.id.to_owned()),
                (28, CBC.id.to_owned()),
            ]
        );
    }
}
