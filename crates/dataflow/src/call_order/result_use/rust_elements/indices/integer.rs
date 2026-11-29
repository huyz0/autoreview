use tree_sitter::Node;

use crate::lower::rust::element_access::{literal_usize, parse_usize_digits};

#[derive(Clone, Copy)]
pub(super) struct Integer {
    bits: usize,
    // When complemented, every bit above the portable low 16 bits is set.
    complemented: bool,
    // A shift count can have a different type from its left operand. Its
    // computation must agree even for the narrowest signed integer type.
    fits_i8: bool,
}

pub(super) fn literal(node: Node<'_>, source: &[u8]) -> Option<Integer> {
    let spelling = node.utf8_text(source).ok()?;
    let number = literal_usize(node, source).or_else(|| {
        ["u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128", "isize"]
            .into_iter().find_map(|suffix| spelling.strip_suffix(suffix).and_then(parse_usize_digits))
    })?;
    Some(Integer::plain(number))
}

impl Integer {
    fn plain(bits: usize) -> Self {
        Self { bits, complemented: false, fits_i8: i8::try_from(bits).is_ok() }
    }

    pub(super) fn index(self) -> Option<usize> {
        (!self.complemented).then_some(self.bits)
    }

    pub(super) fn complement(self) -> Option<Self> {
        u16::try_from(self.bits).ok()?;
        Some(Self { complemented: !self.complemented, fits_i8: false, ..self })
    }

    pub(super) fn binary(self, operator: &str, right: Self) -> Option<Self> {
        let mut result = match operator {
            "&" | "|" | "^" => self.bitwise(operator, right)?,
            "<<" | ">>" => self.shift(operator, right)?,
            _ => Self::plain(usize::from(arithmetic(operator, self.portable()?, right.portable()?)?)),
        };
        result.fits_i8 &= self.fits_i8 && right.fits_i8;
        Some(result)
    }

    fn portable(self) -> Option<u16> {
        u16::try_from(self.index()?).ok()
    }

    fn low_bits(self) -> Option<u16> {
        let bits = u16::try_from(self.bits).ok()?;
        Some(if self.complemented { !bits } else { bits })
    }

    fn bitwise(self, operator: &str, right: Self) -> Option<Self> {
        let left_bits = self.low_bits()?;
        let right_bits = right.low_bits()?;
        let (bits, complemented) = match operator {
            "&" => (left_bits & right_bits, self.complemented & right.complemented),
            "|" => (left_bits | right_bits, self.complemented | right.complemented),
            _ => (left_bits ^ right_bits, self.complemented ^ right.complemented),
        };
        let bits = if complemented { !bits } else { bits };
        Some(Self { complemented, ..Self::plain(usize::from(bits)) })
    }

    fn shift(self, operator: &str, right: Self) -> Option<Self> {
        let left = self.portable()?;
        let amount = u32::try_from(right.index()?).ok()?;
        if !right.fits_i8 || amount >= u16::BITS { return None; }
        // Widen before shifting so truncation on a 16-bit target cannot hide set bits.
        let bits = match operator {
            "<<" => u16::try_from(u32::from(left) << amount).ok()?,
            _ => left >> amount,
        };
        let mut result = Self::plain(usize::from(bits));
        result.fits_i8 &= amount < i8::BITS;
        Some(result)
    }
}

fn arithmetic(operator: &str, left: u16, right: u16) -> Option<u16> {
    match operator {
        "+" => left.checked_add(right),
        "-" => left.checked_sub(right),
        "*" => left.checked_mul(right),
        "/" => left.checked_div(right),
        "%" => left.checked_rem(right),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::Integer;

    #[test]
    fn index_operations_require_portable_intermediate_values() {
        let max = usize::from(u16::MAX);
        for (operator, left, right, expected) in [
            ("+", max - 1, 1, Some(max)),
            ("+", max, 1, None),
            ("-", 0, 1, None),
            ("*", max, 2, None),
            ("/", 0, 0, None),
            ("%", 1, 0, None),
            ("<<", 1, 15, Some(32_768)),
            ("<<", 16_384, 2, None),
            ("<<", 0, 16, None),
            (">>", 32_768, 15, Some(1)),
            (">>", 1, 16, None),
        ] {
            let result = Integer::plain(left).binary(operator, Integer::plain(right)).and_then(Integer::index);
            assert_eq!(result, expected, "{left} {operator} {right}");
        }
    }
}
