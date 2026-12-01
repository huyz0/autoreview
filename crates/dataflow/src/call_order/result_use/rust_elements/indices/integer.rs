use tree_sitter::Node;

use crate::lower::rust::element_access::parse_u128_digits;

use super::fixed_cast::{FixedType, FixedValue};

const INTEGER_TYPES: [&str; 12] = [
    "usize", "isize", "u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128",
];

#[derive(Clone, Copy)]
enum CastSource {
    InferredLiteral,
    TypedLiteral(u128),
    Computed,
}

#[derive(Clone, Copy)]
pub(super) struct Integer {
    bits: u128,
    // When complemented, every bit above the portable low 16 bits is set.
    complemented: bool,
    // A shift count can have a different type from its left operand. Its
    // computation must agree even for the narrowest signed integer type.
    fits_i8: bool,
    cast_source: CastSource,
}

pub(super) fn literal(node: Node<'_>, source: &[u8]) -> Option<Integer> {
    let spelling = node.utf8_text(source).ok()?;
    let (digits, cast_source) = INTEGER_TYPES
        .into_iter()
        .find_map(|suffix| {
            Some((
                spelling.strip_suffix(suffix)?,
                CastSource::TypedLiteral(source_max(suffix)?),
            ))
        })
        .unwrap_or((spelling, CastSource::InferredLiteral));
    let number = parse_u128_digits(digits)?;
    Some(Integer {
        bits: number,
        fits_i8: i8::try_from(number).is_ok(),
        cast_source,
        ..Integer::plain(0)
    })
}

fn source_max(ty: &str) -> Option<u128> {
    match ty {
        "usize" => Some(u16::MAX.into()),
        "isize" => Some(i16::MAX as u128),
        _ => Some(FixedType::parse(ty)?.positive_max()),
    }
}

impl Integer {
    fn plain(bits: usize) -> Self {
        Self {
            bits: bits as u128,
            complemented: false,
            fits_i8: i8::try_from(bits).is_ok(),
            cast_source: CastSource::Computed,
        }
    }

    pub(super) fn index(self) -> Option<usize> {
        (!self.complemented)
            .then(|| usize::try_from(self.bits).ok())
            .flatten()
    }

    pub(super) fn complement(self) -> Option<Self> {
        u16::try_from(self.bits).ok()?;
        Some(Self {
            complemented: !self.complemented,
            fits_i8: false,
            cast_source: CastSource::Computed,
            ..self
        })
    }

    pub(super) fn with_annotation(mut self, ty: &str) -> Self {
        if let (CastSource::InferredLiteral, Some(max)) = (self.cast_source, source_max(ty)) {
            self.cast_source = CastSource::TypedLiteral(max);
        }
        self
    }

    pub(super) fn cast_input(self, direct_literal: bool) -> Option<FixedValue> {
        let max = match self.cast_source {
            CastSource::TypedLiteral(max) => max,
            // An unsuffixed literal directly under a cast defaults to i32.
            CastSource::InferredLiteral if direct_literal => i32::MAX as u128,
            CastSource::InferredLiteral => i8::MAX as u128,
            CastSource::Computed if self.fits_i8 => i8::MAX as u128,
            CastSource::Computed => return None,
        };
        (!self.complemented && self.bits <= max).then_some(FixedValue::Nonnegative(self.bits))
    }

    pub(super) fn from_usize_cast(value: FixedValue) -> Option<Self> {
        Some(Self {
            cast_source: CastSource::TypedLiteral(u16::MAX.into()),
            ..Self::plain(value.portable_index()?)
        })
    }

    pub(super) fn binary(self, operator: &str, right: Self) -> Option<Self> {
        let mut result = match operator {
            "&" | "|" | "^" => self.bitwise(operator, right)?,
            "<<" | ">>" => self.shift(operator, right)?,
            _ => Self::plain(usize::from(arithmetic(
                operator,
                self.portable()?,
                right.portable()?,
            )?)),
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
            "&" => (
                left_bits & right_bits,
                self.complemented & right.complemented,
            ),
            "|" => (
                left_bits | right_bits,
                self.complemented | right.complemented,
            ),
            _ => (
                left_bits ^ right_bits,
                self.complemented ^ right.complemented,
            ),
        };
        let bits = if complemented { !bits } else { bits };
        Some(Self {
            complemented,
            ..Self::plain(usize::from(bits))
        })
    }

    fn shift(self, operator: &str, right: Self) -> Option<Self> {
        let left = self.portable()?;
        let amount = u32::try_from(right.index()?).ok()?;
        if !right.fits_i8 || amount >= u16::BITS {
            return None;
        }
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
            let result = Integer::plain(left)
                .binary(operator, Integer::plain(right))
                .and_then(Integer::index);
            assert_eq!(result, expected, "{left} {operator} {right}");
        }
    }
}
