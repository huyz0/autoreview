use crate::lower::rust::element_access::parse_u128_digits;

#[derive(Clone, Copy)]
pub(super) struct FixedType {
    bits: u32,
    signed: bool,
}

#[derive(Clone, Copy)]
pub(super) enum FixedValue {
    Nonnegative(u128),
    Negative(i128),
}

impl FixedType {
    pub(super) fn parse(name: &str) -> Option<Self> {
        let (prefix, width) = name.split_at_checked(1)?;
        let signed = match prefix {
            "i" => true,
            "u" => false,
            _ => return None,
        };
        let bits = match width {
            "8" => 8,
            "16" => 16,
            "32" => 32,
            "64" => 64,
            "128" => 128,
            _ => return None,
        };
        Some(Self { bits, signed })
    }

    pub(super) fn positive_max(self) -> u128 {
        u128::MAX >> (u128::BITS - self.bits + u32::from(self.signed))
    }

    pub(super) fn apply(self, value: FixedValue) -> FixedValue {
        let bits = match value {
            FixedValue::Nonnegative(value) => value,
            FixedValue::Negative(value) => value as u128,
        };
        let excess = u128::BITS - self.bits;
        let aligned = bits << excess;
        // Shifting back in the destination's signedness models both truncation
        // and the sign bit used for the next cast in the chain.
        if self.signed {
            let signed = (aligned as i128) >> excess;
            return if signed < 0 {
                FixedValue::Negative(signed)
            } else {
                FixedValue::Nonnegative(signed as u128)
            };
        }
        FixedValue::Nonnegative(aligned >> excess)
    }
}

impl FixedValue {
    pub(super) fn portable_index(self) -> Option<usize> {
        match self {
            Self::Nonnegative(value) => u16::try_from(value).ok().map(usize::from),
            Self::Negative(_) => None,
        }
    }
}

pub(super) fn negative_literal(spelling: &str, direct: bool) -> Option<FixedValue> {
    let (digits, max) = ["i8", "i16", "i32", "i64", "i128"]
        .into_iter()
        .find_map(|suffix| {
            Some((
                spelling.strip_suffix(suffix)?,
                FixedType::parse(suffix)?.positive_max(),
            ))
        })
        .unwrap_or((
            spelling,
            if direct {
                i32::MAX as u128
            } else {
                i8::MAX as u128
            },
        ));
    let magnitude = parse_u128_digits(digits)?;
    if magnitude > max + 1 {
        return None;
    }
    if magnitude == 0 {
        return Some(FixedValue::Nonnegative(0));
    }
    Some(FixedValue::Negative(0u128.wrapping_sub(magnitude) as i128))
}
