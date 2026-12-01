use std::collections::BTreeMap;
use std::sync::Arc;

use crate::cfg::{AggregateField, AggregateKey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Value {
    Opaque(bool),
    Aggregate(Arc<Aggregate>),
}

impl Default for Value {
    fn default() -> Self {
        Self::Opaque(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Aggregate {
    fields: BTreeMap<AggregateKey, Field>,
    computed_value_tainted: bool,
    contents_tainted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Field {
    value: Value,
    present: bool,
}

impl Value {
    pub(super) fn aggregate<'a>(
        entries: &[AggregateField],
        lookup: impl Fn(&str) -> Option<&'a Value>,
    ) -> Self {
        let mut fields = BTreeMap::new();
        let mut computed_value_tainted = false;
        let mut contents_tainted = false;
        for entry in entries {
            match entry {
                AggregateField::Known { key, value } => {
                    fields.insert(
                        key.clone(),
                        Field {
                            value: lookup(value).cloned().unwrap_or_default(),
                            present: true,
                        },
                    );
                }
                AggregateField::Computed { key, value } => {
                    let tainted = lookup(value).is_some_and(Self::is_tainted);
                    computed_value_tainted |= tainted;
                    contents_tainted |= tainted || lookup(key).is_some_and(Self::is_tainted);
                    if let Some(value) = lookup(value) {
                        for field in fields.values_mut() {
                            field.value = field.value.join(value);
                        }
                    }
                }
            }
        }
        Self::from_fields(fields, computed_value_tainted, contents_tainted)
    }

    pub(super) fn is_tainted(&self) -> bool {
        match self {
            Self::Opaque(tainted) => *tainted,
            Self::Aggregate(aggregate) => aggregate.contents_tainted,
        }
    }

    pub(super) fn project(&self, keys: &[Option<AggregateKey>], fallback: Option<&Self>) -> Self {
        let mut result = self.clone();
        let mut present = false;
        for key in keys {
            (result, present) = result.select(key.as_ref());
        }
        match fallback {
            Some(value) if !present => result.join(value),
            _ => result,
        }
    }

    fn select(&self, key: Option<&AggregateKey>) -> (Self, bool) {
        let Self::Aggregate(aggregate) = self else {
            return (self.clone(), false);
        };
        if let Some(key) = key {
            return aggregate.fields.get(key).map_or_else(
                || (Self::Opaque(aggregate.computed_value_tainted), false),
                |field| (field.value.clone(), field.present),
            );
        }
        if aggregate.computed_value_tainted {
            return (Self::Opaque(true), false);
        }
        let value = aggregate
            .fields
            .values()
            .map(|field| field.value.clone())
            .reduce(|left, right| left.join(&right))
            .unwrap_or_default();
        (value, false)
    }

    pub(super) fn join(&self, other: &Self) -> Self {
        if self == other {
            return self.clone();
        }
        match (self, other) {
            (Self::Opaque(true), _) | (_, Self::Opaque(true)) => Self::Opaque(true),
            (Self::Aggregate(left), Self::Aggregate(right)) => {
                let mut fields = left.fields.clone();
                for (key, field) in &mut fields {
                    match right.fields.get(key) {
                        Some(other) => {
                            field.value = field.value.join(&other.value);
                            field.present &= other.present;
                        }
                        None => {
                            field.present = false;
                            if right.computed_value_tainted {
                                field.value = Self::Opaque(true);
                            }
                        }
                    }
                }
                for (key, field) in &right.fields {
                    fields.entry(key.clone()).or_insert_with(|| Field {
                        value: if left.computed_value_tainted {
                            Self::Opaque(true)
                        } else {
                            field.value.clone()
                        },
                        present: false,
                    });
                }
                Self::from_fields(
                    fields,
                    left.computed_value_tainted || right.computed_value_tainted,
                    left.contents_tainted || right.contents_tainted,
                )
            }
            (Self::Aggregate(record), Self::Opaque(false))
            | (Self::Opaque(false), Self::Aggregate(record)) => {
                let mut fields = record.fields.clone();
                for field in fields.values_mut() {
                    field.present = false;
                }
                Self::from_fields(
                    fields,
                    record.computed_value_tainted,
                    record.contents_tainted,
                )
            }
            (Self::Opaque(false), Self::Opaque(false)) => Self::Opaque(false),
        }
    }

    fn from_fields(
        fields: BTreeMap<AggregateKey, Field>,
        computed_value_tainted: bool,
        mut contents_tainted: bool,
    ) -> Self {
        contents_tainted |= fields.values().any(|field| field.value.is_tainted());
        Self::Aggregate(Arc::new(Aggregate {
            fields,
            computed_value_tainted,
            contents_tainted,
        }))
    }
}
