#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Access {
    None,
    ReadOnly,
    Unrestricted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BootAccessProfile {
    // The profile describes the release's API, independent of active Spring profiles.
    Legacy,
    Boot34,
    HeapDumpOptIn,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StockEndpoint {
    Shutdown,
    HeapDump,
    Readable,
}

impl StockEndpoint {
    fn default_access(self, profile: BootAccessProfile) -> Access {
        match self {
            Self::Shutdown => Access::None,
            Self::HeapDump if profile == BootAccessProfile::HeapDumpOptIn => Access::None,
            Self::HeapDump | Self::Readable => Access::Unrestricted,
        }
    }

    pub(super) fn permits_web_operation(self, access: Access) -> bool {
        match access {
            Access::None => false,
            Access::ReadOnly => self != Self::Shutdown,
            Access::Unrestricted => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Setting<T> {
    #[default]
    Missing,
    Known(T),
    Unknown,
}

impl<T> From<Option<Option<T>>> for Setting<T> {
    fn from(parsed: Option<Option<T>>) -> Self {
        match parsed {
            Some(Some(value)) => Self::Known(value),
            Some(None) => Self::Missing,
            None => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct AccessSettings {
    pub(super) modern: Setting<Access>,
    pub(super) legacy: Setting<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AccessError {
    ConflictingGlobalSettings,
    ConflictingEndpointSettings,
    UnknownSetting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AccessPolicy {
    profile: BootAccessProfile,
    default: Option<Access>,
    maximum: Access,
}

impl AccessPolicy {
    pub(super) fn resolve(
        profile: BootAccessProfile,
        global: AccessSettings,
        maximum: Setting<Access>,
    ) -> Result<Self, AccessError> {
        let default = select(profile, global, AccessError::ConflictingGlobalSettings)?;
        let maximum = match (profile, maximum) {
            (BootAccessProfile::Legacy, _) | (_, Setting::Missing) => Access::Unrestricted,
            (_, Setting::Known(limit)) => limit,
            (_, Setting::Unknown) => return Err(AccessError::UnknownSetting),
        };
        Ok(Self {
            profile,
            default,
            maximum,
        })
    }

    // A deny default can still be overridden for individual endpoints.
    pub(super) fn allows_default_exposure(self) -> bool {
        self.maximum != Access::None && self.default != Some(Access::None)
    }

    pub(super) fn for_endpoint(
        self,
        endpoint: StockEndpoint,
        settings: AccessSettings,
    ) -> Result<Access, AccessError> {
        let selected = select(
            self.profile,
            settings,
            AccessError::ConflictingEndpointSettings,
        )?
        .or(self.default)
        .unwrap_or_else(|| endpoint.default_access(self.profile));
        Ok(selected.min(self.maximum))
    }
}

fn select(
    profile: BootAccessProfile,
    settings: AccessSettings,
    conflict: AccessError,
) -> Result<Option<Access>, AccessError> {
    let modern = match profile {
        BootAccessProfile::Legacy => Setting::Missing,
        BootAccessProfile::Boot34 | BootAccessProfile::HeapDumpOptIn => settings.modern,
    };
    // Modern and compatibility keys are alternatives at each individual scope.
    // Spring Boot rejects even mutually agreeing values if both keys are set.
    match (modern, settings.legacy) {
        (Setting::Known(_), Setting::Known(_)) => Err(conflict),
        (Setting::Unknown, _) | (_, Setting::Unknown) => Err(AccessError::UnknownSetting),
        (Setting::Known(access), Setting::Missing) => Ok(Some(access)),
        (Setting::Missing, Setting::Known(true)) => Ok(Some(Access::Unrestricted)),
        (Setting::Missing, Setting::Known(false)) => Ok(Some(Access::None)),
        (Setting::Missing, Setting::Missing) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modern(access: Access) -> AccessSettings {
        AccessSettings {
            modern: Setting::Known(access),
            legacy: Setting::Missing,
        }
    }

    fn legacy(enabled: bool) -> AccessSettings {
        AccessSettings {
            modern: Setting::Missing,
            legacy: Setting::Known(enabled),
        }
    }

    #[test]
    fn per_endpoint_opt_ins_take_precedence_across_generations() {
        let profile = BootAccessProfile::Boot34;
        let policy = AccessPolicy::resolve(profile, legacy(false), Setting::Missing).unwrap();
        assert!(!policy.allows_default_exposure());
        let modern_endpoint =
            policy.for_endpoint(StockEndpoint::Readable, modern(Access::ReadOnly));
        assert_eq!(modern_endpoint, Ok(Access::ReadOnly));

        let legacy_endpoint =
            AccessPolicy::resolve(profile, modern(Access::None), Setting::Missing)
                .unwrap()
                .for_endpoint(StockEndpoint::Readable, legacy(true));
        assert_eq!(legacy_endpoint, Ok(Access::Unrestricted));
    }

    #[test]
    fn same_scope_alternatives_are_distinct_from_missing_or_unknown_values() {
        let profile = BootAccessProfile::Boot34;
        let conflict = AccessSettings {
            modern: Setting::Known(Access::Unrestricted),
            legacy: Setting::Known(true),
        };
        assert_eq!(
            AccessPolicy::resolve(profile, conflict, Setting::Missing),
            Err(AccessError::ConflictingGlobalSettings),
        );

        let policy =
            AccessPolicy::resolve(profile, AccessSettings::default(), Setting::Missing).unwrap();
        assert_eq!(
            policy.for_endpoint(StockEndpoint::Readable, conflict),
            Err(AccessError::ConflictingEndpointSettings),
        );
        assert_eq!(
            policy.for_endpoint(
                StockEndpoint::Readable,
                AccessSettings {
                    modern: Setting::Unknown,
                    legacy: Setting::Missing,
                },
            ),
            Err(AccessError::UnknownSetting),
        );
    }

    #[test]
    fn shutdown_resolves_explicit_defaults_and_respects_the_cap() {
        let profile = BootAccessProfile::Boot34;
        let shutdown = StockEndpoint::Shutdown;
        let inherited =
            AccessPolicy::resolve(profile, modern(Access::Unrestricted), Setting::Missing)
                .unwrap()
                .for_endpoint(shutdown, AccessSettings::default());
        assert!(shutdown.permits_web_operation(inherited.unwrap()));

        let overridden = AccessPolicy::resolve(profile, modern(Access::ReadOnly), Setting::Missing)
            .unwrap()
            .for_endpoint(shutdown, legacy(true));
        assert_eq!(overridden, Ok(Access::Unrestricted));

        let capped = AccessPolicy::resolve(
            profile,
            modern(Access::Unrestricted),
            Setting::Known(Access::ReadOnly),
        )
        .unwrap()
        .for_endpoint(shutdown, legacy(true));
        assert_eq!(capped, Ok(Access::ReadOnly));
        assert!(!shutdown.permits_web_operation(capped.unwrap()));

        let old = AccessPolicy::resolve(
            BootAccessProfile::Legacy,
            legacy(true),
            Setting::Known(Access::None),
        )
        .unwrap()
        .for_endpoint(shutdown, AccessSettings::default());
        assert_eq!(old, Ok(Access::Unrestricted));
    }

    #[test]
    fn heapdump_default_changes_without_overriding_explicit_opt_in() {
        let old = AccessPolicy::resolve(
            BootAccessProfile::Boot34,
            AccessSettings::default(),
            Setting::Missing,
        )
        .unwrap();
        let new = AccessPolicy::resolve(
            BootAccessProfile::HeapDumpOptIn,
            AccessSettings::default(),
            Setting::Missing,
        )
        .unwrap();
        let endpoint = StockEndpoint::HeapDump;
        let missing = AccessSettings::default();
        assert_eq!(
            old.for_endpoint(endpoint, missing),
            Ok(Access::Unrestricted)
        );
        assert_eq!(new.for_endpoint(endpoint, missing), Ok(Access::None));
        assert_eq!(
            new.for_endpoint(endpoint, modern(Access::ReadOnly)),
            Ok(Access::ReadOnly),
        );
    }
}
