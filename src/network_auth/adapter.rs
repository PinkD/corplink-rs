use anyhow::{bail, ensure, Context, Result};

const INTERFACE_ENV: &str = "CORPLINK_8021X_INTERFACE";

#[derive(Clone, Copy)]
pub(super) enum Medium {
    Wired,
    Wifi,
}

impl Medium {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Wired => "wired",
            Self::Wifi => "Wi-Fi",
        }
    }
}

pub(super) struct Adapter {
    pub name: String,
    pub index: Option<u32>,
    #[cfg(target_os = "windows")]
    pub guid: String,
}

impl Adapter {
    fn matches(&self, selector: &str) -> bool {
        #[cfg(target_os = "windows")]
        let name_matches = self.name.to_lowercase() == selector.to_lowercase()
            || self
                .guid
                .trim_matches(['{', '}'])
                .eq_ignore_ascii_case(selector.trim_matches(['{', '}']));
        #[cfg(target_os = "linux")]
        let name_matches = self.name == selector;

        name_matches
            || self
                .index
                .is_some_and(|index| selector.parse() == Ok(index))
    }
}

pub(super) fn resolve(medium: Medium, candidates: &[Adapter]) -> Result<&Adapter> {
    let selector = match std::env::var(INTERFACE_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(err) => return Err(err).context(format!("failed to read {INTERFACE_ENV}")),
    };
    select(medium, candidates, selector.as_deref())
}

fn select<'a>(
    medium: Medium,
    candidates: &'a [Adapter],
    selector: Option<&str>,
) -> Result<&'a Adapter> {
    let mut matching = candidates.iter().filter(|adapter| match selector {
        Some(value) => adapter.matches(value),
        None => true,
    });
    if let Some(value) = selector {
        ensure!(
            !value.trim().is_empty() && !value.contains(['*', '?', '"'])
                && !value.chars().any(char::is_control),
            "{INTERFACE_ENV} must be a nonempty adapter name or ID without wildcards, quotes or control characters"
        );
    }
    match (matching.next(), matching.next(), selector) {
        (Some(adapter), None, _) => Ok(adapter),
        (None, _, Some(value)) => bail!(
            "{INTERFACE_ENV}={value:?} does not match any {} adapter",
            medium.label()
        ),
        (None, _, None) => bail!("no eligible {} adapter found", medium.label()),
        (Some(_), Some(_), _) => {
            let names = candidates
                .iter()
                .map(|adapter| adapter.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "multiple {} adapters match ({names}); set {INTERFACE_ENV} to a unique adapter name or ID",
                medium.label()
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, index: u32) -> Adapter {
        Adapter {
            name: name.into(),
            index: Some(index),
            #[cfg(target_os = "windows")]
            guid: format!("{{00000000-0000-0000-0000-{index:012}}}"),
        }
    }

    #[test]
    fn selects_unique_adapter_or_explicit_name_or_id() {
        let adapters = [adapter("Éthernet 2", 4), adapter("USB Ethernet", 8)];
        let medium = Medium::Wired;
        assert_eq!(
            select(medium, &adapters[..1], None).unwrap().name,
            "Éthernet 2"
        );
        assert_eq!(
            select(medium, &adapters, Some("Éthernet 2")).unwrap().name,
            "Éthernet 2"
        );
        assert_eq!(
            select(medium, &adapters, Some("8")).unwrap().name,
            "USB Ethernet"
        );
        #[cfg(target_os = "windows")]
        assert_eq!(
            select(
                medium,
                &adapters,
                Some("00000000-0000-0000-0000-000000000008")
            )
            .unwrap()
            .name,
            "USB Ethernet"
        );
    }

    #[test]
    fn does_not_fall_back_on_missing_invalid_or_ambiguous_selection() {
        let adapters = [adapter("eth0", 4), adapter("4", 8)];
        let medium = Medium::Wired;
        assert!(select(medium, &[], None).is_err());
        assert!(select(medium, &adapters, None).is_err());
        assert!(select(medium, &adapters, Some("4")).is_err());
        for value in ["missing", "*", "", "eth0\n", "\"eth0\""] {
            assert!(select(medium, &adapters[..1], Some(value)).is_err());
        }
    }
}
