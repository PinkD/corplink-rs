use anyhow::Result;

#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::{
    client::{Client, ClientMode},
    config::Config,
};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use anyhow::{bail, ensure, Context};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use serde_json::Value;

#[cfg(target_os = "linux")]
const USAGE: &str = "802.1X commands (Linux with NetworkManager):\n  8021x feilian <config.json> login\n  8021x feilian <config.json> wired\n  8021x feilian <config.json> wifi [ssid]\n  8021x add-wired <name> --identity <identity> --inner <method> --ca <file> --domain <suffix> [--anonymous-identity <identity>]\n  8021x add-wifi <name> <ssid> --identity <identity> --inner <method> --ca <file> --domain <suffix> [--anonymous-identity <identity>]\n  8021x connect <connection-uuid>\n  8021x status\n  8021x delete <connection-uuid>\n\nThe Feilian command logs in using the account in config.json, fetches the 802.1X settings, then connects.\nFor network selection, set CORPLINK_8021X_INTERFACE to a device name or index, or leave it unset to use the only matching device.\nSet CORPLINK_8021X_HIDDEN=1 for a hidden Feilian Wi-Fi SSID.";

#[cfg(target_os = "windows")]
const USAGE: &str = "802.1X commands (Windows Wired AutoConfig and WLAN AutoConfig):\n  8021x feilian <config.json> login\n  8021x feilian <config.json> wired\n  8021x feilian <config.json> wifi [ssid]\n  8021x add-wired <profile.xml>\n  8021x add-wifi <profile.xml>\n  8021x connect wired\n  8021x connect wifi <profile-name> [ssid]\n  8021x status <wired|wifi>\n  8021x delete wired\n  8021x delete wifi <profile-name>\n\nThe Feilian command logs in using the account in config.json, fetches the 802.1X settings, then connects.\nSet CORPLINK_8021X_INTERFACE to the adapter name, index or GUID, or leave it unset to use the only matching physical adapter.";

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
const USAGE: &str = "802.1X configuration is available on Linux and Windows.";

#[cfg(any(target_os = "linux", target_os = "windows"))]
mod adapter;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

pub fn run(args: &[String]) -> Result<()> {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("{USAGE}");
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    return linux::run(args);
    #[cfg(target_os = "windows")]
    return windows::run(args);
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    anyhow::bail!("{USAGE}")
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub async fn run_feilian(args: &[String]) -> Result<()> {
    let [config_file, operation, rest @ ..] = args else {
        bail!("invalid Feilian 802.1X command\n{USAGE}");
    };
    let login_only = operation == "login";
    let medium = if login_only {
        ensure!(rest.is_empty(), "invalid Feilian login command\n{USAGE}");
        None
    } else {
        match operation.as_str() {
            "wired" if rest.is_empty() => Some(adapter::Medium::Wired),
            "wifi" if rest.len() <= 1 => Some(adapter::Medium::Wifi),
            _ => bail!("invalid Feilian 802.1X medium or SSID\n{USAGE}"),
        }
    };

    let mut conf = Config::from_file(config_file)
        .await
        .with_context(|| format!("failed to load account config {config_file}"))?;
    if conf.server.is_none() {
        let company =
            crate::client::get_company_url(&conf.company_name, ClientMode::NetworkAuth).await?;
        conf.server = Some(company.domain);
        conf.save().await.context("failed to save company server")?;
    }
    let account_name = conf.username.clone();
    let mut client = Client::with_mode(conf, ClientMode::NetworkAuth)
        .context("failed to initialize Feilian client")?;
    if client.need_login() {
        log::info!("not logged in; starting Feilian account login");
        client
            .login()
            .await
            .context("Feilian account login failed")?;
    }

    if login_only {
        println!("Feilian account login completed; session saved next to the config file.");
        return Ok(());
    }

    let config = client.get_wifi_config().await?;
    let medium = medium.context("802.1X medium missing")?;
    let setting_key = match medium {
        adapter::Medium::Wired => "wired_setting",
        adapter::Medium::Wifi => "employee_setting",
    };
    let setting = config
        .get(setting_key)
        .with_context(|| format!("Feilian response is missing {setting_key}"))?;
    let ssid = if matches!(medium, adapter::Medium::Wifi) {
        Some(resolve_ssid(setting, rest.first().map(String::as_str))?)
    } else {
        None
    };
    let fallback_password = setting.get("password").and_then(Value::as_str);
    let password_field = match medium {
        adapter::Medium::Wired => "wired_password",
        adapter::Medium::Wifi => "wifi_password",
    };
    let use_feilian_eap_module = config
        .get("use_feilian_eap_module")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let profile =
        FeilianProfile::from_server(setting, &account_name, ssid, use_feilian_eap_module)?;
    let password = client
        .get_wifi_password(password_field, fallback_password)
        .await?;
    ensure!(
        !password.is_empty() && !password.chars().any(char::is_control),
        "802.1X password is empty or contains control characters"
    );
    drop(client);
    let profile = FeilianProfile {
        password,
        ..profile
    };

    #[cfg(target_os = "linux")]
    return linux::connect_feilian(&profile);
    #[cfg(target_os = "windows")]
    return windows::connect_feilian(&profile);
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub async fn run_feilian(_args: &[String]) -> Result<()> {
    anyhow::bail!("{USAGE}")
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(super) struct FeilianProfile {
    pub(super) identity: String,
    pub(super) password: String,
    pub(super) trusted_server_names: Vec<String>,
    pub(super) ssid: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl FeilianProfile {
    fn from_server(
        setting: &Value,
        fallback_identity: &str,
        ssid: Option<String>,
        use_feilian_eap_module: bool,
    ) -> Result<Self> {
        if let Some(status) = setting.get("status") {
            ensure!(
                status.as_i64().is_none_or(|status| status == 0)
                    && status.as_str().is_none_or(|status| status == "0"),
                "Feilian reports this 802.1X profile is not active"
            );
        }
        if let Some(types) = setting.get("support_auth_types").and_then(Value::as_array) {
            ensure!(
                types.iter().any(|value| {
                    value.as_str().is_some_and(|kind| {
                        kind.eq_ignore_ascii_case("peap") || kind.eq_ignore_ascii_case("eap-peap")
                    })
                }),
                "this Feilian profile does not advertise PEAP; certificate and Feilian-specific EAP flows are not supported by this command"
            );
        }
        ensure!(
            !use_feilian_eap_module,
            "this network requires Feilian's custom EAP module, which is not part of corplink-rs"
        );
        let identity = setting
            .get("account")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(fallback_identity)
            .to_owned();
        ensure!(
            !identity.is_empty() && !identity.chars().any(char::is_control),
            "802.1X account is empty or contains control characters"
        );
        let trusted_server_names = string_list(setting.get("trusted_server_names"));
        ensure!(
            !trusted_server_names.is_empty(),
            "Feilian did not provide trusted 802.1X server names; refusing to connect without server identity validation"
        );
        for name in &trusted_server_names {
            ensure!(
                !name.chars().any(char::is_whitespace)
                    && !name.contains([';', '<', '>', '\"', '\'']),
                "invalid trusted 802.1X server name"
            );
        }
        Ok(Self {
            identity,
            password: String::new(),
            trusted_server_names,
            ssid,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::String(value)) => value
            .split([';', ','])
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn resolve_ssid(setting: &Value, requested: Option<&str>) -> Result<String> {
    let allowed = setting
        .get("ssid_list")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let default = setting
        .get("wifi_scan_ssid")
        .and_then(Value::as_str)
        .filter(|ssid| !ssid.is_empty());
    let selected = if let Some(ssid) = requested {
        ssid
    } else if let Some(ssid) = default {
        ssid
    } else if let [ssid] = allowed.as_slice() {
        ssid
    } else {
        bail!(
            "Wi-Fi SSID is ambiguous; provide one of the configured SSIDs: {}",
            allowed.join(", ")
        );
    };
    ensure!(
        !selected.trim().is_empty() && !selected.chars().any(char::is_control),
        "Wi-Fi SSID is empty or contains control characters"
    );
    ensure!(
        allowed.is_empty() || allowed.iter().any(|ssid| ssid == selected),
        "SSID {selected:?} is not in the Feilian profile's configured SSID list"
    );
    Ok(selected.to_owned())
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_peap_profile_from_feilian_wifi_settings() {
        let setting = json!({
            "status": 0,
            "support_auth_types": ["peap", "eap-tls"],
            "account": "employee@example.com",
            "trusted_server_names": ["radius-a.example.com", "radius-b.example.com"],
            "wifi_scan_ssid": "Office",
            "ssid_list": [{"name": "Office"}, {"name": "Office-Guest"}]
        });
        let ssid = resolve_ssid(&setting, None).unwrap();
        let profile =
            FeilianProfile::from_server(&setting, "fallback-user", Some(ssid), false).unwrap();

        assert_eq!(profile.identity, "employee@example.com");
        assert_eq!(profile.ssid.as_deref(), Some("Office"));
        assert_eq!(
            profile.trusted_server_names,
            ["radius-a.example.com", "radius-b.example.com"]
        );
    }

    #[test]
    fn accepts_prefixed_peap_name_without_enabling_custom_eap() {
        let setting = json!({
            "support_auth_types": ["EAP-PEAP"],
            "trusted_server_names": ["radius.example.com"]
        });
        assert!(FeilianProfile::from_server(&setting, "user", None, false).is_ok());
        assert!(FeilianProfile::from_server(&setting, "user", None, true).is_err());
    }

    #[test]
    fn rejects_unavailable_authentication_modes_and_untrusted_servers() {
        let tls_only = json!({
            "support_auth_types": ["eap-tls"],
            "trusted_server_names": ["radius.example.com"]
        });
        assert!(FeilianProfile::from_server(&tls_only, "user", None, false).is_err());

        let custom_eap = json!({
            "support_auth_types": ["peap"],
            "trusted_server_names": ["radius.example.com"]
        });
        assert!(FeilianProfile::from_server(&custom_eap, "user", None, true).is_err());

        let no_server_names = json!({ "support_auth_types": ["peap"] });
        assert!(FeilianProfile::from_server(&no_server_names, "user", None, false).is_err());
    }

    #[test]
    fn ssid_selection_uses_configured_names_and_rejects_unknown_networks() {
        let setting = json!({"ssid_list": [{"name": "Office"}, {"name": "Lab"}]});
        assert!(resolve_ssid(&setting, None).is_err());
        assert_eq!(resolve_ssid(&setting, Some("Lab")).unwrap(), "Lab");
        assert!(resolve_ssid(&setting, Some("Unlisted")).is_err());
    }
}
