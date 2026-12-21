use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;

use crate::{
    client::{Client, ClientMode},
    config::Config,
};

const USAGE: &str = "802.1X credentials:\n  8021x feilian <config.json> login\n  8021x feilian <config.json> wired\n  8021x feilian <config.json> wifi\n\nUse the returned username and password to connect manually.";

pub async fn run(args: &[String]) -> Result<()> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!("{USAGE}");
        return Ok(());
    }

    let [provider, config_file, operation] = args else {
        bail!("invalid 802.1X command\n{USAGE}");
    };
    ensure!(provider == "feilian", "invalid 802.1X provider\n{USAGE}");
    let credential_fields = match operation.as_str() {
        "login" => None,
        "wired" => Some(("wired_setting", "wired_password")),
        "wifi" => Some(("employee_setting", "wifi_password")),
        _ => bail!("invalid 802.1X operation\n{USAGE}"),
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

    let Some((setting_key, password_field)) = credential_fields else {
        println!("Feilian account login completed; session saved next to the config file.");
        return Ok(());
    };

    let config = client.get_wifi_config().await?;
    let setting = config
        .get(setting_key)
        .filter(|setting| setting.is_object())
        .with_context(|| format!("Feilian response is missing {setting_key}"))?;
    let identity = network_identity(setting, &account_name)?;
    let fallback_password = setting.get("password").and_then(Value::as_str);
    let password = client
        .get_wifi_password(password_field, fallback_password)
        .await?;
    ensure!(
        !password.is_empty() && !password.chars().any(char::is_control),
        "802.1X password is empty or contains control characters"
    );
    println!("Username: {identity}");
    println!("Password: {password}");
    Ok(())
}

fn network_identity<'a>(setting: &'a Value, fallback_identity: &'a str) -> Result<&'a str> {
    if let Some(status) = setting.get("status") {
        ensure!(
            status.as_i64().is_none_or(|status| status == 0)
                && status.as_str().is_none_or(|status| status == "0"),
            "Feilian reports this 802.1X profile is not active"
        );
    }
    let identity = setting
        .get("account")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback_identity);
    ensure!(
        !identity.is_empty() && !identity.chars().any(char::is_control),
        "802.1X account is empty or contains control characters"
    );
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn credentials_use_server_account_without_requiring_connection_settings() {
        let setting = json!({"status": 0, "account": "employee@example.com"});
        assert_eq!(
            network_identity(&setting, "login-account").unwrap(),
            "employee@example.com"
        );
    }

    #[test]
    fn missing_network_account_falls_back_to_login_account() {
        assert_eq!(
            network_identity(&json!({"status": "0"}), "login-account").unwrap(),
            "login-account"
        );
    }

    #[test]
    fn rejects_inactive_profiles_and_invalid_network_accounts() {
        assert!(network_identity(&json!({"status": 1}), "user").is_err());
        assert!(network_identity(&json!({"status": "1"}), "user").is_err());
        assert!(network_identity(&json!({"account": "user\nname"}), "").is_err());
        assert!(network_identity(&json!({}), "").is_err());
    }
}
