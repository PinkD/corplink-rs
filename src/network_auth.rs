use crate::{
    client::{Client, ClientMode},
    config::Config,
    resp::{WifiSetting, WifiStatus},
};
use anyhow::{bail, ensure, Context, Result};

const USAGE: &str = "Retrieve 802.1X credentials:\n  network [-c|--config <config.json>] -t|--type <wifi|wired>\n\nUse the returned username and password to connect manually.";

#[derive(Debug, PartialEq, Eq)]
enum NetworkType {
    Wifi,
    Wired,
}

#[derive(Debug, PartialEq, Eq)]
struct NetworkArgs<'a> {
    config_file: &'a str,
    network_type: NetworkType,
}

fn parse_args(args: &[String]) -> Result<NetworkArgs<'_>> {
    let mut config_file = None;
    let mut network_type = None;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "-c" | "--config" if config_file.is_none() => {
                config_file = Some(
                    args.next()
                        .filter(|value| !value.is_empty() && !value.starts_with('-'))
                        .context("missing config file")?,
                );
            }
            "-t" | "--type" if network_type.is_none() => {
                network_type = Some(match args.next() {
                    Some("wifi") => NetworkType::Wifi,
                    Some("wired") => NetworkType::Wired,
                    _ => bail!("network type must be wifi or wired"),
                });
            }
            _ => bail!("unexpected or repeated argument: {arg}"),
        }
    }
    Ok(NetworkArgs {
        config_file: config_file.unwrap_or("config.json"),
        network_type: network_type.context("network type is required")?,
    })
}

pub async fn run(args: &[String]) -> Result<()> {
    if matches!(args, [arg] if matches!(arg.as_str(), "-h" | "--help")) {
        println!("{USAGE}");
        return Ok(());
    }
    let NetworkArgs {
        config_file,
        network_type,
    } = parse_args(args).with_context(|| USAGE)?;

    let mut conf = Config::from_file(config_file)
        .await
        .with_context(|| format!("failed to load account config {config_file}"))?;
    if conf.server.is_none() {
        let company = crate::client::get_company_url(&conf.company_name).await?;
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

    let config = client.get_wifi_config().await?;
    let (setting, password_field) = match network_type {
        NetworkType::Wifi => (
            config
                .employee_setting
                .context("Feilian response is missing employee_setting")?,
            "wifi_password",
        ),
        NetworkType::Wired => (
            config
                .wired_setting
                .context("Feilian response is missing wired_setting")?,
            "wired_password",
        ),
    };
    let identity = network_identity(&setting, &account_name)?;
    let password = client
        .get_wifi_password(password_field, setting.password.as_deref())
        .await?;
    ensure!(
        !password.is_empty() && !password.chars().any(char::is_control),
        "802.1X password is empty or contains control characters"
    );
    println!("Username: {identity}");
    println!("Password: {password}");
    Ok(())
}

fn network_identity<'a>(setting: &'a WifiSetting, fallback_identity: &'a str) -> Result<&'a str> {
    ensure!(
        match &setting.status {
            None | Some(WifiStatus::Number(0)) => true,
            Some(WifiStatus::Text(status)) => status == "0",
            Some(WifiStatus::Number(_)) => false,
        },
        "Feilian reports this 802.1X profile is not active"
    );
    let identity = setting
        .account
        .as_deref()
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

    fn cli_args(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn network_args_support_default_config_and_named_options() {
        assert_eq!(
            parse_args(&cli_args(&["--type", "wifi"])).unwrap(),
            NetworkArgs {
                config_file: "config.json",
                network_type: NetworkType::Wifi
            }
        );
        assert_eq!(
            parse_args(&cli_args(&["-t", "wired", "-c", "custom.json"])).unwrap(),
            NetworkArgs {
                config_file: "custom.json",
                network_type: NetworkType::Wired
            }
        );
        assert_eq!(
            parse_args(&cli_args(&["--config", "custom.json", "--type", "wifi"])).unwrap(),
            NetworkArgs {
                config_file: "custom.json",
                network_type: NetworkType::Wifi
            }
        );
    }

    #[test]
    fn network_args_reject_missing_invalid_or_repeated_options() {
        for args in [
            &[][..],
            &["--type"],
            &["-t", "login"],
            &["--config", "custom.json"],
            &["--config", "--type", "wired"],
            &["-t", "wired", "--type", "wifi"],
            &["-c", "one.json", "--config", "two.json", "-t", "wired"],
            &["feilian", "config.json", "wifi"],
        ] {
            assert!(parse_args(&cli_args(args)).is_err(), "{args:?}");
        }
    }

    #[test]
    fn credentials_use_server_account_without_requiring_connection_settings() {
        let setting =
            serde_json::from_value(json!({"status": 0, "account": "employee@example.com"}))
                .unwrap();
        assert_eq!(
            network_identity(&setting, "login-account").unwrap(),
            "employee@example.com"
        );
    }

    #[test]
    fn missing_network_account_falls_back_to_login_account() {
        assert_eq!(
            network_identity(
                &serde_json::from_value(json!({"status": "0"})).unwrap(),
                "login-account"
            )
            .unwrap(),
            "login-account"
        );
    }

    #[test]
    fn rejects_inactive_profiles_and_invalid_network_accounts() {
        for setting in [
            json!({"status": 1}),
            json!({"status": "1"}),
            json!({"account": "user\nname"}),
        ] {
            assert!(network_identity(&serde_json::from_value(setting).unwrap(), "user").is_err());
        }
        assert!(network_identity(&serde_json::from_value(json!({})).unwrap(), "").is_err());
    }
}
