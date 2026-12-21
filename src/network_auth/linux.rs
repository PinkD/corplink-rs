use super::{
    adapter::{self, Adapter, Medium},
    FeilianProfile, USAGE,
};
use anyhow::{bail, ensure, Context, Result};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use tempfile::NamedTempFile;

// NetworkManager's NM_SETTING_SECRET_FLAG_NOT_SAVED keeps passwords out of profiles.
const NM_SECRET_NOT_SAVED: &str = "2";

pub(super) fn run(args: &[String]) -> Result<()> {
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice() {
        ["add-wired", name, options @ ..] => add(name, None, options),
        ["add-wifi", name, ssid, options @ ..] => add(name, Some(ssid), options),
        ["connect", uuid] => nmcli(&["--ask", "connection", "up", "uuid", uuid]),
        ["status"] => nmcli(&["device", "status"]),
        ["delete", uuid] => nmcli(&["connection", "delete", "uuid", uuid]),
        _ => bail!("invalid 802.1X command\n{USAGE}"),
    }
}

pub(super) fn connect_feilian(profile: &FeilianProfile) -> Result<()> {
    let medium = if profile.ssid.is_some() {
        Medium::Wifi
    } else {
        Medium::Wired
    };
    let adapters = discover(medium)?;
    let interface = &adapter::resolve(medium, &adapters)?.name;
    let uuid = format_uuid(rand::random());
    let connection_name = format!("corplink-rs-8021x-{}", &uuid[..8]);
    let kind = if profile.ssid.is_some() {
        "wifi"
    } else {
        "ethernet"
    };
    let domain_match = profile.trusted_server_names.join(";");
    let mut add_args = vec![
        "connection".to_owned(),
        "add".to_owned(),
        "save".to_owned(),
        "no".to_owned(),
        "type".to_owned(),
        kind.to_owned(),
        "con-name".to_owned(),
        connection_name,
        "ifname".to_owned(),
        interface.clone(),
        "connection.uuid".to_owned(),
        uuid.clone(),
        "connection.autoconnect".to_owned(),
        "no".to_owned(),
        "802-1x.eap".to_owned(),
        "peap".to_owned(),
        "802-1x.identity".to_owned(),
        profile.identity.clone(),
        "802-1x.phase2-auth".to_owned(),
        "mschapv2".to_owned(),
        "802-1x.system-ca-certs".to_owned(),
        "yes".to_owned(),
        "802-1x.domain-match".to_owned(),
        domain_match,
        "802-1x.password-flags".to_owned(),
        NM_SECRET_NOT_SAVED.to_owned(),
    ];
    if let Some(ssid) = profile.ssid.as_deref() {
        let hidden = std::env::var("CORPLINK_8021X_HIDDEN").as_deref() == Ok("1");
        add_args.extend(
            feilian_wifi_args(ssid, hidden)
                .into_iter()
                .map(str::to_owned),
        );
    }

    let add = Command::new("nmcli")
        .env("LC_ALL", "C")
        .args(&add_args)
        .output()
        .context(
            "failed to create temporary NetworkManager profile; install and start NetworkManager",
        )?;
    ensure!(
        add.status.success(),
        "could not create temporary NetworkManager profile: {}",
        String::from_utf8_lossy(&add.stderr).trim()
    );
    let mut runtime_connection = RuntimeConnection {
        uuid: uuid.clone(),
        keep: false,
    };

    let secret_file = temporary_credentials(&profile.identity, &profile.password)?;
    let up = Command::new("nmcli")
        .env("LC_ALL", "C")
        .args(["connection", "up", "uuid", uuid.as_str(), "passwd-file"])
        .arg(secret_file.path())
        .output()
        .context("failed to activate temporary NetworkManager profile")?;
    drop(secret_file);
    if !up.status.success() {
        bail!(
            "802.1X connection failed (temporary profile {uuid} was removed): {}",
            String::from_utf8_lossy(&up.stderr).trim()
        );
    }
    runtime_connection.keep = true;
    println!("Connected using temporary NetworkManager profile {uuid}.");
    println!("Delete it when finished with: corplink-rs 8021x delete {uuid}");
    Ok(())
}

fn feilian_wifi_args(ssid: &str, hidden: bool) -> Vec<&str> {
    let mut args = vec!["wifi.ssid", ssid, "wifi-sec.key-mgmt", "wpa-eap"];
    // Directed probes reveal the SSID, so only enable them on request.
    if hidden {
        args.extend(["wifi.hidden", "yes"]);
    }
    args
}

struct RuntimeConnection {
    uuid: String,
    keep: bool,
}

impl Drop for RuntimeConnection {
    fn drop(&mut self) {
        if !self.keep {
            let _ = Command::new("nmcli")
                .args(["connection", "delete", "uuid", self.uuid.as_str()])
                .status();
        }
    }
}

fn temporary_credentials(identity: &str, password: &str) -> Result<NamedTempFile> {
    ensure!(
        !identity.is_empty() && !identity.chars().any(char::is_control),
        "802.1X identity is empty or contains control characters"
    );
    ensure!(
        !password.is_empty() && !password.contains(['\n', '\r', '\0']),
        "802.1X password must be nonempty and cannot contain line breaks"
    );
    let mut file = tempfile::Builder::new()
        .prefix("corplink-rs-8021x-")
        .suffix(".passwd")
        .tempfile()
        .context("failed to create temporary 802.1X secret")?;
    // nmcli 1.42 requests the identity again during PEAP activation.
    writeln!(
        file,
        "802-1x.identity:{identity}\n802-1x.password:{password}"
    )
    .context("failed to write temporary 802.1X secret")?;
    Ok(file)
}

struct Peap<'a> {
    identity: &'a str,
    inner: &'a str,
    ca: &'a str,
    domain: &'a str,
    anonymous_identity: Option<&'a str>,
}

fn parse_peap<'a>(mut options: &[&'a str]) -> Result<Peap<'a>> {
    let (mut identity, mut inner, mut ca, mut domain, mut anonymous_identity) =
        (None, None, None, None, None);
    while let [flag, rest @ ..] = options {
        let slot = match *flag {
            "--identity" => &mut identity,
            "--inner" => &mut inner,
            "--ca" => &mut ca,
            "--domain" => &mut domain,
            "--anonymous-identity" => &mut anonymous_identity,
            _ => bail!("unknown 802.1X option: {flag}\n{USAGE}"),
        };
        let [value, remaining @ ..] = rest else {
            bail!("missing value for {flag}");
        };
        ensure!(
            !value.trim().is_empty() && !value.starts_with("--"),
            "missing value for {flag}"
        );
        ensure!(slot.replace(*value).is_none(), "duplicate option: {flag}");
        options = remaining;
    }
    let settings = Peap {
        identity: identity.context("--identity is required")?,
        inner: inner.context("--inner is required")?,
        ca: ca.context("--ca is required")?,
        domain: domain.context("--domain is required")?,
        anonymous_identity,
    };
    ensure!(
        matches!(settings.inner, "mschapv2" | "gtc" | "otp" | "md5"),
        "unsupported PEAP inner method: {}",
        settings.inner
    );
    ensure!(
        !settings.domain.contains('@') && !settings.domain.chars().any(char::is_whitespace),
        "--domain expects a server DNS suffix, not a user identity"
    );
    Ok(settings)
}

fn add(name: &str, ssid: Option<&str>, options: &[&str]) -> Result<()> {
    ensure!(
        !name.trim().is_empty()
            && !name.starts_with("--")
            && ssid.is_none_or(|s| !s.is_empty() && !s.starts_with("--")),
        "connection name and Wi-Fi SSID must be provided\n{USAGE}"
    );
    let mut settings = parse_peap(options)?;
    ensure!(
        Path::new(settings.ca).is_file(),
        "CA certificate is not a file: {}",
        settings.ca
    );
    let ca_path =
        std::fs::canonicalize(settings.ca).context("failed to resolve CA certificate path")?;
    settings.ca = ca_path
        .to_str()
        .context("CA certificate path is not valid UTF-8")?;
    let medium = if ssid.is_some() {
        Medium::Wifi
    } else {
        Medium::Wired
    };
    let adapters = discover(medium)?;
    let interface = &adapter::resolve(medium, &adapters)?.name;
    let uuid = format_uuid(rand::random());
    nmcli(&build_add_args(name, interface, ssid, &uuid, &settings))?;
    println!("Created connection UUID: {uuid}");
    println!("Connect with: corplink-rs 8021x connect {uuid}");
    Ok(())
}

fn build_add_args<'a>(
    name: &'a str,
    interface: &'a str,
    ssid: Option<&'a str>,
    uuid: &'a str,
    settings: &Peap<'a>,
) -> Vec<&'a str> {
    let mut command = vec![
        "connection",
        "add",
        "type",
        if ssid.is_some() { "wifi" } else { "ethernet" },
        "con-name",
        name,
        "ifname",
        interface,
        "connection.uuid",
        uuid,
        "connection.autoconnect",
        "no",
        "802-1x.eap",
        "peap",
        "802-1x.identity",
        settings.identity,
        "802-1x.phase2-auth",
        settings.inner,
        "802-1x.ca-cert",
        settings.ca,
        "802-1x.domain-suffix-match",
        settings.domain,
        "802-1x.password-flags",
        NM_SECRET_NOT_SAVED,
    ];
    if let Some(ssid) = ssid {
        command.extend(["wifi.ssid", ssid, "wifi-sec.key-mgmt", "wpa-eap"]);
    }
    if let Some(identity) = settings.anonymous_identity {
        command.extend(["802-1x.anonymous-identity", identity]);
    }
    command
}

fn discover(medium: Medium) -> Result<Vec<Adapter>> {
    let output = Command::new("nmcli")
        .env("LC_ALL", "C")
        .args([
            "--terse",
            "--escape",
            "no",
            "--fields",
            "DEVICE,TYPE,STATE",
            "device",
            "status",
        ])
        .output()
        .context("failed to execute nmcli; install and start NetworkManager")?;
    ensure!(
        output.status.success(),
        "nmcli device status failed with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    parse_devices(
        std::str::from_utf8(&output.stdout).context("nmcli device list is not valid UTF-8")?,
        medium,
    )
}

fn parse_devices(output: &str, medium: Medium) -> Result<Vec<Adapter>> {
    let device_type = match medium {
        Medium::Wired => "ethernet",
        Medium::Wifi => "wifi",
    };
    let mut adapters = Vec::new();
    for line in output.lines() {
        // Split from the right so a colon in a device name is not treated as a separator.
        let mut fields = line.rsplitn(3, ':');
        let (Some(state), Some(kind), Some(name)) = (fields.next(), fields.next(), fields.next())
        else {
            bail!("unexpected nmcli device listing: {line:?}");
        };
        if kind == device_type && state != "unmanaged" {
            ensure!(
                !name.is_empty() && !name.contains('/') && name != "." && name != "..",
                "invalid nmcli device name: {name:?}"
            );
            let index =
                std::fs::read_to_string(Path::new("/sys/class/net").join(name).join("ifindex"))
                    .ok()
                    .and_then(|contents| contents.trim().parse().ok());
            adapters.push(Adapter {
                name: name.into(),
                index,
            });
        }
    }
    Ok(adapters)
}

fn format_uuid(bytes: [u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
        (bytes[6] & 0x0f) | 0x40, bytes[7], (bytes[8] & 0x3f) | 0x80, bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn nmcli(args: &[&str]) -> Result<()> {
    let status = Command::new("nmcli")
        .args(args)
        .status()
        .context("failed to execute nmcli; install and start NetworkManager")?;
    ensure!(status.success(), "nmcli failed with {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPTIONS: &[&str] = &[
        "--domain",
        "radius.example.com",
        "--ca",
        "/path to/ca.pem",
        "--identity",
        "user@example.com",
        "--inner",
        "mschapv2",
    ];

    #[test]
    fn builds_wired_and_wifi_commands_without_password_or_autoconnect() {
        let mut settings = parse_peap(OPTIONS).unwrap();
        let expected = [
            "connection",
            "add",
            "type",
            "ethernet",
            "con-name",
            "Office profile",
            "ifname",
            "eth0",
            "connection.uuid",
            "uuid",
            "connection.autoconnect",
            "no",
            "802-1x.eap",
            "peap",
            "802-1x.identity",
            "user@example.com",
            "802-1x.phase2-auth",
            "mschapv2",
            "802-1x.ca-cert",
            "/path to/ca.pem",
            "802-1x.domain-suffix-match",
            "radius.example.com",
            "802-1x.password-flags",
            "2",
        ];
        assert_eq!(
            build_add_args("Office profile", "eth0", None, "uuid", &settings),
            expected
        );
        let options = [OPTIONS, &["--anonymous-identity", "anonymous@example.com"]].concat();
        settings = parse_peap(&options).unwrap();
        let mut wifi = expected.to_vec();
        wifi[3] = "wifi";
        wifi[7] = "wlan0";
        wifi.extend([
            "wifi.ssid",
            "Office SSID",
            "wifi-sec.key-mgmt",
            "wpa-eap",
            "802-1x.anonymous-identity",
            "anonymous@example.com",
        ]);
        assert_eq!(
            build_add_args(
                "Office profile",
                "wlan0",
                Some("Office SSID"),
                "uuid",
                &settings
            ),
            wifi
        );
    }

    #[test]
    fn rejects_swapped_duplicate_missing_and_unknown_options() {
        let mut options = OPTIONS.to_vec();
        options.swap(1, 5);
        assert!(parse_peap(&options).is_err());
        for extra in [
            &["--inner", "gtc"][..],
            &["--ca"],
            &["--password", "test"],
            &["--anonymous-identity", " "],
        ] {
            assert!(parse_peap(&[OPTIONS, extra].concat()).is_err());
        }
        assert!(parse_peap(&OPTIONS[..6]).is_err());
        options[1] = "radius.example.com";
        options[7] = "pap";
        assert!(parse_peap(&options).is_err());
    }

    #[test]
    fn discovery_only_keeps_the_requested_managed_device_type() {
        let output = "lan0:ethernet:disconnected\nlan1:ethernet:unmanaged\nwifi0:wifi:connected\n";
        assert_eq!(
            parse_devices(output, Medium::Wired).unwrap()[0].name,
            "lan0"
        );
        assert_eq!(parse_devices(output, Medium::Wired).unwrap().len(), 1);
        assert_eq!(
            parse_devices(output, Medium::Wifi).unwrap()[0].name,
            "wifi0"
        );
        assert!(parse_devices("truncated", Medium::Wired).is_err());
    }

    #[test]
    fn hidden_network_probing_is_opt_in() {
        let mut expected = vec!["wifi.ssid", "Office WiFi", "wifi-sec.key-mgmt", "wpa-eap"];
        assert_eq!(feilian_wifi_args("Office WiFi", false), expected);
        expected.extend(["wifi.hidden", "yes"]);
        assert_eq!(feilian_wifi_args("Office WiFi", true), expected);
    }

    #[test]
    fn temporary_peap_file_contains_both_fields_and_is_removed() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        assert!(temporary_credentials("a\nb", "example").is_err());
        assert!(temporary_credentials("employee", "example\rnext").is_err());
        let file = temporary_credentials("employee", "example").unwrap();
        let path = file.path().to_owned();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "802-1x.identity:employee\n802-1x.password:example\n"
        );
        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn uuid_has_standard_format_and_version() {
        assert_eq!(format_uuid([0; 16]), "00000000-0000-4000-8000-000000000000");
        assert_eq!(
            format_uuid([255; 16]),
            "ffffffff-ffff-4fff-bfff-ffffffffffff"
        );
    }
}
