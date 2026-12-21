use super::{
    adapter::{self, Adapter, Medium},
    FeilianProfile, USAGE,
};
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use std::io::Write;
use std::os::raw::c_void;
use std::path::Path;
use std::process::Command;
use tempfile::NamedTempFile;

const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;
const WLAN_CLIENT_VERSION: u32 = 2;
// IANA EAP method types used in both the connection and user credential schemas.
const EAP_PEAP: u8 = 25;
const EAP_MSCHAPV2: u8 = 26;

// Emit JSON in UTF-8 rather than parsing localized table headers or console code pages.
const ADAPTER_QUERY: &str = "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); \
    $ErrorActionPreference = 'Stop'; \
    ConvertTo-Json -InputObject @(Get-NetAdapter -Physical | Select-Object Name, InterfaceIndex, InterfaceType, \
    @{Name='InterfaceGuid'; Expression={[string]$_.InterfaceGuid}}) -Compress";

pub(super) fn run(args: &[String]) -> Result<()> {
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    let system_root =
        std::env::var_os("SystemRoot").context("Windows SystemRoot is unavailable")?;
    let system32 = Path::new(&system_root).join("System32");
    let netsh_args = command_args(&args, |medium| {
        Ok(adapter::resolve(medium, &discover(&system32, medium)?)?
            .name
            .clone())
    })?;
    let status = Command::new(system32.join("netsh.exe"))
        .args(&netsh_args)
        .status()
        .context("failed to execute Windows netsh")?;
    ensure!(
        status.success(),
        "netsh {} failed with {status}",
        netsh_args
            .iter()
            .take_while(|arg| !arg.contains('='))
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(" ")
    );
    Ok(())
}

pub(super) fn connect_feilian(profile: &FeilianProfile) -> Result<()> {
    let medium = if profile.ssid.is_some() {
        Medium::Wifi
    } else {
        Medium::Wired
    };
    let system_root =
        std::env::var_os("SystemRoot").context("Windows SystemRoot is unavailable")?;
    let system32 = Path::new(&system_root).join("System32");
    let adapters = discover(&system32, medium)?;
    let selected = adapter::resolve(medium, &adapters)?;
    let interface = &selected.name;
    validate_arg(interface)?;
    let guid = parse_guid(&selected.guid)?;
    let profile_name = format!("CorpLink-RS-8021X-{:08x}", rand::random::<u32>());
    let is_wifi = profile.ssid.is_some();
    let reuse_group_policy_profile =
        !is_wifi && has_group_policy_peap_profile(&system32, interface)?;
    if reuse_group_policy_profile {
        println!("Reusing the existing Group Policy PEAP profile on {interface}.");
    } else {
        let xml = match profile.ssid.as_deref() {
            Some(ssid) => wifi_profile_xml(&profile_name, ssid, &profile.trusted_server_names),
            None => wired_profile_xml(&profile.trusted_server_names),
        };
        let profile_file = temporary_xml("profile", &xml)?;
        let mut add_args = vec![
            if is_wifi { "wlan" } else { "lan" }.to_owned(),
            "add".to_owned(),
            "profile".to_owned(),
            format!("filename={}", profile_file.path().to_string_lossy()),
            format!("interface={interface}"),
        ];
        if is_wifi {
            add_args.push("user=current".to_owned());
        }
        run_netsh(
            &system32,
            &add_args,
            "failed to import the Feilian 802.1X profile",
        )?;
        drop(profile_file);
    }

    ensure!(
        !profile.password.is_empty() && !profile.password.contains(['\n', '\r', '\0']),
        "802.1X password must be nonempty and cannot contain line breaks"
    );
    let credentials_xml = peap_user_credentials_xml(&profile.identity, &profile.password);
    if is_wifi {
        set_wifi_credentials(&guid, &profile_name, &credentials_xml)?;
        let ssid = profile.ssid.as_deref().context("Wi-Fi SSID missing")?;
        ensure!(
            !ssid.trim().is_empty() && !ssid.contains('"') && !ssid.chars().any(char::is_control),
            "Wi-Fi SSID is invalid"
        );
        run_netsh(
            &system32,
            &[
                "wlan".into(),
                "connect".into(),
                format!("name={profile_name}"),
                format!("interface={interface}"),
                format!("ssid={ssid}"),
            ],
            "failed to connect to the Feilian Wi-Fi profile",
        )?;
    } else {
        if !reuse_group_policy_profile {
            run_netsh(
                &system32,
                &[
                    "lan".into(),
                    "set".into(),
                    "profileparameter".into(),
                    format!("interface={interface}"),
                    "authMode=userOnly".into(),
                    "oneXEnabled=yes".into(),
                    "oneXEnforced=yes".into(),
                ],
                "failed to require user 802.1X authentication on the wired interface",
            )?;
        }
        let credentials_file = temporary_xml("credentials", &credentials_xml)?;
        run_netsh(
            &system32,
            &[
                "lan".into(),
                "set".into(),
                "eapuserdata".into(),
                format!("filename={}", credentials_file.path().to_string_lossy()),
                "allusers=no".into(),
                format!("interface={interface}"),
            ],
            "failed to set the current user's wired 802.1X credentials",
        )?;
        drop(credentials_file);
        run_netsh(
            &system32,
            &[
                "lan".into(),
                "reconnect".into(),
                format!("interface={interface}"),
            ],
            "failed to reconnect the wired interface",
        )?;
    }
    if reuse_group_policy_profile {
        println!("Feilian user credentials were applied to the existing profile on {interface}.");
    } else {
        println!("Feilian 802.1X profile {profile_name} was configured on {interface}.");
    }
    if is_wifi {
        println!("Remove it when finished with: corplink-rs 8021x delete wifi \"{profile_name}\"");
    } else if !reuse_group_policy_profile {
        println!("Remove it when finished with: corplink-rs 8021x delete wired");
    }
    Ok(())
}

fn run_netsh(system32: &Path, args: &[String], context: &str) -> Result<()> {
    let status = Command::new(system32.join("netsh.exe"))
        .args(args)
        .status()
        .with_context(|| format!("{context}: failed to execute netsh"))?;
    ensure!(status.success(), "{context}: netsh returned {status}");
    Ok(())
}

fn has_group_policy_peap_profile(system32: &Path, interface: &str) -> Result<bool> {
    let output = Command::new(system32.join("netsh.exe"))
        .args(["lan", "show", "profiles", &format!("interface={interface}")])
        .output()
        .context("failed to inspect the existing wired 802.1X profile")?;
    ensure!(
        output.status.success(),
        "failed to inspect the existing wired 802.1X profile: netsh returned {}",
        output.status
    );
    let profile = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    Ok(profile.contains("group policy profile") && profile.contains("peap"))
}

fn temporary_xml(label: &str, contents: &str) -> Result<NamedTempFile> {
    let mut file = tempfile::Builder::new()
        .prefix(&format!("corplink-rs-8021x-{label}-"))
        .suffix(".xml")
        .tempfile()
        .context("failed to create temporary 802.1X XML")?;
    file.write_all(contents.as_bytes())
        .context("failed to write temporary 802.1X XML")?;
    Ok(file)
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// The http: values in these XML documents are Windows schema identifiers.
fn eap_config_xml(trusted_server_names: &[String]) -> String {
    let server_names = xml_escape(&trusted_server_names.join(";"));
    format!(
        r#"<EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig" xmlns:eapCommon="http://www.microsoft.com/provisioning/EapCommon" xmlns:baseEap="http://www.microsoft.com/provisioning/BaseEapMethodConfig">
  <EapMethod><eapCommon:Type>{EAP_PEAP}</eapCommon:Type><eapCommon:AuthorId>0</eapCommon:AuthorId></EapMethod>
  <Config xmlns:baseEap="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1" xmlns:msPeap="http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1" xmlns:msChapV2="http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1">
    <baseEap:Eap><baseEap:Type>{EAP_PEAP}</baseEap:Type><msPeap:EapType>
      <msPeap:ServerValidation><msPeap:DisableUserPromptForServerValidation>true</msPeap:DisableUserPromptForServerValidation><msPeap:ServerNames>{server_names}</msPeap:ServerNames></msPeap:ServerValidation>
      <msPeap:FastReconnect>true</msPeap:FastReconnect><msPeap:InnerEapOptional>0</msPeap:InnerEapOptional>
      <baseEap:Eap><baseEap:Type>{EAP_MSCHAPV2}</baseEap:Type><msChapV2:EapType><msChapV2:UseWinLogonCredentials>false</msChapV2:UseWinLogonCredentials></msChapV2:EapType></baseEap:Eap>
      <msPeap:EnableQuarantineChecks>false</msPeap:EnableQuarantineChecks><msPeap:RequireCryptoBinding>false</msPeap:RequireCryptoBinding><msPeap:PeapExtensions><PerformServerValidation xmlns="http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2">true</PerformServerValidation><AcceptServerName xmlns="http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2">true</AcceptServerName></msPeap:PeapExtensions>
    </msPeap:EapType></baseEap:Eap>
  </Config>
</EapHostConfig>"#
    )
}

fn wifi_profile_xml(profile_name: &str, ssid: &str, trusted_server_names: &[String]) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{}</name><SSIDConfig><SSID><name>{}</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType><connectionMode>manual</connectionMode>
  <MSM><security><authEncryption><authentication>WPA2</authentication><encryption>AES</encryption><useOneX>true</useOneX></authEncryption>
    <OneX xmlns="http://www.microsoft.com/networking/OneX/v1"><EAPConfig>{}</EAPConfig></OneX>
  </security></MSM>
</WLANProfile>"#,
        xml_escape(profile_name),
        xml_escape(ssid),
        eap_config_xml(trusted_server_names)
    )
}

fn wired_profile_xml(trusted_server_names: &[String]) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<LANProfile xmlns="http://www.microsoft.com/networking/LAN/profile/v1">
  <MSM><security><OneXEnforced>true</OneXEnforced><OneXEnabled>true</OneXEnabled>
    <OneX xmlns="http://www.microsoft.com/networking/OneX/v1"><EAPConfig>{}</EAPConfig></OneX>
  </security></MSM>
</LANProfile>"#,
        eap_config_xml(trusted_server_names)
    )
}

fn peap_user_credentials_xml(identity: &str, password: &str) -> String {
    format!(
        r#"<?xml version="1.0"?>
<EapHostUserCredentials xmlns="http://www.microsoft.com/provisioning/EapHostUserCredentials" xmlns:eapCommon="http://www.microsoft.com/provisioning/EapCommon" xmlns:baseEap="http://www.microsoft.com/provisioning/BaseEapMethodUserCredentials">
  <EapMethod><eapCommon:Type>{EAP_PEAP}</eapCommon:Type><eapCommon:AuthorId>0</eapCommon:AuthorId></EapMethod>
  <Credentials xmlns:eapUser="http://www.microsoft.com/provisioning/EapUserPropertiesV1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:baseEap="http://www.microsoft.com/provisioning/BaseEapUserPropertiesV1" xmlns:MsPeap="http://www.microsoft.com/provisioning/MsPeapUserPropertiesV1" xmlns:MsChapV2="http://www.microsoft.com/provisioning/MsChapV2UserPropertiesV1">
    <baseEap:Eap><baseEap:Type>{EAP_PEAP}</baseEap:Type><MsPeap:EapType><MsPeap:RoutingIdentity></MsPeap:RoutingIdentity>
      <baseEap:Eap><baseEap:Type>{EAP_MSCHAPV2}</baseEap:Type><MsChapV2:EapType><MsChapV2:Username>{}</MsChapV2:Username><MsChapV2:Password>{}</MsChapV2:Password><MsChapV2:LogonDomain></MsChapV2:LogonDomain></MsChapV2:EapType></baseEap:Eap>
    </MsPeap:EapType></baseEap:Eap></Credentials>
</EapHostUserCredentials>"#,
        xml_escape(identity),
        xml_escape(password)
    )
}

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

fn parse_guid(value: &str) -> Result<Guid> {
    let value = value.trim_matches(['{', '}']);
    let parts = value.split('-').collect::<Vec<_>>();
    ensure!(
        parts.iter().map(|part| part.len()).eq([8, 4, 4, 4, 12])
            && parts
                .iter()
                .all(|part| part.bytes().all(|byte| byte.is_ascii_hexdigit())),
        "invalid network adapter GUID"
    );
    let mut data4 = [0u8; 8];
    hex::decode_to_slice(format!("{}{}", parts[3], parts[4]), &mut data4)
        .context("invalid network adapter GUID")?;
    Ok(Guid {
        data1: u32::from_str_radix(parts[0], 16).context("invalid network adapter GUID")?,
        data2: u16::from_str_radix(parts[1], 16).context("invalid network adapter GUID")?,
        data3: u16::from_str_radix(parts[2], 16).context("invalid network adapter GUID")?,
        data4,
    })
}

#[link(name = "wlanapi")]
extern "system" {
    fn WlanOpenHandle(
        client_version: u32,
        reserved: *mut c_void,
        negotiated_version: *mut u32,
        client_handle: *mut *mut c_void,
    ) -> u32;
    fn WlanCloseHandle(client_handle: *mut c_void, reserved: *mut c_void) -> u32;
    fn WlanSetProfileEapXmlUserData(
        client_handle: *mut c_void,
        interface_guid: *const Guid,
        profile_name: *const u16,
        flags: u32,
        xml_user_data: *const u16,
        reserved: *mut c_void,
    ) -> u32;
}

fn set_wifi_credentials(guid: &Guid, profile_name: &str, xml: &str) -> Result<()> {
    let mut version = 0;
    let mut handle = std::ptr::null_mut();
    let status = unsafe {
        WlanOpenHandle(
            WLAN_CLIENT_VERSION,
            std::ptr::null_mut(),
            &mut version,
            &mut handle,
        )
    };
    ensure!(
        status == 0,
        "WlanOpenHandle failed with Windows error {status}"
    );
    let profile_name = profile_name
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let xml = xml.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let status = unsafe {
        WlanSetProfileEapXmlUserData(
            handle,
            guid,
            profile_name.as_ptr(),
            0,
            xml.as_ptr(),
            std::ptr::null_mut(),
        )
    };
    let close_status = unsafe { WlanCloseHandle(handle, std::ptr::null_mut()) };
    ensure!(
        status == 0,
        "could not store current user's Wi-Fi credentials (Windows error {status})"
    );
    ensure!(
        close_status == 0,
        "WlanCloseHandle failed with Windows error {close_status}"
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NetAdapter {
    name: String,
    interface_index: u32,
    interface_type: u32,
    interface_guid: String,
}

fn discover(system32: &Path, medium: Medium) -> Result<Vec<Adapter>> {
    let output = Command::new(system32.join("WindowsPowerShell/v1.0/powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", ADAPTER_QUERY])
        .output()
        .context("failed to execute Get-NetAdapter")?;
    ensure!(
        output.status.success(),
        "Get-NetAdapter failed with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    parse_adapters(&output.stdout, medium)
}

fn parse_adapters(output: &[u8], medium: Medium) -> Result<Vec<Adapter>> {
    // IANA interface types for ethernetCsmacd and ieee80211, independent of locale.
    let expected_type = match medium {
        Medium::Wired => IF_TYPE_ETHERNET_CSMACD,
        Medium::Wifi => IF_TYPE_IEEE80211,
    };
    let adapters: Vec<NetAdapter> =
        serde_json::from_slice(output).context("could not parse Get-NetAdapter output")?;
    Ok(adapters
        .into_iter()
        .filter(|adapter| adapter.interface_type == expected_type)
        .map(|adapter| Adapter {
            name: adapter.name,
            index: Some(adapter.interface_index),
            guid: adapter.interface_guid,
        })
        .collect())
}

fn command_args(
    args: &[&str],
    resolve: impl FnOnce(Medium) -> Result<String>,
) -> Result<Vec<String>> {
    for value in args {
        validate_arg(value)?;
    }
    let interface = |medium| interface_arg(&resolve(medium)?);
    let command = match args {
        [action @ ("add-wired" | "add-wifi"), file] => {
            ensure!(
                Path::new(file).is_file(),
                "profile XML file does not exist: {file}"
            );
            let is_wifi = *action == "add-wifi";
            let mut command = vec![
                if is_wifi { "wlan" } else { "lan" }.into(),
                "add".into(),
                "profile".into(),
                format!("filename={file}"),
                interface(if is_wifi { Medium::Wifi } else { Medium::Wired })?,
            ];
            if is_wifi {
                command.push("user=current".into());
            }
            command
        }
        ["connect", "wired"] => {
            vec!["lan".into(), "reconnect".into(), interface(Medium::Wired)?]
        }
        ["connect", "wifi", profile, ssid @ ..] if ssid.len() <= 1 => {
            let mut command = vec![
                "wlan".into(),
                "connect".into(),
                profile_arg(profile)?,
                interface(Medium::Wifi)?,
            ];
            if let Some(ssid) = ssid.first() {
                command.push(format!("ssid={ssid}"));
            }
            command
        }
        ["status", medium @ ("wired" | "wifi")] => vec![
            if *medium == "wired" { "lan" } else { "wlan" }.into(),
            "show".into(),
            "interfaces".into(),
        ],
        ["delete", "wired"] => vec![
            "lan".into(),
            "delete".into(),
            "profile".into(),
            interface(Medium::Wired)?,
        ],
        ["delete", "wifi", profile] => vec![
            "wlan".into(),
            "delete".into(),
            "profile".into(),
            profile_arg(profile)?,
            interface(Medium::Wifi)?,
        ],
        _ => bail!("invalid 802.1X command\n{USAGE}"),
    };
    Ok(command)
}

fn validate_arg(value: &str) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && !value.contains('"') && !value.chars().any(char::is_control),
        "802.1X arguments must be nonempty and cannot contain quotes or control characters"
    );
    Ok(())
}

fn interface_arg(name: &str) -> Result<String> {
    validate_arg(name)?;
    ensure!(
        !name.contains(['*', '?']),
        "interface name cannot contain wildcards"
    );
    Ok(format!("interface={name}"))
}

fn profile_arg(name: &str) -> Result<String> {
    ensure!(
        !name.contains(['*', '?']),
        "profile name cannot contain wildcards"
    );
    Ok(format!("name={name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(medium: Medium) -> Result<String> {
        Ok(match medium {
            Medium::Wired => "Éthernet 2",
            Medium::Wifi => "Wi-Fi 2",
        }
        .into())
    }

    #[test]
    fn windows_commands_keep_interface_and_network_names_as_single_arguments() {
        assert_eq!(
            command_args(&["connect", "wired"], resolve).unwrap(),
            ["lan", "reconnect", "interface=Éthernet 2"]
        );
        assert_eq!(
            command_args(
                &["connect", "wifi", "Office profile", "Office SSID"],
                resolve
            )
            .unwrap(),
            [
                "wlan",
                "connect",
                "name=Office profile",
                "interface=Wi-Fi 2",
                "ssid=Office SSID"
            ]
        );
        assert_eq!(
            command_args(&["delete", "wired"], resolve).unwrap(),
            ["lan", "delete", "profile", "interface=Éthernet 2"]
        );
        assert_eq!(
            command_args(&["delete", "wifi", "Office profile"], resolve).unwrap(),
            [
                "wlan",
                "delete",
                "profile",
                "name=Office profile",
                "interface=Wi-Fi 2"
            ]
        );
    }

    #[test]
    fn windows_rejects_unscoped_profile_modifications() {
        for args in [
            &["delete", "wifi"][..],
            &["delete", "wifi", "*"],
            &["delete", "wifi", "\"Office\""],
            &["delete", "wired", "Éthernet 2"],
        ] {
            assert!(command_args(args, |_| panic!("must not discover adapter")).is_err());
        }
        for name in [" ", "*", "Ethernet?", "bad\nname", "\"bad\""] {
            assert!(command_args(&["delete", "wired"], |_| Ok(name.into())).is_err());
        }
        assert!(command_args(&["delete", "wired"], |_| bail!("ambiguous NIC")).is_err());
        assert_eq!(
            command_args(&["status", "wired"], |_| panic!("status lists interfaces")).unwrap(),
            ["lan", "show", "interfaces"]
        );
    }

    #[test]
    fn wifi_import_is_scoped_to_current_user() {
        let path = std::env::temp_dir().join(format!(
            "corplink {} office profile.xml",
            rand::random::<u64>()
        ));
        std::fs::write(&path, "<WLANProfile/>").unwrap();
        let arg = path.to_str().unwrap();
        let command = command_args(&["add-wifi", arg], resolve);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            command.unwrap(),
            [
                "wlan",
                "add",
                "profile",
                &format!("filename={arg}"),
                "interface=Wi-Fi 2",
                "user=current"
            ]
        );
    }

    #[test]
    fn discovery_filters_by_type_and_preserves_unicode() {
        let json = r#"[{"Name":"Éthernet 2","InterfaceIndex":4,"InterfaceType":6,"InterfaceGuid":"{00000000-0000-0000-0000-000000000004}"},{"Name":"Wi-Fi 2","InterfaceIndex":8,"InterfaceType":71,"InterfaceGuid":"{00000000-0000-0000-0000-000000000008}"}]"#;
        let wired = parse_adapters(json.as_bytes(), Medium::Wired).unwrap();
        assert_eq!(wired.len(), 1);
        assert_eq!(wired[0].name, "Éthernet 2");
        assert_eq!(wired[0].index, Some(4));
        let wifi = parse_adapters(json.as_bytes(), Medium::Wifi).unwrap();
        assert_eq!(wifi.len(), 1);
        assert_eq!(wifi[0].name, "Wi-Fi 2");
    }

    #[test]
    fn peap_profiles_escape_names_and_use_server_validation() {
        let names = vec!["radius.example.com".to_owned()];
        let wifi = wifi_profile_xml("Corp<&", "Office & Lab", &names);
        assert!(wifi.contains("<name>Corp&lt;&amp;</name>"));
        assert!(wifi.contains("<name>Office &amp; Lab</name>"));
        assert!(wifi.contains("<eapCommon:Type>25</eapCommon:Type>"));
        assert!(wifi.contains("<msPeap:ServerNames>radius.example.com</msPeap:ServerNames>"));
        let wired = wired_profile_xml(&names);
        assert!(wifi.contains("http://www.microsoft.com/networking/WLAN/profile/v1"));
        assert!(wired.contains("http://www.microsoft.com/networking/LAN/profile/v1"));
        for profile in [&wifi, &wired] {
            assert!(profile.contains("http://www.microsoft.com/networking/OneX/v1"));
            assert!(profile.contains("http://www.microsoft.com/provisioning/EapHostConfig"));
            assert!(profile.contains(">true</PerformServerValidation>"));
            assert!(profile.contains(">true</AcceptServerName>"));
            assert!(profile.contains("<baseEap:Type>26</baseEap:Type>"));
        }

        let credentials = peap_user_credentials_xml("employee&example", "pass<&");
        assert!(credentials.contains("<MsChapV2:Username>employee&amp;example</MsChapV2:Username>"));
        assert!(credentials.contains("<MsChapV2:Password>pass&lt;&amp;</MsChapV2:Password>"));
    }

    #[test]
    fn parses_windows_guid_fields_for_native_wlan_calls() {
        let guid = parse_guid("{00112233-4455-6677-8899-aabbccddeeff}").unwrap();
        assert_eq!(guid.data1, 0x00112233);
        assert_eq!(guid.data2, 0x4455);
        assert_eq!(guid.data3, 0x6677);
        assert_eq!(guid.data4, [0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(parse_guid("not-a-guid").is_err());
        assert!(parse_guid("00112233-4455-6677-8é9-aabbccddeeff").is_err());
        assert!(parse_guid("00112233-4455-6677-88-99aabbccddeeff").is_err());
    }
}
