#[derive(serde::Deserialize, Debug)]
pub struct Resp<T> {
    pub code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespCompany {
    pub name: String,
    pub zh_name: String,
    pub en_name: String,
    pub domain: String,
    pub enable_self_signed: bool,
    pub self_signed_cert: String,
    pub enable_public_key: bool,
    pub public_key: String,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespLoginMethod {
    pub login_enable_ldap: bool,
    pub login_enable: bool,
    pub login_orders: Vec<String>,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespTpsLoginMethod {
    pub alias: String,
    pub login_url: String,
    pub token: String,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespCorplinkLoginMethod {
    pub mfa: bool,
    pub auth: Vec<String>,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespLogin {
    #[serde(default)]
    pub url: String,
}

// response of the v1 login endpoint (/api/v1/login), e.g.
// {"result":"success","next":{"action":"GoToLink","can_skip":false}}
#[derive(serde::Deserialize, Debug)]
pub struct RespLoginV1 {
    #[serde(default)]
    pub result: String,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespOtp {
    pub url: String,
    pub code: String,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespWifiConfig {
    pub employee_setting: Option<WifiSetting>,
    pub wired_setting: Option<WifiSetting>,
}

#[derive(serde::Deserialize, Debug)]
pub struct WifiSetting {
    pub status: Option<WifiStatus>,
    pub account: Option<String>,
    pub password: Option<String>,
}

#[derive(serde::Deserialize, Debug)]
#[serde(untagged)]
pub enum WifiStatus {
    Number(i64),
    Text(String),
}

#[derive(serde::Deserialize, Debug)]
#[serde(untagged)]
pub enum RespWifiPassword {
    Plain(String),
    Fields {
        wifi_password: Option<String>,
        wired_password: Option<String>,
        password: Option<String>,
    },
}

#[derive(serde::Deserialize, Debug)]
pub struct RespWifiMfaType {
    pub types: Option<Vec<String>>,
    pub wifi_types: Option<Vec<String>>,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespVpnInfo {
    pub api_port: u16,
    pub vpn_port: u16,
    pub ip: String,
    // 1 for tcp, 2 for udp, we only support udp for now
    pub protocol_mode: i32,
    // useless
    pub name: String,
    pub en_name: String,
    pub icon: String,
    pub id: i32,
    pub timeout: i32,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespWgExtraInfo {
    pub vpn_mtu: u32,
    pub vpn_dns: String,
    pub vpn_dns_backup: String,
    pub vpn_dns_domain_split: Option<Vec<String>>,
    pub vpn_route_full: Vec<String>,
    pub vpn_route_split: Vec<String>,
    pub v6_route_full: Option<Vec<String>>,
    pub v6_route_split: Option<Vec<String>>,
}

#[derive(serde::Deserialize, Debug)]
pub struct RespWgInfo {
    pub ip: String,
    pub ipv6: String,
    pub ip_mask: String,
    pub public_key: String,
    pub setting: RespWgExtraInfo,
    pub mode: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wifi_config_accepts_optional_profiles_and_both_status_formats() {
        let config: RespWifiConfig = serde_json::from_value(json!({
            "employee_setting": {"status": 0, "account": "wifi-user", "extra": true},
            "wired_setting": {"status": "0", "password": "wired-secret"}
        }))
        .unwrap();
        let employee = config.employee_setting.unwrap();
        assert_eq!(employee.account.as_deref(), Some("wifi-user"));
        assert!(matches!(employee.status, Some(WifiStatus::Number(0))));
        let wired = config.wired_setting.unwrap();
        assert!(matches!(wired.status, Some(WifiStatus::Text(status)) if status == "0"));
        assert_eq!(wired.password.as_deref(), Some("wired-secret"));

        let config: RespWifiConfig =
            serde_json::from_value(json!({"wired_setting": null})).unwrap();
        assert!(config.employee_setting.is_none() && config.wired_setting.is_none());
    }

    #[test]
    fn wifi_mfa_type_accepts_both_response_field_names() {
        for data in [
            json!({"types": ["email", "otp"]}),
            json!({"wifi_types": ["email", "otp"]}),
        ] {
            let methods: RespWifiMfaType = serde_json::from_value(data).unwrap();
            assert_eq!(
                methods.types.or(methods.wifi_types).unwrap(),
                ["email", "otp"]
            );
        }
    }
}
