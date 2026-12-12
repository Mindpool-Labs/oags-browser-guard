use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DenyReason {
    BackgroundRequestDenied,
    UnsupportedHttpMethod,
    UninspectableRequestBody,
    ReadOnly,
    PendingLimit,
    InvalidApproval,
    Expired,
    BudgetExceeded,
    ActionDenied,
    StaleElement,
    SecretField,
    UrlDenied,
    InvalidRequest,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolClass {
    Read,
    Mutation,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElementRef {
    pub session_id: String,
    pub frame_id: String,
    pub doc_epoch: u64,
    pub node_id: u64,
}
impl ElementRef {
    pub fn check(&self, session: &str, frame: &str, epoch: u64) -> Result<(), DenyReason> {
        if self.session_id != session || self.frame_id != frame || self.doc_epoch != epoch {
            Err(DenyReason::StaleElement)
        } else {
            Ok(())
        }
    }
}
#[derive(Deserialize)]
#[serde(transparent)]
pub struct FillValue(String);
impl FillValue {
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for FillValue {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
impl fmt::Display for FillValue {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

pub struct FieldSecurityMeta<'a> {
    pub name: &'a str,
    pub id: &'a str,
    pub input_type: &'a str,
    pub autocomplete: &'a str,
}
impl FieldSecurityMeta<'_> {
    pub fn check(&self) -> Result<(), DenyReason> {
        if [self.name, self.id].iter().any(|s| {
            let lower = s.to_ascii_lowercase();
            [
                "password", "passwd", "pwd", "secret", "token", "otp", "cvv", "cvc", "ssn",
            ]
            .iter()
            .any(|token| lower.contains(token))
        }) || self.input_type.trim().eq_ignore_ascii_case("password")
            || self.autocomplete.split_ascii_whitespace().any(|s| {
                let hint = s.to_ascii_lowercase();
                hint.starts_with("cc-")
                    || matches!(
                        hint.as_str(),
                        "current-password"
                            | "new-password"
                            | "one-time-code"
                            | "username"
                            | "webauthn"
                            | "password"
                            | "transaction-amount"
                            | "transaction-currency"
                    )
            })
        {
            Err(DenyReason::SecretField)
        } else {
            Ok(())
        }
    }
}
fn timeout<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let n = u64::deserialize(d)?;
    if n > 15000 {
        Err(serde::de::Error::custom("timeout limit"))
    } else {
        Ok(n)
    }
}

// Keep the action names and the request variants in sync.
macro_rules! tools {
    ($($variant:ident $name:literal { $($fields:tt)* }),*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum ToolAction {
            $(#[serde(rename = $name)] $variant),*
        }
        #[derive(Debug, Deserialize)]
        #[serde(tag = "action", deny_unknown_fields)]
        pub enum ToolRequest {
            $(#[serde(rename = $name)] $variant { $($fields)* }),*
        }
        impl ToolRequest {
            pub fn action(&self) -> ToolAction {
                match self {
                    $(Self::$variant { .. } => ToolAction::$variant),*
                }
            }
        }
    }
}
tools!(
    Navigate "browser.navigate" { url: String },
    Snapshot "browser.snapshot" {},
    Screenshot "browser.screenshot" {},
    Scroll "browser.scroll" { delta_x: i32, delta_y: i32 },
    Wait "browser.wait" { #[serde(deserialize_with = "timeout")] timeout_ms: u64 },
    Click "browser.click" { element: ElementRef },
    Fill "browser.fill" { element: ElementRef, value: FillValue },
    Submit "browser.submit" { element: ElementRef }
);
impl ToolRequest {
    pub fn parse(input: &str) -> crate::Result<Self> {
        Ok(serde_json::from_value(crate::wire::parse(input)?)?)
    }
}
impl ToolAction {
    pub fn class(self) -> ToolClass {
        match self {
            Self::Click | Self::Fill | Self::Submit => ToolClass::Mutation,
            _ => ToolClass::Read,
        }
    }
}
