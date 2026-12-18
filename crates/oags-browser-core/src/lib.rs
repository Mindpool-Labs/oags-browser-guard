#![forbid(unsafe_code)]

//! Sans-IO OAGS Browser Governance Profile (`oags-browser-v1`) core library.
//!
//! This crate intentionally contains zero async runtime, network socket,
//! filesystem, or hypervisor dependencies so it can be embedded identically
//! in standalone local guards and isolated microVM/CVM enclave guests.

/// Profile identifier for the OAGS Browser Governance Profile v1.
pub const PROFILE_VERSION: &str = "oags-browser-v1";

/// Domain-separation tags for canonical Ed25519 signing preimages.
pub mod domain_tags {
    pub const GRANT_V1: &str = "oags.browser.grant.v1";
    pub const APPROVAL_V1: &str = "oags.browser.approval.v1";
    pub const GENESIS_V1: &str = "oags.browser.genesis.v1";
    pub const RECEIPT_V1: &str = "oags.browser.receipt.v1";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_and_domain_tags_are_distinct() {
        assert_eq!(PROFILE_VERSION, "oags-browser-v1");
        let tags = [
            domain_tags::GRANT_V1,
            domain_tags::APPROVAL_V1,
            domain_tags::GENESIS_V1,
            domain_tags::RECEIPT_V1,
        ];
        for (i, a) in tags.iter().enumerate() {
            for (j, b) in tags.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b);
                }
            }
        }
    }
}

#[cfg(test)]
mod conformance;

pub mod wire;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    InputAmbiguous,
    InvalidSignature,
    InvalidGrant,
    InvalidApproval,
    Expired,
    Replay,
    InvalidLedger,
    InvalidUrl,
    BudgetExceeded,
    LedgerFull,
}
impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InputAmbiguous => f.write_str("INPUT_AMBIGUOUS"),
            _ => write!(f, "{self:?}"),
        }
    }
}
impl std::error::Error for CoreError {}
pub type Result<T> = std::result::Result<T, CoreError>;
impl From<serde_json::Error> for CoreError {
    fn from(_: serde_json::Error) -> Self {
        Self::InputAmbiguous
    }
}
pub mod approval;
pub mod dom_sanitizer;
pub mod grant;
pub mod method_gate;
pub mod receipt;
pub mod tools;
pub mod url_guard;

mod intercept;
pub use intercept::{AllowedAlternativeCode, BrowserGuardInterceptV1, BrowserGuardReasonCode};
