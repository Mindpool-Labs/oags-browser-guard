//! Fixed host codes for reporting blocks without exposing request data.
use crate::{
    method_gate::{Decision, Request},
    tools::DenyReason,
    CoreError,
};
use serde::{Deserialize, Serialize};
use std::fmt;

// Accept only literal strings, including when decoding externally tagged enums.
macro_rules! codes {
    ($name:ident, $test:ident, $($variant:ident => $value:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case", try_from = "String")]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }
        }

        impl TryFrom<String> for $name {
            type Error = CoreError;
            fn try_from(value: String) -> crate::Result<Self> {
                match value.as_str() {
                    $($value => Ok(Self::$variant),)+
                    _ => Err(CoreError::InputAmbiguous),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        #[test]
        fn $test() {
            for code in [$($name::$variant),+] {
                let value = serde_json::to_value(code).unwrap();
                assert_eq!(value, code.as_str());
                assert_eq!(code.to_string(), code.as_str());
                assert_eq!(serde_json::from_value::<$name>(value).unwrap(), code);
            }
        }
    };
}

codes!(BrowserGuardReasonCode, reason_round_trip,
    OriginNotAllowed => "origin_not_allowed",
    MethodNotAllowed => "method_not_allowed",
    NavigationBlocked => "navigation_blocked",
    DownloadBlocked => "download_blocked",
    FormSubmitRequiresApproval => "form_submit_requires_approval",
    MutationRequiresApproval => "mutation_requires_approval",
    CredentialBoundaryBlocked => "credential_boundary_blocked",
    DomInjectionSuspected => "dom_injection_suspected",
    BudgetExhausted => "budget_exhausted",
    GrantExpired => "grant_expired",
    GrantRevoked => "grant_revoked",
    TakeoverActive => "takeover_active",
    InputAmbiguous => "input_ambiguous",
    InvalidSignature => "invalid_signature",
    InvalidGrant => "invalid_grant",
    InvalidApproval => "invalid_approval",
    DeadlineExpired => "deadline_expired",
    Replay => "replay",
    InvalidLedger => "invalid_ledger",
    LedgerFull => "ledger_full",
    BackgroundRequestDenied => "background_request_denied",
    UninspectableRequestBody => "uninspectable_request_body",
    ReadOnly => "read_only",
    ActionDenied => "action_denied",
    StaleElement => "stale_element",
    InvalidRequest => "invalid_request",
);
codes!(AllowedAlternativeCode, alternative_round_trip,
    ReadOnlySnapshot => "read_only_snapshot",
    RequestOperatorApproval => "request_operator_approval",
    UseAllowlistedOrigin => "use_allowlisted_origin",
    WaitForTakeoverEnd => "wait_for_takeover_end",
    AbortAction => "abort_action",
    None => "none",
);

/// A suggested alternative never authorizes an action.
/// Strict deserialization (exact object keys + coherent reason/alternative pair) is
/// implemented in `wire.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BrowserGuardInterceptV1 {
    pub guard_reason_code: BrowserGuardReasonCode,
    pub allowed_alternative_code: AllowedAlternativeCode,
}

impl From<BrowserGuardReasonCode> for BrowserGuardInterceptV1 {
    fn from(reason: BrowserGuardReasonCode) -> Self {
        use AllowedAlternativeCode::*;
        use BrowserGuardReasonCode::*;
        let alternative = match reason {
            OriginNotAllowed => UseAllowlistedOrigin,
            FormSubmitRequiresApproval | MutationRequiresApproval => RequestOperatorApproval,
            TakeoverActive => WaitForTakeoverEnd,
            ReadOnly | StaleElement => ReadOnlySnapshot,
            GrantRevoked => None,
            MethodNotAllowed
            | NavigationBlocked
            | DownloadBlocked
            | CredentialBoundaryBlocked
            | DomInjectionSuspected
            | BudgetExhausted
            | GrantExpired
            | InputAmbiguous
            | InvalidSignature
            | InvalidGrant
            | InvalidApproval
            | DeadlineExpired
            | Replay
            | InvalidLedger
            | LedgerFull
            | BackgroundRequestDenied
            | UninspectableRequestBody
            | ActionDenied
            | InvalidRequest => AbortAction,
        };
        Self {
            guard_reason_code: reason,
            allowed_alternative_code: alternative,
        }
    }
}

impl From<CoreError> for BrowserGuardInterceptV1 {
    fn from(error: CoreError) -> Self {
        use BrowserGuardReasonCode as R;
        match error {
            CoreError::InputAmbiguous => R::InputAmbiguous,
            CoreError::InvalidSignature => R::InvalidSignature,
            CoreError::InvalidGrant => R::InvalidGrant,
            CoreError::InvalidApproval => R::InvalidApproval,
            CoreError::Expired => R::DeadlineExpired,
            CoreError::Replay => R::Replay,
            CoreError::InvalidLedger => R::InvalidLedger,
            CoreError::InvalidUrl => R::NavigationBlocked,
            CoreError::BudgetExceeded => R::BudgetExhausted,
            CoreError::LedgerFull => R::LedgerFull,
        }
        .into()
    }
}

impl From<DenyReason> for BrowserGuardInterceptV1 {
    fn from(denial: DenyReason) -> Self {
        use BrowserGuardReasonCode as R;
        match denial {
            DenyReason::BackgroundRequestDenied => R::BackgroundRequestDenied,
            DenyReason::UnsupportedHttpMethod => R::MethodNotAllowed,
            DenyReason::UninspectableRequestBody => R::UninspectableRequestBody,
            DenyReason::ReadOnly => R::ReadOnly,
            DenyReason::PendingLimit | DenyReason::BudgetExceeded => R::BudgetExhausted,
            DenyReason::InvalidApproval => R::InvalidApproval,
            DenyReason::Expired => R::DeadlineExpired,
            DenyReason::ActionDenied => R::ActionDenied,
            DenyReason::StaleElement => R::StaleElement,
            DenyReason::SecretField => R::CredentialBoundaryBlocked,
            DenyReason::UrlDenied => R::NavigationBlocked,
            DenyReason::InvalidRequest => R::InvalidRequest,
        }
        .into()
    }
}

impl BrowserGuardInterceptV1 {
    /// Pass the same request used for inspection. Never copy the approval preview.
    pub fn from_inspection(
        result: &Result<Decision, DenyReason>,
        request: &Request<'_>,
    ) -> Option<Self> {
        use BrowserGuardReasonCode as R;
        match result {
            Ok(Decision::Read) => None,
            Ok(Decision::Pause(_)) if request.is_form_submit => {
                Some(R::FormSubmitRequiresApproval.into())
            }
            Ok(Decision::Pause(_)) => Some(R::MutationRequiresApproval.into()),
            Err(reason) => Some((*reason).into()),
        }
    }
}

#[test]
fn core_error_pairs() {
    use BrowserGuardReasonCode as R;
    use CoreError::*;
    for (error, reason) in [
        (InputAmbiguous, R::InputAmbiguous),
        (InvalidSignature, R::InvalidSignature),
        (InvalidGrant, R::InvalidGrant),
        (InvalidApproval, R::InvalidApproval),
        (Expired, R::DeadlineExpired),
        (Replay, R::Replay),
        (InvalidLedger, R::InvalidLedger),
        (InvalidUrl, R::NavigationBlocked),
        (BudgetExceeded, R::BudgetExhausted),
        (LedgerFull, R::LedgerFull),
    ] {
        let event = BrowserGuardInterceptV1::from(error);
        assert_eq!(event.guard_reason_code, reason);
        assert_eq!(
            event.allowed_alternative_code,
            AllowedAlternativeCode::AbortAction
        );
    }
}

#[test]
fn deny_reason_pairs_and_mismatched_wire_rejection() {
    use AllowedAlternativeCode as A;
    use BrowserGuardReasonCode as R;
    for (denial, reason, alt) in [
        (
            DenyReason::BackgroundRequestDenied,
            R::BackgroundRequestDenied,
            A::AbortAction,
        ),
        (
            DenyReason::UnsupportedHttpMethod,
            R::MethodNotAllowed,
            A::AbortAction,
        ),
        (
            DenyReason::UninspectableRequestBody,
            R::UninspectableRequestBody,
            A::AbortAction,
        ),
        (DenyReason::ReadOnly, R::ReadOnly, A::ReadOnlySnapshot),
        (DenyReason::PendingLimit, R::BudgetExhausted, A::AbortAction),
        (
            DenyReason::BudgetExceeded,
            R::BudgetExhausted,
            A::AbortAction,
        ),
        (
            DenyReason::InvalidApproval,
            R::InvalidApproval,
            A::AbortAction,
        ),
        (DenyReason::Expired, R::DeadlineExpired, A::AbortAction),
        (DenyReason::ActionDenied, R::ActionDenied, A::AbortAction),
        (
            DenyReason::StaleElement,
            R::StaleElement,
            A::ReadOnlySnapshot,
        ),
        (
            DenyReason::SecretField,
            R::CredentialBoundaryBlocked,
            A::AbortAction,
        ),
        (DenyReason::UrlDenied, R::NavigationBlocked, A::AbortAction),
        (
            DenyReason::InvalidRequest,
            R::InvalidRequest,
            A::AbortAction,
        ),
    ] {
        let event = BrowserGuardInterceptV1::from(denial);
        assert_eq!(event.guard_reason_code, reason);
        assert_eq!(event.allowed_alternative_code, alt);
    }
    let bad = r#"{"guard_reason_code":"grant_revoked","allowed_alternative_code":"request_operator_approval"}"#;
    assert_eq!(
        BrowserGuardInterceptV1::parse(bad),
        Err(CoreError::InputAmbiguous)
    );
}
