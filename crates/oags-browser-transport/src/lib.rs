#![forbid(unsafe_code)]

//! Engine-neutral browser transport adapters for `oags-browser-guard`.
//!
//! M1 implements the private inherited-pipe (`--remote-debugging-pipe`, FDs 3/4)
//! Chromium CDP adapter with zero TCP debugging surface.

pub use oags_browser_core::PROFILE_VERSION;

/// Transport capability descriptor reported during session initialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// Chromium Chrome DevTools Protocol over inherited private FDs 3/4.
    CdpPipe,
    /// W3C WebDriver BiDi read-only transport (v0.2).
    WebDriverBiDiReadOnly,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdp_pipe_is_distinct_from_bidi() {
        assert_ne!(TransportKind::CdpPipe, TransportKind::WebDriverBiDiReadOnly);
        assert_eq!(PROFILE_VERSION, "oags-browser-v1");
    }
}

pub mod cdp_pipe;
pub mod transport;
pub use transport::*;
