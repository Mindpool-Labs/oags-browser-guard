#![forbid(unsafe_code)]

//! Engine-neutral browser transport adapters for `oags-browser-guard`.
//!
//! [`cdp_pipe`] connects to Chromium over inherited file descriptors 3 and 4
//! with `--remote-debugging-pipe`. It opens no TCP debugging port.
//! [`webdriver_bidi`] provides read-only WebDriver BiDi sessions over a private
//! framed connection supplied by the supervisor.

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
pub mod webdriver_bidi;
pub use webdriver_bidi::WebDriverBidiReadOnly;
