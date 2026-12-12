use crate::TransportKind;
use oags_browser_core::{
    approval::{ApprovalRequired, BrowserApprovalV1},
    receipt::ReceiptOutcome,
    tools::{DenyReason, ElementRef, FillValue, ToolAction, ToolClass, ToolRequest},
    wire::DigestSha256,
};
use serde_json::Value;
use std::future::Future;

pub type Result<T> = std::result::Result<T, DenyReason>;
#[derive(Clone, Copy, Debug)]
pub struct TransportCapabilities {
    pub kind: TransportKind,
    pub supports_request_body_pause: bool,
}
impl TransportCapabilities {
    pub fn check(self, action: ToolAction) -> Result<()> {
        if !self.supports_request_body_pause && action.class() == ToolClass::Mutation {
            return Err(DenyReason::ReadOnly);
        }
        Ok(())
    }
}

/// The core's closed request enum is the complete transport interface.
pub trait BrowserTransport {
    fn capabilities(&self) -> TransportCapabilities;
    fn execute(&mut self, request: ToolRequest) -> impl Future<Output = Result<Value>> + Send;
    fn navigate(&mut self, url: String) -> impl Future<Output = Result<Value>> + Send {
        self.execute(ToolRequest::Navigate { url })
    }
    fn snapshot(&mut self) -> impl Future<Output = Result<Value>> + Send {
        self.execute(ToolRequest::Snapshot {})
    }
    fn screenshot(&mut self) -> impl Future<Output = Result<Value>> + Send {
        self.execute(ToolRequest::Screenshot {})
    }
    fn scroll(&mut self, delta_x: i32, delta_y: i32) -> impl Future<Output = Result<Value>> + Send {
        self.execute(ToolRequest::Scroll { delta_x, delta_y })
    }
    fn wait(&mut self, timeout_ms: u64) -> impl Future<Output = Result<Value>> + Send {
        self.execute(ToolRequest::Wait { timeout_ms })
    }
    fn click(&mut self, element: ElementRef) -> impl Future<Output = Result<Value>> + Send {
        self.execute(ToolRequest::Click { element })
    }
    fn fill(
        &mut self,
        element: ElementRef,
        value: FillValue,
    ) -> impl Future<Output = Result<Value>> + Send {
        self.execute(ToolRequest::Fill { element, value })
    }
    fn submit(&mut self, element: ElementRef) -> impl Future<Output = Result<Value>> + Send {
        self.execute(ToolRequest::Submit { element })
    }
    fn shutdown(&mut self) -> impl Future<Output = Result<()>> + Send;
}

/// Implementations must bound operator waits. A failed receipt stops the session.
pub trait Operator: Send + 'static {
    fn approve(&mut self, request: &ApprovalRequired) -> Result<String>;
    fn record(
        &mut self,
        call: Option<&str>,
        outcome: ReceiptOutcome,
        reason: Option<DenyReason>,
        digest: Option<DigestSha256>,
        approval: Option<BrowserApprovalV1>,
    ) -> Result<()>;
    fn checkpoint(&mut self) -> Result<()>;
}
