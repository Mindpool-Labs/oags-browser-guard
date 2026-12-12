//! One gate per session. The adapter supplies inspected request bytes and
//! classifies the resource at every hop. Keep the gate across tool calls.
use crate::{
    approval::*,
    grant::*,
    tools::{
        DenyReason::{self, *},
        FieldSecurityMeta, ToolAction,
    },
    url_guard::*,
    wire::*,
};

use std::collections::HashMap;
pub const MAX_PENDING_PAUSED_REQUESTS: usize = 64;
pub enum BodyState<'a> {
    Bytes(&'a [u8]),
    Unavailable,
    Oversized,
}
pub struct Request<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: &'a SemanticHeaders,
    pub body: BodyState<'a>,
    pub initiating_origin: &'a NormalizedOrigin,
    pub is_form_submit: bool,
    pub is_subresource: bool,
}
impl Request<'_> {
    fn bytes(&self) -> Result<&[u8], DenyReason> {
        match self.body {
            BodyState::Bytes(b) => Ok(b),
            _ => Err(UninspectableRequestBody),
        }
    }
    fn digest(&self, id: &str) -> Result<DigestSha256, DenyReason> {
        compute_action_digest(
            self.method,
            self.url,
            self.headers,
            self.bytes()?,
            self.initiating_origin.as_str(),
            id,
        )
        .map_err(|_| InvalidRequest)
    }
    fn mutation(&self, a: ToolAction) -> Result<bool, DenyReason> {
        let b = self.bytes()?;
        match self.method {
            "POST" | "PUT" | "PATCH" | "DELETE" => Ok(true),
            "GET" | "HEAD" | "OPTIONS" => Ok(self.headers.x_http_method_override.is_some()
                || self.headers.x_method_override.is_some()
                || !b.is_empty()
                || self.is_form_submit
                || a == ToolAction::Submit),
            _ => Err(UnsupportedHttpMethod),
        }
    }
}
pub enum Decision {
    Read,
    Pause(Box<ApprovalRequired>),
}
/// Call dispatch after checkpoint acknowledgment, immediately before resuming.
#[must_use]
#[derive(Debug)]
pub struct ReleaseTicket {
    reservation: Reservation,
    grant: Deadline,
    approval: Deadline,
}
impl ReleaseTicket {
    /// On expiry, keep the request paused and use the returned reservation
    /// for abort_mutation after a confirmed abort. Record an aborted receipt.
    pub fn dispatch(self, mono_ms: u64) -> Result<Reservation, (DenyReason, Reservation)> {
        if self.grant.check(mono_ms).is_err() || self.approval.check(mono_ms).is_err() {
            return Err((Expired, self.reservation));
        }
        Ok(self.reservation)
    }
    /// Cancel before dispatch, for example if the checkpoint failed.
    pub fn cancel(self) -> Reservation {
        self.reservation
    }
}
struct Pending {
    pause_handle: String,
    digest: DigestSha256,
    deadline: Deadline,
    form: bool,
    subresource: bool,
}
struct Active {
    id: String,
    action: ToolAction,
    token: Option<Reservation>,
    has_released_mutation: bool,
}
enum Policy {
    Anchored(Box<VerifiedGrant>, SessionBudgets),
    Local(ReadOnlyPolicy),
}
pub struct MethodGate {
    policy: Policy,
    active: Option<Active>,
    pending: HashMap<String, Pending>,
    nonces: ConsumedNonceSet,
    next: u64,
}
impl MethodGate {
    pub fn new(g: VerifiedGrant) -> Self {
        let budgets = SessionBudgets::new(g.policy());
        Self::init(Policy::Anchored(Box::new(g), budgets))
    }
    pub fn read_only(p: ReadOnlyPolicy) -> Self {
        Self::init(Policy::Local(p))
    }
    fn init(policy: Policy) -> Self {
        Self {
            policy,
            active: None,
            pending: HashMap::new(),
            nonces: ConsumedNonceSet::default(),
            next: 0,
        }
    }
    pub fn begin(&mut self, id: String, a: ToolAction, ms: u64) -> Result<(), DenyReason> {
        if a == ToolAction::Fill {
            return Err(ActionDenied);
        }
        self.begin_checked(id, a, ms)
    }
    /// Supply metadata from the resolved target of browser.fill.
    pub fn begin_fill(
        &mut self,
        id: String,
        field: &FieldSecurityMeta<'_>,
        ms: u64,
    ) -> Result<(), DenyReason> {
        field.check()?;
        self.begin_checked(id, ToolAction::Fill, ms)
    }
    fn begin_checked(&mut self, id: String, a: ToolAction, ms: u64) -> Result<(), DenyReason> {
        if self.active.is_some() || !identifier(&id) {
            return Err(ActionDenied);
        }
        let token = match &mut self.policy {
            Policy::Local(p) => {
                if !p.permits(a) {
                    return Err(ReadOnly);
                }
                None
            }
            Policy::Anchored(g, b) => {
                g.check_live(ms).map_err(|_| Expired)?;
                if !g.policy().allowed_actions.contains(&a) {
                    return Err(ActionDenied);
                }
                Some(b.reserve_tool(a).map_err(|_| BudgetExceeded)?)
            }
        };
        self.active = Some(Active {
            id,
            action: a,
            token,
            has_released_mutation: false,
        });
        Ok(())
    }
    /// Release only when the adapter knows execution never started.
    pub fn finish(&mut self, executed: bool) -> Result<(), DenyReason> {
        let active = self.active.take().ok_or(BackgroundRequestDenied)?;
        self.pending.clear();
        if let (Some(token), Policy::Anchored(_, b)) = (active.token, &mut self.policy) {
            if executed || active.has_released_mutation {
                token.commit()
            } else {
                b.release(token).map_err(|_| BudgetExceeded)?
            }
        }
        Ok(())
    }
    pub fn expire(&mut self, ms: u64) {
        self.pending.retain(|_, p| p.deadline.check(ms).is_ok())
    }
    pub fn inspect(&mut self, r: &Request<'_>, ms: u64) -> Result<Decision, DenyReason> {
        self.expire(ms);
        let active = self.active.as_ref().ok_or(BackgroundRequestDenied)?;
        let mutation = r.mutation(active.action)?;
        let (origins, extra, paths, cidrs) = match &self.policy {
            Policy::Local(p) => {
                if mutation {
                    return Err(ReadOnly);
                }
                (
                    &p.allowed_origins,
                    &[][..],
                    &p.allowed_read_path_prefixes,
                    &[][..],
                )
            }
            Policy::Anchored(g, _) => {
                g.check_live(ms).map_err(|_| Expired)?;
                let p = g.policy();
                (
                    &p.allowed_origins,
                    p.allowed_subresource_origins.as_slice(),
                    &p.allowed_read_path_prefixes,
                    p.allowed_ip_cidrs.as_slice(),
                )
            }
        };
        let target = if r.is_subresource && !mutation {
            check_subresource(r.url, origins, extra)
        } else if mutation {
            check_subresource(r.url, origins, &[])
        } else {
            check_navigation(r.url, origins, paths)
        }
        .map_err(|_| UrlDenied)?;
        target.check_literal(cidrs).map_err(|_| UrlDenied)?;
        if !mutation {
            return Ok(Decision::Read);
        }
        if self.pending.len() >= MAX_PENDING_PAUSED_REQUESTS {
            return Err(PendingLimit);
        }
        let structured_body_preview = body_preview(r.headers, r.bytes()?)?;
        self.next = self.next.checked_add(1).ok_or(PendingLimit)?;
        let handle = format!("pause-{}", self.next);
        let digest = r.digest(&active.id)?;
        self.pending.insert(
            handle.clone(),
            Pending {
                pause_handle: handle.clone(),
                digest: digest.clone(),
                deadline: Deadline::new(ms, 60000).map_err(|_| Expired)?,
                form: r.is_form_submit,
                subresource: r.is_subresource,
            },
        );
        Ok(Decision::Pause(Box::new(ApprovalRequired {
            pause_handle: handle,
            action_digest: digest,
            method: r.method.into(),
            full_url_with_query: r.url.into(),
            semantic_headers: r.headers.clone(),
            structured_body_preview,
        })))
    }
    pub fn approve(
        &self,
        input: &str,
        now_unix: u64,
        ms: u64,
    ) -> Result<VerifiedApproval, DenyReason> {
        let Policy::Anchored(g, _) = &self.policy else {
            return Err(ReadOnly);
        };
        let a = BrowserApprovalV1::parse(input).map_err(|_| InvalidApproval)?;
        let p = self.pending.get(&a.pause_handle).ok_or(InvalidApproval)?;
        p.deadline.check(ms).map_err(|_| Expired)?;
        a.verify(g, &p.pause_handle, &p.digest, now_unix, ms)
            .map_err(|_| InvalidApproval)
    }
    /// Recompute from the held request before the operator checkpoint. A dropped
    /// reservation remains charged. Refund only on a confirmed abort.
    pub fn release(
        &mut self,
        a: VerifiedApproval,
        r: &Request<'_>,
        ms: u64,
    ) -> Result<ReleaseTicket, DenyReason> {
        let active = self.active.as_mut().ok_or(BackgroundRequestDenied)?;
        let Policy::Anchored(g, b) = &mut self.policy else {
            return Err(ReadOnly);
        };
        let signed = a.signed();
        let p = self
            .pending
            .remove(&signed.pause_handle)
            .ok_or(InvalidApproval)?;
        if p.pause_handle != signed.pause_handle
            || p.form != r.is_form_submit
            || p.subresource != r.is_subresource
            || p.digest != r.digest(&active.id)?
        {
            return Err(InvalidApproval);
        }
        signed
            .authenticate(g, &p.digest)
            .map_err(|_| InvalidApproval)?;
        p.deadline
            .check(ms)
            .and_then(|_| g.check_live(ms))
            .and_then(|_| a.check_live(ms))
            .map_err(|_| Expired)?;
        self.nonces
            .consume(&signed.nonce)
            .map_err(|_| InvalidApproval)?;
        let reservation = b.reserve_mutation().map_err(|_| BudgetExceeded)?;
        active.has_released_mutation = true;
        Ok(ReleaseTicket {
            reservation,
            grant: g.deadline,
            approval: a.deadline,
        })
    }
    pub fn abort_mutation(&mut self, token: Reservation) -> Result<(), DenyReason> {
        let Policy::Anchored(_, b) = &mut self.policy else {
            return Err(ReadOnly);
        };
        b.release(token).map_err(|_| BudgetExceeded)
    }
}
