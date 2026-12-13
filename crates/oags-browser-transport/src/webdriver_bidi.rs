//! Read-only WebDriver BiDi session on a private, framed connection.
//! Attach only to a fresh, isolated about:blank context. The supervisor must
//! enforce egress policy and stop the browser on channel loss or termination.
//! Only endpoints that report an explicit zero bodySize and browser-initiated
//! navigation metadata can authorize a document read. Null is ambiguous.
use crate::{BrowserTransport, Operator, Result, TransportCapabilities, TransportKind};
use oags_browser_core::{
    approval::SemanticHeaders,
    dom_sanitizer::{sanitize, Limits},
    grant::ReadOnlyPolicy,
    method_gate::{BodyState, Decision, MethodGate, Request},
    receipt::ReceiptOutcome::{self, *},
    tools::{
        DenyReason::{self, *},
        ElementRef, FieldSecurityMeta, ToolRequest,
    },
    url_guard::{check_navigation, NormalizedOrigin},
    wire,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch};

/// One UTF-8 JSON message per frame. Bound frames before allocation and make
/// receive cancellation safe. Report EOF and framing errors as InvalidRequest.
pub trait BidiChannel: Send + 'static {
    fn send(&mut self, frame: String) -> impl Future<Output = Result<()>> + Send;
    fn recv(&mut self) -> impl Future<Output = Result<String>> + Send;
}

pub struct BidiConfig {
    /// The only authorized top-level browsing context.
    pub context: String,
    /// Fresh session identifier supplied by the supervisor.
    pub session_id: String,
    pub policy: ReadOnlyPolicy,
    pub max_snapshot_bytes: u64,
    pub timeout: Duration,
    /// Signs and persists receipts. The adapter never calls approve or checkpoint.
    pub operator: Box<dyn Operator>,
}
type Call = (Option<ToolRequest>, oneshot::Sender<Result<Value>>);
pub struct WebDriverBidiReadOnly {
    calls: mpsc::Sender<Call>,
    termination: watch::Receiver<()>,
}
impl WebDriverBidiReadOnly {
    pub async fn start(channel: impl BidiChannel, config: BidiConfig) -> Result<Self> {
        if config.context.is_empty()
            || config.session_id.is_empty()
            || config.timeout.is_zero()
            || config.timeout > Duration::from_secs(90)
        {
            return Err(InvalidRequest);
        }
        let (calls, mut rx) = mpsc::channel::<Call>(1);
        let (live, termination) = watch::channel(());
        let (ready, started) = oneshot::channel();
        let timeout = config.timeout;
        let mut driver = Driver::new(channel, config);
        tokio::spawn(async move {
            let init = tokio::time::timeout(timeout, driver.init())
                .await
                .unwrap_or(Err(Expired));
            let ok = init.is_ok();
            if ready.send(init).is_ok() && ok {
                loop {
                    let call = tokio::select! {
                        biased;
                        frame = driver.channel.recv() => {
                            let Ok(frame) = frame else {
                                let _ = driver.record(SessionTerminated, None);
                                return;
                            };
                            if !matches!(tokio::time::timeout(timeout, driver.idle(frame)).await, Ok(Ok(()))) {
                                break;
                            }
                            continue;
                        }
                        call = rx.recv() => call,
                    };
                    let Some((request, reply)) = call else { break };
                    let Some(request) = request else {
                        let _ =
                            reply.send(driver.record(SessionTerminated, None).map(|_| Value::Null));
                        return;
                    };
                    let extra = match request {
                        ToolRequest::Wait { timeout_ms } => {
                            Duration::from_millis(timeout_ms.min(15000))
                        }
                        _ => Duration::ZERO,
                    };
                    let result = tokio::time::timeout(timeout + extra, driver.tool(request))
                        .await
                        .unwrap_or(Err(Expired));
                    let fatal = driver.fatal || matches!(result, Err(Expired | InvalidRequest));
                    let _ = reply.send(result);
                    if fatal {
                        break;
                    }
                }
            }
            // Notify the supervisor before waiting for browser shutdown. Keep
            // interception active even if the browser acknowledges close.
            drop(live);
            driver.call = None;
            let receipt = driver.record(SessionTerminated, None);
            let drain = driver.drain();
            tokio::pin!(drain);
            loop {
                tokio::select! {
                    _ = &mut drain => return,
                    call = rx.recv() => match call {
                        Some((None, reply)) => {
                            let _ = reply.send(receipt.map(|_| Value::Null));
                            return;
                        }
                        Some((Some(_), reply)) => { let _ = reply.send(Err(InvalidRequest)); }
                        // Failed startup leaves no handle to call shutdown.
                        // Keep the intercept until the supervisor stops the peer.
                        None => return drain.await,
                    }
                }
            }
        });
        started.await.map_err(|_| InvalidRequest)??;
        Ok(Self { calls, termination })
    }
    /// Signals the supervisor to stop the browser. On a fatal event the driver
    /// continues to deny requests until the peer disconnects or shutdown runs.
    pub fn terminated(&self) -> impl Future<Output = ()> + use<> {
        let mut termination = self.termination.clone();
        async move {
            let _ = termination.changed().await;
        }
    }
    async fn send(&self, request: Option<ToolRequest>) -> Result<Value> {
        let (tx, rx) = oneshot::channel();
        self.calls
            .send((request, tx))
            .await
            .map_err(|_| InvalidRequest)?;
        rx.await.map_err(|_| InvalidRequest)?
    }
}
impl BrowserTransport for WebDriverBidiReadOnly {
    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            kind: TransportKind::WebDriverBiDiReadOnly,
            supports_request_body_pause: false,
        }
    }
    async fn execute(&mut self, request: ToolRequest) -> Result<Value> {
        self.send(Some(request)).await
    }
    async fn shutdown(&mut self) -> Result<()> {
        self.send(None).await.map(drop)
    }
}

struct Navigation {
    url: String,
    started: Option<String>,
    loaded: bool,
    request: Option<String>,
    next_hop: u64,
}
struct Driver<C> {
    channel: C,
    context: String,
    session: String,
    operator: Box<dyn Operator>,
    gate: MethodGate,
    origins: Vec<NormalizedOrigin>,
    prefixes: Vec<String>,
    limits: Limits,
    clock: Instant,
    attached: bool,
    intercept: String,
    seq: u64,
    pending: HashSet<u64>,
    call: Option<String>,
    denial: Option<DenyReason>,
    fatal: bool,
    navigation: Option<Navigation>,
    origin: Option<NormalizedOrigin>,
    epoch: u64,
    next_node: u64,
    refs: HashMap<u64, bool>,
}
fn string(v: &Value) -> Result<&str> {
    v.as_str().filter(|s| !s.is_empty()).ok_or(InvalidRequest)
}
fn frame(raw: &str) -> Result<Value> {
    if raw.len() > 12 * 1024 * 1024 {
        return Err(InvalidRequest);
    }
    wire::parse_transport_frame(raw).map_err(|_| InvalidRequest)
}
impl<C: BidiChannel> Driver<C> {
    fn new(channel: C, c: BidiConfig) -> Self {
        Self {
            channel,
            context: c.context,
            session: c.session_id,
            operator: c.operator,
            origins: c.policy.allowed_origins.clone(),
            prefixes: c.policy.allowed_read_path_prefixes.clone(),
            gate: MethodGate::read_only(c.policy),
            limits: Limits::default().with_snapshot_limit(c.max_snapshot_bytes),
            clock: Instant::now(),
            attached: false,
            intercept: String::new(),
            seq: 0,
            pending: HashSet::new(),
            call: None,
            denial: None,
            fatal: false,
            navigation: None,
            origin: None,
            epoch: 0,
            next_node: 0,
            refs: HashMap::new(),
        }
    }
    fn ms(&self) -> u64 {
        self.clock.elapsed().as_millis() as u64
    }
    fn record(&mut self, outcome: ReceiptOutcome, reason: Option<DenyReason>) -> Result<()> {
        self.operator
            .record(self.call.as_deref(), outcome, reason, None, None)
            .inspect_err(|_| self.fatal = true)
    }
    async fn init(&mut self) -> Result<()> {
        let events = [
            "network.beforeRequestSent",
            "browsingContext.navigationStarted",
            "browsingContext.domContentLoaded",
            "browsingContext.fragmentNavigated",
            "browsingContext.contextCreated",
            "script.realmCreated",
        ];
        let r = self
            .rpc("session.subscribe", json!({"events":events}))
            .await?;
        string(&r["subscription"])?;
        if !self.attached {
            return Err(ActionDenied);
        }
        let r = self
            .rpc(
                "network.addIntercept",
                json!({"phases":["beforeRequestSent"]}),
            )
            .await?;
        self.intercept = string(&r["intercept"])?.into();
        let r = self
            .rpc(
                "script.addPreloadScript",
                json!({"functionDeclaration":PRELOAD}),
            )
            .await?;
        string(&r["script"])?;
        // Preload scripts only run in new documents. Arm the existing blank
        // document in its default realm and check the resulting globals.
        let probe = format!(
            r#"({PRELOAD})(); typeof globalThis.WebSocket === "undefined" &&
            typeof globalThis.Worker === "undefined" &&
            typeof globalThis.SharedWorker === "undefined" &&
            typeof globalThis.ServiceWorkerContainer?.prototype.register === "undefined" &&
            typeof navigator.serviceWorker?.register === "undefined""#
        );
        let r = self
            .rpc(
                "script.evaluate",
                json!({
                    "target":{"context":self.context},"expression":probe,"awaitPromise":false
                }),
            )
            .await?;
        if r["type"] != "success"
            || r["result"]["type"] != "boolean"
            || r["result"]["value"] != true
        {
            return Err(ActionDenied);
        }
        Ok(())
    }
    async fn drain(&mut self) {
        let _ = self.command("browser.close", json!({})).await;
        while let Ok(raw) = self.channel.recv().await {
            let Ok(v) = frame(&raw) else { continue };
            if v["method"] == "network.beforeRequestSent" {
                if let Ok(id) = string(&v["params"]["request"]["request"]) {
                    let _ = self
                        .command("network.failRequest", json!({"request":id}))
                        .await;
                }
            }
        }
    }
    async fn command(&mut self, method: &str, params: Value) -> Result<u64> {
        self.seq += 1;
        self.channel
            .send(json!({"id":self.seq,"method":method,"params":params}).to_string())
            .await?;
        Ok(self.seq)
    }
    // Event commands can complete out of order with the active tool command.
    async fn control(&mut self, method: &str, params: Value) -> Result<()> {
        if self.pending.len() >= 64 {
            return Err(InvalidRequest);
        }
        let id = self.command(method, params).await?;
        self.pending.insert(id);
        Ok(())
    }
    async fn idle(&mut self, raw: String) -> Result<()> {
        self.event(frame(&raw)?).await?;
        while !self.pending.is_empty() {
            let v = frame(&self.channel.recv().await?)?;
            self.event(v).await?;
        }
        Ok(())
    }
    async fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.command(method, params).await?;
        let mut result = None;
        loop {
            let mut v = frame(&self.channel.recv().await?)?;
            if v["id"] == id && result.is_none() {
                if v["type"] != "success"
                    || !v["result"].is_object()
                    || v.get("error").is_some()
                    || v.get("method").is_some()
                {
                    return Err(InvalidRequest);
                }
                let r = v["result"].take();
                if let Some(nav) = &mut self.navigation {
                    let token = string(&r["navigation"])?;
                    if nav.started.as_deref() != Some(token) || r["url"] != nav.url {
                        return Err(InvalidRequest);
                    }
                }
                result = Some(r);
            } else {
                self.event(v).await?
            }
            if self.pending.is_empty() && self.navigation.as_ref().is_none_or(|n| n.loaded) {
                if let Some(r) = result {
                    return Ok(r);
                }
            }
        }
    }
    async fn event(&mut self, v: Value) -> Result<()> {
        if v["type"] == "success"
            && v.get("method").is_none()
            && v.get("error").is_none()
            && v["result"].is_object()
            && self
                .pending
                .remove(&v["id"].as_u64().ok_or(InvalidRequest)?)
        {
            return Ok(());
        }
        if v["type"] != "event" || v.get("id").is_some() || !v["params"].is_object() {
            return Err(InvalidRequest);
        }
        let p = &v["params"];
        let method = string(&v["method"])?;
        if method == "network.beforeRequestSent" {
            return self.paused(p).await;
        }
        if method == "script.realmCreated" {
            return match string(&p["type"])? {
                "dedicated-worker" | "shared-worker" | "service-worker" => Err(ActionDenied),
                _ => Ok(()),
            };
        }
        let context = string(&p["context"])?;
        if method == "browsingContext.contextCreated" {
            if context != self.context {
                if p.get("parent") != Some(&Value::Null) {
                    string(&p["parent"])?;
                    return Ok(());
                }
                self.control("browsingContext.close", json!({"context":context}))
                    .await?;
                return self.record(Denied, Some(ActionDenied));
            }
            if self.attached
                || p["url"] != "about:blank"
                || p.get("parent") != Some(&Value::Null)
                || p.get("originalOpener") != Some(&Value::Null)
                || p["hasPlannedNavigation"] == true
            {
                return Err(ActionDenied);
            }
            self.attached = true;
            return Ok(());
        }
        if context != self.context {
            return Err(ActionDenied);
        }
        self.refs.clear();
        let url = string(&p["url"])?;
        let origin = self.check_url(url)?;
        match method {
            "browsingContext.navigationStarted" => {
                self.origin = None;
                let nav = self.navigation.as_mut().ok_or(ActionDenied)?;
                if nav.started.is_some() || url != nav.url {
                    return Err(ActionDenied);
                }
                nav.started = Some(string(&p["navigation"])?.into());
            }
            "browsingContext.domContentLoaded" => {
                let nav = self.navigation.as_mut().ok_or(ActionDenied)?;
                if nav.loaded
                    || nav.request.is_none()
                    || nav.started.as_deref() != Some(string(&p["navigation"])?)
                    || nav.url != url
                {
                    return Err(ActionDenied);
                }
                self.epoch += 1;
                nav.loaded = true;
                self.origin = Some(origin);
            }
            "browsingContext.fragmentNavigated" => {
                if self.origin.as_ref() != Some(&origin) || self.navigation.is_some() {
                    return Err(ActionDenied);
                }
                self.epoch += 1;
            }
            _ => return Err(InvalidRequest),
        }
        Ok(())
    }
    fn check_url(&self, url: &str) -> Result<NormalizedOrigin> {
        let o = check_navigation(url, &self.origins, &self.prefixes).map_err(|_| UrlDenied)?;
        o.check_literal(&[]).map_err(|_| UrlDenied)?;
        Ok(o)
    }
    async fn paused(&mut self, p: &Value) -> Result<()> {
        let r = &p["request"];
        let id = string(&r["request"])?;
        if p["isBlocked"] != true
            || self.intercept.is_empty()
            || !p["intercepts"]
                .as_array()
                .is_some_and(|a| a.contains(&json!(self.intercept)))
        {
            return Err(InvalidRequest);
        }
        let document = p.get("navigation") != Some(&Value::Null)
            || matches!(
                r["destination"].as_str(),
                Some("document" | "iframe" | "frame")
            );
        let decision = self.inspect(p, document);
        if let Err(e) = decision {
            self.control("network.failRequest", json!({"request":id}))
                .await?;
            self.record(Denied, Some(e))?;
            self.denial.get_or_insert(e);
            // A denied iframe document cannot cancel the main navigation.
            if document && p["context"] == self.context {
                self.navigation = None;
            }
        } else {
            self.control("network.continueRequest", json!({"request":id}))
                .await?;
        }
        Ok(())
    }
    fn inspect(&mut self, p: &Value, document: bool) -> Result<()> {
        let r = &p["request"];
        let method = string(&r["method"])?;
        let url = string(&r["url"])?;
        if !matches!(method, "GET" | "HEAD" | "OPTIONS")
            || url.to_ascii_lowercase().starts_with("ws:")
            || url.to_ascii_lowercase().starts_with("wss:")
            || r["destination"] == "websocket"
            || p["isFormSubmission"] == true
            || r["isFormSubmission"] == true
            || p["form_submit"] == true
            || r["form_submit"] == true
            || r["initiatorType"] == "form"
        {
            return Err(ReadOnly);
        }
        match r["bodySize"].as_u64() {
            Some(0) => {}
            Some(_) => return Err(ReadOnly),
            None => return Err(UninspectableRequestBody),
        }
        if r.get("body").is_some()
            || r.get("postData").is_some()
            || r.get("postDataEntries").is_some()
            || r["hasPostData"] == true
        {
            return Err(ReadOnly);
        }
        let browser_initiated = check_headers(&r["headers"])?;
        if self.call.is_none() {
            return Err(BackgroundRequestDenied);
        }
        if p["context"] != self.context {
            return Err(ActionDenied);
        }
        let origin = if document {
            let target = self.check_url(url)?;
            let n = self.navigation.as_ref().ok_or(ReadOnly)?;
            if method != "GET"
                || r["destination"] != "document"
                || n.started.as_deref() != Some(string(&p["navigation"])?)
                || n.loaded
                || p["redirectCount"] != n.next_hop
                || match &n.request {
                    None => !browser_initiated || url != n.url,
                    Some(id) => r["request"] != *id,
                }
            {
                return Err(ReadOnly);
            }
            target
        } else {
            if !r["destination"].is_string() {
                return Err(InvalidRequest);
            }
            self.origin
                .clone()
                .or_else(|| {
                    self.navigation
                        .as_ref()
                        .filter(|n| n.request.is_some())
                        .and_then(|n| self.check_url(&n.url).ok())
                })
                .ok_or(UrlDenied)?
        };
        let req = Request {
            method,
            url,
            headers: &SemanticHeaders::default(),
            body: BodyState::Bytes(&[]),
            initiating_origin: &origin,
            is_form_submit: false,
            is_subresource: !document,
        };
        if !matches!(self.gate.inspect(&req, self.ms())?, Decision::Read) {
            return Err(ReadOnly);
        }
        if document {
            let n = self.navigation.as_mut().ok_or(ReadOnly)?;
            // The browser may withhold the navigate reply until after commit.
            // Bind the first hop to navigationStarted and the browser-only
            // fetch metadata, then require the same request ID on redirects.
            n.request = Some(string(&r["request"])?.into());
            n.url = url.into();
            n.next_hop += 1;
        }
        Ok(())
    }
    async fn tool(&mut self, request: ToolRequest) -> Result<Value> {
        self.seq += 1;
        let id = format!("call-{}", self.seq);
        self.call = Some(id.clone());
        self.denial = None;
        let begin = match &request {
            ToolRequest::Navigate { url } => self
                .check_url(url)
                .and_then(|_| self.gate.begin(id, request.action(), self.ms())),
            ToolRequest::Snapshot {} if self.origin.is_none() => Err(UrlDenied),
            ToolRequest::Click { element } | ToolRequest::Fill { element, .. } => element
                .check(&self.session, &self.context, self.epoch)
                .and_then(|_| match self.refs.get(&element.node_id) {
                    None => Err(StaleElement),
                    Some(true) if matches!(request, ToolRequest::Fill { .. }) => Err(SecretField),
                    _ => Err(ReadOnly),
                }),
            _ => self.gate.begin(id, request.action(), self.ms()),
        };
        let result = match begin {
            Err(e) => Err(e),
            Ok(()) => {
                let r = self.perform(request).await;
                self.gate.finish(true)?;
                self.navigation = None;
                if !matches!(r, Ok(_) | Err(StaleElement | BudgetExceeded)) {
                    self.fatal = true;
                }
                self.denial.map_or(r, Err)
            }
        };
        match &result {
            Ok(_) => self.record(Executed, None)?,
            Err(e) => self.record(Denied, Some(*e))?,
        }
        self.call = None;
        result
    }
    async fn perform(&mut self, request: ToolRequest) -> Result<Value> {
        match request {
            ToolRequest::Navigate { url } => {
                self.refs.clear();
                self.origin = None;
                self.navigation = Some(Navigation {
                    url: url.clone(),
                    started: None,
                    loaded: false,
                    request: None,
                    next_hop: 0,
                });
                self.rpc(
                    "browsingContext.navigate",
                    json!({"context":self.context,"url":url,"wait":"none"}),
                )
                .await?;
            }
            ToolRequest::Scroll { delta_x, delta_y } => {
                let scroll = json!({"type":"scroll","x":1,"y":1,"deltaX":delta_x,"deltaY":delta_y});
                self.rpc(
                    "input.performActions",
                    json!({
                        "context":self.context,
                        "actions":[{"type":"wheel","id":"wheel","actions":[scroll]}]
                    }),
                )
                .await?;
            }
            ToolRequest::Wait { timeout_ms } => {
                if timeout_ms > 15000 {
                    return Err(InvalidRequest);
                }
                let timer = tokio::time::sleep(Duration::from_millis(timeout_ms));
                tokio::pin!(timer);
                loop {
                    tokio::select! {
                    _=&mut timer=>break,
                    raw=self.channel.recv()=>self.idle(raw?).await?,
                    }
                }
            }
            ToolRequest::Snapshot {} => return self.snapshot().await,
            _ => return Err(ReadOnly),
        }
        Ok(json!({"ok":true}))
    }
    async fn snapshot(&mut self) -> Result<Value> {
        let epoch = self.epoch;
        let origin = self.origin.clone().ok_or(UrlDenied)?;
        self.refs.clear();
        let r = self
            .rpc(
                "script.evaluate",
                json!({
                    "target":{"context":self.context,"sandbox":"oags-read"},
                    "expression":SNAPSHOT,"awaitPromise":false
                }),
            )
            .await?;
        if epoch != self.epoch {
            return Err(StaleElement);
        }
        if r["type"] != "success" || r["result"]["type"] != "string" {
            return Err(InvalidRequest);
        }
        let raw = string(&r["result"]["value"])?;
        let mut nodes = Vec::new();
        let mut fields = HashMap::new();
        if raw != "null" && raw.len() <= self.limits.max_input_bytes {
            let list = wire::parse(raw).map_err(|_| InvalidRequest)?;
            for n in list
                .as_array()
                .ok_or(InvalidRequest)?
                .iter()
                .take(self.limits.max_nodes + 1)
            {
                let attr = |key: &str| n[key].as_str().unwrap_or("");
                let meta = FieldSecurityMeta {
                    name: attr("name"),
                    id: attr("id"),
                    input_type: attr("type"),
                    autocomplete: attr("autocomplete"),
                };
                self.next_node += 1;
                let element = ElementRef {
                    session_id: self.session.clone(),
                    frame_id: self.context.clone(),
                    doc_epoch: epoch,
                    node_id: self.next_node,
                };
                fields.insert(element.node_id, meta.check().is_err());
                nodes.push(json!({
                    "tag":string(&n["tag"])?,
                    "text":n["text"].as_str().ok_or(InvalidRequest)?,
                    "hidden":n["hidden"].as_bool().ok_or(InvalidRequest)?,
                    "ref_id":element
                }));
            }
        }
        let bytes = if raw == "null" || raw.len() > self.limits.max_input_bytes {
            Vec::new()
        } else {
            serde_json::to_vec(&nodes).map_err(|_| InvalidRequest)?
        };
        let snapshot = sanitize(&bytes, origin, epoch, &self.origins, self.limits)
            .map_err(|_| BudgetExceeded)?;
        for e in snapshot.nodes.iter().filter_map(|n| n.ref_id.as_ref()) {
            self.refs.insert(e.node_id, fields[&e.node_id]);
        }
        serde_json::to_value(snapshot).map_err(|_| InvalidRequest)
    }
}

fn check_headers(headers: &Value) -> Result<bool> {
    let mut site = None;
    for h in headers.as_array().ok_or(InvalidRequest)? {
        let name = string(&h["name"])?;
        let value = &h["value"];
        if name.trim() != name || name.contains(['\r', '\n']) || value["type"] != "string" {
            return Err(InvalidRequest);
        }
        let text = value["value"].as_str().ok_or(InvalidRequest)?;
        if text.contains(['\r', '\n']) {
            return Err(InvalidRequest);
        }
        match name.to_ascii_lowercase().as_str() {
            "x-http-method-override"
            | "x-method-override"
            | "upgrade"
            | "transfer-encoding"
            | "sec-websocket-key" => return Err(ReadOnly),
            "content-length" if text != "0" => return Err(ReadOnly),
            "sec-fetch-site" if site.replace(text).is_some() => return Err(InvalidRequest),
            _ => {}
        }
    }
    Ok(site == Some("none"))
}

const PRELOAD: &str = r#"() => {
 const disabled = {value: undefined, writable: false, configurable: false};
 for (const name of ['WebSocket', 'Worker', 'SharedWorker']) {
   Object.defineProperty(globalThis, name, disabled);
 }
 if (globalThis.ServiceWorkerContainer) {
   Object.defineProperty(ServiceWorkerContainer.prototype, 'register', disabled);
 }
 if (navigator.serviceWorker) {
   Object.defineProperty(navigator.serviceWorker, 'register', disabled);
 }
 Object.defineProperty(Navigator.prototype, 'sendBeacon', {value: () => false, writable: false, configurable: false});
}"#;

// Only a fixed isolated-world expression runs. Never collect field values,
// descendant text from hidden subtrees, or page-supplied element references.
const SNAPSHOT: &str = r#"(() => {
 const nodes = [];
 const walk = (el, depth) => {
   if (depth > 32 || nodes.length >= 4096) throw new RangeError();
   const tag = el.localName;
   const style = getComputedStyle(el);
   const hidden = el.hidden === true || el.getAttribute('aria-hidden')?.toLowerCase() === 'true'
     || style.display === 'none' || style.visibility !== 'visible' || style.opacity === '0';
   const skip = hidden || /^(script|style|noscript|template|iframe|frame|object|embed|portal|fencedframe)$/i.test(tag);
   let text = '';
   if (!skip && tag !== 'textarea' && tag !== 'input') {
     for (const child of el.childNodes) if (child.nodeType === 3) text += child.data;
   }
   const attr = key => el.getAttribute(key) || '';
   nodes.push({tag, hidden, text, name:attr('name'), id:attr('id'), type:attr('type'), autocomplete:attr('autocomplete')});
   if (!skip) for (const child of el.children) walk(child, depth + 1);
 };
 try { walk(document.documentElement, 1); } catch { return 'null'; }
 return JSON.stringify(nodes);
})()"#;
