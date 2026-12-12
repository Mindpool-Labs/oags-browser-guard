//! One owner serializes browser events, policy decisions and pipe writes.
//! The reader remains active between commands. No network debugging endpoint.
use crate::{BrowserTransport, Operator, Result, TransportCapabilities, TransportKind};
use oags_browser_core::{
    approval::SemanticHeaders,
    dom_sanitizer::{sanitize, Limits},
    method_gate::{BodyState, Decision, MethodGate, Request},
    receipt::ReceiptOutcome::{self, *},
    tools::{
        DenyReason::{self, *},
        ElementRef, FieldSecurityMeta, ToolAction, ToolRequest,
    },
    url_guard::{check_navigation, NormalizedOrigin},
    wire,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    io::{BufRead, BufReader, PipeReader, PipeWriter, Read, Write},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, oneshot};

const MAX_FRAME: u64 = 12 * 1024 * 1024;
const LOCK: &str = r#"(()=>{const deny=function(){throw new Error('Denied')};
Object.defineProperty(globalThis,'WebSocket',{value:deny,writable:false,configurable:false});
Object.defineProperty(Object.getPrototypeOf(navigator),'sendBeacon',{value:()=>false,writable:false,configurable:false});})()"#;
const AUTO: &str = "Target.setAutoAttach";
fn auto() -> Value {
    json!({"autoAttach":true,"waitForDebuggerOnStart":true,"flatten":true})
}
fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or(InvalidRequest)
}
pub fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

type Validator = Box<dyn Fn(&[&str]) -> bool + Send>;
pub struct LaunchConfig {
    pub validate: Validator,
    pub normalize_url: fn(&str) -> Option<String>,
    pub proxy_password: String,
    pub settle: Duration,
    pub probe_websocket: bool,
}

pub struct Session {
    pub gate: MethodGate,
    pub origins: Vec<NormalizedOrigin>,
    pub prefixes: Vec<String>,
    pub max_snapshot_bytes: u64,
    pub screenshots: Option<PathBuf>,
    pub started: Instant,
    pub operator: Box<dyn Operator>,
}
type Call = (Option<ToolRequest>, oneshot::Sender<Result<Value>>);
pub struct StartupChecks {
    pub runtime_flags_verified: bool,
    pub wss_constructor_blocked: Option<bool>,
}
pub struct CdpPipe {
    pub checks: StartupChecks,
    calls: mpsc::Sender<Call>,
}
impl CdpPipe {
    pub async fn start(
        reader: PipeReader,
        writer: PipeWriter,
        session: Session,
        config: LaunchConfig,
    ) -> Result<Self> {
        let (tx, rx) = mpsc::channel(8);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(reader);
            loop {
                let mut frame = Vec::new();
                if reader
                    .by_ref()
                    .take(MAX_FRAME)
                    .read_until(0, &mut frame)
                    .is_err()
                    || frame.pop() != Some(0)
                {
                    break;
                }
                let Ok(value) = serde_json::from_slice(&frame) else {
                    break;
                };
                if tx.blocking_send(value).is_err() {
                    break;
                }
            }
        });
        let (calls, mut requests) = mpsc::channel::<Call>(1);
        let (ready, wait) = oneshot::channel();
        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let mut driver = Driver {
                    writer,
                    rx,
                    session,
                    config,
                    targets: HashMap::new(),
                    parents: HashMap::new(),
                    loaded: false,
                    submitting: false,
                    validated: false,
                    page: String::new(),
                    frame: String::new(),
                    epoch: 0,
                    origin: None,
                    refs: HashSet::new(),
                    seq: 0,
                    call: None,
                    replies: HashMap::new(),
                    depth: 0,
                    denial: None,
                    fatal: false,
                    navigation: None,
                    renderer_navigation: false,
                    redirect: None,
                    frames: HashMap::new(),
                    workers: HashMap::new(),
                };
                let result = driver.init().await;
                let ok = result.is_ok();
                if ready.send(result).is_ok() && ok {
                    loop {
                        tokio::select!{biased;
                            event=driver.rx.recv()=>{
                                let Some(v)=event else{break};
                                if driver.event(v).await.is_err(){break}
                            }
                            request=requests.recv()=>{
                                let Some((request,reply))=request else{break};
                                let Some(request)=request else{
                                    let _=reply.send(driver.record(SessionTerminated,None).map(|_|Value::Null));
                                    return
                                };
                                let result=driver.tool(request).await;
                                let _=reply.send(result);
                            }
                        }
                        if driver.fatal { break }
                    }
                }
                let _=driver.record(SessionTerminated,None);
            })
        });
        let checks = wait.await.map_err(|_| InvalidRequest)??;
        Ok(Self { calls, checks })
    }
    pub fn terminated(&self) -> impl std::future::Future<Output = ()> + use<> {
        let calls = self.calls.clone();
        async move { calls.closed().await }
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
impl BrowserTransport for CdpPipe {
    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            kind: TransportKind::CdpPipe,
            supports_request_body_pause: true,
        }
    }
    async fn execute(&mut self, request: ToolRequest) -> Result<Value> {
        self.capabilities().check(request.action())?;
        self.send(Some(request)).await
    }
    async fn shutdown(&mut self) -> Result<()> {
        self.send(None).await.map(drop)
    }
}
struct Driver {
    writer: PipeWriter,
    rx: mpsc::Receiver<Value>,
    session: Session,
    config: LaunchConfig,
    targets: HashMap<String, String>,
    parents: HashMap<String, String>,
    loaded: bool,
    submitting: bool,
    validated: bool,
    page: String,
    frame: String,
    epoch: u64,
    origin: Option<NormalizedOrigin>,
    refs: HashSet<u64>,
    seq: u64,
    call: Option<String>,
    replies: HashMap<u64, Value>,
    depth: usize,
    denial: Option<DenyReason>,
    fatal: bool,
    navigation: Option<String>,
    renderer_navigation: bool,
    redirect: Option<String>,
    frames: HashMap<(String, String), NormalizedOrigin>,
    workers: HashMap<String, NormalizedOrigin>,
}
impl Driver {
    fn ms(&self) -> u64 {
        self.session.started.elapsed().as_millis() as u64
    }
    fn record(&mut self, outcome: ReceiptOutcome, reason: Option<DenyReason>) -> Result<()> {
        self.session
            .operator
            .record(self.call.as_deref(), outcome, reason, None, None)
            .inspect_err(|_| self.fatal = true)
    }
    async fn rpc(&mut self, s: &str, method: &str, params: Value) -> Result<Value> {
        if self.depth >= 32 || (self.fatal && method != "Fetch.failRequest") {
            return Err(InvalidRequest);
        }
        self.seq += 1;
        let id = self.seq;
        let mut cmd = json!({"id":id,"method":method,"params":params});
        if !s.is_empty() {
            cmd["sessionId"] = json!(s)
        }
        let mut frame = serde_json::to_vec(&cmd).map_err(|_| InvalidRequest)?;
        frame.push(0);
        self.writer.write_all(&frame).map_err(|_| {
            self.fatal = true;
            InvalidRequest
        })?;
        self.depth += 1;
        let result = tokio::time::timeout(Duration::from_secs(90), self.response(id)).await;
        self.depth -= 1;
        result.map_err(|_| {
            self.fatal = true;
            Expired
        })?
    }
    async fn response(&mut self, id: u64) -> Result<Value> {
        loop {
            let v = match self.replies.remove(&id) {
                Some(v) => v,
                None => self.rx.recv().await.ok_or(InvalidRequest)?,
            };
            if let Some(n) = v["id"].as_u64() {
                if n == id {
                    return v.get("result").cloned().ok_or(ActionDenied);
                }
                if n >= id || self.replies.len() >= 32 {
                    return Err(InvalidRequest);
                }
                self.replies.insert(n, v);
            } else {
                Box::pin(self.event(v))
                    .await
                    .inspect_err(|_| self.fatal = true)?
            }
        }
    }
    async fn init(&mut self) -> Result<StartupChecks> {
        let command = self
            .rpc("", "Browser.getBrowserCommandLine", json!({}))
            .await?;
        let args = command["arguments"]
            .as_array()
            .ok_or(ActionDenied)?
            .iter()
            .map(string)
            .collect::<Result<Vec<_>>>()?;
        self.validated = (self.config.validate)(&args);
        if !self.validated {
            return Err(ActionDenied);
        }

        self.rpc(
            "",
            "Browser.setDownloadBehavior",
            json!({"behavior":"deny"}),
        )
        .await?;
        self.rpc("", "Browser.grantPermissions", json!({"permissions":[]}))
            .await?;
        for name in ["geolocation", "notifications", "microphone", "camera"] {
            self.rpc(
                "",
                "Browser.setPermission",
                json!({"permission":{"name":name},"setting":"denied"}),
            )
            .await?;
        }
        self.rpc("", AUTO, auto()).await?;
        if self.page.is_empty() || self.fatal {
            return Err(ActionDenied);
        }
        let wss_constructor_blocked = if self.config.probe_websocket {
            Some(self.probe_websocket().await?)
        } else {
            None
        };
        Ok(StartupChecks {
            runtime_flags_verified: self.validated,
            wss_constructor_blocked,
        })
    }
    async fn probe_websocket(&mut self) -> Result<bool> {
        // Exercise the installed page-world guard. Never send a real external request.
        let result=self.rpc(&self.page.clone(),"Runtime.evaluate",json!({
            "expression":r#"(()=>{try{new WebSocket('wss://example.invalid/');return false}catch(e){return e.message==='Denied'}})()"#,
            "returnByValue":true
        })).await?;
        let blocked = result["result"]["value"].as_bool().ok_or(ActionDenied)?;
        if !blocked || self.fatal {
            return Err(ActionDenied);
        }
        Ok(blocked)
    }
    async fn arm(&mut self, s: &str, worker: bool) -> Result<()> {
        self.rpc(s, AUTO, auto()).await?;
        self.rpc(
            s,
            "Fetch.enable",
            json!({"handleAuthRequests":true,"patterns":[{"urlPattern":"*","requestStage":"Request"}]}),
        )
        .await?;
        self.rpc(s, "Network.enable", json!({"maxPostDataSize":8192}))
            .await?;
        self.rpc(
            s,
            "Network.setBlockedURLs",
            json!({"urls":["ws://*","wss://*"]}),
        )
        .await?;
        self.rpc(s, "Network.setBypassServiceWorker", json!({"bypass":true}))
            .await?;
        if !worker {
            self.rpc(s, "Page.enable", json!({})).await?;
            self.rpc(
                s,
                "Page.setInterceptFileChooserDialog",
                json!({"enabled":true}),
            )
            .await?;
            self.rpc(
                s,
                "Page.addScriptToEvaluateOnNewDocument",
                json!({"source":LOCK}),
            )
            .await?;
        }
        let r = self
            .rpc(s, "Runtime.evaluate", json!({"expression":LOCK}))
            .await?;
        if r.get("exceptionDetails").is_some() {
            return Err(ActionDenied);
        }
        self.rpc(s, "Runtime.runIfWaitingForDebugger", json!({}))
            .await?;
        Ok(())
    }
    async fn event(&mut self, v: Value) -> Result<()> {
        let s = v["sessionId"].as_str().unwrap_or("");
        let p = &v["params"];
        match string(&v["method"])? {
            "Target.attachedToTarget" => {
                if !self.validated {
                    return Err(ActionDenied);
                }
                let sid = string(&p["sessionId"])?;
                let t = &p["targetInfo"];
                self.targets
                    .insert(sid.into(), string(&t["targetId"])?.into());
                let kind = string(&t["type"])?;
                let main = kind == "page"
                    && self.page.is_empty()
                    && t.get("openerId").is_none()
                    && t["url"] == "about:blank";
                let worker = matches!(kind, "worker" | "shared_worker");
                if worker {
                    if let Ok(o) = check_navigation(
                        t["url"].as_str().unwrap_or(""),
                        &self.session.origins,
                        &["/".into()],
                    ) {
                        self.workers.insert(sid.into(), o);
                    }
                }
                if main {
                    self.page = sid.into()
                }
                if !(main || (worker || kind == "iframe") && p["waitingForDebugger"] == true)
                    || self.arm(sid, worker).await.is_err()
                {
                    self.record(Denied, Some(ActionDenied))?;
                    let closed = self
                        .rpc("", "Target.closeTarget", json!({"targetId":t["targetId"]}))
                        .await;
                    // An unarmed child can remain suspended, never resume it.
                    if main
                        || self.fatal
                        || (p["waitingForDebugger"] != true
                            && !closed.is_ok_and(|r| r["success"] == true))
                    {
                        return Err(ActionDenied);
                    }
                }
            }
            "Network.webSocketCreated" => {
                self.record(Denied, Some(ActionDenied))?;
                if s == self.page {
                    self.fatal = true;
                    return Err(ActionDenied);
                }
                let target = self.targets.get(s).ok_or(ActionDenied)?.clone();
                if self
                    .rpc("", "Target.closeTarget", json!({"targetId":target}))
                    .await?["success"]
                    != true
                {
                    return Err(ActionDenied);
                }
            }
            "Fetch.authRequired" => {
                let response = if p["authChallenge"]["source"] == "Proxy" {
                    json!({"response":"ProvideCredentials","username":"guard","password":self.config.proxy_password})
                } else {
                    json!({"response":"CancelAuth"})
                };
                self.rpc(
                    s,
                    "Fetch.continueWithAuth",
                    json!({"requestId":string(&p["requestId"])?,"authChallengeResponse":response}),
                )
                .await?;
            }
            "Page.frameAttached" => {
                self.parents.insert(
                    string(&p["frameId"])?.into(),
                    string(&p["parentFrameId"])?.into(),
                );
            }
            "Page.loadEventFired" if s == self.page => self.loaded = true,
            "Page.frameStoppedLoading" | "Page.frameClearedScheduledNavigation"
                if s == self.page && p["frameId"] == self.frame =>
            {
                self.renderer_navigation = false;
                if v["method"] == "Page.frameStoppedLoading" {
                    self.loaded = true
                }
            }
            "Page.javascriptDialogOpening" => {
                self.rpc(s, "Page.handleJavaScriptDialog", json!({"accept":false}))
                    .await?;
                self.record(Denied, Some(ActionDenied))?;
            }
            "Page.fileChooserOpened" => {
                self.record(Denied, Some(ActionDenied))?;
            }
            "Page.frameRequestedNavigation" | "Page.frameScheduledNavigation" if s == self.page => {
                // A renderer navigation can race a same-URL Page.navigate.
                if p["frameId"] == self.frame {
                    self.renderer_navigation = true;
                }
            }
            "Page.frameNavigated" => {
                let frame = string(&p["frame"]["id"])?;
                let url = string(&p["frame"]["url"])?;
                let origin = check_navigation(url, &self.session.origins, &["/".into()]).ok();
                let key = (s.to_owned(), frame.to_owned());
                self.frames.remove(&key);
                if s == self.page && p["frame"].get("parentId").is_none() {
                    self.epoch += 1;
                    self.renderer_navigation = false;
                    self.refs.clear();
                    self.frames.clear();
                    self.parents.clear();
                    self.frame = frame.into();
                    self.origin = origin.clone();
                    let error_page = url == "chrome-error://chromewebdata/"
                        && p["frame"]
                            .get("unreachableUrl")
                            .and_then(Value::as_str)
                            .is_some();
                    if url != "about:blank" && !error_page && origin.is_none() {
                        return Err(UrlDenied);
                    }
                }
                if let Some(parent) = p["frame"]["parentId"].as_str() {
                    self.parents.insert(frame.into(), parent.into());
                }
                if let Some(o) = origin {
                    self.frames.insert(key, o);
                }
            }
            "Page.frameDetached" => {
                self.parents.remove(string(&p["frameId"])?);
                self.frames
                    .remove(&(s.to_owned(), string(&p["frameId"])?.into()));
            }
            "Target.detachedFromTarget" => {
                let sid = string(&p["sessionId"])?;
                if sid == self.page {
                    return Err(ActionDenied);
                }
                self.targets.remove(sid);
                self.workers.remove(sid);
                self.frames.retain(|(target, _), _| target != sid);
            }
            "Fetch.requestPaused" => self.paused(s, p).await?,
            _ => {}
        }
        Ok(())
    }
    async fn paused(&mut self, s: &str, p: &Value) -> Result<()> {
        let id = string(&p["requestId"])?;
        let document = p["resourceType"] == "Document";
        let main =
            document && s == self.page && (self.frame.is_empty() || p["frameId"] == self.frame);
        let mut mutation = true;
        let mut intent = None;
        let mut reservation = None;
        let decision = (|| {
            if self.call.is_none() {
                return Err(BackgroundRequestDenied);
            }
            let request = &p["request"];
            let headers = headers(&request["headers"])?;
            let bytes = body(request)?;
            let url = string(&request["url"])?;
            string(&p["resourceType"])?;
            let frame = string(&p["frameId"])?;
            // A fresh about:blank target has no page script. Once a page
            // has committed, require browser-originated fetch metadata.
            let browser_initiated = self.frame.is_empty()
                || request["headers"].as_object().is_some_and(|h| {
                    h.iter()
                        .any(|(k, v)| k.eq_ignore_ascii_case("sec-fetch-site") && v == "none")
                });
            let expected = main
                && request["method"] == "GET"
                && !self.renderer_navigation
                && ((browser_initiated && self.navigation.as_deref() == Some(url))
                    || self
                        .redirect
                        .as_ref()
                        .is_some_and(|id| p["redirectedRequestId"] == *id));
            // A child document GET can be a form submission. Fetch does not
            // identify that case reliably, so require approval for it too.
            let form = p["form_submit"] == true
                || p["isFormSubmission"] == true
                || (document && !expected);
            mutation = self.submitting
                || form
                || !matches!(request["method"].as_str(), Some("GET" | "HEAD" | "OPTIONS"))
                || !bytes.is_empty()
                || headers.x_http_method_override.is_some()
                || headers.x_method_override.is_some();
            if main && !expected && (self.navigation.is_some() || self.denial.is_some()) {
                return Err(ActionDenied);
            }
            if expected {
                self.navigation = None;
                self.redirect = Some(id.into());
                let target = check_navigation(url, &self.session.origins, &self.session.prefixes)
                    .map_err(|_| UrlDenied)?;
                // An error page can commit after Page.navigate was sent. As on
                // the first navigation, use the checked target for a read only.
                if !mutation && self.origin.is_none() {
                    self.origin = Some(target);
                }
            }
            let origin = if expected {
                self.origin.as_ref()
            } else if document && !main {
                let parent = self.parents.get(frame).ok_or(UrlDenied)?;
                self.frames
                    .iter()
                    .find(|((_, id), _)| id == parent)
                    .map(|(_, o)| o)
            } else {
                self.frames
                    .get(&(s.to_owned(), frame.to_owned()))
                    .or_else(|| self.workers.get(s))
            }
            .ok_or(UrlDenied)?;
            let r = Request {
                method: string(&request["method"])?,
                url,
                headers: &headers,
                body: BodyState::Bytes(&bytes),
                initiating_origin: origin,
                is_form_submit: form,
                is_subresource: !document,
            };
            let Decision::Pause(a) = self.session.gate.inspect(&r, self.ms())? else {
                return Ok(());
            };
            let op = &mut self.session.operator;
            op.record(
                self.call.as_deref(),
                ApprovalRequired,
                None,
                Some(a.action_digest.clone()),
                None,
            )
            .inspect_err(|_| self.fatal = true)?;
            let response = op.approve(&a)?;
            let approved = self.session.gate.approve(&response, unix(), self.ms())?;
            if approved.signed().pause_handle != a.pause_handle {
                return Err(InvalidApproval);
            }
            let signed = approved.signed().clone();
            let ticket = self.session.gate.release(approved, &r, self.ms())?;
            self.session
                .operator
                .record(
                    self.call.as_deref(),
                    Intent,
                    None,
                    Some(a.action_digest.clone()),
                    Some(signed),
                )
                .inspect_err(|_| self.fatal = true)?;
            intent = Some(a.action_digest);
            if let Err(e) = self.session.operator.checkpoint() {
                reservation = Some(ticket.cancel());
                return Err(e);
            }
            match ticket.dispatch(self.ms()) {
                Ok(token) => {
                    token.commit();
                    Ok(())
                }
                Err((e, token)) => {
                    reservation = Some(token);
                    Err(e)
                }
            }
        })();
        if let Err(e) = decision {
            if main {
                self.renderer_navigation = false;
                self.navigation = None;
                self.redirect = None;
            }
            if self.call.is_some() && (main || mutation) {
                self.denial = Some(e);
            }
            self.rpc(
                s,
                "Fetch.failRequest",
                json!({"requestId":id,"errorReason":"BlockedByClient"}),
            )
            .await?;
            if let Some(token) = reservation {
                self.session.gate.abort_mutation(token)?
            }

            if intent.is_some() {
                self.session.operator.record(
                    self.call.as_deref(),
                    Aborted,
                    Some(e),
                    intent,
                    None,
                )?;
            } else {
                self.record(Denied, Some(e))?;
                if self.call.is_some() && matches!(e, Expired | InvalidApproval) {
                    self.record(Aborted, Some(e))?
                }
            }
        } else {
            self.rpc(s, "Fetch.continueRequest", json!({"requestId":id}))
                .await?;
            if intent.is_some() {
                self.session
                    .operator
                    .record(self.call.as_deref(), Executed, None, intent, None)?
            }
        }
        Ok(())
    }
    async fn tool(&mut self, request: ToolRequest) -> Result<Value> {
        self.seq += 1;
        let id = format!("call-{}", self.seq);
        self.denial = None;
        let action = request.action();
        self.submitting = action == ToolAction::Submit;
        self.loaded = false;
        let begin = if let ToolRequest::Fill { element, .. } = &request {
            self.field(element, &id).await
        } else {
            self.session.gate.begin(id.clone(), action, self.ms())
        };
        self.call = Some(id);
        let result = match begin {
            Err(e) => Err(e),
            Ok(()) => {
                let mut result = self.perform(request).await;
                if result.is_ok()
                    && matches!(
                        action,
                        ToolAction::Navigate | ToolAction::Click | ToolAction::Submit
                    )
                {
                    let deadline = tokio::time::Instant::now()
                        + self.config.settle.min(Duration::from_secs(5));
                    while !self.loaded && !self.fatal {
                        tokio::select! { biased;
                            _=tokio::time::sleep_until(deadline)=>break,
                            event=self.rx.recv()=> {
                                let event=match event {Some(v)=>self.event(v).await,None=>Err(InvalidRequest)};
                                if let Err(e)=event {self.fatal=true;result=Err(e);break}
                            }
                        }
                    }
                }
                self.navigation = None;
                self.redirect = None;
                self.session.gate.finish(true)?;
                self.denial.map_or(result, Err)
            }
        };
        if !self.fatal {
            match &result {
                Ok(_) => self.record(Executed, None)?,
                Err(e) => self.record(Denied, Some(*e))?,
            }
        }
        self.call = None;
        result
    }
    fn valid(&self, e: &ElementRef) -> Result<()> {
        e.check(&self.page, &self.frame, self.epoch)?;
        if !self.refs.contains(&e.node_id) {
            return Err(StaleElement);
        }
        Ok(())
    }
    async fn field(&mut self, e: &ElementRef, id: &str) -> Result<()> {
        self.valid(e)?;
        let node = self
            .rpc(
                &self.page.clone(),
                "DOM.describeNode",
                json!({"backendNodeId":e.node_id}),
            )
            .await?;
        self.valid(e)?;
        let node = &node["node"];
        if !matches!(node["nodeName"].as_str(), Some("INPUT" | "TEXTAREA")) {
            return Err(SecretField);
        }
        let attrs = node["attributes"].as_array().ok_or(SecretField)?;
        if attrs.len() % 2 != 0 {
            return Err(SecretField);
        }
        let attr = |key: &str| {
            attrs
                .as_chunks::<2>()
                .0
                .iter()
                .find(|x| x[0] == key)
                .and_then(|x| x[1].as_str())
                .unwrap_or("")
        };
        let meta = FieldSecurityMeta {
            name: attr("name"),
            id: attr("id"),
            input_type: attr("type"),
            autocomplete: attr("autocomplete"),
        };
        if !matches!(
            meta.input_type,
            "" | "text" | "search" | "email" | "tel" | "url"
        ) {
            return Err(SecretField);
        }
        self.session.gate.begin_fill(id.into(), &meta, self.ms())
    }
    async fn perform(&mut self, request: ToolRequest) -> Result<Value> {
        let s = self.page.clone();
        match request {
            ToolRequest::Navigate { url } => {
                let origin = check_navigation(&url, &self.session.origins, &self.session.prefixes)
                    .map_err(|_| UrlDenied)?;
                if self.origin.is_none() {
                    self.origin = Some(origin)
                }
                self.refs.clear();
                self.navigation = Some((self.config.normalize_url)(&url).ok_or(UrlDenied)?);
                let r = self.rpc(&s, "Page.navigate", json!({"url":url})).await?;
                if r.get("errorText").is_some() {
                    return Err(ActionDenied);
                }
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
                        v=self.rx.recv()=>self.event(v.ok_or(InvalidRequest)?).await.inspect_err(|_|self.fatal=true)?
                    }
                }
            }
            ToolRequest::Scroll { delta_x, delta_y } => {
                self.rpc(
                    &s,
                    "Input.dispatchMouseEvent",
                    json!({"type":"mouseWheel","x":1,"y":1,"deltaX":delta_x,"deltaY":delta_y}),
                )
                .await?;
            }
            ToolRequest::Screenshot {} => {
                let dir = self.session.screenshots.clone().ok_or(ActionDenied)?;
                let result = self
                    .rpc(
                        &s,
                        "Page.captureScreenshot",
                        json!({"format":"png","captureBeyondViewport":false}),
                    )
                    .await?;
                return screenshot(&dir, string(&result["data"])?);
            }
            ToolRequest::Snapshot {} => {
                let epoch = self.epoch;
                let tree = self
                    .rpc(&s, "Accessibility.getFullAXTree", json!({}))
                    .await?;
                if self.epoch != epoch || self.frame.is_empty() {
                    return Err(StaleElement);
                }
                let mut nodes = Vec::new();
                for n in tree["nodes"].as_array().ok_or(InvalidRequest)? {
                    let element = n["backendDOMNodeId"].as_u64().map(|node_id| ElementRef {
                        session_id: s.clone(),
                        frame_id: self.frame.clone(),
                        doc_epoch: epoch,
                        node_id,
                    });
                    nodes.push(json!({"tag":n["role"]["value"].as_str().unwrap_or(""),"text":n["name"]["value"].as_str().unwrap_or(""),"hidden":n["ignored"]==true,"ref_id":element}));
                }
                let snapshot = sanitize(
                    &serde_json::to_vec(&nodes).map_err(|_| InvalidRequest)?,
                    self.origin.clone().ok_or(UrlDenied)?,
                    epoch,
                    &self.session.origins,
                    Limits::default().with_snapshot_limit(self.session.max_snapshot_bytes),
                )
                .map_err(|_| BudgetExceeded)?;
                self.refs = snapshot
                    .nodes
                    .iter()
                    .filter_map(|n| n.ref_id.as_ref().map(|e| e.node_id))
                    .collect();
                return serde_json::to_value(snapshot).map_err(|_| InvalidRequest);
            }
            ToolRequest::Click { ref element }
            | ToolRequest::Submit { ref element }
            | ToolRequest::Fill { ref element, .. } => {
                self.valid(element)?;
                let world = self
                    .rpc(
                        &s,
                        "Page.createIsolatedWorld",
                        json!({"frameId":self.frame}),
                    )
                    .await?;
                self.valid(element)?;
                let context = world["executionContextId"].as_u64().ok_or(StaleElement)?;
                let obj = self
                    .rpc(
                        &s,
                        "DOM.resolveNode",
                        json!({"backendNodeId":element.node_id,"executionContextId":context}),
                    )
                    .await?;
                self.valid(element)?;
                let (function, args) = match request {
                    ToolRequest::Click { .. } => ("function(){this.click()}", json!([])),
                    ToolRequest::Submit { .. } => {
                        ("function(){(this.form||this).requestSubmit()}", json!([]))
                    }
                    ToolRequest::Fill { ref value, .. } => {
                        (FILL, json!([{"value":value.expose()}]))
                    }
                    _ => unreachable!(),
                };
                let r=self.rpc(&s,"Runtime.callFunctionOn",json!({"objectId":string(&obj["object"]["objectId"])?,"functionDeclaration":function,"arguments":args,"returnByValue":true})).await?;
                if r.get("exceptionDetails").is_some() {
                    return Err(ActionDenied);
                }
                if matches!(request, ToolRequest::Fill { .. }) && r["result"]["value"] != true {
                    return Err(SecretField);
                }
            }
        }
        Ok(json!({"ok":true}))
    }
}
// Repeat the field check in the same task as the write.
const FILL: &str = r#"function(value){
if (!this.isConnected || !/^(text|textarea|search|email|tel|url)$/.test(this.type)
 || /password|passwd|pwd|secret|token|otp|cvv|cvc|ssn/i.test(this.name+' '+this.id)
 || /cc-|password|one-time-code|username|webauthn|transaction-/i.test(this.autocomplete)) return false;
const proto=this instanceof HTMLInputElement ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
Object.getOwnPropertyDescriptor(proto,'value').set.call(this,value); this.dispatchEvent(new Event('input',{bubbles:true})); return true;
}"#;

fn headers(input: &Value) -> Result<SemanticHeaders> {
    let mut result = SemanticHeaders::default();
    let mut seen = HashSet::new();
    for (k, v) in input.as_object().ok_or(InvalidRequest)? {
        let name = k.to_ascii_lowercase();
        let v = string(v)?;
        if !seen.insert(name.clone()) || v.contains(['\n', '\r']) {
            return Err(InvalidRequest);
        }
        match name.as_str() {
            "content-type" => result.content_type = Some(v.into()),
            "x-http-method-override" => result.x_http_method_override = Some(v.into()),
            "x-method-override" => result.x_method_override = Some(v.into()),
            "authorization" => result.has_authorization_header = true,
            _ => {}
        }
    }
    Ok(result)
}
fn body(r: &Value) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    if let Some(entries) = r.get("postDataEntries") {
        for item in entries.as_array().ok_or(UninspectableRequestBody)? {
            bytes.extend(
                wire::decode(item["bytes"].as_str().ok_or(UninspectableRequestBody)?)
                    .map_err(|_| UninspectableRequestBody)?,
            )
        }
        if r["postData"]
            .as_str()
            .is_some_and(|x| x.as_bytes() != bytes)
        {
            return Err(InvalidApproval);
        }
    } else if let Some(text) = r["postData"].as_str() {
        bytes.extend(text.as_bytes())
    }
    if bytes.is_empty() && r["hasPostData"] == true {
        return Err(UninspectableRequestBody);
    }
    Ok(bytes)
}
fn screenshot(dir: &std::path::Path, data: &str) -> Result<Value> {
    use nix::{
        fcntl::{openat, OFlag},
        sys::stat::Mode,
    };
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|_| ActionDenied)?;
    let meta = directory.metadata().map_err(|_| ActionDenied)?;
    if !meta.is_dir()
        || meta.mode() & 0o777 != 0o700
        || meta.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(ActionDenied);
    }
    let bytes = wire::decode(data).map_err(|_| InvalidRequest)?;
    if bytes.len() > 8 * 1024 * 1024 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(BudgetExceeded);
    }
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = format!(
        "viewport-{}-{}-{}.png",
        std::process::id(),
        unix(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let fd = openat(
        &directory,
        name.as_str(),
        OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )
    .map_err(|_| ActionDenied)?;
    if std::fs::File::from(fd).write_all(&bytes).is_err() {
        let _ = nix::unistd::unlinkat(
            &directory,
            name.as_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        );
        return Err(ActionDenied);
    }
    Ok(json!({"file":name}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    #[test]
    fn exclusive_private_png() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shots");
        std::fs::create_dir(&path).unwrap();
        let data = wire::encode(b"\x89PNG\r\n\x1a\nfixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(screenshot(&path, &data), Err(ActionDenied));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        assert_eq!(screenshot(&link, &data), Err(ActionDenied));
        let a = screenshot(&path, &data).unwrap();
        let b = screenshot(&path, &data).unwrap();
        assert_ne!(a, b);
        let file = path.join(a["file"].as_str().unwrap());
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(wire::encode(&std::fs::read(file).unwrap()), data);
        assert_eq!(
            screenshot(&path, &wire::encode(&vec![0; 8 * 1024 * 1024 + 1])),
            Err(BudgetExceeded)
        );
    }
}
