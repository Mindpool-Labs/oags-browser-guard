#![forbid(unsafe_code)]
use ed25519_dalek::SigningKey;
use oags_browser_core::{
    approval::{ApprovalRequired, BrowserApprovalV1},
    domain_tags::GENESIS_V1,
    grant::ReadOnlyPolicy,
    receipt::*,
    tools::{
        DenyReason::{self, *},
        ElementRef, ToolRequest,
    },
    url_guard::NormalizedOrigin,
    wire::*,
};
use oags_browser_transport::{
    webdriver_bidi::*, BrowserTransport, Operator, Result, TransportKind,
};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

const URL: &str = "https://example.org/docs/start";
struct Audit(Arc<Mutex<LedgerChain>>);
impl Operator for Audit {
    fn approve(&mut self, _: &ApprovalRequired) -> Result<String> {
        panic!("unexpected approval")
    }
    fn checkpoint(&mut self) -> Result<()> {
        panic!("unexpected checkpoint")
    }
    fn record(
        &mut self,
        call: Option<&str>,
        outcome: ReceiptOutcome,
        reason_code: Option<DenyReason>,
        action_digest: Option<DigestSha256>,
        approval: Option<BrowserApprovalV1>,
    ) -> Result<()> {
        assert!(approval.is_none() && action_digest.is_none());
        self.0
            .lock()
            .unwrap()
            .append(ReceiptRecordV1 {
                schema: String::new(),
                ledger_id: String::new(),
                seq: 0,
                prev_receipt_sha256: None,
                tool_call_id: call.map(String::from),
                origin: None,
                action_digest,
                tool_call_digest: None,
                outcome,
                reason_code,
                approval,
                signature_b64: String::new(),
            })
            .unwrap();
        Ok(())
    }
}
struct Frames {
    tx: mpsc::Sender<Value>,
    rx: mpsc::Receiver<String>,
}
impl BidiChannel for Frames {
    async fn send(&mut self, frame: String) -> Result<()> {
        self.tx
            .send(parse(&frame).unwrap())
            .await
            .map_err(|_| InvalidRequest)
    }
    async fn recv(&mut self) -> Result<String> {
        self.rx.recv().await.ok_or(InvalidRequest)
    }
}
struct Peer {
    tx: mpsc::Sender<String>,
    rx: mpsc::Receiver<Value>,
    ledger: Arc<Mutex<LedgerChain>>,
}
impl Peer {
    async fn command(&mut self, method: &str) -> Value {
        let c = tokio::time::timeout(Duration::from_secs(2), self.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(c["method"], method, "{c}");
        c
    }
    async fn reply(&self, c: &Value, result: Value) {
        self.tx
            .send(json!({"type":"success","id":c["id"],"result":result}).to_string())
            .await
            .unwrap()
    }
    async fn event(&self, method: &str, params: Value) {
        self.tx
            .send(json!({"type":"event","method":method,"params":params}).to_string())
            .await
            .unwrap()
    }
    async fn decision(&mut self, id: &str, method: &str) {
        let c = self.command(method).await;
        assert_eq!(c["params"], json!({"request":id}));
        self.reply(&c, json!({})).await;
    }
    async fn document(&mut self) {
        let c = self.command("browsingContext.navigate").await;
        assert_eq!(
            c["params"],
            json!({"context":"main","url":URL,"wait":"none"})
        );
        self.event("browsingContext.navigationStarted", nav()).await;
        self.reply(&c, json!({"navigation":"nav","url":URL})).await;
        self.event("network.beforeRequestSent", request()).await;
        self.decision("r", "network.continueRequest").await;
    }
    async fn commit(&self) {
        self.event("browsingContext.domContentLoaded", nav()).await
    }
    fn receipts(&self) -> Value {
        let chain = self.ledger.lock().unwrap();
        let input = std::str::from_utf8(chain.bytes()).unwrap();
        let report = verify_ledger(input, &Default::default(), &Default::default()).unwrap();
        assert_eq!(report.trust_mode, LedgerTrustMode::UnanchoredReadOnly);
        parse(input).unwrap()
    }
}
fn nav() -> Value {
    json!({"context":"main","navigation":"nav","url":URL})
}
fn request() -> Value {
    json!({"context":"main","navigation":"nav","isBlocked":true,"intercepts":["i"],"redirectCount":0,
 "request":{"request":"r","destination":"document","method":"GET","url":URL,"bodySize":0,"headers":[{"name":"Sec-Fetch-Site","value":{"type":"string","value":"none"}}],"timings":{"requestStart":1.25}}})
}
fn setup(
    timeout: Duration,
    limit: u64,
) -> (
    impl std::future::Future<Output = Result<WebDriverBidiReadOnly>>,
    Peer,
) {
    let policy = ReadOnlyPolicy {
        allowed_origins: vec![NormalizedOrigin::parse("https://example.org").unwrap()],
        allowed_read_path_prefixes: vec!["/docs".into()],
    };
    let key = SigningKey::from_bytes(&[3; 32]);
    let public = key.verifying_key();
    let genesis = GenesisRecordV1 {
        schema: GENESIS_V1.into(),
        ledger_id: "test".into(),
        seq: 0,
        prev_receipt_sha256: None,
        audience_sha256: audience_sha256(public.as_bytes()),
        session_pubkey_b64: encode(public.as_bytes()),
        session_nonce: "01".repeat(16),
        grant: None,
        grant_sha256: None,
        readonly_policy_sha256: Some(policy.readonly_policy_sha256().unwrap()),
        attestation_ref: None,
        signature_b64: String::new(),
    };
    let ledger = Arc::new(Mutex::new(
        LedgerChain::new(genesis, key, &Default::default()).unwrap(),
    ));
    let (commands, rx) = mpsc::channel(8);
    let (tx, events) = mpsc::channel(8);
    (
        WebDriverBidiReadOnly::start(
            Frames {
                tx: commands,
                rx: events,
            },
            BidiConfig {
                context: "main".into(),
                session_id: "session".into(),
                policy,
                max_snapshot_bytes: limit,
                timeout,
                operator: Box::new(Audit(ledger.clone())),
            },
        ),
        Peer { tx, rx, ledger },
    )
}
async fn startup(limit: u64, probe: bool) -> (Result<WebDriverBidiReadOnly>, Peer) {
    let (future, mut p) = setup(Duration::from_secs(3), limit);
    let (browser, ()) = tokio::join!(future, async {
        let c = p.command("session.subscribe").await;
        for name in [
            "network.beforeRequestSent",
            "browsingContext.navigationStarted",
            "browsingContext.domContentLoaded",
            "browsingContext.fragmentNavigated",
            "browsingContext.contextCreated",
            "script.realmCreated",
        ] {
            assert!(c["params"]["events"]
                .as_array()
                .unwrap()
                .contains(&json!(name)))
        }
        p.event(
            "browsingContext.contextCreated",
            json!({"context":"main","url":"about:blank","parent":null,"originalOpener":null}),
        )
        .await;
        p.reply(&c, json!({"subscription":"s"})).await;
        let c = p.command("network.addIntercept").await;
        assert_eq!(c["params"], json!({"phases":["beforeRequestSent"]}));
        p.reply(&c, json!({"intercept":"i"})).await;
        let c = p.command("script.addPreloadScript").await;
        let preload = c["params"]["functionDeclaration"].as_str().unwrap();
        for name in [
            "WebSocket",
            "Worker",
            "SharedWorker",
            "ServiceWorkerContainer.prototype",
            "register",
            "writable: false",
            "configurable: false",
        ] {
            assert!(preload.contains(name));
        }
        p.event(
            "script.realmCreated",
            json!({"type":"window","context":"main","realm":"page"}),
        )
        .await;
        p.reply(&c, json!({"script":"guard"})).await;
        let c = p.command("script.evaluate").await;
        assert_eq!(c["params"]["target"], json!({"context":"main"}));
        let expression = c["params"]["expression"].as_str().unwrap();
        for name in ["WebSocket", "Worker"] {
            assert!(expression.contains(&format!(r#"typeof globalThis.{name} === "undefined""#)));
        }
        p.reply(
            &c,
            json!({"type":"success","result":{"type":"boolean","value":probe}}),
        )
        .await;
    });
    (browser, p)
}
async fn start(limit: u64) -> (WebDriverBidiReadOnly, Peer) {
    let (browser, p) = startup(limit, true).await;
    (browser.unwrap(), p)
}
async fn navigate(b: &mut WebDriverBidiReadOnly, p: &mut Peer) {
    let (r, ()) = tokio::join!(b.navigate(URL.into()), async {
        p.document().await;
        p.commit().await
    });
    r.unwrap();
}
async fn snapshot(b: &mut WebDriverBidiReadOnly, p: &mut Peer, nodes: Value) -> Value {
    let (r, ()) = tokio::join!(b.snapshot(), async {
        let c = p.command("script.evaluate").await;
        assert!(c["params"]["target"]["sandbox"].is_string());
        p.reply(
            &c,
            json!({"type":"success","result":{"type":"string","value":nodes.to_string()}}),
        )
        .await;
    });
    r.unwrap()
}
#[tokio::test]
async fn signed_reads_and_scoped_refs() {
    let (mut b, mut p) = start(65536).await;
    assert_eq!(b.capabilities().kind, TransportKind::WebDriverBiDiReadOnly);
    assert!(!b.capabilities().supports_request_body_pause);
    navigate(&mut b, &mut p).await;
    let s=snapshot(&mut b,&mut p,json!([{"tag":"input","text":"Login","hidden":false,"type":"password"},{"tag":"script","text":"bad","hidden":false},{"tag":"p","text":"hidden","hidden":true}])).await;
    assert_eq!(s["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(s["untrusted_page_data"], true);
    let e: ElementRef = serde_json::from_value(s["nodes"][0]["ref_id"].clone()).unwrap();
    assert_eq!(b.submit(e.clone()).await, Err(ReadOnly));
    assert_eq!(b.click(e.clone()).await, Err(ReadOnly));
    let fill = ToolRequest::parse(
        &json!({"action":"browser.fill","element":e,"value":"private"}).to_string(),
    )
    .unwrap();
    assert_eq!(b.execute(fill).await, Err(SecretField));
    assert_eq!(b.screenshot().await, Err(ReadOnly));
    let mut forged = e.clone();
    forged.node_id += 1;
    assert_eq!(b.click(forged).await, Err(StaleElement));
    navigate(&mut b, &mut p).await;
    assert_eq!(b.click(e).await, Err(StaleElement));
    b.shutdown().await.unwrap();
    assert!(p.rx.try_recv().is_err());
    let records = p.receipts();
    assert_eq!(records[1]["outcome"], "executed");
    assert_eq!(records[2]["outcome"], "executed");
    assert_eq!(
        records.as_array().unwrap().last().unwrap()["outcome"],
        "session_terminated"
    );
}
#[tokio::test]
async fn page_writes_never_prompt() {
    let (mut b, mut p) = start(65536).await;
    let (r, ()) = tokio::join!(b.navigate(URL.into()), async {
        p.document().await;
        let mut base = request();
        base["navigation"] = Value::Null;
        base["request"]["destination"] = json!("");
        base["request"]["headers"] = json!([]);
        let mut cases = vec![];
        for method in [
            "POST", "PUT", "PATCH", "DELETE", "TRACE", "GET", "HEAD", "OPTIONS",
        ] {
            let mut v = base.clone();
            v["request"]["method"] = json!(method);
            if matches!(method, "GET" | "HEAD" | "OPTIONS") {
                v["request"]["bodySize"] = json!(1)
            }
            cases.push(v);
        }
        for name in [
            "X-HTTP-Method-Override",
            "X-Method-Override",
            "Upgrade",
            "Transfer-Encoding",
            "Content-Length",
        ] {
            let mut v = base.clone();
            v["request"]["headers"] = json!([{"name":name,"value":{"type":"string","value":"1"}}]);
            cases.push(v);
        }
        for url in [
            "ws://example.org",
            "wss://example.org",
            "file:///tmp",
            "javascript:alert(1)",
            "data:,bad",
            "chrome://settings",
            "about:config",
            "https://other.example/",
        ] {
            let mut v = base.clone();
            v["request"]["url"] = json!(url);
            cases.push(v);
        }
        base["request"]["bodySize"] = Value::Null;
        cases.push(base);
        for (i, mut v) in cases.into_iter().enumerate() {
            let id = format!("x{i}");
            v["request"]["request"] = json!(id);
            p.event("network.beforeRequestSent", v).await;
            p.decision(&id, "network.failRequest").await;
        }
        p.commit().await;
    });
    assert_eq!(r, Err(ReadOnly));
    b.shutdown().await.unwrap();
    let records = p.receipts();
    assert!(records
        .as_array()
        .unwrap()
        .iter()
        .skip(1)
        .all(|v| v["outcome"] == "denied" || v["outcome"] == "session_terminated"));
}
#[tokio::test]
async fn forbidden_navigation_and_redirect() {
    let (mut b, mut p) = start(65536).await;
    for url in [
        "file:///tmp",
        "javascript:alert(1)",
        "data:,bad",
        "chrome://settings",
        "about:config",
        "https://other.example/",
        "https://example.org/docs2",
        "wss://example.org",
    ] {
        assert_eq!(b.navigate(url.into()).await, Err(UrlDenied));
    }
    let (r, ()) = tokio::join!(b.navigate(URL.into()), async {
        p.document().await;
        let mut redirect = request();
        redirect["redirectCount"] = json!(1);
        redirect["request"]["url"] = json!("https://other.example/docs");
        p.event("network.beforeRequestSent", redirect).await;
        p.decision("r", "network.failRequest").await;
    });
    assert_eq!(r, Err(UrlDenied));
}
#[tokio::test]
async fn idle_popup_and_background_read() {
    let (mut b, mut p) = start(65536).await;
    p.event(
        "browsingContext.contextCreated",
        json!({"context":"popup","parent":null,"originalOpener":"main"}),
    )
    .await;
    let c = p.command("browsingContext.close").await;
    assert_eq!(c["params"]["context"], "popup");
    p.reply(&c, json!({})).await;
    p.event("network.beforeRequestSent", request()).await;
    p.decision("r", "network.failRequest").await;
    b.shutdown().await.unwrap();
    assert_eq!(p.receipts()[2]["reason_code"], "BACKGROUND_REQUEST_DENIED");
}
#[tokio::test]
async fn snapshot_limits() {
    for limit in [512, 100000] {
        let (mut b, mut p) = start(limit).await;
        navigate(&mut b, &mut p).await;
        let s = snapshot(
            &mut b,
            &mut p,
            json!(vec![
                json!({"tag":"p","hidden":false,"text":"x".repeat(4000)});
                20
            ]),
        )
        .await;
        assert!(s.to_string().len() <= limit.min(65536) as usize);
        assert_eq!(s["incomplete"], true);
        assert_eq!(s["nodes"], json!([]));
    }
}
#[tokio::test]
async fn broken_channels_stop() {
    for frame in [
        "{",
        "{} ",
        r#"{"id":1,"id":1,"type":"success","result":{}}"#,
        r#"{"type":"success","id":99,"result":{}}"#,
    ] {
        let (mut b, p) = start(65536).await;
        p.tx.send(frame.into()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), b.terminated())
            .await
            .unwrap();
        assert_eq!(b.snapshot().await, Err(InvalidRequest));
    }
    let (b, p) = start(65536).await;
    drop(p);
    tokio::time::timeout(Duration::from_secs(1), b.terminated())
        .await
        .unwrap();
    let (future, _peer) = setup(Duration::from_millis(20), 65536);
    assert!(matches!(future.await, Err(Expired)));
}

#[tokio::test]
async fn paused_before_reply_and_interleaved_reads() {
    let (mut b, mut p) = start(65536).await;
    let (r, ()) = tokio::join!(b.navigate(URL.into()), async {
        let c = p.command("browsingContext.navigate").await;
        p.event("browsingContext.navigationStarted", nav()).await;
        p.event("network.beforeRequestSent", request()).await;
        p.reply(&c, json!({"navigation":"nav","url":URL})).await;
        p.decision("r", "network.continueRequest").await;
        let mut replies = Vec::new();
        for method in ["GET", "HEAD", "OPTIONS"] {
            let mut v = request();
            v["navigation"] = Value::Null;
            v["request"] = json!({"method":method,"request":method,"url":"https://example.org/image","bodySize":0,"headers":[],"destination":"image"});
            p.event("network.beforeRequestSent", v).await;
            let c = p.command("network.continueRequest").await;
            assert_eq!(c["params"]["request"], method);
            replies.push(c);
        }
        p.commit().await;
        for cmd in replies.iter().rev() {
            p.reply(cmd, json!({})).await
        }
    });
    r.unwrap();
    b.shutdown().await.unwrap();
}

#[tokio::test]
async fn fragment_during_snapshot_invalidates_result() {
    let (mut b, mut p) = start(65536).await;
    navigate(&mut b, &mut p).await;
    let (result, ()) = tokio::join!(b.snapshot(), async {
        let c = p.command("script.evaluate").await;
        p.event(
            "browsingContext.fragmentNavigated",
            json!({"context":"main","url":format!("{URL}#part"),"navigation":"fragment"}),
        )
        .await;
        p.reply(
            &c,
            json!({"type":"success","result":{"type":"string","value":"[]"}}),
        )
        .await;
    });
    assert_eq!(result, Err(StaleElement));
    b.shutdown().await.unwrap();
}

#[tokio::test]
async fn renderer_form_and_unrelated_redirect_cannot_claim_navigation() {
    for (field, value) in [
        ("navigation", json!("other")),
        ("redirectCount", json!(1)),
        ("isFormSubmission", json!(true)),
    ] {
        let (mut b, mut p) = start(65536).await;
        let (r, ()) = tokio::join!(b.navigate(URL.into()), async {
            let c = p.command("browsingContext.navigate").await;
            p.event("browsingContext.navigationStarted", nav()).await;
            p.reply(&c, json!({"navigation":"nav","url":URL})).await;
            let mut v = request();
            v[field] = value;
            p.event("network.beforeRequestSent", v).await;
            p.decision("r", "network.failRequest").await;
        });
        assert_eq!(r, Err(ReadOnly));
    }
}

#[tokio::test]
async fn navigate_reply_after_redirect_commit() {
    let (mut b, mut p) = start(65536).await;
    let (r, ()) = tokio::join!(b.navigate(URL.into()), async {
        let c = p.command("browsingContext.navigate").await;
        p.event("browsingContext.navigationStarted", nav()).await;
        p.event("network.beforeRequestSent", request()).await;
        p.decision("r", "network.continueRequest").await;
        let url = "https://example.org/docs/next";
        let mut redirect = request();
        redirect["redirectCount"] = json!(1);
        redirect["request"]["url"] = json!(url);
        p.event("network.beforeRequestSent", redirect).await;
        p.decision("r", "network.continueRequest").await;
        let mut loaded = nav();
        loaded["url"] = json!(url);
        p.event("browsingContext.domContentLoaded", loaded).await;
        p.reply(&c, json!({"navigation":"nav","url":url})).await;
    });
    r.unwrap();
    b.shutdown().await.unwrap();
}

#[tokio::test]
async fn missing_or_unknown_body_length_is_not_empty() {
    for missing in [true, false] {
        let (mut b, mut p) = start(65536).await;
        let (r, ()) = tokio::join!(b.navigate(URL.into()), async {
            let c = p.command("browsingContext.navigate").await;
            p.event("browsingContext.navigationStarted", nav()).await;
            p.reply(&c, json!({"navigation":"nav","url":URL})).await;
            let mut v = request();
            if missing {
                v["request"].as_object_mut().unwrap().remove("bodySize");
            } else {
                v["request"]["bodySize"] = Value::Null;
            }
            p.event("network.beforeRequestSent", v).await;
            p.decision("r", "network.failRequest").await;
        });
        assert_eq!(r, Err(UninspectableRequestBody));
    }
}

#[tokio::test]
async fn failed_preload_probe_rejects_startup() {
    let (result, _peer) = startup(65536, false).await;
    assert!(matches!(result, Err(ActionDenied)));
}

#[tokio::test]
async fn worker_realms_terminate_session() {
    for kind in ["dedicated-worker", "shared-worker", "service-worker"] {
        let (mut b, mut p) = start(65536).await;
        p.event(
            "script.realmCreated",
            json!({"type":kind,"realm":"worker","origin":"https://example.org"}),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(1), b.terminated())
            .await
            .unwrap();
        p.command("browser.close").await;
        assert_eq!(b.snapshot().await, Err(InvalidRequest));
        b.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn fatal_navigation_still_fails_queued_post() {
    let (mut b, mut p) = start(65536).await;
    let mut post = request();
    post["request"]["method"] = json!("POST");
    p.event("browsingContext.navigationStarted", nav()).await;
    p.event("network.beforeRequestSent", post.clone()).await;
    tokio::time::timeout(Duration::from_secs(1), b.terminated())
        .await
        .unwrap();
    let close = p.command("browser.close").await;
    p.decision("r", "network.failRequest").await;
    p.reply(&close, json!({})).await;
    post["request"]["request"] = json!("later");
    p.event("network.beforeRequestSent", post).await;
    p.decision("later", "network.failRequest").await;
    b.shutdown().await.unwrap();
    assert!(p.rx.recv().await.is_none());
}

#[tokio::test]
async fn child_context_stays_open_but_cannot_read() {
    let (mut b, mut p) = start(65536).await;
    let (r, ()) = tokio::join!(b.navigate(URL.into()), async {
        p.document().await;
        p.event(
            "browsingContext.contextCreated",
            json!({"context":"child","parent":"main","url":"about:blank"}),
        )
        .await;
        let mut child = request();
        child["context"] = json!("child");
        child["navigation"] = json!("child-nav");
        child["request"]["destination"] = json!("iframe");
        child["request"]["request"] = json!("child-document");
        p.event("network.beforeRequestSent", child.clone()).await;
        p.decision("child-document", "network.failRequest").await;
        child["navigation"] = Value::Null;
        child["request"]["destination"] = json!("image");
        child["request"]["request"] = json!("child-read");
        p.event("network.beforeRequestSent", child).await;
        p.decision("child-read", "network.failRequest").await;
        p.commit().await;
    });
    assert_eq!(r, Err(ActionDenied));
    navigate(&mut b, &mut p).await;
    b.shutdown().await.unwrap();
}
