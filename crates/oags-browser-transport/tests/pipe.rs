#![forbid(unsafe_code)]
use ed25519_dalek::SigningKey;
use oags_browser_core::{
    approval::{compute_action_digest, ApprovalRequired, BrowserApprovalV1},
    grant::{IssuerKeyring, SessionHandshake, VerifiedGrant},
    method_gate::MethodGate,
    receipt::ReceiptOutcome,
    tools::{
        DenyReason::{self, *},
        ToolRequest,
    },
    wire::*,
};
use oags_browser_transport::{cdp_pipe::*, BrowserTransport, Operator, Result};
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, BufReader, PipeWriter, Write},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const URL: &str = "https://example.org/dashboard";
#[derive(Clone, Copy, PartialEq)]
enum Case {
    Allow,
    Reject,
    Expire,
    Body,
    Header,
    Form,
    FormFirst,
    Worker,
    Field,
    Lost,
    Unarmed,
    Late,
    Resources,
    Auth,
    UnsafeFlags,
}
type Log = Arc<Mutex<Vec<Value>>>;
struct Authority {
    case: Case,
    digest: DigestSha256,
    log: Log,
}
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn signed(mut v: Value) -> String {
    v["signature_b64"] = json!(sign(v["schema"].as_str().unwrap(), &v, &key(1)).unwrap());
    v.to_string()
}
impl Operator for Authority {
    fn record(
        &mut self,
        id: Option<&str>,
        outcome: ReceiptOutcome,
        reason: Option<DenyReason>,
        _: Option<DigestSha256>,
        _: Option<BrowserApprovalV1>,
    ) -> Result<()> {
        self.log
            .lock()
            .unwrap()
            .push(json!({"outcome":outcome,"reason":reason,"call":id}));
        Ok(())
    }
    fn approve(&mut self, a: &ApprovalRequired) -> Result<String> {
        let mut v =
            parse(include_str!("../../../spec/vectors/approval_v1.json")).unwrap()["object"].take();
        let now = unix();
        let mut h = a.semantic_headers.clone();
        if self.case == Case::Header {
            h.has_authorization_header = true
        }
        let bytes = match self.case {
            Case::Body => b"[]".as_slice(),
            Case::Form | Case::Resources => b"",
            _ => b"{}",
        };
        let origin = if self.case == Case::Worker {
            "https://child.example.org"
        } else {
            "https://example.org"
        };
        let log = self.log.lock().unwrap();
        let call = log.last().unwrap()["call"].as_str().unwrap();
        let digest =
            compute_action_digest(&a.method, &a.full_url_with_query, &h, bytes, origin, call)
                .unwrap();
        if !matches!(self.case, Case::Body | Case::Header) {
            assert_eq!(digest, a.action_digest)
        }
        v["grant_sha256"] = json!(self.digest);
        v["action_digest"] = json!(digest);
        v["pause_handle"] = json!(a.pause_handle);
        v["approved_at_unix"] = json!(now);
        v["expires_at_unix"] = json!(now + if self.case == Case::Expire { 1 } else { 30 });
        Ok(signed(v))
    }
    fn checkpoint(&mut self) -> Result<()> {
        assert_eq!(
            self.log.lock().unwrap().last().unwrap()["outcome"],
            "intent"
        );
        if self.case == Case::Expire {
            std::thread::sleep(Duration::from_millis(1050))
        }
        self.log.lock().unwrap().push(json!({"ack":true}));
        if self.case == Case::Reject {
            return Err(InvalidApproval);
        }
        Ok(())
    }
}
fn send(out: &mut PipeWriter, v: Value) {
    let mut bytes = serde_json::to_vec(&v).unwrap();
    bytes.push(0);
    out.write_all(&bytes).unwrap()
}
fn attach(s: &str, kind: &str, url: &str) -> Value {
    json!({"method":"Target.attachedToTarget","params":{"sessionId":s,"waitingForDebugger":true,"targetInfo":{"type":kind,"targetId":s,"url":url}}})
}
fn pause(s: &str, id: &str, kind: &str, method: &str) -> Value {
    let mut request = json!({"method":method,"url":URL,"headers":{}});
    if id == "nav" {
        request["headers"] = json!({"Sec-Fetch-Site":"none"})
    }
    if method == "POST" {
        request["headers"] = json!({"Content-Type":"application/json"});
        request["hasPostData"] = json!(true);
        request["postData"] = json!("{}")
    }
    json!({"method":"Fetch.requestPaused","sessionId":s,"params":{"frameId":"f","requestId":id,"resourceType":kind,"request":request}})
}
fn peer(input: io::PipeReader, mut out: PipeWriter, case: Case, log: Log) {
    let mut described = 0;
    let mut denied_renderer = false;
    for frame in BufReader::new(input).split(0) {
        let cmd: Value = serde_json::from_slice(&frame.unwrap()).unwrap();
        let s = cmd["sessionId"].as_str().unwrap_or("");
        let method = cmd["method"].as_str().unwrap();
        log.lock().unwrap().push(cmd.clone());
        let mut result = json!({});
        match method {
            "Browser.getBrowserCommandLine" if case == Case::UnsafeFlags => {
                result = json!({"arguments":["fixture","--no-sandbox"]})
            }
            "Browser.getBrowserCommandLine" => result = json!({"arguments":["fixture"]}),
            "Target.setAutoAttach" if s.is_empty() => {
                send(&mut out, attach("page", "page", "about:blank"));
                send(
                    &mut out,
                    attach("worker", "worker", "https://child.example.org/w.js"),
                );
                send(
                    &mut out,
                    attach("sw", "service_worker", "https://example.org/sw"),
                );
                send(&mut out, attach("popup", "page", "about:blank"));
            }
            "Target.closeTarget" => {
                result =
                    json!({"success":case != Case::Unarmed || cmd["params"]["targetId"]!="worker"})
            }
            "Fetch.enable" if case == Case::Unarmed && s == "worker" => {
                send(&mut out, json!({"id":cmd["id"],"error":{"code":-32601}}));
                continue;
            }
            "Fetch.failRequest" if cmd["params"]["requestId"] == "renderer" => {
                denied_renderer = true;
            }
            "Page.navigate" => {
                // Deliver the previous denial's error page while the new navigation is in flight.
                if std::mem::take(&mut denied_renderer) {
                    send(
                        &mut out,
                        json!({"sessionId":"page","method":"Page.frameNavigated","params":{"frame":{"id":"f","url":"chrome-error://chromewebdata/","unreachableUrl":URL}}}),
                    );
                }
                if case == Case::FormFirst {
                    send(
                        &mut out,
                        json!({"method":"Page.frameNavigated","sessionId":"page","params":{"frame":{"id":"f","url":URL}}}),
                    );
                    send(
                        &mut out,
                        json!({"method":"Page.frameRequestedNavigation","sessionId":"page","params":{"frameId":"f","reason":"formSubmissionGet","url":URL}}),
                    );
                    send(&mut out, pause("page", "form", "Document", "GET"));
                }
                send(&mut out, pause("page", "nav", "Document", "GET"));
                send(
                    &mut out,
                    json!({"method":"Page.frameNavigated","sessionId":"page","params":{"frame":{"id":"f","url":URL}}}),
                );
                match case {
                    Case::Form => send(&mut out, pause("page", "held", "Document", "GET")),
                    Case::Worker => send(&mut out, pause("worker", "held", "Fetch", "POST")),
                    Case::Resources => {
                        let mut image = pause("page", "image", "Image", "GET");
                        image["params"]["request"]["url"] = json!("https://blocked.example/image");
                        send(&mut out, image);
                        send(
                            &mut out,
                            json!({"sessionId":"page","method":"Page.frameAttached","params":{"frameId":"child","parentFrameId":"f"}}),
                        );
                        let mut iframe = pause("page", "iframe", "Document", "GET");
                        iframe["params"]["frameId"] = json!("child");
                        send(&mut out, iframe);
                    }
                    Case::Auth => {
                        for source in ["Proxy", "Server"] {
                            send(
                                &mut out,
                                json!({"sessionId":"page","method":"Fetch.authRequired","params":{"requestId":source,"authChallenge":{"source":source}}}),
                            );
                        }
                    }
                    Case::Late | Case::Field | Case::Lost | Case::Unarmed | Case::FormFirst => {}
                    _ => send(&mut out, pause("page", "held", "XHR", "POST")),
                }
            }
            "Accessibility.getFullAXTree" => {
                result = json!({"nodes":[{"backendDOMNodeId":7,"name":{"value":"field"},"role":{"value":"textbox"}},{"ignored":true,"name":{"value":"hidden"}}]})
            }
            "DOM.describeNode" => {
                described += 1;
                result = json!({"node":{"nodeName":"INPUT","attributes":["type",if described==1{"password"}else{"text"}]}})
            }
            "Page.createIsolatedWorld" => result = json!({"executionContextId":8}),
            "DOM.resolveNode" => {
                assert_eq!(cmd["params"]["executionContextId"], 8);
                result = json!({"object":{"objectId":"input"}})
            }
            "Runtime.callFunctionOn" if case == Case::Late => {
                send(&mut out, json!({"id":cmd["id"],"result":{}}));
                std::thread::sleep(Duration::from_millis(10));
                send(&mut out, pause("page", "late", "XHR", "POST"));
                send(
                    &mut out,
                    json!({"sessionId":"page","method":"Page.loadEventFired","params":{}}),
                );
                continue;
            }
            "Runtime.callFunctionOn" => {
                assert!(cmd["params"]["functionDeclaration"]
                    .as_str()
                    .unwrap()
                    .contains("password"));
                result = json!({"result":{"value":false}})
            }
            _ => {}
        }
        send(&mut out, json!({"id":cmd["id"],"result":result}));
        if method == "Page.navigate" {
            send(
                &mut out,
                json!({"sessionId":"page","method":"Page.frameStoppedLoading","params":{"frameId":"f"}}),
            );
        }
        if method == "Runtime.runIfWaitingForDebugger" && s == "page" && case == Case::Lost {
            return;
        }
    }
}
async fn setup(case: Case) -> (CdpPipe, Log, Option<PipeWriter>) {
    let (result, log, out) = try_setup(case).await;
    (result.unwrap(), log, out)
}
async fn try_setup(case: Case) -> (Result<CdpPipe>, Log, Option<PipeWriter>) {
    let mut grant =
        parse(include_str!("../../../spec/vectors/grant_v1.json")).unwrap()["object"].take();
    grant["allowed_actions"] = json!([
        "browser.navigate",
        "browser.snapshot",
        "browser.fill",
        "browser.click",
        "browser.submit",
        "browser.screenshot"
    ]);
    grant["allowed_origins"] = json!(["https://example.org", "https://child.example.org"]);
    grant["max_tool_calls"] = json!(20);
    grant["max_navigations"] = json!(5);
    let now = unix();
    grant["issued_at_unix"] = json!(now);
    grant["expires_at_unix"] = json!(now + 300);
    let g = VerifiedGrant::accept(
        &signed(grant),
        &IssuerKeyring::from([("issuer-1".into(), key(1).verifying_key())]),
        SessionHandshake::new(&key(2).verifying_key(), "01".repeat(16)).unwrap(),
        now,
        0,
    )
    .unwrap();
    let log = Log::default();
    let operator = Box::new(Authority {
        case,
        log: log.clone(),
        digest: g.digest().clone(),
    });
    let session = Session {
        origins: g.policy().allowed_origins.clone(),
        prefixes: vec!["/dashboard".into()],
        gate: MethodGate::new(g),
        started: Instant::now(),
        screenshots: None,
        max_snapshot_bytes: 1024,
        operator,
    };
    let (input, writer) = io::pipe().unwrap();
    let (reader, out) = io::pipe().unwrap();
    let extra = (case != Case::Lost).then(|| out.try_clone().unwrap());
    let l = log.clone();
    std::thread::spawn(move || peer(input, out, case, l));
    (
        CdpPipe::start(
            reader,
            writer,
            session,
            LaunchConfig {
                validate: Box::new(|args| args == ["fixture"]),
                normalize_url: |url| Some(url.into()),
                proxy_password: "fixture-secret".into(),
                settle: Duration::from_millis(300),
                probe_websocket: false,
            },
        )
        .await,
        log,
        extra,
    )
}
fn navigate() -> ToolRequest {
    ToolRequest::Navigate { url: URL.into() }
}
#[tokio::test]
async fn held_request_is_released_only_after_durable_ack() {
    for case in [
        Case::Allow,
        Case::Worker,
        Case::Form,
        Case::Body,
        Case::Header,
        Case::Reject,
        Case::Expire,
    ] {
        let (mut browser, log, _) = setup(case).await;
        let result = browser.execute(navigate()).await;
        let allow = matches!(case, Case::Allow | Case::Worker | Case::Form);
        assert_eq!(
            result.err(),
            if allow {
                None
            } else if case == Case::Expire {
                Some(Expired)
            } else {
                Some(InvalidApproval)
            }
        );
        browser.shutdown().await.unwrap();
        let events = log.lock().unwrap();
        let requests: Vec<_> = events
            .iter()
            .enumerate()
            .filter(|(_, v)| v["params"]["requestId"] == "held")
            .collect();
        assert_eq!(requests.len(), 1);
        let (i, cmd) = requests[0];
        if allow {
            assert_eq!(cmd["method"], "Fetch.continueRequest");
            assert_eq!(events[i - 1]["ack"], true);
        } else {
            assert_eq!(cmd["method"], "Fetch.failRequest");
            assert!(events.iter().any(|v| v["outcome"] == "aborted"));
        }
    }
}
#[tokio::test]
async fn recursive_lockout_and_background_denials() {
    let (mut browser, log, mut out) = setup(Case::Allow).await;
    for kind in ["XHR", "Fetch", "Ping"] {
        send(out.as_mut().unwrap(), pause("page", kind, kind, "POST"))
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while log
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["reason"] == "BACKGROUND_REQUEST_DENIED")
            .count()
            < 3
        {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
    browser.shutdown().await.unwrap();
    let events = log.lock().unwrap();
    for s in ["page", "worker"] {
        let cmds: Vec<_> = events.iter().filter(|v| v["sessionId"] == s).collect();
        let resume = cmds
            .iter()
            .position(|v| v["method"] == "Runtime.runIfWaitingForDebugger")
            .unwrap();
        for method in [
            "Target.setAutoAttach",
            "Network.setBlockedURLs",
            "Fetch.enable",
            "Network.setBypassServiceWorker",
            "Runtime.evaluate",
        ] {
            assert!(cmds[..resume].iter().any(|v| v["method"] == method));
        }
        assert!(cmds
            .iter()
            .any(|v| v["params"]["urls"] == json!(["ws://*", "wss://*"])));
        assert!(cmds.iter().any(|v| v["params"]["expression"]
            .as_str()
            .is_some_and(|x| x.contains("sendBeacon") && x.contains("WebSocket"))));
    }
    for id in ["sw", "popup"] {
        assert!(events
            .iter()
            .any(|v| v["method"] == "Target.closeTarget" && v["params"]["targetId"] == id))
    }
    assert_eq!(
        events
            .iter()
            .filter(|v| v["method"] == "Fetch.failRequest")
            .count(),
        3
    );
}
#[tokio::test]
async fn unarmed_worker_never_resumes() {
    let (mut b, log, _) = setup(Case::Unarmed).await;
    b.shutdown().await.unwrap();
    let l = log.lock().unwrap();
    assert!(l
        .iter()
        .any(|v| v["method"] == "Target.closeTarget" && v["params"]["targetId"] == "worker"));
    assert!(!l
        .iter()
        .any(|v| v["method"] == "Runtime.runIfWaitingForDebugger" && v["sessionId"] == "worker"));
}
#[tokio::test]
async fn idle_disconnect_notifies_supervisor() {
    let (b, _, _) = setup(Case::Lost).await;
    tokio::time::timeout(Duration::from_secs(2), b.terminated())
        .await
        .unwrap();
}
#[tokio::test]
async fn secret_fields_and_stale_refs() {
    let (mut b, _, _) = setup(Case::Field).await;
    b.execute(navigate()).await.unwrap();
    let snapshot = b.execute(ToolRequest::Snapshot {}).await.unwrap();
    assert_eq!(snapshot["nodes"].as_array().unwrap().len(), 1);
    let e = &snapshot["nodes"][0]["ref_id"];
    let fill = || {
        ToolRequest::parse(&json!({"action":"browser.fill","element":e,"value":"test"}).to_string())
            .unwrap()
    };
    assert_eq!(b.execute(fill()).await, Err(SecretField));
    assert_eq!(b.execute(fill()).await, Err(SecretField));
    b.execute(navigate()).await.unwrap();
    assert_eq!(b.execute(fill()).await, Err(StaleElement));
    b.shutdown().await.unwrap()
}

#[tokio::test]
async fn concurrent_same_url_form_cannot_claim_navigation() {
    let (mut b, log, _) = setup(Case::FormFirst).await;
    assert_eq!(b.execute(navigate()).await, Err(ActionDenied));
    b.shutdown().await.unwrap();
    let events = log.lock().unwrap();
    assert!(events
        .iter()
        .any(|e| e["method"] == "Fetch.failRequest" && e["params"]["requestId"] == "form"));
    assert!(!events
        .iter()
        .any(|e| e["method"] == "Fetch.continueRequest"));
}

#[tokio::test]
async fn late_click_and_submit_hold_until_checkpoint() {
    for action in ["browser.click", "browser.submit"] {
        let (mut b, log, _) = setup(Case::Late).await;
        b.execute(navigate()).await.unwrap();
        let snapshot = b.snapshot().await.unwrap();
        b.execute(
            ToolRequest::parse(
                &json!({"action":action,"element":snapshot["nodes"][0]["ref_id"]}).to_string(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        b.shutdown().await.unwrap();
        let l = log.lock().unwrap();
        let i = l
            .iter()
            .position(|v| v["params"]["requestId"] == "late")
            .unwrap();
        assert_eq!(l[i]["method"], "Fetch.continueRequest");
        assert_eq!(l[i - 1]["ack"], true);
        let call = &l[i - 2]["call"];
        assert!(call.is_string());
        assert_eq!(l[i - 2]["outcome"], "intent");
        assert_eq!(l[i - 3]["outcome"], "approval_required");
        assert_eq!(l[i - 3]["call"], *call);
        assert_eq!(l[i + 1]["call"], *call);
        assert_eq!(l[i + 2]["call"], *call);
    }
}
#[tokio::test]
async fn websocket_denies_worker_then_terminates_page() {
    let (b, log, mut out) = setup(Case::Field).await;
    for s in ["worker", "page"] {
        send(
            out.as_mut().unwrap(),
            json!({"sessionId":s,"method":"Network.webSocketCreated","params":{"url":"wss://example.org"}}),
        );
    }
    tokio::time::timeout(Duration::from_secs(1), b.terminated())
        .await
        .unwrap();
    let l = log.lock().unwrap();
    assert!(l
        .iter()
        .any(|v| v["method"] == "Target.closeTarget" && v["params"]["targetId"] == "worker"));
    assert_eq!(l.iter().filter(|v| v["outcome"] == "denied").count(), 4);
}
#[tokio::test]
async fn subresource_denial_and_child_document_do_not_fail_navigation() {
    let (mut b, log, _) = setup(Case::Resources).await;
    b.execute(navigate()).await.unwrap();
    b.shutdown().await.unwrap();
    let l = log.lock().unwrap();
    let child = l
        .iter()
        .position(|v| v["params"]["requestId"] == "iframe")
        .unwrap();
    assert_eq!(l[child - 1]["ack"], true);
    assert_eq!(l[child - 2]["outcome"], "intent");
    for (id, method) in [
        ("image", "Fetch.failRequest"),
        ("iframe", "Fetch.continueRequest"),
    ] {
        assert!(l
            .iter()
            .any(|v| v["params"]["requestId"] == id && v["method"] == method));
    }
    assert!(l
        .iter()
        .any(|v| v["outcome"] == "denied" && v["reason"] == "URL_DENIED"));
}
#[tokio::test]
async fn credentials_only_for_proxy() {
    let (mut b, log, _) = setup(Case::Auth).await;
    b.execute(navigate()).await.unwrap();
    b.shutdown().await.unwrap();
    let l = log.lock().unwrap();
    assert!(l
        .iter()
        .filter(|v| v["method"] == "Fetch.enable")
        .all(|v| v["params"]["handleAuthRequests"] == true));
    for source in ["Proxy", "Server"] {
        let r = &l
            .iter()
            .find(|v| v["method"] == "Fetch.continueWithAuth" && v["params"]["requestId"] == source)
            .unwrap()["params"]["authChallengeResponse"];
        if source == "Proxy" {
            assert_eq!(r["password"], "fixture-secret");
        } else {
            assert_eq!(*r, json!({"response":"CancelAuth"}));
        }
    }
}

#[tokio::test]
async fn invalid_runtime_flags_stop_before_auto_attach() {
    let (result, log, _) = try_setup(Case::UnsafeFlags).await;
    assert!(matches!(result, Err(ActionDenied)));
    let events = log.lock().unwrap();
    let commands: Vec<_> = events.iter().filter_map(|v| v["method"].as_str()).collect();
    assert_eq!(commands, ["Browser.getBrowserCommandLine"]);
}

#[tokio::test]
async fn denied_renderer_document_does_not_wedge_later_navigation() {
    let (mut b, log, mut out) = setup(Case::Field).await;
    b.execute(navigate()).await.unwrap();
    let peer = out.as_mut().unwrap();
    send(
        peer,
        json!({"sessionId":"page","method":"Page.frameRequestedNavigation","params":{"frameId":"f","url":URL}}),
    );
    send(peer, pause("page", "renderer", "Document", "GET"));
    tokio::time::timeout(Duration::from_secs(2), async {
        while !log
            .lock()
            .unwrap()
            .iter()
            .any(|v| v["reason"] == "BACKGROUND_REQUEST_DENIED")
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    b.execute(navigate()).await.unwrap();
    b.shutdown().await.unwrap();
    let events = log.lock().unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|v| v["method"] == "Fetch.continueRequest" && v["params"]["requestId"] == "nav")
            .count(),
        2
    );
}
