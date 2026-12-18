use crate::Result;
use oags_browser_core::{
    tools::{DenyReason::InvalidRequest, ToolRequest},
    wire::parse,
    BrowserGuardInterceptV1,
};
use oags_browser_transport::{BrowserTransport, Result as Decision};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

fn tools() -> Value {
    let text = json!({"type":"string"});
    let int = json!({"type":"integer"});
    let element = json!({"type":"object","additionalProperties":false,"properties":{"session_id":text,"frame_id":text,"doc_epoch":int,"node_id":int},"required":["session_id","frame_id","doc_epoch","node_id"]});
    let entries = [
        ("navigate", json!({"url":text})),
        ("snapshot", json!({})),
        ("screenshot", json!({})),
        ("scroll", json!({"delta_x":int,"delta_y":int})),
        (
            "wait",
            json!({"timeout_ms":{"type":"integer","minimum":0,"maximum":15000}}),
        ),
        ("click", json!({"element":element})),
        ("fill", json!({"element":element,"value":text})),
        ("submit", json!({"element":element})),
    ];
    let tools:Vec<_>=entries.into_iter().map(|(name,properties)|{
        let required:Vec<_>=properties.as_object().unwrap().keys().collect();
        json!({"name":format!("browser.{name}"),"inputSchema":{"type":"object","properties":properties,"additionalProperties":false,"required":required}})
    }).collect();
    json!({"tools":tools})
}
pub fn request(p: &Value) -> Decision<ToolRequest> {
    let mut args = p.get("arguments").cloned().unwrap_or(json!({}));
    if args
        .as_object_mut()
        .ok_or(InvalidRequest)?
        .insert("action".into(), p["name"].clone())
        .is_some()
    {
        return Err(InvalidRequest);
    }
    ToolRequest::parse(&args.to_string()).map_err(|_| InvalidRequest)
}
fn error(id: &Value, code: i32) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":"INVALID_REQUEST"}})
}
pub async fn serve(browser: &mut impl BrowserTransport) -> Result<()> {
    serve_io(browser, tokio::io::stdin(), tokio::io::stdout()).await
}
async fn serve_io(
    browser: &mut impl BrowserTransport,
    input: impl tokio::io::AsyncRead + Unpin,
    mut output: impl tokio::io::AsyncWrite + Unpin,
) -> Result<()> {
    let mut input = BufReader::new(input);
    let mut initialized = false;
    loop {
        let mut line = String::new();
        if (&mut input).take(131072).read_line(&mut line).await? == 0 {
            break;
        }
        if !line.ends_with('\n') {
            return Err("LIMIT".into());
        }
        let reply = if let Ok(v) = parse(&line) {
            let id = &v["id"];
            if v["jsonrpc"] != "2.0" {
                error(id, -32600)
            } else if v.get("id").is_none() {
                continue;
            } else if !(id.is_string() || id.is_number()) {
                error(&Value::Null, -32600)
            } else {
                let result = match v["method"].as_str() {
                    Some("initialize") => {
                        initialized = true;
                        Ok(
                            json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"oags-browser-guard","version":env!("CARGO_PKG_VERSION")}}),
                        )
                    }
                    Some("tools/list") if initialized => Ok(tools()),
                    Some("tools/call") if initialized => match request(&v["params"]) {
                        Ok(req) => {
                            let answer = match browser.capabilities().check(req.action()) {
                                Ok(()) => browser.execute(req).await,
                                Err(e) => Err(e),
                            };
                            let text = match &answer {
                                Ok(v) => v.to_string(),
                                Err(e) => json!({"reason_code":e}).to_string(),
                            };
                            let mut result = json!({"content":[{"type":"text","text":text}],"isError":answer.is_err()});
                            if let Err(reason) = answer {
                                result["_meta"] = json!({
                                    "browser_guard_intercept": BrowserGuardInterceptV1::from(reason)
                                });
                            }
                            Ok(result)
                        }
                        Err(_) => Err(-32602),
                    },
                    _ => Err(-32601),
                };
                match result {
                    Ok(r) => json!({"jsonrpc":"2.0","id":id,"result":r}),
                    Err(code) => error(id, code),
                }
            }
        } else {
            error(&Value::Null, -32700)
        };
        output.write_all(format!("{reply}\n").as_bytes()).await?;
        output.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oags_browser_transport::{TransportCapabilities, TransportKind};
    struct ReadOnly;
    impl BrowserTransport for ReadOnly {
        fn capabilities(&self) -> TransportCapabilities {
            TransportCapabilities {
                kind: TransportKind::WebDriverBiDiReadOnly,
                supports_request_body_pause: false,
            }
        }
        async fn execute(&mut self, r: ToolRequest) -> Decision<Value> {
            assert!(matches!(r, ToolRequest::Snapshot {}));
            Ok(json!({"untrusted_page_data":true}))
        }
        async fn shutdown(&mut self) -> Decision<()> {
            Ok(())
        }
    }
    #[tokio::test]
    async fn only_typed_tools_and_no_mutations_without_pause() {
        let element = json!({"session_id":"s","frame_id":"f","doc_epoch":1,"node_id":1});
        let mut input = String::new();
        for (id,(method,params)) in [
            ("initialize",json!({})),("tools/list",json!({})),
            ("tools/call",json!({"name":"browser.snapshot"})),
            ("tools/call",json!({"name":"browser.click","arguments":{"element":element}})),
            ("tools/call",json!({"name":"browser.fill","arguments":{"element":element,"value":"redact-me"}})),
            ("tools/call",json!({"name":"browser.submit","arguments":{"element":element}})),
            ("tools/call",json!({"name":"browser.navigate","arguments":{"url":"https://example.org","grant":{}}})),
            ("Runtime.evaluate",json!({}))
        ].into_iter().enumerate(){
            input.push_str(&format!("{}\n",json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})));
        }
        let mut output = Vec::new();
        serve_io(&mut ReadOnly, input.as_bytes(), &mut output)
            .await
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("redact-me"));
        let rows: Vec<_> = text.lines().map(|s| parse(s).unwrap()).collect();
        assert_eq!(rows[1]["result"]["tools"].as_array().unwrap().len(), 8);
        assert_eq!(rows[2]["result"]["isError"], false);
        assert!(rows[2]["result"].get("_meta").is_none());
        for row in &rows[3..6] {
            assert_eq!(
                row["result"]["_meta"]["browser_guard_intercept"],
                json!({
                    "guard_reason_code":"read_only",
                    "allowed_alternative_code":"read_only_snapshot"
                })
            );
            assert_eq!(
                row["result"]["content"][0]["text"],
                r#"{"reason_code":"READ_ONLY"}"#
            )
        }
        assert_eq!(rows[6]["error"]["code"], -32602);
        assert_eq!(rows[7]["error"]["code"], -32601);
    }
}
