//! `report_domain_usage`: the opt-in, fire-and-forget domain usage
//! report — same endpoint, body and "never fails" contract as the TypeScript SDK's
//! `reportDomainUsage`.

use std::io::Read;
use std::time::Duration;

use authvon::report_domain_usage;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

/// Splits a raw HTTP/1.1 request into its request line and JSON body.
fn parse(raw: &str) -> (String, Value) {
    let line = raw.lines().next().unwrap_or_default().to_string();
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or_default();
    (line, serde_json::from_str(body).unwrap_or(Value::Null))
}

fn complete(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw);
    let Some((head, body)) = text.split_once("\r\n\r\n") else { return false };
    let len = head
        .lines()
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_string()))
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    body.len() >= len
}

#[tokio::test]
async fn posts_the_token_and_host_to_the_report_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // A trailing slash on the endpoint is dropped, as in the TypeScript SDK.
    report_domain_usage(&format!("http://{addr}/"), "tok.en.sig", "app.example.com");

    let raw = tokio::time::timeout(Duration::from_secs(5), async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while !complete(&buf) {
            let n = socket.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    })
    .await
    .expect("the report arrives in the background");

    let (line, body) = parse(&raw);
    assert!(line.starts_with("POST /v1/domains/report "), "{line}");
    assert!(raw.to_ascii_lowercase().contains("content-type: application/json"), "{raw}");
    assert_eq!(body, json!({ "token": "tok.en.sig", "host": "app.example.com" }));
}

#[tokio::test]
async fn an_unreachable_endpoint_is_ignored() {
    // Nothing listens on port 1: the call still returns at once and nothing panics.
    report_domain_usage("http://127.0.0.1:1", "tok", "app.example.com");
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[test]
fn works_outside_a_tokio_runtime() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    report_domain_usage(&format!("http://{addr}"), "tok", "app.example.com");

    listener.set_nonblocking(false).unwrap();
    let (mut socket, _) = listener.accept().unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !complete(&buf) {
        let n = socket.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let (line, body) = parse(&String::from_utf8_lossy(&buf));
    assert!(line.starts_with("POST /v1/domains/report "), "{line}");
    assert_eq!(body, json!({ "token": "tok", "host": "app.example.com" }));
}
