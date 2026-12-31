//! Runtime behaviour checked from here because the runtime's own test binary is
//! too heavy to run on a developer machine.

use std::sync::{Arc, Mutex};
use t3rnel_runtime::drivers::gemini::GeminiDriver;
use t3rnel_runtime::llm_driver::{CompletionRequest, LlmDriver};
use t3rnel_runtime::loop_guard::LoopGuard;
use t3rnel_runtime::media_understanding::MediaEngine;
use t3rnel_types::media::{MediaAttachment, MediaConfig, MediaSource, MediaType};
use t3rnel_types::message::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A stand-in for the Gemini API: answers every request with `reply` and keeps
/// what it was sent.
async fn stand_in(reply: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = socket.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..n]);
                if complete_request(&request) {
                    break;
                }
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&request).into_owned());
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                reply.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    (url, seen)
}

fn complete_request(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    body.len() >= length
}

const SQUARE: &str = r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"A red square"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":3}}"#;

fn hello() -> CompletionRequest {
    CompletionRequest {
        model: "gemini-2.5-flash".into(),
        messages: vec![Message::user("hello")],
        tools: vec![],
        max_tokens: 16,
        temperature: 0.0,
        system: None,
        thinking: None,
        reasoning_effort: None,
        call: Default::default(),
    }
}

#[tokio::test]
async fn the_gemini_key_travels_in_a_header_and_never_in_the_address() {
    let (url, seen) = stand_in(SQUARE).await;
    GeminiDriver::new("key-that-must-not-leak".into(), url)
        .complete(hello())
        .await
        .unwrap();

    let request = seen.lock().unwrap()[0].clone();
    let request_line = request.lines().next().unwrap();
    assert!(!request_line.contains("key"), "{request_line}");
    assert!(request
        .to_ascii_lowercase()
        .contains("x-goog-api-key: key-that-must-not-leak"));

    // A transport error quotes the address it failed on.
    let error = GeminiDriver::new("key-that-must-not-leak".into(), "http://127.0.0.1:1".into())
        .complete(hello())
        .await
        .unwrap_err();
    assert!(!format!("{error} {error:?}").contains("key-that-must-not-leak"));
}

#[tokio::test]
async fn an_image_is_shown_to_the_model_and_its_words_come_back() {
    // The only test here that reads the variable, so setting it races nothing.
    std::env::set_var("GEMINI_API_KEY", "stand-in");
    let (url, seen) = stand_in(SQUARE).await;
    let engine = MediaEngine::new(MediaConfig {
        image_provider: Some("gemini".into()),
        vision_base_url: Some(url),
        ..Default::default()
    });
    let image = MediaAttachment {
        media_type: MediaType::Image,
        mime_type: "image/png".into(),
        source: MediaSource::Base64 {
            data: "iVBORw0KGgo=".into(),
            mime_type: "image/png".into(),
        },
        size_bytes: 8,
    };

    let understood = engine.describe_image(&image).await.unwrap();

    assert_eq!(understood.description, "A red square");
    assert_eq!(understood.provider, "gemini");
    assert!(
        seen.lock().unwrap()[0].contains("iVBORw0KGgo="),
        "the picture itself was not sent"
    );
}

#[test]
fn tool_calls_are_fingerprinted_with_sha512() {
    let hash = LoopGuard::compute_hash("shell_exec", &serde_json::json!({ "command": "ls" }));
    assert_eq!(hash.len(), 128);
}
