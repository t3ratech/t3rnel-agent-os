//! Media understanding engine — image description, audio transcription, video analysis.
//!
//! Auto-cascades through available providers based on configured API keys.

use crate::drivers::create_driver;
use crate::llm_driver::{CompletionRequest, DriverConfig};
use std::sync::Arc;
use t3rnel_types::media::{
    MediaAttachment, MediaConfig, MediaSource, MediaType, MediaUnderstanding,
    DEFAULT_WHISPER_CPP_BASE_URL,
};
use t3rnel_types::message::{ContentBlock, Message, MessageContent, Role};
use tokio::sync::Semaphore;
use tracing::info;

const IMAGE_PROMPT: &str =
    "Describe this image accurately and concisely, including any text shown in it.";
const VIDEO_PROMPT: &str =
    "Describe what happens in this video, including any text shown and anything said.";
const VISION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Gemini takes at most this much media inside a request.
const MAX_INLINE_VIDEO_BYTES: u64 = 20 * 1024 * 1024;

/// Media understanding engine.
pub struct MediaEngine {
    config: MediaConfig,
    semaphore: Arc<Semaphore>,
}

impl MediaEngine {
    pub fn new(config: MediaConfig) -> Self {
        let max = config.max_concurrency.clamp(1, 8);
        Self {
            config,
            semaphore: Arc::new(Semaphore::new(max)),
        }
    }

    /// Read-only access to the media configuration. Used by callers that
    /// need the URL overrides (e.g. image_gen_base_url for #1051) without
    /// taking ownership of the engine.
    pub fn config(&self) -> &MediaConfig {
        &self.config
    }

    /// Describe an image with a vision model.
    ///
    /// With no `image_provider` set, the providers that have a key are tried in
    /// turn, the free ones first: Gemini, Groq, OpenAI, Anthropic.
    pub async fn describe_image(
        &self,
        attachment: &MediaAttachment,
    ) -> Result<MediaUnderstanding, String> {
        attachment.validate()?;
        if attachment.media_type != MediaType::Image {
            return Err("Expected image attachment".into());
        }
        if !self.config.image_description {
            return Err("Image description is disabled in configuration".into());
        }

        let providers: Vec<String> = match &self.config.image_provider {
            Some(provider) => vec![provider.clone()],
            None => detect_vision_providers()
                .into_iter()
                .map(str::to_string)
                .collect(),
        };
        if providers.is_empty() {
            return Err("No vision-capable LLM provider configured. Set GEMINI_API_KEY, GROQ_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY".into());
        }

        self.ask_vision(&providers, attachment, IMAGE_PROMPT).await
    }

    /// Show the attachment to each provider until one describes it. A provider
    /// that fails or says nothing is an error, never a made-up description.
    async fn ask_vision(
        &self,
        providers: &[String],
        attachment: &MediaAttachment,
        prompt: &str,
    ) -> Result<MediaUnderstanding, String> {
        let data = base64_of(attachment).await?;
        let mut failures = Vec::new();

        for provider in providers {
            let model = default_vision_model(provider);
            let driver = match create_driver(&DriverConfig {
                provider: provider.clone(),
                api_key: None,
                key_name: None,
                base_url: self.config.vision_base_url.clone(),
                skip_permissions: true,
                subprocess_timeout_secs: None,
            }) {
                Ok(driver) => driver,
                Err(e) => {
                    failures.push(format!("{provider}: {e}"));
                    continue;
                }
            };
            let request = CompletionRequest {
                model: model.to_string(),
                messages: vec![Message {
                    role: Role::User,
                    content: MessageContent::Blocks(vec![
                        ContentBlock::Image {
                            media_type: attachment.mime_type.clone(),
                            data: data.clone(),
                        },
                        ContentBlock::Text {
                            text: prompt.to_string(),
                            provider_metadata: None,
                        },
                    ]),
                    ..Default::default()
                }],
                tools: vec![],
                max_tokens: 2048,
                temperature: 0.2,
                system: None,
                thinking: None,
                reasoning_effort: None,
                call: Default::default(),
            };
            match tokio::time::timeout(VISION_TIMEOUT, driver.complete(request)).await {
                Ok(Ok(response)) if !response.text().trim().is_empty() => {
                    return Ok(MediaUnderstanding {
                        media_type: attachment.media_type,
                        description: response.text().trim().to_string(),
                        provider: provider.clone(),
                        model: model.to_string(),
                    });
                }
                Ok(Ok(_)) => failures.push(format!("{provider}: the answer had no text")),
                Ok(Err(e)) => failures.push(format!("{provider}: {e}")),
                Err(_) => failures.push(format!("{provider}: no answer in time")),
            }
        }

        Err(format!("No vision model answered. {}", failures.join("; ")))
    }

    /// Transcribe audio using speech-to-text.
    /// Auto-cascade: Groq (whisper-large-v3-turbo) -> OpenAI (whisper-1).
    pub async fn transcribe_audio(
        &self,
        attachment: &MediaAttachment,
    ) -> Result<MediaUnderstanding, String> {
        attachment.validate()?;
        if attachment.media_type != MediaType::Audio {
            return Err("Expected audio attachment".into());
        }

        let provider = self
            .config
            .audio_provider
            .as_deref()
            .or_else(|| {
                if whisper_cpp_enabled(&self.config) {
                    Some("whisper-cpp")
                } else {
                    detect_audio_provider()
                }
            })
            .ok_or(
                "No audio transcription provider configured. Enable local whisper.cpp, set T3RNEL_ENABLE_PARAKEET_MLX=1, or set GROQ_API_KEY / OPENAI_API_KEY",
            )?;

        let _permit = self.semaphore.acquire().await.map_err(|e| e.to_string())?;

        // Parakeet MLX — local transcription via uv + Python
        if provider == "parakeet-mlx" {
            return transcribe_with_parakeet_mlx(attachment).await;
        }
        if provider == "whisper-cpp" {
            return transcribe_with_whisper_cpp(attachment, &self.config).await;
        }

        // Derive a proper filename with extension from mime_type
        // (Whisper APIs require an extension to detect format)
        let ext = match attachment.mime_type.as_str() {
            "audio/wav" => "wav",
            "audio/mpeg" | "audio/mp3" => "mp3",
            "audio/ogg" => "ogg",
            "audio/webm" => "webm",
            "audio/mp4" | "audio/m4a" => "m4a",
            "audio/flac" => "flac",
            _ => "wav",
        };

        // Read audio bytes from source
        let audio_bytes = match &attachment.source {
            MediaSource::FilePath { path } => tokio::fs::read(path)
                .await
                .map_err(|e| format!("Failed to read audio file '{}': {}", path, e))?,
            MediaSource::Base64 { data, .. } => {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .map_err(|e| format!("Failed to decode base64 audio: {}", e))?
            }
            MediaSource::Url { url } => {
                return Err(format!(
                    "URL-based audio source not supported for transcription: {}",
                    url
                ));
            }
        };
        let filename = format!("audio.{}", ext);

        let model = default_audio_model(provider);

        // Build API request.
        //
        // `audio_base_url` (config.media.audio_base_url) overrides the hardcoded
        // provider URL when set, allowing the same OpenAI-compatible multipart
        // wire format to be sent to a local Whisper service (speaches,
        // faster-whisper-server, LM Studio, etc.) instead of the cloud provider.
        // The Authorization header is still built from the provider's standard
        // env var (`*_API_KEY`); local services typically accept any non-empty
        // bearer token. Closes #1051.
        let (api_url, api_key) = match provider {
            "groq" => {
                let url = self
                    .config
                    .audio_base_url
                    .as_deref()
                    .map(|base| format!("{}/v1/audio/transcriptions", base.trim_end_matches('/')))
                    .unwrap_or_else(|| {
                        "https://api.groq.com/openai/v1/audio/transcriptions".to_string()
                    });
                (
                    url,
                    std::env::var("GROQ_API_KEY").map_err(|_| "GROQ_API_KEY not set")?,
                )
            }
            "openai" => {
                let url = self
                    .config
                    .audio_base_url
                    .as_deref()
                    .map(|base| format!("{}/v1/audio/transcriptions", base.trim_end_matches('/')))
                    .unwrap_or_else(|| {
                        "https://api.openai.com/v1/audio/transcriptions".to_string()
                    });
                (
                    url,
                    std::env::var("OPENAI_API_KEY").map_err(|_| "OPENAI_API_KEY not set")?,
                )
            }
            other => return Err(format!("Unsupported audio provider: {}", other)),
        };

        info!(provider, model, filename = %filename, size = audio_bytes.len(), "Sending audio for transcription");

        let file_part = reqwest::multipart::Part::bytes(audio_bytes)
            .file_name(filename)
            .mime_str(&attachment.mime_type)
            .map_err(|e| format!("Failed to set MIME type: {}", e))?;

        let form = reqwest::multipart::Form::new()
            .part("file", file_part)
            .text("model", model.to_string())
            .text("response_format", "text");

        let client = reqwest::Client::new();
        let resp = client
            .post(&api_url)
            .bearer_auth(&api_key)
            .multipart(form)
            .timeout(std::time::Duration::from_secs(60))
            .send()
            .await
            .map_err(|e| format!("Transcription request failed: {}", e))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("Transcription API error ({}): {}", status, body));
        }

        let transcription = resp
            .text()
            .await
            .map_err(|e| format!("Failed to read transcription response: {}", e))?;

        let transcription = transcription.trim().to_string();
        if transcription.is_empty() {
            return Err("Transcription returned empty text".into());
        }

        info!(
            provider,
            model,
            chars = transcription.len(),
            "Audio transcription complete"
        );

        Ok(MediaUnderstanding {
            media_type: MediaType::Audio,
            description: transcription,
            provider: provider.to_string(),
            model: model.to_string(),
        })
    }

    /// Describe video using Gemini.
    pub async fn describe_video(
        &self,
        attachment: &MediaAttachment,
    ) -> Result<MediaUnderstanding, String> {
        attachment.validate()?;
        if attachment.media_type != MediaType::Video {
            return Err("Expected video attachment".into());
        }

        if !self.config.video_description {
            return Err("Video description is disabled in configuration".into());
        }

        if std::env::var("GEMINI_API_KEY").is_err() && std::env::var("GOOGLE_API_KEY").is_err() {
            return Err("Video description requires GEMINI_API_KEY or GOOGLE_API_KEY".into());
        }

        if attachment.size_bytes > MAX_INLINE_VIDEO_BYTES {
            return Err(format!(
                "Video is {} bytes; only videos up to {MAX_INLINE_VIDEO_BYTES} bytes can be sent for description",
                attachment.size_bytes
            ));
        }

        self.ask_vision(&["gemini".to_string()], attachment, VIDEO_PROMPT)
            .await
    }

    /// Process multiple attachments concurrently (bounded by max_concurrency).
    pub async fn process_attachments(
        &self,
        attachments: Vec<MediaAttachment>,
    ) -> Vec<Result<MediaUnderstanding, String>> {
        let mut handles = Vec::new();

        for attachment in attachments {
            let sem = self.semaphore.clone();
            let config = self.config.clone();
            let handle = tokio::spawn(async move {
                let _permit = sem.acquire().await.map_err(|e| e.to_string())?;
                let engine = MediaEngine {
                    config,
                    semaphore: Arc::new(Semaphore::new(1)), // inner engine, no extra semaphore
                };
                match attachment.media_type {
                    MediaType::Image => engine.describe_image(&attachment).await,
                    MediaType::Audio => engine.transcribe_audio(&attachment).await,
                    MediaType::Video => engine.describe_video(&attachment).await,
                }
            });
            handles.push(handle);
        }

        let mut results = Vec::new();
        for handle in handles {
            match handle.await {
                Ok(result) => results.push(result),
                Err(e) => results.push(Err(format!("Task failed: {e}"))),
            }
        }
        results
    }
}

/// The vision providers that have a key, free ones first.
fn detect_vision_providers() -> Vec<&'static str> {
    let has = |name: &str| std::env::var(name).is_ok_and(|v| !v.trim().is_empty());
    [
        ("gemini", has("GEMINI_API_KEY") || has("GOOGLE_API_KEY")),
        ("groq", has("GROQ_API_KEY")),
        ("openai", has("OPENAI_API_KEY")),
        ("anthropic", has("ANTHROPIC_API_KEY")),
    ]
    .into_iter()
    .filter_map(|(provider, present)| present.then_some(provider))
    .collect()
}

/// The attachment's bytes as base64.
async fn base64_of(attachment: &MediaAttachment) -> Result<String, String> {
    use base64::Engine;
    match &attachment.source {
        MediaSource::Base64 { data, .. } => Ok(data.clone()),
        MediaSource::FilePath { path } => tokio::fs::read(path)
            .await
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes))
            .map_err(|e| format!("Failed to read media file '{path}': {e}")),
        MediaSource::Url { url } => Err(format!("URL-based media source not supported: {url}")),
    }
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn env_string(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn whisper_cpp_enabled(config: &MediaConfig) -> bool {
    env_truthy("T3RNEL_WHISPER_CPP_ENABLED") || config.whisper_cpp_enabled
}

fn whisper_cpp_base_url(config: &MediaConfig) -> String {
    normalize_whisper_cpp_base_url(
        env_string("T3RNEL_WHISPER_CPP_BASE_URL").or_else(|| config.whisper_cpp_base_url.clone()),
    )
}

fn normalize_whisper_cpp_base_url(value: Option<String>) -> String {
    let Some(value) = value
        .map(|url| url.trim().to_string())
        .filter(|url| !url.is_empty())
    else {
        return DEFAULT_WHISPER_CPP_BASE_URL.to_string();
    };
    match reqwest::Url::parse(&value)
        .ok()
        .and_then(|url| url.port_or_known_default())
    {
        Some(8_080) => DEFAULT_WHISPER_CPP_BASE_URL.to_string(),
        _ => value,
    }
}

fn whisper_cpp_model_name(config: &MediaConfig) -> String {
    env_string("T3RNEL_WHISPER_CPP_MODEL")
        .or_else(|| env_string("T3RNEL_WHISPER_CPP_MODEL_PATH"))
        .or_else(|| config.whisper_cpp_model_path.clone())
        .and_then(|path| {
            std::path::Path::new(&path)
                .file_name()
                .and_then(|name| name.to_str())
                .map(|name| name.to_string())
        })
        .unwrap_or_else(|| "whisper.cpp".to_string())
}

fn audio_extension(mime_type: &str) -> &'static str {
    match mime_type {
        "audio/wav" | "audio/x-wav" => "wav",
        "audio/mpeg" | "audio/mp3" => "mp3",
        "audio/ogg" => "ogg",
        "audio/webm" => "webm",
        "audio/mp4" | "audio/m4a" => "m4a",
        "audio/flac" => "flac",
        _ => "wav",
    }
}

async fn audio_bytes_from_attachment(attachment: &MediaAttachment) -> Result<Vec<u8>, String> {
    match &attachment.source {
        MediaSource::FilePath { path } => tokio::fs::read(path)
            .await
            .map_err(|e| format!("Failed to read audio file '{}': {}", path, e)),
        MediaSource::Base64 { data, .. } => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|e| format!("Failed to decode base64 audio: {}", e))
        }
        MediaSource::Url { url } => Err(format!(
            "URL-based audio source not supported for transcription: {}",
            url
        )),
    }
}

async fn transcribe_with_whisper_cpp(
    attachment: &MediaAttachment,
    config: &MediaConfig,
) -> Result<MediaUnderstanding, String> {
    let base_url = whisper_cpp_base_url(config);
    let api_url = format!("{}/inference", base_url.trim_end_matches('/'));
    let ext = audio_extension(&attachment.mime_type);
    let filename = format!("audio.{ext}");
    let audio_bytes = audio_bytes_from_attachment(attachment).await?;
    let model = whisper_cpp_model_name(config);

    info!(
        provider = "whisper-cpp",
        model,
        filename = %filename,
        size = audio_bytes.len(),
        api_url = %api_url,
        "Sending audio to local whisper.cpp server"
    );

    let file_part = reqwest::multipart::Part::bytes(audio_bytes)
        .file_name(filename)
        .mime_str(&attachment.mime_type)
        .map_err(|e| format!("Failed to set MIME type: {}", e))?;

    let mut form = reqwest::multipart::Form::new()
        .part("file", file_part)
        .text("temperature", "0.0")
        .text("temperature_inc", "0.2")
        .text("prompt", "")
        .text("carry_initial_prompt", "true")
        .text("response_format", "json");
    if let Some(language) = env_string("T3RNEL_WHISPER_CPP_LANGUAGE") {
        form = form.text("language", language);
    }

    let timeout_secs = env_string("T3RNEL_WHISPER_CPP_TIMEOUT_SECS")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(120)
        .clamp(5, 900);
    let client = reqwest::Client::new();
    let resp = client
        .post(&api_url)
        .multipart(form)
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .send()
        .await
        .map_err(|e| format!("Whisper.cpp server request failed at {api_url}: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Whisper.cpp server error ({status}): {body}"));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| format!("Failed to read whisper.cpp response: {e}"))?;
    let transcription = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|parsed| {
            parsed
                .get("text")
                .and_then(|value| value.as_str())
                .or_else(|| parsed.get("transcription").and_then(|value| value.as_str()))
                .or_else(|| parsed.get("result").and_then(|value| value.as_str()))
                .map(|text| text.to_string())
        })
        .unwrap_or_else(|| body.clone())
        .trim()
        .to_string();

    if transcription.is_empty() {
        return Err("Whisper.cpp returned empty transcription".into());
    }

    info!(
        provider = "whisper-cpp",
        model,
        chars = transcription.len(),
        "Audio transcription complete"
    );

    Ok(MediaUnderstanding {
        media_type: MediaType::Audio,
        description: transcription,
        provider: "whisper-cpp".to_string(),
        model,
    })
}

/// Transcribe audio using Parakeet MLX (local, via uv + Python).
async fn transcribe_with_parakeet_mlx(
    attachment: &MediaAttachment,
) -> Result<MediaUnderstanding, String> {
    use tokio::time::{timeout, Duration};

    // Materialize audio to a temp file if needed
    let (audio_path, is_temp) = match &attachment.source {
        MediaSource::FilePath { path } => (std::path::PathBuf::from(path), false),
        MediaSource::Base64 { data, mime_type } => {
            use base64::Engine;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|e| format!("Failed to decode base64 audio: {e}"))?;
            let ext = match mime_type.as_str() {
                "audio/wav" | "audio/x-wav" => "wav",
                "audio/mpeg" | "audio/mp3" => "mp3",
                "audio/ogg" => "ogg",
                "audio/webm" => "webm",
                "audio/mp4" | "audio/m4a" => "m4a",
                "audio/flac" => "flac",
                _ => "wav",
            };
            let path = std::env::temp_dir().join(format!(
                "t3rnel_parakeet_{}.{}",
                uuid::Uuid::new_v4(),
                ext
            ));
            tokio::fs::write(&path, decoded)
                .await
                .map_err(|e| format!("Failed to write temp audio: {e}"))?;
            (path, true)
        }
        MediaSource::Url { url } => {
            return Err(format!("URL audio not supported for parakeet-mlx: {url}"));
        }
    };

    let script = r#"
import json, sys
from parakeet_mlx import from_pretrained
model = from_pretrained("mlx-community/parakeet-tdt-0.6b-v3")
result = model.transcribe(sys.argv[1])
print(json.dumps({"text": result.text, "model": "mlx-community/parakeet-tdt-0.6b-v3"}))
"#;

    let mut cmd = tokio::process::Command::new("uv");
    cmd.args([
        "run",
        "--with",
        "parakeet-mlx",
        "python3",
        "-c",
        script,
        &audio_path.to_string_lossy(),
    ]);
    cmd.env("PYTHONUNBUFFERED", "1");
    cmd.kill_on_drop(true);

    let output = timeout(Duration::from_secs(900), cmd.output())
        .await
        .map_err(|_| "parakeet-mlx timed out after 15 minutes".to_string())?
        .map_err(|e| format!("Failed to launch parakeet-mlx: {e}"))?;

    if is_temp {
        let _ = tokio::fs::remove_file(&audio_path).await;
    }

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("parakeet-mlx failed: {}", stderr.trim()));
    }

    let stdout =
        String::from_utf8(output.stdout).map_err(|e| format!("parakeet-mlx non-UTF8: {e}"))?;
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim())
        .map_err(|e| format!("parakeet-mlx parse failed: {e}"))?;

    let text = parsed["text"]
        .as_str()
        .ok_or("missing text field")?
        .trim()
        .to_string();
    if text.is_empty() {
        return Err("parakeet-mlx returned empty transcription".into());
    }

    Ok(MediaUnderstanding {
        media_type: MediaType::Audio,
        description: text,
        provider: "parakeet-mlx".to_string(),
        model: parsed["model"]
            .as_str()
            .unwrap_or("parakeet-tdt-0.6b-v3")
            .to_string(),
    })
}

/// Detect which audio transcription provider is available.
fn detect_audio_provider() -> Option<&'static str> {
    if env_truthy("T3RNEL_WHISPER_CPP_ENABLED") {
        return Some("whisper-cpp");
    }
    // Explicit opt-in for local Parakeet MLX transcription
    if std::env::var("T3RNEL_ENABLE_PARAKEET_MLX").is_ok() {
        return Some("parakeet-mlx");
    }
    if std::env::var("GROQ_API_KEY").is_ok() {
        return Some("groq");
    }
    if std::env::var("OPENAI_API_KEY").is_ok() {
        return Some("openai");
    }
    None
}

/// Get the default vision model for a provider.
fn default_vision_model(provider: &str) -> &str {
    match provider {
        "anthropic" => "claude-sonnet-4-20250514",
        "openai" => "gpt-4o",
        "gemini" | "google" => "gemini-2.5-flash",
        "groq" => "qwen/qwen3.8-27b",
        _ => "unknown",
    }
}

/// Get the default audio model for a provider.
fn default_audio_model(provider: &str) -> &str {
    match provider {
        "whisper-cpp" => "whisper.cpp",
        "parakeet-mlx" => "mlx-community/parakeet-tdt-0.6b-v3",
        "groq" => "whisper-large-v3-turbo",
        "openai" => "whisper-1",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use t3rnel_types::media::{MediaSource, MAX_IMAGE_BYTES};

    #[test]
    fn test_engine_creation() {
        let config = MediaConfig::default();
        let engine = MediaEngine::new(config);
        assert_eq!(engine.config.max_concurrency, 2);
    }

    #[test]
    fn test_engine_max_concurrency_clamped() {
        let config = MediaConfig {
            max_concurrency: 100,
            ..Default::default()
        };
        let engine = MediaEngine::new(config);
        // Semaphore was clamped to 8
        assert!(engine.semaphore.available_permits() <= 8);
    }

    /// Closes #1051: when `audio_base_url` is set, the URL building logic
    /// must use the override (with `/v1/audio/transcriptions` appended) and
    /// strip any trailing slash from the user-supplied base. When unset, the
    /// hardcoded provider URL is used.
    #[test]
    fn test_audio_base_url_override_logic() {
        // Helper closure mirroring the URL construction in `transcribe_audio`
        // for both providers, kept in sync intentionally.
        fn build(provider: &str, base: Option<&str>) -> String {
            match provider {
                "groq" => base
                    .map(|b| format!("{}/v1/audio/transcriptions", b.trim_end_matches('/')))
                    .unwrap_or_else(|| {
                        "https://api.groq.com/openai/v1/audio/transcriptions".to_string()
                    }),
                "openai" => base
                    .map(|b| format!("{}/v1/audio/transcriptions", b.trim_end_matches('/')))
                    .unwrap_or_else(|| {
                        "https://api.openai.com/v1/audio/transcriptions".to_string()
                    }),
                _ => unreachable!(),
            }
        }

        // Default: hardcoded provider URLs preserved (backward compatibility).
        assert_eq!(
            build("openai", None),
            "https://api.openai.com/v1/audio/transcriptions"
        );
        assert_eq!(
            build("groq", None),
            "https://api.groq.com/openai/v1/audio/transcriptions"
        );

        // Override applied for both providers.
        assert_eq!(
            build("openai", Some("http://127.0.0.1:8000")),
            "http://127.0.0.1:8000/v1/audio/transcriptions"
        );
        assert_eq!(
            build("groq", Some("http://localhost:9000")),
            "http://localhost:9000/v1/audio/transcriptions"
        );

        // Trailing slash on the user-supplied base is stripped to avoid
        // double slashes in the final URL.
        assert_eq!(
            build("openai", Some("http://127.0.0.1:8000/")),
            "http://127.0.0.1:8000/v1/audio/transcriptions"
        );
        assert_eq!(
            build("openai", Some("https://whisper.example.com/")),
            "https://whisper.example.com/v1/audio/transcriptions"
        );
    }

    #[tokio::test]
    async fn test_describe_image_wrong_type() {
        let engine = MediaEngine::new(MediaConfig::default());
        let attachment = MediaAttachment {
            media_type: MediaType::Audio,
            mime_type: "audio/mpeg".into(),
            source: MediaSource::FilePath {
                path: "test.mp3".into(),
            },
            size_bytes: 1024,
        };
        let result = engine.describe_image(&attachment).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Expected image"));
    }

    #[tokio::test]
    async fn test_describe_image_invalid_mime() {
        let engine = MediaEngine::new(MediaConfig::default());
        let attachment = MediaAttachment {
            media_type: MediaType::Image,
            mime_type: "application/pdf".into(),
            source: MediaSource::FilePath {
                path: "test.pdf".into(),
            },
            size_bytes: 1024,
        };
        let result = engine.describe_image(&attachment).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_describe_image_too_large() {
        let engine = MediaEngine::new(MediaConfig::default());
        let attachment = MediaAttachment {
            media_type: MediaType::Image,
            mime_type: "image/png".into(),
            source: MediaSource::FilePath {
                path: "big.png".into(),
            },
            size_bytes: MAX_IMAGE_BYTES + 1,
        };
        let result = engine.describe_image(&attachment).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_transcribe_audio_wrong_type() {
        let engine = MediaEngine::new(MediaConfig::default());
        let attachment = MediaAttachment {
            media_type: MediaType::Image,
            mime_type: "image/png".into(),
            source: MediaSource::FilePath {
                path: "test.png".into(),
            },
            size_bytes: 1024,
        };
        let result = engine.transcribe_audio(&attachment).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_video_disabled() {
        let config = MediaConfig {
            video_description: false,
            ..Default::default()
        };
        let engine = MediaEngine::new(config);
        let attachment = MediaAttachment {
            media_type: MediaType::Video,
            mime_type: "video/mp4".into(),
            source: MediaSource::FilePath {
                path: "test.mp4".into(),
            },
            size_bytes: 1024,
        };
        let result = engine.describe_video(&attachment).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("disabled"));
    }

    #[test]
    fn test_detect_vision_provider_none() {
        // Which keys are set depends on the environment; the call must not panic.
        let _ = detect_vision_providers();
    }

    #[test]
    fn test_default_vision_models() {
        assert_eq!(
            default_vision_model("anthropic"),
            "claude-sonnet-4-20250514"
        );
        assert_eq!(default_vision_model("openai"), "gpt-4o");
        assert_eq!(default_vision_model("gemini"), "gemini-2.5-flash");
        assert_eq!(default_vision_model("unknown"), "unknown");
    }

    #[test]
    fn test_default_audio_models() {
        assert_eq!(default_audio_model("whisper-cpp"), "whisper.cpp");
        assert_eq!(default_audio_model("groq"), "whisper-large-v3-turbo");
        assert_eq!(default_audio_model("openai"), "whisper-1");
    }

    #[test]
    fn test_whisper_cpp_helpers_use_local_defaults() {
        let config = MediaConfig::default();
        assert!(!whisper_cpp_enabled(&config));
        assert_eq!(whisper_cpp_base_url(&config), DEFAULT_WHISPER_CPP_BASE_URL);
        assert_eq!(
            normalize_whisper_cpp_base_url(Some(format!("http://127.0.0.1:{}", 8_080))),
            DEFAULT_WHISPER_CPP_BASE_URL
        );
        assert_eq!(audio_extension("audio/webm"), "webm");
        assert_eq!(audio_extension("audio/mpeg"), "mp3");
    }

    #[tokio::test]
    async fn test_transcribe_audio_rejects_image_type() {
        let engine = MediaEngine::new(MediaConfig::default());
        let attachment = MediaAttachment {
            media_type: MediaType::Image,
            mime_type: "image/png".into(),
            source: MediaSource::FilePath {
                path: "test.png".into(),
            },
            size_bytes: 1024,
        };
        let result = engine.transcribe_audio(&attachment).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Expected audio"));
    }

    #[tokio::test]
    async fn test_transcribe_audio_no_provider() {
        // With no API keys set, should fail with provider error
        let engine = MediaEngine::new(MediaConfig::default());
        let attachment = MediaAttachment {
            media_type: MediaType::Audio,
            mime_type: "audio/webm".into(),
            source: MediaSource::FilePath {
                path: "test.webm".into(),
            },
            size_bytes: 1024,
        };
        let result = engine.transcribe_audio(&attachment).await;
        // Either fails with "No audio transcription provider" or file read error
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_transcribe_audio_url_source_rejected() {
        // URL source should be rejected
        let config = MediaConfig {
            audio_provider: Some("groq".to_string()),
            ..Default::default()
        };
        let engine = MediaEngine::new(config);
        let attachment = MediaAttachment {
            media_type: MediaType::Audio,
            mime_type: "audio/mpeg".into(),
            source: MediaSource::Url {
                url: "https://example.com/audio.mp3".into(),
            },
            size_bytes: 1024,
        };
        let result = engine.transcribe_audio(&attachment).await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("URL-based audio source not supported"));
    }

    #[tokio::test]
    async fn test_transcribe_audio_file_not_found() {
        let config = MediaConfig {
            audio_provider: Some("groq".to_string()),
            ..Default::default()
        };
        let engine = MediaEngine::new(config);
        let attachment = MediaAttachment {
            media_type: MediaType::Audio,
            mime_type: "audio/webm".into(),
            source: MediaSource::FilePath {
                path: "/nonexistent/path/audio.webm".into(),
            },
            size_bytes: 1024,
        };
        let result = engine.transcribe_audio(&attachment).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Failed to read audio file"));
    }
}
