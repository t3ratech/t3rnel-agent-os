//! A provider used through all of the user's keys for it: when one runs out or is refused, the same
//! request goes out with the next.

use super::create_driver;
use crate::key_pool::{KeyPool, PooledKey};
use crate::llm_driver::{
    CompletionRequest, CompletionResponse, DriverConfig, LlmDriver, LlmError, StreamEvent,
};
use crate::llm_errors::{classify_error, names_a_refused_key, LlmErrorCategory};
use async_trait::async_trait;
use chrono::Utc;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use t3rnel_router::{Caller, Key, Next, Plan, Reply, Route, Secret, Storage, SwitchMode, Verdict};

/// How long a key without credit rests. Only the user can add some, so asking often is no use.
const NO_CREDIT_WAIT: Duration = Duration::from_secs(60 * 60);

/// Create a provider's driver over all its keys. `base` is the name of the first one. A provider
/// without keys in the pool gets its plain driver.
pub fn create_pooled_driver(
    config: &DriverConfig,
    base: &str,
    pool: &Arc<KeyPool>,
) -> Result<Arc<dyn LlmDriver>, LlmError> {
    if base.is_empty() || pool.keys(&config.provider, base).is_empty() {
        return create_driver(config);
    }
    Ok(Arc::new(PooledDriver {
        config: config.clone(),
        base: base.to_string(),
        pool: Arc::clone(pool),
        drivers: Mutex::new(HashMap::new()),
    }))
}

/// Send a request with one key, whatever was learned about it before and also when it is switched off.
/// What the reply shows about the key is remembered.
pub async fn test_key(
    config: &DriverConfig,
    mut key: PooledKey,
    pool: &Arc<KeyPool>,
    request: CompletionRequest,
) -> Result<CompletionResponse, LlmError> {
    let name = key.found.name.clone();
    pool.retry(&config.provider, &name)
        .map_err(|e| LlmError::MissingApiKey(e.to_string()))?;
    key.stored.key = Key::new(&name, key.stored.key.tier);
    let caller = Caller {
        mode: SwitchMode::Fixed { key: Some(name) },
        ..caller_of(&request)
    };
    let driver = PooledDriver {
        config: config.clone(),
        base: String::new(),
        pool: Arc::clone(pool),
        drivers: Mutex::new(HashMap::new()),
    };
    driver
        .send_with_a_key(caller, vec![key], request, |driver, request| async move {
            driver.complete(request).await
        })
        .await
}

fn caller_of(request: &CompletionRequest) -> Caller {
    Caller {
        id: request.call.caller_id().to_string(),
        ..Default::default()
    }
}

/// A key's value and the driver that was made with it.
type MadeDriver = (Secret, Arc<dyn LlmDriver>);

struct PooledDriver {
    config: DriverConfig,
    base: String,
    pool: Arc<KeyPool>,
    /// One driver per key, to keep its connections open between calls.
    drivers: Mutex<HashMap<String, MadeDriver>>,
}

impl PooledDriver {
    fn driver(&self, name: &str, value: &Secret) -> Result<Arc<dyn LlmDriver>, LlmError> {
        let mut drivers = self.drivers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((made_for, driver)) = drivers.get(name) {
            if made_for == value {
                return Ok(Arc::clone(driver));
            }
        }
        let driver = create_driver(&DriverConfig {
            api_key: Some(value.expose().to_string()),
            key_name: Some(name.to_string()),
            ..self.config.clone()
        })?;
        drivers.insert(name.to_string(), (value.clone(), Arc::clone(&driver)));
        Ok(driver)
    }

    async fn send_with_a_key<F, Sent>(
        &self,
        caller: Caller,
        keys: Vec<PooledKey>,
        request: CompletionRequest,
        send: F,
    ) -> Result<CompletionResponse, LlmError>
    where
        F: Fn(Arc<dyn LlmDriver>, CompletionRequest) -> Sent + Send,
        Sent: Future<Output = Result<CompletionResponse, LlmError>> + Send,
    {
        let route = Route {
            provider: self.config.provider.clone(),
            model: request.model.clone(),
            model_id: request.model.clone(),
            storage: Storage::DoesNotStore,
            // A pause is for one model unless the provider is known to count them together:
            // taking it for the whole key could rest a key that still works.
            limits_per_model: true,
            keys: Some(keys.iter().map(|key| key.stored.key.clone()).collect()),
        };
        let mut plan = Plan::new(&caller, vec![route]);
        let mut sent = false;
        let mut last_error = None;
        loop {
            let name = match plan.next(Utc::now()) {
                Next::Wait(wait) => {
                    tokio::time::sleep(wait).await;
                    continue;
                }
                Next::GiveUp(none) => {
                    // The provider's own words say more, unless the keys are the trouble.
                    if let Some(error) = last_error.filter(|e| !is_about_the_key(e)) {
                        return Err(error);
                    }
                    if !sent {
                        let (provider, model) = (&self.config.provider, &request.model);
                        request.call.skipped(provider, model, "no_key");
                    }
                    let wait = none.retry_at.map(|at| at - Utc::now());
                    return Err(LlmError::NoKeyAvailable {
                        message: none.to_string(),
                        retry_after_ms: wait
                            .map(|wait| u64::try_from(wait.num_milliseconds()).unwrap_or(0)),
                    });
                }
                Next::Send(candidate) => candidate.key.unwrap_or_default(),
            };
            let Some(key) = keys.iter().find(|key| key.found.name == name) else {
                return Err(LlmError::MissingApiKey(name));
            };
            let driver = self.driver(&name, &key.found.value)?;
            sent = true;
            let result = send(driver, request.clone()).await;
            let (verdict, change) = plan.report(reply_of(&result), Utc::now());
            if let Some(change) = change {
                self.pool.learn(&self.config.provider, &name, &change);
            }
            match (verdict, result) {
                (Verdict::Continue, Err(error)) => last_error = Some(error),
                (_, result) => return result,
            }
        }
    }
}

#[async_trait]
impl LlmDriver for PooledDriver {
    async fn complete(&self, request: CompletionRequest) -> Result<CompletionResponse, LlmError> {
        let caller = caller_of(&request);
        let keys = self.pool.keys(&self.config.provider, &self.base);
        self.send_with_a_key(caller, keys, request, |driver, request| async move {
            driver.complete(request).await
        })
        .await
    }

    async fn stream(
        &self,
        request: CompletionRequest,
        tx: tokio::sync::mpsc::Sender<StreamEvent>,
    ) -> Result<CompletionResponse, LlmError> {
        let caller = caller_of(&request);
        let keys = self.pool.keys(&self.config.provider, &self.base);
        self.send_with_a_key(caller, keys, request, |driver, request| {
            let tx = tx.clone();
            async move { driver.stream(request, tx).await }
        })
        .await
    }
}

fn is_about_the_key(error: &LlmError) -> bool {
    let reply = reply_to(error);
    matches!(reply, Reply::RateLimited { .. } | Reply::KeyRejected)
}

fn reply_of(result: &Result<CompletionResponse, LlmError>) -> Reply<'static> {
    match result {
        Ok(_) => Reply::Answered { served_model: None },
        Err(error) => reply_to(error),
    }
}

/// What an error says about the key it was sent with.
fn reply_to(error: &LlmError) -> Reply<'static> {
    match error {
        LlmError::RateLimited { retry_after_ms } => Reply::RateLimited {
            retry_after: retry_after_ms.map(Duration::from_millis),
        },
        LlmError::Api { status, message } => reply_to_status(*status, message),
        // Drivers use it for 401 and 403 alike, and a 403 can be about one model.
        LlmError::AuthenticationFailed(message) => reply_to_status(403, message),
        LlmError::Http(_)
        | LlmError::Parse(_)
        | LlmError::MissingApiKey(_)
        | LlmError::Overloaded { .. }
        | LlmError::ModelNotFound(_)
        | LlmError::CircuitOpen { .. }
        | LlmError::NoKeyAvailable { .. } => Reply::Unavailable,
    }
}

fn reply_to_status(status: u16, message: &str) -> Reply<'static> {
    // Being wrong here would retire a good key, so the words must be about the key.
    if status == 401 || names_a_refused_key(message) {
        return Reply::KeyRejected;
    }
    let error = classify_error(message, Some(status));
    match error.category {
        LlmErrorCategory::RateLimit => Reply::RateLimited {
            retry_after: error.suggested_delay_ms.map(Duration::from_millis),
        },
        LlmErrorCategory::Billing => Reply::RateLimited {
            retry_after: Some(NO_CREDIT_WAIT),
        },
        LlmErrorCategory::ContextOverflow | LlmErrorCategory::Format => Reply::InvalidRequest,
        LlmErrorCategory::Auth
        | LlmErrorCategory::Overloaded
        | LlmErrorCategory::Timeout
        | LlmErrorCategory::ModelNotFound => Reply::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call_record::CallScope;
    use std::io::{Read, Write};
    use t3rnel_extensions::credentials::CredentialResolver;
    use t3rnel_memory::llm_calls::{CallFilter, CallerKind};
    use t3rnel_memory::llm_keys::KeySettings;
    use t3rnel_memory::MemorySubstrate;
    use t3rnel_router::KeyState;
    use t3rnel_types::message::Message;

    const BASE: &str = "SWITCHTEST_API_KEY";
    const ANSWER: &str = r#"{"choices":[{"index":0,"finish_reason":"stop",
        "message":{"role":"assistant","content":"answered"}}],
        "usage":{"prompt_tokens":3,"completion_tokens":2}}"#;

    /// A provider that replies by key: `(key value, status, extra header, body)`.
    type Script = Vec<(&'static str, u16, &'static str, &'static str)>;

    struct Provider {
        url: String,
        /// Key values in the order they were used.
        used: Arc<Mutex<Vec<String>>>,
    }

    fn provider(script: Script) -> Provider {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let used = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&used);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let head_and_body = read_request(&mut stream);
                let key = head_and_body
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("authorization: bearer ")
                            .map(str::to_string)
                    })
                    .unwrap_or_default();
                let (_, status, header, body) = script
                    .iter()
                    .find(|(value, ..)| *value == key)
                    .copied()
                    .unwrap_or(("", 500, "", "{}"));
                seen.lock().unwrap().push(key);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{header}\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Provider { url, used }
    }

    fn read_request(stream: &mut std::net::TcpStream) -> String {
        let mut request = Vec::new();
        let mut part = [0u8; 4096];
        loop {
            let read = stream.read(&mut part).unwrap_or(0);
            request.extend_from_slice(&part[..read]);
            let text = String::from_utf8_lossy(&request).into_owned();
            let length = text
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let complete = text
                .find("\r\n\r\n")
                .is_some_and(|end| request.len() >= end + 4 + length);
            if read == 0 || complete {
                return text;
            }
        }
    }

    struct Fixture {
        folder: tempfile::TempDir,
        memory: MemorySubstrate,
        pool: Arc<KeyPool>,
        driver: Arc<dyn LlmDriver>,
        provider: Provider,
    }

    impl Fixture {
        fn new(keys: &str, script: Script) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let path = folder.path().join(".env");
            std::fs::write(&path, keys).unwrap();
            let memory = MemorySubstrate::open_in_memory(0.1).unwrap();
            let credentials = CredentialResolver::new(None, &[&path]);
            let pool = Arc::new(KeyPool::new(
                Arc::new(Mutex::new(credentials)),
                memory.llm_keys(),
            ));
            let provider = provider(script);
            let config = DriverConfig {
                provider: "switchtest".to_string(),
                api_key: None,
                key_name: None,
                base_url: Some(provider.url.clone()),
                skip_permissions: true,
                subprocess_timeout_secs: None,
            };
            let driver = create_pooled_driver(&config, BASE, &pool).unwrap();
            Self {
                folder,
                memory,
                pool,
                driver,
                provider,
            }
        }

        fn request(&self) -> CompletionRequest {
            let caller = t3rnel_memory::llm_calls::Caller::new(CallerKind::Agent, "writer");
            let scope = CallScope::new(self.memory.llm_calls().recorder(), caller);
            CompletionRequest {
                model: "m1".to_string(),
                messages: vec![Message::user("hello")],
                tools: vec![],
                max_tokens: 16,
                temperature: 0.0,
                system: None,
                thinking: None,
                reasoning_effort: None,
                call: scope.request("m1"),
            }
        }

        async fn ask(&self) -> Result<String, LlmError> {
            let answer = self.driver.complete(self.request()).await;
            answer.map(|response| response.text())
        }

        fn used(&self) -> Vec<String> {
            std::mem::take(&mut self.provider.used.lock().unwrap())
        }

        /// `(key name, status)` of every recorded attempt, oldest first.
        fn record(&self) -> Vec<(String, String)> {
            let calls = self.memory.llm_calls();
            assert!(calls.recorder().flush(Duration::from_secs(10)));
            let mut rows = calls.recent(&CallFilter::default(), 100).unwrap();
            rows.reverse();
            rows.into_iter()
                .map(|row| (row.key_name.unwrap_or_default(), row.status))
                .collect()
        }
    }

    const TWO: &str = "SWITCHTEST_API_KEY=k1\nSWITCHTEST_API_KEY_2=k2\n";

    #[tokio::test]
    async fn a_used_up_key_hands_over_at_once_and_is_left_alone_after_that() {
        let test = Fixture::new(TWO, vec![("k1", 429, "", "{}"), ("k2", 200, "", ANSWER)]);
        assert_eq!(test.ask().await.unwrap(), "answered");
        assert_eq!(
            test.used(),
            ["k1", "k2"],
            "one try each, no retries between"
        );
        assert_eq!(test.ask().await.unwrap(), "answered");
        assert_eq!(test.used(), ["k2"], "the first key is resting");
        let row = |key: &str, status: &str| (key.to_string(), status.to_string());
        assert_eq!(
            test.record(),
            [
                row(BASE, "rate_limited"),
                row("SWITCHTEST_API_KEY_2", "ok"),
                row("SWITCHTEST_API_KEY_2", "ok"),
            ]
        );
    }

    #[tokio::test]
    async fn a_refused_key_is_marked_and_a_new_value_brings_it_back() {
        let refused = r#"{"error":{"message":"Incorrect API key provided"}}"#;
        let script = vec![
            ("k1", 401, "", refused),
            ("k2", 200, "", ANSWER),
            ("new", 200, "", ANSWER),
        ];
        let test = Fixture::new(TWO, script);
        assert_eq!(test.ask().await.unwrap(), "answered");
        assert_eq!(
            test.pool.keys("switchtest", BASE)[0].stored.key.state,
            KeyState::Rejected
        );
        test.used();
        let lines = "SWITCHTEST_API_KEY=new\nSWITCHTEST_API_KEY_2=k2\n";
        std::fs::write(test.folder.path().join(".env"), lines).unwrap();
        assert_eq!(test.ask().await.unwrap(), "answered");
        assert_eq!(test.used(), ["new"]);
        assert_eq!(
            test.pool.keys("switchtest", BASE)[0].stored.key.state,
            KeyState::Working
        );
    }

    #[tokio::test]
    async fn a_third_key_added_while_running_answers_the_next_call() {
        let script = vec![
            ("k1", 429, "", "{}"),
            ("k2", 429, "", "{}"),
            ("k3", 200, "", ANSWER),
        ];
        let test = Fixture::new(TWO, script);
        assert!(test.ask().await.is_err());
        let lines = format!("{TWO}SWITCHTEST_API_KEY_3=k3\n");
        std::fs::write(test.folder.path().join(".env"), lines).unwrap();
        test.used();
        assert_eq!(test.ask().await.unwrap(), "answered");
        assert_eq!(test.used(), ["k3"]);
    }

    #[tokio::test]
    async fn when_no_key_is_left_the_error_names_them_and_the_time() {
        let test = Fixture::new(
            TWO,
            vec![
                ("k1", 429, "retry-after: 900\r\n", "{}"),
                ("k2", 429, "retry-after: 600\r\n", "{}"),
            ],
        );
        let error = test.ask().await.unwrap_err();
        let LlmError::NoKeyAvailable {
            message,
            retry_after_ms: Some(wait),
        } = &error
        else {
            panic!("unexpected: {error}");
        };
        assert!(message.contains("SWITCHTEST_API_KEY for m1"), "{message}");
        assert!(message.contains("SWITCHTEST_API_KEY_2 for m1"), "{message}");
        assert!((500_000..=600_000).contains(wait), "{wait}");
        assert!(!error.to_string().contains("k1"));

        test.used();
        assert!(test.ask().await.is_err());
        assert!(test.used().is_empty(), "nothing is sent while both rest");
        let last = test.record().pop().unwrap();
        assert_eq!(last, (String::new(), "skipped".to_string()));
    }

    #[tokio::test]
    async fn a_bad_request_is_not_tried_with_other_keys() {
        let body = r#"{"error":{"message":"messages: invalid format"}}"#;
        let test = Fixture::new(TWO, vec![("k1", 400, "", body), ("k2", 200, "", ANSWER)]);
        let error = test.ask().await.unwrap_err();
        assert!(
            matches!(error, LlmError::Api { status: 400, .. }),
            "{error}"
        );
        assert_eq!(test.used(), ["k1"]);
    }

    #[tokio::test]
    async fn a_switched_off_or_reserved_key_is_not_used() {
        let test = Fixture::new(TWO, vec![("k1", 200, "", ANSWER), ("k2", 200, "", ANSWER)]);
        let off = KeySettings {
            enabled: Some(false),
            ..Default::default()
        };
        test.pool.update(BASE, &off).unwrap();
        assert_eq!(test.ask().await.unwrap(), "answered");
        assert_eq!(test.used(), ["k2"]);
        let reserved = KeySettings {
            reserved_for: Some(vec!["videos".to_string()]),
            ..Default::default()
        };
        test.pool.update("SWITCHTEST_API_KEY_2", &reserved).unwrap();
        let error = test.ask().await.unwrap_err();
        assert!(error.to_string().contains("reserved"), "{error}");
        assert!(test.used().is_empty());
    }

    #[tokio::test]
    async fn testing_a_key_tries_that_one_even_when_it_was_rejected_or_is_off() {
        let test = Fixture::new(TWO, vec![("k1", 200, "", ANSWER), ("k2", 200, "", ANSWER)]);
        let off = KeySettings {
            enabled: Some(false),
            ..Default::default()
        };
        let name = "SWITCHTEST_API_KEY_2";
        test.pool.keys("switchtest", BASE);
        test.pool.update(name, &off).unwrap();
        test.pool
            .learn("switchtest", name, &t3rnel_router::KeyChange::Rejected);
        let config = DriverConfig {
            provider: "switchtest".to_string(),
            api_key: None,
            key_name: None,
            base_url: Some(test.provider.url.clone()),
            skip_permissions: true,
            subprocess_timeout_secs: None,
        };
        let key = test.pool.keys("switchtest", BASE).pop().unwrap();
        let answer = test_key(&config, key, &test.pool, test.request()).await;
        assert_eq!(answer.unwrap().text(), "answered");
        assert_eq!(test.used(), ["k2"]);
        let after = test.pool.keys("switchtest", BASE).pop().unwrap().stored.key;
        assert_eq!(after.state, KeyState::Working);
        assert!(!after.enabled, "testing does not switch it on");
    }

    #[tokio::test]
    async fn the_only_key_is_tried_twice_before_it_rests() {
        let one = "SWITCHTEST_API_KEY=k1\n";
        let test = Fixture::new(one, vec![("k1", 429, "", "{}")]);
        assert!(test.ask().await.is_err());
        assert_eq!(test.used(), ["k1", "k1"]);
    }

    #[test]
    fn only_words_about_the_key_retire_it() {
        let rejected = |status, message| reply_to_status(status, message) == Reply::KeyRejected;
        assert!(rejected(401, ""));
        assert!(rejected(
            400,
            "API key not valid. Please pass a valid API key."
        ));
        assert!(rejected(403, "Consumer 'api_key:x' has been suspended."));
        assert!(rejected(403, "Your API key was reported as leaked."));
        assert!(!rejected(403, ""));
        assert!(!rejected(403, "You are not allowed to use this model"));
        assert!(!rejected(403, "Model access unauthorized for this account"));
        assert!(!rejected(404, "model not found"));
    }

    #[test]
    fn a_key_without_credit_rests_so_that_the_next_one_can_help() {
        let rests = Reply::RateLimited {
            retry_after: Some(NO_CREDIT_WAIT),
        };
        assert_eq!(reply_to_status(402, "Insufficient credits"), rests);
    }
}
