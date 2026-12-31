//! Turns AI requests into rows of the call record, one per attempt.
//!
//! A [`CallScope`] says who is calling. It gives each request a [`CallContext`], which travels inside
//! the request, so retries and fallbacks share one request id and one attempt counter however the
//! request is cloned. [`RecordedDriver`] wraps every provider driver and writes the attempt when it
//! ends, including when it is cancelled half way.

use crate::llm_driver::{CompletionRequest, CompletionResponse, LlmDriver, LlmError, StreamEvent};
use crate::llm_errors::{classify_error, LlmErrorCategory};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use t3rnel_memory::llm_calls::{CallAttempt, CallRecorder, CallStatus, Caller};
use t3rnel_types::message::TokenUsage;
use tokio::time::Instant;

/// Who is calling and where to record it. The default records nothing.
#[derive(Clone, Default)]
pub struct CallScope(Option<(CallRecorder, Caller)>);

impl CallScope {
    pub fn new(recorder: &CallRecorder, caller: Caller) -> Self {
        Self(Some((recorder.clone(), caller)))
    }

    /// Start a new request for a model.
    pub fn request(&self, model: &str) -> CallContext {
        CallContext {
            request: self.0.as_ref().map(|(recorder, caller)| {
                Arc::new(Request {
                    recorder: recorder.clone(),
                    caller: caller.clone(),
                    id: uuid::Uuid::new_v4().to_string(),
                    model: model.to_string(),
                    attempts: AtomicU32::new(0),
                })
            }),
            ..Default::default()
        }
    }
}

struct Request {
    recorder: CallRecorder,
    caller: Caller,
    id: String,
    model: String,
    attempts: AtomicU32,
}

/// The part of a request that identifies it in the call record. The default records nothing.
#[derive(Clone, Default)]
pub struct CallContext {
    request: Option<Arc<Request>>,
    deadline: Option<Instant>,
    attempt: Option<Arc<Attempt>>,
}

impl std::fmt::Debug for CallContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let id = self.request.as_ref().map(|request| request.id.as_str());
        f.debug_tuple("CallContext").field(&id).finish()
    }
}

impl CallContext {
    /// Who is calling; empty when nothing is recorded.
    pub(crate) fn caller_id(&self) -> &str {
        self.request
            .as_ref()
            .map_or("", |request| &request.caller.id)
    }

    /// Note that the call will be abandoned after `limit`, so that being cut off then is recorded as
    /// a timeout and not as a cancellation. An earlier deadline stays.
    pub fn limit_to(&mut self, limit: Duration) {
        let deadline = Instant::now() + limit;
        self.deadline = Some(self.deadline.map_or(deadline, |set| set.min(deadline)));
    }

    /// Record a provider that was passed over without being called.
    pub fn skipped(&self, provider: &str, model: &str, reason: &'static str) {
        if let Some(request) = &self.request {
            request.write(Row {
                number: request.next_number(),
                ts: Utc::now(),
                provider,
                key_name: None,
                model,
                served_model: None,
                latency: None,
                outcome: Outcome::failed(CallStatus::Skipped, reason),
            });
        }
    }

    /// A driver calls this before each HTTP request it sends. If an earlier one was refused, that
    /// one becomes a row of its own.
    pub fn sending(&self) {
        if let Some(attempt) = &self.attempt {
            attempt.sending();
        }
    }

    /// A driver calls this with the status of each HTTP reply.
    pub fn replied(&self, status: u16) {
        if (200..300).contains(&status) {
            return;
        }
        if let Some(attempt) = &self.attempt {
            if let Some(open) = attempt.state().open.as_mut() {
                open.refused = Some((status, Instant::now()));
            }
        }
    }

    /// A driver calls this when the reply names the model that answered.
    pub fn served_by(&self, model: &str) {
        if let Some(attempt) = &self.attempt {
            let mut state = attempt.state();
            if !model.is_empty() && state.served_model.as_deref() != Some(model) {
                state.served_model = Some(model.to_string());
            }
        }
    }

    /// Record a call that is sent without a driver.
    pub(crate) async fn record(
        &self,
        provider: &str,
        key_name: Option<&str>,
        model: &str,
        send: impl std::future::Future<Output = Result<(), LlmError>>,
    ) -> Result<(), LlmError> {
        let attempt = self.begin(provider, key_name, model);
        let result = send.await;
        if let Some(attempt) = attempt {
            attempt.finish(Outcome::of(&result, None));
        }
        result
    }

    fn begin(&self, provider: &str, key_name: Option<&str>, model: &str) -> Option<Arc<Attempt>> {
        let request = Arc::clone(self.request.as_ref()?);
        let open = Open::new(&request);
        Some(Arc::new(Attempt {
            request,
            provider: provider.to_string(),
            key_name: key_name.map(str::to_string),
            model: model.to_string(),
            deadline: self.deadline,
            state: Mutex::new(State {
                open: Some(open),
                served_model: None,
            }),
        }))
    }
}

struct Outcome {
    status: CallStatus,
    error_class: Option<&'static str>,
    usage: Option<TokenUsage>,
}

impl Outcome {
    fn failed(status: CallStatus, class: &'static str) -> Self {
        Self {
            status,
            error_class: Some(class),
            usage: None,
        }
    }

    fn of<T>(result: &Result<T, LlmError>, usage: Option<TokenUsage>) -> Self {
        match result {
            Ok(_) => Self {
                status: CallStatus::Ok,
                error_class: None,
                // Drivers report zero when the provider sent no usage: that is unknown, not free.
                usage: usage.filter(|usage| usage.total() > 0),
            },
            Err(error) => {
                let (status, class) = classify(error);
                Self::failed(status, class)
            }
        }
    }

    fn of_reply(result: &Result<CompletionResponse, LlmError>) -> Self {
        Self::of(result, result.as_ref().ok().map(|response| response.usage))
    }
}

struct Row<'a> {
    number: u32,
    ts: DateTime<Utc>,
    provider: &'a str,
    key_name: Option<&'a str>,
    model: &'a str,
    served_model: Option<String>,
    latency: Option<Duration>,
    outcome: Outcome,
}

impl Request {
    fn next_number(&self) -> u32 {
        self.attempts.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn write(&self, row: Row<'_>) {
        self.recorder.record(CallAttempt {
            request_id: self.id.clone(),
            attempt: row.number,
            ts: row.ts,
            caller: self.caller.clone(),
            provider: row.provider.to_string(),
            key_name: row.key_name.map(str::to_string),
            requested_model: self.model.clone(),
            model: row.model.to_string(),
            served_model: row.served_model,
            status: row.outcome.status,
            input_tokens: row.outcome.usage.map(|usage| usage.input_tokens),
            output_tokens: row.outcome.usage.map(|usage| usage.output_tokens),
            latency_ms: row.latency.map(|latency| latency.as_millis() as u64),
            error_class: row.outcome.error_class,
        });
    }
}

/// A call to one driver. The driver may send several HTTP requests; each becomes a row.
struct Attempt {
    request: Arc<Request>,
    provider: String,
    key_name: Option<String>,
    model: String,
    deadline: Option<Instant>,
    state: Mutex<State>,
}

struct State {
    open: Option<Open>,
    served_model: Option<String>,
}

/// An HTTP request whose row is not written yet.
struct Open {
    number: u32,
    ts: DateTime<Utc>,
    started: Instant,
    /// Set when the provider refused it: the HTTP status and when it arrived.
    refused: Option<(u16, Instant)>,
}

impl Open {
    fn new(request: &Request) -> Self {
        Self {
            number: request.next_number(),
            ts: Utc::now(),
            started: Instant::now(),
            refused: None,
        }
    }
}

impl Attempt {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sending(&self) {
        let mut state = self.state();
        let refused = state.open.as_ref().and_then(|open| open.refused);
        if let Some((status, at)) = refused {
            let (status, class) = classify_status(status);
            self.close(&mut state, at, Outcome::failed(status, class));
            state.open = Some(Open::new(&self.request));
        }
    }

    fn finish(&self, outcome: Outcome) {
        self.close(&mut self.state(), Instant::now(), outcome);
    }

    fn close(&self, state: &mut State, ended: Instant, outcome: Outcome) {
        if let Some(open) = state.open.take() {
            self.request.write(Row {
                number: open.number,
                ts: open.ts,
                provider: &self.provider,
                key_name: self.key_name.as_deref(),
                model: &self.model,
                served_model: state.served_model.take(),
                latency: Some(ended.saturating_duration_since(open.started)),
                outcome,
            });
        }
    }
}

impl Drop for Attempt {
    /// Still open here means that nobody waited for the answer.
    fn drop(&mut self) {
        let mut state = self.state();
        let Some(refused) = state.open.as_ref().map(|open| open.refused) else {
            return;
        };
        let now = Instant::now();
        let (ended, (status, class)) = match refused {
            Some((status, at)) => (at, classify_status(status)),
            None if self.deadline.is_some_and(|deadline| now >= deadline) => {
                (now, (CallStatus::Timeout, "timeout"))
            }
            None => (now, (CallStatus::Error, "cancelled")),
        };
        self.close(&mut state, ended, Outcome::failed(status, class));
    }
}

/// Map an error to a status and a fixed word. The message is read but never recorded.
fn classify(error: &LlmError) -> (CallStatus, &'static str) {
    match error {
        LlmError::RateLimited { .. } => (CallStatus::RateLimited, "rate_limit"),
        LlmError::Overloaded { .. } => (CallStatus::Overloaded, "overloaded"),
        LlmError::AuthenticationFailed(_) => (CallStatus::RejectedKey, "auth"),
        LlmError::MissingApiKey(_) => (CallStatus::RejectedKey, "missing_key"),
        LlmError::ModelNotFound(_) => (CallStatus::InvalidRequest, "model_not_found"),
        LlmError::CircuitOpen { .. } => (CallStatus::Skipped, "circuit_open"),
        LlmError::NoKeyAvailable { .. } => (CallStatus::Skipped, "no_key"),
        LlmError::Parse(_) => (CallStatus::Error, "bad_reply"),
        LlmError::Http(message) => match classify_error(message, None).category {
            LlmErrorCategory::Timeout => (CallStatus::Timeout, "timeout"),
            _ => (CallStatus::Error, "network"),
        },
        LlmError::Api { status, message } => match status {
            503 | 529 => (CallStatus::Overloaded, "overloaded"),
            408 | 504 => (CallStatus::Timeout, "timeout"),
            500..=599 => (CallStatus::Error, "server_error"),
            _ => match classify_error(message, Some(*status)).category {
                LlmErrorCategory::RateLimit => (CallStatus::RateLimited, "rate_limit"),
                LlmErrorCategory::Billing => (CallStatus::RateLimited, "billing"),
                LlmErrorCategory::Overloaded => (CallStatus::Overloaded, "overloaded"),
                LlmErrorCategory::Timeout => (CallStatus::Timeout, "timeout"),
                LlmErrorCategory::Auth => (CallStatus::RejectedKey, "auth"),
                LlmErrorCategory::ContextOverflow => {
                    (CallStatus::InvalidRequest, "context_overflow")
                }
                LlmErrorCategory::ModelNotFound => (CallStatus::InvalidRequest, "model_not_found"),
                LlmErrorCategory::Format => (CallStatus::InvalidRequest, "bad_request"),
            },
        },
    }
}

fn classify_status(status: u16) -> (CallStatus, &'static str) {
    classify(&LlmError::Api {
        status,
        message: String::new(),
    })
}

/// A provider driver whose attempts are recorded.
pub struct RecordedDriver {
    inner: Arc<dyn LlmDriver>,
    provider: String,
    key_name: Option<String>,
}

impl RecordedDriver {
    pub fn new(
        inner: Arc<dyn LlmDriver>,
        provider: impl Into<String>,
        key_name: Option<String>,
    ) -> Self {
        Self {
            inner,
            provider: provider.into(),
            key_name,
        }
    }

    fn begin(&self, request: &mut CompletionRequest) -> Option<Arc<Attempt>> {
        let attempt = request
            .call
            .begin(&self.provider, self.key_name.as_deref(), &request.model);
        request.call.attempt = attempt.clone();
        attempt
    }
}

#[async_trait]
impl LlmDriver for RecordedDriver {
    async fn complete(
        &self,
        mut request: CompletionRequest,
    ) -> Result<CompletionResponse, LlmError> {
        let attempt = self.begin(&mut request);
        let result = self.inner.complete(request).await;
        if let Some(attempt) = attempt {
            attempt.finish(Outcome::of_reply(&result));
        }
        result
    }

    async fn stream(
        &self,
        mut request: CompletionRequest,
        tx: tokio::sync::mpsc::Sender<StreamEvent>,
    ) -> Result<CompletionResponse, LlmError> {
        let attempt = self.begin(&mut request);
        let result = self.inner.stream(request, tx).await;
        if let Some(attempt) = attempt {
            attempt.finish(Outcome::of_reply(&result));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::fallback::{FallbackDriver, FallbackEntry};
    use t3rnel_memory::llm_calls::{CallFilter, CallerKind, StoredCall};
    use t3rnel_memory::MemorySubstrate;
    use t3rnel_types::message::{ContentBlock, Message, StopReason};

    /// Plays a list of HTTP statuses the way a real driver does, then answers, fails or hangs.
    struct Scripted {
        refusals: Vec<u16>,
        then: Then,
    }

    enum Then {
        Answer(TokenUsage),
        Fail(fn() -> LlmError),
        Hang,
    }

    #[async_trait]
    impl LlmDriver for Scripted {
        async fn complete(
            &self,
            request: CompletionRequest,
        ) -> Result<CompletionResponse, LlmError> {
            for status in &self.refusals {
                request.call.sending();
                request.call.replied(*status);
            }
            request.call.sending();
            match &self.then {
                Then::Answer(usage) => {
                    request.call.replied(200);
                    request.call.served_by("big-v2");
                    Ok(CompletionResponse {
                        content: vec![ContentBlock::Text {
                            text: "hello".to_string(),
                            provider_metadata: None,
                        }],
                        stop_reason: StopReason::EndTurn,
                        tool_calls: vec![],
                        usage: *usage,
                    })
                }
                Then::Fail(error) => Err(error()),
                Then::Hang => std::future::pending().await,
            }
        }
    }

    fn driver(provider: &str, refusals: &[u16], then: Then) -> Arc<dyn LlmDriver> {
        let inner = Scripted {
            refusals: refusals.to_vec(),
            then,
        };
        let key = format!("{}_API_KEY", provider.to_uppercase());
        Arc::new(RecordedDriver::new(Arc::new(inner), provider, Some(key)))
    }

    const USED: Then = Then::Answer(TokenUsage {
        input_tokens: 11,
        output_tokens: 4,
    });

    fn memory() -> MemorySubstrate {
        MemorySubstrate::open_in_memory(0.1).unwrap()
    }

    fn request(memory: &MemorySubstrate) -> CompletionRequest {
        let caller = Caller::new(CallerKind::Agent, "demo");
        CompletionRequest {
            model: "big".to_string(),
            messages: vec![Message::user("a private question")],
            tools: vec![],
            max_tokens: 16,
            temperature: 0.0,
            system: None,
            thinking: None,
            reasoning_effort: None,
            call: CallScope::new(memory.llm_calls().recorder(), caller).request("big"),
        }
    }

    /// Everything recorded, in attempt order.
    fn recorded(memory: &MemorySubstrate) -> Vec<StoredCall> {
        let calls = memory.llm_calls();
        assert!(calls.recorder().flush(Duration::from_secs(10)));
        let mut rows = calls.recent(&CallFilter::default(), 100).unwrap();
        rows.sort_by_key(|row| row.attempt);
        rows
    }

    #[tokio::test]
    async fn a_forced_fallback_gives_one_row_per_attempt_under_one_request() {
        let memory = memory();
        let limited = Then::Fail(|| LlmError::RateLimited {
            retry_after_ms: Some(1),
        });
        let chain = FallbackDriver::with_entries_and_health_tracker(
            vec![
                FallbackEntry::new(driver("acme", &[], limited), "acme", ""),
                FallbackEntry::new(driver("beta", &[], USED), "beta", "small"),
            ],
            None,
        );
        chain.complete(request(&memory)).await.unwrap();

        let rows = recorded(&memory);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].request_id, rows[1].request_id);
        assert_eq!((rows[0].attempt, rows[1].attempt), (1, 2));

        assert_eq!(rows[0].status, "rate_limited");
        assert_eq!(rows[0].provider, "acme");
        assert_eq!(rows[0].model, "big");
        assert_eq!(rows[0].input_tokens, None);

        assert_eq!(rows[1].status, "ok");
        assert_eq!(rows[1].key_name.as_deref(), Some("BETA_API_KEY"));
        assert_eq!(rows[1].requested_model, "big", "what the caller asked for");
        assert_eq!(rows[1].model, "small", "what it got");
        assert_eq!(rows[1].served_model.as_deref(), Some("big-v2"));
        assert_eq!(rows[1].input_tokens, Some(11));
        assert_eq!(rows[1].output_tokens, Some(4));
    }

    #[tokio::test]
    async fn refusals_that_a_driver_retries_by_itself_are_recorded_too() {
        let memory = memory();
        driver("acme", &[429, 503, 400], USED)
            .complete(request(&memory))
            .await
            .unwrap();
        let statuses: Vec<String> = recorded(&memory)
            .into_iter()
            .map(|row| row.status)
            .collect();
        assert_eq!(
            statuses,
            ["rate_limited", "overloaded", "invalid_request", "ok"]
        );
    }

    #[tokio::test]
    async fn streaming_is_recorded_like_a_plain_call() {
        let memory = memory();
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        driver("acme", &[429], USED)
            .stream(request(&memory), tx)
            .await
            .unwrap();
        let rows = recorded(&memory);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].status, "ok");
        assert_eq!(rows[1].output_tokens, Some(4));
    }

    #[tokio::test]
    async fn an_answer_without_usage_has_unknown_tokens() {
        let memory = memory();
        driver("acme", &[], Then::Answer(TokenUsage::default()))
            .complete(request(&memory))
            .await
            .unwrap();
        let rows = recorded(&memory);
        assert_eq!(rows[0].status, "ok");
        assert_eq!((rows[0].input_tokens, rows[0].cost_usd), (None, None));
    }

    #[tokio::test]
    async fn being_cut_off_is_a_timeout_only_at_the_deadline() {
        let wait = Duration::from_millis(30);
        let hanging = driver("acme", &[], Then::Hang);

        let timed_out = memory();
        let mut late = request(&timed_out);
        late.call.limit_to(wait);
        let result = tokio::time::timeout(wait, hanging.complete(late)).await;
        assert!(result.is_err());
        assert_eq!(recorded(&timed_out)[0].status, "timeout");

        let cancelled = memory();
        let mut stopped = request(&cancelled);
        stopped.call.limit_to(Duration::from_secs(60));
        let result = tokio::time::timeout(wait, hanging.complete(stopped)).await;
        assert!(result.is_err());
        let rows = recorded(&cancelled);
        assert_eq!(rows[0].status, "error");
        assert_eq!(rows[0].error_class.as_deref(), Some("cancelled"));
    }

    #[tokio::test]
    async fn a_request_without_a_scope_records_nothing_and_still_works() {
        let memory = memory();
        let mut request = request(&memory);
        request.call = CallContext::default();
        request.call.skipped("acme", "big", "circuit_open");
        driver("acme", &[429], USED)
            .complete(request)
            .await
            .unwrap();
        assert!(recorded(&memory).is_empty());
    }

    #[test]
    fn causes_are_fixed_words_and_never_the_provider_text() {
        let api = |status, message: &str| {
            classify(&LlmError::Api {
                status,
                message: message.to_string(),
            })
        };
        assert_eq!(api(401, "no"), (CallStatus::RejectedKey, "auth"));
        assert_eq!(
            api(400, "API key not valid. Please pass a valid API key."),
            (CallStatus::RejectedKey, "auth")
        );
        assert_eq!(api(402, "pay"), (CallStatus::RateLimited, "billing"));
        assert_eq!(api(429, ""), (CallStatus::RateLimited, "rate_limit"));
        assert_eq!(api(400, ""), (CallStatus::InvalidRequest, "bad_request"));
        assert_eq!(api(500, ""), (CallStatus::Error, "server_error"));
        assert_eq!(api(504, ""), (CallStatus::Timeout, "timeout"));

        let http = |message: &str| classify(&LlmError::Http(message.to_string()));
        assert_eq!(
            http("request timed out after 25s"),
            (CallStatus::Timeout, "timeout")
        );
        assert_eq!(http("unexpected end of file").0, CallStatus::Error);
    }
}
