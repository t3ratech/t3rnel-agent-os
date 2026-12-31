//! What a provider's "too many requests" reply says about when to come back.

use crate::llm_driver::LlmError;
use crate::llm_errors::extract_retry_delay;
use chrono::{DateTime, Utc};
use reqwest::header::HeaderMap;

/// How often a key whose daily quota is used up is asked again. Providers do not say when the day
/// ends for them, and the wait they give belongs to their limit per minute.
const DAILY_QUOTA_WAIT_MS: u64 = 60 * 60 * 1000;

/// Turn a 429 reply into an error that carries the wait it asks for. The caller decides whether to
/// wait or to use another key.
pub(crate) async fn rate_limited(reply: reqwest::Response) -> LlmError {
    let headers = reply.headers().clone();
    let body = reply.text().await.unwrap_or_default();
    LlmError::RateLimited {
        retry_after_ms: wait_ms(&headers, &body, Utc::now()),
    }
}

fn wait_ms(headers: &HeaderMap, body: &str, now: DateTime<Utc>) -> Option<u64> {
    let asked = from_headers(headers, now)
        .or_else(|| google_retry_delay(body))
        .or_else(|| extract_retry_delay(body));
    if is_daily_quota(body) {
        return Some(asked.unwrap_or(0).max(DAILY_QUOTA_WAIT_MS));
    }
    asked
}

/// `Retry-After` holds seconds or a date.
fn from_headers(headers: &HeaderMap, now: DateTime<Utc>) -> Option<u64> {
    let value = headers.get("retry-after")?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse::<f64>() {
        return seconds_to_ms(seconds);
    }
    let at = DateTime::parse_from_rfc2822(value).ok()?;
    let wait = at.with_timezone(&Utc) - now;
    Some(u64::try_from(wait.num_milliseconds()).unwrap_or(0))
}

/// Google puts `"retryDelay": "34.5s"` among the error's details.
fn google_retry_delay(body: &str) -> Option<u64> {
    let body: serde_json::Value = serde_json::from_str(body).ok()?;
    // A streaming call wraps the error in a list.
    let error = body.get("error").or_else(|| body.get(0)?.get("error"))?;
    error["details"]
        .as_array()?
        .iter()
        .find_map(|detail| {
            detail["retryDelay"]
                .as_str()?
                .strip_suffix('s')?
                .parse()
                .ok()
        })
        .and_then(seconds_to_ms)
}

fn seconds_to_ms(seconds: f64) -> Option<u64> {
    (seconds.is_finite() && seconds >= 0.0).then_some((seconds * 1000.0) as u64)
}

fn is_daily_quota(body: &str) -> bool {
    let body = body.to_ascii_lowercase();
    ["perday", "per day", "per_day", "daily"]
        .iter()
        .any(|word| body.contains(word))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn wait(header: Option<&str>, body: &str) -> Option<u64> {
        let mut headers = HeaderMap::new();
        if let Some(value) = header {
            headers.insert("retry-after", value.parse().unwrap());
        }
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        wait_ms(&headers, body, now)
    }

    #[test]
    fn the_header_gives_seconds_or_a_date() {
        assert_eq!(wait(Some("7"), ""), Some(7_000));
        assert_eq!(wait(Some("0.5"), ""), Some(500));
        let date = "Fri, 01 Jan 2027 00:00:30 GMT";
        assert_eq!(wait(Some(date), ""), Some(30_000));
        let past = "Thu, 31 Dec 2026 23:59:00 GMT";
        assert_eq!(wait(Some(past), ""), Some(0));
    }

    #[test]
    fn a_reply_that_does_not_say_stays_unknown() {
        assert_eq!(wait(None, ""), None);
        assert_eq!(wait(Some("soon"), "rate limit exceeded"), None);
        assert_eq!(wait(Some("-3"), ""), None);
        assert_eq!(wait(Some("NaN"), ""), None);
    }

    #[test]
    fn google_says_it_in_the_body_also_when_streaming() {
        let body = r#"{"error":{"details":[{"x":1},{"retryDelay":"34.5s"}]}}"#;
        assert_eq!(wait(None, body), Some(34_500));
        assert_eq!(wait(None, &format!("[{body}]")), Some(34_500));
    }

    #[test]
    fn a_used_up_day_is_not_asked_again_after_seconds() {
        let body = r#"{"error":{"details":[
            {"violations":[{"quotaId":"GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]},
            {"retryDelay":"12s"}]}}"#;
        assert_eq!(wait(None, body), Some(DAILY_QUOTA_WAIT_MS));
        assert_eq!(wait(Some("86400"), body), Some(86_400_000));
    }
}
