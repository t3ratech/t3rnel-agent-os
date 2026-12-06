// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Zernio inbox: reading the comments on our posts, replying, liking and
//! reading post metrics. Reply and reaction calls are not billed by Zernio
//! (only DMs are), so this stays inside the free tier.
//!
//! The parsers are pure and tolerant: a field that is missing is `null`, never
//! a guess. Writes carry an `Idempotency-Key`, so a retry after a lost response
//! cannot post the same reply twice.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::zernio::ZernioProvider;
use crate::error::{SocialError, SocialResult};
use crate::provider::Credential;
use crate::types::{ActKind, ReadKind, SocialAccount};

/// Turn a non-success Zernio answer into the error the fabric understands.
/// `critical` is true for a reply, which is public; a like that is refused for a
/// reason about that one comment (private, deleted, unsupported) must never be
/// mistaken for a block on the whole account.
pub(crate) fn api_error(status: u16, body: &Value, retry_after: Option<u32>, critical: bool) -> SocialError {
    let code = body.get("code").and_then(Value::as_str).unwrap_or("");
    let msg = body
        .get("error")
        .or_else(|| body.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("unknown error");
    let detail = format!("zernio HTTP {status} {code}: {msg}");
    let reconnect = code.contains("reconnect") || code.contains("invalid_credentials") || code.contains("token");
    match status {
        429 => SocialError::RateLimited(retry_after.unwrap_or(60)),
        401 => SocialError::AuthFailed(detail),
        // A plan limit on a read or a like is a fact about that feature, not about
        // the account; on a public reply it stops everything, as billing would.
        402 if critical => SocialError::PlatformError(format!("{detail} payment_required")),
        402 => SocialError::InvalidConfig(detail),
        403 if reconnect || critical => SocialError::AuthFailed(detail),
        // The platform does not offer this on this account type: a fact about
        // the call, not a danger sign.
        400 | 403 | 404 | 405 | 409 | 422 => SocialError::InvalidConfig(detail),
        _ => SocialError::PlatformError(detail),
    }
}

fn s(v: &Value, key: &str) -> Value {
    v.get(key).cloned().unwrap_or(Value::Null)
}

/// `GET /inbox/comments` → the posts that have comments.
pub(crate) fn parse_commented_posts(body: &Value) -> Value {
    let rows = body.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    let posts: Vec<Value> = rows
        .iter()
        .filter(|r| r.get("isAd").and_then(Value::as_bool) != Some(true))
        .map(|r| {
            json!({
                "id": s(r, "id"),
                "account_id": s(r, "accountId"),
                "platform": s(r, "platform"),
                "comment_count": r.get("commentCount").and_then(Value::as_u64).unwrap_or(0),
                "like_count": s(r, "likeCount"),
                "permalink": s(r, "permalink"),
                "created": s(r, "createdTime"),
                "text": r.get("content").and_then(Value::as_str).map(|t| t.chars().take(280).collect::<String>()),
            })
        })
        .collect();
    json!({
        "posts": posts,
        "has_more": body.pointer("/pagination/hasMore").and_then(Value::as_bool).unwrap_or(false),
        "next_cursor": body.pointer("/pagination/nextCursor").cloned().unwrap_or(Value::Null),
        "accounts_failed": body.pointer("/meta/accountsFailed").and_then(Value::as_u64).unwrap_or(0),
    })
}

/// `GET /inbox/comments/{postId}` → comments with who wrote them and whether we
/// already answered (a reply from the account owner under the comment).
pub(crate) fn parse_comments(body: &Value) -> Value {
    let rows = body.get("comments").and_then(Value::as_array).cloned().unwrap_or_default();
    let comments: Vec<Value> = rows
        .iter()
        .map(|c| {
            let from = c.get("from").cloned().unwrap_or(Value::Null);
            let replies = c.get("replies").and_then(Value::as_array).cloned().unwrap_or_default();
            let owner = |r: &Value| r.pointer("/from/isOwner").and_then(Value::as_bool) == Some(true);
            let answered = replies.iter().any(owner);
            // The thread under the comment, oldest first, so a caller can see
            // whether the last word was ours or theirs.
            let thread: Vec<Value> = replies
                .iter()
                .map(|r| {
                    json!({
                        "id": s(r, "id"),
                        "text": r.get("message").and_then(Value::as_str).unwrap_or(""),
                        "created": s(r, "createdTime"),
                        "author": r.pointer("/from/username").or_else(|| r.pointer("/from/name")).cloned().unwrap_or(Value::Null),
                        "is_owner": owner(r),
                    })
                })
                .collect();
            json!({
                "id": s(c, "id"),
                "text": c.get("message").and_then(Value::as_str).unwrap_or(""),
                "created": s(c, "createdTime"),
                "author_id": s(&from, "id"),
                "author": from.get("username").or_else(|| from.get("name")).cloned().unwrap_or(Value::Null),
                "is_owner": from.get("isOwner").and_then(Value::as_bool).unwrap_or(false),
                "likes": c.get("likeCount").and_then(Value::as_u64).unwrap_or(0),
                "reply_count": c.get("replyCount").and_then(Value::as_u64).unwrap_or(0),
                "answered_by_us": answered,
                "replies": thread,
                "replies_complete": !c.get("repliesHasMore").and_then(Value::as_bool).unwrap_or(false),
                "can_reply": c.get("canReply").and_then(Value::as_bool).unwrap_or(false),
                "url": s(c, "url"),
            })
        })
        .collect();
    json!({
        "comments": comments,
        "next_cursor": body.pointer("/pagination/nextCursor").cloned().unwrap_or(Value::Null),
    })
}

/// `GET /analytics?postId=` → the numbers the learning weights use. A figure the
/// platform does not report is `null`: unknown, never zero.
pub(crate) fn parse_metrics(body: &Value) -> Value {
    // A single post comes back as the object itself, a list as `{posts: [...]}`.
    let post = body
        .get("posts")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .unwrap_or(body);
    let a = post.get("analytics").unwrap_or(&Value::Null);
    let n = |keys: &[&str]| -> Value {
        keys.iter()
            .find_map(|k| a.get(*k).and_then(Value::as_u64))
            .map(Value::from)
            .unwrap_or(Value::Null)
    };
    json!({
        "synced": post.get("syncStatus").and_then(Value::as_str) == Some("synced"),
        "views": n(&["views", "impressions", "reach"]),
        "likes": n(&["likes", "reactions"]),
        "comments": n(&["comments", "replies"]),
        "shares": n(&["shares", "reposts"]),
        "clicks": n(&["clicks"]),
        "published_at": s(post, "publishedAt"),
    })
}

fn idempotency_key(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0]);
    }
    hex::encode(h.finalize())
}

fn need<'a>(v: &'a Value, key: &str) -> SocialResult<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SocialError::InvalidConfig(format!("{key} required")))
}

impl ZernioProvider {
    pub(crate) async fn engage_read(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        kind: ReadKind,
        query: &Value,
    ) -> SocialResult<Value> {
        let base = Self::base(credential);
        let account_id = self.resolve_account_id(credential, account).await?;
        let (url, params): (String, Vec<(&str, String)>) = match kind {
            ReadKind::CommentedPosts => {
                let mut p = vec![
                    ("accountId", account_id.clone()),
                    ("limit", query.get("limit").and_then(Value::as_u64).unwrap_or(20).min(50).to_string()),
                ];
                if let Some(c) = query.get("cursor").and_then(Value::as_str) {
                    p.push(("cursor", c.to_string()));
                }
                (format!("{base}/inbox/comments"), p)
            }
            ReadKind::PostComments => {
                let post = need(query, "post_id")?;
                let mut p = vec![("accountId", account_id.clone())];
                if let Some(c) = query.get("cursor").and_then(Value::as_str) {
                    p.push(("cursor", c.to_string()));
                }
                (format!("{base}/inbox/comments/{}", urlencode(post)), p)
            }
            ReadKind::PostMetrics => {
                let post = need(query, "post_id")?;
                (
                    format!("{base}/analytics"),
                    vec![("postId", post.to_string()), ("accountId", account_id.clone())],
                )
            }
            other => {
                return Err(SocialError::InvalidConfig(format!("zernio does not implement {other:?}")))
            }
        };
        let response = self
            .client
            .get(url)
            .query(&params)
            .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
            .send()
            .await?;
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let body: Value = response.json().await.unwrap_or(Value::Null);
        // 202 on analytics means "still syncing": a real answer, with nothing in it yet.
        if !(200..300).contains(&status) {
            return Err(api_error(status, &body, retry_after, false));
        }
        Ok(match kind {
            ReadKind::CommentedPosts => parse_commented_posts(&body),
            ReadKind::PostComments => parse_comments(&body),
            _ => parse_metrics(&body),
        })
    }

    pub(crate) async fn engage_act(
        &self,
        account: &SocialAccount,
        credential: &Credential,
        kind: ActKind,
        payload: &Value,
    ) -> SocialResult<Value> {
        let base = Self::base(credential);
        let account_id = self.resolve_account_id(credential, account).await?;
        let post = need(payload, "post_id")?;
        let (url, body, key, critical) = match kind {
            ActKind::Reply => {
                let message = need(payload, "message")?;
                let comment = payload.get("comment_id").and_then(Value::as_str).unwrap_or("");
                let mut b = json!({"accountId": account_id, "message": message});
                if !comment.is_empty() {
                    b["commentId"] = json!(comment);
                }
                (
                    format!("{base}/inbox/comments/{}", urlencode(post)),
                    b,
                    Some(idempotency_key(&[&account_id, post, comment, message])),
                    true,
                )
            }
            ActKind::LikeComment => {
                let comment = need(payload, "comment_id")?;
                (
                    format!("{base}/inbox/comments/{}/{}/like", urlencode(post), urlencode(comment)),
                    json!({"accountId": account_id}),
                    None,
                    false,
                )
            }
            ActKind::LikePost => (
                format!("{base}/inbox/posts/{}/like", urlencode(post)),
                json!({"accountId": account_id}),
                None,
                false,
            ),
            other => return Err(SocialError::InvalidConfig(format!("zernio acts are not implemented for {other:?}"))),
        };
        let mut req = self
            .client
            .post(url)
            .header(reqwest::header::AUTHORIZATION, Self::auth(credential)?)
            .json(&body);
        if let Some(k) = key {
            req = req.header("Idempotency-Key", k);
        }
        let response = req.send().await?;
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let out: Value = response.json().await.unwrap_or(Value::Null);
        if !(200..300).contains(&status) {
            return Err(api_error(status, &out, retry_after, critical));
        }
        Ok(json!({
            "ok": true,
            "comment_id": out.pointer("/data/commentId").or_else(|| out.get("commentId")).cloned().unwrap_or(Value::Null),
            "liked": out.get("liked").cloned().unwrap_or(Value::Null),
        }))
    }
}

/// Percent-encode one URL path segment. Post and comment ids can hold `:` and
/// `/` (LinkedIn URNs).
fn urlencode(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commented_posts_keep_only_our_real_posts_and_the_cursor() {
        let body = json!({
            "data": [
                {"id": "p1", "platform": "facebook", "accountId": "a1", "commentCount": 3, "likeCount": 9,
                 "permalink": "https://fb/p1", "createdTime": "2026-12-06T08:00:00Z", "content": "hello"},
                {"id": "ad:facebook", "platform": "facebook", "accountId": "a1", "commentCount": 5, "isAd": true}
            ],
            "pagination": {"hasMore": true, "nextCursor": "abc"},
            "meta": {"accountsQueried": 1, "accountsFailed": 0}
        });
        let out = parse_commented_posts(&body);
        assert_eq!(out["posts"].as_array().unwrap().len(), 1, "ad rows are not ours to answer");
        assert_eq!(out["posts"][0]["comment_count"], 3);
        assert_eq!(out["next_cursor"], "abc");
        assert_eq!(out["has_more"], true);
    }

    #[test]
    fn comments_say_who_wrote_them_and_whether_we_already_answered() {
        let body = json!({"comments": [
            {"id": "c1", "message": "Which tool?", "createdTime": "2026-12-06T09:00:00Z",
             "from": {"id": "u1", "username": "sam", "isOwner": false}, "likeCount": 2, "replyCount": 0, "canReply": true, "replies": []},
            {"id": "c2", "message": "Thanks!", "from": {"id": "u2", "name": "Lee", "isOwner": false}, "canReply": true,
             "replies": [{"id": "r1", "from": {"id": "me", "isOwner": true}}]},
            {"id": "c3", "message": "our own", "from": {"id": "me", "isOwner": true}, "canReply": false}
        ]});
        let out = parse_comments(&body);
        let c = out["comments"].as_array().unwrap();
        assert_eq!(c[0]["answered_by_us"], false);
        assert_eq!(c[0]["author"], "sam");
        assert_eq!(c[1]["answered_by_us"], true);
        assert_eq!(c[1]["author"], "Lee");
        assert_eq!(c[2]["is_owner"], true, "our own comments are never replied to");
        assert_eq!(c[1]["replies"][0]["is_owner"], true, "the thread shows who spoke last");
        assert_eq!(c[0]["replies_complete"], true);
    }

    #[test]
    fn metrics_are_unknown_when_the_platform_does_not_report_them() {
        let body = json!({"postId": "p1", "syncStatus": "synced",
            "analytics": {"impressions": 120, "likes": 4, "comments": 1}});
        let m = parse_metrics(&body);
        assert_eq!(m["views"], 120, "impressions stand in for views");
        assert_eq!(m["likes"], 4);
        assert!(m["shares"].is_null(), "unreported is null, never 0");
        assert_eq!(m["synced"], true);
        let pending = parse_metrics(&json!({"syncStatus": "pending", "message": "syncing"}));
        assert!(pending["views"].is_null());
        assert_eq!(pending["synced"], false);
    }

    #[test]
    fn errors_separate_a_block_risk_from_a_limitation_of_one_call() {
        let reconnect = json!({"code": "linkedin_reconnect_required", "error": "reconnect"});
        assert!(matches!(api_error(403, &reconnect, None, false), SocialError::AuthFailed(_)));
        let likes = json!({"code": "instagram_likes_require_facebook_login", "error": "x"});
        assert!(matches!(api_error(400, &likes, None, false), SocialError::InvalidConfig(_)));
        // A refused like says nothing about the account; a refused reply might.
        assert!(matches!(api_error(403, &json!({"error": "private"}), None, false), SocialError::InvalidConfig(_)));
        assert!(matches!(api_error(403, &json!({"error": "no"}), None, true), SocialError::AuthFailed(_)));
        assert!(matches!(api_error(429, &json!({}), Some(30), true), SocialError::RateLimited(30)));
        assert!(matches!(api_error(401, &json!({}), None, false), SocialError::AuthFailed(_)));
        let now = chrono::Utc::now();
        let read = api_error(402, &json!({"error": "add a card"}), None, false);
        assert!(crate::halt::classify(&read, now, true).is_none(), "a plan limit on a read stops nothing");
        let reply = api_error(402, &json!({"error": "add a card"}), None, true);
        assert!(crate::halt::classify(&reply, now, true).is_some(), "payment stops a public reply and the account");
    }

    #[test]
    fn a_retry_of_the_same_reply_carries_the_same_idempotency_key() {
        let a = idempotency_key(&["acct", "post", "c1", "Thanks for asking"]);
        assert_eq!(a, idempotency_key(&["acct", "post", "c1", "Thanks for asking"]));
        assert_ne!(a, idempotency_key(&["acct", "post", "c1", "Another answer"]));
        assert_eq!(urlencode("urn:li:share:123"), "urn%3Ali%3Ashare%3A123");
    }

    #[test]
    fn a_feature_the_account_cannot_use_never_halts_it_but_a_rejected_login_does() {
        use crate::halt::{classify, HaltKind};
        let now = chrono::Utc::now();
        let ig = json!({"code": "instagram_likes_require_facebook_login", "error": "Instagram likes need Facebook Login"});
        let e = api_error(403, &ig, None, false);
        assert!(classify(&e, now, false).is_none(), "an unsupported like is not a block: {e}");
        let plan = json!({"code": "plan_limit", "error": "Inbox needs a paid plan"});
        assert!(classify(&api_error(402, &plan, None, false), now, false).is_none(), "a plan limit on a read is not a block");
        let missing = json!({"error": "missing pages_read_user_content permission"});
        assert!(classify(&api_error(403, &missing, None, false), now, false).is_none());
        // Real danger signs still stop the account.
        let re = json!({"code": "linkedin_reconnect_required"});
        assert_eq!(classify(&api_error(403, &re, None, false), now, false).unwrap().kind, HaltKind::Hard);
        assert_eq!(classify(&api_error(401, &json!({}), None, false), now, false).unwrap().kind, HaltKind::Hard);
        assert_eq!(classify(&api_error(403, &missing, None, true), now, true).unwrap().kind, HaltKind::Hard, "a refused public reply stops the account");
        assert_eq!(classify(&api_error(402, &plan, None, true), now, true).unwrap().kind, HaltKind::Hard);
        assert_eq!(classify(&api_error(429, &json!({}), Some(30), false), now, true).unwrap().kind, HaltKind::Cooling);
    }
}
