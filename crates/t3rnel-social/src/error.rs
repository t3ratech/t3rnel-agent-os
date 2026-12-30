// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

use thiserror::Error;

pub type SocialResult<T> = Result<T, SocialError>;

/// How [`SocialError::Verification`] starts once it is stored as text.
pub const VERIFICATION_FAILED: &str = "verification failed: ";

#[derive(Debug, Error)]
pub enum SocialError {
    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("rate limited: retry after {0}s")]
    RateLimited(u32),

    #[error("invalid media: {0}")]
    InvalidMedia(String),

    /// The post was never submitted (its media could not be uploaded), so
    /// trying again cannot duplicate it.
    #[error("nothing was sent: {0}")]
    NotSent(String),

    #[error("platform error: {0}")]
    PlatformError(String),

    #[error("token expired, refresh required")]
    TokenExpired,

    #[error("insufficient scopes: {0}")]
    InsufficientScopes(String),

    #[error("credential missing for {0}: {1}")]
    MissingCredential(String, String),

    #[error("provider unavailable: {0}")]
    ProviderUnavailable(String),

    #[error("http client error: {0}")]
    HttpClientError(#[from] reqwest::Error),

    #[error("serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("refused by gate: {0}")]
    Refused(String),

    /// The platform may hold this post; confirmation never arrived.
    /// Never retried automatically — a retry double-publishes.
    #[error("unconfirmed: {0}")]
    Unconfirmed(String),

    /// The platform's interactive verification (Moltbook's `/verify`
    /// challenge) could not be completed. Distinct from a generic platform
    /// error because repeated failures suspend the account — callers count
    /// these and stop well before the platform's limit.
    #[error("verification failed: {0}")]
    Verification(String),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
