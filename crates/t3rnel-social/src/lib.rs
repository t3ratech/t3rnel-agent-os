// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Social transport fabric — the only code that touches a platform.
//!
//! Design: docs/plans/2026-12-02-social-growth-rust-consolidation.md.
//!
//! - Providers (`providers/`) implement [`SocialProvider`]: transports only,
//!   no content decisions.
//! - The [`budget`] ledger sees every call from every caller: account caps,
//!   provider quotas, spacing, circuit breakers, kill switches.
//! - The [`queue`] holds destination records with write-ahead intent,
//!   durable timers, `unconfirmed` semantics and reconcile.
//! - [`publish`] is the three-phase contract: publish → check_status →
//!   finalize (ARCHITECTURE §22.2).
//! - [`net_guard`] refuses non-public fetch targets (§22.7).

pub mod budget;
pub mod error;
pub mod file_store;
pub mod gate;
pub mod halt;
pub mod model_registry;
pub mod net_guard;
pub mod provider;
pub mod providers;
pub mod publish;
pub mod queue;
pub mod rate_limiter;
pub mod registry;
pub mod types;

pub use error::{SocialError, SocialResult};
pub use t3rnel_types::social::{AccountPolicy, AccountRules, BudgetLimits, ClassRule, ClassSpacing, PostClass, SocialAccount, SocialConfig, SocialRoute};
pub use provider::{
    Credential, MediaItem, MediaSource, PendingProgress, PostContent, PostResult, PostStatus,
    PublishOutcome, SocialProvider,
};
pub use types::*;
