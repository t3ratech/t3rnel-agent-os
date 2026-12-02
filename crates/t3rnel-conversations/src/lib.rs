//! t3rnel-conversations — the conversations core (comms spec §3.2, §16 step 3).
//!
//! Folds into OS §18 `conversations`: every producer emits an [`Envelope`],
//! the pipeline scrubs/routes/policies/escapes it, the durable [`Outbox`]
//! guarantees no lost or duplicated deliveries, and the [`ChannelLedger`]
//! tracks remote channel ids for the directory reconciler.
//!
//! Producers never hold channel credentials — delivery goes through the
//! [`ChannelSender`] trait implemented by the API layer over the existing
//! `t3rnel-channels` adapters.

pub mod breaker;
pub mod envelope;
pub mod escape;
pub mod ledger;
pub mod lease;
pub mod outbox;
pub mod reconcile;
pub mod router;
pub mod scrub;
pub mod service;
pub mod silence;

pub use envelope::{
    strip_ansi, DataClass, Envelope, Link, PayloadRef, Severity, Source, Trust, ENVELOPE_SCHEMA,
};
pub use ledger::{ChannelLedger, LedgerEntry};
pub use lease::{InstanceLease, LeaseHolder, HEARTBEAT as LEASE_HEARTBEAT, LEASE_TTL};
pub use outbox::{Outbox, OutboxEntry, OutboxState};
pub use reconcile::{ReconcileAction, Reconciler};
pub use router::{destination_ceiling, parse_destination, RouteTable};
pub use service::{AuditRecord, ChannelSender, ConversationsService, DeliveryOutcome, EmitOutcome, SendError};
