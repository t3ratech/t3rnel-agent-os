//! Telemetry crate (comms spec §8.4): pluggable collectors gather log lines
//! from journald / files / event streams; an alert engine turns warn+
//! patterns into coalesced incidents; everything leaves as `Envelope`s into
//! `t3rnel-conversations` — telemetry never talks to a chat provider itself.
//!
//! Public-repo scope: collectors, sinks machinery and rule evaluation.
//! Product knowledge (which unit maps to which dashboard) lives in config.

pub mod engine;
pub mod journald;
pub mod service;

pub use engine::{AlertEngine, AlertRule};
pub use journald::JournaldCollector;
pub use service::{RawLine, TelemetryService};
