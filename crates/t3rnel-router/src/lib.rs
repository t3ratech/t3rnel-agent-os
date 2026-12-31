//! Chooses which AI key and model to use next.
//!
//! This crate has no network, database, file or clock access: keys, their state and the time are
//! passed in, and what happened is passed back. The same rules can therefore run in the T3rnel
//! daemon and in any other Rust program with keys of its own.
//!
//! - [`find_keys`] finds a provider's numbered keys (`ACME_API_KEY`, `ACME_API_KEY_2`, ...).
//! - [`Plan`] decides, one step at a time, how a request is sent. It never sees a key's value.

mod names;
mod plan;

pub use names::{find_keys, is_key_name, FoundKey, Secret};
pub use plan::{
    Caller, Candidate, Key, KeyChange, KeyState, Next, NoKeyAvailable, Passed, Pause, Plan, Reason,
    Reply, Route, Storage, SwitchMode, Tier, Verdict,
};
