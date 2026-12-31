//! Decides, one step at a time, how a request is sent.
//!
//! The program asks [`Plan::next`] what to do, does it, and tells [`Plan::report`] how it went, until
//! a reply is accepted or nothing is left to try.

use chrono::{DateTime, TimeDelta, Utc};
use std::collections::VecDeque;
use std::time::Duration;

/// A provider that asks for less than this is waited for. Otherwise the next key is used.
const SHORT_WAIT: Duration = Duration::from_secs(5);
/// When the provider does not say how long and no other choice is left, the last one is tried again
/// after this: such a reply is often about a burst of calls.
const LAST_CHOICE_WAIT: Duration = Duration::from_secs(1);
/// How long a key rests when the provider does not say.
const DEFAULT_PAUSE: Duration = Duration::from_secs(60);
/// Longest rest that is believed, so that a nonsense reply cannot retire a key.
const LONGEST_PAUSE: Duration = Duration::from_secs(32 * 24 * 60 * 60);

/// What using a key costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Free,
    Paid,
    /// Treated as paid.
    Unknown,
}

/// Whether a provider keeps the text it is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    DoesNotStore,
    Stores,
    /// Treated as storing.
    Unknown,
}

/// What real calls showed about a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    Untested,
    Working,
    /// The provider refused the key itself. It is not tried again until its value changes.
    Rejected,
}

/// A key that ran out rests until its quota returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pause {
    /// The model that ran out, or `None` when the whole key did.
    pub model: Option<String>,
    pub until: DateTime<Utc>,
}

/// A key as the router sees it: by name, without its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub name: String,
    pub enabled: bool,
    pub tier: Tier,
    /// When not empty, only these callers may use it.
    pub reserved_for: Vec<String>,
    pub state: KeyState,
    pub pauses: Vec<Pause>,
}

impl Key {
    pub fn new(name: impl Into<String>, tier: Tier) -> Self {
        Self {
            name: name.into(),
            enabled: true,
            tier,
            reserved_for: Vec::new(),
            state: KeyState::Untested,
            pauses: Vec::new(),
        }
    }

    /// When this key can be used for a model again, if it is resting now.
    fn resting_until(&self, model: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.pauses
            .iter()
            .filter(|pause| pause.model.as_deref().is_none_or(|paused| paused == model))
            .map(|pause| pause.until)
            .filter(|until| *until > now)
            .max()
    }
}

/// A model at a provider, with the provider's keys in the order the user wants them used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub provider: String,
    /// The name this provider uses for the model.
    pub model: String,
    /// The same for every route to one model, whatever each provider calls it.
    pub model_id: String,
    pub storage: Storage,
    /// The provider counts each model's quota on its own.
    pub limits_per_model: bool,
    /// `None` for a provider that needs no key, such as a local one.
    pub keys: Option<Vec<Key>>,
}

/// How far a caller lets its request move.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SwitchMode {
    /// Any key, provider and model in the caller's routes.
    #[default]
    AnyModel,
    /// Any key and provider, but only the model that was asked for.
    SameModel,
    /// One key and one model. Without a name, the first key.
    Fixed { key: Option<String> },
}

/// Who is asking, and what the user allows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Caller {
    pub id: String,
    pub mode: SwitchMode,
    /// Its text must not reach a provider that stores it.
    pub private: bool,
    /// Providers that may be used for it although they store text.
    pub allowed_despite_storage: Vec<String>,
    /// Providers whose paid keys may take over from a free one.
    pub allowed_to_cost: Vec<String>,
}

/// Which route and key to send a request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub provider: String,
    pub model: String,
    pub key: Option<String>,
}

/// What to do now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Send the request, then call [`Plan::report`].
    Send(Candidate),
    /// Wait, then ask again.
    Wait(Duration),
    /// Nothing is left to try.
    GiveUp(NoKeyAvailable),
}

/// How a request that was sent turned out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply<'a> {
    /// `served_model` is the model the provider says answered, if it says so.
    Answered { served_model: Option<&'a str> },
    /// Too many requests or no quota left.
    RateLimited { retry_after: Option<Duration> },
    /// The provider does not accept the key.
    KeyRejected,
    /// The provider does not accept the request. Another key would not help.
    InvalidRequest,
    /// The provider or the model is down, overloaded, too slow or not offered.
    Unavailable,
}

/// What a reply means for the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Use the answer.
    Accept,
    /// Ask [`Plan::next`] what to do.
    Continue,
    /// Stop and return the provider's error.
    Fail,
}

/// Something learned about a key, to be stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyChange {
    Works,
    Rests(Pause),
    /// Tell the user: the key has to be replaced.
    Rejected,
}

/// Why a key or provider was not used, or did not help.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Off,
    Reserved,
    NoKeys,
    OutOfQuota { until: DateTime<Utc> },
    Rejected,
    WouldCost,
    StoresText,
    Unavailable,
    WrongModel,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => f.write_str("switched off"),
            Self::Reserved => f.write_str("reserved for another caller"),
            Self::NoKeys => f.write_str("no key is set"),
            Self::OutOfQuota { until } => {
                write!(
                    f,
                    "out of quota until {}",
                    until.format("%Y-%m-%d %H:%M UTC")
                )
            }
            Self::Rejected => f.write_str("rejected by the provider"),
            Self::WouldCost => f.write_str("may cost money and is not allowed yet"),
            Self::StoresText => f.write_str("may store private text"),
            Self::Unavailable => f.write_str("not available"),
            Self::WrongModel => f.write_str("a different model answered"),
        }
    }
}

/// A key or provider that did not give an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    pub provider: String,
    pub model: String,
    pub key: Option<String>,
    pub reason: Reason,
}

/// Every key was tried or ruled out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoKeyAvailable {
    pub passed: Vec<Passed>,
    /// When the first key that ran out can be used again.
    pub retry_at: Option<DateTime<Utc>>,
}

impl std::fmt::Display for NoKeyAvailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("No AI key could be used")?;
        for (index, passed) in self.passed.iter().enumerate() {
            let name = passed.key.as_deref().unwrap_or(&passed.provider);
            let start = if index == 0 { ": " } else { "; " };
            write!(f, "{start}{name} for {}: {}", passed.model, passed.reason)?;
        }
        if let Some(at) = self.retry_at {
            write!(f, ". Next reset: {}", at.format("%Y-%m-%d %H:%M UTC"))?;
        }
        Ok(())
    }
}

impl std::error::Error for NoKeyAvailable {}

/// Positions of a route and of a key in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Choice {
    route: usize,
    key: Option<usize>,
}

/// The state of one request.
#[derive(Debug)]
pub struct Plan {
    routes: Vec<Route>,
    mode: SwitchMode,
    waiting: VecDeque<Choice>,
    current: Option<Choice>,
    /// The current choice was already waited for once.
    waited: bool,
    wait: Option<Duration>,
    passed: Vec<Passed>,
}

impl Plan {
    /// `routes` are in the order the caller wants them; the first is what it asked for.
    pub fn new(caller: &Caller, routes: Vec<Route>) -> Self {
        let mut plan = Self {
            routes,
            mode: caller.mode.clone(),
            waiting: VecDeque::new(),
            current: None,
            waited: false,
            wait: None,
            passed: Vec::new(),
        };
        let starts_free = plan.starts_free(caller);
        for route in 0..plan.routes.len() {
            if plan.is_in_mode(route) {
                plan.add_route(route, caller, starts_free);
            }
        }
        plan
    }

    pub fn next(&mut self, now: DateTime<Utc>) -> Next {
        if let Some(wait) = self.wait.take() {
            return Next::Wait(wait);
        }
        if let Some(current) = self.current {
            return Next::Send(self.candidate(current));
        }
        while let Some(choice) = self.waiting.pop_front() {
            if let Some(reason) = self.unusable(choice, now) {
                self.pass(choice, reason);
                continue;
            }
            self.current = Some(choice);
            self.waited = false;
            return Next::Send(self.candidate(choice));
        }
        Next::GiveUp(NoKeyAvailable {
            passed: self.passed.clone(),
            retry_at: self
                .passed
                .iter()
                .filter_map(|passed| match passed.reason {
                    Reason::OutOfQuota { until } => Some(until),
                    _ => None,
                })
                .min(),
        })
    }

    /// Say how the last [`Next::Send`] went. Returns what it means and what was learned about the key.
    pub fn report(&mut self, reply: Reply<'_>, now: DateTime<Utc>) -> (Verdict, Option<KeyChange>) {
        let Some(choice) = self.current else {
            return (Verdict::Continue, None);
        };
        match reply {
            Reply::Answered { served_model } => {
                let change = self.works(choice);
                let asked = &self.routes[choice.route].model;
                let wrong = self.mode != SwitchMode::AnyModel
                    && served_model.is_some_and(|served| !is_same_model(asked, served));
                if wrong {
                    self.give_up_route(choice, Reason::WrongModel);
                    return (Verdict::Continue, change);
                }
                self.current = None;
                (Verdict::Accept, change)
            }
            Reply::RateLimited { retry_after } => {
                let nothing_else = self.is_last(choice, now).then_some(LAST_CHOICE_WAIT);
                let short = retry_after
                    .or(nothing_else)
                    .filter(|wait| *wait < SHORT_WAIT);
                if let Some(wait) = short {
                    if !self.waited {
                        self.waited = true;
                        self.wait = Some(wait);
                        return (Verdict::Continue, None);
                    }
                }
                (Verdict::Continue, self.rest(choice, retry_after, now))
            }
            Reply::KeyRejected => {
                self.pass(choice, Reason::Rejected);
                self.current = None;
                let changed = self.update_key(choice, |key| key.state = KeyState::Rejected);
                (Verdict::Continue, changed.then_some(KeyChange::Rejected))
            }
            Reply::InvalidRequest => {
                self.current = None;
                (Verdict::Fail, None)
            }
            Reply::Unavailable => {
                self.give_up_route(choice, Reason::Unavailable);
                (Verdict::Continue, None)
            }
        }
    }

    fn is_in_mode(&self, route: usize) -> bool {
        match self.mode {
            SwitchMode::AnyModel => true,
            SwitchMode::SameModel => self.routes[route].model_id == self.routes[0].model_id,
            SwitchMode::Fixed { .. } => route == 0,
        }
    }

    /// Whether the caller's own choice costs nothing, so that a paid key would be a surprise.
    fn starts_free(&self, caller: &Caller) -> bool {
        match self.routes.first().map(|route| &route.keys) {
            Some(Some(keys)) => keys
                .iter()
                .find(|key| key.enabled && may_use(caller, key))
                .is_some_and(|key| key.tier == Tier::Free),
            Some(None) => true,
            None => false,
        }
    }

    fn add_route(&mut self, index: usize, caller: &Caller, starts_free: bool) {
        let route = self.routes[index].clone();
        let whole = Choice {
            route: index,
            key: None,
        };
        let stores = route.storage != Storage::DoesNotStore;
        if caller.private && stores && !caller.allowed_despite_storage.contains(&route.provider) {
            self.pass(whole, Reason::StoresText);
            return;
        }
        let Some(keys) = &route.keys else {
            self.waiting.push_back(whole);
            return;
        };
        if keys.is_empty() {
            self.pass(whole, Reason::NoKeys);
        }
        let may_cost = !starts_free || caller.allowed_to_cost.contains(&route.provider);
        for (position, key) in keys.iter().enumerate() {
            let choice = Choice {
                route: index,
                key: Some(position),
            };
            if let SwitchMode::Fixed { key: Some(name) } = &self.mode {
                if *name != key.name {
                    continue;
                }
            }
            let reason = if !key.enabled {
                Some(Reason::Off)
            } else if !may_use(caller, key) {
                Some(Reason::Reserved)
            } else if key.tier != Tier::Free && !may_cost {
                Some(Reason::WouldCost)
            } else {
                None
            };
            match reason {
                Some(reason) => self.pass(choice, reason),
                None => self.waiting.push_back(choice),
            }
            if self.mode == (SwitchMode::Fixed { key: None }) {
                break;
            }
        }
    }

    fn key(&self, choice: Choice) -> Option<&Key> {
        self.routes[choice.route].keys.as_ref()?.get(choice.key?)
    }

    fn unusable(&self, choice: Choice, now: DateTime<Utc>) -> Option<Reason> {
        let key = self.key(choice)?;
        if key.state == KeyState::Rejected {
            return Some(Reason::Rejected);
        }
        key.resting_until(&self.routes[choice.route].model, now)
            .map(|until| Reason::OutOfQuota { until })
    }

    /// Whether nothing usable would be left once this choice rests.
    fn is_last(&self, choice: Choice, now: DateTime<Utc>) -> bool {
        let route = &self.routes[choice.route];
        let name = self.key(choice).map(|key| &key.name);
        self.waiting.iter().all(|&other| {
            let next = &self.routes[other.route];
            let rests_too = name.is_some()
                && next.provider == route.provider
                && self.key(other).map(|key| &key.name) == name
                && !(route.limits_per_model && next.model != route.model);
            rests_too || self.unusable(other, now).is_some()
        })
    }

    fn candidate(&self, choice: Choice) -> Candidate {
        let route = &self.routes[choice.route];
        Candidate {
            provider: route.provider.clone(),
            model: route.model.clone(),
            key: self.key(choice).map(|key| key.name.clone()),
        }
    }

    fn pass(&mut self, choice: Choice, reason: Reason) {
        let Candidate {
            provider,
            model,
            key,
        } = self.candidate(choice);
        self.passed.push(Passed {
            provider,
            model,
            key,
            reason,
        });
    }

    /// The trouble is not the key's, so the route's other keys would not help.
    fn give_up_route(&mut self, choice: Choice, reason: Reason) {
        self.pass(choice, reason);
        self.current = None;
        self.waiting.retain(|other| other.route != choice.route);
    }

    fn works(&mut self, choice: Choice) -> Option<KeyChange> {
        let known = self.key(choice)?.state == KeyState::Working;
        self.update_key(choice, |key| key.state = KeyState::Working);
        (!known).then_some(KeyChange::Works)
    }

    fn rest(
        &mut self,
        choice: Choice,
        retry_after: Option<Duration>,
        now: DateTime<Utc>,
    ) -> Option<KeyChange> {
        self.current = None;
        let wait = retry_after.unwrap_or(DEFAULT_PAUSE).min(LONGEST_PAUSE);
        let until = now + TimeDelta::from_std(wait).unwrap_or(TimeDelta::zero());
        self.pass(choice, Reason::OutOfQuota { until });
        let route = &self.routes[choice.route];
        let pause = Pause {
            model: route.limits_per_model.then(|| route.model.clone()),
            until,
        };
        let stored = pause.clone();
        self.update_key(choice, move |key| key.pauses.push(stored.clone()))
            .then_some(KeyChange::Rests(pause))
    }

    /// Change a key everywhere it appears: later routes may use it too. False when there is no key.
    fn update_key(&mut self, choice: Choice, change: impl Fn(&mut Key)) -> bool {
        let Some(name) = self.key(choice).map(|key| key.name.clone()) else {
            return false;
        };
        let provider = self.routes[choice.route].provider.clone();
        self.routes
            .iter_mut()
            .filter(|route| route.provider == provider)
            .filter_map(|route| route.keys.as_mut())
            .flatten()
            .filter(|key| key.name == name)
            .for_each(change);
        true
    }
}

fn may_use(caller: &Caller, key: &Key) -> bool {
    key.reserved_for.is_empty() || key.reserved_for.contains(&caller.id)
}

/// Whether the model that answered is the one asked for. Providers add their own prefix, a date or a
/// release word; a name that asks for the latest release leaves the choice to the provider.
fn is_same_model(asked: &str, served: &str) -> bool {
    let bare = |name: &str| name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    let (asked, served) = (bare(asked), bare(served));
    if asked == served || asked.ends_with("latest") {
        return true;
    }
    let (short, long) = if asked.len() < served.len() {
        (&asked, &served)
    } else {
        (&served, &asked)
    };
    let Some(extra) = long.strip_prefix(short.as_str()) else {
        return false;
    };
    if !extra.starts_with(['-', ':', '@']) {
        return false;
    }
    let words: Vec<&str> = extra[1..].split(['-', ':', '@']).collect();
    let is_number = |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
    // "-0613" and "-2025-05-14" are dates of the same model; "-1" is another version.
    let dated = words[0].len() >= 3 && words.iter().all(|word| is_number(word));
    dated || matches!(words[..], ["free" | "latest"])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        "2026-01-02T03:04:05Z".parse().unwrap()
    }

    fn free(name: &str) -> Key {
        Key::new(name, Tier::Free)
    }

    fn route(provider: &str, model: &str, keys: Vec<Key>) -> Route {
        Route {
            provider: provider.to_string(),
            model: model.to_string(),
            model_id: model.to_string(),
            storage: Storage::DoesNotStore,
            limits_per_model: false,
            keys: Some(keys),
        }
    }

    fn caller(mode: SwitchMode) -> Caller {
        Caller {
            id: "demo".to_string(),
            mode,
            ..Default::default()
        }
    }

    const OK: Reply<'static> = Reply::Answered { served_model: None };
    const LIMITED: Reply<'static> = Reply::RateLimited {
        retry_after: Some(Duration::from_secs(60)),
    };
    /// The provider does not say how long.
    const LIMITED_SOMEHOW: Reply<'static> = Reply::RateLimited { retry_after: None };

    fn limited_for(seconds: u64) -> Reply<'static> {
        Reply::RateLimited {
            retry_after: Some(Duration::from_secs(seconds)),
        }
    }

    /// Plays the replies in order and lists what was sent, as "key/model" or "provider/model".
    fn play(plan: &mut Plan, replies: &[Reply<'_>]) -> (Vec<String>, Vec<KeyChange>) {
        let (mut sent, mut changes) = (Vec::new(), Vec::new());
        for reply in replies {
            let candidate = loop {
                match plan.next(now()) {
                    Next::Send(candidate) => break candidate,
                    Next::Wait(_) => continue,
                    Next::GiveUp(error) => panic!("gave up early: {error}"),
                }
            };
            let name = candidate.key.unwrap_or(candidate.provider);
            sent.push(format!("{name}/{}", candidate.model));
            changes.extend(plan.report(*reply, now()).1);
        }
        (sent, changes)
    }

    fn gave_up(plan: &mut Plan) -> NoKeyAvailable {
        match plan.next(now()) {
            Next::GiveUp(error) => error,
            other => panic!("expected to give up, got {other:?}"),
        }
    }

    fn reasons(error: &NoKeyAvailable) -> Vec<Reason> {
        error.passed.iter().map(|passed| passed.reason).collect()
    }

    #[test]
    fn a_used_up_key_hands_over_to_the_next_in_order() {
        let routes = vec![route("acme", "big", vec![free("A"), free("B"), free("C")])];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        let (sent, changes) = play(&mut plan, &[limited_for(3600), LIMITED, OK]);
        assert_eq!(sent, ["A/big", "B/big", "C/big"]);
        let rests = |seconds| {
            KeyChange::Rests(Pause {
                model: None,
                until: now() + TimeDelta::seconds(seconds),
            })
        };
        assert_eq!(changes, [rests(3600), rests(60), KeyChange::Works]);
    }

    #[test]
    fn a_resting_key_is_skipped_until_its_reset() {
        let mut resting = free("A");
        resting.pauses.push(Pause {
            model: None,
            until: now(),
        });
        let routes = vec![route("acme", "big", vec![resting, free("B")])];
        let before = now() - TimeDelta::seconds(1);
        let first = |at| match Plan::new(&caller(SwitchMode::AnyModel), routes.clone()).next(at) {
            Next::Send(candidate) => candidate.key.unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(first(before), "B");
        assert_eq!(first(now()), "A");
    }

    #[test]
    fn a_short_limit_is_waited_for_once() {
        let routes = vec![route("acme", "big", vec![free("A"), free("B")])];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        assert!(matches!(plan.next(now()), Next::Send(_)));
        assert_eq!(
            plan.report(limited_for(2), now()),
            (Verdict::Continue, None)
        );
        assert_eq!(plan.next(now()), Next::Wait(Duration::from_secs(2)));
        let (sent, _) = play(&mut plan, &[limited_for(2), OK]);
        assert_eq!(sent, ["A/big", "B/big"]);

        let routes = vec![route("acme", "big", vec![free("A"), free("B")])];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        let (sent, _) = play(&mut plan, &[limited_for(5), OK]);
        assert_eq!(sent, ["A/big", "B/big"], "five seconds is not short");
    }

    #[test]
    fn the_last_usable_key_is_tried_once_more_when_no_time_is_given() {
        let any = caller(SwitchMode::AnyModel);
        let mut dead = free("B");
        dead.state = KeyState::Rejected;
        let mut resting = free("C");
        resting.pauses.push(Pause {
            model: None,
            until: now() + TimeDelta::hours(1),
        });
        let routes = vec![
            route("acme", "big", vec![free("A"), dead, resting]),
            route("acme", "small", vec![free("A")]),
        ];
        let mut plan = Plan::new(&any, routes.clone());
        assert!(matches!(plan.next(now()), Next::Send(_)));
        let again = plan.report(LIMITED_SOMEHOW, now());
        assert_eq!(
            again,
            (Verdict::Continue, None),
            "the key does not rest yet"
        );
        assert_eq!(plan.next(now()), Next::Wait(LAST_CHOICE_WAIT));
        let (sent, changes) = play(&mut plan, &[LIMITED_SOMEHOW]);
        assert_eq!((sent[0].as_str(), changes.len()), ("A/big", 1));
        let rested = now() + TimeDelta::from_std(DEFAULT_PAUSE).unwrap();
        assert_eq!(gave_up(&mut plan).retry_at, Some(rested));

        // With another key, or a quota per model, the next choice is used at once.
        let mut second_key = routes.clone();
        second_key[0].keys = Some(vec![free("A"), free("D")]);
        let (sent, _) = play(&mut Plan::new(&any, second_key), &[LIMITED_SOMEHOW, OK]);
        assert_eq!(sent, ["A/big", "D/big"]);
        let mut per_model = routes;
        per_model.iter_mut().for_each(|r| r.limits_per_model = true);
        let (sent, _) = play(&mut Plan::new(&any, per_model), &[LIMITED_SOMEHOW, OK]);
        assert_eq!(sent, ["A/big", "A/small"]);
    }

    #[test]
    fn a_rejected_key_is_reported_once_and_never_retried() {
        let routes = vec![
            route("acme", "big", vec![free("A"), free("B")]),
            route("acme", "small", vec![free("A"), free("B")]),
        ];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        let (sent, changes) = play(&mut plan, &[Reply::KeyRejected, LIMITED]);
        assert_eq!(sent, ["A/big", "B/big"]);
        assert_eq!(changes[0], KeyChange::Rejected);
        let error = gave_up(&mut plan);
        let rejected = |passed: &&Passed| passed.reason == Reason::Rejected;
        assert_eq!(error.passed.iter().filter(rejected).count(), 2);
        assert_eq!(error.retry_at, Some(now() + TimeDelta::seconds(60)));
        let text = error.to_string();
        assert!(text.contains("A for big: rejected by the provider"));
        assert!(text.contains("Next reset: 2026-01-02 03:05 UTC"), "{text}");
    }

    #[test]
    fn an_invalid_request_fails_at_once() {
        let routes = vec![route("acme", "big", vec![free("A"), free("B")])];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        assert!(matches!(plan.next(now()), Next::Send(_)));
        assert_eq!(
            plan.report(Reply::InvalidRequest, now()),
            (Verdict::Fail, None)
        );
    }

    #[test]
    fn a_provider_that_is_down_is_left_without_trying_its_other_keys() {
        let routes = vec![
            route("acme", "big", vec![free("A"), free("B")]),
            route("beta", "small", vec![free("C")]),
        ];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        let (sent, changes) = play(&mut plan, &[Reply::Unavailable, OK]);
        assert_eq!(sent, ["A/big", "C/small"]);
        assert_eq!(changes, [KeyChange::Works], "the key was not to blame");
    }

    #[test]
    fn a_quota_per_model_leaves_the_key_free_for_another_model() {
        let mut routes = vec![
            route("acme", "big", vec![free("A")]),
            route("acme", "small", vec![free("A")]),
        ];
        let any = caller(SwitchMode::AnyModel);
        let mut plan = Plan::new(&any, routes.clone());
        play(&mut plan, &[LIMITED]);
        gave_up(&mut plan);

        routes.iter_mut().for_each(|r| r.limits_per_model = true);
        let mut plan = Plan::new(&any, routes);
        let (sent, _) = play(&mut plan, &[LIMITED, OK]);
        assert_eq!(sent, ["A/big", "A/small"]);
    }

    #[test]
    fn same_model_changes_provider_but_never_model() {
        let mut elsewhere = route("beta", "vendor/big", vec![free("C")]);
        elsewhere.model_id = "big".to_string();
        let routes = vec![
            route("acme", "big", vec![free("A")]),
            route("gamma", "small", vec![free("B")]),
            elsewhere,
        ];
        let mut plan = Plan::new(&caller(SwitchMode::SameModel), routes);
        let other = Reply::Answered {
            served_model: Some("small"),
        };
        let (sent, _) = play(&mut plan, &[LIMITED, other]);
        assert_eq!(sent, ["A/big", "C/vendor/big"]);
        let error = gave_up(&mut plan);
        assert_eq!(error.passed.last().unwrap().reason, Reason::WrongModel);
    }

    #[test]
    fn any_model_accepts_the_model_that_answered() {
        let routes = vec![route("acme", "big", vec![free("A")])];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        assert!(matches!(plan.next(now()), Next::Send(_)));
        let reply = Reply::Answered {
            served_model: Some("small"),
        };
        assert_eq!(plan.report(reply, now()).0, Verdict::Accept);
    }

    #[test]
    fn fixed_uses_one_key_and_then_fails() {
        let routes = vec![
            route("acme", "big", vec![free("A"), free("B")]),
            route("beta", "big", vec![free("C")]),
        ];
        for (key, sent_first) in [(None, "A/big"), (Some("B".to_string()), "B/big")] {
            let mut plan = Plan::new(&caller(SwitchMode::Fixed { key }), routes.clone());
            let (sent, _) = play(&mut plan, &[LIMITED]);
            assert_eq!(sent, [sent_first]);
            gave_up(&mut plan);
        }
    }

    #[test]
    fn keys_that_are_off_or_reserved_are_passed_over() {
        let (mut off, mut theirs, mut ours) = (free("A"), free("B"), free("C"));
        off.enabled = false;
        theirs.reserved_for = vec!["other".to_string()];
        ours.reserved_for = vec!["demo".to_string()];
        let routes = vec![route("acme", "big", vec![off, theirs, ours])];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        let (sent, _) = play(&mut plan, &[LIMITED]);
        assert_eq!(sent, ["C/big"]);
        let error = gave_up(&mut plan);
        assert_eq!(reasons(&error)[..2], [Reason::Off, Reason::Reserved]);
    }

    #[test]
    fn a_free_key_gives_way_to_a_paid_one_only_with_permission() {
        let mut asking = caller(SwitchMode::AnyModel);
        for tier in [Tier::Paid, Tier::Unknown] {
            let routes = vec![
                route("acme", "big", vec![free("A")]),
                route("beta", "small", vec![Key::new("P", tier)]),
            ];
            asking.allowed_to_cost.clear();
            let mut plan = Plan::new(&asking, routes.clone());
            play(&mut plan, &[LIMITED]);
            assert!(reasons(&gave_up(&mut plan)).contains(&Reason::WouldCost));

            asking.allowed_to_cost.push("beta".to_string());
            let (sent, _) = play(&mut Plan::new(&asking, routes), &[LIMITED, OK]);
            assert_eq!(sent, ["A/big", "P/small"]);
        }
    }

    #[test]
    fn a_caller_that_starts_on_a_paid_key_may_move_to_another() {
        let routes = vec![
            route("acme", "big", vec![Key::new("P", Tier::Unknown)]),
            route("beta", "small", vec![Key::new("Q", Tier::Paid)]),
        ];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        let (sent, _) = play(&mut plan, &[LIMITED, OK]);
        assert_eq!(sent, ["P/big", "Q/small"]);
    }

    #[test]
    fn private_text_never_reaches_a_provider_that_may_store_it() {
        for storage in [Storage::Stores, Storage::Unknown] {
            let mut storing = route("acme", "big", vec![free("A")]);
            storing.storage = storage;
            let routes = vec![storing, route("beta", "small", vec![free("B")])];
            let mut private = caller(SwitchMode::AnyModel);
            private.private = true;
            let (sent, _) = play(&mut Plan::new(&private, routes.clone()), &[OK]);
            assert_eq!(sent, ["B/small"]);

            private.allowed_despite_storage.push("acme".to_string());
            let (sent, _) = play(&mut Plan::new(&private, routes), &[OK]);
            assert_eq!(sent, ["A/big"]);
        }
    }

    #[test]
    fn a_provider_without_keys_works_and_one_missing_its_keys_says_so() {
        let mut local = route("local", "tiny", vec![]);
        local.keys = None;
        let routes = vec![route("acme", "big", vec![]), local];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        let (sent, changes) = play(&mut plan, &[LIMITED]);
        assert_eq!(sent, ["local/tiny"]);
        assert!(changes.is_empty(), "there is no key to change");
        assert_eq!(reasons(&gave_up(&mut plan))[0], Reason::NoKeys);
        let nothing = gave_up(&mut Plan::new(&Caller::default(), vec![]));
        assert_eq!(nothing.to_string(), "No AI key could be used");
    }

    #[test]
    fn a_nonsense_reset_time_does_not_retire_a_key() {
        let routes = vec![route("acme", "big", vec![free("A")])];
        let mut plan = Plan::new(&caller(SwitchMode::AnyModel), routes);
        play(&mut plan, &[limited_for(u64::MAX)]);
        let longest = TimeDelta::from_std(LONGEST_PAUSE).unwrap();
        assert_eq!(gave_up(&mut plan).retry_at, Some(now() + longest));
    }

    #[test]
    fn model_names_match_across_prefixes_and_dates_but_not_versions() {
        for (asked, served) in [
            ("big", "big"),
            ("vendor/Big", "big"),
            ("big-4", "big-4-0613"),
            ("big-4o", "big-4o-2024-08-06"),
            ("big-4-20250514", "big-4"),
            ("big:free", "vendor/big"),
            ("big-flash-latest", "big-3-flash"),
        ] {
            assert!(is_same_model(asked, served), "{asked} is {served}");
        }
        for (asked, served) in [
            ("big-4", "big-4.1"),
            ("big-4", "big-4-1"),
            ("big-4o", "big-4o-mini"),
            ("big", "small"),
            ("big", "bigger"),
            ("big", ""),
        ] {
            assert!(!is_same_model(asked, served), "{asked} is not {served}");
        }
    }
}
