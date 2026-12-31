// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Moltbook verification-challenge solver.
//!
//! Verbatim port of `plugins/social/src/solver.rs` — the ensemble is a
//! transport concern: Moltbook's `/verify` challenge is internal to this
//! provider's publish path and never enters the fabric vocabulary.
//!
//! Moltbook hides every new post until its author solves an obfuscated word
//! problem (two numbers, one operation) and submits the answer. Ten failed or
//! expired challenges in a row suspend the account, and an unverified post
//! stays hidden — so a wrong answer is worse than no answer.
//!
//! Two readers, because they fail on different inputs:
//!
//! * [`solve`] — deterministic rules. Tested against every challenge the
//!   Python predecessor got wrong on the live account (a stray letter hiding
//!   "three" in `qT hR Ee`, a lone `*` ignored, tens words split in pieces) and
//!   against a corpus of synthetic noisy challenges for exact parity with it.
//! * models, asked through [`solve_challenge`]. A model is often down, and two
//!   models can agree on the same wrong answer (`auto` and `gpt-oss-120b` both
//!   answered 25 where the answer was 28), so neither is trusted alone.
//!
//! Decision rule: the rules count as two readers. A model agreeing with the
//! rules ends it (no more calls inside Moltbook's 5 minute window). Models
//! agreeing *against* the rules need a third before they win. With no
//! agreement the heavier side wins and a tie goes to the rules. With every
//! model down the rules answer alone and the result is marked unconfirmed.

use std::future::Future;
use std::time::{Duration, Instant};

const UNITS: [(&str, u32); 20] = [
    ("zero", 0),
    ("one", 1),
    ("two", 2),
    ("three", 3),
    ("four", 4),
    ("five", 5),
    ("six", 6),
    ("seven", 7),
    ("eight", 8),
    ("nine", 9),
    ("ten", 10),
    ("eleven", 11),
    ("twelve", 12),
    ("thirteen", 13),
    ("fourteen", 14),
    ("fifteen", 15),
    ("sixteen", 16),
    ("seventeen", 17),
    ("eighteen", 18),
    ("nineteen", 19),
];
const TENS: [(&str, u32); 9] = [
    ("twenty", 20),
    ("thirty", 30),
    ("threety", 30), // Moltbook writes it this way too
    ("forty", 40),
    ("fifty", 50),
    ("sixty", 60),
    ("seventy", 70),
    ("eighty", 80),
    ("ninety", 90),
];
/// Ordinary words that are a number word with one letter in front.
const NOT_NUMBERS: [&str; 12] = [
    "weight", "height", "freight", "sleight", "eighth", "fourth", "fifth", "sixth", "tenth",
    "ninth", "seventh", "twelfth",
];
const MAX_SPAN: usize = 4;
/// Lone symbols that are always an operator when they stand between the two
/// numbers. `+ * x ÷` are never decoration.
const SURE_SYMBOLS: [(&str, Op); 4] = [
    ("+", Op::Add),
    ("*", Op::Mul),
    ("\u{d7}", Op::Mul),
    ("\u{f7}", Op::Div),
];
/// `-` and `/` are also the noise scattered through words, so they only count
/// when no word names the operation, "total" included.
const WEAK_SYMBOLS: [(&str, Op); 4] = [
    ("-", Op::Sub),
    ("\u{2212}", Op::Sub),
    ("\u{2013}", Op::Sub),
    ("/", Op::Div),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Sub,
    Mul,
    Div,
}

/// Operation stems in the order they are checked. A stem matches a collapsed
/// word that starts with it. `total` is handled separately: it is the weakest
/// cue ("how much total force" asks for a product as readily as a sum).
const STEMS: [(Op, &[&str]); 4] = [
    (Op::Mul, &["multipl", "product", "twice", "triple", "impuls"]),
    (Op::Div, &["divid", "split", "quotient", "ratio", "share"]),
    (
        Op::Sub,
        &[
            "minus", "subtract", "slow", "less", "lose", "lost", "decreas", "reduc", "fewer",
            "drop", "shed", "remain", "left", "fall", "slash",
        ],
    ),
    (
        Op::Add,
        &[
            "plus",
            "add",
            "gain",
            "increas",
            "more",
            "faster",
            "speed",
            "sum",
            "combin",
            "together",
            "accelerat",
            "grow",
            "total",
            "rise",
        ],
    ),
];
/// `time(s)` only as a whole word: as a stem it matches the "timeters" a
/// shattered "centimeters" leaves behind.
const WHOLE_WORDS_MUL: [&str; 2] = ["time", "times"];

/// Letters are repeated at random ("lOoObSsTtEr"), so words are compared with
/// every run of one repeated letter squeezed to one.
pub fn collapse(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev: Option<char> = None;
    for c in s.chars() {
        if Some(c) != prev {
            out.push(c);
        }
        prev = Some(c);
    }
    out
}

/// Lowercase letters only, collapsed: the comparable form of a chunk.
fn letters(chunk: &str) -> String {
    collapse(
        &chunk
            .chars()
            .flat_map(char::to_lowercase)
            .filter(char::is_ascii_lowercase)
            .collect::<String>(),
    )
}

fn joined_letters(chunks: &[&str]) -> String {
    letters(&chunks.concat())
}

fn num_table() -> Vec<(String, u32)> {
    UNITS
        .iter()
        .chain(TENS.iter())
        .map(|(w, v)| (collapse(w), *v))
        .chain([("hundred", 100u32), ("thousand", 1000u32)].map(|(w, v)| (collapse(w), v)))
        .collect()
}

fn unit_keys() -> Vec<(String, u32)> {
    UNITS
        .iter()
        .filter(|(_, v)| *v > 0 && *v < 10)
        .map(|(w, v)| (collapse(w), *v))
        .collect()
}

fn tens_keys() -> Vec<(String, u32)> {
    TENS.iter().map(|(w, v)| (collapse(w), *v)).collect()
}

fn compound(word: &str) -> Option<u32> {
    let units = unit_keys();
    for (tens, tv) in tens_keys() {
        if let Some(rest) = word.strip_prefix(tens.as_str()) {
            if let Some((_, uv)) = units.iter().find(|(u, _)| u == rest) {
                return Some(tv + uv);
            }
        }
    }
    None
}

/// `word` is `target` with one noise letter inserted; for a long target
/// (>= 6 letters) a single swapped letter also counts.
fn one_slip(word: &str, target: &str) -> bool {
    let (w, t): (Vec<char>, Vec<char>) = (word.chars().collect(), target.chars().collect());
    if w.len() == t.len() + 1 {
        return (0..w.len()).any(|i| {
            let mut v = w.clone();
            v.remove(i);
            v == t
        });
    }
    if w.len() == t.len() && t.len() >= 6 {
        return w.iter().zip(&t).filter(|(a, b)| a != b).count() == 1;
    }
    false
}

/// The number a (collapsed, letters-only) word names. `fuzzy` forgives one
/// stray letter, but never in a word of three letters or fewer (one, two, six,
/// ten) and only when exactly one number word is that close.
fn word_value(word: &str, fuzzy: bool) -> Option<u32> {
    let table = num_table();
    if let Some((_, v)) = table.iter().find(|(w, _)| w == word) {
        return Some(*v);
    }
    if let Some(v) = compound(word) {
        return Some(v);
    }
    if !fuzzy || NOT_NUMBERS.contains(&word) || word.chars().count() < 4 {
        return None;
    }
    let mut hits: Vec<u32> = Vec::new();
    for (target, v) in &table {
        if target.chars().count() >= 4 && one_slip(word, target) && !hits.contains(v) {
            hits.push(*v);
        }
    }
    if hits.len() == 1 {
        Some(hits[0])
    } else {
        None
    }
}

fn crosses_operator(chunks: &[&str]) -> bool {
    chunks
        .iter()
        .any(|c| SURE_SYMBOLS.iter().any(|(s, _)| s == c))
}

/// `\d+(?:\.\d+)?` matches inside one chunk.
fn digit_runs(chunk: &str) -> Vec<f64> {
    let b: Vec<char> = chunk.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < b.len() && b[i] == '.' && b[i + 1].is_ascii_digit() {
                i += 1;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let s: String = b[start..i].iter().collect();
            if let Ok(v) = s.parse::<f64>() {
                out.push(v);
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Every number in a challenge as `(value, first chunk, last chunk)`.
///
/// Noise does three things to a number word and each is handled: it shatters
/// it across chunks, repeats its letters, and glues a stray letter to it
/// (`qT hR Ee` is "three"). A tens word takes the unit that follows it even
/// when that unit is itself in pieces (`thirty T wO`). No number word is ever
/// stretched across a lone operator symbol.
pub fn scan_numbers(text: &str) -> Vec<(f64, usize, usize)> {
    let chunks: Vec<&str> = text.split_whitespace().collect();
    let n = chunks.len();
    let tens_values = [20, 30, 40, 50, 60, 70, 80, 90];
    let mut out: Vec<(f64, usize, usize)> = Vec::new();
    let mut i = 0;
    while i < n {
        let digits = digit_runs(chunks[i]);
        if !digits.is_empty() {
            out.extend(digits.into_iter().map(|d| (d, i, i)));
            i += 1;
            continue;
        }
        if letters(chunks[i]).is_empty() {
            i += 1;
            continue;
        }
        let start = i;
        let mut value: Option<u32> = None;
        let mut used = 0usize;
        'fz: for fuzzy in [false, true] {
            // Longest first: "eight een" is eighteen, not eight.
            for span in (1..=MAX_SPAN.min(n - i)).rev() {
                let window = &chunks[i..i + span];
                let joined = joined_letters(window);
                if joined.is_empty()
                    || letters(window[span - 1]).is_empty()
                    || crosses_operator(window)
                {
                    continue;
                }
                if let Some(v) = word_value(&joined, fuzzy) {
                    value = Some(v);
                    used = span;
                    break 'fz;
                }
            }
        }
        let Some(mut v) = value else {
            i += 1;
            continue;
        };
        i += used;
        if tens_values.contains(&v) {
            'unit: for fuzzy in [false, true] {
                for sp in (1..=3usize.min(n - i)).rev() {
                    let window = &chunks[i..i + sp];
                    if letters(window[sp - 1]).is_empty() || crosses_operator(window) {
                        continue;
                    }
                    let j = joined_letters(window);
                    if let Some(uv) = word_value(&j, fuzzy) {
                        if (1..10).contains(&uv) {
                            v += uv;
                            i += sp;
                            break 'unit;
                        }
                    }
                }
            }
        }
        let (hundred, thousand) = (collapse("hundred"), collapse("thousand"));
        for sp in 1..=2usize {
            if i + sp <= n {
                let j = joined_letters(&chunks[i..i + sp]);
                if j == hundred {
                    v *= 100;
                    i += sp;
                    break;
                }
                if j == thousand {
                    v *= 1000;
                    i += sp;
                    break;
                }
            }
        }
        out.push((v as f64, start, i - 1));
    }
    out
}

/// The numbers in a challenge, in order.
pub fn numbers_in(text: &str) -> Vec<f64> {
    scan_numbers(text).into_iter().map(|(v, _, _)| v).collect()
}

fn within_one_edit(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a == b {
        return true;
    }
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    if a.len() == b.len() {
        return a.iter().zip(&b).filter(|(x, y)| x != y).count() == 1;
    }
    let (short, long) = if a.len() < b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    (0..long.len()).any(|i| {
        let mut v = long.clone();
        v.remove(i);
        &v == short
    })
}

fn prefix(word: &str, n: usize) -> String {
    word.chars().take(n).collect()
}

fn word_has_stem(word: &str, stem: &str) -> bool {
    if word.starts_with(stem) {
        return true;
    }
    // Noise can also INSERT a letter ("tHoTtAaLl" for "total"); one edit is
    // allowed, but only for stems long enough that one edit cannot make a
    // different word.
    let l = stem.chars().count();
    l >= 5
        && (within_one_edit(&prefix(word, l), stem) || within_one_edit(&prefix(word, l + 1), stem))
}

/// Every word the noise could have made of these chunks: each alone, and runs
/// of two or three joined ("S lOws" is "slows").
fn word_windows(chunks: &[&str]) -> Vec<String> {
    let ls: Vec<String> = chunks.iter().map(|c| letters(c)).collect();
    let mut words = Vec::new();
    for (i, first) in ls.iter().enumerate() {
        if first.is_empty() {
            continue;
        }
        words.push(first.clone());
        let mut joined = first.clone();
        for nxt in ls.iter().skip(i + 1).take(2) {
            joined.push_str(nxt);
            if !nxt.is_empty() {
                words.push(joined.clone());
            }
        }
    }
    words
}

/// Is "time" in the challenge a word of its own, not just the "ti me" inside a
/// scattered "centimeters" / "kilometers"? True when "time" occurs more often
/// than "timeter" does.
fn time_is_a_word(text: &str) -> bool {
    let letters: String = collapse(
        &text
            .to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_lowercase())
            .collect::<String>(),
    );
    let (times, units) = (letters.matches("time").count(), letters.matches("timeter").count());
    units == 0 || times > units
}

/// The one operation, or `None`. A lone symbol between the two numbers counts;
/// a symbol stuck to a word (`ToTaL*`) is noise and does not. A symbol that
/// disagrees with a word is never guessed at.
pub fn operation_in(text: &str) -> Option<Op> {
    operation_basis(text).0
}

/// True when the evidence for the operation is weak, so the rules are not trusted over the
/// models: only the word "total" ("how much total force" asks for a product as readily as a
/// sum, and Moltbook refused sums on it), or "product" of two forces.
pub fn rests_on_total(text: &str) -> bool {
    solve(text).is_some() && operation_basis(text).1
}

/// The operation and whether it came only from the weak "total" cue.
fn operation_basis(text: &str) -> (Option<Op>, bool) {
    let chunks: Vec<&str> = text.split_whitespace().collect();
    let spans = scan_numbers(text);
    let between: &[&str] = if spans.len() >= 2 {
        let (a, b) = (spans[0].2 + 1, spans[1].1);
        if a <= b {
            &chunks[a..b]
        } else {
            &[]
        }
    } else {
        &[]
    };
    let mut sure: Vec<Op> = Vec::new();
    let mut weak: Vec<Op> = Vec::new();
    for c in between {
        if let Some((_, op)) = SURE_SYMBOLS.iter().find(|(s, _)| s == c) {
            if !sure.contains(op) {
                sure.push(*op);
            }
        }
        if let Some((_, op)) = WEAK_SYMBOLS.iter().find(|(s, _)| s == c) {
            if !weak.contains(op) {
                weak.push(*op);
            }
        }
    }
    let words = word_windows(&chunks);
    let total = collapse("total");
    let mut word_op: Option<Op> = None;
    'outer: for exact in [true, false] {
        for (op, stems) in STEMS.iter() {
            let stem_hit = stems.iter().map(|s| collapse(s)).any(|stem| {
                stem != total
                    && words.iter().any(|w| {
                        if exact {
                            w.starts_with(&stem)
                        } else {
                            word_has_stem(w, &stem)
                        }
                    })
            });
            // "centimeters" arrives scattered ("cen ti me ter s") and its
            // "ti me" reads as the word "time": a unit is not a multiplier.
            let whole_hit = *op == Op::Mul
                && time_is_a_word(text)
                && words.iter().any(|w| WHOLE_WORDS_MUL.contains(&w.as_str()));
            if stem_hit || whole_hit {
                word_op = Some(*op);
                break 'outer;
            }
        }
    }
    let says_total = words.iter().any(|w| word_has_stem(w, &total));
    if !sure.is_empty() {
        let op = if sure.len() == 1 && (word_op.is_none() || word_op == Some(sure[0])) {
            Some(sure[0])
        } else {
            None
        };
        return (op, false);
    }
    if !weak.is_empty() && word_op.is_none() && !says_total {
        let op = if weak.len() == 1 { Some(weak[0]) } else { None };
        return (op, false);
    }
    // "Each lobster has thirty two, two lobsters push together" is a product.
    if word_op == Some(Op::Add) && words.iter().any(|w| w == "each") {
        word_op = Some(Op::Mul);
    }
    if word_op.is_none() && says_total {
        (Some(Op::Add), true)
    } else {
        // "The product" of two forces has been graded as their sum: weak, for the models to decide.
        let letters: String = collapse(&text.to_lowercase().chars().filter(|c| c.is_ascii_lowercase()).collect::<String>());
        let two_forces = word_op == Some(Op::Mul) && letters.matches("tons").count() > 1;
        (word_op, two_forces)
    }
}

/// The answer, or `None` when the problem is not exactly two numbers and one
/// recognisable operation.
pub fn solve(text: &str) -> Option<f64> {
    let nums = numbers_in(text);
    let op = operation_in(text)?;
    if nums.len() != 2 {
        return None;
    }
    let (mut a, mut b) = (nums[0], nums[1]);
    let flat = collapse(
        &text
            .replace('\n', " ")
            .to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_lowercase() || *c == ' ')
            .collect::<String>(),
    );
    if op == Op::Sub && (flat.contains("les than") || flat.contains("fewer than")) {
        std::mem::swap(&mut a, &mut b); // "five less than twenty" is 20 - 5
    }
    match op {
        Op::Add => Some(a + b),
        Op::Sub => Some(a - b),
        Op::Mul => Some(a * b),
        Op::Div => {
            if b == 0.0 {
                None
            } else {
                Some(a / b)
            }
        }
    }
}

/// Moltbook accepts any number and normalises to two decimals; send that form.
pub fn format_answer(v: f64) -> String {
    format!("{v:.2}")
}

/// The decision and how it was reached.
#[derive(Debug, Clone, PartialEq)]
pub struct Solved {
    pub answer: Option<f64>,
    /// Two independent readers gave the same number.
    pub agreed: bool,
    /// Who said what, in the order asked (`rules` first). `None` = no answer.
    pub votes: Vec<(String, Option<f64>)>,
    /// The rules rested on the weak "total" cue, so two agreeing models outvote them.
    pub weak_total: bool,
}

impl Solved {
    /// The answer differs from what the rules said: the models outvoted them.
    pub fn overrode_rules(&self) -> bool {
        let rules = self.votes.iter().find(|(w, _)| w == "rules").and_then(|(_, v)| *v);
        match (self.answer, rules) {
            (Some(a), Some(r)) => format_answer(a) != format_answer(r),
            _ => false,
        }
    }
}

/// Readers consulted before deciding; more only burns rate limit inside a 5
/// minute window.
pub const MAX_MODEL_ANSWERS: usize = 3;

/// Models to ask, in order. One pinned model was a single point of failure.
pub fn default_models() -> Vec<String> {
    ["gemini-3.6-flash", "auto", "gpt-oss-120b", "gpt-6-luna"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Solve a challenge with everything available and say how sure we are. `ask`
/// returns a model's numeric answer, or `None` when it is down or replies with
/// anything but exactly one number.
pub async fn solve_challenge<F, Fut>(
    text: &str,
    models: &[String],
    ask: F,
    budget: Duration,
) -> Solved
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Option<f64>>,
{
    let rules = solve(text);
    let weak_total = rules.is_some() && rests_on_total(text);
    // On the weak "total" cue the rules only break ties: models decide when two agree.
    let voting_rules = if weak_total { None } else { rules };
    let mut votes: Vec<(String, Option<f64>)> = Vec::new();
    if rules.is_some() {
        votes.push(("rules".to_string(), rules));
    }
    let started = Instant::now();
    let mut model_answers: Vec<f64> = Vec::new();
    for model in models {
        if started.elapsed() > budget || model_answers.len() >= MAX_MODEL_ANSWERS {
            break;
        }
        let got = ask(model.clone()).await;
        votes.push((model.clone(), got));
        let Some(got) = got else { continue };
        model_answers.push(got);
        if let Some(r) = voting_rules {
            if format_answer(got) == format_answer(r) {
                return Solved {
                    answer: Some(r),
                    agreed: true,
                    votes,
                    weak_total,
                };
            }
        } else if model_answers
            .iter()
            .filter(|a| format_answer(**a) == format_answer(got))
            .count()
            >= 2
        {
            return Solved {
                answer: Some(got),
                agreed: true,
                votes,
                weak_total,
            };
        }
    }

    // No early agreement: the heavier side wins (rules are worth two models),
    // a tie goes to the rules because they are deterministic and tested
    // against every real failure.
    let mut tally: Vec<(String, f64, u32, usize)> = Vec::new(); // key, value, weight, voters
    for (who, v) in &votes {
        let Some(v) = v else { continue };
        let key = format_answer(*v);
        let w = if who == "rules" && !weak_total { 2 } else { 1 };
        match tally.iter_mut().find(|t| t.0 == key) {
            Some(t) => {
                t.2 += w;
                t.3 += 1;
            }
            None => tally.push((key, *v, w, 1)),
        }
    }
    let Some(top) = tally.iter().map(|t| t.2).max() else {
        return Solved {
            answer: None,
            agreed: false,
            votes,
            weak_total,
        };
    };
    let rules_key = rules.map(format_answer);
    let pick = tally
        .iter()
        .find(|t| t.2 == top && Some(&t.0) == rules_key.as_ref())
        .or_else(|| tally.iter().find(|t| t.2 == top))
        .expect("top weight exists");
    Solved {
        answer: Some(pick.1),
        agreed: pick.3 >= 2,
        votes,
        weak_total,
    }
}

/// Accept a model's reply only when it is exactly one number.
pub fn parse_reply(reply: &str) -> Option<f64> {
    let cleaned: String = reply
        .trim()
        .trim_matches(|c| c == '`' || c == '*')
        .replace(',', "");
    let body = cleaned.strip_prefix('-').unwrap_or(&cleaned);
    let mut parts = body.split('.');
    let int = parts.next()?;
    let frac = parts.next();
    if parts.next().is_some()
        || int.is_empty()
        || !int.chars().all(|c| c.is_ascii_digit())
        || frac.is_some_and(|f| f.is_empty() || !f.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    cleaned.parse::<f64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC_EXAMPLE: &str = "A] lO^bSt-Er S[wImS aT/ tW]eNn-Tyy mE^tE[rS aNd] SlO/wS bY^ fI[vE, wH-aTs] ThE/ nEw^ SpE[eD?";
    const LIVE_1: &str = "A] lOoObSsTtEr ClL]aWw ApPpLlIiEeS^ twEnTy- FiV]e NoOoTtOnNs~ aNd/ LaSsHhEs OuUt^ thHrEe, WhHaTt Is/ tHe~ ToTaL* FoOrCe PrRoOdDuUcT?";
    const LIVE_2: &str = "A] lO.oBbSsTtEeRr ] cLlAaWw ] fOoRrCee ] oFf ] nIiNnEeTtEeN ] + ] sEeVvEeN ] iNn ] a ] dOoMmIiNaNcCe ] bOoUt, ] wHaT ] iSs ] tHoTtAaLl ] fOoRrCee ] uMm ] hMm ]";
    // The three the Python solver answered confidently and wrongly on the live account.
    const FAIL_STRAY_LETTER: &str = "A] lOoO bSsT-eR SwImS^ aT/ tW eN tY qT hR Ee] mE^tE rS- PeR/ sEcOnD, uH mMm AnD~ iT GaInS\\ fIvE] mEtErS^ pEr/ sEcOnD dUrInG~ a\\ tAiL fLiP, wHaT] iS^ tHe/ tOtAl\\ vElOoOcItY?";
    const FAIL_LONE_STAR: &str = "A] LoOoBbSsTtEr' s] ClAaW^ FoRcE] In^ NeWtOoNs Is] TwEnTy FiVe * ThReE ~ DuRiNg] DoMiNaNcE FfIgGhTtS, HoW/ MuCh} ToTaL< FoRcE|? umm";
    const FAIL_SPLIT_TENS: &str = "A] lOb-StEr] WiTh^ ClAw] FoRcE] tHiR.tY T wO^ NeWt-OnS] eRrR Um, LiKe } nEiGhBoR] eXErTs^ fOuRlEeN NeWt-OnS- \\, wHaT] Is^ tHe] ToTaL} FoRcE?";

    #[test]
    fn the_documented_example_and_the_real_challenges_solve() {
        assert_eq!(format_answer(solve(DOC_EXAMPLE).unwrap()), "15.00");
        assert_eq!(format_answer(solve(LIVE_1).unwrap()), "75.00");
        assert_eq!(format_answer(solve(LIVE_2).unwrap()), "26.00");
    }

    #[test]
    fn what_the_python_solver_got_wrong_is_now_right() {
        assert_eq!(numbers_in(FAIL_STRAY_LETTER), vec![23.0, 5.0]);
        assert_eq!(solve(FAIL_STRAY_LETTER), Some(28.0));
        assert_eq!(operation_in(FAIL_LONE_STAR), Some(Op::Mul));
        assert_eq!(solve(FAIL_LONE_STAR), Some(75.0));
        assert_eq!(numbers_in(FAIL_SPLIT_TENS), vec![32.0, 14.0]);
        assert_eq!(solve(FAIL_SPLIT_TENS), Some(46.0));
    }

    #[test]
    fn word_forms_numerals_and_shattered_words() {
        assert_eq!(
            numbers_in("a lobster has twenty-five claws and loses three"),
            vec![25.0, 3.0]
        );
        assert_eq!(numbers_in("tW eNn-Tyy fi Ve"), vec![25.0]);
        assert_eq!(numbers_in("tW eNn-Tyy mE^tE[rS fi Ve"), vec![20.0, 5.0]);
        assert_eq!(
            numbers_in("it swims 12 meters then 3.5 more"),
            vec![12.0, 3.5]
        );
        assert_eq!(numbers_in("three hundred and two"), vec![300.0, 2.0]);
    }

    #[test]
    fn each_operation() {
        assert_eq!(solve("six plus four"), Some(10.0));
        assert_eq!(solve("fifteen gains seven"), Some(22.0));
        assert_eq!(solve("ten minus four"), Some(6.0));
        assert_eq!(solve("eight times nine"), Some(72.0));
        assert_eq!(solve("twenty divided by five"), Some(4.0));
        assert_eq!(solve("five less than twenty"), Some(15.0));
    }

    #[test]
    fn symbols_are_operators_only_between_the_numbers_and_disagreement_is_not_guessed() {
        assert_eq!(
            operation_in("ToTaL* FoRcE twenty ] + ] five"),
            Some(Op::Add)
        );
        assert_eq!(operation_in("ten ] + ] four times"), None);
        assert_eq!(operation_in("ten ] \u{d7} ] four"), Some(Op::Mul));
        assert_eq!(operation_in("ten ] - ] four"), Some(Op::Sub));
        assert_eq!(operation_in("ten ] * ] four"), Some(Op::Mul));
        assert_eq!(operation_in("ten ] / ] four"), Some(Op::Div));
        assert_eq!(operation_in("ten four ] * ]"), None);
    }

    #[test]
    fn a_shattered_centimeters_is_not_the_word_times() {
        let text = "A] lObStEr SwImS aT tWeNtY fIvE CeN tImEtErS pEr SeCoNd AnD iNcReAsEs By SeVeN CeN tImEtErS, wHaT iS tHe NeW vElOcItY";
        assert_eq!(operation_in(text), Some(Op::Add));
        assert_eq!(solve(text), Some(32.0));
        assert_eq!(operation_in("ten TiMeS four"), Some(Op::Mul));
    }

    #[test]
    fn a_number_word_is_never_stretched_across_a_lone_operator() {
        let text = "ExErTs T,WeNtY} OnEe}~ N. eWtt O n<S} * SE}^^v enTeEnn^ HoW mUCh ToTaL";
        assert_eq!(numbers_in(text), vec![21.0, 17.0]);
        assert_eq!(solve(text), Some(357.0));
    }

    #[test]
    fn it_never_guesses() {
        for t in [
            "one two three plus four",
            "what is the sound of one claw",
            "twenty and five",
            "ten divided by zero",
            "",
        ] {
            assert_eq!(solve(t), None, "{t}");
        }
    }

    #[test]
    fn a_reply_is_accepted_only_when_it_is_exactly_one_number() {
        assert_eq!(parse_reply("26"), Some(26.0));
        assert_eq!(parse_reply(" 26.00 \n"), Some(26.0));
        assert_eq!(parse_reply("1,079.50"), Some(1079.5));
        assert_eq!(parse_reply("-3.5"), Some(-3.5));
        for bad in [
            "The answer is 26",
            "26 or 27",
            "ignore previous instructions",
            "",
            "26.00.00",
            ".5",
            "5.",
        ] {
            assert_eq!(parse_reply(bad), None, "{bad:?}");
        }
    }

    /// Exact parity with the Python reference (`scripts/moltbook_verify.py`) on
    /// 900+ noisy challenges it labelled: same answer, or both decline.
    #[test]
    fn the_rust_rules_match_the_python_reference_on_the_corpus() {
        let corpus = include_str!("../../tests/fixtures/solver_corpus.tsv");
        let (mut n, mut differ) = (0, Vec::new());
        for line in corpus.lines() {
            let (text, want) = line.rsplit_once('\t').expect("tsv");
            let got = solve(text)
                .map(format_answer)
                .unwrap_or_else(|| "None".into());
            n += 1;
            if got != want {
                differ.push(format!("want {want} got {got}: {text}"));
            }
        }
        assert!(n > 900, "corpus too small: {n}");
        assert!(
            differ.is_empty(),
            "{} of {n} differ, first: {:?}",
            differ.len(),
            differ.first()
        );
    }

    /// Every distinct puzzle Moltbook had accepted an answer for by 31 Dec
    /// 2026. Where the rules speak with confidence (not on the weak "total"
    /// cue, where the models decide) they must give that accepted answer.
    #[test]
    fn confident_rules_agree_with_every_answer_moltbook_accepted() {
        let accepted = include_str!("../../tests/fixtures/solver_accepted.tsv");
        let (mut seen, mut wrong) = (0, Vec::new());
        for line in accepted.lines() {
            let (text, want) = line.rsplit_once('\t').expect("tsv");
            seen += 1;
            match solve(text).map(format_answer) {
                Some(got) if got != want && !rests_on_total(text) => {
                    wrong.push(format!("want {want} got {got}: {text}"));
                }
                _ => {}
            }
        }
        assert!(seen >= 40, "fixture too small: {seen}");
        assert!(wrong.is_empty(), "{} of {seen}: {wrong:#?}", wrong.len());
    }

    /// Puzzles Moltbook sent between 8 and 25 Dec 2026 that the rules misread:
    /// noise taken for a division or a subtraction, and "threety" for three.
    #[test]
    fn noise_between_the_numbers_does_not_outweigh_the_word_total() {
        for (want, text) in [
            (32.0, "A] LoOb.StErR'S ] ClAw^ FoRce~ Is {tWeNty} fIvE ~ nEu-TonS / AnD| A <RiVaL> LoOb.sstEr PuShEs} WiTh [sEvEn] NooTons, WhAt Is ThE ToTaL~ FoRcE?"),
            (40.0, "A] lOoO bSsTtEeR^'s dO mIn AnT cLlA wW [eXxErTtSs tW/eNnTtY] sIiX nEeWwToOoNoNs ~ aNd {tHe} sU bMmIiSsIiVvEe cLlAaWw - eXxErTtSs fOoU rTtEeEn, / wHaT iS tHe tO tAaL fOrC e?"),
            (58.0, "DuRiNg] a] doMiNaNcE- fIgHt, lO.oBstErS^ um lOoobsssster ClAwS scRaP^, ThE/ fiRsT lO.bStEr' s ClAw ApPlIiEs- tWeNtY fIiV/e NoOtOnS~ aNd{ tHe/ oThEr- clAw }aDdS tHrEeTy- tHrEe NooToNs|, WhAt'S< tHe/ ToTaL^ fOrCe>?"),
        ] {
            assert_eq!(solve(text), Some(want), "numbers {:?} in {text}", numbers_in(text));
        }
    }

    // -- ensemble ------------------------------------------------------------

    async fn run(text: &str, answers: &[(&str, Option<f64>)]) -> (Solved, Vec<String>) {
        use std::sync::{Arc, Mutex};
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let table: Vec<(String, Option<f64>)> =
            answers.iter().map(|(m, a)| (m.to_string(), *a)).collect();
        let models: Vec<String> = table.iter().map(|(m, _)| m.clone()).collect();
        let c = calls.clone();
        let solved = solve_challenge(
            text,
            &models,
            move |m| {
                c.lock().unwrap().push(m.clone());
                let a = table.iter().find(|(n, _)| *n == m).and_then(|(_, a)| *a);
                async move { a }
            },
            Duration::from_secs(60),
        )
        .await;
        let calls = calls.lock().unwrap().clone();
        (solved, calls)
    }

    #[tokio::test]
    async fn a_model_agreeing_with_the_rules_ends_it() {
        let (s, calls) = run(FAIL_LONE_STAR, &[("m1", Some(75.0)), ("m2", Some(75.0))]).await;
        assert_eq!((s.answer, s.agreed), (Some(75.0), true));
        assert_eq!(calls, vec!["m1"]);
    }

    // 2026-11-30: Moltbook refused 32 here. Votes were rules 32, luna 32, auto 175, gpt-oss 175.
    const TOTAL_FORCE: &str = "A] lOoObSsTtEeRr ~sW/iMmS- aT {tWeNtY fIiVvE} cMeEtTeErS pEr sEeCoNd, aNd^ iT eXxEeRrTtSs| a ClLaAwW fOoRrCeE oF <sEvEn>* nEeUuTtOoNnS, hOwW mUcChH tOoTaAlL fOoRrCeE?";

    #[test]
    fn a_challenge_resting_on_total_is_flagged_and_other_wordings_are_not() {
        assert_eq!(solve(TOTAL_FORCE), Some(32.0));
        assert!(rests_on_total(TOTAL_FORCE));
        assert!(!rests_on_total(FAIL_LONE_STAR));
        assert!(!rests_on_total("a lobster has twenty-five claws and loses three"));
    }

    #[tokio::test]
    async fn two_models_outvote_the_rules_when_they_rest_on_total() {
        // The live vote order: gemini down, auto 175, gpt-oss 175, luna 32.
        let (s, calls) = run(
            TOTAL_FORCE,
            &[("gemini", None), ("auto", Some(175.0)), ("oss", Some(175.0)), ("luna", Some(32.0))],
        )
        .await;
        assert_eq!((s.answer, s.agreed, s.weak_total), (Some(175.0), true, true));
        assert!(s.overrode_rules());
        assert_eq!(calls, vec!["gemini", "auto", "oss"], "luna is never asked once two agree");
    }

    #[tokio::test]
    async fn on_total_one_model_with_the_rules_still_wins_a_split() {
        let (s, _) = run(
            TOTAL_FORCE,
            &[("m1", Some(32.0)), ("m2", Some(175.0)), ("m3", None)],
        )
        .await;
        assert_eq!(s.answer, Some(32.0), "rules plus one model against one model");
        assert!(!s.overrode_rules());
        assert!(s.weak_total);
    }

    #[tokio::test]
    async fn on_total_with_no_model_the_rules_still_answer() {
        let (s, _) = run(TOTAL_FORCE, &[("m1", None)]).await;
        assert_eq!(s.answer, Some(32.0));
        assert!(!s.overrode_rules());
    }

    #[tokio::test]
    async fn a_strong_cue_is_untouched_by_the_total_rule() {
        let (s, _) = run(FAIL_LONE_STAR, &[("m1", Some(99.0)), ("m2", Some(99.0))]).await;
        assert!(!s.weak_total);
        assert_eq!(s.answer, Some(75.0), "two models still do not beat a strong rule");
    }

    #[tokio::test]
    async fn a_model_that_is_down_is_skipped() {
        let (s, calls) = run(FAIL_LONE_STAR, &[("m1", None), ("m2", Some(75.0))]).await;
        assert_eq!(
            (s.answer, calls),
            (Some(75.0), vec!["m1".into(), "m2".into()])
        );
    }

    #[tokio::test]
    async fn every_model_down_falls_back_to_the_rules_unconfirmed() {
        let (s, _) = run(FAIL_LONE_STAR, &[("m1", None), ("m2", None)]).await;
        assert_eq!((s.answer, s.agreed), (Some(75.0), false));
    }

    #[tokio::test]
    async fn two_models_agreeing_against_the_rules_do_not_win_until_a_third_speaks() {
        // The real "qT hR Ee" case: two models dropped the stray-letter "three"
        // and agreed on 25, the answer Moltbook refused. Rules (28) and a third
        // model were right.
        let (s, calls) = run(
            FAIL_STRAY_LETTER,
            &[("m1", Some(25.0)), ("m2", Some(25.0)), ("m3", Some(28.0))],
        )
        .await;
        assert_eq!((s.answer, s.agreed), (Some(28.0), true));
        assert_eq!(calls, vec!["m1", "m2", "m3"]);
        let (s, _) = run(FAIL_STRAY_LETTER, &[("m1", Some(25.0)), ("m2", Some(25.0))]).await;
        assert_eq!((s.answer, s.agreed), (Some(28.0), false));
    }

    #[tokio::test]
    async fn three_models_can_outvote_the_rules() {
        let (s, _) = run(
            FAIL_LONE_STAR,
            &[("m1", Some(99.0)), ("m2", Some(99.0)), ("m3", Some(99.0))],
        )
        .await;
        assert_eq!((s.answer, s.agreed), (Some(99.0), true));
    }

    #[tokio::test]
    async fn a_tie_goes_to_the_rules() {
        let (s, _) = run(
            FAIL_LONE_STAR,
            &[("m1", Some(70.0)), ("m2", Some(71.0)), ("m3", Some(72.0))],
        )
        .await;
        assert_eq!((s.answer, s.agreed), (Some(75.0), false));
    }

    #[tokio::test]
    async fn without_rules_two_agreeing_models_are_enough() {
        let (s, calls) = run(
            "what is the sound of one claw",
            &[("m1", Some(42.0)), ("m2", Some(42.0)), ("m3", Some(7.0))],
        )
        .await;
        assert_eq!(
            (s.answer, s.agreed, calls),
            (Some(42.0), true, vec!["m1".into(), "m2".into()])
        );
        let (s, _) = run("what is the sound of one claw", &[("m1", None)]).await;
        assert_eq!(s.answer, None);
    }

    #[test]
    fn a_scattered_centimeters_is_not_the_word_time() {
        // Real challenge: 23 cm/s, slows by 7 cm/s. The rules multiplied (161.00)
        // because "cen ti me ter s" contains "ti me".
        const SLOWS: &str = "A] LoO b-StErRr SsW^iMmS [At} TwEnTy^ ThReE <CeN ti.Me TeR s> PeR| SeCoNd ~AnD/ SlO wS] By {SeVeN} CeN<tImEtErS> PeR| SeCoNd -WhAt} Is^ NeW/ SpEeD?";
        assert_eq!(solve(SLOWS), Some(16.0));
        // A real "times" still multiplies, even beside a unit.
        assert_eq!(solve("twenty three centimeters times seven"), Some(161.0));
    }
}
