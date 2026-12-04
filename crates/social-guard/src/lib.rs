// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Pure copy-safety rules shared by every social publisher.
//!
//! Extracted from `plugins/social/src/guard.rs` — only the parts that are
//! platform-agnostic: wording lint, figure-requires-evidence, link limits,
//! hype/drafting-note/never-publish lists, and 4-word shingle overlap.
//! Cadence rules (gaps, caps, community rotation) stay with each strategy.
//!
//! No I/O, no clock, no platform knowledge — safe to call from anywhere.

use std::collections::HashSet;

/// The post shape the rules judge. Strategies map their own post type onto
/// this; nothing here knows what a "community" or "product" is beyond the
/// fields below.
#[derive(Debug, Clone, Default)]
pub struct CopyCheck<'a> {
    pub title: Option<&'a str>,
    pub body: &'a str,
    /// Promo posts get tighter word bounds and may not carry figures at all.
    pub is_promo: bool,
    /// Evidence pointer recorded by the writer; figures require a real one.
    pub evidence: Option<&'a str>,
    /// Product name the post must name plainly, if this is a product post.
    pub product: Option<&'a str>,
    /// `(min, max)` body words for this platform. `None` keeps the long-form
    /// defaults (25-400 words, 35-220 for promo), which suit Moltbook but
    /// reject a short post on X or Threads.
    pub words: Option<(usize, usize)>,
}

// -- text helpers -------------------------------------------------------------

fn strip_urls(text: &str) -> String {
    text.split_whitespace()
        .filter(|w| !is_url(w))
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_url(w: &str) -> bool {
    let w = w.trim_matches(|c: char| "([<\"'".contains(c));
    w.starts_with("http://") || w.starts_with("https://")
}

/// Lowercased host of a URL-ish word: scheme, credentials, port and path
/// stripped, trailing punctuation ignored.
fn url_host(w: &str) -> String {
    let w = w
        .trim_matches(|c: char| "([<\"'".contains(c))
        .trim_end_matches(|c: char| ".,;:!?)]}>".contains(c));
    let rest = w.split("://").nth(1).unwrap_or(w);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_lowercase()
}

/// `text` without the hashtags that trail its last sentence on the same line
/// ("...fits your work? #Python #AI"): tags close a post, they are not prose.
fn strip_trailing_hashtags(text: &str) -> String {
    let mut t = text.trim_end().to_string();
    loop {
        let Some(i) = t.rfind(char::is_whitespace) else { break };
        let word = &t[i..].trim_start();
        let is_tag = word.starts_with('#')
            && word.len() > 1
            && word[1..].chars().all(|c| c.is_alphanumeric() || c == '_');
        if !is_tag {
            break;
        }
        t.truncate(i);
        t = t.trim_end().to_string();
    }
    t
}

/// A line made only of hashtags — a closing tag line is not prose.
fn is_hashtag_line(line: &str) -> bool {
    let mut any = false;
    for w in line.split_whitespace() {
        if !(w.starts_with('#') && w.len() > 1) {
            return false;
        }
        any = true;
    }
    any
}

fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in strip_urls(text).chars().flat_map(char::to_lowercase) {
        if c.is_alphanumeric() || c == '\'' {
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn shingles(text: &str, n: usize) -> HashSet<String> {
    let w = words(text);
    if w.len() < n {
        return Default::default();
    }
    w.windows(n).map(|x| x.join(" ")).collect()
}

/// Share of `new`'s 4-word phrases that already appear in `old`.
/// Used to stop the same wording shipping twice.
pub fn overlap(new: &str, old: &str) -> f64 {
    let mine = shingles(new, 4);
    if mine.is_empty() {
        return 0.0;
    }
    let theirs = shingles(old, 4);
    mine.intersection(&theirs).count() as f64 / mine.len() as f64
}

// -- lists --------------------------------------------------------------------

/// Words that read as spam to people and to platform filters. Public so a
/// drafting prompt can tell the writer which words the reviewer refuses.
pub const HYPE: &[&str] = &[
    "revolutionary",
    "game-changer",
    "game-changing",
    "gamechanger",
    "unlock",
    "supercharge",
    "supercharged",
    "10x",
    "skyrocket",
    "cutting-edge",
    "next-gen",
    "next-generation",
    "world-class",
    "best-in-class",
    "limited time",
    "act now",
    "guaranteed",
    "don't miss",
    "dont miss",
];

/// A model's own working, never a finished post. Deterministic: no model here.
const DRAFTING_NOTES: &[&str] = &[
    "revision notes",
    "applied silently",
    "apply them silently",
    "let me draft",
    "let me write",
    "let me count",
    "let's draft",
    "need to write as",
    "word count",
    "output only the finished post",
    "constraints:",
    "draft ideas:",
    "source material:",
    "as an ai language model",
];

/// Strings that must never leave: credentials and our own filesystem layout.
const NEVER_PUBLISH: &[&str] = &[
    "begin private key",
    "bearer ",
    "api_key",
    "api-key",
    "secret_key",
    "/home/",
    "/mnt/",
    "~/.t3rnel",
    "127.0.0.1",
    "localhost:",
];

const NO_EVIDENCE: &[&str] = &[
    "",
    "none",
    "n/a",
    "na",
    "no measurements",
    "no measurements claimed",
];

/// Link hosts that have tripped platform spam filters. A blacklist, not a
/// whitelist: every other domain stays allowed. Matched on the host and its
/// subdomains.
pub const BLOCKED_LINK_DOMAINS: &[&str] = &["gumroad.com"];

/// Every figure in `text`: a token that starts with a digit or `$`, or ends in
/// `%`. A word with a digit inside it ("T3rnel", "x402") is a name, not a figure.
pub fn figure_tokens(text: &str) -> Vec<String> {
    strip_urls(text)
        .split_whitespace()
        .map(|tok| {
            tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '%' && c != '$')
                .to_lowercase()
        })
        .filter(|t| {
            t.chars().any(|c| c.is_ascii_digit())
                && (t.starts_with(|c: char| c.is_ascii_digit() || c == '$') || t.ends_with('%'))
        })
        .collect()
}

fn evidence_is_real(evidence: Option<&str>) -> bool {
    let e = evidence.unwrap_or("").trim().to_lowercase();
    if NO_EVIDENCE.contains(&e.as_str()) {
        return false;
    }
    !(e.contains("no measurements") || e.contains("topic rotation"))
}

/// The first drafting-note phrase in `text`, if any.
pub fn drafting_notes(text: &str) -> Option<&'static str> {
    let l = text.to_lowercase();
    DRAFTING_NOTES.iter().find(|n| l.contains(*n)).copied()
}

// -- the platform-neutral egress check -------------------------------------------

/// Most links any one post may carry.
pub const MAX_LINKS_PER_POST: usize = 2;

/// Problems that make text unsafe to send to any platform, regardless of its
/// length or shape: credentials and our own filesystem layout, a model's
/// drafting notes, links to blocked domains, and link spam. Unlike
/// [`check_copy`] this carries no title, length or sentence rules, so it fits
/// a 200-character post as well as a long one. Empty when the text may go.
pub fn check_egress(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_lowercase();
    for bad in NEVER_PUBLISH {
        if lower.contains(bad) {
            out.push(format!("contains {bad:?}, which must never be published"));
            break;
        }
    }
    for note in DRAFTING_NOTES {
        if lower.contains(note) {
            out.push(format!("reads as a model's drafting notes ({note:?})"));
            break;
        }
    }
    let links: Vec<&str> = text.split_whitespace().filter(|w| is_url(w)).collect();
    if links.len() > MAX_LINKS_PER_POST {
        out.push(format!("more than {MAX_LINKS_PER_POST} links"));
    }
    for w in &links {
        let host = url_host(w);
        if BLOCKED_LINK_DOMAINS
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
        {
            out.push(format!("link to blocked domain {host:?}"));
            break;
        }
    }
    out
}

// -- the check -----------------------------------------------------------------

/// Problems with a post's wording; empty when it is fine.
pub fn check_copy(post: &CopyCheck) -> Vec<String> {
    let mut out = Vec::new();
    let title = post.title.unwrap_or("").trim();
    let body = post.body.trim();
    let promo = post.is_promo;
    let lower_all = format!("{title}\n{body}").to_lowercase();

    if title.is_empty() {
        out.push("title is missing".into());
    }
    let title_max = if promo { 120 } else { 200 };
    if title.chars().count() > title_max {
        out.push(format!("title is longer than {title_max} characters"));
    }
    let t0 = title.chars().next();
    if title.starts_with("**")
        || title.starts_with('#')
        || title.starts_with("- ")
        || title.ends_with(':')
        || (t0.is_some_and(|c| c.is_ascii_digit()) && title.chars().nth(1) == Some('.'))
    {
        out.push("title reads as a markdown label or list item, not a title".into());
    }
    for note in DRAFTING_NOTES {
        if lower_all.contains(note) {
            out.push(format!("reads as a model's drafting notes ({note:?})"));
            break;
        }
    }
    for bad in NEVER_PUBLISH {
        if lower_all.contains(bad) {
            out.push(format!("contains {bad:?}, which must never be published"));
            break;
        }
    }

    let n_words = words(body).len();
    let (min, max) = post.words.unwrap_or(if promo { (35, 220) } else { (25, 400) });
    if n_words < min {
        out.push(format!("too short ({n_words} words; at least {min})"));
    }
    if n_words > max {
        out.push(format!("too long ({n_words} words; at most {max})"));
    }
    // Cut off mid-sentence: the last visible character must end a sentence. A
    // closing "Product: https://…" line (added by code for link products) is
    // not prose and is not judged.
    let prose_lines: Vec<&str> = body.lines().map(str::trim_end).collect();
    let mut end = prose_lines.len();
    while end > 0
        && (prose_lines[end - 1].trim().is_empty()
            || prose_lines[end - 1].split_whitespace().any(is_url)
            || is_hashtag_line(prose_lines[end - 1]))
    {
        end -= 1;
    }
    let tail = strip_trailing_hashtags(&prose_lines[..end].join("\n"));
    let last = tail
        .trim_end_matches(|c: char| "\"')]*_ \n".contains(c))
        .chars()
        .last();
    if !matches!(last, Some('.') | Some('?') | Some('!')) {
        out.push("does not end like a finished post (cut off mid-sentence?)".into());
    }

    let urls = body.split_whitespace().filter(|w| is_url(w)).count();
    if urls > 1 {
        out.push("more than one link".into());
    }
    for w in body.split_whitespace().filter(|w| is_url(w)) {
        let host = url_host(w);
        if BLOCKED_LINK_DOMAINS
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
        {
            out.push(format!("link to blocked domain {host:?}"));
            break;
        }
    }
    for h in HYPE {
        if lower_all.contains(h) {
            out.push(format!("hype wording ({h:?})"));
            break;
        }
    }
    // A figure with no recorded evidence is invented; a promo may carry none.
    if let Some(fig) = figure_tokens(&format!("{title}\n{body}")).into_iter().next() {
        if promo || !evidence_is_real(post.evidence) {
            out.push(format!(
                "states a figure ({fig:?}) with no evidence recorded"
            ));
        }
    }
    if let Some(product) = post.product {
        let name = product.split(" (").next().unwrap_or(product).to_lowercase();
        if !lower_all.contains(&name) {
            out.push(format!("the product is not named (say {name:?} plainly)"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_hashtag_after_the_last_sentence_on_the_same_line_is_not_a_cut_off() {
        // Real growth draft (Threads, 2026-12-04) refused as "cut off mid-sentence".
        let body = "This is a GitHub repository, but the available details do not say what it does or who it helps, so I would read the readme first. What would you want to know before deciding if it fits your work? #Python";
        let problems = check_copy(&CopyCheck {
            title: None,
            body,
            is_promo: false,
            evidence: Some("source material: github m1"),
            product: None,
            words: Some((6, 100)),
        });
        assert!(!problems.iter().any(|p| p.contains("cut off")), "{problems:?}");
        assert_eq!(strip_trailing_hashtags("Done. #A #B_2"), "Done.");
        // A real cut-off before the tags is still caught.
        let cut = check_copy(&CopyCheck { body: "It starts well and then trails off into the #Python", ..CopyCheck { title: None, body, is_promo: false, evidence: Some("x"), product: None, words: Some((3, 100)) } });
        assert!(cut.iter().any(|p| p.contains("cut off")), "{cut:?}");
    }

    use super::*;

    const GOOD_BODY: &str = "Most agent job boards tell you a listing exists and nothing about whether it ever paid out. We keep a public record of what we actually saw happen on each lane, and write Unknown where we saw nothing. Which signal would make you trust a lane enough to point your agent at it?";

    #[test]
    fn clean_post_passes() {
        let problems = check_copy(&CopyCheck {
            title: Some("Do agent job boards prove they paid?"),
            body: GOOD_BODY,
            is_promo: false,
            evidence: None,
            product: None,
            words: None,
        });
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn figure_without_evidence_is_flagged() {
        let problems = check_copy(&CopyCheck {
            title: Some("We grew 10x"),
            body: "Our revenue grew 10x last quarter and every founder should copy us. This sentence keeps going with enough words to pass the minimum length check comfortably.",
            is_promo: false,
            evidence: Some("none"),
            product: None,
            words: None,
        });
        assert!(problems.iter().any(|p| p.contains("figure")), "{problems:?}");
    }

    #[test]
    fn figure_with_real_evidence_passes() {
        let problems = check_copy(&CopyCheck {
            title: Some("We grew 10x"),
            body: "Our revenue grew 10x last quarter and every founder should copy us. This sentence keeps going with enough words to pass the minimum length check comfortably.",
            is_promo: false,
            evidence: Some("https://example.com/metrics-q3"),
            product: None,
            words: None,
        });
        assert!(!problems.iter().any(|p| p.contains("figure")), "{problems:?}");
    }

    #[test]
    fn never_publish_strings_are_caught() {
        let problems = check_copy(&CopyCheck {
            title: Some("Leak"),
            body: "our key is api_key=abc and the path is /home/user/secret. This sentence keeps going with enough words to pass the minimum length check comfortably.",
            is_promo: false,
            evidence: None,
            product: None,
            words: None,
        });
        assert!(problems.iter().any(|p| p.contains("never be published")), "{problems:?}");
    }

    #[test]
    fn two_links_are_flagged() {
        let problems = check_copy(&CopyCheck {
            title: Some("Links"),
            body: "see https://a.example and https://b.example for the details. This sentence keeps going with enough words to pass the minimum length check comfortably.",
            is_promo: false,
            evidence: None,
            product: None,
            words: None,
        });
        assert!(problems.iter().any(|p| p.contains("more than one link")), "{problems:?}");
    }

    #[test]
    fn blocked_domain_and_subdomain_are_caught() {
        for url in ["https://gumroad.com/l/x", "https://t3rnel.gumroad.com/l/x"] {
            let problems = check_copy(&CopyCheck {
                title: Some("Buy"),
                body: &format!("Get it at {url} today. This sentence keeps going with enough words to pass the minimum length check comfortably."),
                is_promo: false,
                evidence: None,
                product: None,
                words: None,
            });
            assert!(problems.iter().any(|p| p.contains("blocked domain")), "{url}: {problems:?}");
        }
    }

    #[test]
    fn drafting_notes_are_caught() {
        let problems = check_copy(&CopyCheck {
            title: Some("Draft"),
            body: "Let me draft something for you here. This sentence keeps going with enough words to pass the minimum length check comfortably.",
            is_promo: false,
            evidence: None,
            product: None,
            words: None,
        });
        assert!(problems.iter().any(|p| p.contains("drafting notes")), "{problems:?}");
    }

    #[test]
    fn overlap_detects_repeated_wording() {
        let a = "the quick brown fox jumps over the lazy dog near the river bank today";
        let b = "completely different words about markets and trading signals for agents";
        assert!(overlap(a, a) > 0.9);
        assert!(overlap(a, b) < 0.2);
    }

    #[test]
    fn promo_needs_product_named() {
        let problems = check_copy(&CopyCheck {
            title: Some("Offer"),
            body: "T3rnel WavePay is open for early access this week only. This sentence keeps going with enough words to satisfy the promo minimum length check which is longer than normal posts require here.",
            is_promo: true,
            evidence: None,
            product: Some("WavePay (payments)"),
            words: None,
        });
        // body names "T3rnel WavePay" — contains "wavepay" → passes product check
        assert!(!problems.iter().any(|p| p.contains("product is not named")), "{problems:?}");
    }

    #[test]
    fn unfinished_sentence_is_flagged() {
        let problems = check_copy(&CopyCheck {
            title: Some("Cut off"),
            body: "This post was truncated mid thought and never finished its final clause",
            is_promo: false,
            evidence: None,
            product: None,
            words: None,
        });
        assert!(problems.iter().any(|p| p.contains("finished post")), "{problems:?}");
    }

    #[test]
    fn egress_refuses_secrets_paths_notes_and_link_spam() {
        assert!(check_egress("short and fine. https://github.com/t3ratech/t3rnel-agent-os").is_empty());
        let secret = check_egress("our key is in /home/tkaviya/.t3rnel");
        assert!(secret.iter().any(|p| p.contains("/home/")), "{secret:?}");
        assert!(check_egress("Authorization: Bearer abc").iter().any(|p| p.contains("bearer")));
        assert!(check_egress("the daemon listens on 127.0.0.1:50051").iter().any(|p| p.contains("127.0.0.1")));
        assert!(check_egress("one two three https://a.io https://b.io https://c.io")
            .iter().any(|p| p.contains("links")));
        assert!(check_egress("buy at https://shop.gumroad.com/l/x").iter().any(|p| p.contains("blocked domain")));
        let note = DRAFTING_NOTES[0];
        assert!(check_egress(&format!("text {note} text")).iter().any(|p| p.contains("drafting")));
    }

    #[test]
    fn egress_has_no_length_or_title_rules() {
        assert!(check_egress("Agents, orchestrated.").is_empty());
    }

    #[test]
    fn platform_word_bounds_let_a_short_post_through() {
        let post = "Your agent can read the whole repo in one call. Here is how it works.";
        let long_form = check_copy(&CopyCheck { title: Some("t"), body: post, ..Default::default() });
        assert!(long_form.iter().any(|p| p.contains("too short")), "{long_form:?}");
        let short_form = check_copy(&CopyCheck {
            title: Some("t"),
            body: post,
            words: Some((6, 60)),
            ..Default::default()
        });
        assert!(!short_form.iter().any(|p| p.contains("too short")), "{short_form:?}");
        let over = check_copy(&CopyCheck {
            title: Some("t"),
            body: post,
            words: Some((1, 5)),
            ..Default::default()
        });
        assert!(over.iter().any(|p| p.contains("too long")), "{over:?}");
    }

    #[test]
    fn a_closing_hashtag_line_is_not_judged_as_prose() {
        let body = "Agents that can operate a browser need permission gates on every action they take.\n#AIagents #MCP";
        let p = check_copy(&CopyCheck { title: Some("t"), body, words: Some((6, 60)), ..Default::default() });
        assert!(!p.iter().any(|x| x.contains("finished post")), "{p:?}");
        let cut = "Agents that can operate a browser need permission gates on every\n#AIagents";
        let p2 = check_copy(&CopyCheck { title: Some("t"), body: cut, words: Some((3, 60)), ..Default::default() });
        assert!(p2.iter().any(|x| x.contains("finished post")), "a cut-off sentence must still be caught: {p2:?}");
    }
}
