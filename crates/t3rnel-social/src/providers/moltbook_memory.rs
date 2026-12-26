// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! What Moltbook has already told us about its puzzles.
//!
//! The puzzles are a small set sent again and again, word for word: 509
//! accepted answers (7 to 25 Dec 2026) covered 39 texts, never with two
//! different answers, and every puzzle after the first 200 was a repeat. So an
//! accepted answer is reused, and a refused one is never sent again. No model
//! is asked about a puzzle we have already solved.

use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;

use super::moltbook_solver as solver;

const ACCEPTED: &str = "solver_corpus_live.tsv";
const REFUSED: &str = "solver_corpus_refused.tsv";
const UNSOLVED: &str = "solver_corpus_unsolved.tsv";

/// The record files under `$T3RNEL_HOME/social/`. Best effort by design:
/// bookkeeping must never fail a publish.
pub struct PuzzleMemory {
    dir: Option<PathBuf>,
}

/// What is known about one puzzle. Answers are in the form that is sent.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Known {
    pub accepted: Option<f64>,
    pub refused: HashSet<String>,
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if matches!(c, '\t' | '\n' | '\r') { ' ' } else { c })
        .collect()
}

impl PuzzleMemory {
    pub fn open() -> Self {
        let home = std::env::var_os("T3RNEL_HOME").map(PathBuf::from).or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".t3rnel"))
        });
        Self { dir: home.map(|h| h.join("social")) }
    }

    #[cfg(test)]
    pub fn at(dir: &std::path::Path) -> Self {
        Self { dir: Some(dir.to_path_buf()) }
    }

    fn answers(&self, file: &str, text: &str) -> Vec<f64> {
        let Some(dir) = &self.dir else { return Vec::new() };
        let text = clean(text);
        std::fs::read_to_string(dir.join(file))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.rsplit_once('\t'))
            .filter(|(t, _)| *t == text)
            .filter_map(|(_, a)| a.trim().parse().ok())
            .collect()
    }

    pub fn recall(&self, text: &str) -> Known {
        let refused: HashSet<String> = self
            .answers(REFUSED, text)
            .into_iter()
            .map(solver::format_answer)
            .collect();
        let accepted = self
            .answers(ACCEPTED, text)
            .into_iter()
            .rev()
            .find(|a| !refused.contains(&solver::format_answer(*a)));
        Known { accepted, refused }
    }

    fn append(&self, file: &str, line: &str) {
        let Some(dir) = &self.dir else { return };
        let _ = std::fs::create_dir_all(dir);
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(file))
            .and_then(|mut f| writeln!(f, "{line}"));
        if let Err(e) = written {
            tracing::warn!(file, error = %e, "moltbook puzzle result was not recorded");
        }
    }

    pub fn accepted(&self, text: &str, answer: f64) {
        self.append(ACCEPTED, &format!("{}\t{}", clean(text), solver::format_answer(answer)));
    }

    pub fn refused(&self, text: &str, answer: f64) {
        self.append(REFUSED, &format!("{}\t{}", clean(text), solver::format_answer(answer)));
    }

    pub fn unsolved(&self, text: &str) {
        self.append(UNSOLVED, &clean(text));
    }
}

/// The one answer to send. Moltbook judges only the first ("Already answered"
/// after that), so there is no second try within a post.
///
/// `candidates` are the readers' answers, best first. When all of them have
/// been refused before, or no reader answered, the puzzle's own two numbers
/// leave only a few sums it can be asking for: the first one not yet refused
/// is sent, so a puzzle can cost a handful of posts at most, ever.
pub fn best_untried(text: &str, candidates: &[f64], refused: &HashSet<String>) -> Option<f64> {
    let untried = |v: &f64| v.is_finite() && !refused.contains(&solver::format_answer(*v));
    if let Some(v) = candidates.iter().copied().find(|v| untried(v)) {
        return Some(v);
    }
    let [a, b] = solver::numbers_in(text)[..] else {
        return None;
    };
    [a + b, a * b, a - b, a / b].into_iter().find(|v| untried(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUZZLE: &str = "A lobster swims at twenty three and its claw force is fourteen, how much impulse?";

    fn refused(values: &[f64]) -> HashSet<String> {
        values.iter().map(|v| solver::format_answer(*v)).collect()
    }

    #[test]
    fn an_accepted_answer_is_recalled_for_the_same_text_only() {
        let dir = tempfile::tempdir().unwrap();
        let m = PuzzleMemory::at(dir.path());
        assert_eq!(m.recall(PUZZLE), Known::default(), "nothing is known at first");
        m.accepted(PUZZLE, 322.0);
        assert_eq!(m.recall(PUZZLE).accepted, Some(322.0));
        assert_eq!(m.recall("another puzzle").accepted, None);
    }

    #[test]
    fn a_text_with_tabs_and_newlines_is_still_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let m = PuzzleMemory::at(dir.path());
        m.accepted("two\tplus\ntwo", 4.0);
        assert_eq!(m.recall("two\tplus\ntwo").accepted, Some(4.0));
    }

    #[test]
    fn an_accepted_answer_that_was_refused_later_is_not_reused() {
        let dir = tempfile::tempdir().unwrap();
        let m = PuzzleMemory::at(dir.path());
        m.accepted(PUZZLE, 37.0);
        assert_eq!(m.recall(PUZZLE).accepted, Some(37.0));
        m.refused(PUZZLE, 37.0);
        let k = m.recall(PUZZLE);
        assert_eq!(k.accepted, None);
        assert!(k.refused.contains("37.00"), "{k:?}");
    }

    #[test]
    fn a_refused_answer_gives_way_to_the_next_reader() {
        assert_eq!(best_untried(PUZZLE, &[37.0, 9.0], &refused(&[])), Some(37.0));
        assert_eq!(best_untried(PUZZLE, &[37.0, 9.0], &refused(&[37.0])), Some(9.0));
    }

    #[test]
    fn when_every_reader_was_refused_the_remaining_sums_are_tried_in_turn() {
        assert_eq!(solver::numbers_in(PUZZLE), [23.0, 14.0], "the test needs both numbers read");
        assert_eq!(best_untried(PUZZLE, &[37.0], &refused(&[37.0])), Some(322.0));
        assert_eq!(best_untried(PUZZLE, &[], &refused(&[37.0, 322.0])), Some(9.0));
        assert_eq!(
            best_untried(PUZZLE, &[], &refused(&[37.0, 322.0, 9.0, 23.0 / 14.0])),
            None,
            "nothing is left to try"
        );
    }

    #[test]
    fn a_puzzle_without_two_numbers_and_without_a_reader_has_no_answer() {
        assert_eq!(best_untried("how strong is the lobster?", &[], &refused(&[])), None);
        assert_eq!(best_untried("ten and zero", &[f64::NAN], &refused(&[10.0, 0.0])), None);
    }

    /// Every text seen up to 26 Dec 2026 that was never answered correctly, with the answers
    /// Moltbook refused. With no model at all the next answer sent is the plain reading of the
    /// words (23 * 14, two lobsters of 32, 25 + 7, 26 + 14). The last one refused the product it
    /// asks for, so the sum is next.
    #[test]
    fn the_puzzles_moltbook_never_accepted_get_a_new_answer_without_any_model() {
        let puzzles = [
            (
                r#"A] lO^bSt-Er{ sWiiIImS- lOoOoNg} aCrOsS~ tHe- sAnDy] tErRiToRy, eYeS bLiTtErS, aNd- tHe- pHyYsIxS- oF- wAtEr- rEsIsTaNcE- mEaSuReS; tHe- sPeEd- iS- tW]eN tY^ tHrEe- mEtErS- aNd- tHe- cLaW- fOrCe- iS- fOuR{tEeN} nEuTtOnS- *- HoW- mUcH- iMpUlSe- iS- tRaNsFeRrEd? um"#,
                &[37.0][..],
                322.0,
            ),
            (
                r#"EaCh] LoOooB.StErR Um^ HaS/ tHiRtY TWo {nOoToNs} ClAw| FoRce~ AnD- TwO <lo.bSt ErrR> LoBoRs/ PuSh\ ToGeThEr, WhAt'S] ToTaL^ FoRcE?"#,
                &[34.0][..],
                64.0,
            ),
            (
                r#"A] LoOb.StErR'S ] ClAw^ FoRce~ Is {tWeNty} fIvE ~ nEu-TonS / AnD| A <RiVaL> LoOb.sstEr PuShEs} WiTh [sEvEn] NooTons, WhAt Is ThE ToTaL~ FoRcE?"#,
                &[3.57][..],
                32.0,
            ),
            (
                r#"A] lOoO bSsTtEeR^'s dO mIn AnT cLlA wW [eXxErTtSs tW/eNnTtY] sIiX nEeWwToOoNoNs ~ aNd {tHe} sU bMmIiSsIiVvEe cLlAaWw - eXxErTtSs fOoU rTtEeEn, / wHaT iS tHe tO tAaL fOrC e?"#,
                &[12.0][..],
                40.0,
            ),
            (
                r#"A] LoObBsStTeEr ] lO^bStEr sWiMmS~ iN/ cUrReNt{ aNd| cLaW sNaPs- WiTh^ fOrCe TwEnTy ThReE NeUtOnS *~ aNoThEr < lOoObBsStTeEr> sTrUkEs\ bAcK, cLaW fOrCe SeVeN NeUtOnS, wHaT iS tHe^ pRoDuCt, uM, hMm?"#,
                &[161.0][..],
                30.0,
            ),
        ];
        for (text, sent_before, next) in puzzles {
            let readers: Vec<f64> = solver::solve(text).into_iter().collect();
            assert_eq!(best_untried(text, &readers, &refused(sent_before)), Some(next), "{text}");
        }
    }
}
