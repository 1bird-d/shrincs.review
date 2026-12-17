//! Fast, 100% deterministic semantic & structural duplicate lookup over task, finding, lead, and deliverable records.
//!
//! Combines three zero-RNG, low-memory (<20 MiB RAM, REQ-614 replay-safe) signals:
//!   1. Exact normalized text match & prefix-filtered distinct-token Jaccard (`TitleIndex::find` / `find_any`, preserving
//!      full backwards compatibility with `window.rs` and replay tests).
//!   2. IDF-weighted Okapi BM25 token scoring (`bm25`), downweighting ubiquitous domain boilerplate while surfacing
//!      rare technical term matches.
//!   3. Structural code locus overlap (`(pin_key, normalized_path, line_interval_overlap)` + optional normalized symbol)
//!      via an inverted file-key index so paraphrased duplicates targeting the exact same file & line range are caught.
use crate::checker::{
    follow_ups::{FollowUpPolicy, follow_up_policy, normalise_text},
    locus::{StructuralLocus, extract_structural_loci, loci_overlap},
    policy::Policy,
    text::{locale_cmp, tokens},
};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::LazyLock,
};
use unicode_normalization::UnicodeNormalization;

/// Deterministic parameters for hybrid Jaccard + BM25 + Structural Locus deduplication.
#[derive(Clone, Copy, Debug)]
pub struct DedupConfig {
    /// Okapi BM25 term-frequency saturation parameter (default 1.2).
    pub bm25_k1: f64,
    /// Okapi BM25 document-length normalization parameter (default 0.75).
    pub bm25_b: f64,
    /// Minimum hybrid score to flag a structural-locus + BM25 candidate as a duplicate (default 0.55).
    pub structural_duplicate_threshold: f64,
    /// Minimum inclusive line-interval overlap score to treat two loci as targeting the same code span (default 0.25).
    pub min_line_overlap: f64,
    /// Minimum normalized BM25 score required alongside structural locus overlap so unrelated issues on a wide span do not false-positive (default 0.10).
    pub min_bm25_with_locus: f64,
    /// Minimum normalized BM25 score for a pure lexical BM25 duplicate without structural locus overlap (default 0.72).
    pub bm25_only_threshold: f64,
}

impl Default for DedupConfig {
    fn default() -> DedupConfig {
        DedupConfig {
            bm25_k1: 1.2,
            bm25_b: 0.75,
            structural_duplicate_threshold: 0.55,
            min_line_overlap: 0.25,
            min_bm25_with_locus: 0.10,
            bm25_only_threshold: 0.72,
        }
    }
}

/// Detailed deterministic duplicate match metadata returned by structural + BM25 search.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DedupMatch {
    pub id: String,
    /// Combined hybrid similarity score in `[0.0, 1.0]`.
    pub score: f64,
    /// Distinct-token Jaccard similarity in `[0.0, 1.0]` (`1.0` on exact normalized text match).
    pub jaccard: f64,
    /// Normalized Okapi BM25 (IDF-weighted) similarity in `[0.0, 1.0]`.
    pub bm25: f64,
    /// Structural locus overlap score in `[0.0, 1.0]`.
    pub locus_overlap: f64,
    /// Strongest inclusive line-interval overlap score in `[0.0, 1.0]` across matched `(pin_key, path)` pairs.
    pub line_overlap: f64,
    /// Distinct `(pin_key, normalized_path)` pairs shared with the query.
    pub matched_files: usize,
    /// Shared `(pin_key, normalized_path)` pairs with overlapping line spans.
    pub overlapping_line_spans: usize,
    /// Whether any matched locus shares the exact normalized symbol name.
    pub same_symbol: bool,
    /// Whether this candidate crosses the duplicate threshold.
    pub is_duplicate: bool,
    /// Deterministic machine-readable match reasons.
    pub reasons: Vec<&'static str>,
}

struct IndexedEntry {
    id: String,
    /// Normalized title string (for exact normalized duplicate checks).
    norm: String,
    /// Distinct token IDs (matches `tokens()` order; length >= `min_tokens` when eligible for `find()`).
    toks: Vec<u32>,
    /// Sorted `(token_id, term_frequency)` pairs for Okapi BM25 scoring.
    tfs: Vec<(u32, u16)>,
    /// Total token occurrences (`sum(tf)`) for BM25 document length normalization.
    doc_len: u32,
    /// Whether the entry meets `min_tokens` for classic Jaccard `find()`.
    jaccard_eligible: bool,
    /// Normalized, sorted, deduplicated structural code loci extracted from `pins`.
    loci: Vec<StructuralLocus>,
}

/// Deterministic term frequencies over words of 3+ Unicode letters/digits (same alphabet as `checker::text::tokens`).
fn term_frequencies(s: &str) -> BTreeMap<String, u16> {
    static SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\p{L}\p{N}]+").unwrap());
    let norm = if s.is_ascii() { s.to_ascii_lowercase() } else { s.nfkc().collect::<String>().to_lowercase() };
    let mut counts: BTreeMap<String, u16> = BTreeMap::new();
    for w in SPLIT.split(&norm) {
        if w.chars().count() >= 3 {
            let entry = counts.entry(w.to_owned()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }
    counts
}

pub struct TitleIndex {
    pol: FollowUpPolicy,
    cfg: DedupConfig,
    entries: Vec<IndexedEntry>,
    token_ids: HashMap<String, u32>,
    /// Token ID -> entries holding it, ascending.
    postings: Vec<Vec<u32>>,
    /// Exact normalized text -> entries holding it, ascending.
    norms: HashMap<String, Vec<u32>>,
    /// `(pin_key, normalized_path)` -> entries touching that file, ascending.
    locus_postings: HashMap<(String, String), Vec<u32>>,
    /// Sum of `doc_len` across all indexed entries (for BM25 `avgdl`).
    total_doc_len: u64,
}

impl TitleIndex {
    pub fn new(policy: &Policy) -> TitleIndex {
        Self::with_config(policy, DedupConfig::default())
    }

    pub fn with_config(policy: &Policy, cfg: DedupConfig) -> TitleIndex {
        TitleIndex {
            pol: follow_up_policy(policy),
            cfg,
            entries: vec![],
            token_ids: HashMap::new(),
            postings: vec![],
            norms: HashMap::new(),
            locus_postings: HashMap::new(),
            total_doc_len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add a title to the index if it has at least `min_tokens` distinct tokens. Returns true when indexed.
    /// Preserves exact backwards-compatible behavior for callers without structural loci (e.g. `window.rs`).
    pub fn add(&mut self, id: &str, title: &str) -> bool {
        self.add_with_loci(id, title, vec![])
    }

    /// Add a record with optional front-matter `pins` (extracting structural loci automatically).
    pub fn add_with_pins(&mut self, id: &str, title: &str, pins: &[Value]) -> bool {
        self.add_with_loci(id, title, extract_structural_loci(pins))
    }

    /// Add a record with its title and normalized structural loci.
    /// When `loci` is empty, requires at least `follow_ups.min_tokens` distinct tokens (identical to `add`).
    /// When `loci` is non-empty, indexes any record with at least one token or normalized text so short titles
    /// targeting the exact same file & line range remain searchable structurally.
    pub fn add_with_loci(&mut self, id: &str, title: &str, mut loci: Vec<StructuralLocus>) -> bool {
        let words = tokens(title);
        let norm = normalise_text(title);
        let jaccard_eligible = !words.is_empty() && (words.len() as f64) >= self.pol.min_tokens;
        loci.sort();
        loci.dedup();
        if !jaccard_eligible && (loci.is_empty() || norm.is_empty()) {
            return false;
        }
        let freqs = term_frequencies(title);
        let entry = self.entries.len() as u32;
        let toks: Vec<u32> = words.into_iter().map(|w| {
            let next = self.token_ids.len() as u32;
            let tok = *self.token_ids.entry(w).or_insert(next);
            if tok == next {
                self.postings.push(vec![]);
            }
            self.postings[tok as usize].push(entry);
            tok
        }).collect();
        let mut tfs: Vec<(u32, u16)> = freqs
            .into_iter()
            .filter_map(|(w, tf)| self.token_ids.get(&w).map(|&tok| (tok, tf)))
            .collect();
        tfs.sort_unstable_by_key(|(tok, _)| *tok);
        let doc_len: u32 = tfs.iter().map(|(_, tf)| u32::from(*tf)).sum();
        self.total_doc_len += u64::from(doc_len);

        if !norm.is_empty() {
            self.norms.entry(norm.clone()).or_default().push(entry);
        }
        let mut seen_files: BTreeSet<(&str, &str)> = BTreeSet::new();
        for l in &loci {
            if seen_files.insert(l.file_key()) {
                self.locus_postings
                    .entry((l.pin_key.clone(), l.path.clone()))
                    .or_default()
                    .push(entry);
            }
        }
        self.entries.push(IndexedEntry { id: id.to_owned(), norm, toks, tfs, doc_len, jaccard_eligible, loci });
        true
    }

    /// The ID of the first indexed entry whose title is `similar()` to `title` (excluding `exclude`).
    /// Titles with fewer than `min_tokens` distinct tokens never match anything.
    ///
    /// Prefix-filtering bound (Pigeonhole Principle): for sets A, B with |A|, |B| >= min_tokens, Jaccard(A, B) >= s
    /// requires |A ∩ B| >= minShared = ceil(s * |B|). Therefore B can miss at most `|B| - minShared` tokens in A, so
    /// every true match MUST appear in at least one of the `prefixLen = |B| - minShared + 1` rarest posting lists of B.
    /// Scanning only those rarest lists avoids high-frequency domain tokens while preserving zero false negatives.
    pub fn find(&self, title: &str, exclude: Option<&str>) -> Option<&str> {
        let words = tokens(title);
        let size = words.len();
        if self.entries.is_empty() || size == 0 || (size as f64) < self.pol.min_tokens {
            return None;
        }
        let s = self.pol.similarity;
        let min_shared = ((s * size as f64 - 1e-12).ceil() as usize).max(1);
        let max_a = (size as f64 / s + 1e-12).floor() as usize;
        let query: Vec<Option<u32>> = words.iter().map(|w| self.token_ids.get(w).copied()).collect();
        let in_query: HashSet<u32> = query.iter().flatten().copied().collect();
        let mut lists: Vec<&[u32]> = query.iter().map(|t| t.map_or(&[][..], |t| &self.postings[t as usize])).collect();
        lists.sort_by_key(|l| l.len());
        let mut best = self.entries.len();
        for list in &lists[..size.min((size + 1).saturating_sub(min_shared))] {
            for &i in *list {
                let i = i as usize;
                if i >= best {
                    break;
                }
                let e = &self.entries[i];
                if !e.jaccard_eligible || e.toks.len() < min_shared || e.toks.len() > max_a || exclude == Some(e.id.as_str()) {
                    continue;
                }
                let shared = e.toks.iter().filter(|t| in_query.contains(t)).count();
                if shared >= min_shared && shared as f64 / (e.toks.len() + size - shared) as f64 >= s {
                    best = i;
                    break;
                }
            }
        }
        self.entries.get(best).map(|e| e.id.as_str())
    }

    /// The first match across a candidate's non-empty duplicate-comparison texts.
    pub fn find_any(&self, titles: &[String], exclude: Option<&str>) -> Option<&str> {
        titles.iter().find_map(|t| self.find(t, exclude))
    }

    /// Lucene BM25+ non-negative IDF: `ln((N - df + 0.5) / (df + 0.5) + 1)`.
    fn idf(&self, tok: Option<u32>) -> f64 {
        let n = self.entries.len() as f64;
        let df = tok.map_or(0.0, |t| self.postings[t as usize].len() as f64);
        (((n - df + 0.5) / (df + 0.5)) + 1.0).ln()
    }

    /// Normalized Okapi BM25 score in `[0.0, 1.0]` for one candidate entry.
    fn bm25_score(&self, query_terms: &[(Option<u32>, u16, f64)], max_query_score: f64, avgdl: f64, entry: &IndexedEntry) -> f64 {
        if max_query_score <= 0.0 || entry.doc_len == 0 || avgdl <= 0.0 {
            return 0.0;
        }
        let k1 = self.cfg.bm25_k1;
        let b = self.cfg.bm25_b;
        let dl_norm = k1 * (1.0 - b + b * (f64::from(entry.doc_len) / avgdl));
        let mut raw = 0.0;
        for &(tok, _, idf) in query_terms {
            let Some(tok) = tok else { continue };
            if let Ok(pos) = entry.tfs.binary_search_by_key(&tok, |(t, _)| *t) {
                let tf = f64::from(entry.tfs[pos].1);
                raw += idf * (tf * (k1 + 1.0)) / (tf + dl_norm);
            }
        }
        (raw / max_query_score).clamp(0.0, 1.0)
    }

    /// Ranked hybrid duplicate search combining exact normalization, distinct-token Jaccard, IDF-weighted Okapi BM25,
    /// and structural code locus overlap `(pin_key, normalized_path, line_interval_overlap, symbol)`.
    /// 100% deterministic: candidates are evaluated in ascending entry index order and sorted by
    /// `(is_duplicate DESC, score DESC, locale_cmp(id) ASC)`.
    pub fn search(&self, title: &str, loci: &[StructuralLocus], exclude: Option<&str>, limit: usize) -> Vec<DedupMatch> {
        if self.entries.is_empty() || limit == 0 {
            return vec![];
        }
        let norm = normalise_text(title);
        let words = tokens(title);
        let size = words.len();
        if norm.is_empty() && loci.is_empty() {
            return vec![];
        }
        let freqs = term_frequencies(title);
        let query_terms: Vec<(Option<u32>, u16, f64)> = freqs
            .into_iter()
            .map(|(w, tf)| {
                let tok = self.token_ids.get(&w).copied();
                (tok, tf, self.idf(tok))
            })
            .collect();
        let k1 = self.cfg.bm25_k1;
        let max_query_score: f64 = query_terms
            .iter()
            .map(|&(_, tf, idf)| {
                let tf = f64::from(tf);
                idf * (tf * (k1 + 1.0)) / (tf + k1)
            })
            .sum();
        let avgdl = if self.entries.is_empty() { 0.0 } else { self.total_doc_len as f64 / self.entries.len() as f64 };
        let in_query: HashSet<u32> = query_terms.iter().filter_map(|(t, _, _)| *t).collect();

        // Collect all candidate entry indices deterministically from norms, token postings, and structural file postings.
        let mut candidates: BTreeSet<u32> = BTreeSet::new();
        if !norm.is_empty() && let Some(list) = self.norms.get(&norm) {
            candidates.extend(list.iter().copied());
        }
        for &(tok, _, _) in &query_terms {
            if let Some(tok) = tok {
                candidates.extend(self.postings[tok as usize].iter().copied());
            }
        }
        for l in loci {
            if let Some(list) = self.locus_postings.get(&(l.pin_key.clone(), l.path.clone())) {
                candidates.extend(list.iter().copied());
            }
        }

        let mut matches: Vec<DedupMatch> = Vec::with_capacity(candidates.len());
        for idx in candidates {
            let e = &self.entries[idx as usize];
            if exclude == Some(e.id.as_str()) {
                continue;
            }
            let exact_norm = !norm.is_empty() && e.norm == norm;
            let shared = e.toks.iter().filter(|t| in_query.contains(t)).count();
            let jaccard = if exact_norm {
                1.0
            } else if shared == 0 || size == 0 || e.toks.is_empty() {
                0.0
            } else {
                shared as f64 / (e.toks.len() + size - shared) as f64
            };
            let jaccard_dup = exact_norm
                || (size as f64 >= self.pol.min_tokens
                    && e.toks.len() as f64 >= self.pol.min_tokens
                    && jaccard >= self.pol.similarity);

            let bm25 = if exact_norm { 1.0 } else { self.bm25_score(&query_terms, max_query_score, avgdl, e) };
            let locus = loci_overlap(loci, &e.loci);

            let strong_locus = locus.best_line_overlap >= self.cfg.min_line_overlap || locus.same_symbol;
            let (score, structural_dup, bm25_dup) = if exact_norm {
                (1.0, false, false)
            } else if strong_locus {
                let lexical = bm25.max(jaccard);
                let hybrid = (0.55 * locus.score + 0.45 * lexical).min(1.0);
                let is_struct_dup = bm25 >= self.cfg.min_bm25_with_locus && hybrid >= self.cfg.structural_duplicate_threshold;
                (jaccard.max(hybrid).min(1.0), is_struct_dup, false)
            } else if locus.score > 0.0 {
                let lexical = bm25.max(jaccard);
                let hybrid = (0.25 * locus.score + 0.75 * lexical).min(1.0);
                let is_struct_dup = locus.score >= 0.40 && bm25 >= 0.45 && hybrid >= self.cfg.structural_duplicate_threshold;
                (jaccard.max(hybrid).min(1.0), is_struct_dup, false)
            } else {
                let score = jaccard.max(0.85 * bm25).min(1.0);
                let is_bm25_dup = (size as f64) >= self.pol.min_tokens
                    && (e.toks.len() as f64) >= self.pol.min_tokens
                    && bm25 >= self.cfg.bm25_only_threshold
                    && jaccard >= 0.25;
                (score, false, is_bm25_dup)
            };

            let is_duplicate = jaccard_dup || structural_dup || bm25_dup;
            if score <= 0.0 && !is_duplicate {
                continue;
            }
            let mut reasons: Vec<&'static str> = vec![];
            if exact_norm {
                reasons.push("exact-normalised");
            }
            if jaccard_dup && !exact_norm {
                reasons.push("lexical-jaccard");
            }
            if bm25_dup || (structural_dup && bm25 >= self.cfg.min_bm25_with_locus) {
                reasons.push("bm25-idf");
            }
            if locus.matched_files > 0 {
                reasons.push("structural-locus");
            }
            if locus.overlapping_line_spans > 0 {
                reasons.push("line-interval-overlap");
            }
            if locus.same_symbol {
                reasons.push("same-symbol");
            }
            matches.push(DedupMatch {
                id: e.id.clone(),
                score,
                jaccard,
                bm25,
                locus_overlap: locus.score,
                line_overlap: locus.best_line_overlap,
                matched_files: locus.matched_files,
                overlapping_line_spans: locus.overlapping_line_spans,
                same_symbol: locus.same_symbol,
                is_duplicate,
                reasons,
            });
        }

        matches.sort_by(|a, b| {
            b.is_duplicate
                .cmp(&a.is_duplicate)
                .then_with(|| b.score.total_cmp(&a.score))
                .then_with(|| locale_cmp(&a.id, &b.id))
        });
        matches.truncate(limit);
        matches
    }

    /// Convenience wrapper over `search` extracting structural loci from raw front-matter `pins`.
    pub fn search_with_pins(&self, title: &str, pins: &[Value], exclude: Option<&str>, limit: usize) -> Vec<DedupMatch> {
        self.search(title, &extract_structural_loci(pins), exclude, limit)
    }

    /// Return the strongest duplicate match (lexical Jaccard, BM25, or structural locus + BM25), if any.
    pub fn find_structural(&self, title: &str, loci: &[StructuralLocus], exclude: Option<&str>) -> Option<DedupMatch> {
        self.search(title, loci, exclude, 1).into_iter().find(|m| m.is_duplicate)
    }

    /// Return the strongest duplicate match using raw front-matter `pins`.
    pub fn find_with_pins(&self, title: &str, pins: &[Value], exclude: Option<&str>) -> Option<DedupMatch> {
        self.find_structural(title, &extract_structural_loci(pins), exclude)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn duplicates() {
        let mut i = TitleIndex::new(&Policy::default());
        assert!(!i.add("short", "a question"));
        i.add("A", "does the signer reuse the counter after restart");
        i.add("B", "Does the signer reuse its counter after a restart?");
        assert_eq!(i.find("does the signer reuse counter after restart", None), Some("A"));
        assert_eq!(i.find("does the signer reuse its counter after restart", Some("A")), Some("B"));
        assert_eq!(i.find("does the verifier accept a zero signature", None), None);
    }

    #[test]
    fn structural_locus_catches_paraphrased_duplicate_on_same_file_and_lines() {
        let mut idx = TitleIndex::new(&Policy::default());
        // Seed background corpus so domain boilerplate has lower IDF than rare technical tokens.
        for n in 0..20 {
            idx.add(
                &format!("FND-bg-{n:02}"),
                &format!("Verification check for SHRINCS node component module {n} under signet"),
            );
        }
        let existing_pins = vec![json!({
            "pin": "PIN-R4-net-node",
            "path": "./src/script/interpreter.cpp",
            "lines": "1420-1455",
            "symbol": "EvalChecksigP2MR"
        })];
        assert!(idx.add_with_pins(
            "FND-001000",
            "P2MR witness verification skips sighash flag validation",
            &existing_pins,
        ));

        // Paraphrased duplicate targeting overlapping line range in the same file (low raw Jaccard < 0.55).
        let paraphrased_title = "Sighash check bypassed during witness script execution";
        let paraphrased_pins = vec![json!({
            "pin": "PIN-R3-net-node",
            "path": "src/script/interpreter.cpp",
            "lines": "1425-1460",
            "symbol": "EvalChecksigP2MR"
        })];
        // Pure Jaccard misses this paraphrase:
        assert_eq!(idx.find(paraphrased_title, None), None);
        // Hybrid structural locus + BM25 catches it cleanly:
        let hit = idx.find_with_pins(paraphrased_title, &paraphrased_pins, None).expect("structural duplicate");
        assert_eq!(hit.id, "FND-001000");
        assert!(hit.is_duplicate);
        assert!(hit.line_overlap > 0.75, "line_overlap={}", hit.line_overlap);
        assert!(hit.locus_overlap > 0.75, "locus_overlap={}", hit.locus_overlap);
        assert!(hit.bm25 >= 0.15, "bm25={}", hit.bm25);
        assert!(hit.same_symbol);
        assert_eq!(hit.matched_files, 1);
        assert_eq!(hit.overlapping_line_spans, 1);
        assert!(hit.reasons.contains(&"structural-locus"));
        assert!(hit.reasons.contains(&"line-interval-overlap"));
        assert!(hit.reasons.contains(&"same-symbol"));
    }

    #[test]
    fn structural_locus_avoids_false_positives_on_disjoint_lines_or_unrelated_text() {
        let mut idx = TitleIndex::new(&Policy::default());
        idx.add_with_pins(
            "FND-002000",
            "WOTS+C counter reuse when wallet crashes mid-sign",
            &[json!({
                "pin": "PIN-R4-net-wallet",
                "path": "crates/shrincs/src/signer.rs",
                "lines": "110-145",
                "symbol": "ShrincsSigner::sign_stateful"
            })],
        );

        // Case 1: Same file, completely disjoint lines and different symbol -> NOT a duplicate.
        let disjoint = idx.find_with_pins(
            "Fee estimation rounds down dust change outputs during wallet coin selection",
            &[json!({
                "pin": "PIN-R4-net-wallet",
                "path": "crates/shrincs/src/signer.rs",
                "lines": "410-440",
                "symbol": "ShrincsSigner::select_change"
            })],
            None,
        );
        assert!(disjoint.is_none(), "disjoint lines should not be flagged as duplicate");

        // Case 2: Overlapping wide span, completely unrelated text (0 shared tokens, bm25 = 0) -> NOT a duplicate.
        let unrelated = idx.find_with_pins(
            "Fee calculation overflows on negative dust threshold",
            &[json!({
                "pin": "PIN-R4-net-wallet",
                "path": "crates/shrincs/src/signer.rs",
                "lines": "100-200"
            })],
            None,
        );
        assert!(unrelated.is_none(), "zero lexical overlap should not trigger duplicate even on overlapping lines");

        // Case 3: Different repo pin_key with same relative path -> NOT a duplicate.
        let other_repo = idx.find_with_pins(
            "Stateful counter reuse after crash during signing",
            &[json!({
                "pin": "PIN-R4-impl-other",
                "path": "crates/shrincs/src/signer.rs",
                "lines": "110-145"
            })],
            None,
        );
        assert!(other_repo.is_none(), "different pin_key should not match structurally");
    }

    #[test]
    fn bm25_idf_ranks_rare_domain_tokens_over_boilerplate() {
        let mut idx = TitleIndex::new(&Policy::default());
        for n in 0..30 {
            idx.add(
                &format!("TASK-{n:04}"),
                &format!("Does the verification function check invalid input length in module {n}?"),
            );
        }
        idx.add("FND-RARE", "Does the verification function check tripwire golditree root mismatch?");
        let hits = idx.search("tripwire golditree verification failure", &[], None, 3);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].id, "FND-RARE", "rare domain tokens must outrank boilerplate");
        assert!(hits[0].bm25 > hits.get(1).map_or(0.0, |m| m.bm25));
    }

    #[test]
    fn search_is_deterministic_across_repeated_runs() {
        let build = || {
            let mut idx = TitleIndex::new(&Policy::default());
            for (id, title, lines) in [
                ("FND-000010", "P2MR witness sighash validation skips flag check", "100-130"),
                ("FND-000002", "P2MR witness sighash validation skips flag check", "100-130"),
                ("FND-000005", "Witness sighash flag check skipped in P2MR", "105-125"),
            ] {
                idx.add_with_pins(
                    id,
                    title,
                    &[json!({ "pin": "PIN-R4-net-node", "path": "src/script/p2mr.cpp", "lines": lines })],
                );
            }
            idx
        };
        let pins = vec![json!({ "pin": "PIN-R4-net-node", "path": "src/script/p2mr.cpp", "lines": "105-128" })];
        let a = build().search_with_pins("P2MR witness sighash validation skips flag check", &pins, None, 5);
        let b = build().search_with_pins("P2MR witness sighash validation skips flag check", &pins, None, 5);
        assert_eq!(a, b);
        assert_eq!(a.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), ["FND-000002", "FND-000010", "FND-000005"]);
    }
}
