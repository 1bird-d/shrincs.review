//! Linked accounts (REQ-593 rings/clusters, REQ-596 independence violations, REQ-204 conflicts register). One source for
//! settlement (a linked reviewer's own review payout is withheld) and derivation (a linked reviewer's review does not
//! count toward quorum, `DeriveContext.notCounted`).
use crate::{checker::{derive::ById, model::{Records, RepoContent}}, context::Ctx, controls::clusters, util::Res};
use regex::Regex;
use serde_json::Value;
use std::{cell::RefCell, collections::{HashMap, HashSet}, rc::Rc, sync::{Arc, LazyLock}};

static SECOND_ACCOUNT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i-u:\bsecond account of)\s+@?([A-Za-z0-9-]+)(?-u:\b)").unwrap());

/// Directed (a, b) links plus symmetric cluster / second-account equivalence classes.
/// Cluster and second-account links hold both ways; a violation row holds reviewer to author.
pub struct LinkedAccounts {
    directed: HashSet<(i64, i64)>,
    /// Symmetric equivalence classes (flagged `cluster:*` + `second account of` pairs), transitively closed.
    symmetric: HashMap<i64, HashSet<i64>>,
}

impl LinkedAccounts {
    /// Whether `a` is linked to `b` (directed or symmetric).
    pub fn linked(&self, a: i64, b: i64) -> bool {
        self.directed.contains(&(a, b)) || self.same_class(a, b)
    }
    /// Whether `a` and `b` belong to the same flagged cluster / second-account equivalence class.
    pub fn same_class(&self, a: i64, b: i64) -> bool {
        a == b || self.symmetric.get(&a).is_some_and(|peers| peers.contains(&b))
    }
    /// Other accounts in `a`'s flagged cluster / second-account equivalence class (excluding `a`).
    pub fn peers_of(&self, a: i64) -> Vec<i64> {
        let mut out: Vec<i64> = self.symmetric.get(&a).into_iter().flatten().copied().filter(|&x| x != a).collect();
        out.sort_unstable();
        out
    }
    /// Number of distinct independent (non-cluster / non-linked) accounts represented in `ids`.
    pub fn independent_count(&self, ids: impl IntoIterator<Item = i64>) -> usize {
        let mut reps: Vec<i64> = vec![];
        for id in ids {
            if !reps.iter().any(|&r| self.same_class(r, id) || self.directed.contains(&(r, id)) || self.directed.contains(&(id, r))) {
                reps.push(id);
            }
        }
        reps.len()
    }
    /// True when no review is ever excluded for a link.
    pub fn is_empty(&self) -> bool {
        self.directed.is_empty() && self.symmetric.is_empty()
    }
}

fn push_unique(map: &mut HashMap<String, Vec<i64>>, login: &str, id: i64) {
    if login.is_empty() {
        return;
    }
    let entry = map.entry(login.to_lowercase()).or_default();
    if !entry.contains(&id) {
        entry.push(id);
    }
}

/// Directed account links from the live database and the given repo content:
/// - every pair of members of a flagged cluster (`controls` scope `cluster:*`), both ways;
/// - every (reviewer, author) pair of a `review_history` row with `violation = 1`, reviewer to author only;
/// - every `governance/conflicts.yaml` entry whose relationship reads "second account of @login", both ways.
///
/// Built fresh on each call: the inputs change between imports (a maintainer flags a cluster, an outcome event records
/// a violation), so a caller that wants a cache scopes it to one derivation or settlement pass.
pub fn linked_accounts(ctx: &Ctx, repo: Option<&RepoContent>) -> Res<LinkedAccounts> {
    let mut directed = HashSet::new();
    let mut adj: HashMap<i64, Vec<i64>> = HashMap::new();
    let add_sym = |directed: &mut HashSet<(i64, i64)>, adj: &mut HashMap<i64, Vec<i64>>, a: i64, b: i64| {
        if a != b {
            directed.extend([(a, b), (b, a)]);
            adj.entry(a).or_default().push(b);
            adj.entry(b).or_default().push(a);
        }
    };
    for members in clusters(ctx)? {
        for (i, a) in members.iter().enumerate() {
            for b in &members[i + 1..] {
                add_sym(&mut directed, &mut adj, *a, *b);
            }
        }
    }
    let violations = ctx.db.all::<(i64, i64)>("SELECT DISTINCT reviewer, author FROM review_history WHERE violation = 1", [])?;
    directed.extend(violations.into_iter().filter(|(a, b)| a != b));
    let conflicts = ctx.governance.conflicts.iter().chain(repo.iter().flat_map(|r| &r.governance.conflicts));
    let second: Vec<_> = conflicts.filter_map(|c| Some((c, SECOND_ACCOUNT_RE.captures(&c.relationship)?[1].to_lowercase()))).collect();
    if !second.is_empty() {
        // SEC-30: Keep authoritative repo/governance login->ID mappings separate from mutable `people.login` rows
        // so renaming a GitHub account to a maintainer's or contributor's login can never overwrite their ID.
        let mut authoritative: HashMap<String, Vec<i64>> = HashMap::new();
        for p in repo.iter().flat_map(|r| &r.people) {
            if let (Some(id), Some(login)) = (p.get("id").and_then(Value::as_i64), p.str("login")) {
                push_unique(&mut authoritative, login, id);
            }
        }
        for m in ctx.governance.org_admins.iter().chain(&ctx.governance.maintainers) {
            push_unique(&mut authoritative, &m.login, m.id);
        }
        let mut db_by_login: HashMap<String, Vec<i64>> = HashMap::new();
        for (login, id) in ctx.db.all::<(String, i64)>("SELECT login, id FROM people", [])? {
            push_unique(&mut db_by_login, &login, id);
        }
        let resolve = |login: &str| -> &[i64] {
            let key = login.to_lowercase();
            authoritative.get(&key).or_else(|| db_by_login.get(&key)).map_or(&[], Vec::as_slice)
        };
        for (c, other) in second {
            let a_ids: Vec<i64> = match c.id {
                Some(id) => vec![id],
                None => c.login.as_deref().map_or_else(Vec::new, |l| resolve(l).to_vec()),
            };
            let b_ids = resolve(&other);
            for a in &a_ids {
                for b in b_ids {
                    add_sym(&mut directed, &mut adj, *a, *b);
                }
            }
        }
    }
    // Transitive closure of symmetric links (clusters + second-account pairs).
    let mut symmetric: HashMap<i64, HashSet<i64>> = HashMap::new();
    let mut visited: HashSet<i64> = HashSet::new();
    for &start in adj.keys() {
        if !visited.insert(start) {
            continue;
        }
        let mut comp = HashSet::new();
        let mut stack = vec![start];
        while let Some(u) = stack.pop() {
            comp.insert(u);
            if let Some(nexts) = adj.get(&u) {
                for &v in nexts {
                    if visited.insert(v) {
                        stack.push(v);
                    }
                }
            }
        }
        for &u in &comp {
            symmetric.insert(u, comp.clone());
        }
    }
    Ok(LinkedAccounts { directed, symmetric })
}

/// Review ID -> (subject_key, reviewer, authors of the record it reviews), plus per-subject ordered review list,
/// over the finding bundles and the non-finding reviews of graph nodes, graveyard records and leads.
struct ReviewSubjects {
    by_review: HashMap<String, (String, i64, Vec<i64>)>,
    /// Subject -> ordered list of `(review_id, reviewer)` in deterministic order (created, id).
    by_subject: HashMap<String, Vec<(String, i64)>>,
}

impl ReviewSubjects {
    fn build(repo: &RepoContent) -> ReviewSubjects {
        let reviewer = |authors: Vec<i64>| authors.first().copied().unwrap_or(0);
        let mut by_review = HashMap::new();
        let mut by_subject_raw: HashMap<String, Vec<(String, String, i64)>> = HashMap::new();
        for b in &repo.findings {
            let subject = b.finding.id().to_owned();
            let authors = b.finding.authors();
            for r in &b.reviews {
                let rev = reviewer(r.authors());
                by_review.insert(r.id().to_owned(), (subject.clone(), rev, authors.clone()));
                by_subject_raw.entry(subject.clone()).or_default().push((r.str("created").unwrap_or("").to_owned(), r.id().to_owned(), rev));
            }
        }
        let lists: [&Records; 3] = [&repo.nodes, &repo.graveyard, &repo.leads];
        let authors_by_id: HashMap<&str, Vec<i64>> = lists.into_iter().flatten().filter_map(|r| Some((r.str("id")?, r.authors()))).collect();
        for r in &repo.reviews {
            let subject = r.str("subject").unwrap_or("").to_owned();
            let rev = reviewer(r.authors());
            by_review.entry(r.id().to_owned()).or_insert_with(|| {
                (subject.clone(), rev, authors_by_id.get(subject.as_str()).cloned().unwrap_or_default())
            });
            if !subject.is_empty() {
                by_subject_raw.entry(subject).or_default().push((r.str("created").unwrap_or("").to_owned(), r.id().to_owned(), rev));
            }
        }
        let mut by_subject = HashMap::with_capacity(by_subject_raw.len());
        for (subj, mut items) in by_subject_raw {
            items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            by_subject.insert(subj, items.into_iter().map(|(_, id, rev)| (id, rev)).collect());
        }
        ReviewSubjects { by_review, by_subject }
    }
}

/// `DeriveContext::not_counted` for linked accounts: a review is not counted ("linked-account") when:
/// 1. its reviewer is linked to any author of the record it reviews, OR
/// 2. (SEC-29) an earlier review on the same subject was written by another member of the same flagged `cluster:*`
///    or `linked_accounts` equivalence class (at most one counted review per cluster/class per subject).
///
/// The link set is read once, on first use; with no links the review index is never built and every review keeps its
/// classification. `repo` defaults to `ctx.repo`.
pub fn linked_account_not_counted(ctx: &Ctx, repo: Option<&Arc<RepoContent>>) -> ById<Option<String>> {
    let (ctx, repo) = (ctx.clone(), repo.cloned());
    let links: RefCell<Option<LinkedAccounts>> = RefCell::default();
    Rc::new(move |review| {
        if links.borrow().is_none() {
            let read = linked_accounts(&ctx, repo.as_deref())?;
            *links.borrow_mut() = Some(read);
        }
        let links = links.borrow();
        let (Some(links), Some(repo)) = (links.as_ref().filter(|l| !l.is_empty()), &repo) else { return Ok(None) };
        let subjects = repo.memo.get(|| ReviewSubjects::build(repo));
        let Some((subject, reviewer, authors)) = subjects.by_review.get(review) else { return Ok(None) };
        if authors.iter().any(|a| links.linked(*reviewer, *a)) {
            return Ok(Some("linked-account".to_owned()));
        }
        // SEC-29: Peer-to-peer cluster/linked-account check across reviewers of the same subject.
        if let Some(ordered) = subjects.by_subject.get(subject) {
            for (other_id, other_rev) in ordered {
                if other_id == review {
                    break;
                }
                if *other_rev != *reviewer && links.same_class(*reviewer, *other_rev) {
                    return Ok(Some("linked-account".to_owned()));
                }
            }
        }
        Ok(None)
    })
}
