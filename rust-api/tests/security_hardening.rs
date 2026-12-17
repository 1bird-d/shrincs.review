//! Regression tests for PR 5 of the Security Hardening Wave (Rust API & Policy Integrity):
//! SEC-09, SEC-10, SEC-11, SEC-13, SEC-14, SEC-15, SEC-27, SEC-28, SEC-29, SEC-30, and Low Rust API hardening.
mod common;
use base64::Engine as _;
use blake2::{Blake2b512, Digest as _};
use common::{
    Answer, Env, Fake, NOW, Temp,
    api::{Api, claim, profile},
    checkout, content_tree, fixture, ok, tarball,
};
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::params;
use serde_json::{Value, json};
use sha2::Sha256;
use shrincs_api::{
    autoreview::{JobRow, apply_result, build_job, designation_row},
    checker::{
        auto_review::{Designation, designation_effect, designation_requires_confirmation, is_proof_related},
        finding_scope::{FindingScopeOpts, check_finding_record_scope},
        loader,
        minisign::{MinisignKey, minisign_verify_keyring_with},
        model::{Conflict, Member, RecordFile},
    },
    contentsync::{ContentFetcher, ContentSync, ContentSyncOptions, GitHubContentFetcher, SyncOutcome},
    context::{CallError, Flags, Outbound},
    db::Db,
    graveyard_mission::verify_misalignment,
    guardrail::is_guardrail_held,
    http_client::Stop,
    leases::{BOGUS_PR_REASON, ineligible, post_note, preload_eligibility, release, reserve_ids, review_debt},
    linked_accounts::{linked_account_not_counted, linked_accounts},
    mirror_feedback::{record_mirror_feedback, record_mirror_published},
    people::{is_conflicted, limits, person_row},
    pr_reconcile::{CheckedAt, reconcile_prs},
    snapshot::{LeaseSelection, protocol_info, read_leases},
    tasks::settle_answered,
    util::iso,
};
use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// A key of policy/leases.yaml that the shipped file leaves out.
fn set_lease_policy(api: &Api, key: &str, value: i64) {
    let mut content = api.env.app.content.write();
    let mut policy = (*content.policy).clone();
    policy.0["leases"][key] = json!(value);
    content.policy = Arc::new(policy);
}

fn make_record(id: &str, extra: Value) -> RecordFile {
    let mut data = match extra {
        Value::Object(o) => o,
        _ => serde_json::Map::new(),
    };
    data.insert("id".into(), id.into());
    RecordFile { path: format!("proofs/{id}.md"), data: Value::Object(data), body: String::new() }
}

fn sign_minisig(secret: &SigningKey, id: &[u8; 8], msg: &[u8], trusted: &str) -> (String, String) {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let pubkey = b64(&[b"Ed", &id[..], secret.verifying_key().as_bytes()].concat());
    let digest = Blake2b512::digest(msg);
    let sig = secret.sign(&digest).to_bytes();
    let global = secret.sign(&[&sig[..], trusted.as_bytes()].concat()).to_bytes();
    let minisig = format!(
        "untrusted comment: test\n{}\ntrusted comment: {trusted}\n{}\n",
        b64(&[b"ED", &id[..], &sig[..]].concat()),
        b64(&global),
    );
    (pubkey, minisig)
}

#[test]
fn sec09_prf_and_object_node_prover_rule_enforced() {
    // 1. `is_proof_related` returns true for any `PRF-*` record ID even without targets/links/pins.
    let prf = make_record("PRF-000042", json!({ "type": "proof" }));
    assert!(is_proof_related(&prf));
    let plain = make_record("CON-000001", json!({ "type": "concept" }));
    assert!(!is_proof_related(&plain));

    // 2. `apply_result()` on `kind: "object"` evaluates `is_proof_related` on `repo.nodes` and `PRF-*` IDs
    // even when the LLM returns `proof_related: false`.
    let api = Api::new();
    let now = api.env.app.ctx(Db::hold(&api.env.db)).now_iso();
    // Inject a PRF-* node and a CON-* node linking to a PRF-* into ctx.repo.
    {
        let mut content = api.env.app.content.write();
        let mut repo = loader::load_repo(&fixture()).unwrap();
        repo.nodes.push(Arc::new(make_record("PRF-000099", json!({ "type": "proof", "status": "draft", "authors": [9000001] }))));
        repo.nodes.push(Arc::new(make_record("CON-000099", json!({
            "type": "concept", "status": "draft", "authors": [9000001], "targets": ["PRF-000099"]
        }))));
        content.repo = Some(Arc::new(repo));
    }

    let ctx = api.env.app.ctx(Db::hold(&api.env.db));
    for (job_id, object) in [("ARJ-prf-1", "PRF-000099"), ("ARJ-con-1", "CON-000099")] {
        ctx.db.run(
            "INSERT INTO auto_review_jobs (id, kind, object, content_hash, state, reserved_micros, created_at, updated_at)
             VALUES (?, 'object', ?, 'h-1', 'dispatched', 100, ?, ?)",
            params![job_id, object, now, now],
        ).unwrap();
        let res = apply_result(&ctx, json!({
            "job_id": job_id, "ok": true, "cost_micros": 10, "model": "ergo-1.0", "input_citations": [],
            "result": { "verdict": "valid", "severity": null, "confidence": 0.99, "citations": [], "duplicate_of": null, "reasoning": "Looks valid.", "proof_related": false }
        }).as_object().unwrap(), "req-sec09").unwrap();
        assert_eq!(res["advisory"], true, "{object} must be advisory");
        let row = designation_row(&ctx, object).unwrap().unwrap();
        assert_eq!(row.proof_related, 1, "{object} must have proof_related=1");
    }
}

#[test]
fn sec10_high_critical_duplicate_and_downgrade_require_confirmation() {
    // Downgrading a claimed high/critical finding to medium must stay provisional.
    assert_eq!(designation_effect("finding", Some("medium"), "valid", Some("FND-000001"), Some("high"), Some(0.95), Some("clean"), false), "provisional");
    assert_eq!(designation_effect("finding", Some("low"), "valid", Some("FND-000001"), Some("critical"), Some(0.95), Some("clean"), false), "provisional");
    // Upgrading a claimed medium finding to high must stay provisional.
    assert_eq!(designation_effect("finding", Some("high"), "valid", Some("FND-000001"), Some("medium"), Some(0.95), Some("clean"), false), "provisional");
    // `duplicate` verdict on high/critical must stay provisional.
    assert_eq!(designation_effect("finding", None, "duplicate", Some("FND-000002"), Some("high"), Some(0.95), Some("dup"), false), "provisional");
    assert_eq!(designation_effect("finding", None, "duplicate", Some("FND-000002"), Some("critical"), Some(0.95), Some("dup"), false), "provisional");
    // Medium/medium stays decides.
    assert_eq!(designation_effect("finding", Some("medium"), "valid", Some("FND-000001"), Some("medium"), Some(0.95), Some("clean"), false), "decides");
    assert_eq!(designation_effect("finding", None, "duplicate", Some("FND-000002"), Some("medium"), Some(0.95), Some("dup"), false), "decides");

    // What was decided before this rule stays decided; everything designated since carries effect "provisional".
    let downgraded = Designation { object: "FND-000001".into(), verdict: "valid".into(), severity: Some("medium".into()), effect: "decides".into(), ..Default::default() };
    assert!(!designation_requires_confirmation(&downgraded, Some("high")));
    assert!(designation_requires_confirmation(&Designation { effect: "provisional".into(), ..downgraded.clone() }, Some("high")));
    assert!(!designation_requires_confirmation(&downgraded, Some("medium")));

    let dup = Designation { object: "FND-000002".into(), verdict: "duplicate".into(), duplicate_of: Some("FND-000001".into()), effect: "decides".into(), ..Default::default() };
    assert!(!designation_requires_confirmation(&dup, Some("high")));
    assert!(designation_requires_confirmation(&Designation { effect: "provisional".into(), ..dup.clone() }, Some("high")));
    assert!(!designation_requires_confirmation(&dup, Some("medium")));
}

#[test]
fn sec11_tvs_adp_require_live_execution_verified_deterministically() {
    for obj in ["TVS-000001", "ADP-000001"] {
        // High confidence + clean prose WITHOUT caveat regex MUST still be provisional when execution_verified == false.
        assert_eq!(
            designation_effect("object", None, "valid", Some(obj), None, Some(0.99), Some("All test vectors are clean and complete."), false),
            "provisional",
            "{obj} without execution_verified must be provisional",
        );
        // Only with execution_verified == true and confidence >= 0.75 does it decide.
        assert_eq!(
            designation_effect("object", None, "valid", Some(obj), None, Some(0.99), Some("All test vectors are clean and complete."), true),
            "decides",
            "{obj} with execution_verified should decide",
        );
        // Low confidence still requires confirmation even when execution_verified == true.
        assert_eq!(
            designation_effect("object", None, "valid", Some(obj), None, Some(0.60), Some("Clean."), true),
            "provisional",
        );

        let d_unverified = Designation {
            object: obj.into(), verdict: "valid".into(), effect: "decides".into(), confidence: Some(1.0),
            unverified_execution: Some(false), execution_verified: None, ..Default::default()
        };
        assert!(!designation_requires_confirmation(&d_unverified, None), "decided before this rule");
        assert!(designation_requires_confirmation(&Designation { effect: "provisional".into(), ..d_unverified.clone() }, None));

        let d_verified = Designation { execution_verified: Some(true), ..d_unverified };
        assert!(!designation_requires_confirmation(&d_verified, None));
    }
}

#[test]
fn sec13_mirror_feedback_requires_matching_publication_and_prioritizes_tiers() {
    let root = checkout().join("tests/fixtures/content");
    let api = Api::on(&root);
    let ctx = api.env.app.ctx(Db::hold(&api.env.db));

    // Unlinked / spoofed thread with no mirror_publications row is ignored cleanly.
    let spoof = record_mirror_feedback(&ctx, json!({
        "finding_id": "FND-000004", "mirror_key": "libshrincs", "mirror_repo": "shrincsnet/review-libshrincs",
        "github_number": 999, "github_event_id": "ev-spoof-1", "actor_github_id": 7777, "actor_login": "attacker",
        "repo_permission": "admin", "labels": ["shrincs:invalid"], "body": "/invalid"
    }).as_object().unwrap(), "req-spoof").unwrap();
    assert_eq!(spoof["recorded"], false);
    assert_eq!(spoof["ignored"], true);
    assert_eq!(spoof["reason"], "unlinked-mirror-thread");
    assert_eq!(ctx.db.count("SELECT COUNT(*) FROM mirror_feedback", []).unwrap(), 0);

    // Publish the legitimate mirror thread (#42).
    let pub_res = record_mirror_published(&ctx, json!({
        "finding_id": "FND-000004", "mirror_key": "libshrincs", "mirror_repo": "shrincsnet/review-libshrincs",
        "kind": "issue", "github_number": 42, "github_url": "https://github.com/shrincsnet/review-libshrincs/issues/42",
        "pinned_commit": "a".repeat(40), "state": "open"
    }).as_object().unwrap(), "req-pub").unwrap();
    assert_eq!(pub_res["recorded"], true);

    // Mismatched github_number (#43) or mismatched repo is still rejected.
    let wrong_num = record_mirror_feedback(&ctx, json!({
        "finding_id": "FND-000004", "mirror_key": "libshrincs", "mirror_repo": "shrincsnet/review-libshrincs",
        "github_number": 43, "github_event_id": "ev-wrong-num", "actor_github_id": 7777, "actor_login": "attacker",
        "repo_permission": "admin", "labels": [], "body": "spoof"
    }).as_object().unwrap(), "req-wrong").unwrap();
    assert_eq!(wrong_num["ignored"], true);

    // Insert 1 authoritative feedback and 1 trusted feedback first (earlier timestamps).
    let auth_res = record_mirror_feedback(&ctx, json!({
        "finding_id": "FND-000004", "mirror_key": "libshrincs", "mirror_repo": "shrincsnet/review-libshrincs",
        "github_number": 42, "github_event_id": "ev-auth", "actor_github_id": 8001, "actor_login": "upstream-maint",
        "repo_permission": "admin", "labels": [], "body": "Upstream maintainer guidance."
    }).as_object().unwrap(), "req-auth").unwrap();
    assert_eq!(auth_res["recorded"], true);
    let auth_id = auth_res["id"].as_str().unwrap().to_owned();

    api.pass(1_000);
    let trusted_res = record_mirror_feedback(&ctx, json!({
        "finding_id": "FND-000004", "mirror_key": "libshrincs", "mirror_repo": "shrincsnet/review-libshrincs",
        "github_number": 42, "github_event_id": "ev-trusted", "actor_github_id": 8002, "actor_login": "triager",
        "repo_permission": "triage", "labels": [], "body": "Trusted triager note."
    }).as_object().unwrap(), "req-trusted").unwrap();
    assert_eq!(trusted_res["recorded"], true);
    let trusted_id = trusted_res["id"].as_str().unwrap().to_owned();

    // Flood 12 newer community comments to attempt evicting authoritative/trusted feedback from the top-10 window.
    for i in 0..12 {
        api.pass(1_000);
        let c = record_mirror_feedback(&ctx, json!({
            "finding_id": "FND-000004", "mirror_key": "libshrincs", "mirror_repo": "shrincsnet/review-libshrincs",
            "github_number": 42, "github_event_id": format!("ev-comm-{i}"), "actor_github_id": 9000 + i, "actor_login": format!("comm{i}"),
            "repo_permission": "none", "labels": [], "body": format!("noise {i}")
        }).as_object().unwrap(), "req-comm").unwrap();
        assert_eq!(c["recorded"], true);
    }

    let now = ctx.now_iso();
    let job_row = JobRow {
        id: "ARJ-fb".into(), kind: "finding".into(), object: "FND-000004".into(), content_hash: "h".into(),
        state: "queued".into(), attempts: 0, reserved_micros: 0.0, actual_micros: 0.0, day: None, month: None,
        error: None, created_at: now.clone(), updated_at: now, finding_hash: None,
    };
    let job = build_job(&ctx, &job_row, 1_000_000.0, ctx.now()).unwrap();
    let fb = job["mirror_feedback"].as_array().unwrap();
    assert_eq!(fb.len(), 10);
    assert_eq!(fb[0]["id"], auth_id, "authoritative entry must stay first");
    assert_eq!(fb[1]["id"], trusted_id, "trusted entry must stay ahead of community entries");
}

#[test]
fn sec14_minisign_current_key_and_trusted_comment_binding() {
    let cur_secret = SigningKey::from_bytes(&[11; 32]);
    let ret_secret = SigningKey::from_bytes(&[22; 32]);
    let cur_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let ret_id = [8, 7, 6, 5, 4, 3, 2, 1];

    let proto_old = b"SHRINCS PROTOCOL\nVersion: 0.2.0\nDate: 2026-12-10\n\nold body\n";
    let proto_new = b"SHRINCS PROTOCOL\nVersion: 0.3.10\nDate: 2026-12-16\n\nnew body\n";
    let sha_new: String = Sha256::digest(proto_new).iter().map(|b| format!("{b:02x}")).collect();

    let (ret_pub, sig_old_ret) = sign_minisig(&ret_secret, &ret_id, proto_old, "timestamp:1796929950\tfile:protocol.txt");
    let (cur_pub, sig_new_good) = sign_minisig(&cur_secret, &cur_id, proto_new, &format!("file:protocol-v0.3.10.txt version:0.3.10 sha256:{sha_new}"));
    let (_, sig_bad_sha) = sign_minisig(&cur_secret, &cur_id, proto_new, &format!("file:protocol-v0.3.10.txt version:0.3.10 sha256:{}", "0".repeat(64)));
    let (_, sig_bad_ver) = sign_minisig(&cur_secret, &cur_id, proto_new, &format!("file:protocol-v0.3.10.txt version:0.3.9 sha256:{sha_new}"));

    let keys = vec![
        MinisignKey { key_id: "0807060504030201".into(), pubkey: cur_pub.clone(), status: "current".into(), valid_from: Some("2026-12-11".into()), valid_until: None },
        MinisignKey { key_id: "0102030405060708".into(), pubkey: ret_pub, status: "retired".into(), valid_from: None, valid_until: Some("2026-12-11".into()) },
    ];

    // Archived version signed by retired key succeeds when require_current == false, but fails when require_current == true!
    assert_eq!(minisign_verify_keyring_with(proto_old, &sig_old_ret, &keys, Some("2026-12-10"), false, Some("0.2.0")), Ok("0102030405060708".into()));
    assert_eq!(minisign_verify_keyring_with(proto_old, &sig_old_ret, &keys, Some("2026-12-10"), true, Some("0.2.0")), Err("key-retired"));

    // Trusted-comment sha256 and version mismatch are rejected.
    assert_eq!(minisign_verify_keyring_with(proto_new, &sig_new_good, &keys, Some("2026-12-16"), true, Some("0.3.10")), Ok("0807060504030201".into()));
    assert_eq!(minisign_verify_keyring_with(proto_new, &sig_bad_sha, &keys, Some("2026-12-16"), true, Some("0.3.10")), Err("trusted-comment-sha256-mismatch"));
    assert_eq!(minisign_verify_keyring_with(proto_new, &sig_bad_ver, &keys, Some("2026-12-16"), true, Some("0.3.10")), Err("trusted-comment-version-mismatch"));

    // End-to-end via snapshot::protocol_info: rolling back active `protocol/protocol.txt` to retired-key 0.2.0 must NOT report signed!
    let tmp = Temp::new();
    content_tree(&tmp.0, None);
    fs::create_dir_all(tmp.join("protocol/versions")).unwrap();
    fs::write(tmp.join("protocol/protocol.txt"), proto_old).unwrap();
    fs::write(tmp.join("protocol/protocol.txt.minisig"), &sig_old_ret).unwrap();
    fs::write(tmp.join("protocol/versions/protocol-v0.2.0.txt"), proto_old).unwrap();
    fs::write(tmp.join("protocol/versions/protocol-v0.2.0.txt.minisig"), &sig_old_ret).unwrap();

    let api = Api::on(&tmp.0);
    {
        let mut cfg = api.env.app.config.write();
        let mut next = (**cfg).clone();
        next.minisign_keys = keys;
        next.minisign_pubkey = Some(cur_pub);
        *cfg = Arc::new(next);
    }
    let ctx = api.env.app.ctx(Db::hold(&api.env.db));
    let active = protocol_info(&ctx, "latest").unwrap().unwrap();
    assert!(active.minisign_signature.is_none(), "active protocol.txt signed by retired key must not verify");
    let archived = protocol_info(&ctx, "0.2.0").unwrap().unwrap();
    assert!(archived.minisign_signature.is_some(), "archived protocol/versions/protocol-v0.2.0.txt should still verify");
}

#[test]
fn sec15_review_debt_release_submitted_bogus_pr_guardrail_and_retire() {
    let api = Api::new();
    let u1 = api.sign_in(5101);
    let u2 = api.sign_in(5102);
    let u3 = api.sign_in(5103);
    for u in [&u1, &u2, &u3] {
        assert_eq!(api.ask(u, "PUT", "/api/v1/me/profile", profile()).0, 200);
    }
    {
        // As shipped, these releases are free: many a person makes dozens a day, as protocol 5.7 asks.
        let ctx = api.env.app.ctx(Db::hold(&api.env.db));
        let (at, until) = (ctx.now_iso(), iso(NOW + 2 * 3_600_000));
        for i in 1..=40 {
            ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, release_reason, ended_at)
                VALUES (?, 'TASK-x', 1, 5103, 'lead-research', '{}', ?, ?, ?, ?, ?, 'released', 'already-reported', ?)", params![format!("LSE-free-{i}"), at, at, at, until, until, at]).unwrap();
        }
        assert!(!limits(&ctx, &person_row(&ctx, 5103).unwrap().unwrap(), Some(false)).unwrap().lease_penalty);
        ctx.db.run("DELETE FROM leases", []).unwrap();
    }
    set_lease_policy(&api, "exempt_release_cap_per_24h", 2);
    let ctx = api.env.app.ctx(Db::hold(&api.env.db));
    let now = ctx.now_iso();

    // 1. `review_debt()` does NOT count a fulfilled review lease without a verified open/merged holder PR.
    // Give user 5101 4 findings (exceeds free_findings=3 -> debt = 2).
    ctx.db.run("INSERT INTO tasks (id, kind, title, scope, targets, baseline, pins, slots, min_tier, skill_track, tools, priority, points_basis, base_state, available_at, imported_at)
        VALUES ('TASK-fnd-1', 'area-review', 't', 's', '[]', 'R4', '[]', 5, 'T1', 'general', '[]', 10, 'fixed', 'open', ?, ?)", [&now, &now]).unwrap();
    ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, ended_at)
        VALUES ('LSE-fnd', 'TASK-fnd-1', 1, 5101, 'area-review', '{\"model\":\"gemini-4-neon\"}', ?, ?, ?, ?, ?, 'fulfilled', ?)",
        params![now, now, now, now, now, now]).unwrap();
    for i in 1..=4 {
        ctx.db.run("INSERT INTO submissions (lease, pr, pr_url, claim_hash, receipt_time, closing, finding_id, at)
            VALUES ('LSE-fnd', ?, ?, 'h', ?, 1, ?, ?)", params![100 + i, format!("https://github.com/o/r/pull/{}", 100 + i), now, format!("FND-00010{i}"), now]).unwrap();
    }
    ctx.db.run("INSERT INTO tasks (id, kind, title, scope, targets, baseline, pins, slots, min_tier, skill_track, tools, priority, points_basis, base_state, available_at, imported_at)
        VALUES ('TASK-rev-1', 'finding-review', 'r', 's', '[]', 'R4', '[]', 5, 'T1', 'general', '[]', 60, 'fixed', 'open', ?, ?)", [&now, &now]).unwrap();
    ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, ended_at)
        VALUES ('LSE-rev-unv', 'TASK-rev-1', 1, 5101, 'finding-review', '{\"model\":\"claude-opus-5-5\"}', ?, ?, ?, ?, ?, 'fulfilled', ?)",
        params![now, now, now, now, now, now]).unwrap();
    // Unverified submission row (no `prs` row) must NOT reduce review_debt.
    ctx.db.run("INSERT INTO submissions (lease, pr, pr_url, claim_hash, receipt_time, closing, at)
        VALUES ('LSE-rev-unv', 9999, 'https://github.com/o/r/pull/9999', 'h', ?, 1, ?)", params![now, now]).unwrap();
    let p1 = person_row(&ctx, 5101).unwrap().unwrap();
    assert_eq!(review_debt(&ctx, &p1).unwrap(), 2.0, "unverified review submission must not reduce review debt");

    // Once a verified open PR authored by 5101 exists in `prs`, review_debt drops to 1.0.
    ctx.db.run("INSERT INTO prs (pr, author, state, lease, updated_at) VALUES (9999, 5101, 'open', 'LSE-rev-unv', ?)", [&now]).unwrap();
    assert_eq!(review_debt(&ctx, &p1).unwrap(), 1.0, "verified open holder PR must satisfy review debt");

    // 2. `leases::release` with reason "submitted" rejects unverified submissions row and succeeds with verified `prs` row.
    ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state)
        VALUES ('LSE-sub-check', 'TASK-rev-1', 2, 5101, 'finding-review', '{\"model\":\"claude-opus-5-5\"}', ?, ?, ?, ?, ?, 'active')",
        params![now, now, now, now, now]).unwrap();
    ctx.db.run("INSERT INTO submissions (lease, pr, pr_url, claim_hash, receipt_time, closing, at)
        VALUES ('LSE-sub-check', 8888, 'https://github.com/o/r/pull/8888', 'h', ?, 0, ?)", params![now, now]).unwrap();
    let err = release(&ctx, 5101, "LSE-sub-check", json!({ "reason": "submitted" }).as_object().unwrap(), "r-sub-1").unwrap_err();
    assert!(format!("{err:?}").contains("submitted-without-pr"), "got: {err:?}");
    // Add verified open PR by 5101 -> release("submitted") succeeds!
    ctx.db.run("INSERT INTO prs (pr, author, state, lease, updated_at) VALUES (8888, 5101, 'open', NULL, ?)", [&now]).unwrap();
    assert!(release(&ctx, 5101, "LSE-sub-check", json!({ "reason": "submitted" }).as_object().unwrap(), "r-sub-2").is_ok());

    // 3. `pr_reconcile` on 404 PR emits non-exempt `bogus-pr`, triggers review_release_cooldown, and counts toward hoarding.
    struct Always404;
    impl Outbound for Always404 {
        fn call(&self, dep: &str, f: &str, _: &[Value]) -> Result<Value, CallError> {
            match (dep, f) {
                ("pullReader", "pull") => Ok(Value::Null),
                ("pullReader", "openPullNumbers") => Ok(Value::Null),
                _ => Err(CallError::NotPorted("test")),
            }
        }
    }
    let env404 = Env::at(&fixture(), Box::new(Always404), NOW);
    let ctx404 = env404.app.ctx(Db::hold(&env404.db));
    let past = iso(NOW - 10 * 60_000);
    let future = iso(NOW + 60 * 60_000);
    ctx404.db.run("INSERT INTO people (id, login, created_at, tier, updated_at) VALUES (5201, 'u5201', '2020-01-01T00:00:00Z', 'T1', ?)", [&past]).unwrap();
    ctx404.db.run("INSERT INTO tasks (id, kind, title, scope, targets, baseline, pins, slots, min_tier, skill_track, tools, priority, points_basis, base_state, available_at, imported_at)
        VALUES ('TASK-rev-bogus', 'finding-review', 'r', 's', '[]', 'R4', '[]', 3, 'T1', 'general', '[]', 60, 'fixed', 'open', ?, ?)", [&past, &past]).unwrap();
    ctx404.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, ended_at)
        VALUES ('LSE-bogus', 'TASK-rev-bogus', 1, 5201, 'finding-review', '{\"model\":\"claude-opus-5-5\"}', ?, ?, ?, ?, ?, 'fulfilled', ?)",
        params![past, past, past, future, future, past]).unwrap();
    ctx404.db.run("INSERT INTO submissions (lease, pr, pr_url, claim_hash, receipt_time, closing, at)
        VALUES ('LSE-bogus', 77777, 'https://github.com/o/r/pull/77777', 'h', ?, 1, ?)", params![past, past]).unwrap();
    let mut checked = CheckedAt::new();
    let rec = reconcile_prs(&ctx404, &mut checked, &|| false, &|_| {}).unwrap();
    assert_eq!(rec.closed, vec![77777]);
    let reason: String = ctx404.db.get("SELECT release_reason FROM leases WHERE id = 'LSE-bogus'", []).unwrap().unwrap();
    assert_eq!(reason, BOGUS_PR_REASON);
    let p5201 = person_row(&ctx404, 5201).unwrap().unwrap();
    assert!(p5201.cooldown_until.is_some(), "bogus-pr on review lease must trigger review_release_cooldown");

    // 4. Cap penalty-free `guardrail` & `already-reported` releases to 2/24h before triggering cooldown & hoarding.
    let future_iso = iso(NOW + 2 * 3_600_000);
    for i in 1..=3 {
        let lid = format!("LSE-gr-cap-{i}");
        ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state)
            VALUES (?, 'TASK-rev-1', ?, 5102, 'finding-review', '{\"model\":\"claude-opus-5-5\"}', ?, ?, ?, ?, ?, 'active')",
            params![lid, i, now, now, now, future_iso, future_iso]).unwrap();
        let res = release(&ctx, 5102, &lid, json!({ "reason": "guardrail" }).as_object().unwrap(), &format!("r-gr-{i}")).unwrap();
        if i <= 2 {
            assert!(res.get("cooldown_until").is_none(), "first 2 guardrail releases stay penalty-free");
        } else {
            assert!(res.get("cooldown_until").is_some(), "3rd guardrail release in 24h must trigger cooldown");
        }
    }
    // 18 guardrail releases in 24h -> 16 excess (> non_submitted_releases_per_7d=15) -> triggers hoarding lease_penalty!
    for i in 4..=18 {
        let lid = format!("LSE-gr-hoard-{i}");
        ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, release_reason, ended_at)
            VALUES (?, 'TASK-rev-1', ?, 5102, 'finding-review', '{\"model\":\"claude-opus-5-5\"}', ?, ?, ?, ?, ?, 'released', 'guardrail', ?)",
            params![lid, i, now, now, now, future_iso, future_iso, now]).unwrap();
    }
    let p5102 = person_row(&ctx, 5102).unwrap().unwrap();
    assert!(limits(&ctx, &p5102, Some(false)).unwrap().lease_penalty, "excess guardrail releases beyond 2/24h must count toward hoarding penalty");

    // 5. `finding-review` tasks are excluded from automatic 2-release `guardrail_hold`, while `lead-research` tasks
    // require 2 independent non-cluster holders.
    for (i, holder) in [(1, 5101i64), (2, 5103i64)] {
        ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, release_reason, ended_at)
            VALUES (?, 'TASK-rev-1', ?, ?, 'finding-review', '{\"model\":\"claude-opus-5-5\"}', ?, ?, ?, ?, ?, 'released', 'guardrail', ?)",
            params![format!("LSE-fr-gr-{i}"), 20 + i, holder, now, now, now, future_iso, future_iso, now]).unwrap();
    }
    assert!(!is_guardrail_held(&ctx, "TASK-rev-1").unwrap(), "finding-review must NOT enter automatic guardrail_hold");

    ctx.db.run("INSERT INTO tasks (id, kind, title, scope, targets, baseline, pins, slots, min_tier, skill_track, tools, priority, points_basis, base_state, available_at, imported_at)
        VALUES ('TASK-lr-retire', 'lead-research', 'q', 's', '[]', 'R4', '[]', 1, 'T1', 'general', '[]', 45, 'fixed', 'open', ?, ?)", [&now, &now]).unwrap();
    // Flag 5101 and 5102 in a cluster; 5103 is independent.
    ctx.db.run("INSERT INTO controls (scope, value, by, at, reason) VALUES ('cluster:ring-1', '{\"members\":[5101,5102]}', 'm', ?, 'test')", [&now]).unwrap();

    // 2 releases from clustered accounts (5101 + 5102) + 1 from independent 5103 = only 2 independent people -> must NOT retire (< 3)!
    for (i, holder) in [(1, 5101i64), (2, 5102i64), (3, 5103i64)] {
        ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, release_reason, ended_at)
            VALUES (?, 'TASK-lr-retire', 1, ?, 'lead-research', '{\"model\":\"claude-opus-5-5\"}', ?, ?, ?, ?, ?, 'released', 'already-reported', ?)",
            params![format!("LSE-ar-{i}"), holder, now, now, now, future_iso, future_iso, now]).unwrap();
    }
    assert_eq!(settle_answered(&ctx, "TASK-lr-retire", "r-ret-1", "system:dispatcher", None).unwrap(), None, "cluster accounts must collapse; 2 independent < 3");

    // A 3rd independent person (5104) pushes distinct non-cluster count to 3 -> retires!
    drop(ctx);
    api.sign_in(5104);
    let ctx = api.env.app.ctx(Db::hold(&api.env.db));
    ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, release_reason, ended_at)
        VALUES ('LSE-ar-4', 'TASK-lr-retire', 1, 5104, 'lead-research', '{\"model\":\"claude-opus-5-5\"}', ?, ?, ?, ?, ?, 'released', 'already-reported', ?)",
        params![now, now, now, future_iso, future_iso, now]).unwrap();
    assert_eq!(settle_answered(&ctx, "TASK-lr-retire", "r-ret-2", "system:dispatcher", None).unwrap(), Some("retired"));
}

#[test]
fn sec27_finding_scope_no_redos_on_60kb_repeated_delimiters() {
    let policy = loader::load_policy(checkout()).unwrap();
    for ch in ['/', '_'] {
        let evil = ch.to_string().repeat(60_000);
        let data = json!({
            "id": "FND-999001", "type": "finding", "title": evil, "summary": evil, "claim": evil,
            "targets": ["CON-p2mr"], "pins": [{ "pin": "PIN-R4-bip", "path": "bip-XXXX.md", "lines": "1-10" }]
        });
        let started = Instant::now();
        let issues = check_finding_record_scope("findings/FND-999001/finding.md", &data, FindingScopeOpts { policy: Some(&policy), ..Default::default() }).unwrap();
        let elapsed = started.elapsed();
        assert!(issues.is_empty());
        assert!(elapsed < Duration::from_millis(50), "60KB repeated '{ch}' took {elapsed:?} (must be linear-time)");
    }
}

#[test]
fn sec28_progress_notes_hard_cap_and_embedded_snapshot_cap() {
    let api = Api::new();
    let who = api.sign_in(5301);
    assert_eq!(api.ask(&who, "PUT", "/api/v1/me/profile", profile()).0, 200);
    let (status, claimed) = api.ask(&who, "POST", "/api/v1/leases/claim", claim("unsolicited-finding"));
    assert_eq!(status, 200, "{claimed}");
    let lease_id = claimed["lease"]["id"].as_str().unwrap().to_owned();

    let ctx = api.env.app.ctx(Db::hold(&api.env.db));
    for i in 1..=200 {
        let r = post_note(&ctx, 5301, &lease_id, json!({ "type": "progress", "content": format!("step {i}") }).as_object().unwrap(), &format!("n-{i}"));
        assert!(r.is_ok(), "note {i} failed: {r:?}");
    }
    let over = post_note(&ctx, 5301, &lease_id, json!({ "type": "progress", "content": "step 201" }).as_object().unwrap(), "n-201").unwrap_err();
    assert!(format!("{over:?}").contains("progress-notes-per-lease"), "got: {over:?}");

    // Embedded notes in read_leases (GET /api/v1/leases & GET /api/v1/snapshot) are capped at latest 20 in ascending seq order.
    let leases = read_leases(&ctx, LeaseSelection::Active).unwrap();
    let entry = leases.iter().find(|l| l["id"] == lease_id).unwrap();
    let notes = entry["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 20);
    assert_eq!(notes[0]["content"], "step 181");
    assert_eq!(notes[19]["content"], "step 200");
}

#[test]
fn sec29_peer_to_peer_cluster_exclusion_across_leases_reviews_and_misalignments() {
    let root = checkout().join("tests/fixtures/content");
    let api = Api::on(&root);
    for id in [5401, 5402, 5403] {
        let u = api.sign_in(id);
        assert_eq!(api.ask(&u, "PUT", "/api/v1/me/profile", profile()).0, 200);
    }
    let ctx = api.env.app.ctx(Db::hold(&api.env.db));
    let now = ctx.now_iso();
    let future = iso(NOW + 2 * 3_600_000);
    // Flag 5401 and 5402 in a cluster (neither is the task author 9999).
    ctx.db.run("INSERT INTO controls (scope, value, by, at, reason) VALUES ('cluster:sybil-a', '{\"members\":[5401,5402]}', 'm', ?, 'sybil')", [&now]).unwrap();

    // 1. Peer-to-peer lease exclusion on a multi-slot task.
    ctx.db.run("INSERT INTO tasks (id, kind, title, scope, targets, baseline, pins, slots, min_tier, skill_track, tools, priority, points_basis, base_state, available_at, imported_at, subject, subject_authors)
        VALUES ('TASK-peer-1', 'finding-review', 'rev', 's', '[]', 'R4', '[]', 3, 'T1', 'general', '[]', 60, 'fixed', 'open', ?, ?, 'FND-000004', '[9999]')", [&now, &now]).unwrap();
    ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state)
        VALUES ('LSE-peer-1', 'TASK-peer-1', 1, 5401, 'finding-review', '{\"model\":\"gemini-4-neon\"}', ?, ?, ?, ?, ?, 'active')",
        params![now, now, now, future, future]).unwrap();
    let t = shrincs_api::tasks::task_row(&ctx, "TASK-peer-1").unwrap().unwrap();
    let p2 = person_row(&ctx, 5402).unwrap().unwrap();
    let p3 = person_row(&ctx, 5403).unwrap().unwrap();
    let cap = shrincs_api::leases::Capability { tracks: vec!["general".into()], tools: vec![] };
    assert_eq!(ineligible(&ctx, &p2, &t, &cap, false, false, &preload_eligibility(&ctx, 5402).unwrap()).unwrap().as_deref(), Some("independence:flagged-cluster"));
    assert_eq!(ineligible(&ctx, &p3, &t, &cap, false, false, &preload_eligibility(&ctx, 5403).unwrap()).unwrap(), None);

    // 2. Peer-to-peer review exclusion: when both 5401 and 5402 review the same finding, only the first counts.
    let mut repo = loader::load_repo(&root).unwrap();
    let bundle = repo.findings.iter_mut().find(|b| b.finding.id() == "FND-000004").unwrap();
    bundle.reviews.push(Arc::new(make_record("REV-990001", json!({ "type": "review", "authors": [5401], "created": "2026-12-10T10:00:00Z", "verdict": "valid" }))));
    bundle.reviews.push(Arc::new(make_record("REV-990002", json!({ "type": "review", "authors": [5402], "created": "2026-12-10T10:05:00Z", "verdict": "valid" }))));
    bundle.reviews.push(Arc::new(make_record("REV-990003", json!({ "type": "review", "authors": [5403], "created": "2026-12-10T10:10:00Z", "verdict": "valid" }))));
    let repo_arc = Arc::new(repo);
    let nc = linked_account_not_counted(&ctx, Some(&repo_arc));
    assert_eq!(nc("REV-990001").unwrap(), None, "first clustered reviewer may count");
    assert_eq!(nc("REV-990002").unwrap().as_deref(), Some("linked-account"), "second reviewer in same cluster must NOT count");
    assert_eq!(nc("REV-990003").unwrap(), None, "independent reviewer counts");

    // 3. Peer-to-peer misalignment check exclusion: once 5401 verifies MIS-990001, clustered peer 5402 is rejected!
    ctx.db.run("INSERT INTO tasks (id, kind, title, scope, targets, baseline, pins, slots, min_tier, skill_track, tools, priority, points_basis, base_state, available_at, imported_at, synthetic, subject, subject_authors)
        VALUES ('TASK-mis-1', 'lead-research', 'mis', 's', '[]', 'R4', '[]', 5, 'T1', 'general', '[]', 55, 'fixed', 'open', ?, ?, 1, 'MIS-990001#misalignment', '[9999]')", [&now, &now]).unwrap();
    ctx.db.run("INSERT INTO misalignments (id, grv_id, mission_lease, task_id, proposer, title, proposal, state, created_at)
        VALUES ('MIS-990001', 'GRV-000001', 'GML-000001', 'TASK-mis-1', 9999, 'title', 'proposal text', 'verifying', ?)", [&now]).unwrap();
    ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state)
        VALUES ('LSE-mis-1', 'TASK-mis-1', 1, 5401, 'lead-research', '{\"model\":\"gemini-4-neon\"}', ?, ?, ?, ?, ?, 'active')",
        params![now, now, now, future, future]).unwrap();
    ctx.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state)
        VALUES ('LSE-mis-2', 'TASK-mis-1', 2, 5402, 'lead-research', '{\"model\":\"gemini-4-neon\"}', ?, ?, ?, ?, ?, 'active')",
        params![now, now, now, future, future]).unwrap();

    let v1 = verify_misalignment(&ctx, 5401, "MIS-990001", json!({ "lease": "LSE-mis-1", "verdict": "confirm", "reasoning": "Confirmed independently." }).as_object().unwrap(), "req-v1");
    assert!(v1.is_ok(), "first verifier succeeds: {v1:?}");
    let v2 = verify_misalignment(&ctx, 5402, "MIS-990001", json!({ "lease": "LSE-mis-2", "verdict": "confirm", "reasoning": "Clustered peer attempt." }).as_object().unwrap(), "req-v2").unwrap_err();
    assert!(format!("{v2:?}").contains("already-verified"), "clustered peer must be rejected: {v2:?}");
}

#[test]
fn sec30_immutable_authoritative_login_lookup_and_id_exclusive_conflicts() {
    let api = Api::new();
    {
        let mut content = api.env.app.content.write();
        let mut gov = (*content.governance).clone();
        gov.maintainers.push(Member { id: 1001, login: "real-maint".into(), rest: Default::default() });
        gov.conflicts.push(Conflict { id: Some(2001), login: Some("second-of-maint".into()), name: None, relationship: "second account of @real-maint".into(), source: "test".into(), date: "2026-12-10".into() });
        gov.conflicts.push(Conflict { id: None, login: Some("login-only-conflict".into()), name: None, relationship: "advisor".into(), source: "test".into(), date: "2026-12-10".into() });
        content.governance = Arc::new(gov);
    }
    let ctx = api.env.app.ctx(Db::hold(&api.env.db));
    let now = ctx.now_iso();
    // Attacker (id=9999) renames their GitHub account to "real-maint" in mutable `people` table!
    ctx.db.run("INSERT INTO people (id, login, created_at, tier, updated_at) VALUES (9999, 'real-maint', '2020-01-01T00:00:00Z', 'T1', ?)", [&now]).unwrap();
    ctx.db.run("INSERT INTO people (id, login, created_at, tier, updated_at) VALUES (2001, 'second-of-maint', '2020-01-01T00:00:00Z', 'T1', ?)", [&now]).unwrap();
    ctx.db.run("INSERT INTO people (id, login, created_at, tier, updated_at) VALUES (8888, 'second-of-maint', '2020-01-01T00:00:00Z', 'T1', ?)", [&now]).unwrap();
    ctx.db.run("INSERT INTO people (id, login, created_at, tier, updated_at) VALUES (7777, 'login-only-conflict', '2020-01-01T00:00:00Z', 'T1', ?)", [&now]).unwrap();

    // 1. Authoritative maintainer ID (1001) must NOT be overwritten by attacker's mutable `people.login` row (9999).
    let links = linked_accounts(&ctx, ctx.repo.as_deref()).unwrap();
    assert!(links.linked(2001, 1001), "second account must stay linked to authoritative maintainer 1001");
    assert!(!links.linked(2001, 9999), "mutable people.login row must not hijack authoritative mapping");

    // 2. `is_conflicted` matches exclusively by `c.id` when `c.id.is_some()`, falling back to `c.login` only when `c.id.is_none()`.
    assert!(is_conflicted(&ctx, &person_row(&ctx, 2001).unwrap().unwrap()).unwrap());
    assert!(!is_conflicted(&ctx, &person_row(&ctx, 8888).unwrap().unwrap()).unwrap(), "different ID reusing conflicted login must NOT match when c.id is set");
    assert!(is_conflicted(&ctx, &person_row(&ctx, 7777).unwrap().unwrap()).unwrap(), "c.id == None still falls back to login match");
}

#[test]
fn low_hardening_reserve_ids_oauth_start_and_backfill_pull() {
    let api = Api::new();
    let u = api.sign_in(5501);
    assert_eq!(api.ask(&u, "PUT", "/api/v1/me/profile", profile()).0, 200);
    {
        let ctx = api.env.app.ctx(Db::hold(&api.env.db));
        for _ in 0..12 {
            assert!(reserve_ids(&ctx, 5501, json!({ "prefix": "GRV", "count": 5 }).as_object().unwrap(), "r-free").is_ok(), "no limit as shipped");
        }
        ctx.db.run("DELETE FROM lease_ids", []).unwrap();
    }
    set_lease_policy(&api, "id_reservations_per_prefix_per_day", 25);
    {
        let ctx = api.env.app.ctx(Db::hold(&api.env.db));
        // 1. With the key set, that many a UTC day per prefix on LEAD/PRF/TVS/ADP/QST/GRV.
        for prefix in ["LEAD", "PRF", "TVS", "ADP", "QST", "GRV"] {
            for _ in 0..5 {
                assert!(reserve_ids(&ctx, 5501, json!({ "prefix": prefix, "count": 5 }).as_object().unwrap(), "r-id").is_ok());
            }
            let err = reserve_ids(&ctx, 5501, json!({ "prefix": prefix, "count": 1 }).as_object().unwrap(), "r-id-over").unwrap_err();
            assert!(format!("{err:?}").contains(&format!("{}-ids-per-day", prefix.to_ascii_lowercase())), "{prefix}: {err:?}");
        }

        // 2. `GET /auth/github/login` cleans expired oauth-state rows in a tx and enforces global oauth_start rate limit across IPs.
        let stale_at = iso(NOW - 30 * 60_000);
        ctx.db.run("INSERT INTO meta (key, value) VALUES ('oauth-state:stale1', ?)", [&stale_at]).unwrap();
    }
    {
        let mut content = api.env.app.content.write();
        let mut pol = (*content.policy).clone();
        pol.0["rates"]["oauth_start_global_per_minute"] = json!(2);
        content.policy = Arc::new(pol);
    }
    let r1 = api.send("GET", "/auth/github/login", &[("x-forwarded-for", "10.9.0.1")], "");
    assert_eq!(r1.status, 302);
    assert_eq!(api.count("SELECT COUNT(*) FROM meta WHERE key = 'oauth-state:stale1'"), 0, "stale oauth state cleaned");
    let r2 = api.send("GET", "/auth/github/login", &[("x-forwarded-for", "10.9.0.2")], "");
    assert_eq!(r2.status, 302);
    let r3 = api.send("GET", "/auth/github/login", &[("x-forwarded-for", "10.9.0.3")], "");
    assert_eq!(r3.status, 429, "global oauth_start cap must trigger across distinct IPs");

    // 3. `backfill_pull` rejects null `author_id` instead of attributing to the caller.
    struct NullAuthorPull(Arc<Mutex<i64>>);
    impl Outbound for NullAuthorPull {
        fn call(&self, dep: &str, f: &str, args: &[Value]) -> Result<Value, CallError> {
            let id = *self.0.lock().unwrap();
            match (dep, f) {
                ("github", "startDeviceFlow") => Ok(json!({ "device_code": "dc", "user_code": "ABCD-1234", "verification_uri": "https://github.com/login/device", "interval": 5, "expires_in": 900 })),
                ("github", "pollDeviceFlow") => Ok(json!({ "status": "ok", "token": "gh" })),
                ("github", "fetchViewer") => Ok(json!({ "databaseId": id, "login": format!("user{id}"), "createdAt": "2015-01-01T00:00:00.000Z", "contributionsByMonth": { "2026-10": 5, "2026-11": 5 } })),
                ("pullReader", "pull") => Ok(json!({ "state": "open", "merged": false, "author_id": Value::Null, "pr": args[0] })),
                _ => Err(CallError::NotPorted("test")),
            }
        }
    }
    let next_id = Arc::new(Mutex::new(5601i64));
    let mut env_pull = Env::at(&fixture(), Box::new(NullAuthorPull(next_id.clone())), NOW);
    // Enable pull_reader flag.
    let cfg_flags = Flags { pull_reader: true, ..Flags::default() };
    let env_pull = {
        let root = fixture();
        let content = (*env_pull.app.content.read()).clone();
        let cfg = (**env_pull.app.config.read()).clone();
        let sec = (**env_pull.app.secrets.read()).clone();
        let clock = env_pull.clock.clone();
        let app = Arc::new(shrincs_api::context::App::new(Box::new(common::Clock(clock.clone())), Box::new(NullAuthorPull(next_id.clone())), Box::new(shrincs_api::context::DiskLoader), cfg, sec, cfg_flags, content));
        let db = shrincs_api::db::open_db(None).unwrap();
        shrincs_api::tasks::import_repo(&app.ctx(Db::hold(&db)), "init", "system:import", None, true).unwrap();
        env_pull.app = app;
        env_pull.db = db;
        let _ = root;
        env_pull
    };
    let api_pull = Api { env: env_pull, next: common::api::GitHub(next_id) };
    let u_pull = api_pull.sign_in(5601);
    assert_eq!(api_pull.ask(&u_pull, "PUT", "/api/v1/me/profile", profile()).0, 200);
    // Seed UNVERIFIED_SUBMISSIONS_CAP (8) unverified fulfilled leases (from 3 days ago so they don't hit hourly/daily unsolicited claim caps)
    // so the next submission triggers backfill_pull.
    {
        let ctx_p = api_pull.env.app.ctx(Db::hold(&api_pull.env.db));
        let old_p = iso(NOW - 3 * 24 * 3_600_000);
        for i in 1..=8 {
            let lid = format!("LSE-unv-seed-{i}");
            ctx_p.db.run("INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, last_checkpoint_at, expires_at, hard_deadline, state, ended_at)
                VALUES (?, 'unsolicited-finding', ?, 5601, 'unsolicited-finding', '{\"model\":\"gemini-4-neon\"}', ?, ?, ?, ?, ?, 'fulfilled', ?)",
                params![lid, i, old_p, old_p, old_p, old_p, old_p, old_p]).unwrap();
            ctx_p.db.run("INSERT INTO submissions (lease, pr, pr_url, claim_hash, receipt_time, closing, at)
                VALUES (?, ?, ?, 'h', ?, 1, ?)",
                params![lid, 7100 + i, format!("https://github.com/o/r/pull/{}", 7100 + i), old_p, old_p]).unwrap();
        }
    }
    let (st, b) = api_pull.ask(&u_pull, "POST", "/api/v1/leases/claim", claim("unsolicited-finding"));
    assert_eq!(st, 200, "claim 9: {b}");
    let lid_check = b["lease"]["id"].as_str().unwrap().to_owned();
    // Next submission triggers backfill_pull; pullReader returns author_id: null -> must NOT backfill `prs` row!
    let (st, b) = api_pull.ask(&u_pull, "POST", &format!("/api/v1/leases/{lid_check}/submissions"), json!({ "pr": 7003, "claim": "c" }));
    assert_eq!(st, 403, "null author_id must not be backfilled to caller: {b}");
    assert_eq!(b["reason"], "unverified-submissions");
    assert_eq!(api_pull.count("SELECT COUNT(*) FROM prs WHERE pr = 7003"), 0);
}

#[tokio::test]
async fn low_hardening_contentsync_download_and_extract_byte_ceilings() {
    let sha = "a".repeat(40);
    let tgz = tarball(None, &sha);
    assert!(tgz.len() > 200);

    // 1. Download ceiling on GitHubContentFetcher rejects tarballs larger than max_tarball_bytes.
    let body = tgz.clone();
    let f = Fake::new(move |_| Answer::Http(200, vec![("content-type", "application/gzip".into())], body.clone())).await;
    let fetcher = GitHubContentFetcher::new(f.http(), f.at(), "o/r", None, Duration::from_secs(10)).with_max_tarball_bytes(100);
    let tmp = Temp::new();
    let err = fetcher.tarball_to_file(&sha, &tmp.join("out.tar.gz"), &Stop::default()).await.unwrap_err();
    assert!(err.message.contains("tarball exceeds size limit"), "got: {}", err.message);

    // 2. Extracted byte ceiling on ContentSync rejects tarballs whose uncompressed bytes exceed max_extracted_bytes.
    let sha_b = "b".repeat(40);
    let big_tgz = {
        let t = Temp::new();
        content_tree(&t.join("t"), None);
        fs::write(t.join("t/README.md"), "x".repeat(50_000)).unwrap();
        common::tar_of(&t.join("t"), &format!("shrincsnet-shrincs.review-{}", &sha_b[..7]))
    };
    let tgz_for_fake = big_tgz.clone();
    let sha_b_clone = sha_b.clone();
    let f2 = Fake::new(move |r| {
        if r.path.contains("/commits/main") {
            ok(json!({ "sha": sha_b_clone, "commit": { "committer": { "date": "2026-12-17T00:00:00Z" } } }))
        } else if r.path.contains("/tarball/") {
            Answer::Http(200, vec![("content-type", "application/gzip".into())], tgz_for_fake.clone())
        } else {
            ok(json!({ "status": "ahead" }))
        }
    }).await;
    let env = Env::at(&fixture(), Box::new(common::Nobody), NOW);
    let state_dir = Temp::new();
    let fetcher2 = Arc::new(GitHubContentFetcher::new(f2.http(), f2.at(), "o/r", None, Duration::from_secs(10)));
    let opts = ContentSyncOptions {
        state_dir: state_dir.0.clone(),
        fetcher: fetcher2,
        log: Arc::new(|_| {}),
        min_gap: Duration::ZERO,
        load: Arc::new(|p: &Path, _| loader::load_repo(p)),
        validate: None,
        sha: None,
        date: None,
    };
    // Compressed tarball is tiny (< 10 KB), but uncompressed tar stream is > 50 KB -> cap extracted at 8 KB!
    let sync = ContentSync::new_with_limits(env.app.clone(), env.db.clone(), opts, 1024 * 1024, 8 * 1024);
    let out = sync.sync(None).await;
    match out {
        SyncOutcome::Failed { error, .. } => assert!(error.contains("tarball extracted bytes exceed limit"), "got: {error}"),
        other => panic!("expected Failed due to extracted byte ceiling, got: {other:?}"),
    }
}
