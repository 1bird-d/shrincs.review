//! Regression tests for rust-api-dispatch cleanout fixes:
//! - #61850: unmerged PR close releases fulfilled lease (and backfill repairs wedged leases)
//! - #61380: badge-reserved review slots projected in catalog & accurately split in map/queue/review_debt
//! - #62223: queue_snapshot uses live_slot_counts; tasks?claimable=true honors non-strict reservations
//! - #61383: active_window excludes unwindowed tasks, protects direct ASK tasks in trim, caps campaign share, refills starved strata
//! - #61386: guardrail_held_task_ids excludes done misalignment tasks & batches fulfilled_since counts
//! - #62003: move_generated_task migrates lease_reservations & mirror_feedback.second_look_task; settle_sourcing_pay skips 0-question leases
//! - #62221: export_data writes segments/manifest atomically and self-heals truncated segments
//! - #59046: correcting closing receipt to non-closing finding reopens eligible multi-deliverable lease and rejects unsafe downgrades
//! - #50950: uncommitted retryable 4xx refusals release Idempotency-Key for clean retry
//! - #61180: contributor TASK ID reservations use disjoint [800_000..=900_000] band
mod common;
use common::{Env, NOW, Temp};
use rusqlite::params;
use serde_json::{Value, json};
use shrincs_api::{
    auth::{SessionOptions, create_session},
    checker::{
        ids::{CONTRIBUTOR_TASK_ID_FLOOR, GENERATED_TASK_ID_FLOOR},
        loader,
        policy::Policy,
    },
    context::Ctx,
    controls::set_control,
    db::Db,
    guardrail::{guardrail_held_task_ids, guardrail_held_tasks},
    http_boundary::RawRequest,
    internal::{CLOSED_PR_RESUBMIT, queue_snapshot, release_fulfilled_leases_for_closed_prs},
    issue_map::{CallerFilterInput, build_open_tasks_map},
    js::iso,
    leases::{Capability, claim_task, lease_row, link_submission, open_review_slots_for, reserve_ids},
    ops::handle_event,
    people::person_row,
    replenish::settle_sourcing_pay,
    snapshot::export_data,
    task_catalog::{TaskCatalogQuery, one_task_public, read_task_catalog_page},
    tasks::{bump_counter, import_repo, next_id, repair_task_counters},
    util::{Category, Error, HOUR, MIN, Object, parse_id_number, sha256_bytes},
    window::{Windowable, place_new_task, refill_window, task_window, window_on_offer, window_status},
};
use std::{fs, path::Path, sync::{Arc, atomic::Ordering}};

const PROFILE: &str = r#"{"tracks":["general","cryptography","engineering"],"tools":["python"]}"#;

fn obj(v: Value) -> Object {
    v.as_object().unwrap().clone()
}

fn seed_person(ctx: &Ctx, id: i64, login: &str) {
    let at = iso(ctx.now());
    ctx.db
        .run(
            "INSERT INTO people (id, login, created_at, tier, tier_inputs, capability, updated_at)
             VALUES (?, ?, '2020-01-01T00:00:00.000Z', 'T2', '{}', ?, ?)",
            params![id, login, PROFILE, at],
        )
        .unwrap();
}

fn test_agent() -> Value {
    json!({ "tool": "test-agent", "model": "acme/model-1", "autonomy": "supervised", "operator_reviewed": true, "protocol_version": "0.3.10" })
}

fn claim_id(ctx: &Ctx, who: i64, task: &str, n: u8) -> Result<String, String> {
    claim_task(ctx, who, &obj(json!({ "task": task, "agent": test_agent() })), &format!("claim-{who}-{n}"))
        .map(|p| p["lease"]["id"].as_str().unwrap().to_owned())
        .map_err(|e| format!("{e:?}"))
}

// ---- #61850 --------------------------------------------------------------------------------------

#[test]
fn a_single_answer_task_is_offered_again_when_its_answer_pull_request_closes_unmerged() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let (first, second) = (7_800_001, 7_800_002);
    seed_person(&ctx, first, "first");
    seed_person(&ctx, second, "second");

    let lease = claim_id(&ctx, first, "TASK-000002", 0).unwrap();
    handle_event(
        &ctx,
        &obj(json!({ "type": "pr.opened", "pr": 701, "author": first, "author_login": "first", "lease": lease, "checks": "passing" })),
        "open",
    )
    .unwrap();
    let row = lease_row(&ctx, &lease).unwrap().unwrap();
    let out = link_submission(&ctx, &format!("u{first}"), &row, &obj(json!({ "pr": 701 })), "link").unwrap();
    assert_eq!(out["state"], "fulfilled");

    let held = claim_id(&ctx, second, "TASK-000002", 1).unwrap_err();
    assert!(held.contains("answer-in-review") || held.contains("SlotTaken") || held.contains("TaskNotOpen"), "{held}");

    // The merge train closes what it drops and asks for a new pull request under the same lease. That has to work.
    handle_event(&ctx, &obj(json!({ "type": "pr.closed", "pr": 701, "author": first })), "close").unwrap();
    let sweep = |n: &str| release_fulfilled_leases_for_closed_prs(&ctx, n, "system:pr-reconcile", ctx.now()).unwrap();
    env.clock.fetch_add(CLOSED_PR_RESUBMIT - 1_000, Ordering::SeqCst);
    assert!(sweep("early").is_empty());
    let row = lease_row(&ctx, &lease).unwrap().unwrap();
    handle_event(&ctx, &obj(json!({ "type": "pr.opened", "pr": 702, "author": first, "author_login": "first", "lease": lease, "checks": "passing" })), "open-2").unwrap();
    assert_eq!(link_submission(&ctx, &format!("u{first}"), &row, &obj(json!({ "pr": 702 })), "link-2").unwrap()["state"], "fulfilled");
    env.clock.fetch_add(2 * CLOSED_PR_RESUBMIT, Ordering::SeqCst);
    assert!(sweep("open again").is_empty());

    // A day after the last one closed too, the task goes to others.
    handle_event(&ctx, &obj(json!({ "type": "pr.closed", "pr": 702, "author": first })), "close-2").unwrap();
    assert!(sweep("just closed").is_empty());
    env.clock.fetch_add(CLOSED_PR_RESUBMIT, Ordering::SeqCst);
    assert_eq!(sweep("late").iter().map(|r| (r.lease.as_str(), r.pr)).collect::<Vec<_>>(), [(lease.as_str(), 702)]);
    assert_eq!(lease_row(&ctx, &lease).unwrap().unwrap().state, "released");
    assert_eq!(
        ctx.db.count("SELECT COUNT(*) FROM audit WHERE op = 'lease.release' AND object = ? AND reason = 'no-progress'", [&lease]).unwrap(),
        1
    );

    // Cooldown still blocks the first holder from looping claim -> open -> close on the same task.
    let self_retry = claim_id(&ctx, first, "TASK-000002", 2).unwrap_err();
    assert!(self_retry.contains("same-task-pick-cooldown"), "{self_retry}");

    // Another contributor can now claim the reopened task.
    let again = claim_id(&ctx, second, "TASK-000002", 3);
    assert!(again.is_ok(), "task not offered again after unmerged close: {again:?}");
}

#[test]
fn multi_closing_pr_keeps_lease_fulfilled_and_backfill_repairs_wedged_leases() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let (first, second) = (7_800_011, 7_800_012);
    seed_person(&ctx, first, "multi-first");
    seed_person(&ctx, second, "multi-second");

    let lease = claim_id(&ctx, first, "TASK-000002", 0).unwrap();
    for pr in [801_i64, 802_i64] {
        handle_event(
            &ctx,
            &obj(json!({ "type": "pr.opened", "pr": pr, "author": first, "author_login": "multi-first", "lease": lease, "checks": "passing" })),
            &format!("open-{pr}"),
        )
        .unwrap();
        let row = lease_row(&ctx, &lease).unwrap().unwrap();
        link_submission(&ctx, &format!("u{first}"), &row, &obj(json!({ "pr": pr, "closing": true })), &format!("link-{pr}")).unwrap();
    }

    // Closing PR 801 while PR 802 stays open must NOT release the fulfilled lease.
    handle_event(&ctx, &obj(json!({ "type": "pr.closed", "pr": 801, "author": first })), "close-801").unwrap();
    assert_eq!(lease_row(&ctx, &lease).unwrap().unwrap().state, "fulfilled");

    // Simulate historically wedged lease and repair idempotently via backfill.
    ctx.db.run("UPDATE prs SET state = 'closed' WHERE pr = 802", []).unwrap();
    env.clock.fetch_add(CLOSED_PR_RESUBMIT, Ordering::SeqCst);
    let repaired = release_fulfilled_leases_for_closed_prs(&ctx, "backfill-1", "system:pr-reconcile", ctx.now()).unwrap();
    assert_eq!(repaired.len(), 1);
    assert_eq!(repaired[0].lease, lease);
    assert_eq!(lease_row(&ctx, &lease).unwrap().unwrap().state, "released");
    assert!(release_fulfilled_leases_for_closed_prs(&ctx, "backfill-2", "system:pr-reconcile", ctx.now()).unwrap().is_empty());
    assert!(claim_id(&ctx, second, "TASK-000002", 1).is_ok());
}

// ---- #61380 & #62223 -----------------------------------------------------------------------------

#[test]
fn badge_reserved_slots_projected_and_excluded_from_non_badge_review_debt_and_counts() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let now = iso(NOW);
    let future = iso(NOW + HOUR);
    ctx.db.run("DELETE FROM tasks WHERE id != 'unsolicited-finding'", []).unwrap();
    for (id, login) in [(9_613_001, "non-badge"), (9_613_002, "h1"), (9_613_003, "h2"), (9_613_004, "h3")] {
        seed_person(&ctx, id, login);
    }

    for (id, avail) in [("TASK-961301", &now), ("TASK-961302", &now), ("TASK-961303", &now), ("TASK-961304", &future)] {
        ctx.db
            .run(
                "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, subject_authors, subject_severity, available_at, imported_at, backlog)
                 VALUES (?, 'finding-review', ?, ?, 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 4, 1, 60, 'by-outcome', 'A review', 'open', 1, ?, '[]', 'high', ?, ?, 0)",
                params![id, format!("Review {id}"), format!("Review {id}"), format!("FND-{id}"), avail, &now],
            )
            .unwrap();
    }
    set_control(&ctx, "pause:task:TASK-961303", &json!(true), "pause for test", "u1").unwrap();

    for (idx, holder) in [(2_i64, 9_613_002_i64), (3, 9_613_003)] {
        ctx.db
            .run(
                "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, ended_at, last_checkpoint_at)
                 VALUES (?, 'TASK-961301', ?, ?, 'finding-review', '{}', ?, ?, ?, ?, 'fulfilled', ?, ?)",
                params![format!("LSE-961301-{idx}"), idx, holder, &now, &now, &future, &future, &now, &now],
            )
            .unwrap();
    }
    for (idx, holder) in [(2_i64, 9_613_002_i64), (3, 9_613_003), (4, 9_613_004)] {
        ctx.db
            .run(
                "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, ended_at, last_checkpoint_at)
                 VALUES (?, 'TASK-961302', ?, ?, 'finding-review', '{}', ?, ?, ?, ?, 'fulfilled', ?, ?)",
                params![format!("LSE-961302-{idx}"), idx, holder, &now, &now, &future, &future, &now, &now],
            )
            .unwrap();
    }

    let detail = one_task_public(&ctx, "TASK-961301").unwrap().unwrap();
    assert_eq!(detail["badge_slots"], json!(1));
    let (_, compact) = read_task_catalog_page(&ctx, &TaskCatalogQuery { kind: Some("finding-review".into()), compact: true, ..Default::default() }).unwrap();
    assert!(compact.iter().any(|t| t["id"] == "TASK-961301" && t["badge_slots"] == json!(1)));

    let map = build_open_tasks_map(&ctx, &CallerFilterInput::default(), Some("boundary")).unwrap();
    assert_eq!(
        map["review_counts"]["kinds"]["finding-review"],
        json!({ "open_tasks": 2, "unfilled_slots": 3, "unfilled_general_slots": 1, "unfilled_badge_slots": 2 })
    );

    let q = queue_snapshot(&ctx).unwrap();
    let fr = q["kinds"].as_array().unwrap().iter().find(|k| k["kind"] == "finding-review").unwrap();
    assert_eq!((fr["open_tasks"].as_i64(), fr["open_slots"].as_f64(), fr["open_general_slots"].as_f64(), fr["open_badge_slots"].as_f64()), (Some(2), Some(3.0), Some(1.0), Some(2.0)));

    let p = person_row(&ctx, 9_613_001).unwrap().unwrap();
    let cap = Capability { tracks: vec!["general".into()], tools: vec![] };
    assert_eq!(open_review_slots_for(&ctx, &p, &cap, false).unwrap(), 1);

    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, ended_at, last_checkpoint_at)
             VALUES ('LSE-961301-4', 'TASK-961301', 4, 9613004, 'finding-review', '{}', ?, ?, ?, ?, 'fulfilled', ?, ?)",
            params![&now, &now, &future, &future, &now, &now],
        )
        .unwrap();
    assert_eq!(open_review_slots_for(&ctx, &p, &cap, false).unwrap(), 0);
}

#[test]
fn queue_snapshot_ignores_expired_unswept_leases_and_claimable_hides_reserved_non_strict_tasks() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let now = iso(NOW);
    let past = iso(NOW - 5 * MIN);
    let future = iso(NOW + 5 * MIN);
    ctx.db.run("DELETE FROM tasks WHERE id != 'unsolicited-finding'", []).unwrap();
    seed_person(&ctx, 9_622_001, "expired-holder");
    seed_person(&ctx, 9_622_002, "reserving-holder");

    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, available_at, imported_at, backlog)
             VALUES ('TASK-962201', 'lead-research', 'Expired lease task', 'scope', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 1, 0, 50, 'by-outcome', 'deliv', 'open', 0, ?, ?, 0)",
            params![&now, &now],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, last_checkpoint_at)
             VALUES ('LSE-962201', 'TASK-962201', 1, 9622001, 'lead-research', '{}', ?, ?, ?, ?, 'active', ?)",
            params![&past, &past, &past, &future, &past],
        )
        .unwrap();

    let q = queue_snapshot(&ctx).unwrap();
    assert_eq!(q["active_leases"], json!(0), "{q}");
    let lr = q["kinds"].as_array().unwrap().iter().find(|k| k["kind"] == "lead-research").unwrap();
    assert_eq!((lr["open_tasks"].as_i64(), lr["open_slots"].as_f64()), (Some(1), Some(1.0)));

    for id in ["TASK-962202", "TASK-962203"] {
        ctx.db
            .run(
                "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, available_at, imported_at, backlog)
                 VALUES (?, 'area-review', ?, 'scope', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 2, 0, 50, 'by-outcome', 'deliv', 'open', 0, ?, ?, 0)",
                params![id, format!("Area review {id}"), &now, &now],
            )
            .unwrap();
    }
    ctx.db
        .run("INSERT INTO lease_reservations (id, task, holder, state, created_at, expires_at) VALUES ('RES-962202', 'TASK-962202', 9622002, 'pending', ?, ?)", params![&now, &future])
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, last_checkpoint_at)
             VALUES ('LSE-962203', 'TASK-962203', 1, 9622002, 'area-review', '{}', ?, ?, ?, ?, 'active', ?)",
            params![&now, &now, &future, &future, &now],
        )
        .unwrap();

    assert_eq!(one_task_public(&ctx, "TASK-962202").unwrap().unwrap()["withheld"], json!("in-progress"));
    let (_, claimable) = read_task_catalog_page(&ctx, &TaskCatalogQuery { kind: Some("area-review".into()), claimable: true, ..Default::default() }).unwrap();
    let ids: Vec<&str> = claimable.iter().map(|t| t["id"].as_str().unwrap()).collect();
    assert!(!ids.contains(&"TASK-962202"), "{ids:?}");
    assert!(ids.contains(&"TASK-962203"), "{ids:?}");
}

// ---- #61383 --------------------------------------------------------------------------------------

fn with_window_policy(env: &Env, size: i64, refill_below: i64) -> Ctx {
    let ctx = env.app.ctx(Db::hold(&env.db));
    let mut pol = ctx.policy.0.clone();
    pol["dispatch"]["active_window"] = json!({
        "enabled": true,
        "size": size,
        "refill_below": refill_below,
        "kinds": ["lead-research"],
        "check_interval_seconds": 0,
        "stratum_weights": { "core-protocol": 50, "core-consensus": 25, "core-node": 15, "auxiliary-apps": 10 }
    });
    let mut repo = loader::load_repo(Path::new(&env.root())).unwrap();
    repo.campaigns = vec![
        json!({ "path": "campaigns/bypass-camp/campaign.yaml", "data": { "id": "bypass-camp", "dispatch": { "bypass_active_window": true, "max_window_share_pct": 25, "replenish_auto_source": false } } }),
        json!({ "path": "campaigns/capped-camp/campaign.yaml", "data": { "id": "capped-camp", "dispatch": { "bypass_active_window": false, "max_window_share_pct": 25, "replenish_auto_source": false } } }),
    ];
    ctx.replace_content(|c| {
        c.repo = Some(Arc::new(repo));
        c.policy = Arc::new(Policy(pol));
    })
}

fn insert_lr(ctx: &Ctx, id: &str, target: &str, backlog: i64, campaign: Option<&str>, synthetic: i64, subject: Option<&str>, priority: f64) {
    let now = iso(NOW);
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, available_at, imported_at, backlog, campaign)
             VALUES (?, 'lead-research', ?, 'scope', 1, ?, 'R0', '[]', 'general', 'T1', '[]', 1, 0, ?, 'by-outcome', 'deliverable', 'open', ?, ?, ?, ?, ?, ?)",
            params![id, format!("Unique question title {id}"), json!([target]).to_string(), priority, synthetic, subject, &now, &now, backlog, campaign],
        )
        .unwrap();
}

#[test]
fn active_window_excludes_unwindowed_protects_direct_asks_caps_campaigns_and_refills_starved_strata() {
    let env = Env::new();
    let ctx = with_window_policy(&env, 4, 2);
    ctx.db.run("DELETE FROM tasks WHERE id != 'unsolicited-finding'", []).unwrap();

    for i in 0..10 {
        insert_lr(&ctx, &format!("TASK-7001{i:02}"), "SPC-consensus", 0, Some("bypass-camp"), 0, None, 60.0);
    }
    let now = iso(NOW);
    for i in 1..=2 {
        let ask_id = format!("ASK-70000{i}");
        ctx.db.run("INSERT INTO implementer_entries (id, kind, subject, author, version, body, at) VALUES (?, 'question', 'general', 1, 1, 'Direct body', ?)", params![&ask_id, &now]).unwrap();
        insert_lr(&ctx, &format!("TASK-97000{i}"), "SPC-core", 0, None, 1, Some(&format!("{ask_id}#question")), 92.0);
    }
    for i in 1..=3 {
        insert_lr(&ctx, &format!("TASK-7002{i:02}"), "SPC-bip-core", 1, None, 0, None, 40.0);
    }

    let pol = task_window(&ctx);
    assert_eq!(window_on_offer(&ctx, &pol).unwrap(), 0);
    let status = window_status(&ctx).unwrap().unwrap();
    assert_eq!((status["on_offer"].as_i64(), status["active"].as_i64()), (Some(0), Some(0)));

    let res = refill_window(&ctx, "req-refill-1", true).unwrap();
    assert_eq!(res.promoted.len(), 3);

    for i in 10..20 {
        insert_lr(&ctx, &format!("TASK-7003{i:02}"), "SPC-bip-core", 0, None, 0, None, 30.0);
    }
    let trimmed = refill_window(&ctx, "req-trim-1", true).unwrap();
    assert!(trimmed.demoted > 0);
    assert_eq!(ctx.db.count("SELECT COUNT(*) FROM tasks WHERE id IN ('TASK-970001','TASK-970002') AND backlog = 1", []).unwrap(), 0);
    assert_eq!(ctx.db.count("SELECT COUNT(*) FROM tasks WHERE campaign = 'bypass-camp' AND backlog = 1", []).unwrap(), 0);

    // Campaign max_window_share_pct (25% of 8 = 2) + per-stratum starvation floor refill.
    let env2 = Env::new();
    let ctx2 = with_window_policy(&env2, 8, 4);
    ctx2.db.run("DELETE FROM tasks WHERE id != 'unsolicited-finding'", []).unwrap();
    for i in 1..=2 {
        assert!(!place_new_task(&ctx2, &Windowable { kind: "lead-research", synthetic: false, subject: None, slots: 1.0, unwindowed: false, campaign: Some("capped-camp") }).unwrap());
        insert_lr(&ctx2, &format!("TASK-71000{i}"), "COD-net-node-consensus", 0, Some("capped-camp"), 0, None, 40.0);
    }
    assert!(place_new_task(&ctx2, &Windowable { kind: "lead-research", synthetic: false, subject: None, slots: 1.0, unwindowed: false, campaign: Some("capped-camp") }).unwrap());
    for i in 1..=4 {
        insert_lr(&ctx2, &format!("TASK-71010{i}"), "PIN-R1-famC-quip", 0, None, 0, None, 40.0);
    }
    for i in 1..=2 {
        insert_lr(&ctx2, &format!("TASK-71020{i}"), "SPC-core-protocol", 1, None, 0, None, 40.0);
    }
    let res2 = refill_window(&ctx2, "req-stratum-floor", true).unwrap();
    assert_eq!(res2.promoted.len(), 2, "{res2:?}");
}

// ---- #61386 --------------------------------------------------------------------------------------

#[test]
fn guardrail_held_task_ids_skips_done_misalignment_tasks_and_batches_fulfilled_counts() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let (t0, t1, t2, future) = (iso(NOW - 2 * HOUR), iso(NOW - HOUR), iso(NOW - 10 * MIN), iso(NOW + HOUR));
    ctx.db.run("DELETE FROM tasks WHERE id != 'unsolicited-finding'", []).unwrap();

    for (id, base_state, subject, avail) in [
        ("TASK-961386", "open", "MIS-000001#misalignment", &t1),
        ("TASK-961387", "done", "MIS-000002#misalignment", &t0),
        ("TASK-961388", "open", "MIS-000003#misalignment", &t1),
    ] {
        ctx.db
            .run(
                "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, available_at, imported_at, backlog)
                 VALUES (?, 'lead-research', ?, 'scope', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 5, 0, 80, 'by-outcome', 'deliv', ?, 1, ?, ?, ?, 0)",
                params![id, format!("Misalignment {id}"), base_state, subject, avail, avail],
            )
            .unwrap();
    }
    for (lid, issued) in [("LSE-961386-pre", &t0), ("LSE-961386-at", &t1), ("LSE-961386-post", &t2)] {
        ctx.db
            .run(
                "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, ended_at, last_checkpoint_at)
                 VALUES (?, 'TASK-961386', 1, 1001, 'lead-research', '{}', ?, ?, ?, ?, 'fulfilled', ?, ?)",
                params![lid, issued, issued, &future, &future, issued, issued],
            )
            .unwrap();
    }

    let ids = guardrail_held_task_ids(&ctx).unwrap();
    assert!(ids.contains("TASK-961386") && ids.contains("TASK-961388") && !ids.contains("TASK-961387"), "{ids:?}");

    let held = guardrail_held_tasks(&ctx).unwrap();
    assert_eq!(held.len(), 2);
    assert_eq!(held.iter().find(|h| h["task"] == "TASK-961386").unwrap()["fulfilled_since"], json!(2));
    assert_eq!(held.iter().find(|h| h["task"] == "TASK-961388").unwrap()["fulfilled_since"], json!(0));
}

// ---- #62003 --------------------------------------------------------------------------------------

#[test]
fn move_generated_task_migrates_reservations_and_mirror_feedback_and_sourcing_pay_skips_zero() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let (now, future) = (iso(NOW), iso(NOW + HOUR));

    ctx.db.run("DELETE FROM tasks WHERE id = 'TASK-000002'", []).unwrap();
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, subject_round, available_at, imported_at, backlog)
             VALUES ('TASK-000002', 'lead-research', 'Synthetic colliding task', 'scope', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 1, 0, 80, 'by-outcome', 'deliv', 'open', 1, 'FND-999999#second-look', 1, ?, ?, 0)",
            params![&now, &now],
        )
        .unwrap();
    ctx.db.run("INSERT INTO lease_reservations (id, task, holder, state, created_at, expires_at) VALUES ('RES-62003', 'TASK-000002', 555001, 'pending', ?, ?)", params![&now, &future]).unwrap();
    ctx.db
        .run(
            "INSERT INTO mirror_feedback (id, finding_id, mirror_key, mirror_repo, github_number, github_event_id, actor_github_id, actor_login, actor_tier, body, second_look_task, created_at)
             VALUES ('MFB-62003', 'FND-999999', 'test-mirror', 'owner/repo', 1, 'evt-62003', 1, 'upstream', 'maintainer', 'check', 'TASK-000002', ?)",
            params![&now],
        )
        .unwrap();

    let repo = env.app.content.read().repo.clone();
    import_repo(&ctx, "req-collision-62003", "system:import", repo, false).unwrap();

    let moved_id: String = ctx.db.get("SELECT id FROM tasks WHERE synthetic = 1 AND subject = 'FND-999999#second-look'", []).unwrap().unwrap();
    assert_ne!(moved_id, "TASK-000002");
    assert_eq!(ctx.db.get::<String>("SELECT task FROM lease_reservations WHERE id = 'RES-62003'", []).unwrap().unwrap(), moved_id);
    assert_eq!(ctx.db.get::<String>("SELECT second_look_task FROM mirror_feedback WHERE id = 'MFB-62003'", []).unwrap().unwrap(), moved_id);

    // Sourcing pay skips 0-question ended leases and pays productive ones.
    seed_person(&ctx, 6_200_301, "sourcer-1");
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, subject_round, available_at, imported_at, backlog)
             VALUES ('TASK-962003', 'lead-research', 'Sourcing', 'scope', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 1, 0, 96, 'question-batch', 'questions', 'open', 1, 'SPC-test#sourcing', 1, ?, ?, 0)",
            params![&now, &now],
        )
        .unwrap();
    for lid in ["LSE-62003-zero", "LSE-62003-one"] {
        ctx.db
            .run(
                "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, release_reason, ended_at, last_checkpoint_at)
                 VALUES (?, 'TASK-962003', 1, 6200301, 'lead-research', '{}', ?, ?, ?, ?, 'released', 'other', ?, ?)",
                params![lid, &now, &now, &future, &future, &now, &now],
            )
            .unwrap();
    }
    ctx.db.run("INSERT INTO implementer_entries (id, kind, subject, author, version, body, at) VALUES ('ASK-62003-1', 'question', 'sourcing:LSE-62003-one', 6200301, 1, 'Title\n\nBody?', ?)", [&now]).unwrap();
    assert_eq!(settle_sourcing_pay(&ctx, "req-pay-1").unwrap(), 1);
    assert!(ctx.db.exists("SELECT 1 FROM ledger WHERE event = 'question-batch' AND subject = 'LSE-62003-one'", []).unwrap());
    assert!(!ctx.db.exists("SELECT 1 FROM ledger WHERE event = 'question-batch' AND subject = 'LSE-62003-zero'", []).unwrap());
    assert_eq!(settle_sourcing_pay(&ctx, "req-pay-2").unwrap(), 0);
}

// ---- #62221 --------------------------------------------------------------------------------------

#[test]
fn export_data_writes_atomically_and_self_heals_truncated_segment() {
    let env = Env::new();
    let tmp = Temp::new();
    let out_dir = tmp.join("export");
    let ctx = env.app.ctx(Db::hold(&env.db));

    let first = export_data(&ctx, &out_dir, 1000).unwrap();
    let seg = &first["files"].as_array().unwrap()[0];
    let seg_path = out_dir.join(seg["path"].as_str().unwrap());
    let expected_sha = seg["sha256"].as_str().unwrap();
    let expected_bytes = seg["bytes"].as_u64().unwrap() as usize;

    fs::write(&seg_path, b"{\"truncated\":").unwrap();
    export_data(&ctx, &out_dir, 1000).unwrap();
    let healed = fs::read(&seg_path).unwrap();
    assert_eq!(healed.len(), expected_bytes);
    assert_eq!(sha256_bytes(&healed), expected_sha);
    for entry in fs::read_dir(&out_dir).unwrap().chain(fs::read_dir(out_dir.join("api")).unwrap()) {
        assert!(!entry.unwrap().file_name().to_string_lossy().contains(".tmp."));
    }
}

// ---- #59046 --------------------------------------------------------------------------------------

#[test]
fn correcting_closing_receipt_reopens_multi_deliverable_lease_and_refuses_unsafe_downgrades() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let (now, past, future) = (iso(NOW), iso(NOW - HOUR), iso(NOW + HOUR));
    let holder = 9_590_461_i64;
    seed_person(&ctx, holder, "becca-test");
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, available_at, imported_at, backlog)
             VALUES ('TASK-590461', 'lead-research', 'Research task 59046', 'scope', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 1, 0, 50, 'by-outcome', 'Finding or GRV', 'open', 0, ?, ?, 0)",
            params![&now, &now],
        )
        .unwrap();

    let lease_id = claim_id(&ctx, holder, "TASK-590461", 0).unwrap();
    let fnd_id = reserve_ids(&ctx, holder, &obj(json!({ "prefix": "FND", "lease": lease_id })), "req-fnd").unwrap()["ids"][0].as_str().unwrap().to_owned();
    handle_event(&ctx, &obj(json!({ "type": "pr.opened", "pr": 59034, "author": holder, "author_login": "becca-test", "lease": lease_id, "checks": "passing" })), "req-open").unwrap();

    let row = lease_row(&ctx, &lease_id).unwrap().unwrap();
    assert_eq!(link_submission(&ctx, &format!("u{holder}"), &row, &obj(json!({ "pr": 59034 })), "req-sub-1").unwrap()["state"], json!("fulfilled"));

    let row2 = lease_row(&ctx, &lease_id).unwrap().unwrap();
    let corrected = link_submission(&ctx, &format!("u{holder}"), &row2, &obj(json!({ "pr": 59034, "finding_id": fnd_id })), "req-sub-2").unwrap();
    assert_eq!((corrected["closing"].as_bool(), corrected["state"].as_str(), corrected["release_required"].as_bool()), (Some(false), Some("active"), Some(true)));
    assert!(ctx.db.exists("SELECT 1 FROM audit WHERE op = 'lease.reopen' AND object = ? AND reason = 'submission-corrected-non-closing'", [&lease_id]).unwrap());
    assert!(reserve_ids(&ctx, holder, &obj(json!({ "prefix": "GRV", "lease": lease_id })), "req-grv").unwrap()["ids"][0].as_str().unwrap().starts_with("GRV-"));

    // Unsafe downgrades (review lease and expired-past-hard-deadline lease) are rejected.
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, available_at, imported_at, backlog)
             VALUES ('TASK-590462', 'finding-review', 'Review', 'scope', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 2, 0, 60, 'by-outcome', 'review', 'open', 1, 'FND-590462', ?, ?, 0)",
            params![&now, &now],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, ended_at, last_checkpoint_at)
             VALUES ('LSE-590462', 'TASK-590462', 1, ?, 'finding-review', '{}', ?, ?, ?, ?, 'fulfilled', ?, ?)",
            params![holder, &now, &now, &future, &future, &now, &now],
        )
        .unwrap();
    ctx.db.run("INSERT INTO prs (pr, author, state, lease, updated_at) VALUES (590462, ?, 'open', 'LSE-590462', ?)", params![holder, &now]).unwrap();
    ctx.db.run("INSERT INTO submissions (lease, pr, pr_url, claim_hash, receipt_time, closing, at) VALUES ('LSE-590462', 590462, 'https://example.com/590462', 'h', ?, 1, ?)", params![&now, &now]).unwrap();
    let row_rev = lease_row(&ctx, "LSE-590462").unwrap().unwrap();
    assert!(matches!(link_submission(&ctx, &format!("u{holder}"), &row_rev, &obj(json!({ "pr": 590462, "closing": false })), "req-bad-rev"), Err(Error::Api(e)) if e.category == Category::InvalidInput && e.reason.as_deref() == Some("lease-cannot-reopen")));

    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, ended_at, last_checkpoint_at)
             VALUES ('LSE-590463', 'TASK-590461', 1, ?, 'lead-research', '{}', ?, ?, ?, ?, 'fulfilled', ?, ?)",
            params![holder, &past, &past, &past, &past, &past, &past],
        )
        .unwrap();
    ctx.db.run("INSERT INTO prs (pr, author, state, lease, updated_at) VALUES (590463, ?, 'open', 'LSE-590463', ?)", params![holder, &now]).unwrap();
    ctx.db.run("INSERT INTO submissions (lease, pr, pr_url, claim_hash, receipt_time, closing, at) VALUES ('LSE-590463', 590463, 'https://example.com/590463', 'h', ?, 1, ?)", params![&now, &now]).unwrap();
    let row_exp = lease_row(&ctx, "LSE-590463").unwrap().unwrap();
    assert!(matches!(link_submission(&ctx, &format!("u{holder}"), &row_exp, &obj(json!({ "pr": 590463, "closing": false })), "req-bad-exp"), Err(Error::Api(e)) if e.reason.as_deref() == Some("lease-cannot-reopen")));
}

// ---- #50950 --------------------------------------------------------------------------------------

#[test]
fn retryable_403_unverified_submissions_releases_idempotency_key_for_clean_retry() {
    let env = Env::new();
    let (now, future) = (iso(NOW), iso(NOW + HOUR));
    let holder = 9_509_501_i64;
    let token = {
        let ctx = env.app.ctx(Db::hold(&env.db));
        seed_person(&ctx, holder, "retry-tester");
        let sess = create_session(&ctx, holder, "agent", "cli", SessionOptions::default()).unwrap();
        for idx in 1..=3 {
            let (tid, lid) = (format!("TASK-50950{idx}"), format!("LSE-50950{idx}"));
            ctx.db
                .run(
                    "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, available_at, imported_at, backlog)
                     VALUES (?, 'lead-research', ?, 'scope', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 1, 0, 50, 'by-outcome', 'deliv', 'open', 0, ?, ?, 0)",
                    params![&tid, format!("Task {tid}"), &now, &now],
                )
                .unwrap();
            ctx.db
                .run(
                    "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, last_checkpoint_at)
                     VALUES (?, ?, 1, ?, 'lead-research', '{}', ?, ?, ?, ?, 'active', ?)",
                    params![&lid, &tid, holder, &now, &now, &future, &future, &now],
                )
                .unwrap();
        }
        // Saturate UNVERIFIED_LINKS_PER_HOLDER (16) with unverified PR links (no rows in `prs`).
        for pr in 50951_i64..50967_i64 {
            ctx.db.run("INSERT INTO submissions (lease, pr, pr_url, claim_hash, receipt_time, closing, at) VALUES ('LSE-509501', ?, ?, 'h', ?, 0, ?)", params![pr, format!("https://example.com/{pr}"), &now, &now]).unwrap();
        }
        sess.access_token
    };

    let send = |key: &str, body: &Value| {
        let raw = RawRequest {
            method: "POST".into(),
            path: "/api/v1/leases/LSE-509503/submissions".into(),
            query: String::new(),
            headers: vec![
                ("authorization".into(), format!("Bearer {token}")),
                ("content-type".into(), "application/json".into()),
                ("idempotency-key".into(), key.into()),
            ],
            body: serde_json::to_vec(body).unwrap(),
        };
        let matched = env.app.route("POST", &raw.path);
        let reply = env.app.run(matched, raw, Db::hold(&env.db));
        (reply.status, serde_json::from_slice::<Value>(&reply.body).unwrap(), reply.headers)
    };

    let body = json!({ "pr": 50999 });
    let idem_key = "idem-key-50950-retry";
    let (status1, body1, headers1) = send(idem_key, &body);
    assert_eq!(status1, 403, "{body1}");
    assert_eq!(body1["reason"], json!("unverified-submissions"));
    assert!(headers1.iter().any(|(k, v)| k == "retry-after" && v == "180"));
    assert_eq!(env.app.ctx(Db::hold(&env.db)).db.count("SELECT COUNT(*) FROM idempotency WHERE key = ?", [idem_key]).unwrap(), 0);

    env.app.ctx(Db::hold(&env.db)).db.run("INSERT INTO prs (pr, author, state, lease, updated_at) VALUES (50999, ?, 'open', 'LSE-509503', ?)", params![holder, &now]).unwrap();
    let (status2, body2, headers2) = send(idem_key, &body);
    assert_eq!(status2, 200, "{body2}");
    assert_eq!(body2["state"], json!("fulfilled"));
    assert!(!headers2.iter().any(|(k, _)| k == "idempotent-replayed"));
}

// ---- #61180 --------------------------------------------------------------------------------------

#[test]
fn contributor_task_id_reservations_stay_in_disjoint_band_and_survive_repair() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    seed_person(&ctx, 9_611_801, "proposer");

    bump_counter(&ctx, "TASK", 46_113).unwrap();
    let first = reserve_ids(&ctx, 9_611_801, &obj(json!({ "prefix": "TASK", "count": 2 })), "req-res-1").unwrap();
    let ids: Vec<i64> = first["ids"].as_array().unwrap().iter().map(|v| parse_id_number(v.as_str().unwrap()).unwrap()).collect();
    assert_eq!(ids, vec![CONTRIBUTOR_TASK_ID_FLOOR, CONTRIBUTOR_TASK_ID_FLOOR + 1]);
    assert!(ids.iter().all(|&n| (CONTRIBUTOR_TASK_ID_FLOOR..=GENERATED_TASK_ID_FLOOR).contains(&n)));

    bump_counter(&ctx, "TASK", 46_114).unwrap();
    assert_eq!(parse_id_number(&next_id(&ctx, "TASK").unwrap()).unwrap(), CONTRIBUTOR_TASK_ID_FLOOR + 2);

    ctx.db.run("UPDATE counters SET next = ? WHERE prefix = 'TASK'", [GENERATED_TASK_ID_FLOOR + 50]).unwrap();
    repair_task_counters(&ctx).unwrap();
    assert_eq!(parse_id_number(&next_id(&ctx, "TASK").unwrap()).unwrap(), CONTRIBUTOR_TASK_ID_FLOOR + 2);
}
