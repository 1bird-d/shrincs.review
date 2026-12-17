#!/usr/bin/env python3
"""Platform-locked cross-test vector harness (`crosstest/harness/run_tvs.py`, policy/paths.yaml:47).

Stdlib only (Python 3.12+). Supports two modes:
  1. `--dry-run <TVS-dir-or-jsonl> [...]`:
     Validates `shrincs-vector/1` JSONL rows (required fields, hex formatting for keys, `id`/`op`/`input`/`expected`
     for vector rows, unique IDs) and verifies that the vector row count matches `count:` in the sibling `TVS-*.md`
     metadata record when present.
  2. Offline execution (default, without `--dry-run`):
     Validates schema first, then executes each vector offline against read-only mounted pinned binaries/adapters in
     `--bin-dir` (or `SHRINCS_PIN_BIN_DIR`, default `/opt/shrincs/pins/bin`), reporting structured pass/fail/skip
     counts to stdout as JSON.

Outputs a single structured JSON summary (`passed`, `failed`, `skipped`, `total`, ...) and exits 0 iff `failed == 0`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

VECTOR_FORMAT = "shrincs-vector/1"
HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})*$")
OP_RE = re.compile(r"^[a-z][a-z0-9_+-]{0,48}$")
FRONTMATTER_COUNT_RE = re.compile(r"^count:\s*(\d+)\s*$", re.MULTILINE)
MAX_DETAIL_LEN = 200
MAX_ACTUAL_PREVIEW = 256
MAX_DISAGREEMENTS = 100
_NO_ACTUAL = object()


def resolve_vector_file(target: str) -> tuple[Path, Path | None]:
    """Return (vectors.jsonl path, optional sibling TVS-*.md path)."""
    p = Path(target)
    if p.is_dir():
        jsonl = p / "vectors.jsonl"
        md = p.parent / f"{p.name}.md"
        return jsonl, md if md.is_file() else None
    if p.is_file() and p.suffix == ".md":
        jsonl = p.with_suffix("") / "vectors.jsonl"
        return jsonl, p
    md = p.parent.parent / f"{p.parent.name}.md"
    return p, md if md.is_file() else None


def declared_count_from_md(md_path: Path | None) -> int | None:
    if md_path is None or not md_path.is_file():
        return None
    text = md_path.read_text(encoding="utf-8", errors="replace")
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    if end == -1:
        return None
    fm = text[3:end]
    m = FRONTMATTER_COUNT_RE.search(fm)
    return int(m.group(1)) if m else None


def validate_key_row(row: dict, line_no: int) -> list[str]:
    errs: list[str] = []
    if not isinstance(row.get("key"), str) or not row["key"].strip():
        errs.append(f"line {line_no}: key row missing non-empty `key`")
    for field in ("seed", "sf_structure", "pubkey"):
        val = row.get(field)
        if not isinstance(val, str) or not val or not HEX_RE.match(val):
            errs.append(f"line {line_no}: key row `{field}` must be a non-empty even-length hex string")
    return errs


def is_negative_vector(row: dict) -> bool:
    """Return True when a vector row declares an expected rejection/failure (V-neg)."""
    if row.get("negative") is True:
        return True
    exp = row.get("expected")
    if exp is False:
        return True
    if isinstance(exp, dict):
        if exp.get("valid") is False or exp.get("ok") is False:
            return True
        if exp.get("error") not in (None, "", False):
            return True
        if exp.get("result") in ("error", "reject", "fail", "invalid"):
            return True
    return False


def _bound_actual(val: object) -> tuple[str, object]:
    """Return (canonical JSON for exact comparison, bounded preview safe for JSON logs)."""
    canon = json.dumps(val, sort_keys=True, separators=(",", ":"))
    if len(canon) <= MAX_ACTUAL_PREVIEW:
        return canon, val
    return canon, canon[: MAX_ACTUAL_PREVIEW - 15] + "...(truncated)"


def validate_vector_row(row: dict, line_no: int, seen_ids: set[str]) -> list[str]:
    errs: list[str] = []
    vid = row.get("id")
    if not isinstance(vid, str) or not vid.strip():
        errs.append(f"line {line_no}: vector row missing non-empty `id`")
    elif vid in seen_ids:
        errs.append(f"line {line_no}: duplicate vector id `{vid}`")
    else:
        seen_ids.add(vid)
    op = row.get("op")
    if not isinstance(op, str) or not op.strip():
        errs.append(f"line {line_no}: vector row missing non-empty `op`")
    elif not OP_RE.fullmatch(op):
        errs.append(f"line {line_no}: vector row has invalid `op` `{op}`")
    inp = row.get("input")
    if not isinstance(inp, dict) or len(inp) == 0:
        errs.append(f"line {line_no}: vector row missing non-empty object `input`")
    if "expected" not in row or row["expected"] is None:
        errs.append(f"line {line_no}: vector row missing `expected`")
    return errs


def validate_target(target: str) -> dict:
    jsonl_path, md_path = resolve_vector_file(target)
    errors: list[str] = []
    keys: dict[str, dict] = {}
    vectors: list[dict] = []
    seen_ids: set[str] = set()

    if not jsonl_path.is_file():
        return {
            "target": target,
            "jsonl": str(jsonl_path),
            "md": str(md_path) if md_path else None,
            "keys": {},
            "vectors": [],
            "schema_valid": 0,
            "negative_vectors": 0,
            "passed": 0,
            "failed": 1,
            "skipped": 0,
            "total": 0,
            "errors": [f"vectors file not found: {jsonl_path}"],
        }

    raw_lines = jsonl_path.read_text(encoding="utf-8").splitlines()
    row_passed = 0
    row_failed = 0
    negative_vectors = 0
    for idx, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError as exc:
            errors.append(f"line {idx}: invalid JSON ({exc.msg})")
            row_failed += 1
            continue
        if not isinstance(row, dict):
            errors.append(f"line {idx}: JSONL row must be an object")
            row_failed += 1
            continue
        if row.get("format") != VECTOR_FORMAT:
            errors.append(f"line {idx}: `format` must be `{VECTOR_FORMAT}`, got `{row.get('format')}`")
            row_failed += 1
            continue
        if row.get("kind") == "key":
            row_errs = validate_key_row(row, idx)
            if row_errs:
                errors.extend(row_errs)
                row_failed += 1
            else:
                keys[row["key"]] = row
        else:
            row_errs = validate_vector_row(row, idx, seen_ids)
            if row_errs:
                errors.extend(row_errs)
                row_failed += 1
            else:
                vectors.append(row)
                row_passed += 1
                if is_negative_vector(row):
                    negative_vectors += 1

    declared = declared_count_from_md(md_path)
    if declared is not None and len(vectors) != declared:
        errors.append(
            f"{md_path}: declared count ({declared}) does not match vector rows in {jsonl_path} ({len(vectors)})"
        )
        row_failed += 1

    return {
        "target": target,
        "jsonl": str(jsonl_path),
        "md": str(md_path) if md_path else None,
        "declared_count": declared,
        "keys": keys,
        "vectors": vectors,
        "schema_valid": row_passed,
        "negative_vectors": negative_vectors,
        "passed": row_passed,
        "failed": row_failed,
        "skipped": 0,
        "total": len(vectors),
        "errors": errors,
    }


def execute_against_binary(
    binary: Path, vector: dict, keys: dict[str, dict], timeout_sec: int
) -> tuple[str, str, object]:
    """Execute one vector against a pinned offline adapter binary over stdin/stdout JSON.

    Protocol (fail-closed on exit 0):
      stdin:  {"format": "shrincs-vector/1", "vector": {...}, "keys": {...}}
      stdout: last non-empty line MUST be a JSON object with explicit
              {"status": "pass"|"fail"|"skip", "detail"?: "...", "actual"?: ...}
    """
    payload = json.dumps({"format": VECTOR_FORMAT, "vector": vector, "keys": keys}).encode("utf-8")
    try:
        proc = subprocess.run(
            [str(binary)],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "fail", f"{binary.name}: timeout after {timeout_sec}s", _NO_ACTUAL
    except OSError as exc:
        return "fail", f"{binary.name}: exec failed ({exc})", _NO_ACTUAL

    stdout_text = proc.stdout.decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in stdout_text.splitlines() if ln.strip()]
    if proc.returncode == 0:
        if not lines:
            return "fail", f"{binary.name}: empty stdout on exit 0", _NO_ACTUAL
        last = lines[-1]
        try:
            res = json.loads(last)
        except json.JSONDecodeError as exc:
            return "fail", f"{binary.name}: invalid JSON on exit 0 ({exc.msg}: {last[:120]})", _NO_ACTUAL
        if not isinstance(res, dict):
            return "fail", f"{binary.name}: non-object JSON on exit 0 ({type(res).__name__})", _NO_ACTUAL
        st = res.get("status")
        if not isinstance(st, str) or st not in ("pass", "fail", "skip"):
            return "fail", f"{binary.name}: missing or invalid status on exit 0 ({str(st)[:64]})", _NO_ACTUAL
        detail = str(res.get("detail", ""))[:MAX_DETAIL_LEN]
        actual = res["actual"] if ("actual" in res and res["actual"] is not None) else _NO_ACTUAL
        return st, detail, actual
    err_snip = (lines[-1] if lines else proc.stderr.decode("utf-8", errors="replace").strip())[:MAX_DETAIL_LEN]
    return "fail", f"{binary.name}: exit {proc.returncode} ({err_snip})", _NO_ACTUAL


def run_offline_execution(validated: dict, bin_dir: Path, timeout_sec: int) -> dict:
    """Run validated vectors against any executable pinned binaries mounted read-only in `bin_dir`."""
    schema_valid = validated.get("schema_valid", validated["passed"])
    if validated["failed"] > 0:
        # Never report passed vectors in execute mode when schema validation failed and zero binaries ran.
        return {
            **validated,
            "schema_valid": schema_valid,
            "passed": 0,
            "skipped": 0,
        }
    binaries = sorted(
        p for p in (bin_dir.iterdir() if bin_dir.is_dir() else [])
        if p.is_file() and os.access(p, os.X_OK)
    )
    if not binaries:
        return {
            **validated,
            "schema_valid": schema_valid,
            "passed": 0,
            "failed": 0,
            "skipped": validated["total"],
            "note": f"no pinned binaries mounted in {bin_dir}; schema validated only",
        }
    passed = 0
    failed = 0
    skipped = 0
    errors = list(validated["errors"])
    by_binary: dict[str, dict[str, int]] = {
        b.name: {"passed": 0, "failed": 0, "skipped": 0} for b in binaries
    }
    disagreements: list[dict] = []
    disagreement_count = 0
    status_bucket = {"pass": "passed", "fail": "failed", "skip": "skipped"}

    for vec in validated["vectors"]:
        vid = str(vec.get("id", "?"))
        vec_failed = False
        vec_skipped = True
        b_statuses: dict[str, str] = {}
        b_actual_canon: dict[str, str] = {}
        b_actual_preview: dict[str, object] = {}

        for b in binaries:
            st, detail, actual = execute_against_binary(b, vec, validated["keys"], timeout_sec)
            b_statuses[b.name] = st
            by_binary[b.name][status_bucket[st]] += 1
            if actual is not _NO_ACTUAL:
                canon, preview = _bound_actual(actual)
                b_actual_canon[b.name] = canon
                b_actual_preview[b.name] = preview
            if st == "fail":
                vec_failed = True
                vec_skipped = False
                errors.append(f"{vid}: {detail}" if detail else f"{vid}: {b.name}: failed")
            elif st == "pass":
                vec_skipped = False

        status_disagree = "pass" in b_statuses.values() and "fail" in b_statuses.values()
        actual_disagree = len(b_actual_canon) >= 2 and len(set(b_actual_canon.values())) > 1
        if status_disagree or actual_disagree:
            reasons = []
            if status_disagree:
                reasons.append("status")
            if actual_disagree:
                reasons.append("actual")
            reason = "+".join(reasons)
            vec_failed = True
            vec_skipped = False
            disagreement_count += 1
            errors.append(f"{vid}: cross-binary disagreement ({reason})")
            if len(disagreements) < MAX_DISAGREEMENTS:
                entry: dict[str, object] = {
                    "id": vid,
                    "reason": reason,
                    "statuses": b_statuses,
                }
                if actual_disagree:
                    entry["actual"] = b_actual_preview
                disagreements.append(entry)

        if vec_failed:
            failed += 1
        elif vec_skipped:
            skipped += 1
        else:
            passed += 1

    out = {
        **validated,
        "schema_valid": schema_valid,
        "binaries": [b.name for b in binaries],
        "by_binary": by_binary,
        "disagreements": disagreements,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "errors": errors,
    }
    if disagreement_count > len(disagreements):
        out["disagreements_truncated"] = disagreement_count - len(disagreements)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate and execute SHRINCS cross-test vector sets offline.")
    ap.add_argument("--dry-run", action="store_true", help="Schema-validate vectors.jsonl and check count against TVS-*.md without running binaries")
    ap.add_argument("--bin-dir", default=os.environ.get("SHRINCS_PIN_BIN_DIR", "/opt/shrincs/pins/bin"), help="Read-only directory containing pinned offline binaries")
    ap.add_argument("--timeout-sec", type=int, default=30, help="Per-vector execution timeout in seconds")
    ap.add_argument("targets", nargs="+", help="TVS-* directory, TVS-*.md, or vectors.jsonl paths")
    args = ap.parse_args(argv)

    results = []
    total_passed = 0
    total_failed = 0
    total_skipped = 0
    total_vectors = 0
    total_schema_valid = 0
    total_negative_vectors = 0
    total_keys = 0
    all_errors: list[str] = []
    total_by_binary: dict[str, dict[str, int]] = {}
    all_disagreements: list[dict] = []
    total_disagreements_truncated = 0

    for target in args.targets:
        v = validate_target(target)
        if not args.dry_run:
            v = run_offline_execution(v, Path(args.bin_dir), max(1, min(args.timeout_sec, 600)))
        total_passed += v["passed"]
        total_failed += v["failed"]
        total_skipped += v["skipped"]
        total_vectors += v["total"]
        total_schema_valid += v.get("schema_valid", 0)
        total_negative_vectors += v.get("negative_vectors", 0)
        total_keys += len(v["keys"])
        all_errors.extend(v["errors"])
        if "by_binary" in v:
            for bname, counts in v["by_binary"].items():
                agg = total_by_binary.setdefault(bname, {"passed": 0, "failed": 0, "skipped": 0})
                agg["passed"] += counts["passed"]
                agg["failed"] += counts["failed"]
                agg["skipped"] += counts["skipped"]
        if "disagreements" in v:
            room = max(0, MAX_DISAGREEMENTS - len(all_disagreements))
            all_disagreements.extend(v["disagreements"][:room])
            overflow = max(0, len(v["disagreements"]) - room)
            total_disagreements_truncated += overflow + v.get("disagreements_truncated", 0)
        results.append({
            "target": v["target"],
            "keys": len(v["keys"]),
            "declared_count": v.get("declared_count"),
            "schema_valid": v.get("schema_valid", 0),
            "negative_vectors": v.get("negative_vectors", 0),
            "passed": v["passed"],
            "failed": v["failed"],
            "skipped": v["skipped"],
            "total": v["total"],
            "errors": v["errors"],
            **({"binaries": v["binaries"]} if "binaries" in v else {}),
            **({"by_binary": v["by_binary"]} if "by_binary" in v else {}),
            **({"disagreements": v["disagreements"]} if "disagreements" in v else {}),
            **({"disagreements_truncated": v["disagreements_truncated"]} if "disagreements_truncated" in v else {}),
            **({"note": v["note"]} if "note" in v else {}),
        })

    summary = {
        "schema": "shrincs-tvs-run/1",
        "mode": "dry-run" if args.dry_run else "execute",
        "keys": total_keys,
        "schema_valid": total_schema_valid,
        "negative_vectors": total_negative_vectors,
        "passed": total_passed,
        "failed": total_failed,
        "skipped": total_skipped,
        "total": total_vectors,
        "targets": results,
        "errors": all_errors,
        **({"by_binary": total_by_binary} if total_by_binary else {}),
        **({"disagreements": all_disagreements} if (total_by_binary or all_disagreements) else {}),
        **({"disagreements_truncated": total_disagreements_truncated} if total_disagreements_truncated else {}),
    }
    print(json.dumps(summary, sort_keys=True))
    if total_failed > 0:
        return 1
    if not args.dry_run and total_passed == 0:
        # In execute mode, never report exit 0 (passed) when no vectors were actually executed against pinned binaries.
        return 6
    return 0


if __name__ == "__main__":
    sys.exit(main())
