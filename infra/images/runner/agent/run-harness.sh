#!/bin/bash
# Container entrypoint for isolated runner jobs (CONTRACT.md §6.6). Runs INSIDE the --network none, read-only,
# cap-drop ALL container as uid 1000; installed at /opt/shrincs/harness/run-harness.sh, mounted at /harness.
#
#   /input/input.tar.gz  raw PR tarball (read-only)       /input/job.json  validated job file (read-only)
#   /work                bounded ext4 work volume (rw)     /tmp             noexec tmpfs
#
# Dispatches by `job_type`:
#   - harness-untrusted: executes declarative `witness.json` (shrincs-witness/1) or falls back to `sh run.sh`
#   - crosstest:         runs read-only `/harness/run_tvs.py` offline against mounted pins (never from PR checkout)
#   - lean-build:        runs read-only `/harness/check-lean-axioms.py` (static + `--run-lean`) + offline `lake build`
#   - rocq-build:        runs offline Nix/Rocq check against pinned `PIN-R4-libshrincs` in `proofs/rocq`
#
# Exit: 0 all passed, 1 any failed (or an entry was refused), 3 unpack failed or harness script missing, 4 bad job file,
#       5 nothing ran (evidence_dirs non-empty on harness-untrusted, none refused, none had witness.json or run.sh),
#       6 skipped (crosstest dry-run without pinned binaries — schema checked only, cannot attest execution).
# Everything printed here is untrusted log text; the result-collector sanitises it.
#
# SHRINCS_HARNESS_INPUT / SHRINCS_HARNESS_WORK / SHRINCS_HARNESS_DIR exist for the local tests only
# (infra/tests/runner-agent.test.ts); the agent never sets them, so in a job they are always the contract paths.
set -u
umask 022

INPUT=${SHRINCS_HARNESS_INPUT:-/input}
WORK=${SHRINCS_HARNESS_WORK:-/work}
HARNESS_DIR=${SHRINCS_HARNESS_DIR:-/harness}
SRC=$WORK/src
export HOME=/tmp TMPDIR=/tmp LC_ALL=C.UTF-8

# 1. Job file: job_type + evidence_dirs + optional tvs_dirs, re-validated (python3 -I: no site, no cwd on sys.path, no PYTHON* env).
META_FILE=$(mktemp) || exit 4
if ! python3 -I - "$INPUT/job.json" >"$META_FILE" <<'PY'
import json, re, sys
ALLOWED_TYPES = {"harness-untrusted", "crosstest", "lean-build", "rocq-build"}
EVIDENCE_RE = re.compile(r"^findings/FND-[0-9]{1,9}/evidence$")
TVS_DIR_RE = re.compile(r"^crosstest/vectors/TVS-[0-9]{1,9}$")
try:
    with open(sys.argv[1], "rb") as f:
        raw = f.read(65537)
    if len(raw) > 65536:
        sys.exit(4)
    job = json.loads(raw.decode("utf-8"))
    if not isinstance(job, dict) or job.get("schema") != "shrincs-job-1":
        sys.exit(4)
    jtype = job.get("job_type", "harness-untrusted")
    dirs = job["evidence_dirs"]
    tdirs = job.get("tvs_dirs", [])
    ok = (
        isinstance(jtype, str)
        and jtype in ALLOWED_TYPES
        and isinstance(dirs, list)
        and len(dirs) <= 50
        and all(isinstance(d, str) and EVIDENCE_RE.fullmatch(d) for d in dirs)
        and isinstance(tdirs, list)
        and len(tdirs) <= 50
        and all(isinstance(d, str) and TVS_DIR_RE.fullmatch(d) for d in tdirs)
        and tdirs == sorted(set(tdirs))
    )
    if not ok:
        sys.exit(4)
    print(jtype)
    for d in dirs:
        print(f"E:{d}")
    for d in tdirs:
        print(f"T:{d}")
except Exception:
    sys.exit(4)
PY
then
  echo "shrincs-harness: bad job file"
  rm -f -- "$META_FILE"
  exit 4
fi
# Load before any contributor code runs (untrusted code could rewrite files under /tmp).
mapfile -t META_LINES <"$META_FILE"
rm -f -- "$META_FILE"
JOB_TYPE="${META_LINES[0]:-harness-untrusted}"
EVIDENCE_DIRS=()
TVS_DIRS=()
for line in "${META_LINES[@]:1}"; do
  case "$line" in
    E:*) EVIDENCE_DIRS+=("${line#E:}") ;;
    T:*) TVS_DIRS+=("${line#T:}") ;;
  esac
done

# 2. Unpack inside the container only, onto the bounded work volume.
if ! mkdir -p -- "$SRC"; then
  echo "shrincs-harness: cannot create $SRC"
  exit 3
fi
echo "shrincs-harness: unpacking input (job_type=$JOB_TYPE)"
if ! tar -xzf "$INPUT/input.tar.gz" -C "$SRC" --strip-components=1 --no-same-owner --no-same-permissions 2>&1; then
  echo "shrincs-harness: unpack failed"
  exit 3
fi
SRC_REAL=$(realpath -e -- "$SRC") || exit 3

run_witness() {
  local dir="$1"
  python3 -I - "$dir" "$WORK" "$INPUT/job.json" "${#EVIDENCE_DIRS[@]}" </dev/null 2>&1 <<'PY'
import json, os, re, signal, subprocess, sys

WITNESS_KEYS = {"schema", "kind", "entry", "pins", "expected_exit", "timeout_sec"}
WITNESS_KINDS = {"python", "rust", "cpp", "shell"}
PIN_ID_RE = re.compile(r"^PIN-(?:R[0-9]+|EXT)-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$")


def safe_rel_path(p: object) -> bool:
    if not isinstance(p, str) or not p or len(p) > 256:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in p):
        return False
    if p.startswith("/") or "//" in p or "<<<" in p:
        return False
    return all(seg not in ("", ".", "..") for seg in p.split("/"))


def run_bounded(argv: list[str], cwd: str, timeout_sec: int) -> tuple[str, int]:
    try:
        proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, start_new_session=True)
    except OSError as exc:
        print(f"shrincs-harness: witness exec failed ({argv[0]}): {exc}", flush=True)
        return "exec-error", 1
    try:
        rc = proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        return "timeout", 124
    if rc < 0:
        rc = 128 - rc
    return "ok", rc


dir_arg, work_dir, job_path, ev_count_raw = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
try:
    ev_count = int(ev_count_raw)
except ValueError:
    sys.exit(2)

dir_real = os.path.realpath(dir_arg)
wfile = os.path.join(dir_real, "witness.json")
if os.path.islink(wfile) or not os.path.isfile(wfile):
    sys.exit(2)

try:
    with open(wfile, "rb") as f:
        raw = f.read(65537)
    if len(raw) > 65536:
        sys.exit(2)
    w = json.loads(raw.decode("utf-8"))
except Exception:
    sys.exit(2)

if not isinstance(w, dict) or set(w) != WITNESS_KEYS or w.get("schema") != "shrincs-witness/1":
    sys.exit(2)
kind = w["kind"]
entry = w["entry"]
pins = w["pins"]
exp = w["expected_exit"]
tsec = w["timeout_sec"]
if kind not in WITNESS_KINDS:
    sys.exit(2)
if not safe_rel_path(entry):
    sys.exit(2)
if (
    not isinstance(pins, list)
    or not all(isinstance(p, str) and PIN_ID_RE.fullmatch(p) for p in pins)
    or len(set(pins)) != len(pins)
):
    sys.exit(2)
if isinstance(exp, bool) or not isinstance(exp, int) or not 0 <= exp <= 255:
    sys.exit(2)
if isinstance(tsec, bool) or not isinstance(tsec, int) or not 1 <= tsec <= 600:
    sys.exit(2)

# When job.json carries dispatcher-validated witness metadata for a single-evidence-dir job, require exact match.
if ev_count == 1:
    try:
        with open(job_path, "rb") as jf:
            job = json.loads(jf.read(65537).decode("utf-8"))
        if isinstance(job, dict) and job.get("witness") is not None:
            jw = job["witness"]
            if not isinstance(jw, dict) or jw != w:
                print("shrincs-harness: witness manifest mismatch with job.json", flush=True)
                sys.exit(2)
    except Exception:
        sys.exit(2)

target_path = os.path.join(dir_real, entry)
if not os.path.exists(target_path):
    sys.exit(2)
target_real = os.path.realpath(target_path)
if not target_real.startswith(dir_real + os.sep) or not os.path.isfile(target_real):
    sys.exit(2)

if kind == "python":
    st, rc = run_bounded(["python3", "-I", target_real], dir_real, tsec)
elif kind == "shell":
    st, rc = run_bounded(["sh", target_real], dir_real, tsec)
elif kind == "rust":
    bin_dir = os.path.join(work_dir, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    bin_path = os.path.join(bin_dir, "witness_rs")
    cst, crc = run_bounded(["rustc", "-O", "-o", bin_path, target_real], dir_real, tsec)
    if cst == "timeout":
        print(f"shrincs-harness: witness kind={kind} entry={entry} timeout={tsec}s (compile-timeout)", flush=True)
        sys.exit(1)
    if cst != "ok" or crc != 0:
        print(f"shrincs-harness: witness kind={kind} entry={entry} compile_exit={crc} (compile-failed)", flush=True)
        sys.exit(1)
    st, rc = run_bounded([bin_path], dir_real, tsec)
elif kind == "cpp":
    bin_dir = os.path.join(work_dir, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    bin_path = os.path.join(bin_dir, "witness_cpp")
    cst, crc = run_bounded(["g++", "-std=c++20", "-O2", "-o", bin_path, target_real], dir_real, tsec)
    if cst == "timeout":
        print(f"shrincs-harness: witness kind={kind} entry={entry} timeout={tsec}s (compile-timeout)", flush=True)
        sys.exit(1)
    if cst != "ok" or crc != 0:
        print(f"shrincs-harness: witness kind={kind} entry={entry} compile_exit={crc} (compile-failed)", flush=True)
        sys.exit(1)
    st, rc = run_bounded([bin_path], dir_real, tsec)
else:
    sys.exit(2)

if st == "timeout":
    print(f"shrincs-harness: witness kind={kind} entry={entry} timeout={tsec}s (timeout)", flush=True)
    sys.exit(1)
if st != "ok":
    print(f"shrincs-harness: witness kind={kind} entry={entry} (exec-error)", flush=True)
    sys.exit(1)
if rc == exp:
    print(f"shrincs-harness: witness kind={kind} entry={entry} exit={rc} expected={exp} (match)", flush=True)
    sys.exit(0)
print(f"shrincs-harness: witness kind={kind} entry={entry} exit={rc} expected={exp} (mismatch)", flush=True)
sys.exit(1)
PY
}

# 3. Dispatch by job_type.
case "$JOB_TYPE" in
  harness-untrusted)
    FAILED=0
    RAN=0
    for d in "${EVIDENCE_DIRS[@]}"; do
      [ -n "$d" ] || continue
      echo "===== shrincs-harness: begin $d ====="
      if [ ! -e "$SRC/$d" ] && [ ! -L "$SRC/$d" ]; then
        echo "===== shrincs-harness: end $d result=skip (no such dir) ====="
        continue
      fi
      real=$(realpath -e -- "$SRC/$d" 2>/dev/null) || real=""
      case "$real" in
        "$SRC_REAL"/*) ;;
        *)
          echo "===== shrincs-harness: end $d result=refused (path escapes the source tree) ====="
          FAILED=1
          continue
          ;;
      esac
      if [ ! -d "$real" ]; then
        echo "===== shrincs-harness: end $d result=refused (not a directory) ====="
        FAILED=1
        continue
      fi
      if [ -L "$real/witness.json" ]; then
        echo "===== shrincs-harness: end $d result=refused (witness.json is a symlink) ====="
        FAILED=1
        continue
      fi
      if [ -f "$real/witness.json" ]; then
        RAN=$((RAN + 1))
        run_witness "$real"
        rc=$?
        if [ "$rc" -eq 0 ]; then
          echo "===== shrincs-harness: end $d result=pass exit=0 ====="
        elif [ "$rc" -eq 2 ]; then
          echo "===== shrincs-harness: end $d result=refused (invalid witness.json) ====="
          FAILED=1
        else
          echo "===== shrincs-harness: end $d result=fail exit=$rc ====="
          FAILED=1
        fi
        continue
      fi
      if [ ! -e "$real/run.sh" ] && [ ! -L "$real/run.sh" ]; then
        echo "===== shrincs-harness: end $d result=skip (no run.sh) ====="
        continue
      fi
      script=$(realpath -e -- "$real/run.sh" 2>/dev/null) || script=""
      case "$script" in
        "$SRC_REAL"/*) ;;
        *)
          echo "===== shrincs-harness: end $d result=refused (run.sh escapes the source tree) ====="
          FAILED=1
          continue
          ;;
      esac
      RAN=$((RAN + 1))
      (cd -- "$real" && exec sh run.sh) </dev/null 2>&1
      rc=$?
      if [ "$rc" -eq 0 ]; then
        echo "===== shrincs-harness: end $d result=pass exit=0 ====="
      else
        echo "===== shrincs-harness: end $d result=fail exit=$rc ====="
        FAILED=1
      fi
    done

    echo "shrincs-harness: ran=$RAN failed=$FAILED"
    # A non-empty list where nothing ran is not a pass: the job proved nothing (status error, CONTRACT §6.6).
    if [ "$FAILED" = 0 ] && [ "$RAN" = 0 ] && [ "${#EVIDENCE_DIRS[@]}" -gt 0 ]; then
      echo "shrincs-harness: nothing ran (no evidence dir had a run.sh)"
      exit 5
    fi
    exit "$FAILED"
    ;;

  crosstest)
    # Run the platform-baked verification script from the read-only /harness mount (never from the untrusted PR tree).
    RUNNER="$HARNESS_DIR/run_tvs.py"
    [ -f "$RUNNER" ] || { echo "shrincs-harness: missing read-only harness script $RUNNER"; exit 3; }
    TARGETS=()
    if [ "${#TVS_DIRS[@]}" -gt 0 ]; then
      # Scoped to PR-touched TVS-* directories from trusted job.json: every declared dir must exist inside $SRC_REAL.
      for td in "${TVS_DIRS[@]}"; do
        [ -n "$td" ] || continue
        treal=$(realpath -e -- "$SRC/$td" 2>/dev/null) || treal=""
        case "$treal" in
          "$SRC_REAL"/*) ;;
          *)
            echo "shrincs-harness: requested tvs_dir $td missing or escapes source tree"
            exit 1
            ;;
        esac
        if [ ! -d "$treal" ]; then
          echo "shrincs-harness: requested tvs_dir $td is not a directory"
          exit 1
        fi
        vreal=$(realpath -e -- "$treal/vectors.jsonl" 2>/dev/null) || vreal=""
        case "$vreal" in
          "$treal"/*) ;;
          *)
            echo "shrincs-harness: requested tvs_dir $td missing vectors.jsonl or escapes target dir"
            exit 1
            ;;
        esac
        if [ ! -f "$vreal" ]; then
          echo "shrincs-harness: requested tvs_dir $td vectors.jsonl is not a regular file"
          exit 1
        fi
        TARGETS+=("$treal")
      done
    else
      for d in "$SRC"/crosstest/vectors/TVS-*; do
        [ -d "$d" ] || continue
        treal=$(realpath -e -- "$d" 2>/dev/null) || continue
        case "$treal" in
          "$SRC_REAL"/*) ;;
          *) continue ;;
        esac
        [ -f "$treal/vectors.jsonl" ] && TARGETS+=("$treal")
      done
    fi
    if [ "${#TARGETS[@]}" -eq 0 ]; then
      echo "shrincs-harness: no TVS-* vector directories found"
      exit 5
    fi
    PIN_BIN="${SHRINCS_PIN_BIN_DIR:-/opt/shrincs/pins/bin}"
    HAS_BIN=0
    if [ -d "$PIN_BIN" ]; then
      for b in "$PIN_BIN"/*; do
        if [ -f "$b" ] && [ -x "$b" ]; then
          HAS_BIN=1
          break
        fi
      done
    fi
    if [ "$HAS_BIN" -eq 1 ]; then
      python3 -I "$RUNNER" --bin-dir "$PIN_BIN" "${TARGETS[@]}" 2>&1
      exit $?
    else
      # Validate vector schema for diagnostic logs, but NEVER report passed / exit 0 without executing pinned binaries.
      python3 -I "$RUNNER" --dry-run "${TARGETS[@]}" 2>&1 || exit 1
      echo "shrincs-harness: skipped (no executable pinned binaries in $PIN_BIN; dry-run schema check cannot attest execution)"
      exit 6
    fi
    ;;

  lean-build)
    # Run the platform-baked axiom checker from the read-only /harness mount (never from the untrusted PR tree)
    # and fail closed if it is missing.
    AXIOM_CHECK="$HARNESS_DIR/check-lean-axioms.py"
    [ -f "$AXIOM_CHECK" ] || { echo "shrincs-harness: missing read-only harness script $AXIOM_CHECK"; exit 3; }
    LEAN_DIR="$SRC/proofs/lean"
    [ -d "$LEAN_DIR" ] || { echo "shrincs-harness: missing proofs/lean"; exit 3; }
    FAILED=0
    # Static scan before `lake build` so build-time code cannot tamper with source files before inspection.
    python3 -I "$AXIOM_CHECK" --lean-dir "$LEAN_DIR" "$LEAN_DIR/review" 2>&1 || FAILED=1
    if command -v lake >/dev/null 2>&1; then
      (cd -- "$LEAN_DIR" && LAKE_NO_FETCH=1 lake build) </dev/null 2>&1 || FAILED=1
    else
      echo "shrincs-harness: lake toolchain not installed in container"
      FAILED=1
    fi
    # Dynamic `#print axioms` check against compiled `.olean` outputs via `--run-lean`.
    python3 -I "$AXIOM_CHECK" --lean-dir "$LEAN_DIR" --run-lean "$LEAN_DIR/review" 2>&1 || FAILED=1
    exit "$FAILED"
    ;;

  rocq-build)
    ROCQ_DIR="$SRC/proofs/rocq"
    [ -d "$ROCQ_DIR" ] || { echo "shrincs-harness: missing proofs/rocq"; exit 3; }
    if [ -f "$ROCQ_DIR/flake.nix" ] && command -v nix >/dev/null 2>&1; then
      (cd -- "$ROCQ_DIR" && nix build --offline --no-link) </dev/null 2>&1
      exit $?
    fi
    COQC=$(command -v rocq || command -v coqc || true)
    if [ -z "$COQC" ]; then
      echo "shrincs-harness: neither nix nor rocq/coqc toolchain installed in container"
      exit 1
    fi
    FAILED=0
    RAN=0
    while IFS= read -r -d '' vf; do
      RAN=$((RAN + 1))
      (cd -- "$ROCQ_DIR" && "$COQC" "$vf") </dev/null 2>&1 || FAILED=1
    done < <(find "$ROCQ_DIR" -type f -name '*.v' -print0 | sort -z)
    if [ "$RAN" -eq 0 ]; then
      echo "shrincs-harness: no .v files found in proofs/rocq"
      exit 5
    fi
    exit "$FAILED"
    ;;

  *)
    echo "shrincs-harness: unsupported job_type $JOB_TYPE"
    exit 4
    ;;
esac
