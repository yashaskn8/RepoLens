#!/usr/bin/env bash
set -euo pipefail

root=$(mktemp -d /tmp/repolens-qualification.XXXXXX)
chmod 755 "$root"
reports="$root/results"
bundle="$RUNNER_TEMP/deepresolve-candidate"
private=$(mktemp -d "$RUNNER_TEMP/deepresolve-private.XXXXXX")
mkdir -p "$bundle" "$root/source" "$root/home" "$reports"
test -f "$bundle/overlay.json"
test_path=/usr/bin:/bin
if [[ "$QUALIFICATION_SUITE" == all ]]; then test_path="$(dirname "$(command -v node)"):$test_path"; fi
account=repolens-qualifier

seal_reports() {
  local saved=$?
  trap - EXIT
  for name in native.xml backend.xml backend-focused.xml integration.xml causal-postgres.xml humanize.json weaviate.json accuracy.json smt-probe.json; do
    if [[ -f "$reports/$name" && ! -L "$reports/$name" ]]; then
      cp "$reports/$name" "$private/$name"
    fi
  done
  if ! tar -C "$private" -czf - . | openssl cms -encrypt -aes256 -binary -outform DER \
      -out "$bundle/reports.tar.gz.cms" "$RUNNER_TEMP/deepresolve-recipient.pem"; then
    echo 'Could not encrypt qualification reports' >&2
    exit 1
  fi
  exit "$saved"
}
trap seal_reports EXIT

sudo useradd --system --no-create-home --home-dir "$root/home" --shell /usr/sbin/nologin "$account"
rsync -a "$GITHUB_WORKSPACE/" "$root/source/"
if [[ "$QUALIFICATION_SUITE" == all ]]; then
  rsync -a "$RUNNER_TEMP/repolens-corpus/" "$root/public-corpus/"
  rsync -a "$RUNNER_TEMP/repolens-accuracy-corpus/" "$root/accuracy-corpus/"
  cp "$RUNNER_TEMP/deepresolve-trusted/deepresolve_accuracy.py" "$root/accuracy.py"
  sudo chown -R "$account:$account" "$root/public-corpus" "$root/accuracy-corpus"
fi
if [[ "$QUALIFICATION_SUITE" == smt ]]; then
  cp "$RUNNER_TEMP/deepresolve-trusted/deepresolve_smt_probe.py" "$root/smt-probe.py"
fi
cp "$RUNNER_TEMP/deepresolve-trusted/deepresolve_services.sh" "$root/services.sh"
sudo chown -R "$account:$account" "$root/source" "$root/home" "$reports"

failures=0
stage() {
  local label=$1 workdir=$2 mode=$3 seconds=$4 code=0 corpus=
  shift 4
  if [[ "$label" == native ]]; then corpus="$root/public-corpus"; fi
  sudo timeout -k 10 "$seconds" unshare --net -- bash -euc '
    ip link set lo up
    test "$(ip -o link show | wc -l)" -eq 1
    test -z "$(ip route show)"
    test -z "$(ip -6 route show default)"
    account=$1; home=$2; corpus=$3; reports=$4; workdir=$5; mode=$6; test_path=$7
    shift 7
    scanners=()
    if [[ "$mode" == DETERMINISTIC ]]; then
      scanners=(SEMGREP_ENABLED=false TRIVY_ENABLED=false OSV_SCANNER_ENABLED=false)
    fi
    cd "$workdir"
    exec runuser -u "$account" -- env -i HOME="$home" PATH="$test_path" CI=true \
      TESTING=true ENVIRONMENT=development AI_EXECUTION_MODE="$mode" LOCAL_LLM_ENABLED=false \
      LOCAL_EMBEDDING_ENABLED=false "${scanners[@]}" \
      GITHUB_DELIVERY_ENABLED=false GITHUB_PR_REVIEW_WRITE_ENABLED=false GIT_TERMINAL_PROMPT=0 \
      REPOLENS_OFFLINE_CORPUS="$corpus" REPOLENS_OFFLINE_REPORT_DIR="$reports" \
      REPOLENS_DEEPRESOLVE_QUALIFICATION=1 REPOLENS_REQUIRE_NATIVE_SMT=1 DEEPRESOLVE_PREVIEW_ENABLED=true \
      NEXT_PUBLIC_API_BASE_URL=https://api.example.com NEXT_TELEMETRY_DISABLED=1 "$@"
  ' qualification "$account" "$root/home" "$corpus" "$reports" "$workdir" "$mode" "$test_path" "$@" \
    > "$private/$label.log" 2>&1 || code=$?
  printf '%s exit=%s\n' "$label" "$code" | tee -a "$bundle/stages.txt"
  last_stage_status=$code
  if (( code != 0 )); then failures=1; fi
}

backend="$root/source/backend"
frontend="$root/source/frontend"
python="$backend/.venv/bin/python"
if [[ "$QUALIFICATION_SUITE" == smt ]]; then
  stage native "$backend" DETERMINISTIC 180 "$python" -m pytest -q tests/test_deepresolve_smt.py \
    --junitxml="$reports/native.xml"
  stage smt-probe "$backend" DETERMINISTIC 180 "$python" -I "$root/smt-probe.py" "$backend" \
    "$reports/smt-probe.json"
  exit "$failures"
fi
if [[ "$QUALIFICATION_SUITE" == all ]]; then
  native_tests=("$backend"/tests/test_deepresolve_*.py)
  stage native "$backend" DETERMINISTIC 360 "$python" -m pytest -q "${native_tests[@]}" \
    tests/test_offline_public_repository_scans.py tests/test_source_review.py tests/test_repository_chat.py \
    tests/test_causal_investigation.py --junitxml="$reports/native.xml"
  stage accuracy "$backend" DETERMINISTIC 360 "$python" -I "$root/accuracy.py" \
    --root "$root/source" --corpora "$root/accuracy-corpus" --output "$reports/accuracy.json"
fi
stage migration "$backend" DETERMINISTIC 120 "$python" -m alembic upgrade head
# Use the regression suite's scanner defaults and scripted provider mocks.
if [[ "$QUALIFICATION_SUITE" != services ]]; then
  stage backend-focused "$backend" HYBRID 120 "$python" -m pytest -q \
    tests/test_scanner_adapters.py tests/test_scanner_completeness.py \
    tests/test_worker_admission_service.py::test_live_peer_authenticated_broker_does_not_certify_production_execution \
    --junitxml="$reports/backend-focused.xml"
  if (( last_stage_status == 0 )); then
    stage backend "$backend" HYBRID 600 "$python" -m pytest -q tests --junitxml="$reports/backend.xml"
  fi
fi
stage services "$backend" HYBRID 300 bash "$root/services.sh" "$python" "$reports"
if [[ "$QUALIFICATION_SUITE" == all ]]; then
  for task in type-check lint test:unit build; do
    stage "frontend-${task//:/-}" "$frontend" DETERMINISTIC 150 npm run "$task"
  done
fi

python - "$reports" "$bundle" "$private" <<'PY' || failures=1
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

reports, bundle, private = map(pathlib.Path, sys.argv[1:])
summary = {"z3": subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "libz3-4"], text=True),
           "os": platform.freedesktop_os_release()["PRETTY_NAME"],
           "suite": os.environ["QUALIFICATION_SUITE"],
           "native_test_network": "isolated loopback only"}
assert summary["z3"] == "4.8.12-3.1build1"
summary["service_packages"] = {package: subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", package], text=True)
                               for package in ("postgresql-16", "postgresql-16-pgvector", "redis-server")}
for label in ("native", "backend", "backend-focused", "integration", "causal-postgres"):
    file = reports / f"{label}.xml"
    if file.is_symlink() or not file.is_file() or file.stat().st_size > 32 * 1024 * 1024:
        continue
    cases = list(ET.parse(file).iter("testcase"))
    counts = {"executed": len(cases), **{name: sum(row.find(name) is not None for row in cases)
                                        for name in ("failure", "error", "skipped")}}
    counts["passed"] = len(cases) - sum(counts[status] for status in ("failure", "error", "skipped"))
    summary[label] = counts
    if label == "native":
        solver = [row for row in cases if row.get("classname", "").endswith("test_deepresolve_smt")]
        summary["native_solver_tests"] = {"total": len(solver), "passed": sum(
            all(row.find(status) is None for status in ("error", "failure", "skipped")) for row in solver),
                                          "skipped": sum(row.find("skipped") is not None for row in solver)}

def data(name):
    path = reports / name
    return json.loads(path.read_text()) if path.is_file() and not path.is_symlink() else None

observations = [data(name + ".json") for name in ("humanize", "weaviate")]
gate = all(observations)
if gate:
    lanes = [item["deepresolve"] for item in observations]
    symbols = [item["deepresolve_symbol_benchmark"] for item in observations]
    summary["public_corpus"] = {"selected": sum(item["selected"] for item in lanes),
                                "available": sum(item["available"] for item in lanes),
                                "witnesses": sum(item["recorded_static_witness"] for item in lanes),
                                "inference_attempts": sum(item["observed_inference_entrypoint_attempts"] for item in lanes),
                                "symbol_hits": sum(item["hits_at_20"] for item in symbols),
                                "symbol_cases": sum(item["cases"] for item in symbols)}
    gate = (all(item["selected"] > 0 and item["observed_inference_entrypoint_attempts"] == 0 for item in lanes)
            and summary["public_corpus"]["available"] > 0 and summary["public_corpus"]["witnesses"] > 0
            and summary["public_corpus"]["symbol_cases"] == 8 and summary["public_corpus"]["symbol_hits"] >= 7)
accuracy = data("accuracy.json")
if accuracy:
    summary["accuracy"] = {name: {metric: int(accuracy["benchmarks"][name]["metrics"][metric])
                                  for metric in ("true_positives", "false_positives", "false_negatives", "abstentions",
                                                 "matching_conditional_revisions", "hard_safety_violations")}
                           for name in ("v1.json", "holdout-v1.json", "function-holdout-v1.json", "output-holdout-v1.json")}
    summary["unscoped_streamlink"] = [int(row["cause_match_count"]) for row in accuracy["unscoped_streamlink"]]
    summary["accuracy_inference_attempts"] = int(accuracy["monitored_inference_attempts"])
    summary["accuracy_source_verification_coverage"] = min(
        float(report["metrics"]["source_verification_coverage"]) for report in accuracy["benchmarks"].values())
unit_log = private / "frontend-test-unit.log"
if unit_log.is_file():
    summary["frontend_unit"] = {key: int(value) for key, value in re.findall(
        r"(?m)^# (tests|pass|fail|skipped) (\d+)$", unit_log.read_text(errors="replace"))}
(bundle / "results-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary))
if summary["suite"] == "all":
    solver_counts = summary.get("native_solver_tests", {})
    assert gate and solver_counts.get("total", 0) > 0 and solver_counts["passed"] == solver_counts["total"]
    assert summary["native"]["skipped"] == 0
mandatory = ["integration", "causal-postgres"]
if summary["suite"] != "services":
    mandatory.append("backend-focused")
for lane in mandatory:
    counts = summary[lane]
    assert counts["executed"] > 0 and counts["passed"] == counts["executed"]
PY
exit "$failures"
