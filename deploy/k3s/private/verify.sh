#!/usr/bin/env bash
# Disposable cluster only. Admin port-forward bypass is for verification,
# not exposure to users. Never treats a blocked readiness probe as healthy.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
k() { sudo k3s kubectl "$@"; }
n() { k -n repolens-private "$@"; }
out="${1:-k3s-evidence}"
mkdir -p "$out"
k version -o json > "$out/kubernetes-version.json"
k get nodes -o wide > "$out/nodes.txt"
n wait --for=condition=complete job/repolens-migrate --timeout=300s
n rollout status deploy/frontend --timeout=240s
n wait --for=jsonpath='{.status.phase}'=Running pod -l app=backend --timeout=240s
pod=$(n get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')
# Running only means the container process exists. Wait for its startup
# probe, not Pod Ready: production readiness is deliberately blocked here.
n wait --for=jsonpath='{.status.containerStatuses[0].started}'=true "pod/$pod" --timeout=240s
n port-forward --address 127.0.0.1 "pod/$pod" 18000:8000 > "$out/backend-port-forward.log" 2>&1 &
bp=$!
n port-forward --address 127.0.0.1 svc/frontend 13000:3000 > "$out/frontend-port-forward.log" 2>&1 &
fp=$!
trap 'kill "$bp" "$fp" 2>/dev/null || true' EXIT
live=false
for i in $(seq 1 90); do
  if ! kill -0 "$bp" 2>/dev/null; then
    echo "Backend port-forward exited before liveness verification" >&2
    cat "$out/backend-port-forward.log" >&2
    exit 1
  fi
  if curl --silent --fail --max-time 2 http://127.0.0.1:18000/health/live > "$out/liveness.json"; then
    live=true
    break
  fi
  sleep 2
done
if [[ "$live" != true ]]; then
  echo "Backend liveness probe did not return HTTP success before deadline" >&2
  exit 1
fi
python3 - "$out/liveness.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1])) == {"status": "alive"}
PY
code=$(curl --silent --show-error --max-time 10 -o "$out/readiness.json" -w '%{http_code}' http://127.0.0.1:18000/health/ready)
test "$code" = 503
python3 - "$out/readiness.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1])) == {"status": "not_ready"}
PY
# Only copy the allowlisted operator event, never the full process log.
n logs "pod/$pod" --tail=100 | python3 -c '
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
revision = (out / "source-revision.txt").read_text().strip()
marker = "{\"event\": \"repolens_production_readiness\""
expected = {"event": "repolens_production_readiness", "phase": "readiness", "revision": revision,
            "authority": "unavailable", "status": "blocked", "blockers": [
                "ACQUISITION_HARD_QUOTA_EGRESS_UNAVAILABLE", "EXTERNAL_SCANNER_ISOLATION_UNAVAILABLE"]}
events = (json.loads(marker + line.split(marker, 1)[1]) for line in sys.stdin if marker in line)
observed = next((event for event in events if event == expected), None)
if observed is None:
    raise SystemExit("Missing exact-revision production readiness diagnostic")
(out / "readiness-operator.json").write_text(json.dumps(observed, indent=2) + "\n")
' "$out"
# No ready backend endpoints or public services/ingresses.
n get endpointslice -l kubernetes.io/service-name=backend -o json > "$out/backend-endpoints.json"
n get svc,ingress -o json > "$out/services.json"
python3 - "$out" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
ep = json.loads((p / "backend-endpoints.json").read_text())
assert not any(e.get("conditions", {}).get("ready") for s in ep["items"] for e in s.get("endpoints", []))
for x in json.loads((p / "services.json").read_text())["items"]:
    assert x["kind"] == "Service" and x["spec"]["type"] == "ClusterIP"
    assert not x["spec"].get("externalIPs")
PY
# Bounded private HTTP sample; not a production capacity or availability claim.
python3 - "$out/http-sample.json" <<'PY'
import concurrent.futures, json, sys, time, urllib.request
def one(_):
    start = time.monotonic()
    with urllib.request.urlopen("http://127.0.0.1:13000/", timeout=10) as r:
        assert r.status == 200
        r.read(1024)
    return round((time.monotonic()-start)*1000, 2)
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
    samples = sorted(ex.map(one, range(20)))
json.dump({"scope": "private_port_forward", "requests": len(samples),
           "concurrency": 2, "p50_ms": samples[9], "p95_ms": samples[18],
           "samples_ms": samples}, open(sys.argv[1], "w"))
PY
# Actual recovery: delete one frontend pod and require new healthy replicas.
old=$(n get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')
n delete pod "$old" --wait=true --timeout=120s
n rollout status deploy/frontend --timeout=240s
n wait --for=condition=Ready pod -l app=frontend --timeout=180s
n get pod -l app=frontend -o json > "$out/frontend-recovered.json"
python3 - "$out/frontend-recovered.json" "$old" <<'PY'
import json, sys
pods = json.load(open(sys.argv[1]))["items"]
assert sys.argv[2] not in [p["metadata"]["name"] for p in pods]
assert sum(any(c["type"] == "Ready" and c["status"] == "True" for c in p["status"].get("conditions", [])) for p in pods) == 2
PY
n get deploy,statefulset,job,pvc,pod -o wide > "$out/workloads.txt"
printf '%s\n' "Private K3s application exercise passed; production acquisition remains blocked." > "$out/result.txt"
