# Private observability overlay

This overlay is optional until the private application integration lane passes.
It uses Prometheus OTLP/HTTP ingestion and a provisioned Grafana dashboard.
It must run inside the existing restricted repolens-private namespace with its
default-deny and admission policies. No ingress, public port or anonymous
Grafana access is configured.

Use verified ARM64 image digests, import into containerd under the local names
in workloads.yaml (or render reviewed digest references), and create the
repolens-grafana Secret with key password from an operator-generated random
credential. Do not commit or print the password. Apply the overlay and wait
for both deployments. Set OTEL_ENABLED and OTEL_METRICS_ENABLED to true in
repolens-config, and OTEL_EXPORTER_OTLP_METRICS_ENDPOINT to
http://prometheus:9090/api/v1/otlp/v1/metrics before starting the backend.
The metrics-specific endpoint is preferred over the legacy shared endpoint.
Use only a private administrator port-forward for dashboards.

Verify actual HTTP metric ingestion through the Prometheus query
sum(http_server_request_duration_seconds_count) after private requests and
an export interval. Confirm anonymous dashboard access is denied. Local
alert rules do not deliver external notifications. Both monitoring stores
are ephemeral, deliberately bounded for the disposable K3s profile.

Do not claim monitoring is verified until these checks run on a real cluster.
See https://prometheus.io/docs/guides/opentelemetry/ and
https://grafana.com/docs/grafana/latest/administration/provisioning/.
