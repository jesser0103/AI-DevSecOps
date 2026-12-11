# Observability stack

Prometheus, Grafana, Jaeger, and an OpenTelemetry collector for the Phase 4
scan service.

## Start

From the repository root:

```bash
docker compose -f docker/observability/compose.yaml up -d
```

| Service | URL | Purpose |
|---------|-----|---------|
| Grafana | <http://127.0.0.1:3000> | Dashboards (`admin` / `change-me` by default) |
| Prometheus | <http://127.0.0.1:9090> | Scrapes and PromQL |
| Jaeger | <http://127.0.0.1:16686> | Trace search |
| OTel collector | `127.0.0.1:4317` (gRPC), `127.0.0.1:4318` (HTTP) | OTLP intake |

Set `GRAFANA_ADMIN_PASSWORD` in the environment before starting to replace the
default password.

## Point the service at it

Run the API and worker on the host with metrics enabled:

```bash
export SECURITY_SERVICE_METRICS_ENABLED=true
export SECURITY_SERVICE_METRICS_TOKEN="$(openssl rand -hex 24)"
export SECURITY_SERVICE_OTEL_ENABLED=true
export SECURITY_SERVICE_OTEL_EXPORTER_ENDPOINT=http://127.0.0.1:4318/v1/traces
uv run security-service --port 8080
uv run security-worker
```

Prometheus scrapes `host.docker.internal:8080` (API) and
`host.docker.internal:9101` (worker). On Linux the compose file already maps
`host.docker.internal` with `extra_hosts`.

If `METRICS_TOKEN` is set, add the same value to
[`prometheus.yml`](prometheus.yml) under both scrape jobs:

```yaml
authorization:
  type: Bearer
  credentials: "<same value as SECURITY_SERVICE_METRICS_TOKEN>"
```

Then reload or restart Prometheus:

```bash
docker compose -f docker/observability/compose.yaml restart prometheus
```

## Security notes

- Keep the worker metrics port on a private interface. It has no authentication
  or TLS.
- `/metrics` is unauthenticated when `METRICS_TOKEN` is unset. Do not expose the
  API metrics port directly to the internet.
- Put TLS and authentication in front of Grafana, Prometheus, and Jaeger before
  using this stack outside a local workstation.
- The collector only receives spans that already passed the service's
  allowlist-based sanitizer. Do not add source code, prompts, completions,
  tokens, or credentials to span attributes.
- Back up the `prometheus-data` and `grafana-data` volumes if you rely on
  historical data.

## Stop

```bash
docker compose -f docker/observability/compose.yaml down
```

Add `-v` to remove the Prometheus and Grafana volumes.
