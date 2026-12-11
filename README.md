# AI Security Gateway

This service receives a private copy of OTLP logs and traces. It samples each new service, asks a saved Mission Squad workflow to generate CEL rules, and sends extracted fields from matching events to a triage webhook. Signed triage verdicts appear as JSON on stdout.

## Run

Build with Go 1.27.5 or newer using `make build`, or build the nonroot Linux image using `make docker-build`. Run one gateway per SQLite database. Mount a persistent, writable directory at `/data` (container UID 65532), or set `DB_PATH` to a file in an existing writable directory.

Supply the following environment variables through your deployment's secret and configuration settings.

| Variable | Value |
| --- | --- |
| PUBLIC_CALLBACK_BASE_URL | Public HTTPS base URL behind your TLS terminator, without credentials |
| MSQ_API_KEY | API key with permission to start the learning workflow |
| MSQ_LEARNING_WORKFLOW_ID | Saved Schema Architect workflow ID |
| MSQ_TRIAGE_WEBHOOK_ID | Generic trigger webhook ID for the triage workflow or factory |
| MSQ_TRIAGE_WEBHOOK_SECRET | Raw inbound webhook signing secret |
| MSQ_TRIAGE_CALLBACK_SECRET | Callback signing secret configured on that webhook |
| MSQ_BASE_URL | Defaults to https://agents.missionsquad.ai |
| OTLP_LISTEN_ADDR | Defaults to :4318 |
| CALLBACK_LISTEN_ADDR | Defaults to :8443 |
| DB_PATH | Defaults to /data/gateway.db |
| SAMPLE_MAX_EVENTS | Defaults to 50 per service |
| SAMPLE_MAX_WINDOW_SEC | Defaults to 300 seconds from the first sample |

Start the binary with `./bin/ai-security-gateway`. Keep the OTLP port on the collector network. Route the two public callback paths through your HTTPS reverse proxy to the HTTP callback listener. Configure the triage webhook with a callback URL ending in `/callbacks/triage` and the same callback secret as the gateway. The gateway supplies the learning callback URL when it starts each run.

The [collector example](deploy/otel-collector-config.yaml) sends both signals to the debug exporter and the gateway. When integrating an existing Collector, add the gateway exporter alongside the existing exporters for logs and traces.

## Learning workflow contract

The workflow receives a JSON string containing `service` and `sample_events`. Configure its output as a YAML string in the following format. The service name must match the sample. Use normalized event variables and extract only fields needed by the triage workflow. Samples redact credential-like attribute keys recursively. Unstructured log messages can still contain sensitive values.

```yaml
version: "1.0"
service_name: auth-service
filtering:
  include_conditions:
    - severity_number >= 17
    - 'has(attributes["http.status_code"]) && attributes["http.status_code"] in [401, 403, 429]'
  exclude_conditions:
    - 'has(attributes["http.route"]) && attributes["http.route"] == "/healthz"'
extraction:
  fields:
    timestamp: time_unix_nano
    user_id: 'has(attributes["enduser.id"]) ? attributes["enduser.id"] : ""'
    message: body
routing:
  batch_window_seconds: 15
  max_batch_size: 25
```

The gateway persists active configurations, learning run secrets and processed callback IDs in SQLite. Pending samples and triage batches live in memory. Ingestion is best effort when queues fill. Graceful shutdown drains accepted OTLP events and flushes outstanding triage batches. Process crashes can lose in-memory events. Protect the database volume as a secret-bearing resource.

## Verification and delivery

Run `make test` for the race-enabled package and HTTP integration tests, `make vet` for static analysis and `make build` for a CGO-disabled binary. The Go race detector requires CGO for testing. The integration suite uses a local Mission Squad HTTP stand-in and a real SQLite database.

The included GitHub Actions workflow checks pushes and pull requests and publishes Linux amd64 and arm64 images to GHCR on pushes to main and version tags.
