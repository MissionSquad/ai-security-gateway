# Keensoc Edge Gateway

The [Keensoc repository](https://github.com/MissionSquad/keensoc) builds the `keensocd` edge daemon. The Compose service is `keensoc`. The Collector forwards its copy of logs and traces to `http://keensoc:4318`.

## Pair with the Keensoc control plane

For a container deployment add [the paired service](deploy/compose.paired.yaml) to your Collector project. Set `KEENSOC_EDGE_TAG` to a published GHCR version or commit tag, `KEENSOC_API_URL` to the control plane origin and `KEENSOC_GATEWAY_TOKEN` to the one-time value from enrollment. The service pulls `ghcr.io/missionsquad/keensoc` and accepts OTLP at `http://keensoc:4318` on the private network.

Use this mode with a Keensoc API that implements the v1 edge endpoints and an authorized workspace with the required model and execution settings. Register the gateway in that workspace and store its one-time bearer token in your secret manager. Supply the token as `KEENSOC_GATEWAY_TOKEN` and run:

```sh
export KEENSOC_API_URL=https://test.keensoc.ai
export DB_PATH=/data/paired.db
export OTLP_LISTEN_ADDR=:4318
./bin/keensocd
```

Use the matching production or private HTTPS origin for other installations. For a private CA, mount its trust bundle and set `SSL_CERT_FILE`. Redirects are refused. Do not supply the standalone API, webhook or callback settings in paired mode. Keep the OTLP listener private. The daemon opens no callback listener in this mode. Explicit `-preview` still runs offline.

- First startup requires a successful authenticated POST to `/v1/edge/heartbeat`. The SQLite volume belongs to one gateway on one API origin. On rotation, replace the token and restart. A new token must prove the existing binding before receiving any service names. Use a fresh volume to move to another gateway, client or mode. Protect the volume as sensitive operational data.
- Every roughly 30 seconds the daemon reports observed rates, queue loss, hourly dispatch count, interval CEL evaluations and drops for up to 256 services, and applied service revisions. Candidates compile without activation. The next heartbeat reports the revision, digest and result without exposing raw expressions. It checks the SHA-256 digest of approved YAML, compiles CEL, commits a newer revision and swaps the running rule. Rejected changes preserve the last good rule and appear on the following heartbeat. Rollback requires a new higher revision. Relearning samples the service while the last approved rule stays active.
- Samples omit body contents and retain only bounded scalar values for `http.status_code`, `http.response.status_code`, `client.address`, `enduser.id`, `user.id`, `host.name`, `event.type`, `event.outcome` and `service.name`. Attribute values, including user IDs and IPs, may be personal data. Apply upstream redaction where required. CEL evaluates the same projection. Batch output permits `status_code`, `severity_number`, `timestamp`, `source_ip`, `user_id`, `host`, `event_type` and `outcome`.
- Completed samples and batches are written to a SQLite outbox before delivery to `/v1/edge/samples` and `/v1/edge/batches`. Retries retain the same ID and exact bytes until a 202 receipt or permanent validation rejection. A 401 or 403 stops the daemon for operator intervention. Correct access, then restart with the same volume. Monitor logs for retry, overload and rejection errors. HTTP acceptance of OTLP does not guarantee persistence. In-memory items can be lost before flush, and new submissions are dropped if the outbox reaches 1,024 items or 64 MiB of payload. Maximum submission size is 1,900,000 bytes and 1,000 events.
- Use the control plane to inspect receipt processing and verdicts. A receipt only confirms durable acceptance. The gateway does not hold workflow credentials or perform response actions.

## Standalone Mission Squad mode

The gateway helps a security team decide which application events deserve a closer look. It runs alongside your OpenTelemetry Collector, the service that gathers log messages and traces of individual requests. The Collector continues sending those records to your usual monitoring tools and sends a second copy to the gateway. Applications keep serving requests while the gateway reviews that copy in the background.

**When a new service appears**, the gateway collects a small sample of its events. By default, it sends the sample after 50 events or five minutes, whichever comes first. It masks values in fields with names such as `password` or `token`, then sends the sample to a learning workflow in Mission Squad. That workflow returns rules describing what to look for and which details to keep. The gateway checks and saves the rules for that service.

**Once the rules are active**, the gateway checks incoming events locally. For example, a sign-in service might have a rule that skips routine health checks and keeps failed sign-ins. When a sign-in matches, the gateway can extract its time, user ID and source address and send those details to Mission Squad in a small batch. A second workflow reviews the batch and sends back its assessment. The gateway verifies who sent the response and writes the verdict to its own logs, where your team can review it.

**To deploy it**, run one gateway container on the same private network as the Collector and give it a persistent volume at `/data`. That volume lets it remember each service’s rules after a restart. Configure the Collector to send its copy to the gateway on port `4318`. Give the gateway outbound access to Mission Squad, and put an HTTPS reverse proxy or Kubernetes Ingress in front of the callback listener on port `8443`. Publish just `/callbacks/learning` and `/callbacks/triage` there so Mission Squad can return rules and verdicts. Before starting the container, configure the two workflows in Mission Squad and supply their IDs and signing secrets as described below.

## Where the gateway fits

### Hosted Mission Squad

```mermaid
flowchart LR
    app["Your applications or the example sender"] -->|OTLP| collector
    subgraph local["Your monitoring environment"]
        collector["OpenTelemetry Collector"]
        collector -->|Logs, traces and metrics| es[("Elasticsearch")]
        es --> kibana["Kibana"]
        es --> grafana["Grafana"]
        collector -->|Copy of logs and traces| gateway["Keensoc Edge Gateway"]
        gateway -->|Live rules and run state| db[("SQLite volume")]
        ingress["Your HTTPS proxy or tunnel"] -->|Signed callbacks on port 8443| gateway
    end
    gateway -.->|Live mode: learning samples and triage batches| msq["Hosted Mission Squad at agents.missionsquad.ai"]
    msq -.->|Generated rules and triage verdicts| ingress
```

### Self-hosted Mission Squad

With a self-hosting license from Mission Squad, you can point the gateway at an existing Mission Squad installation in your own environment. The example below shows two deployments you operate.

```mermaid
flowchart LR
    subgraph monitoring["Your monitoring deployment"]
        apps["Applications"] -->|OTLP| collector["OpenTelemetry Collector"]
        collector -->|Logs, traces and metrics| es[("Elasticsearch")]
        es --> views["Kibana and Grafana"]
        collector -->|Copy of logs and traces| gw["Keensoc Edge Gateway"]
        gw -->|Rules and run state| db[("SQLite volume")]
        proxy["Gateway HTTPS reverse proxy"] -->|HTTP to port 8443| gw
    end
    subgraph platform["Your licensed Mission Squad deployment"]
        api["Your Mission Squad API"]
        api -->|Learning sample| learn["Schema Architect workflow"]
        api -->|Triage batch| triage["Security Triage workflow or factory"]
    end
    gw -->|Requests to MSQ_BASE_URL| api
    learn -->|Signed rules to /callbacks/learning| proxy
    triage -->|Signed verdict to /callbacks/triage| proxy
```

Set `MSQ_BASE_URL` to the address the **gateway calls**, such as `https://msq.example.com`. Set `PUBLIC_CALLBACK_BASE_URL` to the public HTTPS address **Mission Squad calls back**, such as `https://security-gateway.example.com`. Route both callback paths through that proxy to the gateway. Use the API key, workflow ID, webhook ID, and signing secrets from your licensed installation when configuring the [live Compose override](compose.live.yaml).

## Try the monitoring stack locally

From the root of this repository, start the [Compose example](compose.yaml) with Docker Compose v2. Allow about 6 GB of Docker memory for the monitoring services. The first start downloads the images and builds the gateway from source.

```sh
docker compose up -d
```

The example follows the monitoring reference’s OTLP pipeline. Elasticsearch stores all three signals, Kibana and Grafana read from Elasticsearch, and the Collector also sends logs and traces to the gateway. A one-shot sender submits a failed sign-in from `example-auth`. Its successful exit is expected. The gateway starts in local preview mode and logs the first log and trace it sees for each service. Preview requires no account and sends no telemetry to Mission Squad.

```sh
docker compose logs sample keensoc
curl -s 'http://localhost:9200/logs-observability-default/_count'
```

After the Collector flushes the sample, the count should be at least one. Open Grafana’s Explore view and query **Elasticsearch Logs**, or create a Kibana data view for `logs-observability-default` with `@timestamp` as the time field. The example binds its published ports to loopback for local use. [Grafana](http://localhost:3000) · [Kibana](http://localhost:5601)

To try your own application on the host, point its OTLP HTTP exporter at `http://localhost:4318` or its gRPC exporter at `localhost:4317`. Applications on the Compose network can use the hostname `otel-gateway`. To integrate an existing Collector, copy the `otlphttp/keensoc` exporter and add it alongside your existing exporters in the logs and traces pipelines. [Example Collector configuration](deploy/example/collector.yaml)

### Enable live learning and triage

1. Create the learning workflow and triage webhook in your Mission Squad account. The default API is [hosted Mission Squad](https://agents.missionsquad.ai). For a licensed self-hosted installation, set `MSQ_BASE_URL` to a URL reachable from the gateway container. An installation on the Docker host can use `host.docker.internal` with the installation’s port.
2. Copy `.env.example` to `.env` and enter your API key, IDs, signing secrets, and public HTTPS callback base URL. Configure your HTTPS proxy or tunnel to forward the two callback paths to the Docker host’s loopback port 8443. Configure the webhook’s callback URL as `PUBLIC_CALLBACK_BASE_URL/callbacks/triage`.
3. Start the live configuration and send the sample. The example uses two events to trigger learning. After the learning callback activates the rule, run the sender again to exercise triage for events that match it.

```sh
docker compose -f compose.yaml -f compose.live.yaml up -d
docker compose run --rm sample
docker compose logs -f keensoc
```

Use `docker compose down` to stop the example. Named volumes keep the monitoring data and live gateway state for the next run. The Cloudflare poller and device-specific syslog inputs in the monitoring reference require site credentials or hardware and are outside this OTLP example.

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

Start the binary with `./bin/keensocd`. Keep the OTLP port on the collector network. Route the two public callback paths through your HTTPS reverse proxy to the HTTP callback listener. Configure the triage webhook with a callback URL ending in `/callbacks/triage` and the same callback secret as the gateway. The gateway supplies the learning callback URL when it starts each run.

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

## Docker Hub publishing

The gateway image is built once for Linux amd64 and arm64. To publish the same tags to Docker Hub and GHCR on pushes to `main` and matching `v*` releases, create `missionsquad/keensoc` in Docker Hub and configure these GitHub Actions settings:

| Setting | Type | Value |
| --- | --- | --- |
| `DOCKERHUB_USERNAME` | Variable | Docker ID of the token owner, or `missionsquad` for an organization token |
| `DOCKERHUB_TOKEN` | Secret | Docker Hub access token with pull and push access to `missionsquad/keensoc` |

Without both settings, CI warns and publishes to GHCR only. Invalid credentials or a denied push fail the image job. Pull requests never publish. After publication, verify both architectures with `docker buildx imagetools inspect docker.io/missionsquad/keensoc:$(make version)`.

## Verification and delivery

Run `make test` for the race-enabled package and HTTP integration tests, `make vet` for static analysis and `make build` for a CGO-disabled binary. The Go race detector requires CGO for testing. The integration suite uses a local Mission Squad HTTP stand-in and a real SQLite database.

The included GitHub Actions workflow checks pushes and pull requests and publishes Linux amd64 and arm64 images to `ghcr.io/missionsquad/keensoc` on pushes to main and version tags. Each main build publishes the version reported by `make version` alongside `main` and the commit tag. Set `KEENSOC_EDGE_TAG=0.1.2` in the paired Compose environment for this release.

```sh
docker pull ghcr.io/missionsquad/keensoc:0.1.2
```

Before releasing changed gateway code, update `Version` in `internal/paired/client.go`. A Git tag such as `v0.1.1` must match that value. Rebuilding the same version can replace its Docker tag. Pin a digest for an immutable deployment. The control plane uses a separate image, `ghcr.io/missionsquad/keensoc-api`.

## License

The Keensoc edge gateway is source-available. You may inspect, modify and run it for your own operations, including in a commercial business. Keep Mission Squad’s attribution and identify your changes. Reselling the gateway, bundling it in a product for others, or operating it as a hosted or managed service for customers requires a separate written agreement with Mission Squad. The Mission Squad platform has its own licensing terms. [Full gateway license](LICENSE)

## Local processing measurements

Standalone shutdown logs cumulative `raw_events`, `queued_events` and `queue_lost`
receiver counters. These count normalized events, not requests. A full queue is
reported separately from downstream CEL exclusions; malformed OTLP does not count
as a normalized event. Counters have no service labels and reset on restart.
OTLP success response and preview behavior are unchanged.

Run `go test ./internal/otlp -run '^$' -bench BenchmarkReceiverJSON -benchmem`
for an allocation/throughput baseline of an in-process JSON log receiver fixture.
This includes HTTP request/recorder construction and does not measure a real
network, primary exporter, model, CEL pipeline, tail latency or durable delivery.
Full KS-E08 incident-corpus/exporter acceptance remains pending; no production
throughput or loss claim follows from this microbenchmark. KS-E02 free-text
redaction policy also remains pending; structured nested credential redaction is
covered without enabling paired mode or issuing gateway credentials.

## Follow paired gateway activity

Run `docker compose logs --follow --tail 100 keensoc` or open the Keensoc container logs in Portainer.

- Each successful heartbeat reports the gateway ID, raw events and CEL drops in the last window, cumulative queue losses, active service count and batches dispatched over the last hour.
- Learning logs show a sample queued, a submission accepted, candidate validation, approval applied and relearning. The receipt on acceptance is the same ID logged by the API. HTTP 202 confirms intake only.
- With a compatible API, the next heartbeat can also report the most recent failed workflow, including its receipt, service, failure code and failure timestamp. The daemon suppresses repeats of the same failure during a process lifetime. Several failures between heartbeats can leave only the latest visible here. Use API container logs for each execution and failing agent.
- These entries include service identifiers. They omit telemetry bodies, extracted values, YAML and credentials. Keep container log access restricted to operators.


Gateway 0.1.2 advertises sample simulation support in its heartbeat. When the
control plane attaches the original sanitized sample to a candidate, the gateway
evaluates that candidate without installing it. The validation proof reports
sample counts, matched and failed event indexes and a reason for each event.
Approval is still required before activation. Older control planes can omit
samples and continue using CEL compilation validation.
