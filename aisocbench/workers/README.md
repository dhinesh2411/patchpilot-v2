# Investigation supervisor

Run the API migrations before starting the worker. Use the same host-local volume and SOC_DB file as the API. The worker process continuously polls each operator-configured read tool and claims durable investigation work, including while every browser is closed. Each alert receipt is unique per tenant, source and external ID. Receipt, case, evidence, queue and checkpoint writes commit together.

## Source configuration

SOC_WORKER_SOURCES_FILE points to a private JSON array. Each entry specifies tenant, source, HTTPS endpoint, approved tool name, optional fixed args, optional tokenFile, and optionally the approved tool fingerprint. Register only tenant-authorized endpoints using independent read-only credentials. The request destination is fixed, redirects are rejected, and tool input must satisfy the advertised schema. A tool without a read-only annotation or with a destructive annotation is refused. Only HTTP loopback endpoints can be used without TLS.

The tool returns an object with an items array and an optional cursor. Rows must supply externalId, entity, rule, title, detail, severity and observedAt. Field names can be overridden with a mapping object using dot paths. Timestamps use ISO dates or epoch seconds. Severity must be low, medium, high or critical. The provider must supply a stable forward checkpoint for incremental polls, or return a bounded replay window. The worker retains the last committed cursor and retries failures with bounded backoff. Default polling interval is 60 seconds.

The optional verify binding specifies a second read tool, separate endpoint origin and source name. It takes externalId, entity and rule. Closure requires a matching `authorized_change` record with `changeId`, or a `detection_error` record with `reviewId` when the rule is listed in both `allowClosureFor` and `allowFalsePositiveFor` (closing with verdict `false_positive`), plus an independent source and recent Unix-second observedAt at or after the alert. Only tenant-allowlisted rules on low/medium severity alerts qualify. An unresolved contradictory finding prevents closure. All other cases escalate. Each fresh occurrence starts its own verification history, with related occurrences within seven days cross-linked in the timeline.

### HTTP polling

Set `SOC_INGEST_POLL_URL` to poll a JSON HTTP endpoint (`https:` or loopback `http:`) on a 60-second interval using optional `SOC_INGEST_POLL_TOKEN` or `SOC_INGEST_POLL_TOKEN_FILE` (Bearer auth), `SOC_INGEST_POLL_TENANT` (default `default`), and `SOC_INGEST_POLL_SOURCE` (default `http-ingest`). Sources in `SOC_WORKER_SOURCES_FILE` can also set `type: "http"` with `endpoint` and optional `token`/`tokenFile`. HTTP responses are normalized across website, server, auth, cloud, and firewall log shapes, with secrets redacted and HTTP errors failing closed.

Set SOC_AGENT_ORIGIN, SOC_AGENT_TOKEN_FILE and SOC_AI_MODEL to use the private Python inference service. Leases expire after 90 seconds. Four interrupted attempts move a stage to dead-letter and escalate the case. Stage transitions are guarded by lease ownership, and each successful report commits atomically with its next stage. Each provider result is checked for supporting citations. Worker health listens on localhost:4174. Inspect collector_state, work, model_usage and the case timeline on the authenticated origin to diagnose failures. A failed provider call never closes a case.

## Acceptance checks

Run npm ci and npm test in this directory. The suite starts actual MCP HTTP servers serving controlled records. To include real local inference, set REHEARSAL_MODEL and REHEARSAL_OLLAMA before running the same suite. For the developer console, provision one new tenant named exercise in an isolated rebuild database, set SOC_DB to that file, and execute node exercise/run.mjs with the rehearsal variables. This creates a labeled training case through the SDK transport and records the real model output.

The application only invokes the configured read tools. Write connectors, provider-side remediation and ticket closure are outside this investigation service. Live customer acceptance requires the approved customer endpoint, read permissions and real source mappings. [MCP tool contract](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

### Source-provided ATT&CK mapping

An alert may include a `techniques` string or array of Enterprise ATT&CK IDs. Set `mapping.techniques` to a dotted source field such as `detection.technique_ids` when needed. The collector trims and uppercases candidate IDs, caps the field at 16 unique IDs and persists catalog matches in the same transaction as the source evidence. An unrecognized value leaves the original alert available for investigation. Technique names and URLs are taken from the catalog shipped in migration 008. Historical evidence acquires no inferred mappings. Case detail returns the original evidence ID alongside each resolved technique.

