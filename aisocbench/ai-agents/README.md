# Private Python inference service

The Node queue owner sends a tenant-authorized evidence snapshot to one of six Python model roles. The Python service makes one bounded, structured model call per invocation, validates citations against the snapshot, and returns the result. The queue owner applies tenant settings, checkpoints each completed escalation stage, records usage, handles retries, and archives the final report in SQLite. Policy execution, case closure, integrations, and credentials used to collect evidence belong to the origin service.

## Run and verify

From the repository root:

```sh
python -B -m unittest discover -s ai-agents/tests -v
docker build -f ai-agents/Dockerfile -t soc-workbench-agent:local .
```

The image runs a non-root Gunicorn service on internal port 8081. Keep this port on the private application network. It supports a read-only root filesystem and a writable tmpfs at /tmp. Use TLS for traffic between hosts. The GitHub release digest identifies the exact build. Health reports process availability. Readiness checks the local presence of model configuration. A successful end-to-end investigation confirms provider reachability and usable credentials.

| Setting | Scope |
| --- | --- |
| SOC_AGENT_ORIGIN | Origin process only. Internal HTTP service address or private HTTPS endpoint. |
| SOC_AGENT_TOKEN_FILE | Both services. Mount the same unique per-environment service credential, 32–512 printable ASCII characters. |
| SOC_AI_MODEL | Provider model identifier approved for the deployment. |
| SOC_MODEL_CATALOG / SOC_MODEL_CATALOG_FILE | Optional shared JSON allowlist of additional model IDs and prices used by the queue owner and agent. Configure at most one source. |
| SOC_AI_BASE_URL | Python only. Approved OpenAI-compatible HTTPS base URL. Defaults to the OpenAI v1 endpoint for configured cloud models. |
| OPENAI_API_KEY_FILE | Python only. Mounted model provider credential for cloud calls. |
| SOC_OLLAMA_URL | Python only. Optional loopback Ollama origin for local investigations. A container's loopback addresses its own network namespace. |
| SOC_AI_PROVIDER | Python only. `vertex` selects Google Vertex AI (OpenAI-compatible endpoint); omit for OpenAI-compatible or Ollama. Setting only GOOGLE_APPLICATION_CREDENTIALS also selects Vertex AI. |
| GOOGLE_APPLICATION_CREDENTIALS | Python only. Service-account JSON key for Vertex AI; the agent mints short-lived OAuth tokens (cloud-platform scope) and refreshes them before expiry. Needs roles/aiplatform.user. |
| GOOGLE_CLOUD_PROJECT / GOOGLE_CLOUD_LOCATION | Python only, for Vertex AI. Project ID (defaults to `project_id` in the key file) and region (`global` by default). SOC_AI_MODEL uses publisher/model form, for example `google/gemini-3.5-flash`. |

Mount only the files the inference service needs. A bare image starts in idle mode and returns HTTP 503 from /ready until a model and service credential are configured. Changing mounted configuration requires restarting this stateless service.

## Service contract

POST /v1/analyze requires a bearer service credential and application/json. The body contains a role (triage, deep, advanced, intel, assistant), an approved model ID and context containing 1–12 evidence records. Each record has a positive integer seq, kind, title and detail. The context may include partial coverage, incident severity, a research query and prior-stage assessments. The response contains summary, findings with recordIds, gaps, partialRecords and measured token usage when supplied by the provider.

The service limits request and response size, redacts recognized credential patterns, declines provider redirects, and makes provider calls using the configured endpoint. It receives no database handle, command executor, browsing tool or action connector. Tenant data remains confined to the individual request. Logs carry trace IDs, status codes and timings. Provider outages yield a retryable error; invalid citations, unsupported models and invalid credentials yield recorded failures at the queue owner.
## Agent registry

The private authenticated GET /v1/registry endpoint lists nine versioned logical roles with instructions, permitted tools, evidence requirements, runtime ownership and execution limits. The inference service uses the registry to construct prompts for five model roles (`triage`, `deep`, `advanced`, `intel`, `assistant`). The supervisor owns stage dispatch, retries and tenant-specific evidence access. A configured model indicates configuration presence. Provider reachability and actual case completion are observed separately. [Model response format](https://docs.ollama.com/capabilities/structured-outputs)
