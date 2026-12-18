# Architecture

An analyst signs in to a tenant-scoped FastAPI origin through the React console. The ingestion worker schedules read-only MCP tools, validates normalized fields and commits the source cursor, deduplication receipt, case, first evidence and queued job in one SQLite transaction. It claims a durable lease before making external requests. The Python inference process receives an evidence snapshot with numeric citation identifiers. Completion of a stage records the report and token usage only while the caller still owns its lease.

```mermaid
flowchart LR
    Analyst --> React --> API[FastAPI]
    API --> DB[(SQLite WAL)]
    Worker -->|approved read tool| SIEM
    Worker -->|matched change evidence| Verifier
    Worker <-->|leases and checkpoints| DB
    Worker -->|bounded snapshot| Python --> Model
    DB --> Notifications --> OnCall
    API -->|authorized SSE and PDF| Analyst
```

A first-line contradiction triggers deeper analysis and persists a conflict which blocks automatic closure. Critical cases continue to the advanced stage. The tested closure policy requires an allowlisted rule, eligible severity, a different verifier origin and source, an exact source-alert ID, entity and rule, and a timely approved change. A model assessment alone cannot satisfy that policy. The pilot leaves external remediation disabled. Independent future storage scaling requires a database migration and multi-writer validation.

Source records are identified by tenant, integration and external ID. Case, evidence and report references include tenant identity. Numbered SQL files under backend/app/migrations define the schema and an application identifier prevents adopting an unrelated database. Query the local /openapi.json contract for route and response schemas. See [worker operations](workers/README.md).

## Metrics

Alert volume counts deduplicated receipts by their source observation date. Critical alerts use the severity of the linked case. Severity distribution counts cases created in the selected UTC date range. Active cases count currently unresolved cases across the tenant. Mean resolution time averages closed_at minus created_at for cases closed during the period. Daily series include empty days. Token totals come from measured model usage. Notification totals reflect the last recorded delivery state for events created in the period.
