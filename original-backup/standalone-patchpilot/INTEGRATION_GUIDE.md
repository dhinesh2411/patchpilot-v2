# Integrating PatchPilot with the existing SOC solutions

PatchPilot is the **remediation arm** of the SOC stack. It does not replace or modify
`aisocbench-main` (the SOC investigation workbench) or `Agentic_SOC-main` (the alert triage &
response console). Both remain untouched and keep their own databases, credentials and ports.
PatchPilot only **reads** from them through read-only collectors, and exposes clean APIs so the
three products can be composed into one closed loop:

```
                    ┌──────────────────────────────────────────────────────────────┐
                    │                    ONE SOC, THREE SPECIALISTS                │
                    └──────────────────────────────────────────────────────────────┘

  DETECT & TRIAGE                 INVESTIGATE & EVIDENCE               REMEDIATE & VERIFY
  Agentic_SOC-main                aisocbench-main                      PatchPilot
  ─────────────────               ────────────────                     ───────────
  alerts → AI workers →           cases / evidence /                   findings → risk score →
  verdict TP/FP/BP,               application registry                policy decision → JIT access →
  containment, ledger             (app scope & criticality)           patch → verify → rollback → audit
        │                                 │                                    │
        │  read-only GET                  │  read-only SQLite (mode=ro)        │
        │  /api/meta, /api/cases          │  application_assets (+ REST base)  │
        └───────────────►  PatchPilot collectors  ◄─────────────────────────────┘
                           (source of business context + posture)
```

## 1. Ports and trust boundaries (current local setup)

| Product | Console | API | Store | How PatchPilot consumes it |
|---|---|---|---|---|
| **PatchPilot** (this repo) | <http://127.0.0.1:8002/> | <http://127.0.0.1:8002/docs> | SQLite `patch-management/data/patchpilot.db` | — |
| **aisocbench-main** | <http://127.0.0.1:4190/> | <http://127.0.0.1:8000> | SQLite `aisocbench-main/data/local/investigations.db` | **read-only** SQLite `?mode=ro` + optional read REST calls |
| **Agentic_SOC-main** | <http://127.0.0.1:5173/> | <http://127.0.0.1:8010> (local dev; `:8000` in its Docker compose) | `Agentic_SOC-main/data/soc.db` | **read-only** `GET /api/meta`, `GET /api/cases` |

Trust rules enforced in code (`backend/app/collector.py`):

- aisocbench SQLite is opened with URI `file:...?mode=ro`; PatchPilot never executes writes against it.
- Agentic SOC is only called with HTTP `GET`; PatchPilot never posts into its case feed.
- No credentials are shared between the three products. Neighbours can be unavailable — collectors
  fail soft (`{"ok": false, "error": ...}`) and the console shows `disconnected`.

Configuration (`.env`, see `.env.example`):

```ini
AISOCBENCH_DB=../aisocbench-main/data/local/investigations.db
AISOCBENCH_API=http://127.0.0.1:8000
AISOCBENCH_TENANT=local
AGENTIC_SOC_API=http://127.0.0.1:8010
```

In Docker Compose, point at the host (`host.docker.internal:8000` / `:8010`) and mount the
aisocbench SQLite file read-only:

```yaml
volumes:
  - ../aisocbench-main/data/local/investigations.db:/neighbours/aisocbench-investigations.db:ro
environment:
  AISOCBENCH_DB: /neighbours/aisocbench-investigations.db
  AISOCBENCH_API: http://host.docker.internal:8000
  AGENTIC_SOC_API: http://host.docker.internal:8010
```

## 2. What is already wired (implemented in this repo)

### 2.1 aisocbench-main → application scope & criticality

`collector.aisocbench_status()` reads `application_assets` from the aisocbench database and exposes
it on `GET /api/integrations` (`neighbours.aisocbench`). `POST /api/pull/aisocbench` (console button
*Integrations → Pull application assets*) upserts each registered application as an asset in
PatchPilot tagged `aisocbench`, mapped as:

| aisocbench `application_assets` | PatchPilot `assets` | Use in PatchPilot |
|---|---|---|
| `tenant_id`, `application_id` | `id = app-{tenant}-{application_id}`, `application_id`, tag `app:{application_id}` | scope key / correlation key |
| `name` | `hostname` (application scope name), `business_unit` | display / ownership context |
| `criticality` | `criticality` | 12-point criticality factor in risk score |
| `environment` (`production`, …) | `environment` | selects the policy boundary (prod vs dev) |
| `host_identifiers`, `authorized_agent_ids`, `aws_account_ids`, `azure_subscription_ids`, `cloud_resource_ids` | available on `GET /api/integrations` payload for mapping | join key for real CMDB/scanner adapters |
| `falcon_cid` | available on the status payload | CrowdStrike scoping |

Live result in this environment (read-only):

```json
{ "connected": true, "counts": {"cases": 0, "evidence": 0, "application_assets": 4},
  "applications": [
    {"application_id": "beh",  "name": "BEH from CrowdStrike", "criticality": "critical", "environment": "production"},
    {"application_id": "chaos-game", "name": "Chaos Game", "criticality": "high", "environment": "production"},
    {"application_id": "upg",  "name": "UPG Payments", "criticality": "high", "environment": "production"},
    {"application_id": "chaos-game-gitlab", "name": "GitLab Server for Chaos Game", "criticality": "high", "environment": "production"}
  ]}
```

The seeded PatchPilot assets already carry matching `application_id` values (`beh`, `upg`,
`chaos-game`, `chaos-game-gitlab`) so the two estates can be joined directly in reports.

### 2.2 Agentic_SOC-main → triage & model context

`collector.agentic_soc_status()` calls `GET {AGENTIC_SOC_API}/api/meta`. `POST /api/pull/agentic-soc`
fetches `/api/meta` + `/api/cases` and stores a snapshot (`meta.agentic_soc_snapshot`) plus an audit
event `ingest.agentic_soc`. The console *Integrations* tab shows connection state, Agentic SOC's own
`llm_mode` (currently `mock` on this machine) and case counts; live result locally: `connected: true`,
`llm: mock`, snapshot stored. (This is Agentic SOC's setting — PatchPilot's own LLM agents require a
configured live provider; see README "LLM agent layer".)

### 2.3 Scanner / MCP ingestion into PatchPilot

Everything that finds vulnerabilities can push normalised findings into PatchPilot:

```http
POST /api/ingest/scanner
Content-Type: application/json

{ "source": "tenable", "payload": { "vulnerabilities": [ { ... } ] } }
```

`source` ∈ `crowdstrike` (Spotlight `resources[]`), `rapid7` (InsightVM `resources[]`), `tenable`
(`vulnerabilities[]`), `generic` (list of `{cve, hostname, os, package, installed_version, cvss,
environment, criticality, exposure}`). `collector.ingest_scanner` then:

1. upserts the asset by hostname (creating it as `scanner-discovered` when new),
2. upserts CVE intelligence (CVSS/EPSS/KEV merged with the catalog),
3. resolves the patch (fixed version, `app` fallback, `patch_available`),
4. dedupes by `(asset, CVE, package)` — re-ingesting the same scan is idempotent,
5. recomputes risk score / priority / SLA with the same scoring engine.

Quick curl:

```bash
curl -s -X POST http://127.0.0.1:8002/api/lab/ingest-demo -H "Content-Type: application/json" -d '{"source":"tenable"}'
curl -s -X POST http://127.0.0.1:8002/api/ingest/scanner -H "Content-Type: application/json" -d '{
  "source":"rapid7",
  "payload":{"resources":[{"vulnerability":{"cve":"CVE-2024-6387","title":"regreSSHion","severity_score":8.1},
             "asset":{"host_name":"web-prod-02","os_name":"Ubuntu 22.04 LTS","environment":"production","criticality":"high","exposure":"internet"},
             "package":"openssh-server","installed_version":"1:8.9p1-3ubuntu0.6"}]}}'
```

## 3. Recommended end-to-end SOC → remediation loop

1. **Detect & triage (Agentic_SOC-main)** — its agents classify alerts (TP/FP/BP), contain where
   allowed and append outcomes to `agent_outcomes.md`. When a verdict implicates a vulnerable
   component or an exploited host, that is remediation demand.
2. **Investigate & scope (aisocbench-main)** — the case dossier provides evidence and the
   application registry gives an authoritative `application_id`, criticality and environment.
3. **Remediate & verify (PatchPilot)** — vulnerability findings (from scanners / Falcon Spotlight
   MCP / an MCP bridge) are scored with that application context, ranked, policy-decided, remediated
   (or human-approved), verified, rolled back if needed, and closed with evidence.
4. **Feed back (integration hooks)** — the audit trail and `finding.verified / finding.closed`
   events are the integration contract for the neighbours: they can be consumed by webhook, SIEM
   or ITSM without PatchPilot ever writing into the neighbour databases.

Suggested responsibility split:

| Question | Owner |
|---|---|
| Is this alert a true positive? What happened on the endpoint right now? | Agentic_SOC-main |
| What is the investigation narrative, evidence timeline and which application owns the asset? | aisocbench-main |
| Which vulnerability must be patched first, by when, and can it be done autonomously? | **PatchPilot** |
| Did the patch actually apply, remain stable, and is the risk retired? | **PatchPilot** |

## 4. Push PatchPilot into the neighbours (optional, explicit, outside this repo)

These are integration recipes for your own adapters. PatchPilot never does this implicitly.

### 4.1 Notify Agentic_SOC-main / aisocbench-main when a finding is verified

Subscribe to PatchPilot's SSE stream (`GET /api/events/stream`) or poll `GET /api/events?after=<id>`
and filter `action = finding.verified | finding.closed | finding.rolled_back`. Example forwarder
(Node):

```js
const es = new EventSource('http://127.0.0.1:8002/api/events/stream');
es.addEventListener('change', (m) => {
  const ev = JSON.parse(m.data);
  if (ev.action === 'finding.verified') {
    // POST to your ITSM ticket, or add a note through the neighbour's own API using ITS own credentials
    console.log('remediated', ev.entityId, ev.detail);
  }
});
```

For aisocbench, an operator-run script can ingest the remediation evidence through its authenticated
`POST /api/ingest` (session cookie + `x-csrf-token` from `/api/session`, `sourceType: "server"`,
`entity: <hostname>`, `message: "PatchPilot verified CVE-… on <hostname>"`). Keep the token in your
own tooling — do not embed aisocbench credentials in PatchPilot. After ingest, aisocbench's own
`STRICT_APPLICATION_SCOPE` / quarantine logic still applies.

### 4.2 CrowdStrike Falcon MCP / Spotlight in production

PatchPilot's Finding shape mirrors Falcon Spotlight (`resources[].cve.*`, `host_info.hostname`,
`apps[].product_name_version`) so a real MCP client (e.g. `falcon-mcp` tools
`falcon_search_vulnerabilities`, `falcon_search_hosts`) can be mapped field-for-field into
`POST /api/ingest/scanner {source: "crowdstrike"}`. Suggested flow:

```
MCP client (read-only scopes) → normalise resources[] → POST /api/ingest/scanner
→ PatchPilot scoring + policy + remediation
```

### 4.3 Exposing PatchPilot to the other agents via MCP

For a future MCP server, wrap the REST API as tools (read-mostly, explicit + audited):

| MCP tool | REST equivalent |
|---|---|
| `patchpilot_list_risks` | `GET /api/risks` |
| `patchpilot_get_dossier` | `GET /api/findings/{id}` |
| `patchpilot_ingest_findings` | `POST /api/ingest/scanner` |
| `patchpilot_request_remediation` | `POST /api/findings/{id}/advance` or `POST /api/runs` |
| `patchpilot_pending_approvals` | `GET /api/approvals?status=pending` |
| `patchpilot_audit_verify` | `GET /api/audit/verify` |

An Agentic SOC or aisocbench agent holding a policy-appropriate token could then request
remediation from PatchPilot. In the default **zero-HITL** mode no human approval exists — requests
are pre-authorised by the deterministic policy engine (hard boundaries such as `reboot_allowed=0`,
`allow_mitigation=0` or an enforced maintenance window still defer). If the optional human approval
gate is switched on (`POST /api/settings {"hitlEnabled": true}` or `PATCHPILOT_HITL=1`), an agent
request can never bypass the approval ceiling or reboot guard — it only queues an item in Approvals.
Runtime autonomy switches are also exposed read-only on `GET /api/settings` and `GET /api/meta`
(`hitlEnabled`, `autopilot`, `autonomy.mode`).

### 4.4 Trivy scanner on another machine

PatchPilot understands Trivy JSON natively (`source: "trivy"`). The scanner host does not need the
PatchPilot codebase — it only needs `trivy` and either Python 3 (for `scripts/trivy_push.py`) or
PowerShell 5+/curl.

```
Trivy host (remote)                                   PatchPilot host (:8002)
────────────────────                                  ───────────────────────
trivy rootfs|image|fs --format json  ─┐
                                      ├─ trivy_push.py ── POST /api/ingest/scanner ──►  normalise CVE rows
existing report.json ────────────────┘   source="trivy"                             create unknown CVE/asset
                                         X-Ingest-Token (optional)                   FixedVersion → patch intel
                                                                                     risk score → policy →
                                                                                     autopilot remediates (zero-HITL)
```

**Step 1 — make PatchPilot reachable from the scanner machine** (the server binds `127.0.0.1` by default)

*Option A — SSH tunnel (nothing exposed, recommended over untrusted networks).* On the Trivy host run
and keep open:

```bash
ssh -N -L 8002:127.0.0.1:8002 user@patchpilot-host
# then push to http://127.0.0.1:8002  (the tunnel forwards to PatchPilot on the server)
```

*Option B — LAN bind.* On the PatchPilot host set a token, then start on all interfaces:

```powershell
cd patch-management
# put PATCHPILOT_INGEST_TOKEN=<long-random-string> in .env  (loaded automatically at startup)
.\scripts\run_local.ps1 -Bind 0.0.0.0
# allow port 8002 only from the scanner host (admin PowerShell):
New-NetFirewallRule -DisplayName "PatchPilot 8002" -Direction Inbound -Protocol TCP -LocalPort 8002 -Action Allow -RemoteAddress <scanner-ip>
```

With `PATCHPILOT_INGEST_TOKEN` set, `POST /api/ingest/scanner` returns `401` unless the caller sends
`X-Ingest-Token: <token>` or `Authorization: Bearer <token>`. (The console and other endpoints have
no login — scope the firewall to the scanner IP, use the tunnel, or front the API with an
authenticated reverse proxy.)

**Step 2 — push from the Trivy machine**

Get the push script from PatchPilot itself (stdlib only, Python 3.8+ — no scp/copy needed):

```bash
mkdir -p ~/patchpilot
curl -sS -o ~/patchpilot/trivy_push.py http://<patchpilot-host>:8002/api/scripts/trivy_push.py   # alias: /trivy_push.py
python3 ~/patchpilot/trivy_push.py --help | head -n 3
```

Then push from the Trivy machine:

```bash
# Linux host: scan the machine's own OS packages with Trivy and push
export PATCHPILOT_INGEST_TOKEN='<token>'
python3 trivy_push.py --url http://patchpilot-host:8002 \
    --hostname web-prod-02 --environment production --criticality high --exposure internet

# container image scan
python3 trivy_push.py --url http://patchpilot-host:8002 --token "$PATCHPILOT_INGEST_TOKEN" \
    --scan-type image --target registry.corp/upg/payments-api:1.4.2 \
    --hostname k8s-payments-01 --environment production --criticality critical --exposure internal

# language-dependency / filesystem scan
python3 trivy_push.py --url ... --scan-type fs --target /opt/app --hostname gitlab-prod --environment production

# reuse an existing report (e.g. from CI:  trivy fs --format json -o report.json .)
python3 trivy_push.py --url ... --report trivy-report.json --hostname reporting-portal --criticality high --exposure internet

# preview without posting
python3 trivy_push.py --report trivy-report.json --dry-run --pretty
```

Useful flags: `--os "Ubuntu 22.04 LTS"` (override OS label), `--ip 10.20.8.23`, `--ignore-unfixed`
(skip CVEs without a fixed version), `--scanners vuln,secret` etc., `--trivy /path/to/trivy`.

**Windows scanner host (PowerShell, no Python needed):**

```powershell
$report = trivy image --format json --quiet --scanners vuln registry.corp/app:1.0 | ConvertFrom-Json
$envelope = @{ asset = @{ hostname = "win-scan-01"; environment = "production"; criticality = "high"; exposure = "internal" }; report = $report }
$body = @{ source = "trivy"; payload = $envelope } | ConvertTo-Json -Depth 25
Invoke-RestMethod -Uri http://patchpilot-host:8002/api/ingest/scanner -Method Post -ContentType 'application/json' `
  -Headers @{ 'X-Ingest-Token' = '<token>' } -Body $body
```

Or push an already-saved `trivy.json`:

```powershell
$envelope = @{ asset = @{ hostname = "win-scan-01"; environment = "production"; criticality = "high" }; report = (Get-Content trivy.json -Raw | ConvertFrom-Json) }
$body = @{ source = "trivy"; payload = $envelope } | ConvertTo-Json -Depth 25
Invoke-RestMethod -Uri http://patchpilot-host:8002/api/ingest/scanner -Method Post -ContentType 'application/json' -Body $body
```

**What PatchPilot does with the report**

- Accepts either the raw `trivy … --format json` document (hostname = `ArtifactName`) or the
  envelope `{"asset": {hostname, os, environment, criticality, exposure, ip}, "report": <raw>}` —
  the envelope is recommended, especially for `trivy rootfs /` where `ArtifactName` is just `/`.
- Keeps CVE-style IDs (`CVE-YYYY-NNNN`; vendor advisories/GHSA-only rows are skipped), maps
  `PkgName` / `InstalledVersion` / `Severity` / max `CVSS.*.V3Score` (falls back to V2 / severity
  estimate), classifies `Class: lang-pkgs` as `app` and `os-pkgs` by distro type (ubuntu/debian→`apt`,
  redhat/rocky/alma/amazon/fedora→`dnf`, centos→`yum`, alpine→`apk`, …).
- Creates the asset if the hostname is new, creates missing CVE intelligence rows, deduplicates by
  `(host, CVE, package)` (re-pushing the same report is idempotent).
- If the catalog has no patch for `(CVE, package, manager)`, the report's **`FixedVersion`** is
  registered as a patch-intel entry (`source: scanner:trivy`) so the finding is not treated as
  "no vendor patch" — it becomes patchable and flows through policy → autopilot → verify.
- Findings arrive `open` / un-decided; with **Autopilot ON (default)** they are scored and remediated
  automatically within seconds; otherwise click **Run full remediation** or advance individually.

**Schedule it** — Linux cron example (`crontab -e`): `*/30 * * * * /usr/bin/python3 /opt/patchpilot/trivy_push.py --url http://patchpilot-host:8002 --hostname web-prod-02 --environment production --criticality high --exposure internet >> /var/log/patchpilot-trivy.log 2>&1`.
Windows Task Scheduler: run the PowerShell block above every N minutes.
For sandbox-classification of a new host you can also use `trivy fs` inside CI on build artifacts and
push with the artifact's owning hostname (e.g. `reporting-portal`).

**Verify the loop**

```powershell
Invoke-RestMethod http://127.0.0.1:8002/api/findings?search=web-prod-02
Invoke-RestMethod http://127.0.0.1:8002/api/overview    # open / awaiting / verified counters
```

The console **Integrations → Lab controls → Ingest demo Trivy scan** button reproduces the full path
locally (adds `payment-api-03` with 3 Trivy findings, including an `express` CVE whose
`FixedVersion` becomes a dynamic patch).

### 4.5 Real patching of the Linux (Trivy) host over SSH — end to end

With the real transport (`backend/app/remote.py`) PatchPilot actually runs `apt-get`/`dnf`/`yum`/`apk`
on the target over SSH, verifies the installed version, restarts the affected service and can roll
back by reinstalling the recorded pre-patch version. Only hosts listed in `secrets/targets.json` are
touched; the demo estate stays simulated.

**A. One-time preparation on the Linux machine** (as root / sudo user):

```bash
# 1) SSH server + a dedicated least-privilege patch account (or reuse an existing sudo user)
sudo apt-get update && sudo apt-get install -y openssh-server
sudo useradd -m -s /bin/bash patchpilot

# 2) Give PatchPilot's public key access (generate the key on the Windows PatchPilot host first)
sudo mkdir -p /home/patchpilot/.ssh && sudo chmod 700 /home/patchpilot/.ssh
# paste the contents of the PatchPilot public key (web-prod-02_ed25519.pub) here:
sudo sh -c 'echo "<PUBLIC_KEY>" >> /home/patchpilot/.ssh/authorized_keys && chown -R patchpilot:patchpilot /home/patchpilot/.ssh && chmod 600 /home/patchpilot/.ssh/authorized_keys'

# 3) Non-interactive sudo for exactly the commands the transport runs (no password prompt)
# easiest: PatchPilot serves a one-shot onboarding script (creates the user, key, sudoers, sshd, tests push):
#   curl -sS -o /tmp/linux_setup.sh http://10.237.1.15:8002/api/scripts/linux_setup.sh
#   sudo bash /tmp/linux_setup.sh "ssh-ed25519 AAAA...<PatchPilot public key> patchpilot-real-transport" http://10.237.1.15:8002
#
# or write the sudoers rule manually. Note SETENV on apt-get (so DEBIAN_FRONTEND=noninteractive is accepted)
# and /usr/bin/id (used by the read-only sudo probe); only the listed commands are allowed, no wildcard:
cat <<'EOF' | sudo tee /etc/sudoers.d/patchpilot
patchpilot ALL=(root) NOPASSWD: SETENV: /usr/bin/apt-get
patchpilot ALL=(root) NOPASSWD: /usr/bin/dpkg-query, /usr/bin/dnf, /usr/bin/yum, /usr/bin/rpm, /usr/bin/apk, /usr/bin/systemctl, /bin/systemctl, /usr/bin/id
EOF
sudo chmod 440 /etc/sudoers.d/patchpilot
sudo visudo -cf /etc/sudoers.d/patchpilot        # must print "parsed OK"
# (Debian/Ubuntu; on RHEL-family adjust paths - the onboarding script resolves them automatically)
# verify:  sudo -u patchpilot sudo -n id -un   -> root
```

Notes: Debian/Ubuntu paths above (`/usr/bin/apt-get`); adapt for RHEL-family (`/usr/bin/dnf`, `/usr/bin/rpm`).
If you prefer password-based sudo instead of NOPASSWD, put the sudo password in a file and set
`"sudoPasswordFile"` in the target (the transport then uses `sudo -S`). Make sure the Linux firewall
allows TCP 22 **from the PatchPilot host** (`10.237.1.15`).

**B. One-time preparation on this Windows (PatchPilot) machine:**

```powershell
cd C:\Users\2636676\Downloads\patch-management
# after the Linux onboarding script has run, register the host (keyscan + targets.json + probe) in ONE command:
.\scripts\add_linux_target.ps1 -HostAddress <LINUX_IP> -Hostname <LINUX_HOSTNAME>
```

<details><summary>Manual equivalent (what the helper does)</summary>

New-Item -ItemType Directory -Force secrets | Out-Null

# 1) generate a dedicated key pair for PatchPilot (private key stays here, never leaves this folder)
ssh-keygen -t ed25519 -N '""' -f secrets\trivy-host_ed25519 -C "patchpilot"
Get-Content secrets\trivy-host_ed25519.pub        # <- paste this into the Linux step A.2 above

# 2) record the Linux host key (strict host-key verification)
ssh-keyscan -H <LINUX_IP> 2>$null | Out-File -Encoding ascii secrets\known_hosts

# 3) add the target entry: secrets\targets.json  (use the real Linux hostname + IP)
@'
{
  "<LINUX_HOSTNAME>": {
    "protocol": "ssh", "host": "<LINUX_IP>", "port": 22, "username": "patchpilot",
    "privateKeyFile": "C:/Users/2636676/Downloads/patch-management/secrets/trivy-host_ed25519",
    "useSudo": true,
    "knownHostsFile": "C:/Users/2636676/Downloads/patch-management/secrets/known_hosts"
  }
}
'@ | Set-Content -Encoding UTF8 secrets\targets.json

# 4) read-only probe first (connects, prints hostname/OS/pkg manager, checks sudo -n; changes NOTHING)
.\.venv\Scripts\python.exe scripts\check_targets.py --list
.\.venv\Scripts\python.exe scripts\check_targets.py --hostname <LINUX_HOSTNAME>
#    expected: OK   [ssh] <host> ... sudo -n works: True
```

</details>

`secrets/targets.json` is read on every job — no restart needed. `PATCHPILOT_TRANSPORT=auto` (default)
means this host (and only configured hosts) uses the real transport; everything else stays simulated.
`GET http://127.0.0.1:8002/api/transport` (or Integrations tab → *Execution transport*) shows the
configured targets and whether their secrets are ready.

**C. Let it really patch:**

1. On the Linux machine push the Trivy scan (steps 1–4 above with `--hostname <LINUX_HOSTNAME>`).
   Use the exact hostname that keys the targets file.
2. PatchPilot scores the findings; autopilot (zero-HITL, default) picks them up within ~6 s.
   For a configured target the job runs with `execution_mode=real` and executes on the host:
   - **precheck:** SSH session, `dpkg-query` installed version, `apt-get -s --only-upgrade` candidate ≥
     fixed version, disk space, `systemctl cat` restart unit, systemd state; old version recorded.
   - **execute:** `sudo -n apt-get update -qq`, `sudo -n apt-get install -y --only-upgrade <pkg>` (or
     `dnf upgrade` / `yum update` / `apk upgrade`), optional `systemctl restart <svc>`. A lock or
     repository outage is classified transient and retried up to the policy `retry_limit`.
   - **verify:** installed version compared to the fixed version with real dpkg/rpm ordering,
     package state, `systemctl is-active <svc>`, systemd state, reboot-required flag. `post_scan` /
     `posture` are marked **skipped** (the next Trivy push is the independent re-scan).
   - **rollback (automatic on failed verify):** `apt-get install -y --allow-downgrades <pkg>=<old>`
     (or `dnf downgrade`), restart, re-check → finding `rolled_back` + incident + fallback.
   - **Never:** reboots the host (the job records `reboot_required`), never patches application
     components (npm/pip/jar findings fail precheck as `unsupported_component` — deploy those via CI).
3. Watch it in the console: **Vulnerabilities → finding dossier → Execution & recovery** shows the job
   with a green `REAL transport` badge, the exact commands, exit codes, the 8 verification checks
   (skipped ones greyed) and rollback evidence. The audit trail records every stage
   (`job.precheck`, `job.execute`, `job.verify`, `job.succeeded` / `job.rollback`).

**D. Windows targets (WinRM, optional):** enable WinRM (HTTPS 5986 or HTTP 5985 with NTLM/Kerberos) on
the Windows server, add a `winrm` entry to `secrets/targets.json` with `passwordFile`, probe with
`check_targets.py`, and push findings whose target is a KB (`KB5041585`). Execution uses the Windows
Update COM API to search/download/install that KB, verifies via `Win32_QuickFixEngineering`/`Get-HotFix`,
and rollback uninstalls with `wusa /uninstall /kb:<n>`.

**E. Safety knobs:** `PATCHPILOT_TRANSPORT=simulated` disables all real execution instantly;
`PATCHPILOT_TRANSPORT=real` requires every asset to be configured; deleting a target entry returns that
host to the simulated path; `PATCHPILOT_APT_UPDATE_BEFORE=0` skips `apt-get update` if you mirror repos;
`PATCHPILOT_REAL_COMMAND_TIMEOUT` bounds package operations. Every real run is still governed by the
deterministic policy engine, zero-HITL/approval mode and the hash-chained audit log.

## 5. Verification checklist (integration health)

```powershell
# PatchPilot sees both neighbours (read-only)
Invoke-RestMethod http://127.0.0.1:8002/api/integrations | Select-Object -ExpandProperty neighbours

# Pull application assets from aisocbench (adds 4 tagged assets, idempotent)
Invoke-RestMethod -Method Post http://127.0.0.1:8002/api/pull/aisocbench

# Pull the Agentic SOC case snapshot
Invoke-RestMethod -Method Post http://127.0.0.1:8002/api/pull/agentic-soc

# Push a synthetic scanner finding and watch it get ranked
Invoke-RestMethod -Method Post http://127.0.0.1:8002/api/lab/ingest-demo -Body '{"source":"tenable"}' -ContentType 'application/json'

# Confirm the neighbour stores were not modified by PatchPilot
(Get-Item ..\aisocbench-main\data\local\investigations.db).LastWriteTime
```

The live console checks are on the **Integrations** tab (neighbour cards + lab controls).

## 6. Security notes

- Neighbour access is least-privilege by construction: file-read only, HTTP GET only.
- Demo RCE action (`POST /api/lab/rce/execute`) is a **simulated containment record** written only to
  PatchPilot's audit log — it makes no endpoint call and does not touch Agentic SOC or aisocbench.
- When adding write-back integrations, keep their credentials in the caller's domain, prefer
  per-integration tokens, and never pass PatchPilot tokens or host leases into prompts or neighbour DBs.

## 7. Roadmap for tighter coupling

1. **MCP server for PatchPilot** (section 4.3) so Agentic SOC workers can request remediation directly.
2. **Webhook subscriptions** (`finding.verified`, `finding.rolled_back`, `approval.requested`) to
   create/close ITSM tickets and append evidence to aisocbench cases.
3. **Shared correlation key**: carry `application_id` from aisocbench into scanner payloads (already
   stored on PatchPilot assets) so exposure/criticality stay consistent across all three products.
4. **CISO reporting merge**: aisocbench's CISO report + PatchPilot's executive report share MTTR /
   risk-reduction semantics and can be rendered together.
