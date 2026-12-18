# PatchPilot v2 — Live Setup, Multi-Scanner & Configuration Guide

This is the one-time setup/configuration guide for PatchPilot v2. v2 is the complete copied stack:
the aisocbench frontend + backend + worker + ai-agents (under `aisocbench/`) plus the agentic PatchPilot
backend (`app/`, port 8012) that powers the Patch Management screen. It applies to **any real
environment** — lab, staging or production-like. Nothing is simulated: discovery, scanners, patching,
Docker, Kubernetes, Windows Update and GitHub/GitLab calls are real.

> Scope: everything runs from `patchpilot-v2` only; the original `aisocbench-main` and `patchpilot`
> folders and their services are never modified. Start/stop the v2 stack with `.\start_v2.ps1` /
> `.\stop_v2.ps1`. The v2 console is http://127.0.0.1:4290/ (login `admin@example.test` /
> `SocAdmin@2026!`). `config.yaml`, `secrets/`, `data/` are local (git-ignored in `.gitignore`).

---

## 1. How dry-run works (not lab-only)

`dryRun` is an environment-agnostic harness switch, not a lab mode. With `dryRun: true` (or
`run.py run --dry-run`) agents execute **real read-only work** — SSH/WinRM discovery, Docker/K8s
inspection, Trivy/Grype/OSV/Nuclei scans, CI repo inspection, knowledge-graph building and LLM
planning — while the tool registry intercepts every **mutating** tool and returns
`{"dryRun": true, "wouldCall": "...", "arguments": ...}`. You can run it against any live environment
you are about to change; the default is always live (`dryRun: false`, `mode: live`).

---

## 2. Recommended topology

| Target id | Kind | Spec | Purpose |
|---|---|---|---|
| `lab-linux-infra-01` | `linux` | Ubuntu 22.04/24.04, 2 vCPU / 4 GB / 30 GB | nginx + PostgreSQL + Redis with older OS package versions; rootfs/Grype/OSV scans; real `apt` upgrade + service health |
| `lab-web-01` | `docker-host` | Ubuntu 22.04, 2–4 vCPU / 4 GB / 30 GB | Docker Engine running old OWASP Juice Shop (+ optional old nginx); Trivy/Grype image scans + Nuclei web scan; container redeploy + restore |
| `lab-k8s-01` | `kubernetes` | Ubuntu 22.04, 4 vCPU / 8 GB / 40 GB | k3s with old Juice Shop + old nginx Deployments; Trivy k8s + Nuclei; image rollout/undo/readiness/logs |
| `lab-win-01` | `windows` | Windows Server 2019/2022 VM, 2 vCPU / 4 GB / 40 GB | WinRM HTTPS, paused Windows Update with pending security KB; COM install/verify/uninstall |
| GitHub repo | CI | GitHub.com | Lab app repo with old lockfile + `.github/workflows/ci.yml`; PR/checks/merge/workflow dispatch |
| GitLab project | CI | gitlab.com or self-hosted | Same repo + `.gitlab-ci.yml`; MR/pipeline/merge |

**Minimal option:** one Ubuntu 22.04 VM (4 vCPU / 8 GB / 60 GB) with Docker Engine + k3s + Juice Shop
workloads + nginx/postgres/redis, plus one Windows VM.

**Network requirements** (PatchPilot host → targets / internet): Linux SSH 22, Windows WinRM HTTPS
5986, service probe ports (e.g. 3000, NodePorts, 80), outbound HTTPS 443 for GitHub/GitLab/LLM/registry;
targets need outbound access to package repos / container registry.

Use an isolated lab network, snapshot every VM before live runs, and keep lab credentials separate
from production. PatchPilot v2 has no approval/policy gate by design — the target boundary is the
safety boundary.

---

## 3. Access requirements (SSH / WinRM / other)

| Target kind | Required access | Notes |
|---|---|---|
| `linux` | **OpenSSH** key (preferred) or password; `sudo` NOPASSWD or `sudoPasswordFile` | No agent on target. Package manager required for patching. |
| `windows` | **WinRM HTTPS** (port 5986, NTLM/negotiate) with local admin password file/env | No SSH, no agent: built-in PowerShell + Microsoft.Update COM API. |
| `docker-host` | **OpenSSH** to Docker host | `docker` CLI usable by SSH user. Docker tools run over SSH; no extra daemon/port/agent. |
| `kubernetes` | **OpenSSH** + readable kubeconfig on target (`kubeconfigFile`, e.g. `/home/patchpilot/.kube/config`) | `kubectl` on target; all k8s tools run over SSH. |
| CI | GitHub/GitLab API tokens only (no SSH) | GitHub scopes: Contents, Pull requests, Workflows, Actions R/W. GitLab: `api`, `read_repository`, `write_repository`. |

There is no mandatory special agent or tunnel beyond these native paths. `run.py init-keys` and
`run.py doctor --fix` automate SSH key + host-key setup. If a target cannot use SSH or WinRM, it is not
supported today (agent-based or cloud-API transports are not implemented).

---

## 4. Prepare the PatchPilot host

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# LLM key (file or env var)
New-Item -ItemType Directory -Force secrets | Out-Null
Set-Content -Encoding ascii secrets\llm.key "your-opencode-api-key"
```

Install the scanner binaries you plan to run **locally** on this host (or install them on targets and
set `target.scannerPaths` so agents execute them over SSH — see section 6):

* **Trivy** (Windows): download the Windows 64-bit zip from Trivy GitHub Releases, extract
  `trivy.exe` (e.g. `C:\Tools\trivy\trivy.exe`), add to PATH or set `scanner.trivyPath`.
* **Grype** / **OSV-Scanner** / **Nuclei**: for local Windows execution download their Windows
  release binaries; for Linux targets use the Linux install commands in section 6, which is the
  recommended layout for the lab.
* `ci_sandbox_run` runs commands like `npm install`, `npm ci`, `pip-compile` on this host: ensure
  `node`, `npm`, `python`, `pip` are on the PATH of the shell that starts PatchPilot v2 (on this
  machine Node is under `%LOCALAPPDATA%\Programs\nodejs`, Python under
  `%LOCALAPPDATA%\Programs\Python\python312`).

---

## 5. Prepare Linux / Windows / K8s targets

### 5.1 Common Ubuntu setup (all Linux VMs)

```bash
sudo apt-get update
sudo apt-get install -y openssh-server python3 curl ca-certificates

sudo adduser --disabled-password --gecos "" patchpilot
sudo mkdir -p /home/patchpilot/.ssh && sudo chmod 700 /home/patchpilot/.ssh
# paste the public key generated by: run.py init-keys -c config.yaml (prints each target's public key)
echo "<PATCHPILOT_PUBLIC_KEY>" | sudo tee -a /home/patchpilot/.ssh/authorized_keys
sudo chown -R patchpilot:patchpilot /home/patchpilot/.ssh
sudo chmod 600 /home/patchpilot/.ssh/authorized_keys

echo 'patchpilot ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/90-patchpilot-lab
sudo chmod 440 /etc/sudoers.d/90-patchpilot-lab

sudo sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo systemctl restart ssh
```

On the PatchPilot host:

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2
.\.venv\Scripts\python.exe run.py validate-config -c config.yaml
.\.venv\Scripts\python.exe run.py init-keys -c config.yaml       # creates secrets\<target>_ed25519 + .pub
.\.venv\Scripts\python.exe run.py doctor -c config.yaml --fix    # fetches SSH host keys into knownHostsFile
```

`doctor` prints actionable hints for anything failing and exits non-zero when a required check fails.
Add `--llm-ping` for a live LLM probe, `--json` for machine output, `--no-network` for config/secret
checks only.

### 5.2 `lab-linux-infra-01` (infra OS packages)

```bash
sudo apt-get install -y nginx postgresql redis-server
```

Make 2–3 packages genuinely outdated:

* **Option A (recommended):** install older `.deb` builds from `https://snapshot.ubuntu.com/ubuntu/`
  for an older `jammy` timestamp, e.g.:
  ```bash
  sudo apt-get install --allow-downgrades -y nginx=<old-version> openssl=<old-version> libssl3=<old-version>
  sudo apt-mark hold nginx openssl libssl3
  ```
* **Option B:** start from an old Ubuntu cloud image not updated for months and run `apt-get update`
  only (no upgrade) so the repo has newer fixed candidates.

Confirm lab state:

```bash
apt-cache policy nginx openssl | grep -E 'Installed|Candidate'   # Installed older than Candidate
trivy rootfs --format json --quiet --scanners vuln / -o /tmp/trivy-rootfs.json
```

Health endpoint for verification: `http://10.20.50.11/` (nginx default page); PostgreSQL/Redis via
service state and `tcp_probe 10.20.50.11:5432`.

### 5.3 `lab-web-01` (Docker + old OWASP Juice Shop)

```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker patchpilot      # re-login after
docker ps
docker run -d --restart unless-stopped --name juice-shop -p 3000:3000 bkimminich/juice-shop:<old-tag>
docker inspect --format '{{index .RepoDigests 0}}' bkimminich/juice-shop:<old-tag>
trivy image --format json --quiet --scanners vuln bkimminich/juice-shop:<old-tag> -o /tmp/juice-shop.json
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/
```

Pick an older Juice Shop tag verified to show CRITICAL/HIGH npm CVEs in Trivy, Grype and OSV (do not
assume a tag — verify with the scan commands). Optionally run an old `nginx:<old-tag>` on port 8080.

The agents remediate Juice Shop via `docker_update_container_image` with a newer tag / rebuilt image
from the CI repo, probe `GET :3000/`, inspect health/logs, re-scan, and can call
`docker_restore_container` with the returned rollback handle if verification fails.

### 5.4 `lab-k8s-01` (k3s)

```bash
curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--write-kubeconfig-mode 644" sh -
sudo mkdir -p /home/patchpilot/.kube
sudo cp /etc/rancher/k3s/k3s.yaml /home/patchpilot/.kube/config
sudo chown -R patchpilot:patchpilot /home/patchpilot/.kube
# set target.kubernetes.kubeconfigFile: /home/patchpilot/.kube/config (or grant read access to /etc/rancher/k3s/k3s.yaml)

kubectl create namespace lab
kubectl -n lab create deployment juice-shop --image=bkimminich/juice-shop:<old-tag>
kubectl -n lab expose deployment juice-shop --port=3000 --type=NodePort --name=juice-shop
kubectl -n lab create deployment legacy-nginx --image=nginx:<old-tag>
kubectl -n lab expose deployment legacy-nginx --port=80 --type=NodePort --name=legacy-nginx
kubectl -n lab get deploy,pods,svc -o wide
```

Put the reachable NodePort URLs into config `services` (`http://10.20.50.13:<nodeport>/`).

### 5.5 `lab-win-01` (Windows Server + WinRM + pending KB)

1. Create a Windows Server 2019/2022 Evaluation VM (or existing lab VM), snapshot it, create local
   admin `patchpilot` with a strong password saved to `secrets\lab-win-01.pw` (single line).
2. Elevated PowerShell on the VM:

```powershell
Enable-PSRemoting -Force
$cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbprint $cert.Thumbprint -Force
New-NetFirewallRule -DisplayName 'WinRM HTTPS 5986' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
Test-WSMan -ComputerName localhost -UseSSL -Port 5986 -Authentication Negotiate
```

3. Pause automatic updates (`sconfig` → option 5), avoid recent cumulative updates, and confirm a
   pending update via the same COM API PatchPilot uses:

```powershell
$s = New-Object -ComObject Microsoft.Update.Session
$searcher = $s.CreateUpdateSearcher()
$res = $searcher.Search("IsInstalled=0 and Type='Software'")
$res.Updates | ForEach-Object { [pscustomobject]@{ Title=$_.Title; KB=@($_.KBArticleIDs) -join ','; Severity=$_.MsrcSeverity } }
```

4. Optional HTTP health service: install IIS (`Install-WindowsFeature Web-Server -IncludeManagementTools`)
   for `url: http://10.20.50.14:80`; otherwise remove that `services` entry and rely on
   `windows_verify_kb` + service checks. Windows updates often need a reboot — PatchPilot never
   reboots; it reports `rebootRequired` and verifies KB presence/service health.

Verify WinRM with the v2 code (uses same config values):

```powershell
.\.venv\Scripts\python.exe -c "from app.config import load_config; from app.tools.winrm import WinRMTransport; c=load_config('config.yaml'); t=c.target('lab-win-01'); print(WinRMTransport(c).run_ps(t, '(Get-CimInstance Win32_OperatingSystem).Caption')['stdout'].strip())"
```

---

## 6. Configure the scanner systems

PatchPilot v2 normalises **four real scanner families + generic import**. Configure paths locally
and/or per target; the agents decide which scanner fits each asset (overview via
`scanner_capabilities`). For the recommended lab layout, install the scanners on each Linux target
and list their paths under `target.scannerPaths` so scans execute over SSH on the target.

### 6.1 Trivy — containers, Linux rootfs, Kubernetes
*Covers:* OS packages (apt/rpm/apk), language packages in images (npm/pip/jar/...), k8s workloads.
Install on each Linux target:
```bash
sudo apt-get install -y wget apt-transport-https gnupg lsb-release
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo gpg --dearmor -o /usr/share/keyrings/trivy.gpg
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install -y trivy
trivy --version
```
Config: `scanner.trivyPath` (default `trivy`) or `target.trivyPath` / `target.scannerPaths.trivy`.
Agents use: `trivy_scan_image`, `trivy_scan_host`, `trivy_scan_k8s`.

### 6.2 Grype (Anchore) — container images / filesystem directories
*Covers:* image and dir scans (deb/rpm/apk, npm/pip/go/maven/cargo/...), related CVEs, fix versions, locations.
```bash
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sudo sh -s -- -b /usr/local/bin
grype --version
grype bkimminich/juice-shop:<old-tag> -o json | head -c 400
```
Config: `scanner.grypePath` (default `grype`) or `target.scannerPaths.grype`.
Agents use: `grype_scan_image`, `grype_scan_dir` (dir spec passed as `dir:<path>`).

### 6.3 OSV-Scanner — source repositories / dependency lockfiles
*Covers:* `package-lock.json`, `requirements.txt`, `go.mod`, `pom.xml`, `Cargo.lock`, etc.; OSV IDs
with CVE aliases, CVSS vectors, fixed versions.
```bash
# binary release (choose latest Linux amd64 asset from GitHub Releases)
OSV_VER=v2.0.0   # replace with the current release you downloaded
curl -sSL -o osv-scanner "https://github.com/google/osv-scanner/releases/download/${OSV_VER}/osv-scanner_linux_amd64"
sudo install -m 0755 osv-scanner /usr/local/bin/osv-scanner
osv-scanner --version
# or with Go: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
```
Config: `scanner.osvPath` (default `osv-scanner`) or `target.scannerPaths.osv`.
Agents use: `osv_scan_dir(target_id=..., path="/path/to/checkout")` (PatchPilot tries both OSV v2
`scan source` and v1 flag shapes automatically). To scan GitHub/GitLab lab repos, either check out
the repo onto `lab-linux-infra-01` (e.g. `/opt/apps/juice-shop`) and scan that path, or run
`ci_sandbox_run` with OSV locally — and/or import CI reports with `run.py import-scan --scanner osv`.

### 6.4 Nuclei (ProjectDiscovery) — live web applications / APIs
*Covers:* live Juice Shop / nginx / web endpoints; template/CVE detection, matched URLs, severity,
CVSS, extracted results.
```bash
# binary release (choose latest Linux amd64 asset from GitHub Releases), e.g.:
NUCLEI_VER=v3.3.10   # replace with the current release you downloaded
curl -sSL -o nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/${NUCLEI_VER}/nuclei_${NUCLEI_VER}_linux_amd64.zip"
sudo apt-get install -y unzip && unzip -o nuclei.zip nuclei -d /tmp/nuclei && sudo install -m 0755 /tmp/nuclei/nuclei /usr/local/bin/nuclei
nuclei -version
sudo nuclei -update-templates      # templates live under ~/.local/nuclei-templates or /root/nuclei-templates; run once as the SSH user too: nuclei -update-templates
nuclei -u http://10.20.50.12:3000 -jsonl -silent -no-color | head -n 3
```
Config: `scanner.nucleiPath` (default `nuclei`) or `target.scannerPaths.nuclei`. Run it from a host
that can reach the web target (`lab-web-01` itself scans `http://127.0.0.1:3000` or
`http://10.20.50.12:3000`).
Agents use: `nuclei_scan_url(target_id="lab-web-01", url="http://10.20.50.12:3000")`. Nuclei finds
web/config/CVE issues; remediation (image/dependency upgrade or config change) is planned by the
agents from the finding context.

**Agent-run scanners (optional, config only — not in the Settings UI)**: scanner setup was removed from
Settings. If agents should run Trivy/Grype/OSV-Scanner/Nuclei themselves, configure `scanner.enabled`,
binary paths and `scanner.execution` (`auto` = on target over SSH when a target is selected else
locally, `local`, `remote`) in `config.yaml`. Ingestion via JSON import, live webhook and platform pulls
works without any scanner binary installed.

**Other real platforms (Settings → Vulnerability platforms)**: enable/configure CrowdStrike Falcon
(OAuth2 client id/secret + cloud base URL), Tenable.io (access/secret keys), Rapid7 InsightVM
(username/password + console base URL) and Qualys VMDR (username/password + API base URL), then use
**Pull … now** (or let agents call `crowdstrike_pull_vulnerabilities`, `tenable_pull_vulnerabilities`,
`rapid7_pull_vulnerabilities`, `qualys_pull_vulnerabilities`). Pulls ingest normalised findings into
the same store/graph. Existing exports can be imported in **Settings → Import scanner report (JSON)**
(file upload or paste; auto-detect supported).

**Per-repository GitHub/GitLab access (Settings → CI/CD providers)**: each repository/project row has
its own **Enabled** toggle, **Access** level (Read only / Read+write / Admin — read-only rejects
branch/commit/PR/MR/pipeline writes), optional **API URL override**, and an optional **per-repo
token** (write-only; falls back to the provider token when blank).

**LLM cost (USD) + token usage**: every LLM call stores real provider-reported tokens (no estimation) and provider
cost fields when returned (`usage.cost` = billed, `opencode.list_cost` = vendor list value, `allowance`,
`billing_source`). When a provider does not return per-call cost, USD is computed from the live rate card: provider
`/models` API first (OpenCode/OpenRouter-style rates + time-window multipliers), then the public `models.dev` pricing
registry API for providers like OpenAI/Anthropic whose `/models` has no prices, then optional operator fallback prices.
Rate card cache TTL is 15 minutes; a new/missing model triggers a fresh API check and "Refresh live pricing" forces one.
The UI headlines the **USD vendor list-price value** (big amount, tokens underneath) and shows provider-billed USD
separately (OpenCode Go plan: billed $0.00, vendor value shown) plus rate card/source. Visible in Overview KPI,
Settings -> LLM, Run detail/agent/step, Activity Log tool drawer, and agent-drafted reports.
APIs: `GET /api/usage/summary?days=30&refresh=false`, `GET /api/pricing?refresh=true`.

### 6.5 Generic import — any other scanner
If you use a scanner not listed above, convert/normalise its output into:
```json
{"findings":[{"cve":"CVE-2024-0001","package":"lodash","installed_version":"4.17.15","fixed_version":"4.17.21","ecosystem":"npm","hostname":"web-01","title":"...","severity":"high","cvss":7.5}]}
```
and run:
```powershell
.\.venv\Scripts\python.exe run.py import-scan -c config.yaml --scanner generic --file findings.json --target-id lab-web-01
```
`--scanner` also accepts `trivy|grype|osv|nuclei` to import their native JSON/JSONL files.

Config example for scanners:
```yaml
scanner:
  enabled: [trivy, grype, osv, nuclei, generic]
  trivyPath: trivy
  grypePath: grype
  osvPath: osv-scanner
  nucleiPath: nuclei
  timeoutSeconds: 900
targets:
  - id: lab-linux-infra-01
    kind: linux
    # ...
    trivyPath: /usr/local/bin/trivy
    scannerPaths: { grype: /usr/local/bin/grype, osv: /usr/local/bin/osv-scanner, nuclei: /usr/local/bin/nuclei }
  - id: lab-web-01
    kind: docker-host
    # ...
    scannerPaths: { grype: /usr/local/bin/grype, nuclei: /usr/local/bin/nuclei }
```

---

## 7. Configure GitHub & GitLab CI repos

### GitHub (`ci.github`)
1. Create/fork a lab repository (e.g. `juice-shop-lab`) with an older vulnerable source tree (old
   `package.json` + `package-lock.json`, `Dockerfile`, tests) via the GitHub web UI/import.
2. Add `.github/workflows/ci.yml` (checkout, setup-node, `npm ci`, `npm test --if-present`,
   `docker build -t juice-shop:ci .`).
3. Create a fine-grained PAT scoped to the repo: **Contents R/W, Pull requests R/W, Workflows R/W,
   Actions R/W, Metadata Read**; save to `secrets\github.token`.
4. Config:
```yaml
ci:
  github:
    enabled: true
    apiUrl: https://api.github.com
    tokenFile: secrets/github.token          # or tokenEnv: GITHUB_TOKEN
    repositories:
      - id: lab-juice-shop-gh
        owner: your-org-or-user
        name: juice-shop-lab
        defaultBranch: main
```

### GitLab (`ci.gitlab`)
1. Create a project (`juice-shop-lab`) with the same files plus `.gitlab-ci.yml` (stages test/build:
   `npm ci`, `npm test --if-present`).
2. Create a project access token / PAT with `api`, `read_repository`, `write_repository` → save to
   `secrets\gitlab.token`.
3. Runner: gitlab.com shared runners may need verification/CI minutes; otherwise install
   `gitlab-runner` on `lab-web-01` (or a small runner VM) and register it with the project token.
   For self-hosted GitLab set `apiUrl: https://gitlab.example.com/api/v4`.
4. Config:
```yaml
ci:
  gitlab:
    enabled: true
    apiUrl: https://gitlab.com/api/v4
    tokenFile: secrets/gitlab.token          # or tokenEnv: GITLAB_TOKEN
    repositories:
      - id: lab-juice-shop-gl
        projectPath: your-group/juice-shop-lab   # or projectId: 12345678
        defaultBranch: main
```

Both providers can be enabled together. `ci_sandbox_run` downloads the repo archive at a ref into a
temp workspace, runs the shell commands agents choose (`npm install lodash@4.17.21 --save`,
`npm audit fix`, `npm test`, …), returns changed text files with contents; agents then branch/commit,
open PR/MR, poll checks/pipelines, merge and trigger pipelines. Ensure Node/npm are on the PatchPilot
host's PATH for the Node lab (or disable `sandboxEnabled` if you only want API/file/PR operations).

---

## 8. Configure `config.yaml` & run the doctor

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2
Copy-Item config.example.yaml config.yaml
```

Fill: `llm.apiKeyFile: secrets/llm.key`, target IPs/keys/kubeconfig/Windows password file, service
URLs/NodePorts, scanner paths, GitHub/GitLab repo ids and token files.

```powershell
.\.venv\Scripts\python.exe run.py validate-config -c config.yaml
.\.venv\Scripts\python.exe run.py init-keys -c config.yaml
.\.venv\Scripts\python.exe run.py doctor -c config.yaml --fix
# optional:
.\.venv\Scripts\python.exe run.py doctor -c config.yaml --no-network --json
.\.venv\Scripts\python.exe run.py doctor -c config.yaml --fix --llm-ping
```

Doctor checks (real): config/mode, LLM key (+ optional live ping), SSH/WinRM auth resolution, known
hosts entries (with `--fix` fetching host keys), SSH connectivity, remote tools, Docker daemon,
Kubernetes nodes, HTTP service probes, CI tokens + repo/branch reachability, local scanner binaries.
It prints `[OK]/[FAIL]/[WARN]` with hints and exits 0 only when required checks pass. Fix any FAIL
before running.

---

## 9. Dry-run pre-flight (any environment)

```powershell
.\.venv\Scripts\python.exe run.py run -c config.yaml --dry-run --goal "Pre-flight: discover every target, run all enabled scanners, build the graph and propose a remediation + verification plan."
```
Agents really discover hosts, containers, K8s workloads, repos, run Trivy/Grype/OSV/Nuclei and query
the graph; any mutating tool call returns `dryRun: true, wouldCall...` and is recorded as blocked.
Review `data\patchpilot-v2.db` and the console (`.\start_v2.ps1` → `http://127.0.0.1:4290/` → Patch
Management → Remediation / Target Graph). Not lab-specific — use it before any live change window.

---

## 10. Live run, verification & reports

```powershell
.\start_v2.ps1                                              # whole v2 stack
# then: http://127.0.0.1:4290/ -> Patch Management -> Run remediation
# or synchronous CLI:
.\.venv\Scripts\python.exe run.py run -c config.yaml --goal "Patch every discovered vulnerability on all registered targets and CI repositories, verify services stay healthy, re-scan and roll back anything that fails verification."
```

Live expectations:
* `lab-linux-infra-01`: Trivy/Grype/OSV findings on outdated packages → `linux_apply_upgrade` upgrades
  and restarts chosen services → HTTP/service probes → re-scan shows CVEs gone; failure →
  `linux_rollback_packages` with previous versions.
* `lab-web-01`: Trivy/Grype image scans on Juice Shop npm CVEs + Nuclei web findings → fixed
  image/tag or CI-driven rebuild → `docker_update_container_image` keeps env/ports/binds → probe
  `GET :3000/`, check health/logs → re-scan; failure → `docker_restore_container`.
* `lab-k8s-01`: Trivy k8s/image scans → `k8s_set_image` rollout → pods/logs/HTTP → re-scan; failure →
  `k8s_rollout_undo`.
* `lab-win-01`: `windows_list_updates` → `windows_install_updates` → `windows_verify_kb` + service
  probe; reports `rebootRequired` (no auto-reboot).
* GitHub/GitLab: repo/CI discovery, OSV scan/sandbox dependency bump + tests, branch/commit, PR/MR,
  checks/pipeline, merge and report.

**Reports:** completed runs get an **agent-written human report** (executive summary, scope, verified outcomes,
mitigated outcomes, open findings & residual risk, changes & rollback, recommendations, cost & effort). The report-writer
LLM pass runs automatically after completion (or on demand via `POST /api/runs/<run-id>/report/draft` for an existing
completed run) and is accounted in usage/cost. It never contains raw tool calls or event logs - those live in the Runs
timeline and Activity Log. Clean HTML/PDF exports are rendered from the same stored report and downloaded from the run
detail (**Export HTML** / **Export PDF**), `GET /api/runs/<run-id>/report?format=json|html|pdf`, or
`run.py report -c config.yaml --run-id <run-id>`. Failed/stopped runs do not get a full report.

**The v2 UI is the copied aisocbench frontend** (`http://127.0.0.1:4290/`, `aisocbench/frontend`).
Start the whole stack with `.\start_v2.ps1` (PatchPilot backend `:8012`, aisocbench backend `:8100`,
AI agents `:8181`, worker `:4274`, frontend `:4290`). The original stack on 4190 / 8000 / 8002 / 4174 /
8081 is independent and untouched. The PatchPilot backend serves API only (`GET /` returns a JSON service
descriptor; `/api/guide` and `/assets/setup-guide.svg` remain available).

**Patch Management in the console** has five native tabs (React, no iframes) under a persistent target header at the
top (target selector + selected target summary + open/verified/total finding counts):

* **Overview** - KPIs (open findings, verified resolved, runs, LLM tokens + USD spend, graph), **Start autonomous run**
  (live only - no dry-run checkbox), recent runs, findings table with **Inspect** dossier (status note + immutable
  status/verification history).
* **Runs** - runs list -> run detail: the agent-written human **Report** (no raw logs) + **Agent plan** (shared task board maintained by the agents via `update_plan`) + **agent team tree** + per-agent
  **line-by-line action timeline**; click any action to open its exact input, exact output/stdout/JSON and evidence
  snapshots. HTML/PDF export buttons appear when a report exists; a completed run without a report offers **Draft agent report**.
* **Knowledge Graph** - only real agent-defined knowledge boards (max 4 per target, short title + concise description;
  no synthetic/overview nodes, no per-service cards). Layered SVG lanes (Assets & services, Stack & surface,
  Dependencies, Weaknesses, Actions & outcomes) with grouped card grids, real edges, search, kind filters, pan/zoom/fit,
  click-to-focus zoom and a readable node detail panel (properties, relationships, raw JSON collapsible).
* **Activity Log** - separate page with every event (filters: run, agent, type, search, failures only; auto-refresh).
  Click a row to see the exact payload; tool events open the exact tool call (arguments, output, snapshots) - proof that
  actions really ran.
* **Settings** - targets, JSON import, webhook ingestion, vulnerability platforms, CI repositories, LLM + token/USD
  usage panel (pricing source and rates shown). No scanner card, no policy/approval/autopilot/SLA/demo UI.

**Automatic runs (default on):** saving a target in Settings → Targets immediately starts an autonomous analysis run for it (discovery, parallel service-analysis agents, knowledge boards, inventory). Importing a scanner report, pushing a live webhook or pulling from a vulnerability platform with findings immediately starts the autonomous patch workflow for the matched target; if a run is already active, one follow-up per target is queued/merged and starts automatically when the active run finishes. `/api/status` shows `autoRun` and `queuedAutoRuns`; events `auto_run.started|queued|skipped` are in the Activity Log. Configure under `autoRun` in config.yaml (`enabled`, `analyzeOnTargetSave`, `patchOnFindings`).

**Live agent run - parallel teams, agent boards, independent verification:** the supervisor discovers the target and
launches parallel teams with `spawn_agents` (sub-agents can spawn their own). Service-analysis agents record live facts
with `record_service_analysis` and define up to 4 real knowledge boards with `define_graph_view`; confirmed non-CVE
weaknesses are recorded with `record_vulnerability` + evidence. Remediation specialists apply changes and leave findings
`remediating` with raw before/after evidence - they do not self-close. A fresh, blind verification wave re-runs the
original exploit/condition twice on the live system and tries bypasses; critical/high findings and any `mitigated` claim
need two independent confirmations. Only the supervisor sets final statuses with structured `verification` evidence in
`update_finding_status` (immutable `finding_status_history`). Exposure reduction (loopback-only bind, NSG/firewall
restriction, hardening, resource limits) is **not** mitigation: the finding stays `open` with residual-risk notes.
Unfixable root causes stay open with a proposed real fix. Token usage and every action are visible in Runs / Activity Log;
the report for a completed run is drafted by the report-writer agent from the verified facts.

**Frontend changes** live in `aisocbench/frontend/src` (`PatchManagement.tsx` and
`patchpilot/{TargetGraph,Runs,ActivityLog,PatchPilotSettings,shared}.tsx`). Verify with
`node node_modules\typescript\bin\tsc --noEmit` and `node node_modules\vitest\vitest.mjs run` from
`aisocbench\frontend` (Vite dev server picks up changes automatically). The API base for PatchPilot is
`http://<host>:8012` (override with `VITE_PATCHPILOT_BASE`).

---

## 11. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `CONFIG ERROR ...` on validate | YAML typo / invalid target / bad scanner name | Read message; scanner.enabled allows trivy/grype/osv/nuclei/generic |
| Doctor `target.auth` key not found | SSH key missing | `run.py init-keys -c config.yaml` then paste `.pub` into target `authorized_keys` |
| Doctor `target.knownHosts` missing | host key not recorded | `run.py doctor -c config.yaml --fix` (or `ssh-keyscan -H <ip> >> secrets\known_hosts`) |
| Doctor SSH failed | key/firewall/host | `ssh -i secrets\<target>_ed25519 -o UserKnownHostsFile=secrets\known_hosts patchpilot@<ip> hostname` |
| Doctor WinRM failed | listener/cert/credential/transport | `Test-WSMan -ComputerName <host> -UseSSL -Port 5986 -Authentication Negotiate`; allow 5986; `insecureTls: true` only for self-signed lab certs |
| Doctor Docker failed | docker not running/user not in docker group | `sudo systemctl enable --now docker`, `usermod -aG docker patchpilot` |
| Doctor Kubernetes failed | kubeconfig unreadable / kubectl missing | copy k3s yaml to `/home/patchpilot/.kube/config`, point `kubeconfigFile`, test `kubectl get nodes` |
| `trivy/grype/osv-scanner/nuclei ... not found` | binary not installed or path wrong | install per section 6; set `scanner.*Path` or `target.scannerPaths` |
| `osv-scanner did not return an OSV JSON report` | old/new CLI mismatch or path wrong | check `osv-scanner --version` and run `osv-scanner --format json -r <path>` manually |
| `nuclei` finds nothing | templates not installed | run `nuclei -update-templates` as the SSH user on the scanner host |
| LLM `API key is not configured` / 503 | key file/env missing | set `secrets/llm.key` or env; validate-config shows `apiKeyConfigured` |
| CI `401/403/404` | token scopes/path | GitHub fine-grained contents/PR/workflows/actions RW; GitLab `api`, read/write repo; verify owner/name/projectPath/defaultBranch |
| CI sandbox `command not found` | Node/npm/python not on PATH | add toolchain to PATH or set `ci.*.sandboxEnabled: false` |
| Report endpoint 500 | reportlab missing / disk error | `pip install -r requirements.txt`; run `run.py report -c config.yaml --run-id <id>` to see error |
| Docker `port already allocated` / failed start | container swap issue | tool auto-restores previous container; inspect `steps`/`restore`; use `docker_restore_container` with rollback handle |
| K8s CrashLoopBackOff after update | bad tag | agent calls `k8s_rollout_undo`; inspect `k8s_logs`; verify image tag exists |
| Windows update pending reboot | KB installed, restart pending | `rebootRequired: true` reported; snapshot VM and reboot manually if needed |
| Run stops at max steps / LLM down | budget/outage | Inspect run events; raise `agent.maxSteps` or check LLM endpoint/doctor `--llm-ping` |

---

## 12. Quick verification checklist

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q                                  # 100 passed
.\.venv\Scripts\python.exe run.py validate-config -c config.yaml
.\.venv\Scripts\python.exe run.py init-keys -c config.yaml
.\.venv\Scripts\python.exe run.py doctor -c config.yaml --fix            # required checks all OK
.\.venv\Scripts\python.exe run.py run -c config.yaml --dry-run           # real discovery/scans/plan only
.\start_v2.ps1                                                            # full v2 stack (frontend :4290, PatchPilot :8012, ...)
Invoke-RestMethod http://127.0.0.1:8012/healthz
Invoke-RestMethod http://127.0.0.1:8012/api/status
# Open http://127.0.0.1:4290/ -> Patch Management (Remediation / Target Graph / Settings)
.\.venv\Scripts\python.exe run.py run -c config.yaml                     # live
.\.venv\Scripts\python.exe run.py report -c config.yaml --run-id <id>    # HTML + PDF report
```
