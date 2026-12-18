import { useCallback, useEffect, useState } from "react";
import { Copy, KeyRound, Plug, RefreshCw, Save, ShieldCheck, Upload, Webhook } from "lucide-react";
import { pp, ppDel, ppPost, ppPut, PATCHPILOT_BASE } from "../patchpilot";
import { costBreakdown, usageCost } from "./shared";
import "./patchpilot-pages.css";

function blankSsh() {
  return {
    username: "patchpilot", port: 22, authMode: "generate", privateKey: "", privateKeyFile: "",
    password: "", sudoPassword: "", useSudo: true, insecureIgnoreHostKey: false,
    knownHostsFile: "secrets/known_hosts", timeoutSeconds: 20, regenerate: false,
  };
}
function blankWinrm() {
  return { username: "", port: 5986, useHttps: true, transport: "ntlm", insecureTls: false, password: "" };
}
function blankKubernetes() {
  return { kubeconfigFile: "", context: "", namespace: "" };
}
function blankTarget() {
  return {
    id: "", kind: "linux", host: "", description: "", tags: "",
    ssh: blankSsh(), winrm: blankWinrm(), kubernetes: blankKubernetes(),
    services: [] as any[],
  };
}
function blankRepo(provider: "github" | "gitlab") {
  return provider === "github"
    ? { id: "", owner: "", name: "", defaultBranch: "main", enabled: true, access: "write", apiUrl: "", token: "" }
    : { id: "", projectPath: "", projectId: "", defaultBranch: "main", enabled: true, access: "write", apiUrl: "", token: "" };
}

type Props = { notify: (msg: string, bad?: boolean) => void };

export function PatchPilotSettings({ notify }: Props) {
  const [cfg, setCfg] = useState<any>(null);
  const [usage, setUsage] = useState<any>(null);
  const [loadError, setLoadError] = useState("");
  const [form, setForm] = useState<any>(null);
  const [editing, setEditing] = useState<any | null>(null);
  const [publicKeyInfo, setPublicKeyInfo] = useState<{ key: string; username: string; host: string } | null>(null);
  const [testResult, setTestResult] = useState("");
  const [importScanner, setImportScanner] = useState("auto");
  const [importTarget, setImportTarget] = useState("");
  const [importText, setImportText] = useState("");
  const [importResult, setImportResult] = useState("");
  const [platformResult, setPlatformResult] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [webhookTokenInput, setWebhookTokenInput] = useState("");
  const [webhookTokenInfo, setWebhookTokenInfo] = useState("");
  const [webhookResult, setWebhookResult] = useState("");

  const applyConfig = useCallback((data: any) => {
    setCfg(data);
    setForm({
      scanner: {
        ...data.scanner,
        enabled: [...(data.scanner?.enabled || [])],
        extraArgs: [...(data.scanner?.extraArgs || [])],
        execution: { ...(data.scanner?.execution || {}) },
      },
      ci: {
        github: {
          enabled: !!data.ci?.github?.enabled, apiUrl: data.ci?.github?.apiUrl || "", token: "",
          repositories: (data.ci?.github?.repositories || []).map((r: any) => ({ ...r, token: "" })),
        },
        gitlab: {
          enabled: !!data.ci?.gitlab?.enabled, apiUrl: data.ci?.gitlab?.apiUrl || "", token: "",
          repositories: (data.ci?.gitlab?.repositories || []).map((r: any) => ({ ...r, token: "" })),
        },
      },
      llm: {
        ...(data.llm || {}), apiKey: "",
        pricingPromptPerM: data.llm?.pricingPromptPerM ?? null,
        pricingCompletionPerM: data.llm?.pricingCompletionPerM ?? null,
      },
      platforms: {
        crowdstrike: { ...(data.platforms?.crowdstrike || {}), clientSecret: "" },
        tenable: { ...(data.platforms?.tenable || {}), accessKey: "", secretKey: "" },
        rapid7: { ...(data.platforms?.rapid7 || {}), password: "" },
        qualys: { ...(data.platforms?.qualys || {}), password: "" },
      },
    });
  }, []);

  const loadConfig = useCallback(async () => {
    try {
      const data: any = await pp("/api/config");
      applyConfig(data);
      setLoadError("");
    } catch (e: any) {
      setLoadError(String(e?.message || e));
    }
  }, [applyConfig]);

  const loadUsage = useCallback(async (refresh = false) => {
    try { setUsage(await pp(`/api/usage/summary?days=30${refresh ? "&refresh=1" : ""}`)); } catch { /* handled by usage panel note */ }
  }, []);

  useEffect(() => {
    void loadConfig();
    void loadUsage();
  }, [loadConfig, loadUsage]);

  if (loadError) {
    return (
      <div className="pp-page">
        <div className="pp-card">
          <div className="pp-error">Could not load PatchPilot settings from {PATCHPILOT_BASE}: {loadError}</div>
          <div><button className="pp-btn" onClick={() => void loadConfig()}>Retry</button></div>
        </div>
      </div>
    );
  }
  if (!cfg || !form) {
    return <div className="pp-page"><div className="pp-card"><div className="pp-muted">Loading PatchPilot settings…</div></div></div>;
  }

  const set = (path: string, value: any) => {
    setForm((f: any) => {
      const next = JSON.parse(JSON.stringify(f));
      const parts = path.split(".");
      let cur = next;
      for (let i = 0; i < parts.length - 1; i++) cur = cur[parts[i]];
      cur[parts[parts.length - 1]] = value;
      return next;
    });
  };
  const setEditingField = (patch: Record<string, any>) => setEditing((e: any) => (e ? { ...e, ...patch } : e));

  const openEdit = (t: any) => {
    const b = blankTarget();
    setPublicKeyInfo(null);
    setEditing({
      ...b,
      ...JSON.parse(JSON.stringify(t)),
      tags: (t.tags || []).join(", "),
      ssh: { ...b.ssh, ...(t.ssh || {}), authMode: "keep", password: "" },
      winrm: { ...b.winrm, ...(t.winrm || {}), password: "" },
      kubernetes: { ...b.kubernetes, ...(t.kubernetes || {}) },
      services: (t.services || []).map((s: any) => ({ ...s })),
    });
  };

  const saveTarget = async () => {
    if (!editing) return;
    setBusy("target");
    try {
      const isNew = !cfg.targets.some((x: any) => x.id === editing.id);
      const payload: any = {
        id: editing.id.trim(), kind: editing.kind, host: editing.host.trim(),
        description: editing.description || "", tags: String(editing.tags || "").split(",").map((x) => x.trim()).filter(Boolean),
        services: (editing.services || []).filter((s: any) => s.name),
      };
      if (editing.kind !== "windows") {
        const e = editing.ssh;
        const ssh: any = {
          port: Number(e.port) || 22, username: String(e.username || "").trim(), authMode: e.authMode,
          knownHostsFile: e.knownHostsFile || "secrets/known_hosts", useSudo: !!e.useSudo,
          insecureIgnoreHostKey: !!e.insecureIgnoreHostKey, timeoutSeconds: Number(e.timeoutSeconds) || 20,
        };
        if (e.authMode === "generate") ssh.regenerate = !!e.regenerate;
        if (e.authMode === "keytext") ssh.privateKey = e.privateKey;
        if (e.authMode === "keyfile") ssh.privateKeyFile = String(e.privateKeyFile || "").trim();
        if (e.authMode === "password") ssh.password = e.password;
        if (e.sudoPassword) ssh.sudoPassword = e.sudoPassword;
        payload.ssh = ssh;
        if (editing.kind === "kubernetes") payload.kubernetes = { ...editing.kubernetes };
      } else {
        const w = editing.winrm;
        const win: any = {
          port: Number(w.port) || 5986, useHttps: !!w.useHttps, username: String(w.username || "").trim(),
          transport: w.transport || "ntlm", insecureTls: !!w.insecureTls,
        };
        if (w.password) win.password = w.password;
        payload.winrm = win;
      }
      const res: any = await ppPost("/api/config/targets", payload);
      const auto = res.autoRun;
      let autoNote = "";
      if (auto?.started && auto.runId) autoNote = ` Auto-run started: ${auto.runId}.`;
      else if (auto?.queued) autoNote = ` Auto-run queued for ${auto.targetId}${auto.merged ? " (merged with pending)" : ""}.`;
      notify((isNew ? `Target ${res.target?.id || payload.id} saved.` : `Target ${res.target?.id || payload.id} updated.`) + autoNote);
      if (res.publicKey) {
        setPublicKeyInfo({ key: res.publicKey, username: payload.ssh?.username || "", host: payload.host });
      }
      setEditing(null);
      await loadConfig();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally { setBusy(null); }
  };

  const testTarget = async (id: string, fix: boolean) => {
    setBusy(`test-${id}`);
    setTestResult(`Testing ${id}${fix ? " (fetching host key)" : ""}…`);
    try {
      const res: any = await ppPost(`/api/config/targets/${encodeURIComponent(id)}/test`, { fixHostKey: fix });
      setTestResult(
        `[${res.ok ? "OK" : "CHECK FAILURES"}] ${id}\n`
        + (res.checks || []).map((c: any) => `[${c.ok ? "OK" : c.required ? "FAIL" : "WARN"}] ${c.name}: ${c.detail}${!c.ok && c.hint ? `\n  hint: ${c.hint}` : ""}`).join("\n"),
      );
    } catch (e: any) {
      setTestResult(`Test failed: ${e?.message || e}`);
    } finally { setBusy(null); }
  };

  const deleteTarget = async (id: string) => {
    if (!window.confirm(`Delete target "${id}" from PatchPilot settings?`)) return;
    setBusy(`del-${id}`);
    try {
      await ppDel(`/api/config/targets/${encodeURIComponent(id)}`);
      notify(`Target ${id} deleted.`);
      if (editing && editing.id === id) setEditing(null);
      await loadConfig();
    } catch (e: any) { notify(String(e?.message || e), true); }
    finally { setBusy(null); }
  };

  const saveWebhook = async (payload: Record<string, any>) => {
    setBusy("webhook");
    try {
      const res: any = await ppPut("/api/config/webhooks", payload);
      if (res.token) {
        setWebhookTokenInfo(res.token);
        setWebhookResult(`Webhook active: POST ${PATCHPILOT_BASE}/api/webhooks/ingest  (header X-Webhook-Token: <token>)`);
      }
      setWebhookTokenInput("");
      notify(payload.generateToken ? "New webhook token generated — copy it now." : payload.token ? "Webhook token saved." : "Webhook settings saved.");
      await loadConfig();
    } catch (e: any) { notify(String(e?.message || e), true); }
    finally { setBusy(null); }
  };

  const savePlatforms = async () => {
    setBusy("platforms");
    try {
      const out: any = {};
      for (const name of ["crowdstrike", "tenable", "rapid7", "qualys"]) {
        const src = form.platforms[name] || {};
        const clean: any = {};
        for (const [k, v] of Object.entries(src)) {
          if (k.endsWith("Configured") || k === "error") continue;
          if (v === "" && k !== "clientId" && k !== "username" && k !== "baseUrl") continue;
          clean[k] = v;
        }
        if (name === "crowdstrike" || name === "tenable" || name === "rapid7" || name === "qualys") {
          const o = out[name] || {};
          out[name] = { ...o, ...clean };
        }
      }
      await ppPut("/api/config/platforms", { platforms: out });
      notify("Vulnerability platform settings saved.");
      await loadConfig();
    } catch (e: any) { notify(String(e?.message || e), true); }
    finally { setBusy(null); }
  };

  const pullPlatform = async (name: string) => {
    setBusy(`pull-${name}`);
    setPlatformResult(`Pulling ${name}…`);
    try {
      const res: any = await ppPost(`/api/platforms/${name}/pull`, {});
      setPlatformResult(`Pulled ${name}: ${res.total} finding(s) ${JSON.stringify(res.bySeverity || {})} · snapshot ${res.rawRef}`);
      notify(`Pulled ${res.total} finding(s) from ${name}.`);
      await loadUsage();
    } catch (e: any) {
      setPlatformResult(`Pull ${name} failed: ${e?.message || e}`);
      notify(String(e?.message || e), true);
    } finally { setBusy(null); }
  };

  const doImport = async () => {
    if (!importText.trim()) { notify("Paste report JSON/XML or choose a file first.", true); return; }
    setBusy("import");
    try {
      const payload: any = { scanner: importScanner, text: importText };
      if (importTarget) payload.targetId = importTarget;
      const res: any = await ppPost("/api/import-scan", payload);
      setImportResult(`Imported via ${res.scanner}: ${res.total} finding(s) ${JSON.stringify(res.bySeverity || {})} · snapshot ${res.snapshotId}`);
      notify(`Imported ${res.total} finding(s) via ${res.scanner}.`);
    } catch (e: any) {
      setImportResult(`Import failed: ${e?.message || e}`);
      notify(String(e?.message || e), true);
    } finally { setBusy(null); }
  };

  const saveCi = async () => {
    setBusy("ci");
    try {
      const cleanRepos = (list: any[], provider: "github" | "gitlab") =>
        (list || []).filter((r) => String(r.id || "").trim()).map((r) => {
          const out: any = { ...r, id: String(r.id).trim() };
          for (const k of Object.keys(out)) {
            if (typeof out[k] === "string" && out[k] === "" && !["id", "owner", "name", "projectPath", "defaultBranch", "apiUrl", "token", "access"].includes(k)) delete out[k];
          }
          if (provider === "github") { delete out.projectPath; delete out.projectId; }
          if (provider === "gitlab") { delete out.owner; delete out.name; if (out.projectId === "") delete out.projectId; }
          delete out.tokenConfigured;
          return out;
        });
      await ppPut("/api/config/ci", {
        github: { enabled: !!form.ci.github.enabled, apiUrl: form.ci.github.apiUrl || "", token: form.ci.github.token || "",
                  repositories: cleanRepos(form.ci.github.repositories, "github") },
        gitlab: { enabled: !!form.ci.gitlab.enabled, apiUrl: form.ci.gitlab.apiUrl || "", token: form.ci.gitlab.token || "",
                  repositories: cleanRepos(form.ci.gitlab.repositories, "gitlab") },
      });
      notify("CI/CD provider settings saved.");
      await loadConfig();
    } catch (e: any) { notify(String(e?.message || e), true); }
    finally { setBusy(null); }
  };

  const saveLlm = async () => {
    setBusy("llm");
    try {
      const payload: any = {
        provider: form.llm.provider || "openai", baseUrl: form.llm.baseUrl, model: form.llm.model,
        timeoutSeconds: Number(form.llm.timeoutSeconds) || 120, maxRetries: Number(form.llm.maxRetries ?? 3),
        pricingPromptPerM: form.llm.pricingPromptPerM === "" || form.llm.pricingPromptPerM == null ? null : Number(form.llm.pricingPromptPerM),
        pricingCompletionPerM: form.llm.pricingCompletionPerM === "" || form.llm.pricingCompletionPerM == null ? null : Number(form.llm.pricingCompletionPerM),
      };
      if (form.llm.apiKey) payload.apiKey = form.llm.apiKey;
      await ppPut("/api/config/llm", payload);
      notify("LLM settings saved.");
      await loadConfig();
      await loadUsage();
    } catch (e: any) { notify(String(e?.message || e), true); }
    finally { setBusy(null); }
  };

  const pf = form.platforms;
  const live = cfg.dryRun ? "dry-run" : cfg.mode;

  const repoEditor = (prov: "github" | "gitlab", r: any, idx: number) => {
    const upd = (k: string, v: any) => set(`ci.${prov}.repositories.${idx}.${k}`, v);
    const isGh = prov === "github";
    return (
      <div className="pp-box" key={`${prov}-${idx}`}>
        <div className="pp-grid">
          <label className="pp-field"><span>Repo ID *</span>
            <input className="pp-input" value={r.id || ""} onChange={(e) => upd("id", e.target.value)} placeholder="repo id" />
          </label>
          {isGh ? (
            <>
              <label className="pp-field"><span>Owner / org</span>
                <input className="pp-input" value={r.owner || ""} onChange={(e) => upd("owner", e.target.value)} />
              </label>
              <label className="pp-field"><span>Repository name</span>
                <input className="pp-input" value={r.name || ""} onChange={(e) => upd("name", e.target.value)} />
              </label>
            </>
          ) : (
            <>
              <label className="pp-field"><span>Project path</span>
                <input className="pp-input" value={r.projectPath || ""} onChange={(e) => upd("projectPath", e.target.value)} placeholder="group/project" />
              </label>
              <label className="pp-field"><span>Project ID (optional)</span>
                <input className="pp-input" value={r.projectId ?? ""} onChange={(e) => upd("projectId", e.target.value)} />
              </label>
            </>
          )}
          <label className="pp-field"><span>Default branch</span>
            <input className="pp-input" value={r.defaultBranch || "main"} onChange={(e) => upd("defaultBranch", e.target.value)} />
          </label>
          <label className="pp-field"><span>Access</span>
            <select className="pp-select" value={r.access || "write"} onChange={(e) => upd("access", e.target.value)}>
              <option value="read">Read only</option>
              <option value="write">Read + write</option>
              <option value="admin">Admin</option>
            </select>
          </label>
          <label className="pp-field"><span>API URL override (optional)</span>
            <input className="pp-input" value={r.apiUrl || ""} onChange={(e) => upd("apiUrl", e.target.value)} placeholder="provider default" />
          </label>
          <label className="pp-field">
            <span>Per-repo token {r.tokenConfigured ? "(configured)" : ""}</span>
            <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep / use provider token"
              value={r.token || ""} onChange={(e) => upd("token", e.target.value)} />
          </label>
        </div>
        <div className="pp-row">
          <label className="pp-check">
            <input type="checkbox" checked={r.enabled !== false} onChange={(e) => upd("enabled", e.target.checked)} /> Enabled
          </label>
          <span className="pp-muted">Read-only repositories reject branch / commit / PR / MR / pipeline writes.</span>
          <button type="button" className="pp-btn pp-btn-danger pp-btn-sm" style={{ marginLeft: "auto" }}
            onClick={() => setForm((f: any) => {
              const n = JSON.parse(JSON.stringify(f));
              n.ci[prov].repositories.splice(idx, 1);
              return n;
            })}>Remove</button>
        </div>
      </div>
    );
  };

  const platformBox = (name: "crowdstrike" | "tenable" | "rapid7" | "qualys", title: string, fields: React.ReactNode) => (
    <div className="pp-box" key={name}>
      <h3>{title}</h3>
      {fields}
      <div className="pp-row">
        <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" disabled={busy === `pull-${name}`} onClick={() => void pullPlatform(name)}>
          <Plug size={12} /> Pull {name} now
        </button>
      </div>
    </div>
  );

  const u = usage;
  const ut = u?.total || {};
  const fmt = (n: any) => Number(n || 0).toLocaleString();
  const maxTok = Math.max(1, ...((u?.byWeekday || []) as any[]).map((d: any) => d.tokens || 0));

  return (
    <div className="pp-page">
      {/* ------------------------------------------------------------------ Targets */}
      <section className="pp-card">
        <div className="pp-card-head">
          <h2><ShieldCheck size={16} aria-hidden="true" /> Targets</h2>
          <p>
            Linux (SSH) · Windows (WinRM) · Docker host · Kubernetes. Secrets are write-only and never shown again.
            {" "}Mode: <b>{live}</b>. Saving a target automatically starts a plan-driven analysis run for it (auto-run);
            new vulnerability imports / webhooks / platform pulls automatically start or queue the patch workflow.
          </p>
        </div>
        {publicKeyInfo && (
          <div className="pp-box" style={{ borderColor: "var(--color-accent)" }}>
            <div className="pp-row" style={{ justifyContent: "space-between" }}>
              <b>Public key for {publicKeyInfo.username}@{publicKeyInfo.host}</b>
              <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm"
                onClick={() => { void navigator.clipboard?.writeText(publicKeyInfo.key); notify("Public key copied."); }}>
                <Copy size={12} /> Copy
              </button>
            </div>
            <pre className="pp-code">{publicKeyInfo.key}</pre>
            <div className="pp-muted">Install this key in ~/.ssh/authorized_keys on the target (or the equivalent authorized key file for Windows OpenSSH), then use Test.</div>
          </div>
        )}
        {!(cfg.targets || []).length && (
          <div className="pp-muted">No targets configured yet. Add a Linux, Windows, Docker or Kubernetes target to start discovering and patching real hosts.</div>
        )}
        {!!(cfg.targets || []).length && (
          <div className="pp-table-wrap">
            <table className="pp-table">
              <thead><tr><th>Target</th><th>Kind</th><th>Host</th><th>Access</th><th>Actions</th></tr></thead>
              <tbody>
                {(cfg.targets || []).map((t: any) => (
                  <tr key={t.id}>
                    <td>
                      <b className="pp-mono">{t.id}</b>
                      {t.description && <div className="pp-muted">{t.description}</div>}
                    </td>
                    <td><span className="pp-chip">{t.kind}</span></td>
                    <td className="pp-mono">{t.host}</td>
                    <td className="pp-muted">
                      {t.kind === "windows"
                        ? `WinRM ${t.winrm?.username || ""} · ${t.winrm?.hasPassword ? "password configured" : "password missing"}`
                        : `SSH ${t.ssh?.username || ""} · ${t.ssh?.authType || ""} · ${t.ssh?.hasPrivateKey || t.ssh?.hasPassword ? "ready" : "credentials missing"}`}
                    </td>
                    <td>
                      <div className="pp-row" style={{ gap: "0.3rem" }}>
                        <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => openEdit(t)}>Edit</button>
                        <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" disabled={busy !== null} onClick={() => void testTarget(t.id, false)}>Test</button>
                        <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" disabled={busy !== null} onClick={() => void testTarget(t.id, true)}>Fetch key &amp; test</button>
                        <button type="button" className="pp-btn pp-btn-danger pp-btn-sm" disabled={busy !== null} onClick={() => void deleteTarget(t.id)}>Delete</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div>
          <button type="button" className="pp-btn pp-btn-sm" onClick={() => { setPublicKeyInfo(null); setEditing(blankTarget()); }}>+ Add target</button>
        </div>
        {testResult && <pre className="pp-code">{testResult}</pre>}
        {editing && (
          <div className="pp-editor">
            <h3>{editing.id && cfg.targets.some((x: any) => x.id === editing.id) ? `Edit target — ${editing.id}` : "Add target"}</h3>
            <div className="pp-grid">
              <label className="pp-field"><span>Target ID *</span>
                <input className="pp-input" disabled={!!editing.id && cfg.targets.some((x: any) => x.id === editing.id)}
                  value={editing.id} onChange={(e) => setEditingField({ id: e.target.value })} placeholder="lab-linux" />
              </label>
              <label className="pp-field"><span>Kind *</span>
                <select className="pp-select" value={editing.kind} onChange={(e) => setEditingField({ kind: e.target.value })}>
                  <option value="linux">Linux server (SSH)</option>
                  <option value="windows">Windows server (WinRM)</option>
                  <option value="docker-host">Docker host (SSH + Docker)</option>
                  <option value="kubernetes">Kubernetes (SSH + kubectl)</option>
                </select>
              </label>
              <label className="pp-field"><span>Host (IP / hostname) *</span>
                <input className="pp-input" value={editing.host} onChange={(e) => setEditingField({ host: e.target.value })} placeholder="10.0.0.11" />
              </label>
              <label className="pp-field"><span>Description</span>
                <input className="pp-input" value={editing.description} onChange={(e) => setEditingField({ description: e.target.value })} />
              </label>
              <label className="pp-field"><span>Tags (comma separated)</span>
                <input className="pp-input" value={editing.tags} onChange={(e) => setEditingField({ tags: e.target.value })} />
              </label>
            </div>

            {editing.kind !== "windows" && (
              <div className="pp-box">
                <h3>SSH connection</h3>
                <div className="pp-grid">
                  <label className="pp-field"><span>Username *</span>
                    <input className="pp-input" value={editing.ssh.username}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, username: e.target.value } })} />
                  </label>
                  <label className="pp-field"><span>Port</span>
                    <input className="pp-input" type="number" value={editing.ssh.port}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, port: Number(e.target.value) } })} />
                  </label>
                  <label className="pp-field"><span>Authentication</span>
                    <select className="pp-select" value={editing.ssh.authMode}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, authMode: e.target.value } })}>
                      {cfg.targets.some((x: any) => x.id === editing.id) && <option value="keep">Keep existing credentials</option>}
                      <option value="generate">Generate new key pair</option>
                      <option value="keytext">Paste private key</option>
                      <option value="keyfile">Existing key file path</option>
                      <option value="password">Password</option>
                    </select>
                  </label>
                  <label className="pp-field"><span>Known hosts file</span>
                    <input className="pp-input" value={editing.ssh.knownHostsFile}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, knownHostsFile: e.target.value } })} />
                  </label>
                  <label className="pp-field"><span>Sudo password (optional)</span>
                    <input className="pp-input" type="password" autoComplete="new-password" value={editing.ssh.sudoPassword}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, sudoPassword: e.target.value } })} />
                  </label>
                  <label className="pp-field"><span>Timeout (seconds)</span>
                    <input className="pp-input" type="number" value={editing.ssh.timeoutSeconds}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, timeoutSeconds: Number(e.target.value) } })} />
                  </label>
                </div>
                {editing.ssh.authMode === "keytext" && (
                  <label className="pp-field"><span>Private key (PEM / OpenSSH)</span>
                    <textarea className="pp-textarea" rows={4} value={editing.ssh.privateKey}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, privateKey: e.target.value } })} />
                  </label>
                )}
                {editing.ssh.authMode === "keyfile" && (
                  <label className="pp-field"><span>Private key file path</span>
                    <input className="pp-input" value={editing.ssh.privateKeyFile}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, privateKeyFile: e.target.value } })} />
                  </label>
                )}
                {editing.ssh.authMode === "password" && (
                  <label className="pp-field"><span>SSH password</span>
                    <input className="pp-input" type="password" autoComplete="new-password" value={editing.ssh.password}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, password: e.target.value } })} />
                  </label>
                )}
                {editing.ssh.authMode === "generate" && (
                  <label className="pp-check">
                    <input type="checkbox" checked={!!editing.ssh.regenerate}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, regenerate: e.target.checked } })} />
                    Generate a fresh key pair (replace existing generated key)
                  </label>
                )}
                <div className="pp-row" style={{ gap: "0.9rem" }}>
                  <label className="pp-check">
                    <input type="checkbox" checked={!!editing.ssh.useSudo}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, useSudo: e.target.checked } })} /> Use sudo
                  </label>
                  <label className="pp-check">
                    <input type="checkbox" checked={!!editing.ssh.insecureIgnoreHostKey}
                      onChange={(e) => setEditingField({ ssh: { ...editing.ssh, insecureIgnoreHostKey: e.target.checked } })} />
                    Skip host key verification
                  </label>
                </div>
              </div>
            )}

            {editing.kind === "windows" && (
              <div className="pp-box">
                <h3>WinRM connection</h3>
                <div className="pp-grid">
                  <label className="pp-field"><span>Username *</span>
                    <input className="pp-input" value={editing.winrm.username} placeholder="LAB\\patchpilot"
                      onChange={(e) => setEditingField({ winrm: { ...editing.winrm, username: e.target.value } })} />
                  </label>
                  <label className="pp-field"><span>Port</span>
                    <input className="pp-input" type="number" value={editing.winrm.port}
                      onChange={(e) => setEditingField({ winrm: { ...editing.winrm, port: Number(e.target.value) } })} />
                  </label>
                  <label className="pp-field"><span>Transport</span>
                    <select className="pp-select" value={editing.winrm.transport}
                      onChange={(e) => setEditingField({ winrm: { ...editing.winrm, transport: e.target.value } })}>
                      <option value="ntlm">NTLM</option>
                      <option value="basic">Basic</option>
                      <option value="kerberos">Kerberos</option>
                      <option value="credssp">CredSSP</option>
                    </select>
                  </label>
                  <label className="pp-field">
                    <span>Password</span>
                    <input className="pp-input" type="password" autoComplete="new-password"
                      placeholder={editing.id ? "Blank = keep existing" : ""} value={editing.winrm.password}
                      onChange={(e) => setEditingField({ winrm: { ...editing.winrm, password: e.target.value } })} />
                  </label>
                </div>
                <div className="pp-row" style={{ gap: "0.9rem" }}>
                  <label className="pp-check">
                    <input type="checkbox" checked={!!editing.winrm.useHttps}
                      onChange={(e) => setEditingField({ winrm: { ...editing.winrm, useHttps: e.target.checked } })} /> Use HTTPS
                  </label>
                  <label className="pp-check">
                    <input type="checkbox" checked={!!editing.winrm.insecureTls}
                      onChange={(e) => setEditingField({ winrm: { ...editing.winrm, insecureTls: e.target.checked } })} />
                    Skip TLS validation (self-signed lab)
                  </label>
                </div>
              </div>
            )}

            {editing.kind === "kubernetes" && (
              <div className="pp-box">
                <h3>Kubernetes</h3>
                <div className="pp-grid">
                  <label className="pp-field"><span>Kubeconfig path on target</span>
                    <input className="pp-input" value={editing.kubernetes.kubeconfigFile}
                      onChange={(e) => setEditingField({ kubernetes: { ...editing.kubernetes, kubeconfigFile: e.target.value } })} />
                  </label>
                  <label className="pp-field"><span>Context</span>
                    <input className="pp-input" value={editing.kubernetes.context}
                      onChange={(e) => setEditingField({ kubernetes: { ...editing.kubernetes, context: e.target.value } })} />
                  </label>
                  <label className="pp-field"><span>Default namespace</span>
                    <input className="pp-input" value={editing.kubernetes.namespace}
                      onChange={(e) => setEditingField({ kubernetes: { ...editing.kubernetes, namespace: e.target.value } })} />
                  </label>
                </div>
              </div>
            )}

            <div className="pp-box">
              <h3>Services / health checks (optional)</h3>
              {(editing.services || []).map((s: any, i: number) => {
                const updSvc = (patch: Record<string, any>) => {
                  const ns = [...editing.services];
                  ns[i] = { ...ns[i], ...patch };
                  setEditingField({ services: ns });
                };
                return (
                  <div className="pp-grid" key={i}>
                    <label className="pp-field"><span>Name *</span>
                      <input className="pp-input" value={s.name || ""} onChange={(e) => updSvc({ name: e.target.value })} />
                    </label>
                    <label className="pp-field"><span>Container</span>
                      <input className="pp-input" value={s.container || ""} onChange={(e) => updSvc({ container: e.target.value })} />
                    </label>
                    <label className="pp-field"><span>URL</span>
                      <input className="pp-input" value={s.url || ""} onChange={(e) => updSvc({ url: e.target.value })} />
                    </label>
                    <label className="pp-field"><span>Health path</span>
                      <input className="pp-input" value={s.healthPath || "/"} onChange={(e) => updSvc({ healthPath: e.target.value })} />
                    </label>
                    <label className="pp-field"><span>Namespace / workload</span>
                      <input className="pp-input" placeholder="lab / Deployment/name" value={s.workload || s.namespace || ""}
                        onChange={(e) => updSvc({ workload: e.target.value })} />
                    </label>
                    <div style={{ display: "flex", alignItems: "flex-end" }}>
                      <button type="button" className="pp-btn pp-btn-danger pp-btn-sm"
                        onClick={() => setEditingField({ services: editing.services.filter((_: any, j: number) => j !== i) })}>
                        Remove
                      </button>
                    </div>
                  </div>
                );
              })}
              <div>
                <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm"
                  onClick={() => setEditingField({ services: [...(editing.services || []), { name: "", container: "", url: "", healthPath: "/" }] })}>
                  + Add service
                </button>
              </div>
            </div>

            <div className="pp-row">
              <button type="button" className="pp-btn" disabled={busy === "target"} onClick={() => void saveTarget()}>
                <Save size={14} /> Save target
              </button>
              <button type="button" className="pp-btn pp-btn-ghost" onClick={() => setEditing(null)}>Cancel</button>
            </div>
          </div>
        )}
      </section>

      {/* ---------------------------------------------------- Import scanner report */}
      <section className="pp-card">
        <div className="pp-card-head">
          <h2><Upload size={16} aria-hidden="true" /> Import scanner report (JSON)</h2>
          <p>Upload or paste a Trivy / Grype / OSV / Nuclei / generic / CrowdStrike / Tenable / Rapid7 / Qualys report. Findings are normalised and stored for real.</p>
        </div>
        <div className="pp-grid">
          <label className="pp-field"><span>Scanner / report type</span>
            <select className="pp-select" value={importScanner} onChange={(e) => setImportScanner(e.target.value)}>
              <option value="auto">Auto-detect</option>
              <option value="trivy">Trivy</option>
              <option value="grype">Grype</option>
              <option value="osv">OSV-Scanner</option>
              <option value="nuclei">Nuclei</option>
              <option value="generic">Generic findings JSON</option>
              <option value="crowdstrike">CrowdStrike export</option>
              <option value="tenable">Tenable export</option>
              <option value="rapid7">Rapid7 export</option>
              <option value="qualys">Qualys VMDR (XML)</option>
            </select>
          </label>
          <label className="pp-field"><span>Target (optional)</span>
            <select className="pp-select" value={importTarget} onChange={(e) => setImportTarget(e.target.value)}>
              <option value="">(no specific target)</option>
              {(cfg.targets || []).map((t: any) => <option key={t.id} value={t.id}>{t.id} ({t.kind})</option>)}
            </select>
          </label>
          <label className="pp-field"><span>Report file</span>
            <input className="pp-input" type="file" accept=".json,.jsonl,.xml,.txt"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                if (!f) return;
                try { setImportText(await f.text()); notify(`Loaded ${f.name}.`); }
                catch (err: any) { notify(String(err?.message || err), true); }
              }} />
          </label>
        </div>
        <label className="pp-field">
          <span>Report JSON / XML / JSONL</span>
          <textarea className="pp-textarea" rows={5} value={importText} onChange={(e) => setImportText(e.target.value)}
            placeholder='{"findings":[{"cve":"CVE-2024-0001","package":"lodash","installed_version":"4.17.15","fixed_version":"4.17.21","hostname":"web-01","severity":"high","cvss":7.5}]}' />
        </label>
        <div>
          <button type="button" className="pp-btn" disabled={busy === "import"} onClick={() => void doImport()}>
            <Upload size={14} /> Import report
          </button>
        </div>
        {importResult && <pre className="pp-code">{importResult}</pre>}
      </section>

      {/* -------------------------------------------------- Live webhook ingestion */}
      <section className="pp-card">
        <div className="pp-card-head">
          <h2><Webhook size={16} aria-hidden="true" /> Live webhook ingestion</h2>
          <p>
            Let scanners, CI jobs or vulnerability platforms push results in real time. Every push is
            normalised, stored as real findings in the knowledge graph and kept as an evidence snapshot.
          </p>
        </div>
        <div className="pp-grid-2">
          <div className="pp-box">
            <h3>Endpoint</h3>
            <pre className="pp-code" style={{ maxHeight: "none" }}>{`POST ${PATCHPILOT_BASE}/api/webhooks/ingest`}</pre>
            <div className="pp-muted">
              Optional query params or headers: <code>?scanner=auto|trivy|grype|osv|nuclei|generic|crowdstrike|tenable|rapid7|qualys</code>{" "}
              (or <code>X-Scanner</code>) and <code>?target_id=&lt;target&gt;</code> (or <code>X-Target-Id</code>).
              Send the raw report (JSON / JSONL / XML) as the request body.
            </div>
            <pre className="pp-code" style={{ maxHeight: "none" }}>{`curl -X POST "${PATCHPILOT_BASE}/api/webhooks/ingest?scanner=auto&target_id=lab-linux" \\\n  -H "X-Webhook-Token: <token>" -H "Content-Type: application/json" \\\n  --data-binary @scan-report.json`}</pre>
            <div className="pp-muted">
              Also available as <code>{"POST /api/webhooks/ingest/<scanner>"}</code>. Duplicate findings are
              de-duplicated by stable id; malformed entries become warnings, never crashes.
            </div>
          </div>
          <div className="pp-box">
            <h3>Webhook access</h3>
            <label className="pp-check">
              <input type="checkbox" checked={cfg.webhooks?.enabled !== false}
                onChange={(e) => void saveWebhook({ enabled: e.target.checked })} />
              Enable webhook ingestion
            </label>
            <div className="pp-muted">
              Token:{" "}
              {cfg.webhooks?.tokenConfigured
                ? <b style={{ color: "var(--color-accent)" }}>configured</b>
                : <b style={{ color: "var(--color-warn)" }}>not configured — the endpoint rejects pushes until a token is set</b>}
              {" "}— every request needs <code>X-Webhook-Token</code> or <code>Authorization: Bearer &lt;token&gt;</code>.
            </div>
            <div className="pp-row">
              <button type="button" className="pp-btn" disabled={busy === "webhook"}
                onClick={() => void saveWebhook({ generateToken: true })}>
                <KeyRound size={13} aria-hidden="true" /> Generate new token
              </button>
            </div>
            <div className="pp-row" style={{ alignItems: "flex-end" }}>
              <label className="pp-field" style={{ flex: 1 }}>
                <span>Or set your own token (write-only)</span>
                <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current token"
                  value={webhookTokenInput} onChange={(e) => setWebhookTokenInput(e.target.value)} />
              </label>
              <button type="button" className="pp-btn pp-btn-ghost" disabled={busy === "webhook" || !webhookTokenInput.trim()}
                onClick={() => void saveWebhook({ token: webhookTokenInput.trim() })}>
                Save token
              </button>
            </div>
            {webhookTokenInfo && (
              <div className="pp-box" style={{ borderColor: "var(--color-accent)" }}>
                <div className="pp-row" style={{ justifyContent: "space-between" }}>
                  <b>New webhook token — copy it now (it is not shown again)</b>
                  <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm"
                    onClick={() => { void navigator.clipboard?.writeText(webhookTokenInfo); notify("Webhook token copied."); }}>
                    <Copy size={12} aria-hidden="true" /> Copy
                  </button>
                </div>
                <pre className="pp-code" style={{ maxHeight: "none" }}>{webhookTokenInfo}</pre>
              </div>
            )}
            {webhookResult && !webhookTokenInfo && <pre className="pp-code">{webhookResult}</pre>}
          </div>
        </div>
      </section>

      {/* ----------------------------------------------------- Vulnerability platforms */}
      <section className="pp-card">
        <div className="pp-card-head">
          <h2><Plug size={16} aria-hidden="true" /> Vulnerability platforms</h2>
          <p>Real live pulls from CrowdStrike Falcon, Tenable.io, Rapid7 InsightVM and Qualys VMDR. Secrets are write-only; pulls ingest normalised findings into the same store and graph.</p>
        </div>
        <div className="pp-grid-2">
          {platformBox("crowdstrike", "CrowdStrike Falcon (Spotlight)", (
            <>
              <label className="pp-check">
                <input type="checkbox" checked={!!pf.crowdstrike?.enabled} onChange={(e) => set("platforms.crowdstrike.enabled", e.target.checked)} />
                Enable CrowdStrike
              </label>
              <div className="pp-grid">
                <label className="pp-field"><span>API base URL</span>
                  <input className="pp-input" value={pf.crowdstrike?.baseUrl || ""} placeholder="https://api.crowdstrike.com"
                    onChange={(e) => set("platforms.crowdstrike.baseUrl", e.target.value)} />
                </label>
                <label className="pp-field"><span>Client ID</span>
                  <input className="pp-input" value={pf.crowdstrike?.clientId || ""}
                    onChange={(e) => set("platforms.crowdstrike.clientId", e.target.value)} />
                </label>
                <label className="pp-field">
                  <span>Client secret {pf.crowdstrike?.clientSecretConfigured ? "(configured)" : "(not configured)"}</span>
                  <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current secret"
                    value={pf.crowdstrike?.clientSecret || ""} onChange={(e) => set("platforms.crowdstrike.clientSecret", e.target.value)} />
                </label>
                <label className="pp-field"><span>Max results</span>
                  <input className="pp-input" type="number" value={pf.crowdstrike?.maxResults ?? 500}
                    onChange={(e) => set("platforms.crowdstrike.maxResults", Number(e.target.value))} />
                </label>
              </div>
            </>
          ))}
          {platformBox("tenable", "Tenable.io", (
            <>
              <label className="pp-check">
                <input type="checkbox" checked={!!pf.tenable?.enabled} onChange={(e) => set("platforms.tenable.enabled", e.target.checked)} />
                Enable Tenable
              </label>
              <div className="pp-grid">
                <label className="pp-field"><span>API base URL</span>
                  <input className="pp-input" value={pf.tenable?.baseUrl || ""} placeholder="https://cloud.tenable.com"
                    onChange={(e) => set("platforms.tenable.baseUrl", e.target.value)} />
                </label>
                <label className="pp-field">
                  <span>Access key {pf.tenable?.accessKeyConfigured ? "(configured)" : "(not configured)"}</span>
                  <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current key"
                    value={pf.tenable?.accessKey || ""} onChange={(e) => set("platforms.tenable.accessKey", e.target.value)} />
                </label>
                <label className="pp-field">
                  <span>Secret key {pf.tenable?.secretKeyConfigured ? "(configured)" : "(not configured)"}</span>
                  <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current key"
                    value={pf.tenable?.secretKey || ""} onChange={(e) => set("platforms.tenable.secretKey", e.target.value)} />
                </label>
                <label className="pp-field"><span>Max results</span>
                  <input className="pp-input" type="number" value={pf.tenable?.maxResults ?? 500}
                    onChange={(e) => set("platforms.tenable.maxResults", Number(e.target.value))} />
                </label>
              </div>
            </>
          ))}
          {platformBox("rapid7", "Rapid7 InsightVM", (
            <>
              <label className="pp-check">
                <input type="checkbox" checked={!!pf.rapid7?.enabled} onChange={(e) => set("platforms.rapid7.enabled", e.target.checked)} />
                Enable Rapid7
              </label>
              <div className="pp-grid">
                <label className="pp-field"><span>API base URL</span>
                  <input className="pp-input" value={pf.rapid7?.baseUrl || ""} placeholder="https://your-insightvm:3780"
                    onChange={(e) => set("platforms.rapid7.baseUrl", e.target.value)} />
                </label>
                <label className="pp-field"><span>Username</span>
                  <input className="pp-input" value={pf.rapid7?.username || ""}
                    onChange={(e) => set("platforms.rapid7.username", e.target.value)} />
                </label>
                <label className="pp-field">
                  <span>Password / API key {pf.rapid7?.passwordConfigured ? "(configured)" : "(not configured)"}</span>
                  <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current secret"
                    value={pf.rapid7?.password || ""} onChange={(e) => set("platforms.rapid7.password", e.target.value)} />
                </label>
                <label className="pp-field"><span>Max results</span>
                  <input className="pp-input" type="number" value={pf.rapid7?.maxResults ?? 500}
                    onChange={(e) => set("platforms.rapid7.maxResults", Number(e.target.value))} />
                </label>
              </div>
            </>
          ))}
          {platformBox("qualys", "Qualys VMDR", (
            <>
              <label className="pp-check">
                <input type="checkbox" checked={!!pf.qualys?.enabled} onChange={(e) => set("platforms.qualys.enabled", e.target.checked)} />
                Enable Qualys
              </label>
              <div className="pp-grid">
                <label className="pp-field"><span>API base URL</span>
                  <input className="pp-input" value={pf.qualys?.baseUrl || ""} placeholder="https://qualysapi.qualys.com"
                    onChange={(e) => set("platforms.qualys.baseUrl", e.target.value)} />
                </label>
                <label className="pp-field"><span>Username</span>
                  <input className="pp-input" value={pf.qualys?.username || ""}
                    onChange={(e) => set("platforms.qualys.username", e.target.value)} />
                </label>
                <label className="pp-field">
                  <span>Password {pf.qualys?.passwordConfigured ? "(configured)" : "(not configured)"}</span>
                  <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current secret"
                    value={pf.qualys?.password || ""} onChange={(e) => set("platforms.qualys.password", e.target.value)} />
                </label>
                <label className="pp-field"><span>Max results</span>
                  <input className="pp-input" type="number" value={pf.qualys?.maxResults ?? 500}
                    onChange={(e) => set("platforms.qualys.maxResults", Number(e.target.value))} />
                </label>
              </div>
            </>
          ))}
        </div>
        <div>
          <button type="button" className="pp-btn" disabled={busy === "platforms"} onClick={() => void savePlatforms()}>
            <Save size={14} /> Save platforms
          </button>
        </div>
        <div className="pp-muted">Pulling runs immediately against the live platform API using saved credentials.</div>
        {platformResult && <pre className="pp-code">{platformResult}</pre>}
      </section>

      {/* ---------------------------------------------------------------- CI / CD */}
      <section className="pp-card">
        <div className="pp-card-head">
          <h2><ShieldCheck size={16} aria-hidden="true" /> CI/CD providers</h2>
          <p>GitHub and GitLab — provider tokens plus per-repository access (enabled, read/write/admin, optional per-repo token &amp; API URL). Tokens are write-only.</p>
        </div>
        <div className="pp-subhead">GitHub</div>
        <div className="pp-grid">
          <label className="pp-check" style={{ alignSelf: "flex-end", paddingBottom: "0.45rem" }}>
            <input type="checkbox" checked={!!form.ci.github.enabled} onChange={(e) => set("ci.github.enabled", e.target.checked)} />
            Enable GitHub
          </label>
          <label className="pp-field"><span>API URL</span>
            <input className="pp-input" value={form.ci.github.apiUrl || ""} placeholder="https://api.github.com"
              onChange={(e) => set("ci.github.apiUrl", e.target.value)} />
          </label>
          <label className="pp-field">
            <span>Provider token {cfg.ci?.github?.tokenConfigured ? "(configured)" : "(not configured)"}</span>
            <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current token"
              value={form.ci.github.token || ""} onChange={(e) => set("ci.github.token", e.target.value)} />
          </label>
        </div>
        {(form.ci.github.repositories || []).map((r: any, i: number) => repoEditor("github", r, i))}
        <div>
          <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm"
            onClick={() => set("ci.github.repositories", [...(form.ci.github.repositories || []), blankRepo("github")])}>
            + Add GitHub repository
          </button>
        </div>
        <div className="pp-subhead" style={{ marginTop: "0.4rem" }}>GitLab</div>
        <div className="pp-grid">
          <label className="pp-check" style={{ alignSelf: "flex-end", paddingBottom: "0.45rem" }}>
            <input type="checkbox" checked={!!form.ci.gitlab.enabled} onChange={(e) => set("ci.gitlab.enabled", e.target.checked)} />
            Enable GitLab
          </label>
          <label className="pp-field"><span>API URL</span>
            <input className="pp-input" value={form.ci.gitlab.apiUrl || ""} placeholder="https://gitlab.com/api/v4"
              onChange={(e) => set("ci.gitlab.apiUrl", e.target.value)} />
          </label>
          <label className="pp-field">
            <span>Provider token {cfg.ci?.gitlab?.tokenConfigured ? "(configured)" : "(not configured)"}</span>
            <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current token"
              value={form.ci.gitlab.token || ""} onChange={(e) => set("ci.gitlab.token", e.target.value)} />
          </label>
        </div>
        {(form.ci.gitlab.repositories || []).map((r: any, i: number) => repoEditor("gitlab", r, i))}
        <div>
          <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm"
            onClick={() => set("ci.gitlab.repositories", [...(form.ci.gitlab.repositories || []), blankRepo("gitlab")])}>
            + Add GitLab project
          </button>
        </div>
        <div>
          <button type="button" className="pp-btn" disabled={busy === "ci"} onClick={() => void saveCi()}>
            <Save size={14} /> Save CI/CD providers
          </button>
        </div>
      </section>

      {/* -------------------------------------------------------------------- LLM */}
      <section className="pp-card">
        <div className="pp-card-head">
          <h2><KeyRound size={16} aria-hidden="true" /> LLM</h2>
          <p>OpenAI-compatible endpoint · API key is write-only · usage below is provider-reported, never estimated.</p>
        </div>
        <div className="pp-grid">
          <label className="pp-field"><span>Provider</span>
            <select className="pp-select" value={form.llm.provider || "openai"} onChange={(e) => set("llm.provider", e.target.value)}>
              <option value="openai">OpenAI-compatible</option>
            </select>
          </label>
          <label className="pp-field"><span>Base URL</span>
            <input className="pp-input" value={form.llm.baseUrl || ""} onChange={(e) => set("llm.baseUrl", e.target.value)} />
          </label>
          <label className="pp-field"><span>Model</span>
            <input className="pp-input" value={form.llm.model || ""} onChange={(e) => set("llm.model", e.target.value)} />
          </label>
          <label className="pp-field">
            <span>API key {form.llm.apiKeyConfigured ? "(configured)" : "(not configured)"}</span>
            <input className="pp-input" type="password" autoComplete="new-password" placeholder="Blank = keep current key"
              value={form.llm.apiKey || ""} onChange={(e) => set("llm.apiKey", e.target.value)} />
          </label>
          <label className="pp-field"><span>Timeout (seconds)</span>
            <input className="pp-input" type="number" value={form.llm.timeoutSeconds ?? 120}
              onChange={(e) => set("llm.timeoutSeconds", Number(e.target.value))} />
          </label>
          <label className="pp-field"><span>Retries</span>
            <input className="pp-input" type="number" value={form.llm.maxRetries ?? 3}
              onChange={(e) => set("llm.maxRetries", Number(e.target.value))} />
          </label>
          <label className="pp-field"><span>Fallback prompt price USD / 1M tokens (optional)</span>
            <input className="pp-input" type="number" min="0" step="0.01"
              value={form.llm.pricingPromptPerM ?? ""}
              onChange={(e) => set("llm.pricingPromptPerM", e.target.value === "" ? null : Number(e.target.value))} />
          </label>
          <label className="pp-field"><span>Fallback completion price USD / 1M tokens (optional)</span>
            <input className="pp-input" type="number" min="0" step="0.01"
              value={form.llm.pricingCompletionPerM ?? ""}
              onChange={(e) => set("llm.pricingCompletionPerM", e.target.value === "" ? null : Number(e.target.value))} />
          </label>
        </div>
        <div className="pp-row">
          <button type="button" className="pp-btn" disabled={busy === "llm"} onClick={() => void saveLlm()}>
            <Save size={14} /> Save LLM
          </button>
          <span className="pp-muted">
            Rates are fetched live from the provider models API; these fields are only a fallback when the provider does not
            expose pricing. USD cost is provider-reported per call (usage.cost / list_cost) or computed from real tokens at
            those rates — never estimated.
          </span>
        </div>

        <div className="pp-box">
          <div className="pp-repo-head">
            <h3>LLM cost (USD) &amp; token usage</h3>
            <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => void loadUsage(true)} title="Re-check the live provider pricing API and refresh usage">
              <RefreshCw size={12} /> Refresh live pricing
            </button>
          </div>
          {!u && <div className="pp-muted">Loading usage…</div>}
          {u && (() => {
            const usd = (v: any) => {
              if (v == null) return null;
              const n = Number(v);
              if (!Number.isFinite(n)) return null;
              if (n === 0) return "$0.00";
              if (Math.abs(n) < 0.01) return `$${n.toFixed(4)}`;
              return `$${n.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 4 })}`;
            };
            const spend = usageCost(ut);
            const breakdown = costBreakdown(ut);
            const pr = u.pricing || {};
            const rate = pr.rate || {};
            const sourceLabel = pr.source === "provider_models_api"
              ? `provider models API (${pr.modelsUrl || "models endpoint"})`
              : pr.source === "models.dev registry"
                ? `models.dev pricing registry${pr.sourceDetail ? ` — ${pr.sourceDetail}` : ""}`
                : pr.source === "config"
                  ? "operator fallback prices in Settings (provider rate card unavailable)"
                  : pr.source === "unavailable"
                    ? "provider pricing unavailable — provider-reported cost fields only"
                    : pr.source || "provider-reported per call";
            return (
              <>
                <div className="ppx-cost-hero">
                  <div className="ppx-cost-hero-main">
                    <span className="ppx-kicker">USD · vendor list-price value of the real tokens</span>
                    <div className="ppx-cost-amount">{usd(spend.vendor) || "—"}</div>
                    <div className="ppx-muted">
                      {fmt(ut.totalTokens)} tokens · {fmt(ut.calls)} calls ({fmt(ut.reportedCalls)} reported, {fmt(ut.unreportedCalls)} unreported)
                      {ut.cachedTokens ? ` · ${fmt(ut.cachedTokens)} cached` : ""}
                    </div>
                    <div className="ppx-muted">
                      {fmt(ut.promptTokens)} prompt · {fmt(ut.completionTokens)} completion · last 7 days {fmt(u.last7Days?.totalTokens)} tokens
                    </div>
                  </div>
                  <div className="ppx-cost-hero-side">
                    {breakdown.length ? breakdown.map((b: string, i: number) => <div key={i} className="ppx-cost-line">{b}</div>) : <div className="ppx-muted">No USD source split yet.</div>}
                    <div className="ppx-muted ppx-small">
                      Real provider-reported tokens per call. Headline USD is the vendor list-price value (provider-reported list_cost when
                      returned, else computed from the live pricing API). Billed USD is provider-reported usage.cost — e.g. OpenCode Go bills
                      $0 while its list-price value is shown.
                    </div>
                  </div>
                </div>
                <div className="ppx-muted">
                  Pricing source: {sourceLabel}
                  {pr.fetchedAt ? ` · checked ${String(pr.fetchedAt).slice(0, 19).replace("T", " ")} UTC` : ""}
                  {rate && (rate.inputPerM != null || rate.outputPerM != null) ? (
                    <> · <span className="pp-mono">{pr.model || "model"}</span>: input ${rate.inputPerM ?? "?"}/1M, output ${rate.outputPerM ?? "?"}/1M{rate.cacheReadPerM != null ? `, cached read $${rate.cacheReadPerM}/1M` : ""}{rate.multipliers?.length ? " (+ time-window multipliers)" : ""}</>
                  ) : null}
                  {ut.unpricedCalls ? ` · ${fmt(ut.unpricedCalls)} call(s) without pricing data (never estimated)` : ""}
                </div>
                {(u.byModel || []).length > 0 ? (
                  <div className="pp-table-wrap">
                    <table className="pp-table">
                      <thead><tr><th>Model</th><th>Calls</th><th>Total tokens</th><th>Prompt</th><th>Completion</th><th>Vendor value (USD)</th><th>Billed (USD)</th><th>Cost basis</th></tr></thead>
                      <tbody>
                        {(u.byModel || []).map((m: any) => {
                          const mc = usageCost(m);
                          const basis = Object.entries(m.costSources || {}).map(([k, v]) => `${k} ${v}`).join(" · ") || (m.billingSource ? String(m.billingSource) : "—");
                          return (
                            <tr key={m.model}>
                              <td className="pp-mono">{m.model}{m.billingSources?.length ? <div className="pp-muted">billing: {m.billingSources.join(", ")}</div> : null}</td>
                              <td>{fmt(m.calls)} <span className="pp-muted">({fmt(m.reportedCalls)} reported)</span></td>
                              <td><b>{fmt(m.totalTokens)}</b></td>
                              <td>{fmt(m.promptTokens)}</td>
                              <td>{fmt(m.completionTokens)}</td>
                              <td><b className="ppx-usd">{usd(mc.vendor) || "—"}</b></td>
                              <td>{mc.billed != null ? usd(mc.billed) : "—"}</td>
                              <td className="pp-muted">{basis}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="pp-muted">No LLM calls recorded yet.</div>
                )}
                <div className="pp-subhead">By day of week (real timestamps)</div>
                {(u.byWeekday || []).map((d: any) => (
                  <div className="pp-week" key={d.label}>
                    <span className="pp-week-label">{d.label}</span>
                    <span className="pp-week-track">
                      <span className="pp-week-fill" style={{ width: `${Math.round(((d.tokens || 0) / maxTok) * 100)}%` }} />
                    </span>
                    <span className="pp-week-val">
                      <b>{usd(d.vendorCostUsd ?? d.costUsd) || "—"}</b> · {fmt(d.tokens)} tok · {fmt(d.calls)} calls · {fmt(d.runs)} runs
                    </span>
                  </div>
                ))}
                <div className="pp-muted">{u.note || ""}</div>
              </>
            );
          })()}
        </div>
      </section>
    </div>
  );
}
