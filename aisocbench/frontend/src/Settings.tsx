import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bell,
  Gauge,
  Plus,
  Radar,
  Save,
  Scale,
  Trash2,
  UserCog,
} from "lucide-react";
import {
  date,
  fetchDepartmentRules,
  fetchSettingsSummary,
  human,
  saveDepartmentRules,
  type DepartmentRule,
} from "./api";
import { Notice } from "./Queue";
import { SettingsRow } from "./ui/SettingsRow";
import { CrowdStrikeCard } from "./CrowdStrike";
import "./ui/ui.css";

const PREFIX = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/;
export function rulesError(rules: DepartmentRule[]) {
  const seen = new Set<string>();
  for (const r of rules) {
    if (!PREFIX.test(r.prefix.trim()))
      return "Each prefix needs 1–32 letters, digits, dots, dashes or underscores.";
    if (!r.department.trim()) return "Each prefix needs a department name.";
    const k = r.prefix.trim().toUpperCase();
    if (seen.has(k)) return `The prefix "${r.prefix}" is listed twice.`;
    seen.add(k);
  }
  return "";
}

function DepartmentEditor({ csrf }: { csrf: string }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["department-rules"],
    queryFn: fetchDepartmentRules,
  });
  const [draft, setDraft] = useState<DepartmentRule[] | null>(null);
  const rules = draft ?? q.data?.rules ?? [];
  const err = rulesError(rules);
  const save = useMutation({
    mutationFn: () =>
      saveDepartmentRules(
        csrf,
        rules.map((r) => ({
          prefix: r.prefix.trim(),
          department: r.department.trim(),
        })),
      ),
    onSuccess: (data) => {
      qc.setQueryData(["department-rules"], data);
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      void qc.invalidateQueries({ queryKey: ["risks"] });
      setDraft(null);
    },
  });
  const edit = (i: number, p: Partial<DepartmentRule>) =>
    setDraft(rules.map((r, j) => (j === i ? { ...r, ...p } : r)));
  if (q.error)
    return <Notice error={q.error as Error} retry={() => void q.refetch()} />;
  return (
    <section
      className="ui-card"
      aria-label="Department mapping"
      id="departments"
    >
      <header className="ui-card-head">
        <div>
          <h2>Department mapping</h2>
          <p className="ui-card-sub">
            Hosts whose name starts with a prefix are counted under that
            department in Department-wise Risk.
            {q.data?.default
              ? " Showing the built-in defaults."
              : q.data?.updatedAt
                ? ` Last changed ${date(q.data.updatedAt)}.`
                : ""}
          </p>
        </div>
        <div className="ui-card-actions">
          {draft && (
            <button className="btn-ghost" onClick={() => setDraft(null)}>
              Discard
            </button>
          )}
          <button
            className="btn-primary"
            disabled={!draft || Boolean(err) || save.isPending}
            onClick={() => save.mutate()}
          >
            <Save size={16} aria-hidden="true" />{" "}
            {save.isPending ? "Saving…" : "Save mapping"}
          </button>
        </div>
      </header>
      <table className="rules-table">
        <thead>
          <tr>
            <th scope="col">Host prefix</th>
            <th scope="col">Department</th>
            <th scope="col">
              <span className="sr-only">Remove</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rules.map((r, i) => (
            <tr key={i}>
              <td>
                <input
                  aria-label={`Prefix ${i + 1}`}
                  value={r.prefix}
                  maxLength={32}
                  onChange={(e) => edit(i, { prefix: e.target.value })}
                />
              </td>
              <td>
                <input
                  aria-label={`Department for prefix ${i + 1}`}
                  value={r.department}
                  maxLength={80}
                  onChange={(e) => edit(i, { department: e.target.value })}
                />
              </td>
              <td>
                <button
                  className="icon-btn danger"
                  aria-label={`Remove prefix ${r.prefix || i + 1}`}
                  onClick={() => setDraft(rules.filter((_, j) => j !== i))}
                >
                  <Trash2 size={14} />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <button
        className="btn-ghost"
        onClick={() => setDraft([...rules, { prefix: "", department: "" }])}
      >
        <Plus size={16} aria-hidden="true" /> Add prefix
      </button>
      {err && draft && (
        <p className="field-error" role="alert">
          {err}
        </p>
      )}
      {save.error && (
        <p className="field-error" role="alert">
          The mapping could not be saved. Your role may not allow changing
          settings.
        </p>
      )}
    </section>
  );
}

export function Settings({ csrf }: { csrf: string }) {
  const q = useQuery({
    queryKey: ["settings-summary"],
    queryFn: fetchSettingsSummary,
  });
  const s = q.data;
  const live = s?.sources.items.filter((i) => i.state !== "unconfigured") ?? [];
  return (
    <div className="settings">
      <div className="dash-head">
        <div>
          <h1>Settings &amp; Integrations</h1>
          <p className="muted-note">
            How risk is scored, where alerts come from, which integrations are
            connected and who is notified.
          </p>
        </div>
      </div>
      {q.error ? (
        <Notice error={q.error as Error} retry={() => void q.refetch()} />
      ) : (
        <section className="ui-card" aria-label="Configuration areas">
          <ul className="settings-list">
            <SettingsRow
              icon={Scale}
              title="Risk Logic"
              href="#/ciso"
              helper={
                !s
                  ? "Loading…"
                  : s.riskLogic.default
                    ? "Using the default risk-v1 weighting. Adjust factor weights from CISO Intelligence."
                    : `Policy version ${s.riskLogic.policyVersion}${s.riskLogic.updatedAt ? ", updated " + date(s.riskLogic.updatedAt) : ""}.`
              }
            />
            <SettingsRow
              icon={Radar}
              title="Endpoints & Telemetry Scope"
              href="#/endpoints"
              helper={
                !s
                  ? "Loading…"
                  : `4 supported endpoints (BEH from CrowdStrike, Chaos Game, UPG, GitLab Server for Chaos Game) · ${
                      live.length
                        ? `${live.length} of ${s.sources.items.length} connected: ${live.map((i) => i.name).join(", ")}.`
                        : "Configure CrowdStrike Falcon credentials in .env (see CONNECT.md)."
                    }`
              }
              meta={
                s && (
                  <span
                    className="status-chip"
                    data-ok={live.length > 0 || undefined}
                  >
                    {live.length ? "Connected" : "Not connected"}
                  </span>
                )
              }
            />
            <SettingsRow
              icon={Bell}
              title="Notification"
              href="#/settings"
              helper={
                !s
                  ? "Loading…"
                  : s.notifications.channels.length
                    ? `Reports go to ${s.notifications.channels.map(human).join(", ")}.`
                    : "No Slack or Teams channel yet. Set SOC_SLACK_WEBHOOK_URL or SOC_TEAMS_WEBHOOK_URL (see CONNECT.md)."
              }
              meta={
                s && (
                  <span
                    className="status-chip"
                    data-ok={s.notifications.channels.length > 0 || undefined}
                  >
                    {s.notifications.channels.length ? "On" : "Off"}
                  </span>
                )
              }
            />
            <SettingsRow
              icon={Gauge}
              title="KPI & Metrics"
              href="#/kpis"
              helper={
                !s
                  ? "Loading…"
                  : `${s.kpis.count} KPI definition${s.kpis.count === 1 ? "" : "s"}. Choose, order and set thresholds.`
              }
            />
            <SettingsRow
              icon={UserCog}
              title="Account & Admin"
              href="#/account"
              helper={
                !s
                  ? "Loading…"
                  : `${s.account.email} · ${human(s.account.role)}. Password, sessions and team access.`
              }
            />
          </ul>
        </section>
      )}
      <CrowdStrikeCard csrf={csrf} role={s?.account.role} />
      <DepartmentEditor csrf={csrf} />
    </div>
  );
}
