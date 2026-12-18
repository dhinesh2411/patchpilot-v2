import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Bot } from "lucide-react";
import { api, human } from "./api";
import { PolicyInventory } from "./Inventory";
import { Notice } from "./Queue";

type Inventory = {
  agents: { id: string; name: string; state: string; responsibility: string }[];
  models: {
    model: string;
    stage: string;
    runs: number;
    inputTokens: number | null;
    outputTokens: number | null;
  }[];
};

// All 13 agent roles — matches ai-agents/registry.py ROLES tuple.
const AGENT_REGISTRY = [
  {
    key: "supervisor",
    label: "Supervisor",
    runtime: "worker",
    description:
      "Orchestrates the investigation pipeline; routes cases to triage, deep and advanced agents; never assigns itself a case.",
    capabilities: ["route_case", "close_case", "escalate"],
  },
  {
    key: "triage",
    label: "Triage (L1)",
    runtime: "model",
    description:
      "First-pass analysis of raw alerts. Classifies noise vs. genuine threat, extracts indicators, maps to ATT&CK.",
    capabilities: ["triage_case", "read_case"],
  },
  {
    key: "deep",
    label: "Deep Investigation (L2)",
    runtime: "model",
    description:
      "Full investigation of promoted cases. Correlates evidence, builds attack narrative, produces structured findings.",
    capabilities: ["investigate_case", "read_case", "enrich"],
  },
  {
    key: "advanced",
    label: "Advanced Analysis (L3)",
    runtime: "model",
    description:
      "Complex, multi-stage incidents requiring expert reasoning. Adversarial validation, threat actor attribution.",
    capabilities: ["investigate_case", "read_case", "enrich", "correlate"],
  },
  {
    key: "verification",
    label: "Verification",
    runtime: "worker",
    description:
      "Independent closure verification. A case cannot be closed solely on AI classification — this role provides a second gate.",
    capabilities: ["read_case", "verify"],
  },
  {
    key: "reporting",
    label: "Reporting",
    runtime: "worker",
    description:
      "Generates CISO briefings, executive summaries and investigation reports from verified investigation outcomes.",
    capabilities: ["read_case", "read_evidence", "write_report"],
  },
  {
    key: "intel",
    label: "Threat Intelligence",
    runtime: "model",
    description:
      "IOC enrichment via VirusTotal, CISA KEV, MITRE ATT&CK. Provides intelligence context to L2/L3 agents.",
    capabilities: ["ioc_lookup", "mitre_lookup", "read_case"],
  },
  {
    key: "assistant",
    label: "SOC Assistant",
    runtime: "model",
    description:
      "Interactive AI assistant for SOC analysts. Answers questions about cases and telemetry; never takes autonomous actions.",
    capabilities: ["read_case", "read_evidence", "chat"],
  },
  {
    key: "voice",
    label: "Voice Delivery",
    runtime: "worker",
    description:
      "Delivers high-severity alert notifications via voice calls. Triggered by escalation; uses pre-approved call routes.",
    capabilities: ["voice_call"],
  },
  {
    key: "threat_hunt",
    label: "Threat Intel Correlation",
    runtime: "worker",
    description:
      "Runs hypothesis-driven Threat Intel correlations against scoped telemetry. Maps findings to ATT&CK. Never queries outside authorized application scope.",
    capabilities: ["scoped_telemetry_read", "intel_persist"],
  },
  {
    key: "detection_engineering",
    label: "Detection Engineering",
    runtime: "worker",
    description:
      "Generates evidence-driven CQL correlation rules from verified security events. Applies structured 8-gate review. Never deploys without policy authorization.",
    capabilities: [
      "scoped_telemetry_read",
      "rule_candidate_persist",
      "rule_read",
    ],
  },
  {
    key: "correlation",
    label: "Correlation",
    runtime: "worker",
    description:
      "Builds entity relationship models across events, assets, users and sessions. Identifies attack chains. Distinguishes observed from inferred relationships.",
    capabilities: ["scoped_telemetry_read", "correlation_persist"],
  },
  {
    key: "risk_assessment",
    label: "Risk Assessment",
    runtime: "worker",
    description:
      "Computes deterministic risk scores from investigation outcomes, asset criticality and telemetry coverage. Missing telemetry is never scored as zero risk.",
    capabilities: ["risk_read", "risk_persist"],
  },
] as const;

const MODEL_AGENTS = new Set([
  "triage",
  "deep",
  "advanced",
  "intel",
  "assistant",
]);

export function Agents() {
  const [section, setSection] = useState<"all" | "agents" | "policies">("all");
  const inventory = useQuery({
    queryKey: ["inventory"],
    queryFn: () => api<Inventory>("/inventory"),
    refetchInterval: 30000,
  });

  const stateByName = new Map(
    (inventory.data?.agents ?? []).map((a) => [a.name.toLowerCase(), a.state]),
  );
  const modelRuns = new Map(
    (inventory.data?.models ?? []).map((m) => [m.stage, m.runs]),
  );

  const workerAgents = AGENT_REGISTRY.filter((a) => a.runtime === "worker");
  const modelAgents = AGENT_REGISTRY.filter((a) => a.runtime === "model");

  return (
    <div>
      <div className="pagehead">
        <div>
          <h1>
            <Bot
              size={20}
              style={{ verticalAlign: "middle", marginRight: "0.5rem" }}
              aria-hidden="true"
            />
            Agents &amp; Policies
          </h1>
          <p className="page-sub">
            {AGENT_REGISTRY.length} agent roles — {workerAgents.length}{" "}
            deterministic workers, {modelAgents.length} LLM-powered model agents
            — unified with tenant policy and connector bindings. Live execution
            history is in the <a href="#/operations">Operations Monitor</a>.
          </p>
        </div>
      </div>

      <div
        className="segmented"
        role="tablist"
        aria-label="Agents and Policies sections"
        style={{ marginBottom: "1.5rem" }}
      >
        {(
          [
            ["all", "All Agents & Policies"],
            ["agents", `Agent Roles (${AGENT_REGISTRY.length})`],
            ["policies", "Policy & Bindings"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={section === key}
            aria-pressed={section === key}
            onClick={() => setSection(key)}
          >
            {label}
          </button>
        ))}
      </div>

      {inventory.error && (
        <Notice
          error={inventory.error}
          retry={() => void inventory.refetch()}
        />
      )}

      {section !== "policies" && (
        <>
          <section className="panel" style={{ marginBottom: "1.5rem" }}>
            <h2>Model agents — LLM-powered</h2>
            <p className="page-sub" style={{ marginBottom: "1rem" }}>
              These agents call the configured AI model for reasoning. They
              receive only sanitised, redacted evidence — never raw credentials
              or write keys.
            </p>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))",
                gap: "1rem",
              }}
            >
              {modelAgents.map((a) => {
                const state =
                  stateByName.get(a.label.toLowerCase()) ??
                  (MODEL_AGENTS.has(a.key) ? "configured" : "worker");
                const runs = modelRuns.get(a.key) ?? null;
                return (
                  <AgentCard key={a.key} agent={a} state={state} runs={runs} />
                );
              })}
            </div>
          </section>

          <section className="panel" style={{ marginBottom: "1.5rem" }}>
            <h2>Worker agents — deterministic</h2>
            <p className="page-sub" style={{ marginBottom: "1rem" }}>
              These agents run as deterministic code without LLM calls. They
              manage orchestration, verification, delivery and Threat Intel
              correlation. The Detection Engineering and Rule Deployment workers
              use separate credential sets and never share write keys with model
              agents.
            </p>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))",
                gap: "1rem",
              }}
            >
              {workerAgents.map((a) => {
                const state =
                  stateByName.get(a.label.toLowerCase()) ?? "worker";
                return (
                  <AgentCard key={a.key} agent={a} state={state} runs={null} />
                );
              })}
            </div>
          </section>
        </>
      )}

      {section !== "agents" && <PolicyInventory embedded />}
    </div>
  );
}

function AgentCard({
  agent,
  state,
  runs,
}: {
  agent: (typeof AGENT_REGISTRY)[number];
  state: string;
  runs: number | null;
}) {
  const isModel = agent.runtime === "model";
  return (
    <article
      style={{
        background: "var(--surface-raised)",
        border: "1px solid var(--border)",
        borderRadius: 8,
        padding: "1rem",
        display: "flex",
        flexDirection: "column",
        gap: "0.5rem",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "0.5rem",
        }}
      >
        <b style={{ fontSize: "0.95rem" }}>{agent.label}</b>
        <span
          className={
            "chip" +
            (state === "configured" || state === "active"
              ? " chip-ok"
              : state === "worker"
                ? ""
                : " chip-muted")
          }
          style={{ fontSize: "0.75rem" }}
        >
          {isModel ? human(state) : "worker"}
        </span>
      </div>
      <p
        style={{
          fontSize: "0.82rem",
          lineHeight: 1.5,
          opacity: 0.85,
          margin: 0,
        }}
      >
        {agent.description}
      </p>
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: "0.3rem",
          marginTop: "0.25rem",
        }}
      >
        {agent.capabilities.slice(0, 4).map((c) => (
          <span
            key={c}
            className="chip"
            style={{ fontSize: "0.7rem", opacity: 0.8 }}
          >
            {c.replace(/_/g, " ")}
          </span>
        ))}
        {agent.capabilities.length > 4 && (
          <span className="chip" style={{ fontSize: "0.7rem", opacity: 0.6 }}>
            +{agent.capabilities.length - 4} more
          </span>
        )}
      </div>
      {runs !== null && (
        <p style={{ fontSize: "0.78rem", opacity: 0.6, margin: 0 }}>
          {runs.toLocaleString()} runs recorded
        </p>
      )}
    </article>
  );
}
