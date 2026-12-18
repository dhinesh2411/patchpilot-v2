import { useEffect, useRef, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { attention, slideIn } from "./motion";

/** React 19 ref callback: slide the drawer in each time it mounts. */
function drawerMotion(el: HTMLElement | null) {
  if (el) return slideIn(el, "right");
}
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { MessageSquare, Radio, Send, Sparkles, X } from "lucide-react";
import {
  api,
  casePath,
  chatStreamUrl,
  date,
  fetchChatMessages,
  human,
  isHighPriorityAlert,
  mergeChatMessage,
  parseChatSseEvent,
  sendChatMessage,
  type CaseList,
  type ChatMessage,
  type ChatSnapshot,
  type Session,
} from "./api";
import { Badge, Notice } from "./Queue";
import { redactSecrets } from "./redact";

export function ChatDrawer({
  session,
  activeCaseId,
  initialOpen = false,
  initialUnread = 0,
}: {
  session: Session;
  activeCaseId: string | null;
  initialOpen?: boolean;
  initialUnread?: number;
}) {
  const [open, setOpen] = useState(initialOpen);
  const [unread, setUnread] = useState(initialUnread);
  const [selectedCaseId, setSelectedCaseId] = useState(activeCaseId ?? "");
  const [live, setLive] = useState(false);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState("");
  const openRef = useRef(open);
  // The launcher docks into the top bar when the shell provides a slot, so it
  // never floats over page content. Without a slot it stays a floating button.
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const badgeRef = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    setSlot(document.getElementById("assistant-slot"));
  }, []);
  useEffect(() => {
    if (unread > 0) attention(badgeRef.current);
  }, [unread]);
  const selectedCaseRef = useRef(selectedCaseId);
  const seenAlertIdsRef = useRef(new Set<string>());
  const queryClient = useQueryClient();

  useEffect(() => {
    openRef.current = open;
    if (open) setUnread(0);
  }, [open]);

  useEffect(() => {
    setSelectedCaseId(activeCaseId ?? "");
  }, [activeCaseId]);

  useEffect(() => {
    selectedCaseRef.current = selectedCaseId;
  }, [selectedCaseId]);

  const casesQuery = useQuery({
    queryKey: ["chat-cases"],
    queryFn: () => api<CaseList>("/cases?limit=20"),
    enabled: open,
  });

  const messagesQuery = useQuery({
    queryKey: ["chat-messages", selectedCaseId],
    queryFn: () => fetchChatMessages(selectedCaseId || null),
    enabled: open,
  });

  useEffect(() => {
    if (typeof EventSource === "undefined") return;
    const channel = new EventSource(chatStreamUrl());
    const handleUpdate = (e: Event) => {
      const update = parseChatSseEvent((e as MessageEvent<string>).data);
      if (!update) return;
      const currentScope = selectedCaseRef.current;
      const scopedAlerts = currentScope
        ? update.alerts.filter((a) => a.caseId === currentScope)
        : update.alerts;
      const scopedRecs = currentScope
        ? update.recommendations.filter((r) => r.caseId === currentScope)
        : update.recommendations;
      queryClient.setQueryData<ChatSnapshot>(
        ["chat-messages", currentScope],
        (prev) =>
          prev
            ? { ...prev, alerts: scopedAlerts, recommendations: scopedRecs }
            : prev,
      );
      let added = 0;
      for (const alert of update.alerts) {
        const key = `${alert.caseId}:${alert.updatedAt}`;
        if (isHighPriorityAlert(alert) && !seenAlertIdsRef.current.has(key)) {
          seenAlertIdsRef.current.add(key);
          if (!openRef.current) added += 1;
        }
      }
      if (added > 0) setUnread((n) => n + added);
    };
    channel.onopen = () => setLive(true);
    channel.onerror = () => setLive(false);
    channel.onmessage = handleUpdate;
    channel.addEventListener("update", handleUpdate);
    channel.addEventListener("expired", () => {
      setLive(false);
      channel.close();
      window.dispatchEvent(new Event("session-expired"));
    });
    return () => channel.close();
  }, [queryClient]);

  async function handleSend(e: FormEvent) {
    e.preventDefault();
    const text = draft.trim();
    if (!text || sending) return;
    setSending(true);
    setSendError("");
    const scope = selectedCaseId || null;
    const optimistic: ChatMessage = {
      id: "local-" + Date.now(),
      role: "user",
      content: text,
      caseId: scope,
      createdAt: new Date().toISOString(),
    };
    queryClient.setQueryData<ChatSnapshot>(
      ["chat-messages", selectedCaseId],
      (prev) => {
        const base = prev ?? { messages: [], alerts: [], recommendations: [] };
        return {
          ...base,
          messages: mergeChatMessage(base.messages, optimistic),
        };
      },
    );
    setDraft("");
    try {
      const { user, assistant } = await sendChatMessage(
        { message: text, caseId: scope },
        session.csrfToken,
      );
      queryClient.setQueryData<ChatSnapshot>(
        ["chat-messages", selectedCaseId],
        (prev) => {
          const base = prev ?? { messages: [], alerts: [], recommendations: [] };
          const withoutOptimistic = base.messages.filter(
            (m) => m.id !== optimistic.id,
          );
          return {
            ...base,
            messages: mergeChatMessage(
              mergeChatMessage(withoutOptimistic, user),
              assistant,
            ),
          };
        },
      );
    } catch (err) {
      queryClient.setQueryData<ChatSnapshot>(
        ["chat-messages", selectedCaseId],
        (prev) =>
          prev
            ? {
                ...prev,
                messages: prev.messages.filter((m) => m.id !== optimistic.id),
              }
            : prev,
      );
      setDraft((d) => d || text);
      setSendError(
        err instanceof Error ? err.message : "Could not send message.",
      );
    } finally {
      setSending(false);
    }
  }

  const caseOptions = casesQuery.data?.items ?? [];
  const messages = messagesQuery.data?.messages ?? [];
  const allAlerts = messagesQuery.data?.alerts ?? [];
  const allRecs = messagesQuery.data?.recommendations ?? [];
  const alerts = selectedCaseId
    ? allAlerts.filter((a) => a.caseId === selectedCaseId)
    : allAlerts;
  const recommendations = selectedCaseId
    ? allRecs.filter((r) => r.caseId === selectedCaseId)
    : allRecs;

  return (
    <div className="chat-dock">
      {!open ? (
        (() => {
          const launcher = (
            <button
              type="button"
              className={"chat-fab" + (slot ? " is-docked" : "")}
              aria-expanded={false}
              aria-controls="security-assistant-drawer"
              title="Security Assistant"
              onClick={() => setOpen(true)}
            >
              {slot ? <Sparkles size={17} /> : <MessageSquare size={17} />}
              <span className="chat-fab-label">Security Assistant</span>
              {unread > 0 && (
                <span
                  ref={badgeRef}
                  className="chat-unread"
                  aria-label={`${unread} unread alerts`}
                >
                  {unread}
                </span>
              )}
            </button>
          );
          return slot ? createPortal(launcher, slot) : launcher;
        })()
      ) : (
        <section
          ref={drawerMotion}
          id="security-assistant-drawer"
          className="chat-drawer"
          role="dialog"
          aria-label="Security Assistant"
          onKeyDown={(e) => {
            if (e.key === "Escape") setOpen(false);
          }}
        >
          <header className="chat-head">
            <div>
              <h2>Security Assistant</h2>
              <span className={"feed " + (live ? "online" : "")}>
                <Radio size={12} />
                {live ? "Live stream" : "Connecting"}
              </span>
            </div>
            <button
              type="button"
              className="chat-close"
              aria-label="Close Security Assistant"
              onClick={() => setOpen(false)}
            >
              <X size={16} />
            </button>
          </header>

          <div className="chat-context">
            <label htmlFor="chat-case-context">Case context</label>
            <select
              id="chat-case-context"
              aria-label="Case context"
              value={selectedCaseId}
              onChange={(e) => setSelectedCaseId(e.target.value)}
            >
              <option value="">All workspace alerts</option>
              {selectedCaseId &&
                !caseOptions.some((c) => c.id === selectedCaseId) && (
                  <option value={selectedCaseId}>{selectedCaseId}</option>
                )}
              {caseOptions.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} · {redactSecrets(c.title)}
                </option>
              ))}
            </select>
          </div>

          <div className="chat-feed" aria-live="polite">
            {messagesQuery.isPending ? (
              <p role="status" className="subtle">
                Loading assistant history…
              </p>
            ) : messagesQuery.error ? (
              <Notice
                error={messagesQuery.error}
                retry={() => void messagesQuery.refetch()}
              />
            ) : !messages.length && !alerts.length && !recommendations.length ? (
              <p className="empty">
                No alerts or questions yet. Ask about active investigations,
                IOCs, or defense recommendations.
              </p>
            ) : (
              <>
                {alerts.map((a) => (
                  <article
                    key={"alert-" + a.caseId}
                    className="chat-card role-system"
                  >
                    <div className="chat-card-meta">
                      <strong>Alert</strong>
                      <small>{human(a.status)}</small>
                      <Badge value={a.severity} />
                    </div>
                    <p>{redactSecrets(a.title)}</p>
                    <div className="chat-card-foot">
                      <a href={"#" + casePath(a.caseId)}>{a.caseId}</a>
                      <span className="mono">{redactSecrets(a.entity)}</span>
                      <small className="measured">{date(a.updatedAt)} UTC</small>
                    </div>
                  </article>
                ))}
                {recommendations.map((r) => (
                  <article
                    key={"rec-" + r.id}
                    className="chat-card role-system"
                  >
                    <div className="chat-card-meta">
                      <strong>Recommendation</strong>
                      <small>{human(r.actionType)}</small>
                      <Badge value={r.priority} />
                    </div>
                    <p className="mono">{redactSecrets(r.target)}</p>
                    <div className="chat-card-foot">
                      <a href={"#" + casePath(r.caseId)}>{r.caseId}</a>
                      {r.highImpactContainment && (
                        <span className="badge critical">
                          High-impact containment
                        </span>
                      )}
                      <small className="measured">{date(r.createdAt)} UTC</small>
                    </div>
                  </article>
                ))}
                {messages.map((m) => (
                  <article
                    key={m.id}
                    className={
                      "chat-card role-" +
                      (m.role ?? "system").replace(/[^a-z]/gi, "")
                    }
                  >
                    <div className="chat-card-meta">
                      <strong>
                        {m.role === "user"
                          ? "You"
                          : m.role === "assistant"
                            ? "Assistant"
                            : "Alert"}
                      </strong>
                      {m.kind && <small>{human(m.kind)}</small>}
                      {m.severity && <Badge value={m.severity} />}
                    </div>
                    <p>{redactSecrets(m.content)}</p>
                    <div className="chat-card-foot">
                      {m.caseId && (
                        <a href={"#" + casePath(m.caseId)}>{m.caseId}</a>
                      )}
                      {m.evidenceIds?.map((ev) => (
                        <span key={ev} className="mono">
                          {ev}
                        </span>
                      ))}
                      <small className="measured">{date(m.createdAt)} UTC</small>
                    </div>
                  </article>
                ))}
              </>
            )}
          </div>

          {sendError && (
            <p role="alert" className="error chat-error">
              {sendError}
            </p>
          )}

          <form className="chat-form" onSubmit={handleSend}>
            <input
              aria-label="Ask Security Assistant"
              type="text"
              placeholder="Ask about alerts, cases, or recommendations…"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <button type="submit" disabled={sending || !draft.trim()}>
              <Send size={14} />
              <span>{sending ? "Sending" : "Send"}</span>
            </button>
          </form>
        </section>
      )}
    </div>
  );
}
