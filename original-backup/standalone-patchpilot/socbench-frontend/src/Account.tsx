import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, date, human, type Session } from "./api";
import { Audit } from "./Inventory";
import { Notice } from "./Queue";
export function Account({ session }: { session: Session }) {
  const admin = ["tenant_admin", "super_admin"].includes(session.user.role),
    canViewAudit = ["tenant_admin", "super_admin", "soc_manager"].includes(
      session.user.role,
    ),
    [info, setInfo] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const history = useQuery({
    queryKey: ["history"],
    queryFn: () =>
      api<{ items: { action: string; at: string }[] }>("/account/history"),
  });
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () =>
      api<{
        items: { id: string; email: string; role: string; active: number }[];
      }>("/users"),
    enabled: admin,
  });
  const headers = {
    "Content-Type": "application/json",
    "X-CSRF-Token": session.csrfToken,
  };
  async function action(work: () => Promise<void>) {
    setBusy(true);
    setError("");
    setInfo("");
    try {
      await work();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed.");
    } finally {
      setBusy(false);
    }
  }
  function change(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    void action(async () => {
      await api("/account/password", {
        method: "POST",
        headers,
        body: JSON.stringify(Object.fromEntries(data)),
      });
      window.dispatchEvent(new Event("session-expired"));
    });
  }
  function invite(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    void action(async () => {
      await api("/users/invite", {
        method: "POST",
        headers,
        body: JSON.stringify(Object.fromEntries(new FormData(form))),
      });
      form.reset();
      setInfo("Invitation request accepted.");
    });
  }
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Account settings</h1>
        </div>
      </div>
      {error && (
        <div className="error notice" role="alert">
          {error}
        </div>
      )}
      {info && <p role="status">{info}</p>}
      <div className="detailgrid">
        <div>
          <section className="panel">
            <h2>Change password</h2>
            <p>Changing your password signs out all sessions.</p>
            <form onSubmit={change} className="research-form">
              <label>
                Current password
                <input
                  type="password"
                  name="currentPassword"
                  autoComplete="current-password"
                  required
                />
              </label>
              <label>
                New password
                <input
                  type="password"
                  name="newPassword"
                  autoComplete="new-password"
                  minLength={14}
                  maxLength={256}
                  required
                />
              </label>
              <button disabled={busy} className="primary">
                Change password
              </button>
            </form>
          </section>
          {admin && (
            <section className="panel">
              <h2>Workspace members</h2>
              {users.error ? (
                <Notice
                  error={users.error}
                  retry={() => void users.refetch()}
                />
              ) : (
                users.data?.items.map((u) => (
                  <article className="record" key={u.id}>
                    <div className="recordhead">
                      <strong>{u.email}</strong>
                      <small>{u.active ? "Active" : "Suspended"}</small>
                    </div>
                    <p>{human(u.role)}</p>
                    {u.email !== session.user.email &&
                      u.role !== "super_admin" && (
                        <button
                          disabled={busy}
                          onClick={() => {
                            if (
                              !window.confirm(
                                (u.active ? "Suspend " : "Reactivate ") +
                                  u.email +
                                  "?",
                              )
                            )
                              return;
                            void action(async () => {
                              await api(
                                "/users/" +
                                  encodeURIComponent(u.id) +
                                  "/active",
                                {
                                  method: "PATCH",
                                  headers,
                                  body: JSON.stringify({ active: !u.active }),
                                },
                              );
                              await users.refetch();
                            });
                          }}
                        >
                          {u.active ? "Suspend member" : "Reactivate member"}
                        </button>
                      )}
                  </article>
                ))
              )}
              <form className="record research-form" onSubmit={invite}>
                <h3>Invite member</h3>
                <label>
                  Work email
                  <input name="email" type="email" required />
                </label>
                <label>
                  Role
                  <select name="role">
                    {[
                      "viewer",
                      "soc_analyst",
                      "threat_hunter",
                      "intelligence_analyst",
                      "security_engineer",
                      "soc_manager",
                      "tenant_admin",
                    ].map((r) => (
                      <option key={r} value={r}>
                        {human(r)}
                      </option>
                    ))}
                  </select>
                </label>
                <button disabled={busy} className="primary">
                  Send invitation
                </button>
              </form>
            </section>
          )}
        </div>
        <aside className="panel">
          <h2>Account activity</h2>
          {history.error ? (
            <Notice
              error={history.error}
              retry={() => void history.refetch()}
            />
          ) : history.isPending ? (
            <p role="status">Loading activity…</p>
          ) : history.data?.items.length ? (
            <ol className="timeline">
              {history.data.items.map((i, index) => (
                <li key={index}>
                  <small>{date(i.at)} UTC</small>
                  <h3>{human(i.action)}</h3>
                </li>
              ))}
            </ol>
          ) : (
            <p>No activity recorded.</p>
          )}
        </aside>
      </div>
      {canViewAudit && <Audit embedded />}
    </>
  );
}
