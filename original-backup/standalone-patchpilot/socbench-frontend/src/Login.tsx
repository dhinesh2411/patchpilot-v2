import { Layers3 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Recovery } from "./Recovery";
import { api, HttpError, type Session } from "./api";
export function Mark() {
  return (
    <span aria-hidden="true" className="mark">
      <Layers3 size={20} strokeWidth={1.8} />
    </span>
  );
}
export function Login({ done }: { done: (s: Session) => void }) {
  const [forgot, setForgot] = useState(false);
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      done(
        await api<Session>("/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: form.get("email"),
            password: form.get("password"),
          }),
        }),
      );
    } catch (e) {
      setError(
        e instanceof HttpError && e.status === 401
          ? "Email or password is incorrect."
          : e instanceof Error
            ? e.message
            : "Sign-in failed.",
      );
    } finally {
      setBusy(false);
    }
  }
  if (forgot) return <Recovery exit={() => setForgot(false)} />;
  return (
    <main className="login-split">
      <aside className="login-manifest">
        <header className="loginbrand">
          <Mark />
          <div>
            <b>Defentra</b>
            <small>Security operations</small>
          </div>
        </header>
        <div className="manifest-body">
          <p className="manifest-statement">
            Evidence-backed autonomous triage, investigation, and provenance.
          </p>
          <dl className="manifest-spec">
            <div>
              <dt>Tenant scope</dt>
              <dd className="measured">Server-derived session</dd>
            </div>
            <div>
              <dt>Closure policy</dt>
              <dd className="measured">Leased write + evidence</dd>
            </div>
            <div>
              <dt>Audit trail</dt>
              <dd className="measured">Immutable UTC log</dd>
            </div>
          </dl>
        </div>
        <footer className="manifest-foot">
          <span className="measured">Security operations console</span>
        </footer>
      </aside>
      <section className="login-pane">
        <div className="loginbox">
          <h1>Sign in to your workspace</h1>
          <p className="lead">
            Use your organization’s security operations account.
          </p>
          <form onSubmit={login}>
            <label>
              Email address
              <input
                name="email"
                type="email"
                autoComplete="username"
                autoFocus
                required
              />
            </label>
            <label>
              Password
              <input
                name="password"
                type="password"
                autoComplete="current-password"
                required
              />
            </label>
            {error && (
              <p className="error" role="alert">
                {error}
              </p>
            )}
            <button className="primary" disabled={busy}>
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </form>
          <button className="textbutton" onClick={() => setForgot(true)}>
            Forgot password?
          </button>
        </div>
      </section>
    </main>
  );
}
