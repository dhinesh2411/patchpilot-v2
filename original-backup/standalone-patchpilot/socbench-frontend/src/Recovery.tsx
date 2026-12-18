import { useState, type FormEvent } from "react";
import { api, HttpError } from "./api";
import { Mark } from "./Login";
export function Recovery({
  token,
  exit,
}: {
  token?: string;
  exit: () => void;
}) {
  const [busy, setBusy] = useState(false),
    [info, setInfo] = useState(""),
    [error, setError] = useState("");
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    setError("");
    const data = Object.fromEntries(new FormData(e.currentTarget));
    try {
      await api(token ? "/password/redeem" : "/password/forgot", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          token ? { token, password: data.password } : { email: data.email },
        ),
      });
      setInfo(
        token
          ? "Password saved. Sign in to open your workspace."
          : "If this address has an account, check your email for a recovery link.",
      );
    } catch (err) {
      setError(
        err instanceof HttpError && err.status === 503
          ? "Recovery email is unavailable. Contact your workspace administrator."
          : token
            ? "This link could not be redeemed. Request a new link."
            : "Recovery request failed. Please try again.",
      );
    } finally {
      setBusy(false);
    }
  }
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
            Account recovery and credential rotation.
          </p>
          <dl className="manifest-spec">
            <div>
              <dt>Minimum length</dt>
              <dd className="measured">14 characters</dd>
            </div>
            <div>
              <dt>Session policy</dt>
              <dd className="measured">Revokes prior tokens</dd>
            </div>
          </dl>
        </div>
        <footer className="manifest-foot">
          <span className="measured">Security operations console</span>
        </footer>
      </aside>
      <section className="login-pane">
        <div className="loginbox">
          <h1>{token ? "Choose your password" : "Reset your password"}</h1>
          {info ? (
            <p role="status" className="status-note">
              {info}
            </p>
          ) : (
            <form onSubmit={submit}>
              {token ? (
                <label>
                  New password (14 or more characters)
                  <input
                    name="password"
                    required
                    autoComplete="new-password"
                    type="password"
                    minLength={14}
                    maxLength={256}
                  />
                </label>
              ) : (
                <label>
                  Account email
                  <input
                    name="email"
                    required
                    type="email"
                    autoComplete="email"
                  />
                </label>
              )}
              {error && (
                <p className="error" role="alert">
                  {error}
                </p>
              )}
              <button disabled={busy} className="primary">
                {token ? "Save password" : "Request recovery link"}
              </button>
            </form>
          )}
          <button className="textbutton" onClick={exit}>
            Return to sign in
          </button>
        </div>
      </section>
    </main>
  );
}
