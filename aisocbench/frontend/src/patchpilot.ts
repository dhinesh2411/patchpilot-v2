/** Thin client for the PatchPilot API (the PatchPilot backend of this stack, port 8012 by default). */

type ViteEnv = { env?: Record<string, string | undefined> };
const env = ((import.meta as unknown as ViteEnv).env ?? {}) as Record<
  string,
  string | undefined
>;

export const PATCHPILOT_BASE = (
  env.VITE_PATCHPILOT_BASE ||
  `${window.location.protocol}//${window.location.hostname}:8012`
).replace(/\/+$/, "");

export class PatchPilotError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function pp<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(PATCHPILOT_BASE + path, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init.headers ?? {}) },
      cache: "no-store",
    });
  } catch {
    throw new PatchPilotError(
      0,
      `PatchPilot is not reachable at ${PATCHPILOT_BASE}. Start the PatchPilot backend service and reload this page.`,
    );
  }
  if (!res.ok) {
    let msg = `PatchPilot request failed (HTTP ${res.status}).`;
    try {
      const text = await res.text();
      const data = JSON.parse(text) as { detail?: string; error?: string };
      msg = data.detail || data.error || msg;
    } catch {
      /* keep default message */
    }
    throw new PatchPilotError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const ppPost = <T>(path: string, body: unknown = {}) =>
  pp<T>(path, { method: "POST", body: JSON.stringify(body) });

export const ppPut = <T>(path: string, body: unknown = {}) =>
  pp<T>(path, { method: "PUT", body: JSON.stringify(body) });

export const ppDel = <T>(path: string) => pp<T>(path, { method: "DELETE" });
