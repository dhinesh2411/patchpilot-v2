import { describe, it, expect, vi, afterEach } from "vitest";
import { api, casePath, date, HttpError, human } from "../src/api";

const originalFetch = globalThis.fetch;
const originalWindow = globalThis.window;

afterEach(() => {
  globalThis.fetch = originalFetch;
  if (originalWindow === undefined) {
    delete (globalThis as { window?: unknown }).window;
  } else {
    globalThis.window = originalWindow;
  }
});

describe("case contract", () => {
  it("encodes case identifiers as one path segment", () =>
    expect(casePath("a/b")).toBe("/cases/a%2Fb"));
  it("keeps missing times and verdicts explicit", () => {
    expect(date(null)).toBe("—");
    expect(date("invalid")).toBe("—");
    expect(human(null)).toBe("Pending");
  });
});

describe("api client", () => {
  it("parses JSON on 200 and returns undefined on 204", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: true }), { status: 200 }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    expect(await api<{ ok: boolean }>("/overview")).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/overview",
      expect.objectContaining({
        credentials: "same-origin",
        cache: "no-store",
      }),
    );
    expect(await api<void>("/logout", { method: "POST" })).toBeUndefined();
  });

  it("dispatches session-expired on 401 except on /login and maps error statuses", async () => {
    const dispatched: string[] = [];
    globalThis.window = {
      dispatchEvent: (e: Event) => {
        dispatched.push(e.type);
        return true;
      },
    } as unknown as Window & typeof globalThis;

    globalThis.fetch = vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockResolvedValueOnce(new Response(null, { status: 403 }))
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(new Response(null, { status: 429 }))
      .mockResolvedValueOnce(new Response(null, { status: 500 })) as unknown as typeof fetch;

    await expect(api("/cases")).rejects.toMatchObject({
      status: 401,
      message: "Sign in to continue.",
    });
    expect(dispatched).toEqual(["session-expired"]);

    await expect(api("/login")).rejects.toBeInstanceOf(HttpError);
    expect(dispatched).toEqual(["session-expired"]);

    await expect(api("/audit")).rejects.toMatchObject({
      status: 403,
      message: "Your role does not have access.",
    });
    await expect(api("/cases/missing")).rejects.toMatchObject({
      status: 404,
      message: "This investigation is unavailable.",
    });
    await expect(api("/research")).rejects.toMatchObject({
      status: 429,
      message: "Too many requests. Please try again later.",
    });
    await expect(api("/overview")).rejects.toMatchObject({
      status: 500,
      message: "The service could not complete this request.",
    });
  });
});
