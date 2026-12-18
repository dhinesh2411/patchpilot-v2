import { useEffect, useState } from 'react';

export async function api<T = any>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { headers: { 'Content-Type': 'application/json' }, ...init });
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    const raw = data?.detail ?? data?.error ?? data ?? res.statusText;
    const msg = typeof raw === 'string' ? raw : JSON.stringify(raw);
    throw new Error(msg);
  }
  return data as T;
}

export const getJson = <T = any,>(path: string) => api<T>(path);
export const postJson = <T = any,>(path: string, body: any = {}) =>
  api<T>(path, { method: 'POST', body: JSON.stringify(body) });
export const putJson = <T = any,>(path: string, body: any = {}) =>
  api<T>(path, { method: 'PUT', body: JSON.stringify(body) });

export function useApi<T = any>(path: string | null, tick: number) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!path) return;
    let alive = true;
    setLoading(true);
    getJson<T>(path)
      .then((d) => {
        if (alive) {
          setData(d);
          setError(null);
        }
      })
      .catch((e) => {
        if (alive) setError(String(e?.message || e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [path, tick]);
  return { data, loading, error };
}

export function downloadJson(filename: string, data: any) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
