/* Download a file from the API with the session cookie and surface failures.
   A plain <a download> silently saves an error body as "report.pdf" when the
   session expired or the server failed; this checks the response first. */
export async function downloadFile(url: string, fallbackName: string): Promise<void> {
  const response = await fetch(url, { credentials: "same-origin", headers: { Accept: "application/pdf" } });
  if (!response.ok) {
    if (response.status === 401) throw new Error("Your session has expired. Sign in again, then retry the download.");
    let detail = "";
    try {
      const body = await response.json();
      detail = typeof body?.detail === "string" ? body.detail : "";
    } catch {
      /* non-JSON error body */
    }
    throw new Error(detail || `The report could not be generated (HTTP ${response.status}). Try again in a moment.`);
  }
  const type = response.headers.get("content-type") ?? "";
  if (!type.includes("pdf")) throw new Error("The server did not return a PDF. Refresh the page and try again.");
  const disposition = response.headers.get("content-disposition") ?? "";
  const name = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? fallbackName;
  const blob = await response.blob();
  const href = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = href;
  link.download = name;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 30_000);
}
