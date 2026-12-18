const SECRET_PATTERN =
  /\b(?:Bearer\s+[a-z0-9._~+/=-]+|(?:nvapi-|sk[-_]|gh[pous]_|github_pat_|glpat-|hf_|gsk_|pplx-|csk-|r8_|xox[baprs]-)[a-z0-9_-]{12,})/gi;
const CASE_SECRET_PATTERN =
  /\b(?:AIza[0-9A-Za-z_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16})/g;

/** Mask credential-shaped strings before rendering untrusted text. */
export function redactSecrets(value?: string): string {
  return (value ?? "")
    .replace(SECRET_PATTERN, "[redacted]")
    .replace(CASE_SECRET_PATTERN, "[redacted]");
}
