/**
 * Centralized secret detection and redaction for static edge header configs.
 * Prevents committed tokens/API keys from leaking into terminal, diff, or explain logs.
 */

export const SECRET_HEADER_NAME_RE =
  /^(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token|x-secret|x-origin-secret|cookie|set-cookie)$/i;

export const SECRET_VALUE_RE =
  /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\s+[A-Za-z0-9._\-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/;

const ENV_PLACEHOLDER_RE = /^\$\{?[A-Z0-9_]+\}?$/;

export function isSecretHeader(name, value) {
  if (!value) return false;
  if (SECRET_VALUE_RE.test(value)) return true;
  if (SECRET_HEADER_NAME_RE.test(name) && value.length >= 12 && !ENV_PLACEHOLDER_RE.test(value.trim())) {
    return true;
  }
  return false;
}

export function redactHeaderValue(name, value) {
  if (!isSecretHeader(name, value)) return value;
  return "[REDACTED]";
}
