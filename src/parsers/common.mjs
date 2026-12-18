/**
 * Shared parsing utilities: line splitting, BOM / bare-CR / BiDi / invisible
 * Unicode detection, and hygiene checks across all edge config formats.
 */

const BIDI_OR_INVISIBLE_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\uFEFF\u200B-\u200D]/u;
const TAG_BLOCK_RE = /[\u{E0000}-\u{E007F}]/u;
const CONTROL_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/;

/**
 * Inspect raw text for encoding/hygiene anomalies and split into normalized lines.
 * Preserves exact 1-based line numbers for diagnostics.
 *
 * @param {string} rawText
 * @param {string} displayPath
 * @returns {{ lines: Array<{ number: number, raw: string, text: string }>, issues: Array<object> }}
 */
export function scanRawText(rawText, displayPath) {
  const issues = [];
  let text = rawText;

  if (text.includes("\x00")) {
    issues.push({
      ruleId: "ER003",
      severity: "error",
      file: displayPath,
      line: 1,
      message: "File contains NUL (\\x00) bytes and appears to be binary or corrupted."
    });
    return { lines: [], issues };
  }

  if (text.startsWith("\uFEFF")) {
    issues.push({
      ruleId: "ER003",
      severity: "warning",
      file: displayPath,
      line: 1,
      message: "File starts with a UTF-8 BOM (U+FEFF); some edge parsers treat it as part of the first token."
    });
    text = text.slice(1);
  }

  let hasBareCr = false;
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 13 && text.charCodeAt(i + 1) !== 10) {
      hasBareCr = true;
      break;
    }
  }
  if (hasBareCr) {
    issues.push({
      ruleId: "ER003",
      severity: "warning",
      file: displayPath,
      line: 1,
      message: "File contains bare CR (\\r) line endings; normalize to LF (\\n) to avoid parser mismatch."
    });
  }

  const rawLines = text.split(/\r\n|\n|\r/);
  const lines = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i];
    const lineNum = i + 1;

    if (BIDI_OR_INVISIBLE_RE.test(raw) || TAG_BLOCK_RE.test(raw)) {
      issues.push({
        ruleId: "ER003",
        severity: "error",
        file: displayPath,
        line: lineNum,
        message: "Line contains bidirectional override or invisible Unicode character (Trojan Source / spoofing risk)."
      });
    } else if (CONTROL_CHAR_RE.test(raw)) {
      issues.push({
        ruleId: "ER003",
        severity: "error",
        file: displayPath,
        line: lineNum,
        message: "Line contains non-printable C0/C1 control character."
      });
    }

    lines.push({
      number: lineNum,
      raw,
      text: raw.trim()
    });
  }

  return { lines, issues };
}

/**
 * Determine whether a source pattern is dynamic (contains splat, placeholder, or regex group).
 * @param {string} source
 * @returns {boolean}
 */
export function isDynamicPattern(source) {
  if (!source) return false;
  return (
    source.includes("*") ||
    /:[A-Za-z_][A-Za-z0-9_]*/.test(source) ||
    /[()[\]{}+?]/.test(source)
  );
}
