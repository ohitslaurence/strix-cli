import type {
  ResolveResult,
  ScanSummary,
  Vulnerability,
  VulnerabilitySummary,
} from "./types";

/**
 * Human-friendly (CSV/text) formatters. Default CLI output. The `--json` path
 * never touches these — it serialises the raw domain objects (see
 * {@link toJson}), so the two output modes stay independently stable.
 *
 * The exception is {@link formatBrief}: a self-contained Markdown remediation
 * packet meant to be piped straight into a fixing agent's context. It is text,
 * not JSON, because that is what an agent reads best.
 */

/**
 * CSV-safe rendering of a single cell. Two defences: quote any value
 * containing a comma/quote/newline (CR or LF) per RFC 4180, and neutralise
 * spreadsheet formula injection by prefixing a leading `=`/`+`/`-`/`@`/tab/CR
 * with `'` (Excel/Sheets then treat the cell as literal text). Single-character
 * values are exempt — a lone `-` placeholder can't be a formula.
 */
const escapeField = (value: string | undefined | null): string => {
  if (!value) return "-";
  const guarded =
    value.length > 1 && /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  if (
    guarded.includes(",") ||
    guarded.includes("\n") ||
    guarded.includes("\r") ||
    guarded.includes('"')
  ) {
    return `"${guarded.replace(/"/g, '""')}"`;
  }
  return guarded;
};

const strixId = (v: { display_number?: number | null; id: string }): string =>
  v.display_number != null ? `STRIX-${v.display_number}` : v.id;

const cvss = (value: number | null | undefined): string =>
  value == null ? "-" : value.toFixed(1);

/** Stable machine-readable serialisation used by every command's `--json`. */
export const toJson = (data: unknown): string => JSON.stringify(data, null, 2);

export const formatVulnListCSV = (
  vulns: readonly VulnerabilitySummary[],
): string => {
  if (vulns.length === 0) return "No vulnerabilities found.";
  const header = "id,ref,severity,status,cvss,title,target";
  const rows = vulns.map((v) =>
    [
      escapeField(v.id),
      escapeField(strixId(v)),
      escapeField(v.severity),
      escapeField(v.status),
      escapeField(cvss(v.cvss)),
      escapeField(v.title),
      escapeField(v.target),
    ].join(","),
  );
  return [header, ...rows].join("\n");
};

export const formatScanListCSV = (scans: readonly ScanSummary[]): string => {
  if (scans.length === 0) return "No scans found.";
  const header = "id,status,type,retest,title,created";
  const rows = scans.map((s) =>
    [
      escapeField(s.id),
      escapeField(s.status),
      escapeField(s.scan_type),
      escapeField(s.is_retest ? "yes" : "no"),
      escapeField(s.title),
      escapeField(s.created_at),
    ].join(","),
  );
  return [header, ...rows].join("\n");
};

const section = (lines: string[], title: string, body?: string | null) => {
  if (!body) return;
  lines.push("", `--- ${title} ---`, body.trim());
};

export const formatVulnDetail = (v: Vulnerability): string => {
  const lines: string[] = [
    `${strixId(v)}: ${v.title}`,
    `id: ${v.id}`,
    "",
    `Severity: ${v.severity}${v.original_severity && v.original_severity !== v.severity ? ` (was ${v.original_severity})` : ""}`,
    `Status: ${v.status}`,
    `CVSS: ${cvss(v.cvss)}${v.cve ? `   CVE: ${v.cve}` : ""}`,
  ];
  if (v.cwe?.length) lines.push(`CWE: ${v.cwe.join(", ")}`);
  if (v.fix_effort) lines.push(`Fix effort: ${v.fix_effort}`);
  const loc = locationLine(v);
  if (loc) lines.push(`Location: ${loc}`);
  if (v.endpoint) lines.push(`Endpoint: ${v.method ?? ""} ${v.endpoint}`.trim());
  if (v.target) lines.push(`Target: ${v.target}`);

  section(lines, "Description", v.description);
  section(lines, "Impact", v.impact);
  section(lines, "Technical analysis", v.technical_analysis);
  section(lines, "Remediation steps", v.remediation_steps);
  section(lines, "Suggested diff", v.code_diff);
  return lines.join("\n");
};

/**
 * A self-contained Markdown remediation packet for a fixing agent. Everything
 * the agent needs to locate, understand, reproduce, and fix the finding — no
 * second API call required. This is the payload your fixing agents consume.
 */
export const formatBrief = (v: Vulnerability): string => {
  const out: string[] = [];
  out.push(`# ${strixId(v)} — ${v.title}`, "");
  out.push(
    `- **Severity:** ${v.severity}` +
      (v.cvss != null ? ` (CVSS ${cvss(v.cvss)})` : ""),
    `- **Status:** ${v.status}`,
  );
  if (v.cwe?.length) out.push(`- **CWE:** ${v.cwe.join(", ")}`);
  if (v.cve) out.push(`- **CVE:** ${v.cve}`);
  if (v.fix_effort) out.push(`- **Estimated fix effort:** ${v.fix_effort}`);
  const loc = locationLine(v);
  if (loc) out.push(`- **Where:** ${loc}`);
  if (v.endpoint) {
    const ep = `${v.method ? `${v.method} ` : ""}${v.endpoint}`;
    out.push(`- **Endpoint:** \`${ep}\``);
  }

  mdSection(out, "What's wrong", v.description);
  mdSection(out, "Impact", v.impact);
  mdSection(out, "Technical analysis", v.technical_analysis);
  mdSection(out, "Evidence", v.evidence);
  mdSection(out, "Proof of concept", v.poc_description);
  mdCode(out, "Proof-of-concept script", v.poc_script_code);
  mdSection(out, "How to fix", v.remediation_steps);
  mdCode(out, "Vulnerable code (before)", v.code_before);
  mdCode(out, "Suggested code (after)", v.code_after);
  mdCode(out, "Suggested diff", v.code_diff, "diff");
  mdSection(out, "Assumptions", v.assumptions);

  out.push(
    "",
    "---",
    "When the fix is committed, resolve the finding (marks it fixed AND queues",
    "Strix's re-verification in one step):",
    "```",
    `strix resolve ${v.id} --note "<PR link or commit>"`,
    "```",
    `Working on it first? \`strix status ${v.id} in_progress --note "fixing"\`.`,
  );
  return out.join("\n");
};

const locationLine = (v: Vulnerability): string | undefined => {
  const parts: string[] = [];
  if (v.location_meta?.repo_url) parts.push(v.location_meta.repo_url);
  if (v.location_meta?.branch) parts.push(`@${v.location_meta.branch}`);
  if (v.code_file) parts.push(v.code_file);
  return parts.length ? parts.join(" ") : undefined;
};

const mdSection = (out: string[], title: string, body?: string | null) => {
  if (!body) return;
  out.push("", `## ${title}`, "", body.trim());
};

/** Longest run of consecutive backticks anywhere in `text`, or 0 if none. */
const longestBacktickRun = (text: string): number =>
  Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));

const mdCode = (
  out: string[],
  title: string,
  body?: string | null,
  lang = "",
) => {
  if (!body) return;
  const trimmed = body.trimEnd();
  // Fence must be longer than any backtick run already in the body, or the
  // body's own backticks would prematurely close the block.
  const fence = "`".repeat(Math.max(3, longestBacktickRun(trimmed) + 1));
  out.push("", `## ${title}`, "", fence + lang, trimmed, fence);
};

export const formatUpdatedVuln = (v: Vulnerability): string =>
  `${strixId(v)} → status=${v.status}, severity=${v.severity}.`;

export const formatRetest = (id: string): string =>
  `Retest queued for ${id}. Check \`strix vuln ${id}\` for the updated status.`;

export const formatResolved = (result: ResolveResult): string => {
  const v = result.vulnerability;
  if (result.retest_queued) {
    return `${strixId(v)} marked fixed and retest queued. Strix will re-verify, then it clears from the queue. Check \`strix vuln ${v.id}\`.`;
  }
  return [
    `${strixId(v)} marked fixed, BUT the retest could not be queued: ${result.retest_error ?? "unknown error"}`,
    `Without a retest Strix will not re-verify or clear the finding.`,
    `Run \`strix retest ${v.id}\` to queue it.`,
  ].join("\n");
};
