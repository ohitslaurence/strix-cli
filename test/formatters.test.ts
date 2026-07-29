import { describe, expect, test } from "bun:test";
import {
  formatBrief,
  formatResolved,
  formatScanListCSV,
  formatVulnDetail,
  formatVulnListCSV,
} from "../src/formatters";
import type { ScanSummary, Vulnerability, VulnerabilitySummary } from "../src/types";

const summary: VulnerabilitySummary = {
  id: "vuln-1",
  scan_id: "scan-1",
  title: "SQL injection in /login",
  target: "https://app.example.com",
  severity: "critical",
  cvss: 9.8,
  status: "open",
  created_at: "2026-07-13T00:00:00Z",
  display_number: 42,
};

const full: Vulnerability = {
  id: "vuln-1",
  scan_id: "scan-1",
  title: "SQL injection in /login",
  description: "User input is concatenated into a SQL query.",
  severity: "critical",
  status: "open",
  cvss: 9.8,
  cwe: ["CWE-89"],
  created_at: "2026-07-13T00:00:00Z",
  display_number: 42,
  fix_effort: "low",
  code_file: "packages/server/src/routes/login.ts",
  location_meta: { repo_url: "https://github.com/acme/api", branch: "main" },
  endpoint: "/login",
  method: "POST",
  remediation_steps: "Use a parameterised query.",
  code_before: "db.query(`SELECT * FROM users WHERE u='${u}'`)",
  code_after: "db.query('SELECT * FROM users WHERE u=$1', [u])",
  code_diff: "- bad\n+ good",
  poc_description: "Send u=' OR 1=1--",
  poc_script_code: "curl -d \"u=' OR 1=1--\" ...",
};

describe("formatVulnListCSV", () => {
  test("empty → message", () => {
    expect(formatVulnListCSV([])).toBe("No vulnerabilities found.");
  });

  test("header + STRIX ref + fields", () => {
    const out = formatVulnListCSV([summary]);
    const [header, row] = out.split("\n");
    expect(header).toBe("id,ref,severity,status,cvss,title,target");
    expect(row).toContain("vuln-1");
    expect(row).toContain("STRIX-42");
    expect(row).toContain("critical");
    expect(row).toContain("9.8");
  });

  test("quotes fields containing commas", () => {
    const out = formatVulnListCSV([{ ...summary, title: "a, b" }]);
    expect(out).toContain('"a, b"');
  });

  test("neutralises formula-injection titles with a leading quote", () => {
    const out = formatVulnListCSV([
      { ...summary, title: "=HYPERLINK(\"http://evil\",\"click\")" },
    ]);
    expect(out).toContain("'=HYPERLINK");
  });

  test("quotes a field containing a lone CR", () => {
    const out = formatVulnListCSV([{ ...summary, target: "a\rb" }]);
    expect(out).toContain('"a\rb"');
  });

  test("a missing cvss renders as a plain -, not a formula-guarded '-", () => {
    const out = formatVulnListCSV([{ ...summary, cvss: null }]);
    const row = out.split("\n")[1] ?? "";
    const cells = row.split(",");
    expect(cells[4]).toBe("-");
  });
});

describe("formatVulnDetail", () => {
  test("includes remediation and severity", () => {
    const out = formatVulnDetail(full);
    expect(out).toContain("STRIX-42: SQL injection in /login");
    expect(out).toContain("Severity: critical");
    expect(out).toContain("CWE: CWE-89");
    expect(out).toContain("Use a parameterised query.");
  });
});

describe("formatBrief", () => {
  test("is a self-contained fix packet with the key sections", () => {
    const out = formatBrief(full);
    expect(out).toContain("# STRIX-42 — SQL injection in /login");
    expect(out).toContain("**Severity:** critical (CVSS 9.8)");
    expect(out).toContain("**Where:** https://github.com/acme/api @main packages/server/src/routes/login.ts");
    expect(out).toContain("## How to fix");
    expect(out).toContain("## Proof-of-concept script");
    expect(out).toContain("## Suggested diff");
    // the follow-up commands reference the real id
    expect(out).toContain('strix resolve vuln-1 --note "<PR link or commit>"');
    expect(out).toContain('strix status vuln-1 in_progress --note "fixing"');
  });

  test("widens the code fence when the body already contains a triple backtick", () => {
    const withFence: Vulnerability = {
      ...full,
      code_diff: "before\n```\nnested fence\n```\nafter",
    };
    const lines = formatBrief(withFence).split("\n");
    const openIdx = lines.indexOf("````diff");
    expect(openIdx).toBeGreaterThan(-1);
    const closeIdx = lines.indexOf("````", openIdx + 1);
    expect(closeIdx).toBeGreaterThan(openIdx);
  });

  test("omits sections with no data", () => {
    const bare: Vulnerability = {
      id: "v2",
      title: "Info leak",
      description: "x",
      severity: "low",
      status: "open",
      created_at: "2026-07-13T00:00:00Z",
    };
    const out = formatBrief(bare);
    expect(out).not.toContain("## Proof of concept");
    expect(out).not.toContain("## Suggested diff");
  });
});

describe("formatResolved", () => {
  test("retest queued", () => {
    const out = formatResolved({ vulnerability: full, retest_queued: true });
    expect(out).toContain("marked fixed and retest queued");
    expect(out).toContain("STRIX-42");
  });

  test("retest failed", () => {
    const out = formatResolved({
      vulnerability: full,
      retest_queued: false,
      retest_error: "Rate limited (retest): slow down. Retry shortly.",
    });
    expect(out).toContain("could not be queued");
    expect(out).toContain("Rate limited (retest): slow down. Retry shortly.");
    expect(out).toContain("strix retest vuln-1");
  });
});

describe("formatScanListCSV", () => {
  test("header + fields", () => {
    const scan: ScanSummary = {
      id: "scan-1",
      title: "Nightly whitebox",
      scan_type: "whitebox",
      status: "completed",
      is_retest: false,
      created_at: "2026-07-13T00:00:00Z",
    };
    const out = formatScanListCSV([scan]);
    expect(out.split("\n")[0]).toBe("id,status,type,retest,title,created");
    expect(out).toContain("scan-1");
    expect(out).toContain("completed");
  });
});
