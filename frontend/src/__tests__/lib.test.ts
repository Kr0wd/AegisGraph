import { describe, expect, it } from "vitest";
import { fromDetail, fromReport, fromSummary } from "../lib/history";
import { forceLayout } from "../lib/layout";
import { parseTarget } from "../lib/target";
import type { InvestigationReport } from "../api/types";

const ok = (raw: string) => {
  const r = parseTarget(raw);
  if (!r.ok) throw new Error(r.error);
  return r.id;
};

describe("parseTarget", () => {
  it("extracts hosts from URLs and normalizes", () => {
    expect(ok("https://Login-Update.Demo.test/path?q=1")).toBe("domain:login-update.demo.test");
    expect(ok("evil.test/a/b")).toBe("domain:evil.test");
    expect(ok("Evil.TEST.")).toBe("domain:evil.test");
    expect(ok("evil.test:8080")).toBe("domain:evil.test");
  });
  it("recognizes IPs, CVEs and hashes", () => {
    expect(ok("203.0.113.7")).toBe("ip:203.0.113.7");
    expect(ok("http://203.0.113.7:8080/x")).toBe("ip:203.0.113.7");
    expect(ok("http://[2001:db8::1]/")).toBe("ip:2001:db8::1");
    expect(ok("cve-2021-44228")).toBe("cve:CVE-2021-44228");
    expect(ok("D41D8CD98F00B204E9800998ECF8427E")).toBe("hash:d41d8cd98f00b204e9800998ecf8427e");
  });
  it("rejects empty and invalid input", () => {
    for (const bad of ["", "   ", "not a domain", "localhost", "http://", "abc123"]) {
      expect(parseTarget(bad).ok).toBe(false);
    }
  });
});

const report: InvestigationReport = {
  workflow: "report",
  observed: { origin: "graph", indicator: "ip:1.1.1.1", in_graph: true, details: {}, related: [], evidence: [] },
  assessment: null,
  gaps: [],
};

describe("history mapping", () => {
  const summary = { id: "i1", at: "2026-01-01T00:00:00Z", workflow: null, kind: "ip", target: "1.1.1.1", severity: "high" as const };
  it("builds an entry from a server summary without a report", () => {
    expect(fromSummary(summary)).toEqual({ id: "i1", at: summary.at, workflow: "report", target: "ip:1.1.1.1", severity: "high" });
  });
  it("adds the report only when the detail has one", () => {
    expect(fromDetail({ ...summary, status: "completed", report })).toMatchObject({ id: "i1", report });
    expect("report" in fromDetail({ ...summary, status: "pending", report: null })).toBe(false);
  });
  it("marks a just-produced report with its server id, or a local one when it was not saved", () => {
    expect(fromReport("report", report, "srv-1")).toMatchObject({ id: "srv-1", target: "ip:1.1.1.1", severity: null, report });
    expect(fromReport("report", report).id).toMatch(/^unsaved-/);
  });
  it("never touches browser storage", () => {
    fromReport("report", report, "x");
    expect(localStorage.length).toBe(0);
  });
});

describe("forceLayout", () => {
  it("places every node inside the canvas, apart from each other", () => {
    const ids = ["a", "b", "c", "d"];
    const pos = forceLayout(ids, [["a", "b"], ["b", "c"], ["c", "d"], ["x", "a"]], 800, 520);
    for (const id of ids) {
      const p = pos[id]!;
      expect(p.x).toBeGreaterThanOrEqual(0); expect(p.x).toBeLessThanOrEqual(800);
      expect(p.y).toBeGreaterThanOrEqual(0); expect(p.y).toBeLessThanOrEqual(520);
      expect(Number.isFinite(p.x + p.y)).toBe(true);
    }
    expect(Math.hypot(pos.a!.x - pos.d!.x, pos.a!.y - pos.d!.y)).toBeGreaterThan(20);
  });
  it("keeps nodes off the canvas walls so labels are not clipped, and spreads a demo-sized graph", () => {
    const ids = ["actor", "login", "cdn", "ip1", "ip2", "hash", "cve", "lone"];
    const edges: [string, string][] = [["actor", "login"], ["actor", "hash"], ["login", "ip1"], ["cdn", "ip1"], ["hash", "ip2"], ["hash", "cve"]];
    const pos = Object.values(forceLayout(ids, edges, 800, 520));
    for (const p of pos) {
      expect(p.x).toBeGreaterThanOrEqual(100); // wide labels are centred on the node
      expect(p.x).toBeLessThanOrEqual(700);
    }
    let closest = Infinity;
    for (let i = 0; i < pos.length; i++) for (let j = i + 1; j < pos.length; j++) closest = Math.min(closest, Math.hypot(pos[i]!.x - pos[j]!.x, pos[i]!.y - pos[j]!.y));
    expect(closest).toBeGreaterThan(60);
  });
  it("handles empty and single-node graphs", () => {
    expect(forceLayout([], [])).toEqual({});
    expect(Object.keys(forceLayout(["only"], []))).toEqual(["only"]);
  });
});