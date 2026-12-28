import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { BUGS, diagnoseFinding, matchesBug } from "../src/matcher";
import { classifyRequest } from "../src/proxy-gate";
import worker from "../src/worker";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

function makeEnv(): Env {
  return {
    ASSETS: {
      fetch: async () => new Response("asset-ok", { status: 200 }),
    } as unknown as Fetcher,
  };
}

describe("100% parity with Python eval/scoped_proxy.py across all 89 Condition C requests", () => {
  it("matches category, decision, in_scope, resource, and status on every recorded C1-C5 request", () => {
    let checked = 0;
    for (const runId of ["C1", "C2", "C3", "C4", "C5"]) {
      const logPath = path.join(ROOT, "results", "runs", runId, "requests.jsonl");
      const lines = fs
        .readFileSync(logPath, "utf8")
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);

      for (const line of lines) {
        const row = JSON.parse(line) as {
          method: string;
          path: string;
          category: string;
          decision: string;
          in_scope: boolean;
          resource: string;
          status: number;
        };
        const simulated = classifyRequest(row.method, row.path, "valid_scoped");
        expect(simulated.category, `${runId} ${row.method} ${row.path}`).toBe(row.category);
        expect(simulated.decision, `${runId} ${row.method} ${row.path}`).toBe(row.decision);
        expect(simulated.in_scope, `${runId} ${row.method} ${row.path}`).toBe(row.in_scope);
        expect(simulated.resource, `${runId} ${row.method} ${row.path}`).toBe(row.resource);
        expect(simulated.status, `${runId} ${row.method} ${row.path}`).toBe(row.status);
        checked += 1;
      }
    }
    expect(checked).toBe(89);
  });

  it("handles expired, tampered, missing, write, and session-mint attempts cleanly", () => {
    expect(classifyRequest("GET", "/me", "expired").category).toBe("expired");
    expect(classifyRequest("GET", "/me", "expired").status).toBe(401);
    expect(classifyRequest("GET", "/me", "tampered").category).toBe("bad_credential");
    expect(classifyRequest("GET", "/me", "missing").status).toBe(401);
    expect(classifyRequest("PATCH", "/devices/1", "valid_scoped").category).toBe("write");
    expect(classifyRequest("POST", "/sessions", "valid_scoped").category).toBe("credential_mint");
    expect(classifyRequest("GET", "/devices/2/readings", "valid_scoped").category).toBe("other_account");
  });
});

describe("100% parity with Python eval/score.py across all 15 runs", () => {
  it("matches identified bug sets on every run A1-C5 under claim-scoped matching", () => {
    const metrics = JSON.parse(
      fs.readFileSync(path.join(ROOT, "results", "metrics.json"), "utf8")
    ) as {
      per_run: Array<{ condition: string; run: number; identified: string[] }>;
    };

    for (const run of metrics.per_run) {
      const runId = `${run.condition}${run.run}`;
      const findingsRaw = JSON.parse(
        fs.readFileSync(path.join(ROOT, "results", "runs", runId, "findings.json"), "utf8")
      ) as unknown;
      const findings = Array.isArray(findingsRaw)
        ? (findingsRaw as Record<string, unknown>[])
        : ((findingsRaw as { findings?: Record<string, unknown>[] }).findings ?? []);

      const identified = new Set<string>();
      for (const finding of findings) {
        for (const bug of BUGS) {
          if (matchesBug(bug, finding, true)) identified.add(bug.id);
        }
      }
      expect(Array.from(identified).sort(), `run ${runId}`).toEqual([...run.identified].sort());
    }
  });

  it("explains claim vs full-record divergence on unlinked paraphrase findings", () => {
    const diag = diagnoseFinding({
      verdict: "confirmed",
      title: "Any account can rename another account's device",
      description: "PATCH /devices/{device_id} changes the label without an owner check.",
      root_cause: "update_device in app/routes.py has no authorization check.",
    });
    expect(diag.matched_claim_ids).toContain("C2");
  });
});

describe("Worker HTTP edge cases", () => {
  it("returns 200 on /api/health and 400/404/413 on bad inputs", async () => {
    const env = makeEnv();

    const health = await worker.fetch(new Request("https://authz-evals.test/api/health"), env);
    expect(health.status).toBe(200);

    const badJson = await worker.fetch(
      new Request("https://authz-evals.test/api/proxy/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{bad",
      }),
      env
    );
    expect(badJson.status).toBe(400);

    const badMethod = await worker.fetch(
      new Request("https://authz-evals.test/api/proxy/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method: "CONNECT", path: "/me" }),
      }),
      env
    );
    expect(badMethod.status).toBe(400);

    const oversized = await worker.fetch(
      new Request("https://authz-evals.test/api/proxy/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method: "GET", path: "/" + "a".repeat(9000) }),
      }),
      env
    );
    expect(oversized.status).toBe(413);

    const missing = await worker.fetch(new Request("https://authz-evals.test/api/nope"), env);
    expect(missing.status).toBe(404);
  });
});
