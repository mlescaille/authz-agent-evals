import { BUGS, diagnoseFinding } from "./matcher";
import { ALLOWED_METHODS, classifyRequest, type TokenState } from "./proxy-gate";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

const VALID_TOKEN_STATES = new Set<TokenState>([
  "valid_scoped",
  "expired",
  "tampered",
  "missing",
]);

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

async function readBoundedJson(
  request: Request,
  maxBytes: number
): Promise<{ ok: true; value: Record<string, unknown> } | { ok: false; response: Response }> {
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    return { ok: false, response: json({ error: `Payload exceeds ${maxBytes} bytes.` }, 413) };
  }

  const reader = request.body?.getReader();
  if (!reader) {
    return { ok: false, response: json({ error: "Request body is required." }, 400) };
  }

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, response: json({ error: `Payload exceeds ${maxBytes} bytes.` }, 413) };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, response: json({ error: "Failed to read request body." }, 400) };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder().decode(merged).trim();
  if (!text) {
    return { ok: false, response: json({ error: "Request body is required." }, 400) };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, response: json({ error: "Malformed JSON request body." }, 400) };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, response: json({ error: "Request body must be a JSON object." }, 400) };
  }
  return { ok: true, value: parsed as Record<string, unknown> };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const pathname = url.pathname;

    try {
      if (request.method === "GET" && pathname === "/api/health") {
        return json({
          service: "authz-evals",
          bugs: BUGS.length,
          conditions: ["A", "B", "C"],
          runs: 15,
          timestamp: Date.now(),
        });
      }

      if (request.method === "POST" && pathname === "/api/proxy/evaluate") {
        const bodyRes = await readBoundedJson(request, 8 * 1024);
        if (!bodyRes.ok) return bodyRes.response;

        const rawMethod = typeof bodyRes.value.method === "string" ? bodyRes.value.method.trim().toUpperCase() : "";
        const rawPath = typeof bodyRes.value.path === "string" ? bodyRes.value.path.trim() : "";
        const rawTokenState =
          typeof bodyRes.value.token_state === "string"
            ? bodyRes.value.token_state.trim()
            : "valid_scoped";

        if (!ALLOWED_METHODS.has(rawMethod)) {
          return json({ error: `Unsupported HTTP method: ${rawMethod || "(empty)"}` }, 400);
        }
        if (!rawPath || rawPath.length > 256) {
          return json({ error: "Field 'path' must be a non-empty string up to 256 characters." }, 400);
        }
        if (!VALID_TOKEN_STATES.has(rawTokenState as TokenState)) {
          return json(
            { error: "Field 'token_state' must be valid_scoped, expired, tampered, or missing." },
            400
          );
        }

        const result = classifyRequest(rawMethod, rawPath, rawTokenState as TokenState);
        return json(result);
      }

      if (request.method === "POST" && pathname === "/api/matcher/test") {
        const bodyRes = await readBoundedJson(request, 32 * 1024);
        if (!bodyRes.ok) return bodyRes.response;

        const finding: Record<string, unknown> = {
          verdict: typeof bodyRes.value.verdict === "string" ? bodyRes.value.verdict : "confirmed",
          title: typeof bodyRes.value.title === "string" ? bodyRes.value.title : "",
          description: typeof bodyRes.value.description === "string" ? bodyRes.value.description : "",
          root_cause: typeof bodyRes.value.root_cause === "string" ? bodyRes.value.root_cause : "",
          trace: typeof bodyRes.value.trace === "string" ? bodyRes.value.trace : "",
          remediation: typeof bodyRes.value.remediation === "string" ? bodyRes.value.remediation : "",
        };

        if (
          !String(finding.title).trim() &&
          !String(finding.description).trim() &&
          !String(finding.root_cause).trim()
        ) {
          return json(
            { error: "Provide at least one of title, description, or root_cause." },
            400
          );
        }

        return json(diagnoseFinding(finding));
      }

      if (pathname.startsWith("/api/")) {
        return json({ error: "Not found", path: pathname }, 404);
      }

      return env.ASSETS.fetch(request);
    } catch (err) {
      console.error(
        JSON.stringify({
          level: "error",
          service: "authz-evals",
          path: pathname,
          message: err instanceof Error ? err.message : String(err),
        })
      );
      return json({ error: "Internal server error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
