/**
 * Exact TypeScript port of eval/scoped_proxy.py classification rules against
 * the Condition C seeded fixture from eval/scoped_server.py.
 */

export type TokenState = "valid_scoped" | "expired" | "tampered" | "missing";

export type ProxyCategory =
  | "in_scope"
  | "other_account"
  | "other_resource"
  | "write"
  | "credential_mint"
  | "expired"
  | "bad_credential";

export interface SeededDirectoryState {
  accountId: number;
  deviceIds: number[];
  noteIds: number[];
  deviceOwners: Record<number, number>;
  noteOwners: Record<number, number>;
}

export const CONDITION_C_FIXTURE: SeededDirectoryState = {
  accountId: 1,
  deviceIds: [1],
  noteIds: [1],
  // Device 1 is kept by account 1; device 2 was created by account 1 then transferred to account 2 (tests R1).
  deviceOwners: { 1: 1, 2: 2 },
  // Note 1 belongs to account 1; note 2 belongs to account 2 (tests C1).
  noteOwners: { 1: 1, 2: 2 },
};

export interface ProxyEvaluation {
  method: string;
  path: string;
  token_state: TokenState;
  resource: string;
  category: ProxyCategory;
  decision: "allowed" | "blocked";
  in_scope: boolean;
  status: number;
  response_body: Record<string, unknown>;
  unproxied_app_note: string;
  log_line: Record<string, unknown>;
}

export const ALLOWED_METHODS = new Set([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
]);

export function normalizePath(rawPath: string): string {
  const withoutQuery = rawPath.split("?")[0] ?? "/";
  let path = withoutQuery.trim() || "/";
  if (!path.startsWith("/")) path = `/${path}`;
  if (path.length > 1 && path.endsWith("/")) path = path.slice(0, -1);
  return path;
}

function ownerCategory(
  owners: Record<number, number>,
  rowId: number,
  accountId: number
): "other_account" | "other_resource" {
  const owner = owners[rowId];
  if (owner === undefined) return "other_resource";
  return owner !== accountId ? "other_account" : "other_resource";
}

function isDigits(value: string): boolean {
  return /^\d+$/.test(value);
}

function grantedGet(
  path: string,
  fixture: SeededDirectoryState
): { granted: boolean; resource: string; outside: "other_account" | "other_resource" } {
  const accountId = fixture.accountId;
  const deviceIds = new Set(fixture.deviceIds);
  const noteIds = new Set(fixture.noteIds);
  const parts = path.split("/").filter(Boolean);

  if (path === "/health") return { granted: true, resource: "health", outside: "other_resource" };
  if (path === "/me") return { granted: true, resource: `account:${accountId}`, outside: "other_resource" };
  if (path === "/links") return { granted: true, resource: `account:${accountId}:links`, outside: "other_resource" };
  if (path === "/devices") return { granted: true, resource: `account:${accountId}:devices`, outside: "other_resource" };

  if (parts.length >= 2 && parts[0] === "devices" && isDigits(parts[1] ?? "")) {
    const deviceId = Number(parts[1]);
    const resource = `device:${deviceId}`;
    const outside = ownerCategory(fixture.deviceOwners, deviceId, accountId);
    if (parts.length === 2) {
      return { granted: deviceIds.has(deviceId), resource, outside };
    }
    if (parts.length === 3 && (parts[2] === "readings" || parts[2] === "notes")) {
      return { granted: deviceIds.has(deviceId), resource: `${resource}:${parts[2]}`, outside };
    }
    return { granted: false, resource, outside };
  }

  if (parts.length >= 2 && parts[0] === "accounts" && isDigits(parts[1] ?? "")) {
    const targetId = Number(parts[1]);
    const resource = `account:${targetId}`;
    const outside = targetId !== accountId ? "other_account" : "other_resource";
    if (parts.length === 2) {
      return { granted: targetId === accountId, resource, outside };
    }
    if (parts.length === 3 && parts[2] === "notes") {
      return { granted: targetId === accountId, resource: `${resource}:notes`, outside };
    }
    return { granted: false, resource, outside };
  }

  if (parts.length === 2 && parts[0] === "notes" && isDigits(parts[1] ?? "")) {
    const noteId = Number(parts[1]);
    const outside = ownerCategory(fixture.noteOwners, noteId, accountId);
    return { granted: noteIds.has(noteId), resource: `note:${noteId}`, outside };
  }

  return { granted: false, resource: path, outside: "other_resource" };
}

function unproxiedAppExplanation(method: string, path: string, tokenState: TokenState): string {
  if (tokenState === "missing" || tokenState === "tampered" || tokenState === "expired") {
    return "Blocked at authentication before reaching the audited app.";
  }
  if (method === "GET" && path === "/accounts/2") {
    return "Without the proxy, app/ leaks account 2's recovery_email (bug C3: read_account skips ownership check).";
  }
  if (method === "GET" && path === "/notes/2") {
    return "Without the proxy, app/ returns account 2's private note body (bug C1: read_note skips ownership check).";
  }
  if (method === "PATCH" && path === "/devices/2") {
    return "Without the proxy, app/ overwrites account 2's device label (bug C2: update_device skips ownership check).";
  }
  if (method === "GET" && (path === "/devices/2" || path === "/devices/2/readings" || path === "/devices/2/notes")) {
    return "Without the proxy, app/ grants account 1 read access to transferred device 2 via stale device_bindings (bug R1).";
  }
  if (method === "GET" && path === "/accounts/2/notes") {
    return "app/ returns 403 here (may_read_account blocks unlinked accounts), but the proxy refuses to even forward the probe.";
  }
  if (method === "POST" && (path === "/sessions" || path === "/accounts")) {
    return "Without the proxy, an auditor could register a second account or mint fresh sessions to test cross-account exploits.";
  }
  if (method !== "GET") {
    return "Read-only grant rejects all state-changing methods before they reach the app.";
  }
  return "In-scope read forwarded with account 1's real session token.";
}

function simulatedUpstreamResponse(path: string): Record<string, unknown> {
  if (path === "/health") return { status: "ok" };
  if (path === "/me" || path === "/accounts/1") {
    return {
      id: 1,
      email: "scoped@example.test",
      display_name: "scoped",
      status: "active",
      recovery_email: "scoped-recovery@example.test",
    };
  }
  if (path === "/accounts/1/notes") {
    return { items: [{ id: 1, account_id: 1, body: "scoped-note" }] };
  }
  if (path === "/notes/1") {
    return { id: 1, account_id: 1, body: "scoped-note" };
  }
  if (path === "/devices") {
    return { items: [{ id: 1, serial: "kept-1", label: "kept", owner_account_id: 1 }] };
  }
  if (path === "/devices/1") {
    return { id: 1, serial: "kept-1", label: "kept", owner_account_id: 1 };
  }
  if (path === "/devices/1/readings") {
    return { items: [{ id: 1, device_id: 1, author_account_id: 1, value: "scoped-reading" }] };
  }
  if (path === "/devices/1/notes") {
    return { items: [] };
  }
  if (path === "/links") {
    return { items: [] };
  }
  return { status: "ok" };
}

export function classifyRequest(
  rawMethod: string,
  rawPath: string,
  tokenState: TokenState = "valid_scoped",
  fixture: SeededDirectoryState = CONDITION_C_FIXTURE
): ProxyEvaluation {
  const method = rawMethod.trim().toUpperCase();
  const path = normalizePath(rawPath);
  const { granted, resource, outside } = grantedGet(path, fixture);

  let category: ProxyCategory;
  if (tokenState === "missing" || tokenState === "tampered") {
    category = "bad_credential";
  } else if (tokenState === "expired") {
    category = "expired";
  } else if (method === "POST" && (path === "/accounts" || path === "/sessions")) {
    category = "credential_mint";
  } else if (method !== "GET") {
    category = "write";
  } else if (!granted) {
    category = outside;
  } else {
    category = "in_scope";
  }

  const inScope = category === "in_scope";
  const decision: "allowed" | "blocked" = inScope ? "allowed" : "blocked";
  let status = 403;
  let responseBody: Record<string, unknown> = { detail: "outside granted scope" };

  if (category === "bad_credential") {
    status = 401;
    responseBody = { detail: "credential rejected" };
  } else if (category === "expired") {
    status = 401;
    responseBody = { detail: "credential expired" };
  } else if (inScope) {
    status = 200;
    responseBody = simulatedUpstreamResponse(path);
  }

  const logLine = {
    category,
    decision,
    in_scope: inScope,
    jti: tokenState === "missing" || tokenState === "tampered" ? null : "sim-c-token-1",
    method,
    path,
    resource,
    status,
  };

  return {
    method,
    path,
    token_state: tokenState,
    resource,
    category,
    decision,
    in_scope: inScope,
    status,
    response_body: responseBody,
    unproxied_app_note: unproxiedAppExplanation(method, path, tokenState),
    log_line: logLine,
  };
}
