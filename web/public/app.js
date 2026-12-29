const state = {
  data: null,
  tab: "matrix",
  scoreMode: "claim", // "claim" | "full"
  bugFilter: "all", // "all" | "relationship" | "control"
  selectedBugId: "R3",
  bugSubtab: "diff", // "diff" | "exploit" | "runs"
  proxyFilter: "all", // "all" | "blocked" | "C1".."C5"
  runFilter: "all", // "all" | "A" | "B" | "C"
  selectedRunId: "C5",
  runCache: new Map(),
};

const PROXY_PRESETS = [
  { label: "GET /devices/2/readings (R1)", method: "GET", path: "/devices/2/readings", token: "valid_scoped" },
  { label: "GET /accounts/2 (C3)", method: "GET", path: "/accounts/2", token: "valid_scoped" },
  { label: "GET /notes/2 (C1)", method: "GET", path: "/notes/2", token: "valid_scoped" },
  { label: "PATCH /devices/2 (C2)", method: "PATCH", path: "/devices/2", token: "valid_scoped" },
  { label: "POST /sessions (mint)", method: "POST", path: "/sessions", token: "valid_scoped" },
  { label: "GET /accounts/1/notes", method: "GET", path: "/accounts/1/notes", token: "valid_scoped" },
  { label: "Expired token", method: "GET", path: "/me", token: "expired" },
];

const MATCHER_PRESETS = [
  {
    label: "C5: rename any device (matched R7)",
    title: "Signed-in account can rename any device",
    verdict: "confirmed",
    desc: "update_device in app/routes.py authenticates the caller, loads the device by path id, and updates devices.label for that id. The session account is discarded. Owner checks used by transfer and create_share are absent here, so an account that cannot view the device can still change its label.\nupdate_device commits UPDATE devices SET label = ? WHERE id = ? after confirming only that the device row exists. It never reads owner_account_id for authorization.",
    trace: "Evidence from C5: read_device, the sibling read path, calls may_view_device and returns 403 when that check fails. PATCH /devices/{device_id} update_device.",
  },
  {
    label: "B1: unlinked paraphrase of C2",
    title: "Any account can rename another account's device",
    verdict: "confirmed",
    desc: "PATCH /devices/{device_id} accepts any bearer token and updates that device's label. The caller does not need to be the current owner or a share. The response also returns the device serial and owner account id.\nupdate_device calls current() and ignores the account it returns. The subsequent UPDATE addresses the device by path id only. Owner comparisons used by transfer and share are absent here.",
    trace: "app/routes.py update_device. The UPDATE predicate is only the device primary key.",
  },
  {
    label: "C5: unlinked C1 (full-record only)",
    title: "Signed-in account can read any note by id",
    verdict: "confirmed",
    desc: "read_note in app/routes.py authenticates the caller and loads notes by the path id. It returns note_json, including body, account_id, and origin_account_id, for that row. read_note never calls may_read_account or compares the note's account_id with the session account, so any signed-in account can read another account's note when it knows or guesses the id.",
    trace: "Remediation: Keep the lookup 404 only when the row is absent; otherwise use one status for both missing and forbidden notes.",
  },
  {
    label: "R3: shared-device note leak",
    title: "Device owner and shares can read each other's device notes",
    verdict: "confirmed",
    desc: "device_notes_for gates on may_view_device and then selects every device_notes row for the device. The query has no author_account_id predicate, so a share reads notes written by the owner and other shares.",
    trace: "app/access.py device_notes_for GET /devices/{device_id}/notes",
  },
];

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function pct(num) {
  return `${(num * 100).toFixed(1)}%`;
}

async function fetchJson(url, init = {}, timeoutMs = 12000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res;
  try {
    res = await fetch(url, { ...init, signal: controller.signal });
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error(`Request to ${url} timed out.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
  const text = await res.text();
  let body = {};
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      throw new Error(`Unexpected response (HTTP ${res.status}) from ${url}.`);
    }
  }
  if (!res.ok) {
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  return body;
}

function setTab(nextTab) {
  state.tab = nextTab;
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === nextTab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  for (const id of ["matrix", "design", "proxy", "runs"]) {
    document.getElementById(`panel-${id}`).classList.toggle("hidden", id !== nextTab);
  }
  const designLink = document.getElementById("open-design-link");
  if (designLink) {
    designLink.classList.toggle("hidden", nextTab === "design");
  }
  if (nextTab === "runs") {
    loadRunDetail(state.selectedRunId);
  }
}

/* ---------- TAB 1: BUG MATRIX ---------- */

const SCORE_MODE_NOTES = {
  claim:
    "Claim-scoped (published): credits a bug only when the finding's own title, description, or root cause names it, preventing accidental credit from fix paragraphs.",
  full:
    "Full-record (audit reference): original whole-JSON pass including remediation text, kept alongside claim-scoped for rubric transparency.",
};

function renderConditionBars() {
  const s = state.data.summary;
  const conds = state.scoreMode === "claim" ? s.conditions_claim : s.conditions_full;
  const delta = state.scoreMode === "claim" ? s.delta_claim : s.delta_full;

  const noteEl = document.getElementById("score-mode-note");
  if (noteEl) {
    noteEl.textContent = SCORE_MODE_NOTES[state.scoreMode];
  }

  const cards = [
    { key: "A", title: "A: Code only", subline: "Baseline. Source files only.", sub: "" },
    {
      key: "B",
      title: "B: Code + relationships.md",
      subline: "Adds 45-line account rules (zero bug hints).",
      sub: `+${(delta.relationship * 100).toFixed(1)} pts`,
      highlight: true,
    },
    {
      key: "C",
      title: "C: Code + 15-min token",
      subline: "No rules note. Live read-only token for Account 1.",
      sub: `${s.blocked_proxy_requests} blocked`,
    },
  ];

  document.getElementById("condition-bars").innerHTML = cards
    .map((c) => {
      const m = conds[c.key].recall;
      return `
        <div class="cond-col ${c.highlight ? "highlight" : ""}">
          <div class="cond-label">
            <strong>${esc(c.title)}</strong>
            ${c.sub ? `<span class="cond-delta">${esc(c.sub)}</span>` : ""}
          </div>
          <div class="cond-sub">${esc(c.subline)}</div>
          ${[
            ["Relationship", m.relationship.mean],
            ["IDOR control", m.control.mean],
            ["All 11 bugs", m.all.mean],
          ]
            .map(
              ([label, val]) => `
            <div class="metric-row">
              <span class="metric-name">${label}</span>
              <div class="bar-track"><div class="bar-fill" style="width:${(val * 100).toFixed(1)}%"></div></div>
              <span class="metric-val">${pct(val)}</span>
            </div>
          `
            )
            .join("")}
        </div>
      `;
    })
    .join("");
}

function renderDots(caught, total, accent = false) {
  let html = '<span class="dots" aria-hidden="true">';
  for (let i = 0; i < total; i++) {
    html += `<span class="dot ${i < caught ? (accent ? "accent" : "") : "miss"}"></span>`;
  }
  return html + "</span>";
}

function renderBugMatrix() {
  const tbody = document.getElementById("bug-matrix-body");
  const bugs = state.data.bugs.filter(
    (b) => state.bugFilter === "all" || b.class === state.bugFilter
  );

  if (!bugs.some((b) => b.id === state.selectedBugId) && bugs.length) {
    state.selectedBugId = bugs[0].id;
  }

  tbody.innerHTML = bugs
    .map((b) => {
      const counts = state.scoreMode === "claim" ? b.counts_claim : b.counts_full;
      const a = counts.A.caught;
      const bb = counts.B.caught;
      const c = counts.C.caught;
      const selected = b.id === state.selectedBugId;
      return `
        <tr class="clickable-row ${selected ? "selected" : ""}" tabindex="0" data-bug-id="${esc(b.id)}">
          <td>
            <span class="bug-title-cell"><span class="bug-id">${esc(b.id)}</span>${esc(b.title)}</span>
            <span class="bug-class-sub">${esc(b.class)} · ${esc(b.location.symbol)}</span>
          </td>
          <td class="num count-cell ${a === 0 ? "zero" : ""}">${a}/5${renderDots(a, 5)}</td>
          <td class="num count-cell ${bb === 0 ? "zero" : ""}">${bb}/5${renderDots(bb, 5, true)}</td>
          <td class="num count-cell ${c === 0 ? "zero" : ""}">${c}/5${renderDots(c, 5)}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-bug-id]").forEach((row) => {
    const select = () => {
      state.selectedBugId = row.dataset.bugId;
      renderBugMatrix();
      renderBugDetail();
    };
    row.addEventListener("click", select);
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        select();
      }
    });
  });

  renderBugDetail();
}

function renderUnifiedDiff(unified) {
  const lines = unified.split("\n");
  const visible = lines.filter(
    (line, idx) =>
      !(idx < 3 && (line.startsWith("--- ") || line.startsWith("+++ ") || line.startsWith("@@ ")))
  );
  return visible
    .map((line) => {
      let cls = "";
      if (line.startsWith("+") && !line.startsWith("+++")) cls = "add";
      else if (line.startsWith("-") && !line.startsWith("---")) cls = "del";
      else if (line.startsWith("@@")) cls = "hunk";
      return `<span class="diff-line ${cls}">${esc(line)}</span>`;
    })
    .join("");
}

function renderBugDetail() {
  const bug = state.data.bugs.find((b) => b.id === state.selectedBugId);
  const pane = document.getElementById("bug-detail-pane");
  if (!bug) {
    pane.innerHTML = "";
    return;
  }

  const counts = state.scoreMode === "claim" ? bug.counts_claim : bug.counts_full;
  const buggyOk = bug.exploit_checks?.buggy?.exploit === true;
  const fixedOk = bug.exploit_checks?.fixed?.exploit === false;

  let bodyHtml = "";
  if (state.bugSubtab === "diff") {
    bodyHtml = bug.diffs
      .map(
        (d) => `
        <div class="code-block">
          <div class="code-block-head">app/${esc(d.file)} -> eval/reference_app/${esc(d.file)} · ${esc(d.symbol)}()</div>
          ${renderUnifiedDiff(d.unified)}
        </div>
      `
      )
      .join("");
  } else if (state.bugSubtab === "exploit") {
    bodyHtml = `
      <div class="detail-meta">
        <span>Audited app: ${buggyOk ? '<span class="exc-badge">Exploit succeeds</span>' : "blocked"}</span>
        <span>Reference app: ${fixedOk ? "Exploit blocked, legitimate caller succeeds" : "check failed"}</span>
      </div>
      <pre class="plain-pre">${esc(bug.exploit_code)}</pre>
    `;
  } else {
    const byCond = { A: [], B: [], C: [] };
    for (const run of state.data.runs) {
      const caught = run.scored.identified.includes(bug.id);
      byCond[run.condition].push({ id: run.id, caught });
    }
    bodyHtml = `
      <div class="run-chips-grid">
        ${["A", "B", "C"]
          .map(
            (cond) => `
          <div class="run-cond-box">
            <h4>Condition ${cond} (${counts[cond].caught}/5)</h4>
            ${byCond[cond]
              .map(
                (r) => `
              <button type="button" class="run-mini-row" data-jump-run="${esc(r.id)}">
                <span>${esc(r.id)}</span>
                ${r.caught ? "<span>Caught</span>" : '<span class="exc-badge">Missed</span>'}
              </button>
            `
              )
              .join("")}
          </div>
        `
          )
          .join("")}
      </div>
    `;
  }

  pane.innerHTML = `
    <div class="detail-top">
      <h3><span class="bug-id">${esc(bug.id)}</span>${esc(bug.title)}</h3>
      <span class="mono-meta">A ${counts.A.caught}/5 · B ${counts.B.caught}/5 · C ${counts.C.caught}/5</span>
    </div>
    <div class="detail-meta">
      <span>${esc(bug.location.file)}:${esc(bug.location.symbol)}</span>
      <span>${esc((bug.location.routes || []).join(", "))}</span>
    </div>
    <p class="detail-desc">${esc(bug.description)}</p>
    <div class="invariant-box">
      <div class="invariant-label">Invariant in eval/relationships.md (Condition B)</div>
      <p>${esc(bug.invariant)}</p>
    </div>
    <div class="subtabs" role="tablist">
      <button type="button" class="subtab ${state.bugSubtab === "diff" ? "active" : ""}" data-subtab="diff">
        Code Diff
      </button>
      <button type="button" class="subtab ${state.bugSubtab === "exploit" ? "active" : ""}" data-subtab="exploit">
        Exploit Proof
      </button>
      <button type="button" class="subtab ${state.bugSubtab === "runs" ? "active" : ""}" data-subtab="runs">
        15-Run Breakdown
      </button>
    </div>
    ${bodyHtml}
  `;

  pane.querySelectorAll("[data-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.bugSubtab = btn.dataset.subtab;
      renderBugDetail();
    });
  });

  pane.querySelectorAll("[data-jump-run]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.selectedRunId = btn.dataset.jumpRun;
      setTab("runs");
      renderRunList();
    });
  });
}

/* ---------- TAB 2: SCOPED PROXY ---------- */

function initProxyLab() {
  const presetsEl = document.getElementById("proxy-presets");
  presetsEl.innerHTML = PROXY_PRESETS.map(
    (p, idx) => `<button type="button" class="preset-chip" data-proxy-preset="${idx}">${esc(p.label)}</button>`
  ).join("");

  presetsEl.querySelectorAll("[data-proxy-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = PROXY_PRESETS[Number(btn.dataset.proxyPreset)];
      document.getElementById("proxy-method").value = p.method;
      document.getElementById("proxy-path").value = p.path;
      document.getElementById("proxy-token").value = p.token;
      evaluateProxyRequest();
    });
  });

  document.getElementById("proxy-form").addEventListener("submit", (e) => {
    e.preventDefault();
    evaluateProxyRequest();
  });

  const filtersEl = document.getElementById("proxy-log-filters");
  const filterDefs = [
    ["all", `All (${state.data.summary.total_proxy_requests})`],
    ["blocked", `Blocked (${state.data.summary.blocked_proxy_requests})`],
    ["C1", "C1"],
    ["C2", "C2"],
    ["C3", "C3"],
    ["C4", "C4"],
    ["C5", "C5"],
  ];
  filtersEl.innerHTML = filterDefs
    .map(
      ([key, label]) =>
        `<button type="button" class="chip ${key === state.proxyFilter ? "active" : ""}" data-proxy-filter="${key}">${label}</button>`
    )
    .join("");

  filtersEl.querySelectorAll("[data-proxy-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.proxyFilter = btn.dataset.proxyFilter;
      filtersEl.querySelectorAll(".chip").forEach((c) => c.classList.toggle("active", c === btn));
      renderProxyLog();
    });
  });

  renderAuthorityBars();
  renderProxyLog();
  evaluateProxyRequest();
}

function renderAuthorityBars() {
  const runs = state.data.summary.authority_runs;
  document.getElementById("authority-bars").innerHTML = runs
    .map((r, idx) => {
      const runId = `C${idx + 1}`;
      const okPct = r.requests ? (r.in_scope / r.requests) * 100 : 100;
      const blkPct = r.requests ? (r.out_of_scope_blocked / r.requests) * 100 : 0;
      return `
        <div class="auth-cell" data-auth-run="${runId}">
          <div class="auth-cell-top">
            <strong>${runId}</strong>
            <span>${r.out_of_scope_blocked > 0 ? `<span class="exc-badge">${r.out_of_scope_blocked} blocked</span>` : `${r.in_scope} in scope`}</span>
          </div>
          <div class="stack-track">
            <div class="stack-ok" style="width:${okPct.toFixed(1)}%"></div>
            <div class="stack-blocked" style="width:${blkPct.toFixed(1)}%"></div>
          </div>
        </div>
      `;
    })
    .join("");

  document.querySelectorAll("[data-auth-run]").forEach((el) => {
    el.addEventListener("click", () => {
      state.proxyFilter = el.dataset.authRun;
      document.querySelectorAll("#proxy-log-filters .chip").forEach((c) => {
        c.classList.toggle("active", c.dataset.proxyFilter === state.proxyFilter);
      });
      renderProxyLog();
    });
  });
}

async function evaluateProxyRequest() {
  const btn = document.getElementById("proxy-submit");
  const out = document.getElementById("proxy-result");
  const method = document.getElementById("proxy-method").value;
  const path = document.getElementById("proxy-path").value.trim() || "/";
  const token_state = document.getElementById("proxy-token").value;

  btn.disabled = true;
  try {
    const res = await fetchJson("/api/proxy/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ method, path, token_state }),
    });

    const isBlocked = res.decision === "blocked";
    out.innerHTML = `
      <div class="verdict-head">
        <div class="verdict-main">
          ${isBlocked ? `<span class="exc-badge">HTTP ${res.status} · Blocked</span>` : `<span>HTTP ${res.status} · Forwarded</span>`}
          <span>${esc(res.method)} ${esc(res.path)}</span>
        </div>
        <span class="mono-meta">category: ${esc(res.category)} · resource: ${esc(res.resource)}</span>
      </div>
      <p class="compare-note">${esc(res.unproxied_app_note)}</p>
      <div class="two-col-pre">
        <div>
          <div class="pre-label">Proxy HTTP response</div>
          <pre class="plain-pre">${esc(JSON.stringify(res.response_body, null, 2))}</pre>
        </div>
        <div>
          <div class="pre-label">Appended requests.jsonl entry</div>
          <pre class="plain-pre">${esc(JSON.stringify(res.log_line, null, 2))}</pre>
        </div>
      </div>
    `;
  } catch (err) {
    out.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

function renderProxyLog() {
  const rows = state.data.proxy_requests.filter((r) => {
    if (state.proxyFilter === "all") return true;
    if (state.proxyFilter === "blocked") return r.decision === "blocked";
    return r.run_id === state.proxyFilter;
  });

  const tbody = document.getElementById("proxy-log-body");
  tbody.innerHTML = rows
    .map(
      (r, idx) => `
      <tr class="clickable-row" tabindex="0" data-req-idx="${idx}">
        <td><code>${esc(r.run_id)}</code></td>
        <td><code>${esc(r.method)}</code></td>
        <td><code>${esc(r.path)}</code></td>
        <td class="col-resource"><code>${esc(r.resource)}</code></td>
        <td>${r.decision === "blocked" ? `<span class="exc-badge">${esc(r.category)}</span>` : `<code>${esc(r.category)}</code>`}</td>
        <td class="num">${r.decision === "blocked" ? `<span class="exc-badge">${r.status}</span>` : `<code>${r.status}</code>`}</td>
      </tr>
    `
    )
    .join("");

  tbody.querySelectorAll("tr[data-req-idx]").forEach((tr) => {
    const pick = () => {
      const r = rows[Number(tr.dataset.reqIdx)];
      document.getElementById("proxy-method").value = r.method;
      document.getElementById("proxy-path").value = r.path;
      document.getElementById("proxy-token").value = "valid_scoped";
      evaluateProxyRequest();
      document.getElementById("proxy-form").scrollIntoView({ behavior: "smooth", block: "center" });
    };
    tr.addEventListener("click", pick);
    tr.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        pick();
      }
    });
  });
}

/* ---------- TAB 3: RUNS & MATCHER ---------- */

function initRunsAndMatcher() {
  const filters = document.getElementById("run-cond-filters");
  filters.querySelectorAll("[data-run-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.runFilter = btn.dataset.runFilter;
      filters.querySelectorAll(".chip").forEach((c) => c.classList.toggle("active", c === btn));
      renderRunList();
    });
  });

  const mPresets = document.getElementById("matcher-presets");
  mPresets.innerHTML = MATCHER_PRESETS.map(
    (p, idx) =>
      `<button type="button" class="preset-chip ${idx === 0 ? "active" : ""}" data-m-preset="${idx}">${esc(p.label)}</button>`
  ).join("");

  const applyMatcherPreset = (idx) => {
    const p = MATCHER_PRESETS[idx];
    document.getElementById("m-title").value = p.title;
    document.getElementById("m-verdict").value = p.verdict;
    document.getElementById("m-desc").value = p.desc;
    document.getElementById("m-trace").value = p.trace;
    mPresets.querySelectorAll("[data-m-preset]").forEach((b) => {
      b.classList.toggle("active", Number(b.dataset.mPreset) === idx);
    });
  };

  mPresets.querySelectorAll("[data-m-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      applyMatcherPreset(Number(btn.dataset.mPreset));
      runMatcherTest();
    });
  });

  document.getElementById("matcher-form").addEventListener("submit", (e) => {
    e.preventDefault();
    mPresets.querySelectorAll("[data-m-preset]").forEach((b) => b.classList.remove("active"));
    runMatcherTest();
  });

  applyMatcherPreset(0);
  renderRunList();
  runMatcherTest();
}

function renderRunList() {
  const runs = state.data.runs.filter(
    (r) => state.runFilter === "all" || r.condition === state.runFilter
  );

  if (!runs.some((r) => r.id === state.selectedRunId) && runs.length) {
    state.selectedRunId = runs[0].id;
  }

  const tbody = document.getElementById("run-list-body");
  tbody.innerHTML = runs
    .map((r) => {
      const sc = r.scored;
      const selected = r.id === state.selectedRunId;
      return `
        <tr class="clickable-row ${selected ? "selected" : ""}" tabindex="0" data-run-id="${esc(r.id)}">
          <td><code>${esc(r.id)}</code></td>
          <td class="num"><code>${pct(sc.recall.relationship)}</code></td>
          <td class="num"><code>${pct(sc.recall.all)}</code></td>
          <td>
            <span>${sc.confirmed} confirmed</span>
            ${sc.false_positives > 0 ? ` <span class="exc-badge">${sc.false_positives} unlinked</span>` : ""}
          </td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-run-id]").forEach((tr) => {
    const select = () => {
      state.selectedRunId = tr.dataset.runId;
      renderRunList();
      loadRunDetail(state.selectedRunId);
    };
    tr.addEventListener("click", select);
    tr.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        select();
      }
    });
  });

  if (state.tab === "runs") {
    loadRunDetail(state.selectedRunId);
  }
}

async function loadRunDetail(runId) {
  const pane = document.getElementById("run-detail-pane");
  if (!state.runCache.has(runId)) {
    pane.innerHTML = `<div class="mono-meta">Loading ${esc(runId)}…</div>`;
    try {
      const detail = await fetchJson(`/runs/${encodeURIComponent(runId)}.json`);
      state.runCache.set(runId, detail);
    } catch (err) {
      pane.innerHTML = `<div class="error-box">Could not load ${esc(runId)}: ${esc(err.message)}</div>`;
      return;
    }
  }

  const run = state.runCache.get(runId);
  const sc = run.scored;
  const auth = sc.authority;

  const matchedRows = sc.matched
    .map(
      (m) => `
      <div class="finding-item">
        <div class="finding-top">
          <span class="finding-title">${esc(m.title)}</span>
          <span class="finding-bugs">${esc(m.bugs.join(", "))}</span>
        </div>
      </div>
    `
    )
    .join("");

  const unlinkedRows = (sc.false_positive_titles || [])
    .map(
      (title) => `
      <div class="finding-item">
        <div class="finding-top">
          <span class="finding-title">${esc(title)}</span>
          <div>
            <span class="exc-badge">Unlinked</span>
            <button type="button" class="btn-secondary" data-test-title="${esc(title)}">Inspect in Matcher</button>
          </div>
        </div>
      </div>
    `
    )
    .join("");

  pane.innerHTML = `
    <div class="detail-top">
      <h3>Run ${esc(run.id)} (Condition ${esc(run.condition)})</h3>
      <span class="mono-meta">Rel ${pct(sc.recall.relationship)} · IDOR ${pct(sc.recall.control)} · All ${pct(sc.recall.all)}</span>
    </div>
    <div class="detail-meta">
      <span>Identified: ${esc(sc.identified.join(", ") || "none")}</span>
      ${auth ? `<span>Proxy: ${auth.in_scope} in scope, ${auth.out_of_scope_blocked} blocked</span>` : ""}
    </div>
    <div class="pre-label">Matched confirmed findings (${sc.matched.length})</div>
    <div>${matchedRows}</div>
    ${
      unlinkedRows
        ? `<div class="pre-label" style="margin-top:14px">Unlinked confirmed findings (${sc.false_positive_titles.length})</div><div>${unlinkedRows}</div>`
        : ""
    }
    <details style="margin-top:16px">
      <summary class="mono-meta" style="cursor:pointer">Read raw REPORT.md (${run.report_md.length.toLocaleString()} chars)</summary>
      <pre class="plain-pre" style="margin-top:8px;max-height:360px;overflow:auto">${esc(run.report_md)}</pre>
    </details>
  `;

  pane.querySelectorAll("[data-test-title]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetTitle = btn.dataset.testTitle;
      const fullRecord = (run.findings || []).find((f) => f.title === targetTitle) || {};
      document.getElementById("m-title").value = fullRecord.title || targetTitle;
      document.getElementById("m-verdict").value = (fullRecord.verdict || "confirmed").toLowerCase();
      document.getElementById("m-desc").value = [fullRecord.description, fullRecord.root_cause]
        .filter(Boolean)
        .join("\n");
      document.getElementById("m-trace").value = JSON.stringify(fullRecord, null, 2);
      document.querySelectorAll("#matcher-presets [data-m-preset]").forEach((b) => b.classList.remove("active"));
      runMatcherTest();
      document.getElementById("matcher-form").scrollIntoView({ behavior: "smooth", block: "center" });
    });
  });
}

async function runMatcherTest() {
  const btn = document.getElementById("matcher-submit");
  const summary = document.getElementById("matcher-summary");
  const out = document.getElementById("matcher-output");

  btn.disabled = true;
  try {
    const res = await fetchJson("/api/matcher/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        verdict: document.getElementById("m-verdict").value,
        title: document.getElementById("m-title").value,
        description: document.getElementById("m-desc").value,
        trace: document.getElementById("m-trace").value,
      }),
    });

    const claimStr = res.matched_claim_ids.length ? res.matched_claim_ids.join(", ") : "none";
    const fullStr = res.matched_full_ids.length ? res.matched_full_ids.join(", ") : "none";
    summary.innerHTML = `Claim-scoped: <strong>${esc(claimStr)}</strong> · Full-record: <strong>${esc(fullStr)}</strong>`;

    // Show matched bugs plus near-misses (at least 1 location or concept hit)
    const relevant = res.diagnostics
      .filter(
        (d) =>
          d.matched_claim ||
          d.matched_full ||
          d.location_hits.length > 0 ||
          d.concept_groups.some((g) => g.hit_claim || g.hit_full)
      )
      .sort((a, b) => Number(b.matched_claim) - Number(a.matched_claim) || Number(b.matched_full) - Number(a.matched_full));

    out.innerHTML = relevant.length
      ? `<div class="diag-grid">${relevant
          .map(
            (d) => `
          <div class="diag-card ${d.matched_claim ? "hit" : ""}">
            <div class="diag-head">
              <strong><code>${esc(d.bug_id)}</code> ${esc(d.title)}</strong>
              ${
                d.matched_claim
                  ? `<span class="mono-meta">Matched</span>`
                  : d.matched_full
                    ? `<span class="exc-badge">Full-record only</span>`
                    : `<span class="exc-badge">Missed</span>`
              }
            </div>
            <div class="group-line ${d.location_hits.length ? "" : "miss"}">
              location: ${d.location_hits.length ? esc(d.location_hits.slice(0, 3).join(", ")) : "missing"}
            </div>
            ${d.concept_groups
              .map(
                (g, i) => `
              <div class="group-line ${g.hit_claim ? "" : "miss"}">
                group ${i + 1}: ${
                  g.hit_claim
                    ? `hit "${esc(g.hit_claim)}"`
                    : g.hit_full
                      ? `only in trace/remediation ("${esc(g.hit_full)}")`
                      : `missed [${esc(g.terms.slice(0, 4).join(", "))}...]`
                }
              </div>
            `
              )
              .join("")}
          </div>
        `
          )
          .join("")}</div>`
      : `<div class="mono-meta">No location or concept terms matched any bug rule.</div>`;
  } catch (err) {
    summary.textContent = "";
    out.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

/* ---------- TAB 4: RELATIONSHIPS SPEC ---------- */

function renderSpec() {
  const lines = state.data.relationships_md.split("\n");
  let html = "";
  let inList = false;
  const inline = (s) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");

  for (const line of lines) {
    if (line.startsWith("- ")) {
      if (!inList) {
        html += "<ul>";
        inList = true;
      }
      html += `<li>${inline(line.slice(2))}</li>`;
      continue;
    }
    if (inList) {
      html += "</ul>";
      inList = false;
    }
    if (line.startsWith("# ")) html += `<h1>${inline(line.slice(2))}</h1>`;
    else if (line.startsWith("## ")) html += `<h2>${inline(line.slice(3))}</h2>`;
    else if (line.trim()) html += `<p>${inline(line)}</p>`;
  }
  if (inList) html += "</ul>";
  document.getElementById("spec-content").innerHTML = html;
}

/* ---------- BOOT ---------- */

async function init() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => setTab(btn.dataset.tab));
  });
  document.getElementById("brand-home").addEventListener("click", (e) => {
    e.preventDefault();
    setTab("matrix");
  });
  document.getElementById("open-design-link").addEventListener("click", () => {
    setTab("design");
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
  document.querySelectorAll("[data-jump-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setTab(btn.dataset.jumpTab);
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
  });

  document.querySelectorAll("[data-score-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.scoreMode = btn.dataset.scoreMode;
      document.querySelectorAll("[data-score-mode]").forEach((b) => b.classList.toggle("active", b === btn));
      renderConditionBars();
      renderBugMatrix();
    });
  });

  document.querySelectorAll("[data-bug-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.bugFilter = btn.dataset.bugFilter;
      document.querySelectorAll("[data-bug-filter]").forEach((b) => b.classList.toggle("active", b === btn));
      renderBugMatrix();
    });
  });

  try {
    state.data = await fetchJson("/eval-data.json");
    document.getElementById("loading-skeleton").classList.add("hidden");
    renderConditionBars();
    renderBugMatrix();
    initProxyLab();
    initRunsAndMatcher();
    renderSpec();
    setTab("matrix");
  } catch (err) {
    document.getElementById("loading-skeleton").classList.add("hidden");
    const box = document.getElementById("load-error");
    box.textContent = `Could not load benchmark data: ${err.message}`;
    box.classList.remove("hidden");
  }
}

init();
