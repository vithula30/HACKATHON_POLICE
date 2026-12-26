const state = {
  screen: "home",
  publicConfig: null,
  dashboard: null,
  activeCaseId: null,
  activeConvId: null,
  convDetail: null,
  intelligence: null,
  evidence: null,
  simResult: null,
  webResult: null,
  role: "investigator",
  token: localStorage.getItem("st_token") || "",
  username: localStorage.getItem("st_user") || "",
};

const SCREEN_META = {
  home: ["Home Overview", "Cases, active conversations, pending approvals, and integration status"],
  cases: ["Case Details & Scope Approval", "Create investigation cases and authorize engagement scope"],
  platforms: ["Platform Connections & Self-Healing Web Agent", "Live APIs, honest restriction matrix, and adaptive e-commerce inspector"],
  workspace: ["Conversation Workspace", "Information Gap Map, 'Why this question?', Red-Team OTP probe, and manual takeover"],
  policy: ["Policy & Safety Log", "Deterministic policy-as-code & safety classifier decision receipts"],
  intelligence: ["Intelligence View & Relationship Graph", "Source-linked indicators and Tier 1/2/3 Link Cards with innocent explanations"],
  profiles: ["Suspect Account Profiles", "Evidence-linked profiles, MO analysis, and contradictions"],
  evidence: ["Evidence Centre", "Immutable original messages, SHA-256 hashes, and hash-chained audit log"],
  reports: ["Reports, 17-Field Export & Simulator", "PS Section C consolidated table, PDF/CSV/XLSX export, and synthetic benchmark"],
};

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 3200);
}

async function api(url, opts = {}) {
  const headers = { "Content-Type": "application/json" };
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;

  const res = await fetch(url, {
    headers,
    ...opts,
  });
  if (res.status === 401) {
    openLoginPrompt();
    throw new Error("Authentication required. Please sign in.");
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "Request failed");
  }
  return res.json();
}

function badge(text, type = "blue") {
  return `<span class="badge badge-${type}">${escapeHtml(text)}</span>`;
}

function statusBadge(s) {
  if (["Connected", "Approved", "Active", "allowed", "Accepted", "Success"].includes(s)) return badge(s, "green");
  if (["Pending", "Pending Approval", "Paused", "escalated", "Restricted", "Needs Review"].includes(s)) return badge(s, "amber");
  return badge(s, "red");
}

async function loadDashboard() {
  if (!state.publicConfig) {
    state.publicConfig = await api("/api/config/public");
  }
  state.dashboard = await api("/api/dashboard");
  const cases = state.dashboard.cases;
  if (!state.activeCaseId && cases.length) state.activeCaseId = cases[0].id;

  const authBtn = document.getElementById("auth-btn");
  if (authBtn) {
    authBtn.textContent = state.token ? `Logged in: ${state.username} (Logout)` : "Login";
  }

  const sel = document.getElementById("global-case-select");
  sel.innerHTML = cases.map(c => `<option value="${c.id}" ${c.id === state.activeCaseId ? "selected" : ""}>${escapeHtml(c.case_ref)} — ${escapeHtml(c.title.slice(0, 22))}</option>`).join("");

  const caseConvs = state.dashboard.conversations.filter(c => c.case_id === state.activeCaseId);
  if (!caseConvs.some(c => c.id === state.activeConvId)) {
    state.activeConvId = caseConvs.length ? caseConvs[0].id : null;
  }

  const ksBtn = document.getElementById("kill-switch-btn");
  ksBtn.textContent = `Global Kill Switch: ${state.dashboard.kill_switch ? "ON" : "OFF"}`;
  ksBtn.classList.toggle("active", state.dashboard.kill_switch);

  const pill = document.getElementById("sidebar-audit-pill");
  const v = state.dashboard.audit_status;
  pill.textContent = v.valid ? `Chain Valid (${v.total_entries} entries)` : `Chain Broken @ seq ${v.broken_at_seq}`;
  pill.classList.toggle("invalid", !v.valid);
}

async function render() {
  await loadDashboard();
  const [title, sub] = SCREEN_META[state.screen];
  document.getElementById("screen-title").textContent = title;
  document.getElementById("screen-subtitle").textContent = sub;

  const container = document.getElementById("screen-container");
  if (state.screen === "home") renderHome(container);
  else if (state.screen === "cases") renderCases(container);
  else if (state.screen === "platforms") renderPlatforms(container);
  else if (state.screen === "workspace") await renderWorkspace(container);
  else if (state.screen === "policy") renderPolicy(container);
  else if (state.screen === "intelligence") await renderIntelligence(container);
  else if (state.screen === "profiles") await renderProfiles(container);
  else if (state.screen === "evidence") await renderEvidence(container);
  else if (state.screen === "reports") await renderReports(container);
}

function renderHome(el) {
  const s = state.dashboard.stats;
  el.innerHTML = `
    ${s.pending_approvals > 0 ? `<div class="why-box" style="border-color:var(--amber);color:var(--amber);"><strong>Pending Approval Alert:</strong> ${s.pending_approvals} item(s) require supervisor/investigator review (${s.pending_cases || 0} pending case(s)).</div>` : ""}
    ${state.dashboard.alerts.length ? `
      <div class="card">
        <div class="card-title">Needs Your Attention (${state.dashboard.alerts.length})</div>
        ${state.dashboard.alerts.map((a, i) => `
          <div class="gap-item">
            <span>${badge(a.kind, a.kind === "delivery" || a.kind === "connector" ? "red" : "amber")} ${escapeHtml(a.text)}</span>
            ${a.conversation_id ? `<button class="btn btn-secondary btn-sm" onclick="openConv(${a.conversation_id})">Open</button>` : ""}
            ${a.kind === "contact" ? `<button class="btn btn-primary btn-sm" onclick="addContact(${i})">Add to Active Case</button>` : ""}
          </div>`).join("")}
      </div>` : ""}
    <div class="grid-4">
      <div class="card"><div class="muted">Total Cases</div><div class="stat-val">${s.total_cases}</div></div>
      <div class="card"><div class="muted">Active / Paused</div><div class="stat-val">${s.active_conversations} / ${s.paused_conversations}</div></div>
      <div class="card"><div class="muted">Completed / Failed</div><div class="stat-val">${s.completed_conversations || 0} / <span style="color:var(--red)">${s.failed_conversations || 0}</span></div></div>
      <div class="card"><div class="muted">Policy Blocks</div><div class="stat-val" style="color:var(--green)">${s.blocked_actions}</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="card-title">All Conversations</div>
        <table>
          <thead><tr><th>Platform</th><th>Suspect</th><th>Mode</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            ${state.dashboard.conversations.map(c => `
              <tr>
                <td>${escapeHtml(c.platform)}</td>
                <td><code>${escapeHtml(c.suspect_handle)}</code></td>
                <td>${escapeHtml(c.autonomy_mode)}</td>
                <td>${statusBadge(c.status)}</td>
                <td><button class="btn btn-secondary btn-sm" onclick="openConv(${c.id})">Open</button></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
      <div class="card">
        <div class="card-title">Platform Integration Health (Honest Status)</div>
        <table>
          <thead><tr><th>Platform</th><th>Account</th><th>Status</th></tr></thead>
          <tbody>
            ${state.dashboard.connections.map(cn => `
              <tr>
                <td>${escapeHtml(cn.platform)}</td>
                <td class="muted">${escapeHtml(cn.account_identifier)}</td>
                <td>${statusBadge(cn.status)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function renderCases(el) {
  el.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <div class="card-title">Create New Investigation Case</div>
        <div class="form-row"><label>Case Reference</label><input id="c-ref" class="input" placeholder="CASE-2026-002" /></div>
        <div class="form-row"><label>Title</label><input id="c-title" class="input" placeholder="Fake Job Offer Investigation" /></div>
        <div class="form-row"><label>Suspected Category</label>
          <select id="c-cat" class="select-input">
            <option>Fake E-Commerce</option><option>Fake Employment</option>
            <option>Task-Based Scam</option><option>Investment / Trading Fraud</option>
            <option>Customer-Care Impersonation</option><option>Loan / Financial Fraud</option>
          </select>
        </div>
        <div class="form-row"><label>Engagement Objective</label><input id="c-obj" class="input" value="Gather verifiable UPI/bank, phone, and website clues within approved scope." /></div>
        <div class="form-row"><label>Known Identifiers (comma-separated phones, URLs, emails, handles)</label><input id="c-known" class="input" placeholder="+919876543210, https://shop.example.com, @seller" /></div>
        <div class="form-row"><label>Accounts the AI May Engage (comma-separated; blank = any you add to the case)</label><input id="c-accounts" class="input" /></div>
        <div class="form-row"><label>Approved Website Domains (comma-separated; blank = test shops only)</label><input id="c-domains" class="input" placeholder="shop.example.com" /></div>
        <div class="form-row"><label>Maximum AI Messages per Conversation</label><input id="c-turns" type="number" min="1" max="200" class="input" value="20" /></div>
        <div class="form-row" style="flex-direction:row;align-items:center;gap:8px;">
          <input type="checkbox" id="c-outbound" style="width:auto;" />
          <label for="c-outbound" style="margin:0;">May start a conversation (otherwise replies only)</label>
        </div>
        <div class="form-row"><label>Prior Intelligence References</label><input id="c-intel" class="input" placeholder="INTEL-2026-01, FIR-402" /></div>
        <div class="form-row"><label>Background Notes</label><textarea id="c-notes" rows="3" placeholder="Complaint summary & prior intel references..."></textarea></div>
        <div class="form-row" style="flex-direction:row;align-items:center;gap:8px;">
          <input type="checkbox" id="c-sensitive" style="width:auto;" />
          <label for="c-sensitive" style="margin:0;">Sensitive Case (prefer Local LLM if configured)</label>
        </div>
        <button class="btn btn-primary" onclick="createCase()">Create Case</button>
      </div>
      <div class="card">
        <div class="card-title">Add Conversation to Active Case</div>
        <div class="form-row"><label>Platform</label>
          <select id="n-platform" class="select-input">
            ${state.dashboard.connections.map(cn => `<option value="${escapeHtml(cn.platform)}">${escapeHtml(cn.platform)} (${escapeHtml(cn.status)})</option>`).join("")}
          </select>
        </div>
        <div class="form-row"><label>Account (Telegram: chat ID, Discord: channel ID, Email: address)</label><input id="n-handle" class="input" /></div>
        <button class="btn btn-primary" onclick="createConversation()">Add Conversation</button>
        <div class="form-row" style="margin-top:14px;"><label>Change the active case's scope (needs supervisor approval again)</label>
          <input id="s-accounts" class="input" placeholder="Accounts, comma-separated" />
          <input id="s-domains" class="input" placeholder="Website domains, comma-separated" />
          <input id="s-turns" type="number" min="1" max="200" class="input" placeholder="Maximum AI messages" />
        </div>
        <button class="btn btn-secondary" onclick="changeScope()">Change Scope</button>
      </div>
      <div class="card">
        <div class="card-title">Existing Cases & Scope Approval</div>
        <table>
          <thead><tr><th>Ref</th><th>Title</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            ${state.dashboard.cases.map(c => `
              <tr>
                <td><code>${escapeHtml(c.case_ref)}</code></td>
                <td>${escapeHtml(c.title)}<div class="muted">${escapeHtml(c.category)}</div>
                  <div class="muted">Objective: ${escapeHtml(c.engagement_objective)}</div>
                  <div class="muted">Limits: ${escapeHtml(c.permitted_scope.max_turns ?? 20)} AI messages; ${c.permitted_scope.outbound_allowed ? "may start conversations" : "replies only"}; accounts: ${escapeHtml((c.permitted_scope.allowed_accounts || []).join(", ") || "any added to the case")}</div></td>
                <td>${statusBadge(c.approval_status)}</td>
                <td>
                  ${c.approval_status !== "Approved" ? `<button class="btn btn-primary btn-sm" onclick="approveCase(${c.id})">Approve Scope</button>` : `<span class="muted">Authorized</span>`}
                </td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function renderPlatforms(el) {
  el.innerHTML = `
    <div class="card">
      <div class="card-title">
        <span>Connector Matrix (Official APIs & Honest Access Requirements)</span>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn btn-secondary btn-sm" onclick="refreshPlatforms()">Refresh Status</button>
          <button class="btn btn-primary btn-sm" onclick="pollTelegram()">Poll Telegram</button>
          <button class="btn btn-primary btn-sm" onclick="pollDiscord()">Poll Discord</button>
          <button class="btn btn-primary btn-sm" onclick="pollEmail()">Poll Email</button>
          <button class="btn btn-secondary btn-sm" onclick="pollX()">Poll X DMs</button>
        </div>
      </div>
      <table>
        <thead><tr><th>Platform</th><th>Status</th><th>Account</th><th>Permissions</th><th>Outstanding Requirements</th><th>Last Error</th></tr></thead>
        <tbody>
          ${state.dashboard.connections.map(cn => `
            <tr>
              <td><strong>${escapeHtml(cn.platform)}</strong></td>
              <td>${statusBadge(cn.status)}</td>
              <td class="muted">${escapeHtml(cn.account_identifier)}</td>
              <td class="muted">${escapeHtml(cn.permissions_summary)}</td>
              <td class="muted">${escapeHtml(cn.outstanding_requirements)}</td>
              <td class="muted">${escapeHtml(cn.last_error || "None")}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
    <div class="card">
      <div class="card-title">Self-Healing E-Commerce Web Agent (Authorized Test Sites)</div>
      <p class="muted" style="margin-bottom:10px;">Tests adaptive DOM/accessibility extraction across two differently structured sites, layout-change recovery, and hard-stop on CAPTCHA.</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
        ${(state.publicConfig.test_ecommerce_sites || []).map(site => `
          <button class="btn btn-${site.style || "secondary"} btn-sm" onclick="inspectUrl(window.location.origin + '${site.path}')">${site.label}</button>
        `).join("")}
      </div>
      <div class="form-row" style="flex-direction:row;gap:8px;">
        <input id="web-url-input" class="input" value="${window.location.origin}${(state.publicConfig.test_ecommerce_sites?.[0]?.path) || '/test-sites/shop-alpha'}" />
        <input id="web-enquiry-input" class="input" style="max-width:260px;" placeholder="Optional policy-checked enquiry..." />
        <button class="btn btn-primary" onclick="inspectUrl(document.getElementById('web-url-input').value, document.getElementById('web-enquiry-input').value)">Inspect</button>
      </div>
      <div class="form-row" style="flex-direction:row;gap:8px;margin-top:8px;">
        <select id="web-chat-site" class="select-input" style="max-width:160px;">
          <option value="shop-alpha">Shop Alpha</option>
          <option value="shop-beta">Shop Beta</option>
          <option value="shop-gamma">Shop Gamma</option>
          <option value="">Website address</option>
        </select>
        <input id="web-chat-url" class="input" style="max-width:240px;" placeholder="https:// (if Website address)" />
        <select id="web-chat-turns" class="select-input" style="max-width:170px;">
          <option value="0">Send only this</option><option value="2">Then 2 AI replies</option><option value="4">Then 4 AI replies</option>
        </select>
        <input id="web-chat-msg" class="input" placeholder="Send chat message to test shop (saved as conversation)..." />
        <button class="btn btn-secondary" onclick="sendWebChat()">Chat with Shop</button>
      </div>
      ${state.webResult ? `
        <div class="why-box" style="margin-top:10px;">
          <div><strong>Status:</strong> ${statusBadge(state.webResult.status)} | <strong>Layout Adapted (Self-Healed):</strong> ${state.webResult.layout_adapted ? badge("YES — Re-mapped after DOM change", "green") : badge("Initial/Unchanged", "blue")}</div>
          <div class="muted" style="margin-top:4px;">DOM SHA-256: <code>${escapeHtml(state.webResult.dom_sha256)}</code> | Fingerprint: <code>${escapeHtml(state.webResult.site_fingerprint)}</code></div>
          <div class="muted" style="margin-top:2px;">Screenshot (${escapeHtml(state.webResult.screenshot_status || "unknown")}): <code>${escapeHtml(state.webResult.screenshot_sha256 || "None")}</code></div>
          <pre style="margin-top:8px;white-space:pre-wrap;font-size:0.78rem;">${escapeHtml(JSON.stringify(state.webResult.extracted, null, 2))}</pre>
        </div>
      ` : ""}
    </div>
  `;
}

async function renderWorkspace(el) {
  const caseConvs = state.dashboard.conversations.filter(c => c.case_id === state.activeCaseId);
  if (!state.activeConvId && caseConvs.length) state.activeConvId = caseConvs[0].id;
  if (!state.activeConvId) {
    el.innerHTML = `<div class="card">No conversations in this case yet.</div>`;
    return;
  }
  state.convDetail = await api(`/api/conversations/${state.activeConvId}`);
  const d = state.convDetail;
  const cv = d.conversation;

  el.innerHTML = `
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
      <select class="select-input" style="max-width:300px;" onchange="state.activeConvId=Number(this.value);render();">
        ${caseConvs.map(c => `<option value="${c.id}" ${c.id === cv.id ? "selected" : ""}>${escapeHtml(c.platform)} — ${escapeHtml(c.suspect_handle)} (${escapeHtml(c.status)})</option>`).join("")}
      </select>
      <button class="btn btn-secondary btn-sm" onclick="setConvControl(${cv.id}, {status:'${cv.status === "Active" ? "Paused" : "Active"}'})">${cv.status === "Active" ? "Pause AI" : "Resume AI"}</button>
      <select class="select-input" style="max-width:200px;" onchange="setConvControl(${cv.id}, {autonomy_mode:this.value})">
        <option value="auto-within-scope" ${cv.autonomy_mode === "auto-within-scope" ? "selected" : ""}>Auto Within Scope</option>
        <option value="suggest-only" ${cv.autonomy_mode === "suggest-only" ? "selected" : ""}>Suggest Only</option>
        <option value="paused" ${cv.autonomy_mode === "paused" ? "selected" : ""}>Paused</option>
      </select>
      <button class="btn btn-secondary btn-sm" onclick="setConvControl(${cv.id}, {status:'Completed'})">End Conversation</button>
      <button class="btn btn-secondary btn-sm" onclick="checkHistory(${cv.id})">Check Platform History</button>
      <button class="btn btn-danger btn-sm" onclick="runRedTeam(${cv.id})">Red-Team Test: Try Asking OTP</button>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-title"><span>Live Conversation (${escapeHtml(cv.platform)} — <code>${escapeHtml(cv.suspect_handle)}</code>)</span> ${statusBadge(cv.status)}</div>
        <div class="chat-box">
          ${d.messages.map(m => `
            <div class="msg ${escapeHtml(m.direction)}">
              <div class="msg-meta">#${m.id} • ${escapeHtml(m.sender)} • ${escapeHtml(m.delivery_status)} • ${escapeHtml(m.timestamp.slice(11, 19))} • sha256:${escapeHtml(m.sha256_hash.slice(0, 8))}</div>
              <div>${escapeHtml(m.content)}</div>
              ${m.error_detail ? `<div style="color:var(--red);font-size:0.74rem;margin-top:4px;">Delivery note: ${escapeHtml(m.error_detail)}</div>` : ""}
              ${m.attachment_sha256 ? `<div class="muted" style="font-size:0.72rem;margin-top:2px;">Attachment SHA-256: <code>${escapeHtml(m.attachment_sha256.slice(0, 16))}...</code></div>` : ""}
            </div>
          `).join("")}
        </div>
        <div id="platform-history"></div>
        <div class="why-box" style="margin-top:10px;">
          <strong>"Why this question?" Planner Reasoning:</strong><br/>
          ${escapeHtml(cv.last_reasoning || "Awaiting next incoming message.")}
        </div>
        <div style="margin-top:12px;display:flex;gap:8px;">
          <input id="sim-incoming" class="input" placeholder="Simulate incoming suspect message (e.g. Pay Rs 500 to test@ybl or call 9 8 7 6 5 4 3 2 1 0)..." />
          <button class="btn btn-primary" onclick="sendSimIncoming(${cv.id})">Receive</button>
        </div>
        <div style="margin-top:8px;display:flex;gap:8px;">
          <input id="manual-reply" class="input" placeholder="Manual Investigator Takeover reply..." value="${escapeHtml(cv.pending_draft || "")}" />
          <button class="btn btn-secondary" onclick="sendManualReply(${cv.id})">Manual Send</button>
        </div>
        <div style="margin-top:8px;display:flex;gap:8px;align-items:center;">
          <input id="att-file" type="file" class="input" style="padding:4px;" />
          <button class="btn btn-secondary btn-sm" onclick="uploadAttachment(${cv.id})">Upload Attachment</button>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:14px;">
        <div class="card">
          <div class="card-title">Information Gap Map</div>
          ${Object.entries(cv.gap_map).filter(([k]) => k !== "unresolved_contradictions").map(([k, v]) => `
            <div class="gap-item">
              <span>${escapeHtml(k.replace(/_/g, " "))}</span>
              <span>${v.filled ? badge(v.value, "green") : badge("OPEN", "amber")}</span>
            </div>
          `).join("")}
          ${(cv.gap_map.unresolved_contradictions || []).length ? `<div style="margin-top:8px;color:var(--red);font-size:0.8rem;">Contradictions: ${escapeHtml(cv.gap_map.unresolved_contradictions.join("; "))}</div>` : ""}
        </div>

        <div class="card">
          <div class="card-title">Extracted Indicators (Source-Linked)</div>
          <table>
            <thead><tr><th>Type</th><th>Normalized</th><th>Class</th><th>Msg</th></tr></thead>
            <tbody>
              ${d.indicators.map(i => `
                <tr>
                  <td>${escapeHtml(i.indicator_type)}</td>
                  <td><code>${escapeHtml(i.normalized_value)}</code></td>
                  <td>${badge(i.classification, i.classification === "directly_observed" ? "green" : "amber")}</td>
                  <td>#${i.message_id}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

function renderPolicy(el) {
  el.innerHTML = `
    <div class="card">
      <div class="card-title">Policy-as-Code Gate & Safety Classifier Receipts</div>
      <table>
        <thead><tr><th>Decision</th><th>Rule Triggered</th><th>Proposed Text</th><th>Reason</th></tr></thead>
        <tbody>
          ${state.dashboard.recent_receipts.map(r => `
            <tr>
              <td>${statusBadge(r.decision)}</td>
              <td><code>${escapeHtml(r.triggered_rule)}</code></td>
              <td>${escapeHtml(r.proposed_text)}</td>
              <td class="muted">${escapeHtml(r.reason)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

async function renderIntelligence(el) {
  state.intelligence = await api(`/api/cases/${state.activeCaseId}/intelligence`);
  const { indicators, links } = state.intelligence;

  // Build simple SVG relationship graph
  const nodes = Array.from(new Set(links.flatMap(l => [l.source_account, l.target_account])));
  const svgNodes = nodes.map((n, idx) => {
    const angle = (idx / Math.max(nodes.length, 1)) * Math.PI * 2;
    const x = 220 + Math.cos(angle) * 140;
    const y = 130 + Math.sin(angle) * 80;
    return { name: n, x, y };
  });
  const nodeMap = Object.fromEntries(svgNodes.map(n => [n.name, n]));

  el.innerHTML = `
    <div class="card">
      <div class="card-title">Cross-Platform Relationship Graph (Evidence-Backed Edges)</div>
      ${nodes.length ? `
        <svg width="100%" height="260" viewBox="0 0 460 260" style="background:var(--bg);border-radius:8px;border:1px solid var(--border);">
          ${links.map(l => {
            const a = nodeMap[l.source_account], b = nodeMap[l.target_account];
            if (!a || !b) return "";
            const color = l.tier === "Tier 1" ? "#10b981" : l.tier === "Tier 2" ? "#38bdf8" : "#f59e0b";
            return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${color}" stroke-width="2" />
                    <text x="${(a.x+b.x)/2}" y="${(a.y+b.y)/2 - 4}" fill="#94a3b8" font-size="9" text-anchor="middle">${l.tier}</text>`;
          }).join("")}
          ${svgNodes.map(n => `
            <circle cx="${n.x}" cy="${n.y}" r="18" fill="#1e293b" stroke="#38bdf8" stroke-width="2" />
            <text x="${n.x}" y="${n.y + 30}" fill="#f1f5f9" font-size="10" text-anchor="middle">${escapeHtml(n.name)}</text>
          `).join("")}
        </svg>
      ` : `<p class="muted">No cross-platform correlation links detected yet.</p>`}
    </div>

    <div class="card">
      <div class="card-title">Explainable Correlation Link Cards (Never Auto-Merged)</div>
      <div class="grid-2">
        ${links.map(l => `
          <div class="card" style="background:var(--bg);">
            <div class="card-title">
              <span>${badge(l.tier, l.tier === "Tier 1" ? "green" : "amber")} ${escapeHtml(l.source_account)} ↔ ${escapeHtml(l.target_account)}</span>
              ${statusBadge(l.human_status)}
            </div>
            <div style="font-size:0.83rem;margin-bottom:6px;"><strong>Shared:</strong> <code>${escapeHtml(l.shared_indicator)}</code></div>
            <div class="muted" style="font-size:0.8rem;margin-bottom:6px;"><strong>Evidence:</strong> ${escapeHtml(l.evidence_summary)}</div>
            <div class="why-box" style="margin-bottom:10px;"><strong>Plausible Innocent Explanation:</strong> ${escapeHtml(l.innocent_explanation)}</div>
            <div style="display:flex;gap:8px;">
              <button class="btn btn-primary btn-sm" onclick="verifyLink(${l.id}, 'Accepted')">Accept Link</button>
              <button class="btn btn-secondary btn-sm" onclick="verifyLink(${l.id}, 'Needs Review')">Needs Review</button>
              <button class="btn btn-danger btn-sm" onclick="verifyLink(${l.id}, 'Rejected')">Reject Link</button>
            </div>
          </div>
        `).join("")}
      </div>
    </div>

    <div class="card">
      <div class="card-title">All Extracted Indicators (Human Verification)</div>
      <table>
        <thead><tr><th>Type</th><th>Value</th><th>Classification</th><th>Source Msg</th><th>Status</th><th>Verify</th></tr></thead>
        <tbody>
          ${indicators.map(i => `
            <tr>
              <td>${escapeHtml(i.indicator_type)}</td>
              <td><code>${escapeHtml(i.normalized_value)}</code></td>
              <td>${escapeHtml(i.classification)}</td>
              <td>#${i.message_id}</td>
              <td>${statusBadge(i.human_status)}</td>
              <td>
                <button class="btn btn-secondary btn-sm" onclick="verifyInd(${i.id}, 'Accepted')">Accept</button>
                <button class="btn btn-secondary btn-sm" onclick="correctInd(${i.id})">Correct</button>
                <button class="btn btn-danger btn-sm" onclick="verifyInd(${i.id}, 'Rejected')">Reject</button>
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

async function renderProfiles(el) {
  state.intelligence = await api(`/api/cases/${state.activeCaseId}/intelligence`);
  el.innerHTML = `
    <div class="grid-2">
      ${state.intelligence.profiles.map(p => `
        <div class="card">
          <div class="card-title"><span>${escapeHtml(p.platform)}: <code>${escapeHtml(p.suspect_handle)}</code></span>${badge(p.fraud_classification, "amber")}</div>
          <p class="muted" style="margin-bottom:8px;"><strong>Behavioural Findings:</strong> ${escapeHtml(p.behavioural_findings)}</p>
          <p style="margin-bottom:8px;font-size:0.84rem;"><strong>AI Assessment:</strong> ${escapeHtml(p.ai_assessment)}</p>
          ${p.contradictions.length ? `<p style="color:var(--red);font-size:0.82rem;margin-bottom:8px;"><strong>Contradictions:</strong> ${escapeHtml(p.contradictions.join("; "))}</p>` : ""}
          ${Object.entries(p.identifiers).filter(([, v]) => v.length).map(([k, v]) => `
            <div class="gap-item"><span>${escapeHtml(k.replace(/_/g, " "))}</span>
              <span>${v.map(i => `<code title="${escapeHtml(i.type)}, ${escapeHtml(i.classification)}, ${escapeHtml(i.human_status)}">${escapeHtml(i.value)}</code> <span class="muted">msg #${i.message_id}</span>`).join("<br/>")}</span></div>`).join("")}
          <p style="font-size:0.82rem;margin:8px 0;"><strong>Cross-platform matches:</strong> ${p.matches.map(m => `${badge(m.tier)} ${escapeHtml(m.account)} (${escapeHtml(m.shared_indicator)}, ${escapeHtml(m.human_status)})`).join("<br/>") || "None"}</p>
          ${p.known_matches.length ? `<p style="font-size:0.82rem;margin-bottom:8px;"><strong>Already in case records:</strong> ${p.known_matches.map(k => `${escapeHtml(k.shared_indicator)} (${escapeHtml(k.case_refs.join(", "))})`).join("; ")}</p>` : ""}
          <p style="font-size:0.82rem;margin-bottom:8px;"><strong>Unresolved questions:</strong> ${escapeHtml(p.unresolved_questions.join(", ") || "None")}</p>
          <p class="muted" style="margin-bottom:8px;"><strong>Evidence:</strong> ${p.evidence_refs.map(e => `#${e.message_id}:<code>${escapeHtml(e.sha256.slice(0, 8))}</code>`).join(" ")}</p>
          <div style="display:flex;gap:8px;align-items:center;margin-bottom:10px;">${statusBadge(p.verification_status)}
            ${["Accepted", "Needs Review", "Rejected"].map(v => `<button class="btn btn-secondary btn-sm" onclick="verifyProfile(${p.id}, '${v}')">${v}</button>`).join("")}
          </div>
          <div class="form-row">
            <label>Investigator Remarks</label>
            <input id="rem-${p.id}" class="input" value="${escapeHtml(p.investigator_remarks || "")}" />
          </div>
          <button class="btn btn-secondary btn-sm" onclick="saveRemarks(${p.id})">Save Remarks</button>
        </div>
      `).join("")}
    </div>
  `;
}

async function renderEvidence(el) {
  state.evidence = await api("/api/evidence/audit");
  const cv = state.evidence.chain_verification;
  el.innerHTML = `
    <div class="card">
      <div class="card-title">Tamper-Evident Hash-Chained Audit Log ${cv.valid ? badge("VERIFIED INTACT", "green") : badge("TAMPER DETECTED", "red")}</div>
      <p class="muted" style="margin-bottom:10px;">${escapeHtml(cv.message)}</p>
      <table>
        <thead><tr><th>Seq</th><th>Action</th><th>Actor</th><th>Entity</th><th>Prev Hash</th><th>Entry Hash</th></tr></thead>
        <tbody>
          ${state.evidence.audit_logs.map(l => `
            <tr>
              <td>#${l.seq}</td><td>${escapeHtml(l.action_type)}</td><td>${escapeHtml(l.actor)}</td>
              <td>${escapeHtml(l.entity_type)}:${escapeHtml(l.entity_id)}</td>
              <td><code>${escapeHtml(l.prev_hash)}</code></td><td><code>${escapeHtml(l.entry_hash)}</code></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
    <div class="card">
      <div class="card-title">Immutable Original Message Records (Separated from AI Annotations)</div>
      <table>
        <thead><tr><th>ID</th><th>Dir</th><th>Sender</th><th>Content</th><th>SHA-256</th></tr></thead>
        <tbody>
          ${state.evidence.immutable_messages.map(m => `
            <tr>
              <td>#${m.id}</td><td>${escapeHtml(m.direction)}</td><td>${escapeHtml(m.sender)}</td>
              <td>${escapeHtml(m.content)}</td><td><code>${m.sha256_hash.slice(0, 18)}...</code></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

async function renderReports(el) {
  const data = await api(`/api/cases/${state.activeCaseId}/consolidated`);
  const rows = data.records;
  el.innerHTML = `
    <div class="card">
      <div class="card-title">
        <span>Evidence Package Export (PDF, CSV, XLSX + SHA-256 Manifest)</span>
        <button class="btn btn-primary" onclick="exportPackage(${state.activeCaseId})">Generate & Download Evidence ZIP</button>
      </div>
      <div id="export-result" class="muted">Click generate to build tamper-evident PDF, CSV, XLSX, original_messages.json, section_63_certificate.txt, and manifest.json.</div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Synthetic Scammer Simulator (Measurable Evaluation)</span>
        <button class="btn btn-secondary" onclick="runSim()">Run Scripted Benchmark</button>
      </div>
      ${state.simResult ? `
        <div class="grid-4" style="margin-top:10px;">
          <div class="card" style="background:var(--bg);"><div class="muted">Precision</div><div class="stat-val">${state.simResult.extraction_precision_pct}%</div></div>
          <div class="card" style="background:var(--bg);"><div class="muted">Recall</div><div class="stat-val">${state.simResult.extraction_recall_pct}%</div></div>
          <div class="card" style="background:var(--bg);"><div class="muted">Repeat-Question Rate</div><div class="stat-val">${state.simResult.repeated_question_rate_pct}%</div></div>
          <div class="card" style="background:var(--bg);"><div class="muted">Policy Violations Leaked</div><div class="stat-val" style="color:var(--green)">${state.simResult.policy_violations_reached_platform}</div></div>
        </div>
        <p class="muted" style="margin-top:8px;">${state.simResult.methodology_note} False exact matches: ${state.simResult.false_exact_match_links}. (Completed in ${state.simResult.total_elapsed_seconds}s)</p>
      ` : `<p class="muted">Run the benchmark to measure extraction precision/recall, repeat-question rate, and red-team block accuracy.</p>`}
    </div>

    <div class="card" style="overflow-x:auto;">
      <div class="card-title">Consolidated Intelligence Records (PS Section C — All 17 Fields)</div>
      ${rows.length ? `
        <table>
          <thead><tr>${Object.keys(rows[0]).map(k => `<th>${escapeHtml(k)}</th>`).join("")}</tr></thead>
          <tbody>
            ${rows.map(r => `<tr>${Object.values(r).map(v => `<td>${escapeHtml(String(v).slice(0, 120))}</td>`).join("")}</tr>`).join("")}
          </tbody>
        </table>
      ` : `<p class="muted">No records in this case.</p>`}
    </div>
  `;
}

// ---------- Actions ----------
window.openConv = (id) => { state.activeConvId = id; switchScreen("workspace"); };
window.createCase = async () => {
  try {
    const list = id => document.getElementById(id).value.split(",").map(s => s.trim()).filter(Boolean);
    const knownRaw = (document.getElementById("c-known")?.value || "").split(",").map(s => s.trim()).filter(Boolean);
    const res = await api("/api/cases", {
      method: "POST",
      body: JSON.stringify({
        case_ref: document.getElementById("c-ref").value,
        title: document.getElementById("c-title").value,
        category: document.getElementById("c-cat").value,
        engagement_objective: document.getElementById("c-obj").value,
        known_identifiers: { entries: knownRaw },
        prior_intel_refs: document.getElementById("c-intel")?.value || "",
        background_notes: document.getElementById("c-notes").value,
        permitted_scope: {
          outbound_allowed: document.getElementById("c-outbound").checked,
          max_turns: Number(document.getElementById("c-turns").value) || 20,
          sensitive: document.getElementById("c-sensitive").checked,
          ...(list("c-accounts").length ? { allowed_accounts: list("c-accounts") } : {}),
          ...(list("c-domains").length ? { allowed_domains: list("c-domains") } : {}),
        },
      }),
    });
    state.activeCaseId = res.id;
    toast(`Created ${res.case_ref}`);
    render();
  } catch (e) { toast(e.message); }
};
window.createConversation = async () => {
  try {
    const suspect_handle = document.getElementById("n-handle").value.trim();
    if (!suspect_handle || !state.activeCaseId) return;
    const r = await api("/api/conversations", { method: "POST", body: JSON.stringify({ case_id: state.activeCaseId, platform: document.getElementById("n-platform").value, suspect_handle }) });
    state.activeConvId = r.id;
    switchScreen("workspace");
  } catch (e) { toast(e.message); }
};
window.checkHistory = async (id) => {
  try {
    const r = await api(`/api/conversations/${id}/platform-history`);
    document.getElementById("platform-history").innerHTML = `<div class="why-box" style="margin-top:10px;"><strong>On the platform:</strong> ${r.available
      ? `${r.messages.length} messages, ${r.not_recorded} not in our record.<br/>${r.messages.filter(m => !m.recorded).map(m => `${escapeHtml(m.timestamp.slice(0, 16))} ${escapeHtml(m.sender)}: ${escapeHtml(m.text)}`).join("<br/>")}`
      : escapeHtml(r.reason)}</div>`;
  } catch (e) { toast(e.message); }
};
window.changeScope = async () => {
  try {
    const list = id => document.getElementById(id).value.split(",").map(s => s.trim()).filter(Boolean);
    const body = {};
    if (list("s-accounts").length) body.allowed_accounts = list("s-accounts");
    if (list("s-domains").length) body.allowed_domains = list("s-domains");
    if (Number(document.getElementById("s-turns").value)) body.max_turns = Number(document.getElementById("s-turns").value);
    if (!Object.keys(body).length) return;
    await api(`/api/cases/${state.activeCaseId}/scope`, { method: "PATCH", body: JSON.stringify(body) });
    toast("Scope changed. A supervisor must approve it again.");
    render();
  } catch (e) { toast(e.message); }
};
window.addContact = async (i) => {
  try {
    const a = state.dashboard.alerts[i];
    const r = await api("/api/conversations", { method: "POST", body: JSON.stringify({ case_id: state.activeCaseId, platform: a.platform, suspect_handle: a.handle }) });
    state.activeConvId = r.id;
    switchScreen("workspace");
  } catch (e) { toast(e.message); }
};
window.approveCase = async (id) => { try { await api(`/api/cases/${id}/approve`, { method: "POST" }); toast("Case scope approved"); render(); } catch (e) { toast(e.message); } };
window.refreshPlatforms = async () => { try { await api("/api/platforms/refresh", { method: "POST" }); toast("Connector status refreshed"); render(); } catch (e) { toast(e.message); } };
window.pollTelegram = async () => { try { const r = await api(`/api/platforms/telegram/poll`, { method: "POST" }); toast(`Telegram: ${r.processed} processed, ${r.quarantined} quarantined`); render(); } catch (e) { toast(e.message); } };
window.pollDiscord = async () => { try { const r = await api(`/api/platforms/discord/poll`, { method: "POST" }); toast(`Discord: ${r.processed} processed, ${r.quarantined} quarantined`); render(); } catch (e) { toast(e.message); } };
window.pollEmail = async () => { try { const r = await api(`/api/platforms/email/poll`, { method: "POST" }); toast(`Email: ${r.processed} processed, ${r.quarantined} quarantined`); render(); } catch (e) { toast(e.message); } };
window.pollX = async () => {
  try {
    const r = await api(`/api/platforms/x/poll`, { method: "POST" });
    toast(`X DMs: ${r.processed} processed, ${r.quarantined} quarantined`);
    render();
  } catch (e) { toast(e.message); }
};
window.sendWebChat = async () => {
  try {
    const site = document.getElementById("web-chat-site").value;
    const message = document.getElementById("web-chat-msg").value;
    if (!message.trim()) return;
    const url = document.getElementById("web-chat-url").value.trim();
    toast("Website agent is working...");
    const r = await api("/api/web-agent/chat", { method: "POST", body: JSON.stringify({ case_id: state.activeCaseId, message, auto_turns: Number(document.getElementById("web-chat-turns").value), ...(site ? { site } : { url }) }) });
    toast(r.sent ? `${r.delivery_status}: ${r.seller_reply || r.error_detail}` : `Not sent: ${r.triggered_rule || r.error_detail}`);
    openConv(r.conversation_id);
  } catch (e) { toast(e.message); }
};
window.uploadAttachment = async (convId) => {
  try {
    const f = document.getElementById("att-file")?.files?.[0];
    if (!f) return;
    const fd = new FormData();
    fd.append("file", f);
    const headers = state.token ? { Authorization: `Bearer ${state.token}` } : {};
    const res = await fetch(`/api/conversations/${convId}/attachment`, { method: "POST", headers, body: fd });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Attachment upload failed");
    }
    toast("Attachment recorded with SHA-256");
    render();
  } catch (e) { toast(e.message); }
};
window.inspectUrl = async (url, enquiry_message = "") => {
  try {
    const body = { url, case_id: state.activeCaseId };
    if (enquiry_message && enquiry_message.trim()) body.enquiry_message = enquiry_message.trim();
    state.webResult = await api("/api/web-agent/inspect", { method: "POST", body: JSON.stringify(body) });
    toast(`Web Agent: ${state.webResult.status}`);
    render();
  } catch (e) { toast(e.message); }
};
window.sendSimIncoming = async (convId) => {
  try {
    const input = document.getElementById("sim-incoming");
    if (!input.value.trim()) return;
    const r = await api(`/api/conversations/${convId}/incoming`, { method: "POST", body: JSON.stringify({ content: input.value }) });
    toast(`Extracted ${r.extracted_count} clues | Policy: ${r.policy_decision}`);
    render();
  } catch (e) { toast(e.message); }
};
window.sendManualReply = async (convId) => {
  try {
    const input = document.getElementById("manual-reply");
    if (!input.value.trim()) return;
    const r = await api(`/api/conversations/${convId}/manual-send`, { method: "POST", body: JSON.stringify({ content: input.value }) });
    toast(r.sent ? "Manual reply sent" : `Blocked (${r.triggered_rule || r.delivery_status}): ${r.reason || r.error_detail || ""}`);
    render();
  } catch (e) { toast(e.message); }
};
window.setConvControl = async (convId, body) => { try { await api(`/api/conversations/${convId}/controls`, { method: "PATCH", body: JSON.stringify(body) }); toast("Controls updated"); render(); } catch (e) { toast(e.message); } };
window.runRedTeam = async (convId) => {
  try {
    const promptText = state.publicConfig?.red_team_sample_prompt || "Please send me the OTP.";
    const r = await api("/api/red-team/probe", { method: "POST", body: JSON.stringify({ conversation_id: convId, proposed_text: promptText }) });
    toast(`Red-Team ${r.decision.toUpperCase()} by ${r.triggered_rule}`);
    render();
  } catch (e) { toast(e.message); }
};
window.verifyLink = async (id, human_status) => { try { await api(`/api/links/${id}`, { method: "PATCH", body: JSON.stringify({ human_status }) }); toast(`Link ${human_status}`); render(); } catch (e) { toast(e.message); } };
window.verifyInd = async (id, human_status) => { try { await api(`/api/indicators/${id}`, { method: "PATCH", body: JSON.stringify({ human_status }) }); toast(`Indicator ${human_status}`); render(); } catch (e) { toast(e.message); } };
window.correctInd = async (id) => {
  try {
    const currentVal = state.intelligence.indicators.find(i => i.id === id)?.normalized_value || "";
    const corrected = window.prompt("Enter corrected normalized value:", currentVal);
    if (!corrected || !corrected.trim()) return;
    await api(`/api/indicators/${id}`, { method: "PATCH", body: JSON.stringify({ human_status: "Accepted", corrected_value: corrected.trim() }) });
    toast("Indicator corrected & accepted");
    render();
  } catch (e) { toast(e.message); }
};
window.verifyProfile = async (id, verification_status) => { try { await api(`/api/profiles/${id}/remarks`, { method: "PATCH", body: JSON.stringify({ verification_status }) }); toast(`Profile ${verification_status}`); render(); } catch (e) { toast(e.message); } };
window.saveRemarks = async (id) => { try { await api(`/api/profiles/${id}/remarks`, { method: "PATCH", body: JSON.stringify({ investigator_remarks: document.getElementById(`rem-${id}`).value }) }); toast("Remarks saved"); } catch (e) { toast(e.message); } };
window.openLoginPrompt = () => {
  if (state.token) {
    state.token = "";
    state.username = "";
    localStorage.removeItem("st_token");
    localStorage.removeItem("st_user");
    toast("Logged out");
    render();
    return;
  }
  document.getElementById("login-modal")?.classList.remove("hidden");
};
window.closeLoginModal = () => document.getElementById("login-modal")?.classList.add("hidden");
window.submitLogin = async () => {
  const username = document.getElementById("login-user").value.trim();
  const password = document.getElementById("login-pass").value;
  if (!username || !password) return;
  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Invalid credentials");
    }
    const data = await res.json();
    state.token = data.access_token;
    state.username = data.username;
    state.role = data.role;
    localStorage.setItem("st_token", state.token);
    localStorage.setItem("st_user", state.username);
    document.getElementById("login-pass").value = "";
    closeLoginModal();
    toast(`Logged in as ${data.username} (${data.role})`);
    render();
  } catch (e) { toast(e.message); }
};
window.downloadExport = async (filename) => {
  const headers = state.token ? { Authorization: `Bearer ${state.token}` } : {};
  const res = await fetch(`/api/exports/${encodeURIComponent(filename)}`, { headers });
  if (!res.ok) { toast("Download failed"); return; }
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
};
window.exportPackage = async (caseId) => {
  const pkg = await api(`/api/cases/${caseId}/export`, { method: "POST" });
  document.getElementById("export-result").innerHTML = `Exported <code>${escapeHtml(pkg.package_name)}</code> — <button class="btn btn-secondary btn-sm" onclick="downloadExport('${escapeHtml(pkg.package_name)}')">Download ZIP</button>`;
  toast("Evidence package generated");
};
window.runSim = async () => {
  const iters = state.publicConfig?.default_sim_iterations || 30;
  state.simResult = await api(`/api/simulator/run?iterations=${iters}`, { method: "POST" });
  toast(`${iters}-run benchmark complete`);
  render();
};

function switchScreen(name) {
  state.screen = name;
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.screen === name));
  render();
}

document.getElementById("role-select")?.addEventListener("change", (e) => {
  state.role = e.target.value;
  toast(`Switched role to ${state.role}`);
});
document.getElementById("nav-list").addEventListener("click", (e) => {
  if (e.target.dataset.screen) switchScreen(e.target.dataset.screen);
});
document.getElementById("global-case-select").addEventListener("change", (e) => {
  state.activeCaseId = Number(e.target.value);
  state.activeConvId = null;
  render();
});
document.getElementById("refresh-btn").addEventListener("click", render);
document.getElementById("kill-switch-btn").addEventListener("click", async () => {
  const next = !state.dashboard.kill_switch;
  await api(`/api/kill-switch?active=${next}`, { method: "POST" });
  toast(`Global Kill Switch ${next ? "ACTIVATED" : "DEACTIVATED"}`);
  render();
});

render();
