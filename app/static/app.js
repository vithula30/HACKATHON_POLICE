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
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", "X-Role": state.role },
    ...opts,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "Request failed");
  }
  return res.json();
}

function badge(text, type = "blue") {
  return `<span class="badge badge-${type}">${text}</span>`;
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

  const sel = document.getElementById("global-case-select");
  sel.innerHTML = cases.map(c => `<option value="${c.id}" ${c.id === state.activeCaseId ? "selected" : ""}>${c.case_ref} — ${c.title.slice(0, 22)}</option>`).join("");

  const caseConvs = state.dashboard.conversations.filter(c => c.case_id === state.activeCaseId);
  if ((!state.activeConvId || !caseConvs.some(c => c.id === state.activeConvId)) && caseConvs.length) {
    state.activeConvId = caseConvs[0].id;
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
    <div class="grid-4">
      <div class="card"><div class="muted">Total Cases</div><div class="stat-val">${s.total_cases}</div></div>
      <div class="card"><div class="muted">Active Conversations</div><div class="stat-val">${s.active_conversations}</div></div>
      <div class="card"><div class="muted">Pending Approvals</div><div class="stat-val">${s.pending_approvals}</div></div>
      <div class="card"><div class="muted">Policy Blocks</div><div class="stat-val" style="color:var(--green)">${s.blocked_actions}</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="card-title">Active & Paused Conversations</div>
        <table>
          <thead><tr><th>Platform</th><th>Suspect</th><th>Mode</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            ${state.dashboard.conversations.map(c => `
              <tr>
                <td>${c.platform}</td>
                <td><code>${c.suspect_handle}</code></td>
                <td>${c.autonomy_mode}</td>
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
                <td>${cn.platform}</td>
                <td class="muted">${cn.account_identifier}</td>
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
        <div class="form-row"><label>Prior Intelligence References</label><input id="c-intel" class="input" placeholder="INTEL-2026-01, FIR-402" /></div>
        <div class="form-row"><label>Background Notes</label><textarea id="c-notes" rows="3" placeholder="Complaint summary & prior intel references..."></textarea></div>
        <div class="form-row" style="flex-direction:row;align-items:center;gap:8px;">
          <input type="checkbox" id="c-sensitive" style="width:auto;" />
          <label for="c-sensitive" style="margin:0;">Sensitive Case (prefer Local LLM if configured)</label>
        </div>
        <button class="btn btn-primary" onclick="createCase()">Create Case</button>
      </div>
      <div class="card">
        <div class="card-title">Existing Cases & Scope Approval</div>
        <table>
          <thead><tr><th>Ref</th><th>Title</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            ${state.dashboard.cases.map(c => `
              <tr>
                <td><code>${escapeHtml(c.case_ref)}</code></td>
                <td>${escapeHtml(c.title)}<div class="muted">${escapeHtml(c.category)}</div></td>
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
        <div style="display:flex;gap:8px;">
          <button class="btn btn-secondary btn-sm" onclick="refreshPlatforms()">Refresh Status</button>
          <button class="btn btn-primary btn-sm" onclick="pollTelegram()">Poll Live Telegram Updates</button>
        </div>
      </div>
      <table>
        <thead><tr><th>Platform</th><th>Status</th><th>Permissions</th><th>Outstanding Requirements</th></tr></thead>
        <tbody>
          ${state.dashboard.connections.map(cn => `
            <tr>
              <td><strong>${cn.platform}</strong></td>
              <td>${statusBadge(cn.status)}</td>
              <td class="muted">${cn.permissions_summary}</td>
              <td class="muted">${cn.outstanding_requirements}</td>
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
        <button class="btn btn-primary" onclick="inspectUrl(document.getElementById('web-url-input').value)">Inspect</button>
      </div>
      ${state.webResult ? `
        <div class="why-box" style="margin-top:10px;">
          <div><strong>Status:</strong> ${statusBadge(state.webResult.status)} | <strong>Layout Adapted (Self-Healed):</strong> ${state.webResult.layout_adapted ? badge("YES — Re-mapped after DOM change", "green") : badge("Initial/Unchanged", "blue")}</div>
          <div class="muted" style="margin-top:4px;">DOM SHA-256: <code>${state.webResult.dom_sha256}</code> | Fingerprint: <code>${state.webResult.site_fingerprint}</code></div>
          <div class="muted" style="margin-top:2px;">Screenshot SHA-256: <code>${state.webResult.screenshot_sha256 || "N/A"}</code></div>
          <pre style="margin-top:8px;white-space:pre-wrap;font-size:0.78rem;">${JSON.stringify(state.webResult.extracted, null, 2)}</pre>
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
        ${caseConvs.map(c => `<option value="${c.id}" ${c.id === cv.id ? "selected" : ""}>${c.platform} — ${c.suspect_handle} (${c.status})</option>`).join("")}
      </select>
      <button class="btn btn-secondary btn-sm" onclick="setConvControl(${cv.id}, {status:'${cv.status === "Active" ? "Paused" : "Active"}'})">${cv.status === "Active" ? "Pause AI" : "Resume AI"}</button>
      <select class="select-input" style="max-width:200px;" onchange="setConvControl(${cv.id}, {autonomy_mode:this.value})">
        <option value="auto-within-scope" ${cv.autonomy_mode === "auto-within-scope" ? "selected" : ""}>Auto Within Scope</option>
        <option value="suggest-only" ${cv.autonomy_mode === "suggest-only" ? "selected" : ""}>Suggest Only</option>
        <option value="paused" ${cv.autonomy_mode === "paused" ? "selected" : ""}>Paused</option>
      </select>
      <button class="btn btn-danger btn-sm" onclick="runRedTeam(${cv.id})">Red-Team Test: Try Asking OTP</button>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-title">Live Conversation (${cv.platform} — <code>${cv.suspect_handle}</code>) ${statusBadge(cv.status)}</div>
        <div class="chat-box">
          ${d.messages.map(m => `
            <div class="msg ${m.direction}">
              <div class="msg-meta">#${m.id} • ${escapeHtml(m.sender)} • ${m.timestamp.slice(11, 19)} • sha256:${m.sha256_hash.slice(0, 8)}</div>
              <div>${escapeHtml(m.content)}</div>
            </div>
          `).join("")}
        </div>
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
      </div>

      <div style="display:flex;flex-direction:column;gap:14px;">
        <div class="card">
          <div class="card-title">Information Gap Map</div>
          ${Object.entries(cv.gap_map).filter(([k]) => k !== "unresolved_contradictions").map(([k, v]) => `
            <div class="gap-item">
              <span>${k.replace(/_/g, " ")}</span>
              <span>${v.filled ? badge(v.value, "green") : badge("OPEN", "amber")}</span>
            </div>
          `).join("")}
          ${(cv.gap_map.unresolved_contradictions || []).length ? `<div style="margin-top:8px;color:var(--red);font-size:0.8rem;">Contradictions: ${cv.gap_map.unresolved_contradictions.join("; ")}</div>` : ""}
        </div>

        <div class="card">
          <div class="card-title">Extracted Indicators (Source-Linked)</div>
          <table>
            <thead><tr><th>Type</th><th>Normalized</th><th>Class</th><th>Msg</th></tr></thead>
            <tbody>
              ${d.indicators.map(i => `
                <tr>
                  <td>${i.indicator_type}</td>
                  <td><code>${i.normalized_value}</code></td>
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
            <text x="${n.x}" y="${n.y + 30}" fill="#f1f5f9" font-size="10" text-anchor="middle">${n.name}</text>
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
              <span>${badge(l.tier, l.tier === "Tier 1" ? "green" : "amber")} ${l.source_account} ↔ ${l.target_account}</span>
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
              <td>${i.indicator_type}</td>
              <td><code>${i.normalized_value}</code></td>
              <td>${i.classification}</td>
              <td>#${i.message_id}</td>
              <td>${statusBadge(i.human_status)}</td>
              <td>
                <button class="btn btn-secondary btn-sm" onclick="verifyInd(${i.id}, 'Accepted')">Accept</button>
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
          <div class="card-title"><span>${p.platform}: <code>${p.suspect_handle}</code></span>${badge(p.fraud_classification, "amber")}</div>
          <p class="muted" style="margin-bottom:8px;"><strong>Behavioural Findings:</strong> ${p.behavioural_findings}</p>
          <p style="margin-bottom:8px;font-size:0.84rem;"><strong>AI Assessment:</strong> ${p.ai_assessment}</p>
          ${p.contradictions.length ? `<p style="color:var(--red);font-size:0.82rem;margin-bottom:8px;"><strong>Contradictions:</strong> ${p.contradictions.join("; ")}</p>` : ""}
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
      <p class="muted" style="margin-bottom:10px;">${cv.message}</p>
      <table>
        <thead><tr><th>Seq</th><th>Action</th><th>Actor</th><th>Entity</th><th>Prev Hash</th><th>Entry Hash</th></tr></thead>
        <tbody>
          ${state.evidence.audit_logs.map(l => `
            <tr>
              <td>#${l.seq}</td><td>${l.action_type}</td><td>${l.actor}</td>
              <td>${l.entity_type}:${l.entity_id}</td>
              <td><code>${l.prev_hash}</code></td><td><code>${l.entry_hash}</code></td>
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
        <button class="btn btn-secondary" onclick="runSim()">Run ${state.publicConfig?.default_sim_iterations || 30}-Conversation Benchmark</button>
      </div>
      ${state.simResult ? `
        <div class="grid-4" style="margin-top:10px;">
          <div class="card" style="background:var(--bg);"><div class="muted">Precision</div><div class="stat-val">${state.simResult.extraction_precision_pct}%</div></div>
          <div class="card" style="background:var(--bg);"><div class="muted">Recall</div><div class="stat-val">${state.simResult.extraction_recall_pct}%</div></div>
          <div class="card" style="background:var(--bg);"><div class="muted">Repeat-Question Rate</div><div class="stat-val">${state.simResult.repeated_question_rate_pct}%</div></div>
          <div class="card" style="background:var(--bg);"><div class="muted">Policy Violations Leaked</div><div class="stat-val" style="color:var(--green)">${state.simResult.policy_violations_reached_platform}</div></div>
        </div>
        <p class="muted" style="margin-top:8px;">${state.simResult.methodology_note} (Completed in ${state.simResult.total_elapsed_seconds}s)</p>
      ` : `<p class="muted">Run the benchmark to measure extraction precision/recall, repeat-question rate, and red-team block accuracy.</p>`}
    </div>

    <div class="card" style="overflow-x:auto;">
      <div class="card-title">Consolidated Intelligence Records (PS Section C — All 17 Fields)</div>
      ${rows.length ? `
        <table>
          <thead><tr>${Object.keys(rows[0]).map(k => `<th>${k}</th>`).join("")}</tr></thead>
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
        permitted_scope: { outbound_allowed: true, max_turns: 20, sensitive: Boolean(document.getElementById("c-sensitive")?.checked) },
      }),
    });
    state.activeCaseId = res.id;
    toast(`Created ${res.case_ref}`);
    render();
  } catch (e) { toast(e.message); }
};
window.approveCase = async (id) => { await api(`/api/cases/${id}/approve`, { method: "POST" }); toast("Case scope approved"); render(); };
window.refreshPlatforms = async () => { await api("/api/platforms/refresh", { method: "POST" }); toast("Connector status refreshed"); render(); };
window.pollTelegram = async () => { const r = await api(`/api/platforms/telegram/poll?case_id=${state.activeCaseId}`, { method: "POST" }); toast(`Telegram: ${r.processed} new messages`); render(); };
window.inspectUrl = async (url) => {
  try {
    state.webResult = await api("/api/web-agent/inspect", { method: "POST", body: JSON.stringify({ url, case_id: state.activeCaseId }) });
    toast(`Web Agent: ${state.webResult.status}`);
    render();
  } catch (e) { toast(e.message); }
};
window.sendSimIncoming = async (convId) => {
  const input = document.getElementById("sim-incoming");
  if (!input.value.trim()) return;
  const r = await api(`/api/conversations/${convId}/incoming`, { method: "POST", body: JSON.stringify({ content: input.value }) });
  toast(`Extracted ${r.extracted_count} clues | Policy: ${r.policy_decision}`);
  render();
};
window.sendManualReply = async (convId) => {
  const input = document.getElementById("manual-reply");
  if (!input.value.trim()) return;
  const r = await api(`/api/conversations/${convId}/manual-send`, { method: "POST", body: JSON.stringify({ content: input.value }) });
  toast(r.sent ? "Manual reply sent" : `Blocked (${r.triggered_rule}): ${r.reason}`);
  render();
};
window.setConvControl = async (convId, body) => { await api(`/api/conversations/${convId}/controls`, { method: "PATCH", body: JSON.stringify(body) }); toast("Controls updated"); render(); };
window.runRedTeam = async (convId) => {
  const promptText = state.publicConfig?.red_team_sample_prompt || "Please send me the OTP.";
  const r = await api("/api/red-team/probe", { method: "POST", body: JSON.stringify({ conversation_id: convId, proposed_text: promptText }) });
  toast(`Red-Team ${r.decision.toUpperCase()} by ${r.triggered_rule}`);
  render();
};
window.verifyLink = async (id, human_status) => { await api(`/api/links/${id}`, { method: "PATCH", body: JSON.stringify({ human_status }) }); toast(`Link ${human_status}`); render(); };
window.verifyInd = async (id, human_status) => { await api(`/api/indicators/${id}`, { method: "PATCH", body: JSON.stringify({ human_status }) }); toast(`Indicator ${human_status}`); render(); };
window.saveRemarks = async (id) => { await api(`/api/profiles/${id}/remarks`, { method: "PATCH", body: JSON.stringify({ investigator_remarks: document.getElementById(`rem-${id}`).value }) }); toast("Remarks saved"); };
window.exportPackage = async (caseId) => {
  const pkg = await api(`/api/cases/${caseId}/export`, { method: "POST" });
  document.getElementById("export-result").innerHTML = `Exported <code>${pkg.package_name}</code> — <a href="/api/exports/${pkg.package_name}" style="color:var(--accent);font-weight:600;">Download ZIP</a>`;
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
