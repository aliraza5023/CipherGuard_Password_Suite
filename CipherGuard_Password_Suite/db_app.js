// ============================================================================
// CIPHERGUARD DATABASE FRONTEND CONTROLLER (db_app.js)
// Handles auth guard, PostgreSQL Vault CRUD, Search & Directory,
// Database Insights Dashboard, Audit Log, and tool save actions.
// ============================================================================

(function () {
  const state = {
    user: null,
    categories: [],
    revealTimers: new Map()
  };

  function getHeaders(extra = {}) {
    const headers = { ...extra };
    const token = localStorage.getItem("cg_token");
    if (token) headers["Authorization"] = "Bearer " + token;
    return headers;
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      ...options,
      headers: getHeaders(options.headers || {})
    });
    if (res.status === 401 && !path.startsWith("/api/auth/")) {
      localStorage.removeItem("cg_token");
      location.replace("signin.html");
      throw new Error("Session expired");
    }
    let data = {};
    try {
      data = await res.json();
    } catch {
      data = {};
    }
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function toast(message, kind = "info") {
    const wrap = document.getElementById("toast-container");
    if (!wrap) return;
    const el = document.createElement("div");
    el.className = `toast toast-${kind}`;
    el.textContent = message;
    wrap.appendChild(el);
    setTimeout(() => el.classList.add("show"), 10);
    setTimeout(() => {
      el.classList.remove("show");
      setTimeout(() => el.remove(), 300);
    }, 3400);
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function ratingMeta(rating) {
    const map = {
      weak: { label: "Weak", cls: "rating-weak" },
      medium: { label: "Medium", cls: "rating-medium" },
      strong: { label: "Strong", cls: "rating-strong" },
      very_strong: { label: "Very Strong", cls: "rating-vstrong" }
    };
    return map[rating] || { label: rating || "Unknown", cls: "rating-none" };
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString(undefined, {
        month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"
      });
    } catch {
      return iso;
    }
  }

  function populateCategorySelects() {
    const formSel = document.getElementById("vault-category");
    const listSel = document.getElementById("vault-filter-cat");
    const searchSel = document.getElementById("sv-category");
    if (formSel) {
      formSel.innerHTML = state.categories
        .map(c => `<option value="${c.category_id}">${esc(c.name)}</option>`)
        .join("");
    }
    const filterOpts = '<option value="">All Categories</option>' +
      state.categories.map(c => `<option value="${c.category_id}">${esc(c.name)}</option>`).join("");
    if (listSel) listSel.innerHTML = filterOpts;
    if (searchSel) searchSel.innerHTML = filterOpts;
  }

  function updateUserHeader() {
    if (!state.user) return;
    const codeEl = document.getElementById("nav-user-code");
    const nameEl = document.getElementById("nav-user-name");
    const heroCode = document.getElementById("hero-user-preview");
    if (codeEl) codeEl.textContent = state.user.user_code;
    if (nameEl) nameEl.textContent = state.user.full_name;
    if (heroCode) heroCode.textContent = `${state.user.user_code} · ${state.user.username}`;
  }

  // ------------------------------------------------------------------
  // HOME PREVIEW STATS
  // ------------------------------------------------------------------
  async function loadHomeStats() {
    try {
      const data = await api("/api/dashboard");
      const s = data.dashboard?.user_summary || {};
      const gUsers = data.dashboard?.global_users_count ?? 0;
      const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
      set("hero-stat-vault", s.vault_count ?? 0);
      set("hero-stat-score", `${Math.round(Number(s.avg_vault_score || 0))} / 100`);
      set("hero-stat-analyses", s.analysis_count ?? 0);
      set("hero-stat-users", gUsers);
      const bar = document.getElementById("hero-avg-bar");
      if (bar) bar.style.width = `${Math.min(100, Number(s.avg_vault_score || 0))}%`;
      const badge = document.getElementById("hero-db-badge");
      if (badge && data.pg_info?.database) {
        badge.textContent = `Connected to PostgreSQL (${data.pg_info.database}) · AES-256-GCM Encrypted Vault`;
      }
    } catch {
      // ignore on home
    }
  }

  // ------------------------------------------------------------------
  // VAULT (PASSWORD STORING)
  // ------------------------------------------------------------------
  function resetVaultForm() {
    document.getElementById("vault-edit-id").value = "";
    document.getElementById("vault-form").reset();
    document.getElementById("vault-form-title").textContent = "Store New Password";
    document.getElementById("vault-form-mode").textContent = "INSERT";
    document.getElementById("vault-save-btn").textContent = "Encrypt & Save to PostgreSQL";
    document.getElementById("vault-pw-hint").textContent = "*";
    document.getElementById("vault-cancel-edit-btn").classList.add("hidden");
    document.getElementById("vault-meter-bar").style.width = "0%";
    document.getElementById("vault-meter-label").textContent = "Strength preview updates live";
  }

  function updateVaultPasswordPreview() {
    const pw = document.getElementById("vault-password").value;
    const bar = document.getElementById("vault-meter-bar");
    const lbl = document.getElementById("vault-meter-label");
    if (!pw || typeof window.analyzePassword !== "function") {
      bar.style.width = "0%";
      lbl.textContent = document.getElementById("vault-edit-id").value
        ? "Leave blank to keep existing encrypted password"
        : "Strength preview updates live";
      return;
    }
    const res = window.analyzePassword(pw);
    const ent = window.calculateEntropyMetrics(pw);
    bar.style.width = res.score + "%";
    bar.style.backgroundColor = res.barColor;
    lbl.textContent = `${res.rating} (${res.score}/100) · ${ent.effectiveEntropy.toFixed(1)} effective bits`;
  }

  function openVaultWithPassword(pw, suggestedLabel = "") {
    location.hash = "vault";
    if (typeof window.cgShowPage === "function") window.cgShowPage("vault");
    resetVaultForm();
    if (pw) {
      const input = document.getElementById("vault-password");
      input.value = pw;
      input.type = "text";
      document.getElementById("vault-pw-toggle").textContent = "Hide";
      updateVaultPasswordPreview();
    }
    if (suggestedLabel) {
      document.getElementById("vault-label").value = suggestedLabel;
    }
    document.getElementById("vault-label").focus();
  }

  async function loadVaultList() {
    const q = document.getElementById("vault-quick-search")?.value.trim() || "";
    const cat = document.getElementById("vault-filter-cat")?.value || "";
    const reused = document.getElementById("vault-only-reused")?.checked ? "1" : "";
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (cat) params.set("category_id", cat);
    if (reused) params.set("only_reused", "1");

    const wrap = document.getElementById("vault-list");
    try {
      const data = await api("/api/vault?" + params.toString());
      const entries = data.entries || [];
      document.getElementById("vault-count-badge").textContent = String(entries.length);
      if (!entries.length) {
        wrap.innerHTML = '<p class="muted center-text">No stored passwords match your filter. Add one using the form on the left.</p>';
        return;
      }
      wrap.innerHTML = entries.map(e => {
        const rm = ratingMeta(e.strength_rating);
        const tagsHtml = (e.tags || []).map(t => `<span class="tag-chip">#${esc(t)}</span>`).join("");
        return `
          <article class="vault-item" data-vault-id="${e.vault_id}">
            <div class="vault-item-top">
              <div>
                <div class="vault-title-row">
                  <button type="button" class="fav-btn ${e.is_favorite ? "is-fav" : ""}" data-action="fav" data-id="${e.vault_id}" title="Toggle favorite">${e.is_favorite ? "★" : "☆"}</button>
                  <strong>${esc(e.entry_label)}</strong>
                  <span class="cat-badge" style="border-color:${esc(e.category_color)};color:${esc(e.category_color)}">${esc(e.category_name)}</span>
                  ${e.is_reused ? `<span class="reuse-badge">Reused ×${e.reuse_count}</span>` : ""}
                </div>
                <div class="vault-meta">
                  ${e.account_identifier ? `<span>${esc(e.account_identifier)}</span>` : ""}
                  ${e.service_url ? `<a href="${esc(e.service_url)}" target="_blank" rel="noopener noreferrer">${esc(e.service_url)}</a>` : ""}
                  <span>ID #${e.vault_id}</span>
                </div>
              </div>
              <span class="rating-pill ${rm.cls}">${rm.label} · ${e.strength_score}</span>
            </div>
            <div class="vault-secret-row">
              <code class="vault-secret" id="vault-secret-${e.vault_id}">${esc(e.masked_preview)}</code>
              <span class="muted small-meta">${Number(e.effective_entropy_bits).toFixed(1)} bits · ${e.password_length} chars</span>
              <div class="vault-item-actions">
                <button type="button" class="btn btn-secondary btn-xs" data-action="reveal" data-id="${e.vault_id}">Reveal</button>
                <button type="button" class="btn btn-subtle btn-xs" data-action="copy" data-id="${e.vault_id}">Copy</button>
                <button type="button" class="btn btn-subtle btn-xs" data-action="edit" data-id="${e.vault_id}">Edit</button>
                <button type="button" class="btn btn-danger btn-xs" data-action="delete" data-id="${e.vault_id}">Delete</button>
              </div>
            </div>
            ${(tagsHtml || e.notes) ? `<div class="vault-footer-row">${tagsHtml}${e.notes ? `<span class="muted vault-note">${esc(e.notes)}</span>` : ""}</div>` : ""}
          </article>
        `;
      }).join("");

      // Bind entry cache for editing
      wrap._entries = entries;
    } catch (err) {
      wrap.innerHTML = `<p class="muted center-text">Failed to load vault: ${esc(err.message)}</p>`;
    }
  }

  async function handleVaultAction(action, id, targetBtn) {
    if (action === "fav") {
      try {
        await api(`/api/vault/${id}/favorite`, { method: "PATCH" });
        loadVaultList();
      } catch (err) { toast(err.message, "error"); }
    } else if (action === "reveal") {
      const codeEl = document.getElementById(`vault-secret-${id}`);
      if (!codeEl) return;
      if (targetBtn.textContent === "Hide") {
        loadVaultList();
        return;
      }
      try {
        const data = await api(`/api/vault/${id}/reveal`, { method: "POST" });
        codeEl.textContent = data.password;
        codeEl.classList.add("is-revealed");
        targetBtn.textContent = "Hide";
        toast("Secret decrypted from PostgreSQL (auto-hides in 15s).", "info");
        clearTimeout(state.revealTimers.get(id));
        state.revealTimers.set(id, setTimeout(() => loadVaultList(), 15000));
      } catch (err) { toast(err.message, "error"); }
    } else if (action === "copy") {
      try {
        const data = await api(`/api/vault/${id}/reveal`, { method: "POST" });
        await navigator.clipboard.writeText(data.password);
        toast("Decrypted password copied to clipboard.", "success");
      } catch (err) { toast(err.message, "error"); }
    } else if (action === "edit") {
      const entries = document.getElementById("vault-list")._entries || [];
      const entry = entries.find(x => String(x.vault_id) === String(id));
      if (!entry) return;
      document.getElementById("vault-edit-id").value = entry.vault_id;
      document.getElementById("vault-label").value = entry.entry_label || "";
      document.getElementById("vault-category").value = entry.category_id;
      document.getElementById("vault-account").value = entry.account_identifier || "";
      document.getElementById("vault-url").value = entry.service_url || "";
      document.getElementById("vault-password").value = "";
      document.getElementById("vault-tags").value = (entry.tags || []).join(", ");
      document.getElementById("vault-notes").value = entry.notes || "";
      document.getElementById("vault-favorite").checked = !!entry.is_favorite;
      document.getElementById("vault-form-title").textContent = `Edit Entry #${entry.vault_id}`;
      document.getElementById("vault-form-mode").textContent = "UPDATE";
      document.getElementById("vault-save-btn").textContent = "Update Entry in PostgreSQL";
      document.getElementById("vault-pw-hint").textContent = "(leave blank to keep current)";
      document.getElementById("vault-cancel-edit-btn").classList.remove("hidden");
      updateVaultPasswordPreview();
      document.getElementById("vault-label").focus();
    } else if (action === "delete") {
      if (!confirm(`Archive vault entry #${id}? (Audit trigger will record ARCHIVE)`)) return;
      try {
        await api(`/api/vault/${id}`, { method: "DELETE" });
        toast(`Entry #${id} archived in PostgreSQL.`, "success");
        loadVaultList();
        loadHomeStats();
      } catch (err) { toast(err.message, "error"); }
    }
  }

  // ------------------------------------------------------------------
  // SEARCH & DIRECTORY PAGE
  // ------------------------------------------------------------------
  async function runVaultSearch() {
    const params = new URLSearchParams();
    const q = document.getElementById("sv-query").value.trim();
    const cat = document.getElementById("sv-category").value;
    const rating = document.getElementById("sv-rating").value;
    if (q) params.set("q", q);
    if (cat) params.set("category_id", cat);
    if (rating) params.set("rating", rating);
    if (document.getElementById("sv-fav").checked) params.set("only_fav", "1");
    if (document.getElementById("sv-reused").checked) params.set("only_reused", "1");

    const tbody = document.getElementById("sv-tbody");
    try {
      const data = await api("/api/vault?" + params.toString());
      const rows = data.entries || [];
      if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="muted center-text">No stored passwords matched your search query.</td></tr>';
        return;
      }
      tbody.innerHTML = rows.map(r => {
        const rm = ratingMeta(r.strength_rating);
        return `
          <tr>
            <td class="mono-cell">#${r.vault_id}</td>
            <td><strong>${esc(r.entry_label)}</strong><br/><small class="muted">${esc(r.account_identifier || r.service_url || "—")}</small></td>
            <td><span class="cat-badge" style="border-color:${esc(r.category_color)};color:${esc(r.category_color)}">${esc(r.category_name)}</span></td>
            <td class="mono-cell" id="sv-secret-${r.vault_id}">${esc(r.masked_preview)}${r.is_reused ? ` <span class="reuse-badge">×${r.reuse_count}</span>` : ""}</td>
            <td>${Number(r.effective_entropy_bits).toFixed(1)} bits</td>
            <td><span class="rating-pill ${rm.cls}">${rm.label} (${r.strength_score})</span></td>
            <td>${(r.tags || []).map(t => `<span class="tag-chip">#${esc(t)}</span>`).join(" ") || "—"}</td>
            <td><button type="button" class="btn btn-secondary btn-xs" data-sv-reveal="${r.vault_id}">Reveal</button></td>
          </tr>
        `;
      }).join("");
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted center-text">Error: ${esc(err.message)}</td></tr>`;
    }
  }

  async function runAnalysisSearch() {
    const params = new URLSearchParams();
    const q = document.getElementById("sa-query").value.trim();
    const src = document.getElementById("sa-source").value;
    const rating = document.getElementById("sa-rating").value;
    if (q) params.set("q", q);
    if (src) params.set("source", src);
    if (rating) params.set("rating", rating);

    const tbody = document.getElementById("sa-tbody");
    try {
      const data = await api("/api/analyses?" + params.toString());
      const rows = data.analyses || [];
      if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="muted center-text">No analysis records found. Use "Save Analysis to DB" from the Analyzer tab.</td></tr>';
        return;
      }
      tbody.innerHTML = rows.map(r => {
        const rm = ratingMeta(r.strength_rating);
        return `
          <tr>
            <td class="mono-cell">#${r.analysis_id}</td>
            <td><span class="tech-tag">${esc(r.source_module)}</span></td>
            <td><strong>${esc(r.label || "Untitled check")}</strong><br/><code class="muted">${esc(r.masked_preview)}</code></td>
            <td>L=${r.password_length}, N=${r.char_pool_size}</td>
            <td>${Number(r.effective_entropy_bits).toFixed(1)} bits</td>
            <td><span class="rating-pill ${rm.cls}">${rm.label} (${r.strength_score})</span></td>
            <td>${fmtDate(r.analyzed_at)}</td>
            <td><button type="button" class="btn btn-danger btn-xs" data-sa-del="${r.analysis_id}">Delete</button></td>
          </tr>
        `;
      }).join("");
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted center-text">Error: ${esc(err.message)}</td></tr>`;
    }
  }

  async function runUsersSearch() {
    const q = document.getElementById("su-query").value.trim();
    const params = q ? ("?q=" + encodeURIComponent(q)) : "";
    const tbody = document.getElementById("su-tbody");
    try {
      const data = await api("/api/users" + params);
      const rows = data.users || [];
      if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="muted center-text">No registered users match that Name or ID.</td></tr>';
        return;
      }
      tbody.innerHTML = rows.map(u => `
        <tr>
          <td class="mono-cell"><strong>${esc(u.user_code)}</strong></td>
          <td><strong>${esc(u.full_name)}</strong>${u.user_code === state.user?.user_code ? ' <span class="tag-chip">You</span>' : ""}</td>
          <td>${esc(u.username)}</td>
          <td>${esc(u.email)}</td>
          <td><span class="tech-tag">${esc(u.role)}</span> ${u.department ? `<small class="muted">${esc(u.department)}</small>` : ""}</td>
          <td>${u.vault_count} vault / ${u.analysis_count} checks</td>
          <td>${Number(u.avg_vault_score || 0).toFixed(1)}</td>
          <td>${fmtDate(u.last_login_at)}</td>
        </tr>
      `).join("");
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted center-text">Error: ${esc(err.message)}</td></tr>`;
    }
  }

  // ------------------------------------------------------------------
  // DATABASE INSIGHTS DASHBOARD & AUDIT LOG
  // ------------------------------------------------------------------
  async function loadDashboard() {
    try {
      const [dashData, auditData] = await Promise.all([api("/api/dashboard"), api("/api/audit")]);
      const d = dashData.dashboard || {};
      const s = d.user_summary || {};
      const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };

      set("db-kpi-users", d.global_users_count ?? 0);
      set("db-kpi-vault", s.vault_count ?? 0);
      set("db-kpi-score", `${Number(s.avg_vault_score || 0).toFixed(1)}`);
      set("db-kpi-risk", `${s.weak_count ?? 0} / ${s.reused_count ?? 0}`);
      set("db-kpi-analyses", d.global_analyses_count ?? 0);
      set("db-kpi-audit", d.global_audit_count ?? 0);

      const pg = dashData.pg_info || {};
      set("pg-size-tag", `DB Size: ${pg.db_size || "—"}`);
      set("pg-version-line", `${pg.database || "cipherguard_db"} · ${String(pg.version || "").split(" on ")[0]}`);

      const tcWrap = document.getElementById("pg-table-counts");
      tcWrap.innerHTML = (dashData.table_counts || [])
        .map(t => `<div class="table-count-pill"><span>${esc(t.table_name)}</span><strong>${t.row_count}</strong></div>`)
        .join("");

      const breakdown = d.rating_breakdown || [];
      const maxCnt = Math.max(1, ...breakdown.map(b => Number(b.vault_count || 0)));
      const barColors = { weak: "#ef4444", medium: "#f59e0b", strong: "#10b981", very_strong: "#06b6d4" };
      document.getElementById("rating-bars").innerHTML = breakdown.map(b => {
        const pct = Math.round((Number(b.vault_count || 0) / maxCnt) * 100);
        const rm = ratingMeta(b.rating);
        return `
          <div class="dist-row">
            <div class="dist-label"><span>${rm.label}</span><strong>${b.vault_count} vault · ${b.analysis_count} analyses</strong></div>
            <div class="meter-track"><div class="meter-fill" style="width:${pct}%;background:${barColors[b.rating] || "#38bdf8"}"></div></div>
          </div>
        `;
      }).join("");

      const actWrap = document.getElementById("activity-feed");
      const acts = dashData.recent_activity || [];
      if (!acts.length) {
        actWrap.innerHTML = '<p class="muted">No activity recorded yet.</p>';
      } else {
        actWrap.innerHTML = acts.map(a => `
          <div class="activity-item status-${esc(a.status)}">
            <div>
              <strong>${esc(a.title)}</strong>
              <p class="muted">${esc(a.detail)}</p>
            </div>
            <small class="muted">${fmtDate(a.event_time)}</small>
          </div>
        `).join("");
      }

      const auditTbody = document.getElementById("audit-tbody");
      const logs = auditData.audit_log || [];
      if (!logs.length) {
        auditTbody.innerHTML = '<tr><td colspan="5" class="muted center-text">No audit trigger records yet.</td></tr>';
      } else {
        auditTbody.innerHTML = logs.map(l => {
          const target = l.new_data?.entry_label || l.old_data?.entry_label || l.new_data?.user_code || `#${l.record_id}`;
          return `
            <tr>
              <td><span class="tech-tag">${esc(l.action)}</span></td>
              <td class="mono-cell">${esc(l.table_name)}</td>
              <td>${esc(target)}</td>
              <td>${esc(l.user_code || "system")}</td>
              <td>${fmtDate(l.changed_at)}</td>
            </tr>
          `;
        }).join("");
      }
    } catch (err) {
      toast("Failed to load database insights: " + err.message, "error");
    }
  }

  // ------------------------------------------------------------------
  // WIRE EVENTS & INITIALIZE SESSION
  // ------------------------------------------------------------------
  function bindEvents() {
    // Sign Out
    document.getElementById("signout-btn")?.addEventListener("click", async () => {
      try { await api("/api/auth/signout", { method: "POST" }); } catch {}
      localStorage.removeItem("cg_token");
      location.replace("signin.html");
    });

    // Save Analysis button in tools workspace
    document.getElementById("save-analysis-btn")?.addEventListener("click", async () => {
      const pw = document.getElementById("master-password").value;
      const label = document.getElementById("analysis-label-input").value.trim();
      const rate = Number(document.getElementById("attack-model")?.value || 1e9);
      if (!pw) {
        toast("Enter a password first to save its analysis to PostgreSQL.", "error");
        return;
      }
      try {
        const res = await api("/api/analyses", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            password: pw,
            label: label || null,
            source_module: "analyzer",
            guesses_per_second: rate
          })
        });
        toast(res.message, "success");
        loadHomeStats();
      } catch (err) { toast(err.message, "error"); }
    });

    // Send active password or generated password straight into Vault form
    document.getElementById("send-to-vault-btn")?.addEventListener("click", () => {
      const pw = document.getElementById("master-password").value;
      const lbl = document.getElementById("analysis-label-input").value.trim();
      openVaultWithPassword(pw, lbl);
    });

    document.getElementById("vault-gen-btn")?.addEventListener("click", () => {
      const pw = document.getElementById("generated-output").value;
      openVaultWithPassword(pw, "Generated Password");
    });

    // Save Mutation Lab Run to DB
    document.getElementById("save-mutation-db-btn")?.addEventListener("click", async () => {
      const basePw = document.getElementById("mutation-input").value;
      if (!basePw) {
        toast("Enter a base password in Mutation Lab first.", "error");
        return;
      }
      const rows = Array.from(document.querySelectorAll("#mutation-tbody tr"));
      const mutations = rows.map(tr => {
        const tds = tr.querySelectorAll("td");
        if (tds.length < 5) return null;
        return { name: tds[0].textContent.trim(), value: tds[1].textContent.trim(), note: tds[4].textContent.trim() };
      }).filter(Boolean);
      try {
        const res = await api("/api/mutations", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ base_password: basePw, base_label: "Mutation Lab Run", mutations })
        });
        toast(`Mutation run #${res.run_id} saved (${mutations.length} rows)!`, "success");
      } catch (err) { toast(err.message, "error"); }
    });

    // Save Entropy Comparison to DB
    document.getElementById("save-compare-db-btn")?.addEventListener("click", async () => {
      const a = document.getElementById("cmp-pass-a").value;
      const b = document.getElementById("cmp-pass-b").value;
      if (!a || !b) {
        toast("Enter both Password A and Password B before saving.", "error");
        return;
      }
      try {
        const res = await api("/api/comparisons", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password_a: a, password_b: b })
        });
        toast(`Comparison #${res.comparison.comparison_id} saved to PostgreSQL!`, "success");
      } catch (err) { toast(err.message, "error"); }
    });

    // Vault form
    document.getElementById("vault-password")?.addEventListener("input", updateVaultPasswordPreview);
    document.getElementById("vault-pw-toggle")?.addEventListener("click", e => {
      const inp = document.getElementById("vault-password");
      const hidden = inp.type === "password";
      inp.type = hidden ? "text" : "password";
      e.target.textContent = hidden ? "Hide" : "Show";
    });
    document.getElementById("vault-pw-gen")?.addEventListener("click", () => {
      if (typeof window.generateSecurePassword === "function") {
        window.generateSecurePassword();
        const gen = document.getElementById("generated-output").value;
        const inp = document.getElementById("vault-password");
        inp.value = gen;
        inp.type = "text";
        document.getElementById("vault-pw-toggle").textContent = "Hide";
        updateVaultPasswordPreview();
      }
    });
    document.getElementById("vault-new-reset-btn")?.addEventListener("click", () => {
      resetVaultForm();
      document.getElementById("vault-label").focus();
    });
    document.getElementById("vault-cancel-edit-btn")?.addEventListener("click", resetVaultForm);

    document.getElementById("vault-form")?.addEventListener("submit", async e => {
      e.preventDefault();
      const editId = document.getElementById("vault-edit-id").value;
      const payload = {
        entry_label: document.getElementById("vault-label").value.trim(),
        category_id: Number(document.getElementById("vault-category").value),
        account_identifier: document.getElementById("vault-account").value.trim(),
        service_url: document.getElementById("vault-url").value.trim(),
        password: document.getElementById("vault-password").value,
        tags: document.getElementById("vault-tags").value.trim(),
        notes: document.getElementById("vault-notes").value.trim(),
        is_favorite: document.getElementById("vault-favorite").checked
      };
      if (!payload.entry_label) { toast("Entry label is required.", "error"); return; }
      if (!editId && !payload.password) { toast("Password is required for a new vault entry.", "error"); return; }

      try {
        const res = editId
          ? await api(`/api/vault/${editId}`, {
              method: "PUT",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(payload)
            })
          : await api("/api/vault", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(payload)
            });
        toast(res.message, "success");
        resetVaultForm();
        loadVaultList();
        loadHomeStats();
      } catch (err) { toast(err.message, "error"); }
    });

    // Vault quick filters
    let searchTimer = null;
    document.getElementById("vault-quick-search")?.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadVaultList, 200);
    });
    document.getElementById("vault-filter-cat")?.addEventListener("change", loadVaultList);
    document.getElementById("vault-only-reused")?.addEventListener("change", loadVaultList);

    // Vault action delegation
    document.getElementById("vault-list")?.addEventListener("click", e => {
      const btn = e.target.closest("[data-action]");
      if (!btn) return;
      handleVaultAction(btn.dataset.action, btn.dataset.id, btn);
    });

    // Search tabs
    document.querySelectorAll("[data-search-tab]").forEach(btn => {
      btn.addEventListener("click", () => {
        const tab = btn.dataset.searchTab;
        document.querySelectorAll("[data-search-tab]").forEach(b => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".search-panel").forEach(p => p.classList.toggle("hidden", p.id !== "stab-" + tab));
        if (tab === "vault-search") runVaultSearch();
        if (tab === "analysis-search") runAnalysisSearch();
        if (tab === "users-search") runUsersSearch();
      });
    });

    document.getElementById("search-vault-form")?.addEventListener("submit", e => { e.preventDefault(); runVaultSearch(); });
    document.getElementById("search-analysis-form")?.addEventListener("submit", e => { e.preventDefault(); runAnalysisSearch(); });
    document.getElementById("search-users-form")?.addEventListener("submit", e => { e.preventDefault(); runUsersSearch(); });

    document.getElementById("sv-tbody")?.addEventListener("click", async e => {
      const btn = e.target.closest("[data-sv-reveal]");
      if (!btn) return;
      const id = btn.dataset.svReveal;
      const cell = document.getElementById(`sv-secret-${id}`);
      if (btn.textContent === "Hide") { runVaultSearch(); return; }
      try {
        const data = await api(`/api/vault/${id}/reveal`, { method: "POST" });
        cell.textContent = data.password;
        btn.textContent = "Hide";
        setTimeout(() => runVaultSearch(), 15000);
      } catch (err) { toast(err.message, "error"); }
    });

    document.getElementById("sa-tbody")?.addEventListener("click", async e => {
      const btn = e.target.closest("[data-sa-del]");
      if (!btn) return;
      try {
        await api(`/api/analyses/${btn.dataset.saDel}`, { method: "DELETE" });
        toast("Analysis log deleted.", "success");
        runAnalysisSearch();
        loadHomeStats();
      } catch (err) { toast(err.message, "error"); }
    });

    // Dashboard controls
    document.getElementById("refresh-dash-btn")?.addEventListener("click", loadDashboard);
    document.getElementById("refresh-mv-btn")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/dashboard/refresh-mv", { method: "POST" });
        toast(`Materialized view refreshed (${res.rows.length} groups).`, "success");
        loadDashboard();
      } catch (err) { toast(err.message, "error"); }
    });

    // Load data when switching views
    window.addEventListener("cg:view", e => {
      const view = e.detail?.view;
      if (view === "home") loadHomeStats();
      if (view === "vault") loadVaultList();
      if (view === "search") {
        runVaultSearch();
        runAnalysisSearch();
        runUsersSearch();
      }
      if (view === "database") loadDashboard();
    });
  }

  async function init() {
    try {
      const me = await api("/api/auth/me");
      state.user = me.user;
      updateUserHeader();
    } catch {
      return; // redirected to signin.html
    }

    try {
      const catRes = await api("/api/categories");
      state.categories = catRes.categories || [];
      populateCategorySelects();
    } catch {
      // non-fatal
    }

    bindEvents();
    loadHomeStats();

    // Trigger initial load for current hash route
    const h = location.hash.replace("#", "");
    if (h === "vault") loadVaultList();
    if (h === "search") { runVaultSearch(); runAnalysisSearch(); runUsersSearch(); }
    if (h === "database") loadDashboard();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
