/* Vanilla JS controller for Pi Archiver (zero external dependencies) */
(function () {
  "use strict";

  const PAGE_SIZE = 40;
  const STORAGE_THEME_KEY = "pi-archiver.theme";
  const STORAGE_FONT_KEY = "pi-archiver.font";
  const VALID_THEMES = new Set(["90s", "matrix", "light", "dark", "system"]);
  const VALID_FONTS = new Set(["system", "literata", "consolas", "humanist"]);
  const DEFAULT_THEME = "dark";
  const DEFAULT_FONT = "system";

  const state = {
    categories: [],
    aiConfigured: false,
    view: "all", // 'all' | 'sensitive' | 'fallback' | 'category'
    category: "",
    tag: "",
    itemType: "",
    query: "",
    offset: 0,
    total: 0,
    selectedId: null,
    exportScope: "full", // 'full' | 'filtered'
  };

  const appearance = {
    theme: DEFAULT_THEME,
    font: DEFAULT_FONT,
  };

  const el = (id) => document.getElementById(id);

  function readStorage(key, fallback, validSet) {
    try {
      const val = window.localStorage.getItem(key);
      if (val && validSet.has(val)) return val;
    } catch (_) {
      // Storage unavailable or blocked
    }
    return fallback;
  }

  function writeStorage(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch (_) {
      // Ignore quota / private-mode errors
    }
  }

  function resolveTheme(pref) {
    if (pref === "system") {
      return window.matchMedia?.("(prefers-color-scheme: light)").matches
        ? "light"
        : "dark";
    }
    return pref;
  }

  function applyAppearance(themePref, fontPref, persist = false) {
    const theme = VALID_THEMES.has(themePref) ? themePref : DEFAULT_THEME;
    const font = VALID_FONTS.has(fontPref) ? fontPref : DEFAULT_FONT;
    appearance.theme = theme;
    appearance.font = font;

    const resolved = resolveTheme(theme);
    document.documentElement.dataset.theme = resolved;
    document.documentElement.dataset.font = font;

    const logoSrc =
      resolved === "90s" || resolved === "matrix"
        ? "/static/logo-90s.svg"
        : "/static/logo.svg";
    const brandLogo = el("brand-logo");
    if (brandLogo && brandLogo.getAttribute("src") !== logoSrc) {
      brandLogo.setAttribute("src", logoSrc);
    }
    const favicon = el("favicon-link");
    if (favicon && favicon.getAttribute("href") !== logoSrc) {
      favicon.setAttribute("href", logoSrc);
    }

    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      const active = btn.dataset.themeChoice === theme;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    document.querySelectorAll("[data-font-choice]").forEach((btn) => {
      const active = btn.dataset.fontChoice === font;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
    });

    if (persist) {
      writeStorage(STORAGE_THEME_KEY, theme);
      writeStorage(STORAGE_FONT_KEY, font);
    }
  }

  // Apply saved theme/font immediately on script evaluation to avoid flash
  applyAppearance(
    readStorage(STORAGE_THEME_KEY, DEFAULT_THEME, VALID_THEMES),
    readStorage(STORAGE_FONT_KEY, DEFAULT_FONT, VALID_FONTS),
    false
  );

  function showToast(msg, isError = false) {
    const t = el("toast");
    t.textContent = msg;
    t.classList.toggle("error", Boolean(isError));
    t.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.add("hidden"), 4500);
  }

  async function apiJson(url, options = {}) {
    const resp = await fetch(url, {
      ...options,
      headers: {
        ...(options.body && !(options.body instanceof File)
          ? { "Content-Type": "application/json" }
          : {}),
        ...(options.headers || {}),
      },
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function formatDate(iso) {
    if (!iso) return "";
    return iso.replace("T", " ").replace("Z", " UTC").slice(0, 16);
  }

  function populateCategorySelects(categories) {
    const compSel = el("comp-category");
    const inspSel = el("insp-category");
    compSel.innerHTML = '<option value="">Category: Auto (Gemini / Rules)</option>';
    inspSel.innerHTML = "";

    for (const cat of categories) {
      const opt1 = document.createElement("option");
      opt1.value = cat;
      opt1.textContent = cat;
      compSel.appendChild(opt1);

      const opt2 = document.createElement("option");
      opt2.value = cat;
      opt2.textContent = cat;
      inspSel.appendChild(opt2);
    }
  }

  function renderSidebar(boot) {
    state.categories = boot.categories || [];
    state.aiConfigured = Boolean(boot.ai_configured);
    populateCategorySelects(state.categories);

    const aiLabel = boot.ai_configured
      ? `AI: ${boot.gemini_model}`
      : "AI: Local rules";
    const tgLabel = boot.telegram_configured ? "Bot: Active" : "Bot: Idle";
    el("status-pills").textContent = `${aiLabel} · ${tgLabel}`;

    // Disk meter
    const disk = boot.disk || {};
    el("disk-free-label").textContent = `${disk.free_mb ?? "--"} MiB free`;
    const fill = el("disk-bar-fill");
    const pct = Math.min(100, Math.max(0, Number(disk.used_pct || 0)));
    fill.style.width = `${pct}%`;
    fill.classList.toggle("warn", Boolean(disk.warning) && disk.allowed);
    fill.classList.toggle("crit", disk.allowed === false);

    const attachMb = ((boot.stats?.total_attachment_bytes || 0) / (1024 * 1024)).toFixed(1);
    el("disk-meta").textContent = disk.warning
      ? disk.warning
      : `${pct}% of ${disk.total_mb} MiB used · ${attachMb} MiB attachments`;

    // View counts
    const stats = boot.stats || {};
    el("count-all").textContent = stats.total_items || 0;
    el("count-sensitive").textContent = stats.sensitive_items || 0;
    el("count-fallback").textContent = stats.fallback_items || 0;

    // Categories
    const catNav = el("category-nav");
    catNav.innerHTML = "";
    for (const cat of state.categories) {
      const btn = document.createElement("button");
      btn.className =
        "nav-btn" +
        (state.view === "category" && state.category === cat ? " active" : "");
      const label = document.createElement("span");
      label.textContent = cat;
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = stats.by_category?.[cat] ?? 0;
      btn.append(label, badge);
      btn.addEventListener("click", () => {
        state.view = "category";
        state.category = cat;
        state.offset = 0;
        syncNavHighlight();
        loadItems();
      });
      catNav.appendChild(btn);
    }

    // Tags
    const tagCloud = el("tag-cloud");
    tagCloud.innerHTML = "";
    const topTags = stats.top_tags || [];
    if (topTags.length === 0) {
      const empty = document.createElement("span");
      empty.className = "disk-meta";
      empty.textContent = "No tags yet";
      tagCloud.appendChild(empty);
    } else {
      for (const entry of topTags) {
        const chip = document.createElement("button");
        chip.className = "tag-chip" + (state.tag === entry.tag ? " active" : "");
        chip.textContent = `#${entry.tag}`;
        chip.addEventListener("click", () => {
          state.tag = state.tag === entry.tag ? "" : entry.tag;
          state.offset = 0;
          renderSidebar(boot);
          loadItems();
        });
        tagCloud.appendChild(chip);
      }
    }

    syncNavHighlight();
  }

  function syncNavHighlight() {
    el("nav-all").classList.toggle("active", state.view === "all");
    el("nav-sensitive").classList.toggle("active", state.view === "sensitive");
    el("nav-fallback").classList.toggle("active", state.view === "fallback");
    const catButtons = el("category-nav").querySelectorAll(".nav-btn");
    catButtons.forEach((b) => {
      const catName = b.firstChild?.textContent || "";
      b.classList.toggle(
        "active",
        state.view === "category" && state.category === catName
      );
    });
  }

  async function refreshBootstrap() {
    const boot = await apiJson("/api/bootstrap");
    window._lastBootstrap = boot;
    renderSidebar(boot);
  }

  async function loadItems() {
    const params = new URLSearchParams();
    params.set("limit", String(PAGE_SIZE));
    params.set("offset", String(state.offset));
    if (state.query) params.set("q", state.query);
    if (state.itemType) params.set("type", state.itemType);
    if (state.tag) params.set("tag", state.tag);

    if (state.view === "category" && state.category) {
      params.set("category", state.category);
    } else if (state.view === "sensitive") {
      params.set("sensitive", "1");
    } else if (state.view === "fallback") {
      params.set("ai_status", "fallback");
    }

    const data = await apiJson(`/api/items?${params.toString()}`);
    state.total = data.total || 0;
    renderItemList(data.items || []);
    updateFilterBar();
  }

  function getActiveFilterParts() {
    const activeParts = [];
    if (state.view === "category") activeParts.push(`category:${state.category}`);
    if (state.view === "sensitive") activeParts.push("🔒 Local Vault");
    if (state.view === "fallback") activeParts.push("AI fallback");
    if (state.tag) activeParts.push(`#${state.tag}`);
    if (state.itemType) activeParts.push(`type:${state.itemType}`);
    if (state.query) activeParts.push(`search:"${state.query}"`);
    return activeParts;
  }

  function syncArchiveModalSummary() {
    const boot = window._lastBootstrap || {};
    const stats = boot.stats || {};
    const totalAll = Number(stats.total_items || 0);
    const totalVault = Number(stats.sensitive_items || 0);
    const includeSens = el("export-include-sensitive")?.checked ?? true;

    const defaultCatEl = el("import-default-cat");
    if (defaultCatEl) {
      defaultCatEl.textContent = boot.default_category || "inbox";
    }

    const vaultLabel = el("export-vault-label");
    if (vaultLabel) {
      vaultLabel.textContent = `🔒 Include Local Vault (#local) items (${totalVault})`;
    }

    const fullCount = includeSens ? totalAll : Math.max(0, totalAll - totalVault);
    const fullDesc = el("export-full-desc");
    if (fullDesc) {
      fullDesc.textContent = `${fullCount} item${fullCount === 1 ? "" : "s"} across all folders`;
    }

    const activeParts = getActiveFilterParts();
    const filtDesc = el("export-filtered-desc");
    if (filtDesc) {
      if (state.view === "sensitive" && !includeSens) {
        filtDesc.textContent = "0 items (Local Vault excluded below)";
      } else if (activeParts.length === 0) {
        filtDesc.textContent = `No active filter (${fullCount} item${fullCount === 1 ? "" : "s"})`;
      } else {
        filtDesc.textContent = `${activeParts.join(" · ")} (${state.total} matched)`;
      }
    }

    document.querySelectorAll("[data-export-scope]").forEach((btn) => {
      const active = btn.dataset.exportScope === state.exportScope;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
    });

    const exportBtn = el("btn-export-archive");
    if (exportBtn) {
      const emptyVaultConflict =
        state.exportScope === "filtered" &&
        state.view === "sensitive" &&
        !includeSens;
      exportBtn.disabled = emptyVaultConflict;
    }
  }

  function updateFilterBar() {
    const activeParts = getActiveFilterParts();

    const prefix = activeParts.length ? `Filtered (${activeParts.join(" · ")}) — ` : "";
    el("results-summary").textContent = `${prefix}${state.total} item${state.total === 1 ? "" : "s"}`;
    el("btn-clear-filters").classList.toggle("hidden", activeParts.length === 0);

    const page = Math.floor(state.offset / PAGE_SIZE) + 1;
    const totalPages = Math.max(1, Math.ceil(state.total / PAGE_SIZE));
    el("page-indicator").textContent = `Page ${page} of ${totalPages}`;
    el("btn-prev").disabled = state.offset <= 0;
    el("btn-next").disabled = state.offset + PAGE_SIZE >= state.total;
    syncArchiveModalSummary();
  }

  function renderItemList(items) {
    const list = el("item-list");
    list.innerHTML = "";
    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent =
        "No archived items match the current view. Use '+ Quick Dump' or your Telegram bot to add notes, links, or documents.";
      list.appendChild(empty);
      return;
    }

    for (const item of items) {
      const card = document.createElement("article");
      card.className =
        "item-card" + (state.selectedId === item.id ? " selected" : "");
      card.dataset.id = String(item.id);

      const top = document.createElement("div");
      top.className = "item-card-top";

      const catPill = document.createElement("span");
      catPill.className = "cat-pill";
      catPill.textContent = item.category;

      const typePill = document.createElement("span");
      typePill.className = "type-pill";
      typePill.textContent = item.item_type;

      top.append(catPill, typePill);

      if (item.is_sensitive) {
        const vPill = document.createElement("span");
        vPill.className = "vault-pill";
        vPill.textContent = "🔒 LOCAL";
        top.appendChild(vPill);
      }

      const dt = document.createElement("span");
      dt.className = "item-date";
      dt.textContent = formatDate(item.created_at);
      top.appendChild(dt);

      const title = document.createElement("div");
      title.className = "item-title";
      title.textContent = item.title;

      card.append(top, title);

      if (item.summary && item.summary !== item.title) {
        const sum = document.createElement("p");
        sum.className = "item-summary";
        sum.textContent = item.summary;
        card.appendChild(sum);
      }

      const metaRow = document.createElement("div");
      metaRow.className = "item-meta-row";

      if (item.url) {
        const linkHint = document.createElement("span");
        linkHint.className = "item-link-hint";
        linkHint.textContent = item.url;
        metaRow.appendChild(linkHint);
      } else if (item.file_name) {
        const fileHint = document.createElement("span");
        fileHint.className = "item-link-hint";
        fileHint.textContent = `📎 ${item.file_name} (${formatBytes(item.file_size)})`;
        metaRow.appendChild(fileHint);
      }

      for (const tg of item.tags || []) {
        const chip = document.createElement("span");
        chip.className = "tag-chip";
        chip.textContent = `#${tg}`;
        metaRow.appendChild(chip);
      }
      card.appendChild(metaRow);

      card.addEventListener("click", () => openInspector(item.id));
      list.appendChild(card);
    }
  }

  async function openInspector(itemId) {
    state.selectedId = itemId;
    document.querySelectorAll(".item-card").forEach((c) => {
      c.classList.toggle("selected", Number(c.dataset.id) === itemId);
    });

    const data = await apiJson(`/api/items/${itemId}`);
    const item = data.item;
    el("inspector").classList.remove("hidden");

    el("insp-id").value = String(item.id);
    el("insp-type").textContent = `${item.item_type} · ${item.ai_status}`;
    el("insp-vault-badge").classList.toggle("hidden", !item.is_sensitive);

    el("insp-title").value = item.title || "";
    el("insp-category").value = item.category;
    el("insp-tags").value = (item.tags || []).join(", ");
    el("insp-summary").value = item.summary || "";
    el("insp-note").value = item.note || "";
    el("insp-sensitive").checked = Boolean(item.is_sensitive);

    // Disable Gemini reclassify button if sensitive
    el("btn-reclassify").disabled = Boolean(item.is_sensitive) || !state.aiConfigured;

    const box = el("insp-links-box");
    box.innerHTML = "";
    if (item.url) {
      const row = document.createElement("div");
      const a = document.createElement("a");
      a.href = item.url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = `↗ Open Bookmark: ${item.url}`;
      row.appendChild(a);
      box.appendChild(row);
    }
    if (item.file_rel_path) {
      const row = document.createElement("div");
      const a = document.createElement("a");
      a.href = `/files/${item.id}`;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = `📎 Open / Download ${item.file_name} (${formatBytes(item.file_size)})`;
      row.appendChild(a);
      box.appendChild(row);

      if (item.sha256) {
        const sha = document.createElement("div");
        sha.className = "mono-meta";
        sha.textContent = `SHA-256: ${item.sha256}`;
        box.appendChild(sha);
      }
    }
    if (!item.url && !item.file_rel_path) {
      box.textContent = `Archived via ${item.source} on ${formatDate(item.created_at)}`;
    }

    const diskPaths = [`Markdown: ${item.md_rel_path}`];
    if (item.file_rel_path) diskPaths.push(`Attachment: ${item.file_rel_path}`);
    el("insp-disk-paths").textContent = diskPaths.join("\n");
    el("insp-markdown").textContent = data.markdown || "";
  }

  function wireEvents() {
    // View switchers
    for (const [id, viewName] of [
      ["nav-all", "all"],
      ["nav-sensitive", "sensitive"],
      ["nav-fallback", "fallback"],
    ]) {
      el(id).addEventListener("click", () => {
        state.view = viewName;
        state.category = "";
        state.offset = 0;
        syncNavHighlight();
        loadItems();
      });
    }

    // Debounced full-text search
    let searchTimer = null;
    el("search-input").addEventListener("input", (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.query = e.target.value.trim();
        state.offset = 0;
        loadItems();
      }, 200);
    });

    // '/' keyboard shortcut & Escape to close modals
    document.addEventListener("keydown", (e) => {
      const appearanceModal = el("appearance-modal");
      const archiveModal = el("archive-modal");
      if (e.key === "Escape") {
        if (appearanceModal && !appearanceModal.classList.contains("hidden")) {
          appearanceModal.classList.add("hidden");
          return;
        }
        if (archiveModal && !archiveModal.classList.contains("hidden")) {
          archiveModal.classList.add("hidden");
          return;
        }
      }
      const noModalOpen =
        (!appearanceModal || appearanceModal.classList.contains("hidden")) &&
        (!archiveModal || archiveModal.classList.contains("hidden"));
      if (
        e.key === "/" &&
        noModalOpen &&
        !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)
      ) {
        e.preventDefault();
        el("search-input").focus();
      }
    });

    // Archive Export & Import modal
    const archiveModal = el("archive-modal");
    el("btn-archive").addEventListener("click", () => {
      // Default to 'filtered' automatically when user has active filters, else 'full'
      state.exportScope = getActiveFilterParts().length > 0 ? "filtered" : "full";
      syncArchiveModalSummary();
      archiveModal.classList.remove("hidden");
    });
    el("btn-close-archive").addEventListener("click", () => {
      archiveModal.classList.add("hidden");
    });
    archiveModal.addEventListener("click", (e) => {
      if (e.target === archiveModal) {
        archiveModal.classList.add("hidden");
      }
    });

    document.querySelectorAll("[data-export-scope]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.exportScope = btn.dataset.exportScope === "filtered" ? "filtered" : "full";
        syncArchiveModalSummary();
      });
    });

    el("export-include-sensitive").addEventListener("change", () => {
      syncArchiveModalSummary();
    });

    el("btn-export-archive").addEventListener("click", () => {
      const params = new URLSearchParams();
      const includeSens = el("export-include-sensitive").checked;
      params.set("include_sensitive", includeSens ? "1" : "0");

      if (state.exportScope === "filtered") {
        if (state.query) params.set("q", state.query);
        if (state.itemType) params.set("type", state.itemType);
        if (state.tag) params.set("tag", state.tag);
        if (state.view === "category" && state.category) {
          params.set("category", state.category);
        } else if (state.view === "sensitive") {
          params.set("sensitive", "1");
        } else if (state.view === "fallback") {
          params.set("ai_status", "fallback");
        }
      }

      const link = document.createElement("a");
      link.href = `/api/archive/export?${params.toString()}`;
      link.style.display = "none";
      document.body.appendChild(link);
      link.click();
      link.remove();
      showToast("Streaming archive bundle (.zip) download...");
    });

    el("import-archive-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fileInput = el("import-file");
      const file = fileInput.files[0];
      const conflict = el("import-conflict").value;
      const btn = el("btn-import-archive");
      const resultBox = el("import-result");

      if (!file) {
        showToast("Choose a .zip or .json archive file to import.", true);
        return;
      }

      btn.disabled = true;
      btn.textContent = "Importing...";
      resultBox.classList.add("hidden");
      resultBox.classList.remove("error");
      resultBox.innerHTML = "";

      try {
        const res = await apiJson(
          `/api/archive/import?conflict=${encodeURIComponent(conflict)}`,
          {
            method: "POST",
            headers: {
              "Content-Type": file.type || "application/octet-stream",
              "X-Conflict-Mode": conflict,
            },
            body: file,
          }
        );

        const s = res.summary || {};
        const summaryLine = document.createElement("div");
        summaryLine.textContent = `Import complete: +${s.added || 0} added · ~${s.updated || 0} updated · =${s.skipped || 0} skipped.`;
        resultBox.appendChild(summaryLine);

        if (Array.isArray(s.warnings) && s.warnings.length > 0) {
          const ul = document.createElement("ul");
          ul.className = "archive-warnings";
          for (const w of s.warnings) {
            const li = document.createElement("li");
            li.textContent = String(w);
            ul.appendChild(li);
          }
          resultBox.appendChild(ul);
        }

        resultBox.classList.remove("hidden");
        fileInput.value = "";
        showToast(
          `Archive imported (+${s.added || 0} added, ~${s.updated || 0} updated, =${s.skipped || 0} skipped).`
        );
        await refreshBootstrap();
        await loadItems();
      } catch (err) {
        resultBox.textContent = `Import failed: ${err.message}`;
        resultBox.classList.add("error");
        resultBox.classList.remove("hidden");
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = "⤒ Import Archive";
      }
    });

    // Appearance modal & theme/font switcher
    const appearanceModal = el("appearance-modal");
    el("btn-appearance").addEventListener("click", () => {
      appearanceModal.classList.remove("hidden");
    });
    el("btn-close-appearance").addEventListener("click", () => {
      appearanceModal.classList.add("hidden");
    });
    appearanceModal.addEventListener("click", (e) => {
      if (e.target === appearanceModal) {
        appearanceModal.classList.add("hidden");
      }
    });

    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyAppearance(btn.dataset.themeChoice, appearance.font, true);
      });
    });
    document.querySelectorAll("[data-font-choice]").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyAppearance(appearance.theme, btn.dataset.fontChoice, true);
      });
    });
    el("btn-reset-appearance").addEventListener("click", () => {
      applyAppearance(DEFAULT_THEME, DEFAULT_FONT, true);
      showToast("Appearance reset to defaults.");
    });

    const colorSchemeQuery = window.matchMedia?.("(prefers-color-scheme: light)");
    colorSchemeQuery?.addEventListener?.("change", () => {
      if (appearance.theme === "system") {
        applyAppearance("system", appearance.font, false);
      }
    });

    el("type-filter").addEventListener("change", (e) => {
      state.itemType = e.target.value;
      state.offset = 0;
      loadItems();
    });

    el("btn-clear-filters").addEventListener("click", () => {
      state.view = "all";
      state.category = "";
      state.tag = "";
      state.itemType = "";
      state.query = "";
      state.offset = 0;
      el("search-input").value = "";
      el("type-filter").value = "";
      if (window._lastBootstrap) renderSidebar(window._lastBootstrap);
      loadItems();
    });

    // Pagination
    el("btn-prev").addEventListener("click", () => {
      state.offset = Math.max(0, state.offset - PAGE_SIZE);
      loadItems();
    });
    el("btn-next").addEventListener("click", () => {
      state.offset += PAGE_SIZE;
      loadItems();
    });

    // Composer toggle
    el("btn-toggle-composer").addEventListener("click", () => {
      const panel = el("composer-panel");
      panel.classList.toggle("hidden");
      if (!panel.classList.contains("hidden")) {
        el("comp-text").focus();
      }
    });
    el("btn-close-composer").addEventListener("click", () => {
      el("composer-panel").classList.add("hidden");
    });

    // Submit Note / URL / Streaming File Upload
    el("composer-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = el("btn-submit-dump");
      const text = el("comp-text").value.trim();
      const file = el("comp-file").files[0];
      const category = el("comp-category").value;
      const tags = el("comp-tags").value.trim();
      const isSensitive = el("comp-sensitive").checked;

      if (!file && !text) {
        showToast("Enter a note/URL or choose a file to upload.", true);
        return;
      }

      btn.disabled = true;
      btn.textContent = "Archiving...";
      try {
        let res;
        if (file) {
          res = await apiJson("/api/upload", {
            method: "POST",
            headers: {
              "Content-Type": file.type || "application/octet-stream",
              "X-File-Name": encodeURIComponent(file.name),
              "X-Caption": encodeURIComponent(text),
              "X-Category": encodeURIComponent(category),
              "X-Tags": encodeURIComponent(tags),
              "X-Sensitive": isSensitive ? "1" : "0",
            },
            body: file,
          });
        } else {
          res = await apiJson("/api/items", {
            method: "POST",
            body: JSON.stringify({
              text,
              category,
              tags,
              is_sensitive: isSensitive,
            }),
          });
        }

        el("composer-form").reset();
        el("composer-panel").classList.add("hidden");
        const verb = res.deduplicated ? "Merged into existing entry in" : "Archived to";
        showToast(`${verb} [${res.item.category}]: ${res.item.title}`);
        await refreshBootstrap();
        await loadItems();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = "Archive Item";
      }
    });

    // Inspector save, reclassify, delete, close
    el("btn-close-inspector").addEventListener("click", () => {
      state.selectedId = null;
      el("inspector").classList.add("hidden");
    });

    el("insp-sensitive").addEventListener("change", (e) => {
      el("btn-reclassify").disabled = e.target.checked || !state.aiConfigured;
    });

    el("inspector-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const id = Number(el("insp-id").value);
      try {
        await apiJson(`/api/items/${id}`, {
          method: "PATCH",
          body: JSON.stringify({
            title: el("insp-title").value.trim(),
            category: el("insp-category").value,
            tags: el("insp-tags").value,
            summary: el("insp-summary").value.trim(),
            note: el("insp-note").value,
            is_sensitive: el("insp-sensitive").checked,
          }),
        });
        showToast("Saved & synced to disk.");
        await refreshBootstrap();
        await loadItems();
        await openInspector(id);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("btn-reclassify").addEventListener("click", async () => {
      const id = Number(el("insp-id").value);
      const btn = el("btn-reclassify");
      btn.disabled = true;
      try {
        const res = await apiJson(`/api/items/${id}/reclassify`, { method: "POST" });
        showToast(`Classified into [${res.item.category}]`);
        await refreshBootstrap();
        await loadItems();
        await openInspector(id);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = el("insp-sensitive").checked || !state.aiConfigured;
      }
    });

    el("btn-delete").addEventListener("click", async () => {
      const id = Number(el("insp-id").value);
      if (!window.confirm("Delete this item and its on-disk files permanently?")) {
        return;
      }
      try {
        await apiJson(`/api/items/${id}`, { method: "DELETE" });
        el("inspector").classList.add("hidden");
        state.selectedId = null;
        showToast("Item deleted from disk and index.");
        await refreshBootstrap();
        await loadItems();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("btn-reindex").addEventListener("click", async () => {
      const btn = el("btn-reindex");
      btn.disabled = true;
      try {
        const res = await apiJson("/api/reindex", { method: "POST" });
        const s = res.summary;
        showToast(`Disk sync complete (+${s.added} added, ~${s.updated} updated, -${s.removed} pruned).`);
        await refreshBootstrap();
        await loadItems();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function init() {
    applyAppearance(appearance.theme, appearance.font, false);
    wireEvents();
    try {
      await refreshBootstrap();
      await loadItems();
    } catch (err) {
      showToast(`Startup error: ${err.message}`, true);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
