(() => {
  "use strict";

  const search = document.getElementById("report-search");
  const searchRoot = document.getElementById("main");
  const searchStatus = document.getElementById("search-status");
  const searchPrevious = document.getElementById("search-previous");
  const searchNext = document.getElementById("search-next");
  const searchClear = document.getElementById("search-clear");
  const filterButtons = Array.from(document.querySelectorAll(".filter-button"));
  const findingCards = Array.from(document.querySelectorAll("#security-findings .finding"));
  const findingSearch = document.getElementById("finding-search");
  const noFindings = document.getElementById("no-findings");
  const defaultFilter = filterButtons.find((button) => button.classList.contains("active"));
  let activeFilter = defaultFilter.dataset.filter;
  let searchMatches = [];
  let activeSearchIndex = -1;
  let lastSearchQuery = "";
  let searchTimer = 0;
  const detailsOpenedBySearch = new Set();
  const elementsRevealedBySearch = new Set();
  const collapsibleSections = Array.from(
    document.querySelectorAll("details.collapsible-section"),
  );
  const themeMedia = window.matchMedia("(prefers-color-scheme: dark)");

  const applyTheme = (preference) => {
    const normalized = ["system", "light", "dark"].includes(preference) ? preference : "system";
    const resolved = normalized === "system" ? (themeMedia.matches ? "dark" : "light") : normalized;
    document.documentElement.dataset.themePreference = normalized;
    document.documentElement.dataset.theme = resolved;
    document.documentElement.style.colorScheme = resolved;
    const select = document.getElementById("theme-select");
    if (select) select.value = normalized;
  };

  const synchronizeSectionState = (section) => {
    const summary = section.querySelector(":scope > summary");
    if (summary) summary.setAttribute("aria-expanded", String(section.open));
  };
  collapsibleSections.forEach((section) => {
    synchronizeSectionState(section);
    section.addEventListener("toggle", () => synchronizeSectionState(section));
    const summary = section.querySelector(":scope > summary");
    summary?.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      section.open = !section.open;
      synchronizeSectionState(section);
    });
  });
  document.getElementById("expand-all").addEventListener("click", () => {
    collapsibleSections.forEach((section) => {
      section.open = true;
      synchronizeSectionState(section);
    });
  });
  document.getElementById("collapse-all").addEventListener("click", () => {
    collapsibleSections.forEach((section) => {
      section.open = false;
      synchronizeSectionState(section);
    });
  });
  const contentsToggle = document.getElementById("contents-toggle");
  const reportNav = document.querySelector(".report-nav");
  contentsToggle.addEventListener("click", () => {
    const open = reportNav.classList.toggle("contents-open");
    contentsToggle.setAttribute("aria-expanded", String(open));
    contentsToggle.textContent = open ? "Hide contents" : "Show contents";
  });

  const applyFindingFilters = () => {
    const query = findingSearch.value.trim().toLocaleLowerCase();
    let matches = 0;
    findingCards.forEach((item) => {
      const severity = item.dataset.severity;
      const selected = activeFilter === "all" || activeFilter === severity ||
        (activeFilter === "priority" && ["critical", "high"].includes(severity));
      const visible = selected && (!query || item.textContent.toLocaleLowerCase().includes(query));
      item.classList.toggle("hidden", !visible);
      if (visible) matches++;
    });
    noFindings.classList.toggle("hidden", matches > 0 || !findingCards.length);
  };

  findingSearch.addEventListener("input", applyFindingFilters);
  filterButtons.forEach((button) => {
    button.addEventListener("click", () => {
      activeFilter = button.dataset.filter;
      filterButtons.forEach((item) => {
        item.classList.toggle("active", item === button);
        item.setAttribute("aria-pressed", String(item === button));
      });
      applyFindingFilters();
    });
  });
  document.querySelectorAll("[data-activate-finding-filter]").forEach((link) => {
    link.addEventListener("click", () => {
      findingSearch.value = "";
      filterButtons.find((button) => button.dataset.filter === link.dataset.activateFindingFilter)?.click();
      openFragment(link.hash);
    });
  });

  const restoreSearchContext = () => {
    detailsOpenedBySearch.forEach((item) => {
      item.open = false;
    });
    detailsOpenedBySearch.clear();
    elementsRevealedBySearch.forEach((item) => {
      item.classList.add("hidden");
      if (item.matches("[data-cve-detail-row]")) {
        document.querySelector(`[data-cve-expand="${item.id}"]`)?.setAttribute("aria-expanded", "false");
      }
    });
    elementsRevealedBySearch.clear();
  };

  const removeSearchHighlights = () => {
    const parents = new Set();
    document.querySelectorAll("mark[data-report-search-match]").forEach((mark) => {
      const parent = mark.parentNode;
      if (!parent) return;
      parent.replaceChild(document.createTextNode(mark.textContent || ""), mark);
      parents.add(parent);
    });
    parents.forEach((parent) => parent.normalize());
    searchMatches = [];
    activeSearchIndex = -1;
  };

  const updateSearchStatus = () => {
    const hasQuery = Boolean(lastSearchQuery);
    const hasMatches = searchMatches.length > 0;
    searchPrevious.disabled = !hasMatches;
    searchNext.disabled = !hasMatches;
    searchClear.disabled = !hasQuery;
    if (!hasQuery) {
      searchStatus.textContent = "No active search";
    } else if (!hasMatches) {
      searchStatus.textContent = "0 matches";
    } else {
      searchStatus.textContent = `${activeSearchIndex + 1} of ${searchMatches.length} matches`;
    }
  };

  const revealSearchMatch = (mark) => {
    let current = mark.parentElement;
    while (current && current !== searchRoot) {
      if (current.tagName === "DETAILS" && !current.open) {
        current.open = true;
        detailsOpenedBySearch.add(current);
      }
      if (current.classList.contains("hidden")) {
        current.classList.remove("hidden");
        elementsRevealedBySearch.add(current);
      }
      if (current.matches("[data-cve-detail-row]")) {
        document.querySelector(`[data-cve-expand="${current.id}"]`)?.setAttribute("aria-expanded", "true");
      }
      current = current.parentElement;
    }
  };

  const activateSearchMatch = (index) => {
    if (!searchMatches.length) {
      activeSearchIndex = -1;
      updateSearchStatus();
      return;
    }
    activeSearchIndex = (index + searchMatches.length) % searchMatches.length;
    searchMatches.forEach((mark, position) => {
      mark.classList.toggle("active", position === activeSearchIndex);
    });
    const active = searchMatches[activeSearchIndex];
    revealSearchMatch(active);
    active.scrollIntoView({ block: "center", behavior: "auto" });
    updateSearchStatus();
  };

  const searchableTextNodes = () => {
    const nodes = [];
    const walker = document.createTreeWalker(
      searchRoot,
      NodeFilter.SHOW_TEXT,
      {
        acceptNode(node) {
          const parent = node.parentElement;
          if (!parent || !node.nodeValue || !node.nodeValue.trim()) {
            return NodeFilter.FILTER_REJECT;
          }
          if (parent.closest("script, style, noscript, button, input, select, option, textarea, [data-search-ignore]")) {
            return NodeFilter.FILTER_REJECT;
          }
          return NodeFilter.FILTER_ACCEPT;
        },
      },
    );
    let node = walker.nextNode();
    while (node) {
      nodes.push(node);
      node = walker.nextNode();
    }
    return nodes;
  };

  const highlightNodeMatches = (node, query) => {
    const value = node.nodeValue || "";
    const normalized = value.toLocaleLowerCase();
    let cursor = 0;
    let matchAt = normalized.indexOf(query, cursor);
    if (matchAt < 0) return;
    const fragment = document.createDocumentFragment();
    while (matchAt >= 0) {
      fragment.append(document.createTextNode(value.slice(cursor, matchAt)));
      const mark = document.createElement("mark");
      mark.dataset.reportSearchMatch = String(searchMatches.length);
      mark.textContent = value.slice(matchAt, matchAt + query.length);
      fragment.append(mark);
      searchMatches.push(mark);
      cursor = matchAt + query.length;
      matchAt = normalized.indexOf(query, cursor);
    }
    fragment.append(document.createTextNode(value.slice(cursor)));
    node.replaceWith(fragment);
  };

  const performReportSearch = () => {
    restoreSearchContext();
    removeSearchHighlights();
    lastSearchQuery = (search.value || "").trim().toLocaleLowerCase();
    if (!lastSearchQuery) {
      updateSearchStatus();
      return 0;
    }
    searchableTextNodes().forEach((node) => {
      highlightNodeMatches(node, lastSearchQuery);
    });
    if (searchMatches.length) activateSearchMatch(0);
    else updateSearchStatus();
    return searchMatches.length;
  };

  const clearReportSearch = () => {
    window.clearTimeout(searchTimer);
    search.value = "";
    performReportSearch();
  };

  search.addEventListener("input", () => {
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(performReportSearch, 120);
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      clearReportSearch();
      return;
    }
    if (event.key !== "Enter" || !search.value.trim()) return;
    event.preventDefault();
    window.clearTimeout(searchTimer);
    const query = search.value.trim().toLocaleLowerCase();
    if (query !== lastSearchQuery) performReportSearch();
    else activateSearchMatch(activeSearchIndex + (event.shiftKey ? -1 : 1));
  });
  searchPrevious.addEventListener("click", () => activateSearchMatch(activeSearchIndex - 1));
  searchNext.addEventListener("click", () => activateSearchMatch(activeSearchIndex + 1));
  searchClear.addEventListener("click", () => {
    clearReportSearch();
    search.focus();
  });

  window.CSAReportSearch = Object.freeze({
    search(query) {
      search.value = String(query || "");
      return performReportSearch();
    },
    clear: clearReportSearch,
    next() {
      activateSearchMatch(activeSearchIndex + 1);
      return activeSearchIndex;
    },
    previous() {
      activateSearchMatch(activeSearchIndex - 1);
      return activeSearchIndex;
    },
    state() {
      return {
        query: lastSearchQuery,
        matchCount: searchMatches.length,
        activeIndex: activeSearchIndex,
      };
    },
  });

  const themeSelect = document.getElementById("theme-select");
  applyTheme(document.documentElement.dataset.themePreference || "system");
  themeSelect.addEventListener("change", () => {
    applyTheme(themeSelect.value);
    try { sessionStorage.setItem("csa-report-theme", themeSelect.value); } catch (_error) {}
  });
  themeMedia.addEventListener?.("change", () => {
    if (document.documentElement.dataset.themePreference === "system") applyTheme("system");
  });

  document.querySelectorAll("[data-cve-expand]").forEach((button) => {
    button.addEventListener("click", () => {
      const row = document.getElementById(button.dataset.cveExpand);
      if (!row) return;
      const willOpen = row.classList.contains("hidden");
      row.classList.toggle("hidden", !willOpen);
      button.setAttribute("aria-expanded", String(willOpen));
    });
  });

  const details = Array.from(document.querySelectorAll("details"));
  const cveDetailRows = Array.from(document.querySelectorAll("[data-cve-detail-row]"));
  const softwareRows = Array.from(document.querySelectorAll("[data-matrix-row]"));
  const frameworkRows = Array.from(document.querySelectorAll("[data-framework-row]"));
  let previousState = [];
  let previousCveState = [];
  let previousSoftwareState = [];
  let previousFrameworkState = [];
  window.addEventListener("beforeprint", () => {
    previousState = details.map((item) => item.open);
    previousCveState = cveDetailRows.map((item) => item.classList.contains("hidden"));
    previousSoftwareState = softwareRows.map((item) => item.classList.contains("hidden"));
    previousFrameworkState = frameworkRows.map((item) => item.classList.contains("hidden"));
    details.forEach((item) => {
      item.open = true;
      item.classList.add("print-open");
    });
    [...softwareRows, ...cveDetailRows, ...frameworkRows].forEach((item) => item.classList.remove("hidden"));
    findingCards.forEach((item) => item.classList.remove("hidden"));
    noFindings.classList.add("hidden");
  });
  window.addEventListener("afterprint", () => {
    details.forEach((item, index) => {
      item.open = previousState[index];
      item.classList.remove("print-open");
    });
    cveDetailRows.forEach((item, index) => item.classList.toggle("hidden", previousCveState[index]));
    softwareRows.forEach((item, index) => item.classList.toggle("hidden", previousSoftwareState[index]));
    frameworkRows.forEach((item, index) => item.classList.toggle("hidden", previousFrameworkState[index]));
    applyFindingFilters();
  });
  document.getElementById("print-report").addEventListener("click", () => window.print());

  document.querySelectorAll("table.sortable").forEach((table) => {
    table.querySelectorAll(":scope > thead th").forEach((heading, column) => {
      heading.tabIndex = 0;
      heading.title = "Sort table by this column";
      const sort = () => {
        const body = table.querySelector(":scope > tbody");
        if (!body) return;
        const ascending = heading.dataset.direction !== "asc";
        const rows = Array.from(body.rows).filter((row) => !row.hasAttribute("data-cve-detail-row"));
        rows.sort((left, right) => {
          const a = (left.cells[column]?.textContent || "").trim();
          const b = (right.cells[column]?.textContent || "").trim();
          return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" }) * (ascending ? 1 : -1);
        });
        rows.forEach((row) => {
          body.append(row);
          const detail = row.dataset.detailId && document.getElementById(row.dataset.detailId);
          if (detail) body.append(detail);
        });
        table.querySelectorAll(":scope > thead th[aria-sort]").forEach((item) => item.removeAttribute("aria-sort"));
        heading.setAttribute("aria-sort", ascending ? "ascending" : "descending");
        heading.dataset.direction = ascending ? "asc" : "desc";
      };
      heading.addEventListener("click", sort);
      heading.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          sort();
        }
      });
    });
  });

  document.querySelectorAll(".inventory-controls").forEach((controls) => {
    const searchInput = controls.querySelector("[data-inventory-search]");
    const statusSelect = controls.querySelector("[data-inventory-status]");
    const table = controls.nextElementSibling?.querySelector(".inventory-table");
    if (!searchInput || !statusSelect || !table) return;
    const rows = Array.from(table.querySelectorAll("[data-inventory-row]"));
    const filterInventory = () => {
      const query = searchInput.value.trim().toLocaleLowerCase();
      const status = statusSelect.value;
      rows.forEach((row) => {
        const textMatch = !query || row.textContent.toLocaleLowerCase().includes(query);
        const statusMatch = !status || row.dataset.securityStatus === status;
        row.classList.toggle("hidden", !(textMatch && statusMatch));
      });
    };
    searchInput.addEventListener("input", filterInventory);
    statusSelect.addEventListener("change", filterInventory);
  });

  const wireFilter = (buttonSelector, rowSelector, valueAttribute, matcher) => {
    const buttons = Array.from(document.querySelectorAll(buttonSelector));
    const rows = Array.from(document.querySelectorAll(rowSelector));
    buttons.forEach((button) => {
      button.addEventListener("click", () => {
        const value = button.dataset[valueAttribute];
        buttons.forEach((item) => {
          item.classList.toggle("active", item === button);
          item.setAttribute("aria-pressed", String(item === button));
        });
        rows.forEach((row) => row.classList.toggle("hidden", !matcher(row, value)));
      });
    });
  };

  const softwareFilters = Array.from(document.querySelectorAll(".matrix-filter"));
  const softwareSearch = document.getElementById("software-search");
  let softwareFilter = "all-software";
  const matchesSoftware = (row, value) => {
    if (value === "all-software") return true;
    if (value === "vulnerable") return row.dataset.vulnerable === "1";
    if (value === "review-applicability") return Number(row.dataset.review) > 0;
    if (value === "critical" || value === "high") return row.dataset.severity === value;
    if (value === "known-exploited") return Number(row.dataset.kev) > 0;
    if (value === "end-of-support") return row.dataset.eol === "1";
    if (value === "remote-access") return row.dataset.remote === "1";
    return value === "only-differences" && row.dataset.different === "1";
  };
  const filterSoftware = () => {
    const query = softwareSearch?.value.trim().toLocaleLowerCase();
    let matches = 0;
    softwareRows.forEach((row) => {
      const detail = document.getElementById(row.dataset.detailId);
      const matchesSearch = !query || row.textContent.toLocaleLowerCase().includes(query)
        || detail?.textContent.toLocaleLowerCase().includes(query);
      const visible = matchesSearch && matchesSoftware(row, softwareFilter);
      if (visible) matches++;
      row.classList.toggle("hidden", !visible);
      if (!visible && detail) {
        detail.classList.add("hidden");
        row.querySelector("[data-cve-expand]")?.setAttribute("aria-expanded", "false");
      }
    });
    document.getElementById("no-software-matches").classList.toggle("hidden", matches > 0 || !softwareRows.length);
  };
  softwareSearch?.addEventListener("input", filterSoftware);
  softwareFilters.forEach((button) => {
    button.addEventListener("click", () => {
      softwareFilter = button.dataset.matrixFilter;
      softwareFilters.forEach((item) => {
        item.classList.toggle("active", item === button);
        item.setAttribute("aria-pressed", String(item === button));
      });
      filterSoftware();
    });
  });
  document.querySelectorAll("[data-activate-matrix-filter]").forEach((link) => {
    link.addEventListener("click", () => {
      const value = link.dataset.activateMatrixFilter;
      if (softwareSearch) softwareSearch.value = "";
      document.querySelector(`[data-matrix-filter="${value}"]`)?.click();
    });
  });
  wireFilter(".framework-filter", "[data-framework-row]", "frameworkFilter", (row, value) => {
    if (value === "all") return true;
    return row.dataset.framework === value;
  });

  const copyButton = document.getElementById("copy-remediation");
  const copyStatus = document.getElementById("copy-status");
  const remediationMarkdown = () => Array.from(document.querySelectorAll(".remediation-row"))
    .map((row) => {
      const priority = row.cells[0]?.textContent.trim() || "";
      const affected = Array.from(row.querySelectorAll(".affected-endpoints > div"), item => item.textContent.trim());
      const targets = affected.length ? affected.join(", ") : row.dataset.endpoints.split("|").filter(Boolean).join(", ");
      return `## ${priority} - ${row.dataset.owner} - ${row.dataset.action}\nAffected: ${targets}\nReason: ${row.dataset.reason}\nVerification: ${row.dataset.verification}`;
    }).join("\n\n");
  const fallbackCopy = (value) => {
    const area = document.createElement("textarea");
    area.value = value;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.append(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    return copied;
  };
  copyButton.addEventListener("click", async () => {
    const markdown = remediationMarkdown();
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(markdown);
      } else if (!fallbackCopy(markdown)) {
        throw new Error("Clipboard is unavailable");
      }
      copyStatus.textContent = "Remediation list copied as Markdown.";
      window.setTimeout(() => { copyStatus.textContent = ""; }, 3000);
    } catch (_error) {
      copyStatus.textContent = "Clipboard access was blocked by the browser.";
    }
  });

  const openDetailsChain = (target) => {
    const ancestors = [];
    let current = target;
    while (current) {
      if (current.tagName === "DETAILS") ancestors.push(current);
      current = current.parentElement;
    }
    ancestors.reverse().forEach((detailsElement) => {
      detailsElement.open = true;
      if (detailsElement.classList.contains("collapsible-section")) {
        synchronizeSectionState(detailsElement);
      }
    });
  };

  const fragmentTarget = (hash) => {
    if (!hash) return null;
    try {
      return document.querySelector(hash);
    } catch (_error) {
      return null;
    }
  };

  const openFragment = (hash = location.hash) => {
    const target = fragmentTarget(hash);
    if (!target) return;
    if (target.matches("[data-framework-row].hidden")) {
      document.querySelector('[data-framework-filter="all"]')?.click();
    }
    if (target.closest("[data-kind='finding']")?.classList.contains("hidden")) {
      findingSearch.value = "";
      filterButtons.find((button) => button.dataset.filter === "all")?.click();
    }
    const softwareRow = target.closest("[data-matrix-row]");
    if (softwareRow?.classList.contains("hidden")) {
      if (softwareSearch) softwareSearch.value = "";
      softwareFilters.find((button) => button.dataset.matrixFilter === "all-software")?.click();
    }
    if (softwareRow && target === softwareRow) {
      const expand = softwareRow.querySelector("[data-cve-expand]");
      if (expand?.getAttribute("aria-expanded") === "false") expand.click();
    }
    openDetailsChain(target);
    requestAnimationFrame(() => {
      target.scrollIntoView({ block: "start", behavior: "auto" });
    });
  };
  window.addEventListener("hashchange", () => openFragment());
  openFragment();

  const navigation = Array.from(document.querySelectorAll(".report-nav a"));
  navigation.forEach((link) => {
    link.addEventListener("click", (event) => {
      const hash = link.getAttribute("href");
      const target = fragmentTarget(hash);
      if (!target) return;
      event.preventDefault();
      if (hash === "#security-findings") {
        findingSearch.value = "";
        defaultFilter.click();
      }
      openDetailsChain(target);
      history.pushState(null, "", hash);
      requestAnimationFrame(() => {
        target.scrollIntoView({ block: "start", behavior: "smooth" });
        target.setAttribute("tabindex", "-1");
        target.focus({ preventScroll: true });
      });
    });
  });
  const sections = navigation
    .map((link) => document.querySelector(link.getAttribute("href")))
    .filter(Boolean);
  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver((entries) => {
      entries.filter((entry) => entry.isIntersecting).forEach((entry) => {
        navigation.forEach((link) => {
          link.classList.toggle("active", link.getAttribute("href") === `#${entry.target.id}`);
        });
      });
    }, { rootMargin: "-15% 0px -70% 0px" });
    sections.forEach((section) => observer.observe(section));
  }
})();
