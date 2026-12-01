// MajesticTI check page (TZ §4.4). Talks only to the REST API (F-API-1).
//
// Security: everything that comes from sources or users is inserted with textContent /
// text nodes, never as HTML (NF-S-5). Indicators are shown defanged and are never links;
// only http(s) links to source pages are clickable (NF-S-7).
(function () {
  "use strict";

  // --- strings (one place, so an English UI can be added later: F-UI-5) -----------------

  var T = {
    agg: { malicious: "Вредоносный", unknown: "Неизвестно", benign: "Чистый" },
    aggNote: {
      malicious: "подтверждено источником с высоким доверием",
      unknown: "нет подтверждения вредоносности",
      benign: "объект в вашем allowlist",
    },
    src: {
      malicious: "Вредоносный", suspicious: "Подозрительный", benign: "Чистый",
      unrated: "Без категории", not_found: "Не найден", error: "Ошибка",
      quota_exceeded: "Лимит исчерпан", unsupported: "Не поддерживается", pending: "ожидание…",
    },
    type: {
      ipv4: "IPv4", ipv6: "IPv6", domain: "Домен", url: "URL",
      md5: "MD5", sha1: "SHA-1", sha256: "SHA-256",
    },
    skip: {
      non_public_ip: "частный или служебный IP",
      non_public_domain: "внутренний или служебный домен",
      file_extension_tld: "похоже на имя файла",
      limit: "сверх лимита индикаторов за проверку",
    },
    trust: { high: "высокое", medium: "среднее", low: "информационный" },
    unknownNote: "Не найден в источниках или нет подтверждения — это не означает, что объект безопасен.",
    notFound: "Проверка не найдена. Приватные проверки хранятся в памяти один час и пропадают после перезапуска сервера.",
    failed: "Проверка прервана внутренней ошибкой: часть ответов могла не прийти. Подробности — в логе сервера.",
  };
  var IOC_GROUPS = [
    { key: "malicious", label: "Вредоносных", filter: "Вредоносные", color: "v-malicious" },
    { key: "signals", label: "С сигналами", filter: "С подозрительными сигналами", color: "v-suspicious" },
    { key: "unknown", label: "Неизвестных без сигналов", filter: "Неизвестные без сигналов", color: "v-unknown" },
    { key: "benign", label: "Чистых", filter: "Чистые", color: "v-benign" },
  ];
  var VERDICT_RANK = { malicious: 0, signals: 1, unknown: 2, benign: 3 };

  // --- small helpers ----------------------------------------------------------------------

  function h(tag, attrs) {
    var node = document.createElement(tag);
    var key;
    attrs = attrs || {};
    for (key in attrs) {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key.slice(0, 2) === "on") node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (var i = 2; i < arguments.length; i++) append(node, arguments[i]);
    return node;
  }

  function append(node, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) { child.forEach(function (c) { append(node, c); }); return; }
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }

  function fill(node) {
    node.replaceChildren();
    for (var i = 1; i < arguments.length; i++) append(node, arguments[i]);
    return node;
  }

  function defang(value) {
    return String(value).replace(/^http/i, "hxxp").replace(/^ftp/i, "fxp").split(".").join("[.]");
  }

  function safeUrl(value) {
    // Absolute http(s) links to source pages, or our own pages (e.g. /reports/7).
    try {
      var url = new URL(value, window.location.origin);
      return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
    } catch (e) {
      return null;
    }
  }

  function localTime(iso) {
    var date = new Date(iso);
    return isNaN(date) ? iso : date.toLocaleString("ru-RU", {
      day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit",
    });
  }

  function badge(verdict, label) {
    return h("span", { class: "badge v-" + verdict, text: label || T.src[verdict] || verdict });
  }

  function api(path, options) {
    options = options || {};
    var init = { method: options.method || "GET", headers: { Accept: "application/json" } };
    if (options.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }
    return fetch(path, init).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (data) {
        if (!response.ok) {
          var detail = data && data.detail;
          if (Array.isArray(detail)) detail = detail.map(function (d) { return d.msg; }).join("; ");
          var error = new Error(detail || "Ошибка " + response.status);
          error.status = response.status;
          throw error;
        }
        return data;
      });
    });
  }

  function copyButton(label, value) {
    var button = h("button", { type: "button", class: "btn small", text: label });
    button.addEventListener("click", function (event) {
      event.stopPropagation();
      navigator.clipboard.writeText(value).then(function () {
        button.textContent = "Скопировано";
        setTimeout(function () { button.textContent = label; }, 1200);
      });
    });
    return button;
  }

  function iocKey(ioc) { return ioc.type + ":" + ioc.value; }

  // --- state ------------------------------------------------------------------------------

  var app = {
    root: null,
    checkId: null,
    state: null,
    items: new Map(), // key → {ioc, defanged, aggregate, results: Map(source → result), position}
    sources: new Map(),
    stream: null,
    expanded: new Set(),
    sort: { key: "position", dir: 1 },
    filter: { text: "", type: "", verdict: "" },
    sightings: new Map(),
    pendingFrame: 0,
    seen: new Set(), // blocks already shown: they rise in once, not on every streamed update
    lastVerdict: null,
  };

  function fresh(node, key, delay) {
    if (app.seen.has(key)) return node;
    app.seen.add(key);
    node.classList.add("enter");
    if (delay) node.style.animationDelay = delay + "ms";
    return node;
  }

  function loadSources() {
    if (app.sources.size) return Promise.resolve();
    return api("/api/v1/sources").then(function (list) {
      list.forEach(function (s) { app.sources.set(s.name, s); });
    });
  }

  function sourceTitle(name) {
    var info = app.sources.get(name);
    return info ? info.title : name;
  }

  function expectedSources(ioc) {
    var names = [];
    app.sources.forEach(function (s) {
      if (s.configured && !s.disabled && s.passive && s.supported_types.indexOf(ioc.type) !== -1) {
        names.push(s.name);
      }
    });
    return names;
  }

  function pendingSources(item) {
    if (!app.state || app.state.status !== "running") return [];
    return expectedSources(item.ioc).filter(function (name) { return !item.results.has(name); });
  }

  function verdictGroup(item) {
    var a = item.aggregate;
    if (a.verdict === "unknown" && a.suspicious_sources.length) return "signals";
    return a.verdict;
  }

  // --- loading a check --------------------------------------------------------------------

  function openCheck(checkId) {
    if (app.stream) { app.stream.close(); app.stream = null; }
    app.checkId = checkId;
    app.items = new Map();
    app.filter = { text: "", type: "", verdict: "" };
    app.expanded = new Set();
    app.sightings = new Map();
    app.seen = new Set();
    app.lastVerdict = null;
    app.root.replaceChildren(h("div", { class: "panel empty", text: "Загрузка…" }));
    return loadSources()
      .then(function () { return api("/api/v1/check/" + encodeURIComponent(checkId)); })
      .then(function (state) {
        setState(state);
        renderShell();
        if (state.status === "running") subscribe();
      })
      .catch(function (error) {
        app.root.replaceChildren(
          h("div", { class: "panel" },
            h("div", { class: "alert danger", text: error.status === 404 ? T.notFound : error.message }))
        );
      });
  }

  function setState(state) {
    app.state = state;
    var items = new Map();
    state.iocs.forEach(function (entry, position) {
      var results = new Map();
      entry.results.forEach(function (r) { results.set(r.source, r); });
      items.set(iocKey(entry.ioc), {
        ioc: entry.ioc, defanged: entry.defanged, aggregate: entry.aggregate,
        results: results, position: position,
      });
    });
    app.items = items;
  }

  function subscribe() {
    var stream = new EventSource("/api/v1/check/" + encodeURIComponent(app.checkId) + "/stream");
    app.stream = stream;
    stream.addEventListener("result", function (event) {
      var data = JSON.parse(event.data);
      var item = app.items.get(iocKey(data.result.ioc));
      if (!item) return;
      if (!item.results.has(data.result.source)) app.state.received += 1;
      item.results.set(data.result.source, data.result);
      item.aggregate = data.aggregate;
      scheduleUpdate();
    });
    stream.addEventListener("done", function () {
      stream.close();
      app.stream = null;
      // The final state from the API is authoritative (and has the definitive status).
      api("/api/v1/check/" + encodeURIComponent(app.checkId)).then(function (state) {
        setState(state);
        renderShell();
      });
    });
    stream.onerror = function () {
      if (stream.readyState === EventSource.CLOSED) {
        app.root.prepend(h("div", { class: "alert warn", text: "Поток результатов прервался. Обновите страницу." }));
      }
      // Otherwise EventSource reconnects by itself and resumes via Last-Event-ID.
    };
  }

  function scheduleUpdate() {
    if (app.pendingFrame) return;
    app.pendingFrame = requestAnimationFrame(function () {
      app.pendingFrame = 0;
      updateHeader();
      updateBody();
    });
  }

  // --- rendering: header ----------------------------------------------------------------

  var dom = {};

  function renderShell() {
    var state = app.state;
    var single = state.iocs.length === 1;
    dom.progressBar = h("span");
    dom.progress = h("div", { class: "progress" }, dom.progressBar);
    dom.statusText = h("span");
    dom.status = h("span", { class: "status" }, h("span", { class: "dot" }), dom.statusText);
    dom.answers = h("span");
    dom.failed = h("div", { class: "alert danger", text: T.failed, hidden: true });
    // One IOC: its verdict heads the check panel; many: a title, the table follows.
    dom.hero = single ? h("div", { class: "hero" }) : null;

    var exportBase = "/api/v1/check/" + encodeURIComponent(state.id) + "/export?format=";
    var withTechniques = !single && Array.from(app.items.values()).some(function (item) { return attackView(item).ids.length; });
    var head = h("section", { class: "panel check-panel" },
      dom.progress,
      dom.hero,
      h("div", { class: "check-head" },
        single ? null : h("span", { class: "title", text: state.iocs.length ? "Проверка: " + state.iocs.length + " IOC" : "Проверка" }),
        h("span", { class: "check-meta" },
          h("time", { datetime: state.created_at, text: localTime(state.created_at) }),
          state.case_tag ? h("a", { href: "/case/" + encodeURIComponent(state.case_tag), text: state.case_tag }) : null,
          state.username ? h("span", { text: state.username }) : null,
          state.private ? h("span", { text: "приватная: не сохраняется" }) : null,
          dom.status,
          dom.answers),
        h("span", { class: "spacer" }),
        h("span", { class: "actions" },
          state.iocs.length ? h("a", { class: "btn small", href: exportBase + "csv", download: "", text: "CSV" }) : null,
          state.iocs.length ? h("a", { class: "btn small", href: exportBase + "json", download: "", text: "JSON" }) : null,
          state.iocs.length ? h("a", { class: "btn small", href: exportBase + "md", download: "", text: "Markdown", title: "Для вставки в отчёт" }) : null,
          withTechniques ? h("a", { class: "btn small", href: navigatorUrl(null), download: "", text: "ATT&CK Navigator", title: "Слой с техниками всех индикаторов проверки" }) : null,
          state.iocs.length ? h("button", { type: "button", class: "btn small", text: "Перепроверить без кэша", onclick: recheck }) : null,
          h("button", { type: "button", class: "btn small", text: "Новая проверка", onclick: showInput }))),
      dom.failed,
      renderSkipped(state.skipped));

    dom.body = h("div");
    app.root.replaceChildren(fresh(head, "head"), dom.body);
    if (!state.iocs.length) {
      dom.mode = null;
      dom.body.append(h("div", { class: "panel empty", text: "Индикаторы не найдены во введённом тексте." }));
    } else if (single) {
      dom.mode = "single";
    } else {
      dom.mode = "multi";
      dom.body.append(renderMultiShell());
    }
    updateHeader();
    updateBody();
  }

  function renderSkipped(skipped) {
    if (!skipped || !skipped.length) return null;
    return h("details", { class: "skipped" },
      h("summary", { text: "Не проверялось: " + skipped.length }),
      h("ul", null, skipped.map(function (s) {
        return h("li", null, h("span", { class: "mono", text: defang(s.value) }), ": " + (T.skip[s.reason] || s.reason));
      })));
  }

  function updateHeader() {
    var state = app.state;
    var expected = Math.max(state.expected, state.received);
    var done = state.status !== "running";
    dom.progressBar.style.width = (expected ? (100 * state.received) / expected : 100) + "%";
    dom.progress.classList.toggle("done", done);
    dom.statusText.textContent = state.status === "running" ? "идёт проверка…" : state.status === "failed" ? "прервана" : "готово";
    dom.status.classList.toggle("live", state.status === "running");
    dom.answers.textContent = "ответов источников: " + state.received + " из " + expected;
    dom.failed.hidden = state.status !== "failed";
  }

  function updateBody() {
    if (dom.mode === "single") renderSingle();
    else if (dom.mode === "multi") renderRows();
  }

  // --- rendering: one IOC ---------------------------------------------------------------

  function renderSingle() {
    var item = app.items.values().next().value;
    var a = item.aggregate;
    dom.hero.setAttribute("data-verdict", verdictGroup(item));
    // A preliminary verdict that changes as answers arrive fades into the new one.
    var changed = app.lastVerdict !== null && app.lastVerdict !== a.verdict;
    app.lastVerdict = a.verdict;
    fill(dom.hero,
      h("div", null,
        h("div", { class: "eyebrow hero-eyebrow", text: "Сводный вердикт" }),
        h("div", { class: "hero-verdict" + (changed ? " swap" : ""), text: T.agg[a.verdict] }),
        h("div", { class: "ioc-line" },
          h("span", { class: "ioc-value", text: item.defanged }),
          h("span", { class: "ioc-type", text: T.type[item.ioc.type] }))),
      h("div", { class: "hero-copy" },
        copyButton("Копировать", item.ioc.value),
        copyButton("Копировать defang", item.defanged)),
      renderNotes(item));
    fill(dom.body, renderResults(item));
  }

  function renderNotes(item) {
    // What the verdict rests on, one line each: the reader sees why before the cards.
    var a = item.aggregate;
    var waiting = pendingSources(item).length;
    var notes = [];
    if (waiting) notes.push(h("div", { class: "note", text: "Предварительно: ждём ответа ещё " + waiting + " ист." }));
    if (a.conflict) {
      notes.push(h("div", { class: "note danger", text: "Источники противоречат друг другу: одни считают объект вредоносным, другие — чистым." }));
    }
    if (a.verdict === "malicious" && a.malicious_sources.length) {
      notes.push(h("div", { class: "note danger", text: "Вредоносный по данным: " + a.malicious_sources.map(sourceTitle).join(", ") + "." }));
    }
    if (a.suspicious_sources.length) {
      notes.push(h("div", { class: "note warn", text: "Подозрительные сигналы: " + a.suspicious_sources.map(sourceTitle).join(", ") + "." }));
    }
    if (a.verdict === "unknown" && !waiting) notes.push(h("div", { class: "note", text: T.unknownNote }));
    if (a.allowlisted) notes.push(h("div", { class: "note", text: "Объект в вашем allowlist." }));
    notes.push(renderEnrichment(item));
    notes.push(renderSightings(item));
    return h("div", { class: "hero-notes" }, notes);
  }

  function renderEnrichment(item) {
    var sandboxes = [], techniques = [], cves = [];
    item.results.forEach(function (r) {
      sandboxes = sandboxes.concat(r.sandboxes || []);
      (r.techniques || []).forEach(function (t) { if (techniques.indexOf(t.id) === -1) techniques.push(t.id); });
      (r.cves || []).forEach(function (c) { if (cves.indexOf(c) === -1) cves.push(c); });
    });
    var lines = [];
    if (sandboxes.length) {
      var spread = ["malicious", "suspicious", "benign"].map(function (v) {
        var n = sandboxes.filter(function (r) { return r.verdict === v; }).length;
        return n ? T.src[v].toLowerCase() + " " + n : null;
      }).filter(Boolean);
      lines.push("Песочницы (" + sandboxes.length + "): " + (spread.length ? spread.join(", ") : "без вердиктов, только отчёты") + ".");
    }
    if (techniques.length) {
      lines.push("MITRE ATT&CK: " + techniques.slice(0, 6).join(", ") + (techniques.length > 6 ? " и ещё " + (techniques.length - 6) : "") + ".");
    }
    attackView(item).families.forEach(function (f) {
      lines.push("Семейство по ATT&CK: " + f.name + " — техник: " + f.techniques.length + ".");
    });
    var exploited = cves.filter(function (id) { return cveInfo(id).kev; }).length;
    var nodes = lines.map(function (text) { return h("div", { class: "note", text: text }); });
    if (cves.length) {
      nodes.push(h("div", {
        class: exploited ? "note warn" : "note",
        text: "CVE на хосте: " + cves.length + (exploited ? ", эксплуатируются в атаках (CISA KEV): " + exploited : "") + ".",
      }));
    }
    return nodes.length ? nodes : null;
  }

  function renderSightings(item) {
    // "Seen before" (TZ F-UI-8): loaded once per IOC, rendered into a placeholder.
    var box = h("div", { class: "sightings" });
    var key = iocKey(item.ioc);
    if (!app.sightings.has(key)) {
      app.sightings.set(key, api("/api/v1/ioc/" + encodeURIComponent(item.ioc.value)).catch(function () { return null; }));
    }
    app.sightings.get(key).then(function (data) {
      if (!data) return;
      var previous = data.sightings.filter(function (s) { return s.check_id !== app.checkId; });
      if (!previous.length) return;
      fill(box, "Встречался ранее: ", previous.slice(0, 5).map(function (s) {
        var label = localTime(s.created_at) + (s.case_tag ? ", " + s.case_tag : "") + (s.username ? ", " + s.username : "");
        return h("a", { href: "/check/" + encodeURIComponent(s.check_id), text: label });
      }));
    });
    return box;
  }

  // --- rendering: source results ----------------------------------------------------------
  //
  // Sources that found something get full cards, most dangerous first. Sources with nothing
  // to say ("not found") and those still running are a compact strip; failures are a list
  // with the reason, which an administrator needs to see (network, key, quota).

  var FOUND_RANK = { malicious: 0, suspicious: 1, benign: 2, unrated: 3 };
  var TRUST_RANK = { high: 0, medium: 1, low: 2 };

  function renderResults(item) {
    var found = [], quiet = [], problems = [];
    item.results.forEach(function (result) {
      if (result.verdict in FOUND_RANK) found.push(result);
      else if (result.verdict === "not_found") quiet.push(result);
      else problems.push(result);
    });
    found.sort(function (x, y) {
      var tx = (app.sources.get(x.source) || {}).trust, ty = (app.sources.get(y.source) || {}).trust;
      return FOUND_RANK[x.verdict] - FOUND_RANK[y.verdict] ||
        (TRUST_RANK[tx] || 0) - (TRUST_RANK[ty] || 0) ||
        sourceTitle(x.source).localeCompare(sourceTitle(y.source));
    });
    var byTitle = function (x, y) { return sourceTitle(x.source).localeCompare(sourceTitle(y.source)); };
    quiet.sort(byTitle);
    problems.sort(byTitle);
    var pending = pendingSources(item).sort(function (x, y) { return sourceTitle(x).localeCompare(sourceTitle(y)); });

    return h("div", { class: "results" },
      found.length ? group("Есть данные: " + found.length, h("div", { class: "cards" }, found.map(function (r, i) {
        return fresh(renderCard(r), "card:" + iocKey(r.ioc) + ":" + r.source, Math.min(i, 8) * 60);
      }))) : null,
      renderAttack(item),
      pending.length ? group("Ждём ответа", h("div", { class: "quiet" }, pending.map(function (name) {
        return h("span", { class: "quiet-chip pending", text: sourceTitle(name) });
      }))) : null,
      quiet.length ? group("Нет данных", h("div", { class: "quiet" }, quiet.map(function (r) {
        return h("span", { class: "quiet-chip", title: r.summary || null, text: sourceTitle(r.source) });
      }))) : null,
      problems.length ? group("Не ответили", h("ul", { class: "problems" }, problems.map(function (r) {
        return h("li", null,
          h("span", { class: "src", text: sourceTitle(r.source) }),
          badge(r.verdict),
          r.summary ? h("span", { class: "why", text: r.summary }) : null);
      }))) : null);
  }

  function group(title, content) {
    return h("section", null, h("h3", { class: "group-title", text: title }), content);
  }

  function renderCard(result) {
    var info = app.sources.get(result.source);
    var link = result.evidence_url ? safeUrl(result.evidence_url) : null;
    var details = Object.keys(result.details || {}).filter(function (k) {
      var v = result.details[k];
      return v !== null && v !== "" && !(Array.isArray(v) && !v.length) && !(typeof v === "object" && !Array.isArray(v) && !Object.keys(v).length);
    });
    return h("article", { class: "card", "data-verdict": result.verdict },
      h("div", { class: "card-head" },
        h("span", { class: "card-title", title: sourceTitle(result.source), text: sourceTitle(result.source) }),
        badge(result.verdict)),
      result.summary ? h("div", { class: "card-summary", text: result.summary }) : null,
      result.tags && result.tags.length
        ? h("div", { class: "tags" }, result.tags.map(function (t) { return h("span", { class: "tag", text: t }); }))
        : null,
      result.related && result.related.length ? renderRelated(result.related) : null,
      result.sandboxes && result.sandboxes.length ? renderSandboxes(result.sandboxes) : null,
      result.techniques && result.techniques.length
        ? renderLinks("MITRE ATT&CK", result.techniques.map(function (t) {
          return { text: t.id + (t.name ? " " + t.name : ""), title: t.name, url: attackUrl(t.id) };
        }), 8)
        : null,
      result.cves && result.cves.length ? renderCves(result.cves) : null,
      details.length ? h("details", { class: "details" },
        h("summary", { text: "Подробнее" }),
        h("dl", null, details.map(function (k) {
          return [h("dt", { text: k }), h("dd", { text: formatValue(result.details[k]) })];
        }))) : null,
      h("div", { class: "card-foot" },
        info ? h("span", { text: "доверие: " + (T.trust[info.trust] || info.trust) }) : null,
        h("span", { text: result.from_cache ? "из кэша" : result.latency_ms + " мс" }),
        link ? (new URL(link).origin === window.location.origin
          ? h("a", { href: link, text: "Открыть отчёт" })
          : h("a", { href: link, target: "_blank", rel: "noopener noreferrer", text: "Открыть в источнике ↗" })) : null));
  }

  function renderRelated(related) {
    return h("details", { class: "related", open: related.length <= 3 },
      h("summary", { text: "Связанные объекты: " + related.length + " (не влияют на вердикт)" }),
      h("ul", null, related.map(function (r) {
        return h("li", null,
          badge(r.verdict),
          h("span", { class: "mono", text: defang(r.value) }),
          h("span", { class: "muted", text: r.kind + (r.note ? ", " + r.note : "") }));
      })));
  }

  function renderSandboxes(reports) {
    // Verdicts of sandboxes that analysed the file, as MalwareBazaar relays them. The service's
    // own words stay next to our verdict, so a reader can judge the disagreement themselves.
    var counts = {};
    reports.forEach(function (r) { counts[r.verdict] = (counts[r.verdict] || 0) + 1; });
    var spread = ["malicious", "suspicious", "benign"].filter(function (v) { return counts[v]; })
      .map(function (v) { return T.src[v].toLowerCase() + ": " + counts[v]; });
    return h("details", { class: "sandboxes", open: reports.length <= 6 },
      h("summary", {
        title: "По данным MalwareBazaar; на сводный вердикт не влияют",
        text: "Песочницы: " + reports.length + (spread.length ? " (" + spread.join(", ") + ")" : ""),
      }),
      h("ul", null, reports.map(function (r) {
        var link = r.url && /^https?:\/\//i.test(r.url) ? safeUrl(r.url) : null;
        var verdict = T.src[r.verdict] || r.verdict;
        return h("li", { "data-verdict": r.verdict, title: verdict },
          h("span", { class: "sb-service" },
            h("span", { class: "visually-hidden", text: verdict + ": " }), r.service),
          h("span", { class: "sb-words" },
            r.label ? h("span", { text: r.label }) : null,
            r.family ? h("span", { class: "tag", text: r.family }) : null),
          link ? h("a", { href: link, target: "_blank", rel: "noopener noreferrer", text: "отчёт ↗" }) : h("span"));
      })));
  }

  function renderLinks(title, items, openUpTo) {
    return h("details", { class: "link-list", open: items.length <= openUpTo },
      h("summary", { text: title + ": " + items.length }),
      h("div", { class: "tags" }, items.map(function (item) {
        return item.url
          ? h("a", { class: "tag", href: item.url, target: "_blank", rel: "noopener noreferrer", title: item.title || null, text: item.text })
          : h("span", { class: "tag", text: item.text });
      })));
  }

  var CVE_SHOWN = 8;

  function cveInfo(id) {
    return (app.state && app.state.cve_info && app.state.cve_info[id]) || {};
  }

  function epssText(epss) {
    var percent = epss * 100;
    if (percent < 0.1) return "<0,1%";
    return percent >= 10 ? Math.round(percent) + "%" : percent.toFixed(1).replace(".", ",") + "%";
  }

  function renderCves(list) {
    // Exploited in the wild (CISA KEV) first, then by the chance of exploitation (FIRST EPSS).
    var items = list.slice().sort(function (a, b) {
      var x = cveInfo(a), y = cveInfo(b);
      return (y.kev ? 1 : 0) - (x.kev ? 1 : 0) || (y.epss || 0) - (x.epss || 0) || (a < b ? -1 : a > b ? 1 : 0);
    });
    var exploited = items.filter(function (id) { return cveInfo(id).kev; }).length;
    // A long list shows what matters first; the rest waits behind "ещё N".
    var shown = Math.max(exploited, CVE_SHOWN);
    var rest = items.length > shown + 2 ? items.slice(shown) : [];
    var head = rest.length ? items.slice(0, shown) : items;
    return h("details", { class: "cves", open: items.length <= 10 || exploited > 0 },
      h("summary", { text: "CVE: " + items.length + (exploited ? ", эксплуатируются: " + exploited : "") }),
      cveList(head),
      rest.length ? h("details", { class: "cves-rest" },
        h("summary", { text: "Ещё " + rest.length + " CVE" }), cveList(rest)) : null);
  }

  function cveList(items) {
    return h("ul", null, items.map(function (id) {
        var info = cveInfo(id);
        var url = cveUrl(id);
        return h("li", null,
          url ? h("a", { class: "mono", href: url, target: "_blank", rel: "noopener noreferrer", text: id }) : h("span", { class: "mono", text: id }),
          h("span", { class: "cve-marks" },
            info.kev ? h("span", {
              class: "badge v-malicious",
              title: "В каталоге CISA KEV" + (info.kev_added ? " с " + localDate(info.kev_added) : "") + (info.kev_name ? ": " + info.kev_name : ""),
              text: info.kev_ransomware ? "KEV · вымогатели" : "KEV",
            }) : null,
            info.epss !== undefined && info.epss !== null ? h("span", {
              class: "muted",
              title: "Вероятность эксплуатации в ближайшие 30 дней (FIRST EPSS)",
              text: "EPSS " + epssText(info.epss),
            }) : null));
      }));
  }

  function localDate(iso) {
    var parts = String(iso).split("-");
    return parts.length === 3 ? parts[2] + "." + parts[1] + "." + parts[0] : iso;
  }

  // --- MITRE ATT&CK: techniques of the families sources name (reference data) ----------

  function own(map, key) {
    // Family names are third-party text: "constructor" must not find Object's own.
    return map && Object.prototype.hasOwnProperty.call(map, key) ? map[key] : null;
  }

  function attackView(item) {
    // Same as attack_view() on the server: families ATT&CK knows, techniques sources tie to the
    // IOC (observed), techniques of the families (profile); ids = both, observed first.
    var attack = app.state && app.state.attack;
    var families = [], seen = {}, observed = [], profile = [];
    item.results.forEach(function (r) {
      var names = (r.families || []).concat((r.sandboxes || []).map(function (s) { return s.family; }));
      names.forEach(function (name) {
        var f = name && attack ? own(attack.families, String(name).trim()) : null;
        if (f && !seen[f.id]) { seen[f.id] = true; families.push(f); }
      });
      (r.techniques || []).forEach(function (t) { if (observed.indexOf(t.id) === -1) observed.push(t.id); });
    });
    families.forEach(function (f) {
      f.techniques.forEach(function (t) { if (profile.indexOf(t) === -1) profile.push(t); });
    });
    var ids = observed.concat(profile.filter(function (t) { return observed.indexOf(t) === -1; }));
    return { attack: attack, families: families, observed: observed, ids: ids };
  }

  function navigatorUrl(ioc) {
    return "/api/v1/check/" + encodeURIComponent(app.state.id) + "/navigator" + (ioc ? "?ioc=" + encodeURIComponent(ioc.value) : "");
  }

  function renderAttack(item) {
    var v = attackView(item);
    if (!v.attack || !v.ids.length) return null;
    var byTactic = {};
    v.ids.forEach(function (id) {
      var t = own(v.attack.techniques, id);
      (t ? t.tactics : []).forEach(function (tactic) { (byTactic[tactic] = byTactic[tactic] || []).push(id); });
    });
    var columns = v.attack.tactics.filter(function (t) { return byTactic[t.shortname]; }).map(function (tactic) {
      var ids = byTactic[tactic.shortname];
      return h("div", { class: "tactic" },
        h("div", { class: "tactic-name", text: tactic.name + " · " + ids.length }),
        h("ul", null, ids.map(function (id) {
          var t = own(v.attack.techniques, id);
          var seen = v.observed.indexOf(id) !== -1;
          var url = attackUrl(id);
          var label = id + (t ? " " + t.name : "");
          return h("li", { class: seen ? "observed" : "profile", title: seen ? "Источник связывает технику с индикатором" : "Из профиля семейства в ATT&CK" },
            url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: label }) : label);
        })));
    });
    var families = v.families.map(function (f, i) {
      var url = softwareUrl(f.id);
      return [i ? ", " : null, url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: f.name }) : f.name];
    });
    var tactics = columns.length;
    var summary = (v.families.length ? v.families.map(function (f) { return f.name; }).join(", ") + " · " : "") +
      "техник: " + v.ids.length + (tactics ? ", тактик: " + tactics : "");
    // Context, not the verdict: below the cards, and folded on phones where it is a long column.
    var narrow = window.matchMedia && window.matchMedia("(max-width: 640px)").matches;
    return group("MITRE ATT&CK", h("details", { class: "attack", open: !narrow },
      h("summary", { text: summary }),
      h("div", { class: "attack-head" },
        v.families.length ? h("span", null, "Семейство: ", families, h("span", { class: "muted", text: " — профиль семейства, а не наблюдение в этом образце" })) : null,
        h("span", { class: "attack-legend" },
          v.observed.length ? h("span", { class: "key observed", text: "связана с индикатором" }) : null,
          v.families.length ? h("span", { class: "key profile", text: "профиль семейства" }) : null),
        h("a", { class: "btn small", href: navigatorUrl(item.ioc), download: "", text: "Слой для ATT&CK Navigator", title: "Открыть в ATT&CK Navigator: Open Existing Layer → Upload from local" })),
      columns.length ? h("div", { class: "attack-matrix" }, columns) : null));
  }

  // Links are built only from ids that match their format, never from source text.
  function softwareUrl(id) {
    return /^S\d{4}$/.test(id) ? "https://attack.mitre.org/software/" + id + "/" : null;
  }

  function attackUrl(id) {
    var m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(id);
    return m ? "https://attack.mitre.org/techniques/T" + m[1] + (m[2] ? "/" + m[2] : "") + "/" : null;
  }

  function cveUrl(id) {
    return /^CVE-\d{4}-\d{4,}$/.test(id) ? "https://nvd.nist.gov/vuln/detail/" + id : null;
  }

  function formatValue(value) {
    var text = Array.isArray(value)
      ? value.map(function (v) { return typeof v === "object" ? JSON.stringify(v) : String(v); }).join(", ")
      : typeof value === "object" ? JSON.stringify(value) : String(value);
    return text.length > 400 ? text.slice(0, 400) + "…" : text;
  }

  // --- rendering: many IOCs -------------------------------------------------------------

  function renderMultiShell() {
    var types = [];
    app.items.forEach(function (item) { if (types.indexOf(item.ioc.type) === -1) types.push(item.ioc.type); });
    var distribution = h("div", { class: "ioc-distribution", "aria-hidden": "true" });
    var chips = h("div", { class: "stat-row", role: "group", "aria-label": "Сводка и фильтры по вердиктам" });
    dom.groups = IOC_GROUPS.map(function (group) {
      var segment = h("span", { class: group.color });
      var count = h("span", { class: "v" });
      var button = h("button", {
        type: "button", class: "stat " + group.color,
        onclick: function () {
          setVerdictFilter(app.filter.verdict === group.key ? "" : group.key);
        },
      }, count, h("span", { class: "k", text: group.label }));
      distribution.append(segment);
      chips.append(button);
      return { key: group.key, segment: segment, count: count, button: button };
    });
    dom.search = h("input", { type: "text", placeholder: "Поиск по индикатору", "aria-label": "Поиск" });
    dom.search.addEventListener("input", function () { app.filter.text = dom.search.value.trim().toLowerCase(); renderRows(); });
    dom.type = h("select", { "aria-label": "Тип" },
      h("option", { value: "", text: "Все типы" }),
      types.map(function (t) { return h("option", { value: t, text: T.type[t] || t }); }));
    dom.type.addEventListener("change", function () { app.filter.type = dom.type.value; renderRows(); });
    dom.verdict = h("select", { "aria-label": "Вердикт" },
      h("option", { value: "", text: "Все вердикты" }),
      IOC_GROUPS.map(function (group) {
        return h("option", { value: group.key, text: group.filter });
      }));
    dom.verdict.addEventListener("change", function () { setVerdictFilter(dom.verdict.value); });
    dom.search.value = app.filter.text;
    dom.type.value = app.filter.type;
    dom.verdict.value = app.filter.verdict;
    dom.visibleCount = h("p", { class: "ioc-visible-count" });

    var columns = [
      ["ioc", "Индикатор", ""], ["type", "Тип", "col-type"], ["verdict", "Вердикт", ""],
      ["signals", "Сигналы", ""], ["answers", "Ответы", "col-answers"],
    ];
    dom.headers = columns.map(function (c) {
      var th = h("th", { "data-sort": c[0], class: c[2] || null, scope: "col", text: c[1] });
      th.addEventListener("click", function () {
        app.sort = { key: c[0], dir: app.sort.key === c[0] ? -app.sort.dir : 1 };
        renderRows();
      });
      return th;
    });
    dom.tbody = h("tbody");
    return h("section", { class: "panel multi" },
      distribution, chips,
      h("div", { class: "filters" }, dom.search, dom.type, dom.verdict),
      dom.visibleCount,
      h("div", { class: "table-wrap" },
        h("table", { class: "table" }, h("thead", null, h("tr", null, dom.headers)), dom.tbody)));
  }

  function setVerdictFilter(value) {
    app.filter.verdict = value;
    dom.verdict.value = value;
    renderRows();
  }

  function updateDistribution() {
    var counts = { malicious: 0, signals: 0, unknown: 0, benign: 0 };
    app.items.forEach(function (item) { counts[verdictGroup(item)] += 1; });
    dom.groups.forEach(function (group) {
      var count = counts[group.key];
      var pressed = app.filter.verdict === group.key;
      group.segment.style.flexGrow = count;
      group.count.textContent = count;
      group.button.setAttribute("aria-pressed", String(pressed));
      group.button.disabled = !count && !pressed;
    });
  }

  function sortValue(item, key) {
    switch (key) {
      case "ioc": return item.ioc.value;
      case "type": return item.ioc.type;
      case "verdict": return VERDICT_RANK[verdictGroup(item)];
      case "signals": return -item.aggregate.suspicious_sources.length;
      case "answers": return -item.results.size;
      default: return item.position;
    }
  }

  function renderRows() {
    updateDistribution();
    dom.headers.forEach(function (th) {
      var active = th.getAttribute("data-sort") === app.sort.key;
      th.setAttribute("aria-sort", active ? (app.sort.dir > 0 ? "ascending" : "descending") : "none");
    });
    var f = app.filter;
    var items = Array.from(app.items.values()).filter(function (item) {
      if (f.type && item.ioc.type !== f.type) return false;
      if (f.verdict && verdictGroup(item) !== f.verdict) return false;
      if (f.text && item.ioc.value.indexOf(f.text) === -1 && item.defanged.toLowerCase().indexOf(f.text) === -1) return false;
      return true;
    });
    dom.visibleCount.textContent = "Показано " + items.length + " из " + app.items.size + " IOC";
    items.sort(function (a, b) {
      var x = sortValue(a, app.sort.key), y = sortValue(b, app.sort.key);
      if (x < y) return -app.sort.dir;
      if (x > y) return app.sort.dir;
      return a.position - b.position;
    });
    var rows = [];
    var fromUrl = app.state.from_url || {};
    items.forEach(function (item) {
      var key = iocKey(item.ioc);
      var open = app.expanded.has(key);
      var a = item.aggregate;
      var waiting = pendingSources(item).length;
      var row = h("tr", {
        class: "ioc-row", "aria-expanded": open ? "true" : "false", tabindex: "0",
        "data-verdict": verdictGroup(item),
      },
        h("td", { class: "ioc" }, item.defanged,
          fromUrl[item.ioc.value] ? h("span", { class: "from-url", title: defang(fromUrl[item.ioc.value]), text: "хост из URL" }) : null),
        h("td", { class: "col-type", text: T.type[item.ioc.type] }),
        h("td", null, badge(a.verdict, T.agg[a.verdict] + (waiting ? "…" : ""))),
        h("td", null,
          a.suspicious_sources.length ? h("span", { class: "signals", text: a.suspicious_sources.map(sourceTitle).join(", ") }) : null,
          a.conflict ? h("span", { class: "conflict", text: " противоречие" }) : null),
        h("td", { class: "col-answers", text: item.results.size + (waiting ? " / " + (item.results.size + waiting) : "") }));
      function toggle() {
        if (app.expanded.has(key)) app.expanded.delete(key); else app.expanded.add(key);
        app.seen.delete("detail:" + key); // opened again: rises in again
        renderRows();
      }
      row.addEventListener("click", toggle);
      row.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); toggle(); }
      });
      rows.push(fresh(row, "row:" + key, Math.min(rows.length, 12) * 30));
      if (open) {
        rows.push(fresh(h("tr", { class: "detail" },
          h("td", { colspan: "5" },
            h("div", { class: "detail-head" },
              renderNotes(item),
              h("span", { class: "hero-copy" },
                copyButton("Копировать", item.ioc.value),
                copyButton("Копировать defang", item.defanged))),
            renderResults(item))), "detail:" + key));
      }
    });
    if (!rows.length) {
      rows.push(h("tr", null, h("td", { colspan: "5", class: "empty", text: "Нет индикаторов под выбранные фильтры" })));
    }
    fill(dom.tbody, rows);
  }

  // --- input form -----------------------------------------------------------------------

  function showInput() {
    var panel = document.getElementById("input-panel");
    panel.hidden = false;
    window.scrollTo({ top: 0, behavior: "smooth" });
    document.getElementById("input").focus();
  }

  function startCheck(body) {
    return api("/api/v1/check", { method: "POST", body: body }).then(function (created) {
      var recent = document.getElementById("recent");
      if (recent) recent.hidden = true;      history.pushState({ checkId: created.check_id }, "", "/check/" + created.check_id);
      return openCheck(created.check_id);
    });
  }

  function recheck() {
    var state = app.state;
    var input = state.iocs.map(function (entry) { return entry.ioc.value; }).join("\n");
    startCheck({ input: input, case_tag: state.case_tag, private: state.private, no_cache: true })
      .catch(function (error) { alert(error.message); });
  }

  function bindForm() {
    var form = document.getElementById("check-form");
    if (!form) return;
    var input = document.getElementById("input");
    var submit = document.getElementById("submit");
    var errorBox = document.getElementById("form-error");
    input.addEventListener("keydown", function (event) {
      if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        form.requestSubmit();
      }
    });
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      errorBox.hidden = true;
      submit.disabled = true;
      startCheck({
        input: input.value,
        case_tag: document.getElementById("case-tag").value.trim() || null,
        private: document.getElementById("private").checked,
        no_cache: document.getElementById("no-cache").checked,
      }).catch(function (error) {
        errorBox.textContent = error.message;
        errorBox.hidden = false;
      }).then(function () { submit.disabled = false; });
    });
  }

  // --- own reports ----------------------------------------------------------------------

  var MAX_REPORT_BYTES = 1024 * 1024;

  function bindReportForm() {
    var form = document.getElementById("report-form");
    if (!form) return;
    var errorBox = document.getElementById("report-error");
    var fileInput = document.getElementById("report-file");
    function showError(message) { errorBox.textContent = message; errorBox.hidden = false; }
    fileInput.addEventListener("change", function () {
      var file = fileInput.files[0];
      if (!file) return;
      errorBox.hidden = true;
      if (file.size > MAX_REPORT_BYTES) { showError("Файл больше 1 МБ"); return; }
      var reader = new FileReader();
      reader.onload = function () {
        form.elements.text.value = String(reader.result);
        if (!form.elements.title.value) form.elements.title.value = file.name.replace(/\.[^.]+$/, "");
      };
      reader.readAsText(file);
    });
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      errorBox.hidden = true;
      var button = form.querySelector("button[type=submit]");
      button.disabled = true;
      var value = function (name) { return form.elements[name].value.trim() || null; };
      api("/api/v1/reports", {
        method: "POST",
        body: {
          title: value("title"), source: value("source"), url: value("url"),
          published: value("published"), verdict: form.elements.verdict.value,
          notes: value("notes"), text: form.elements.text.value,
        },
      }).then(function (created) {
        var params = new URLSearchParams({ added: created.report.ioc_count, skipped: created.skipped.length });
        window.location.assign("/reports/" + created.report.id + "?" + params);
      }).catch(function (error) {
        showError(error.message);
        button.disabled = false;
      });
    });
  }

  function showAddedNotice() {
    var box = document.getElementById("report-added");
    var params = new URLSearchParams(window.location.search);
    if (!box || !params.has("added")) return;
    var skipped = Number(params.get("skipped") || 0);
    box.textContent = "Отчёт сохранён. Индикаторов в базе: " + params.get("added") +
      (skipped ? "; не добавлено: " + skipped + " (частные адреса, служебные домены, сверх лимита)" : "") + ".";
    box.hidden = false;
  }

  function bindConfirmations() {
    // CSP forbids inline handlers: forms with a data-confirm button ask here.
    document.querySelectorAll("button[data-confirm]").forEach(function (button) {
      button.form.addEventListener("submit", function (event) {
        if (!window.confirm(button.getAttribute("data-confirm"))) event.preventDefault();
      });
    });
  }

  // --- boot -------------------------------------------------------------------------------

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("time[datetime]").forEach(function (node) {
      node.textContent = localTime(node.getAttribute("datetime"));
    });
    bindForm();
    bindReportForm();
    bindConfirmations();
    showAddedNotice();
    app.root = document.getElementById("result");
    if (!app.root) return;
    window.addEventListener("popstate", function () { location.reload(); });
    var checkId = app.root.getAttribute("data-check-id");
    if (checkId) openCheck(checkId);
  });
})();
