/* Сканеры: каталог внешних инструментов и разбор исходников.
   Отдельный файл, чтобы не трогать app.js сверх навигации. */
"use strict";

(function () {
  const $ = (selector) => document.querySelector(selector);
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  };

  const SEV_RU = { high: "высокая", critical: "критично", medium: "средняя", low: "низкая", info: "инфо", error: "высокая", warning: "средняя" };
  const CATEGORY_NOTE = {
    scan: "найти снаружи то, что не закрыто",
    sast: "прочитать код сервиса",
    discover: "найти скрытые ручки и параметры",
    active: "эксплуатация, меняет состояние цели",
    ad: "обвязка турнира: трафик, ферма, скорость",
    defense: "защита: патч, фильтр",
    platform: "свой стенд",
  };

  let CATALOG = null;

  async function api(path, options) {
    const response = await fetch(path, Object.assign({ headers: { "Content-Type": "application/json" } }, options));
    const text = await response.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (error) {
      data = { error: text || "пустой ответ" };
    }
    if (!response.ok && data && !data.error) data.error = "HTTP " + response.status;
    return data;
  }

  function toast(message) {
    if (typeof window.toast === "function") {
      window.toast(message);
      return;
    }
    const box = $("#scan-status");
    if (box) box.textContent = message;
  }

  function base() {
    const input = $("#scan-base");
    return (input && input.value.trim()) || "http://127.0.0.1:8080";
  }

  function allowActive() {
    const box = $("#scan-active");
    return !!(box && box.checked);
  }

  // -------------------------------------------------------------- каталог

  function renderStatus(data) {
    const line = $("#scan-status");
    if (!line) return;
    const active = data.tools.filter((tool) => tool.category === "active").length;
    line.textContent = "найдено " + data.installed + " из " + data.total +
      " · правил разбора исходников: " + data.rules_total +
      (active ? " · эксплуатация: " + active + " инструмент(ов), только в боевом режиме" : "");
  }

  function toolRow(tool) {
    const row = el("div", "scan-tool");
    row.style.cssText = "display:flex;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid rgba(255,255,255,.06)";

    const left = el("div");
    left.style.cssText = "flex:0 0 190px;min-width:0";

    const name = el("a", null, tool.name);
    name.href = tool.url;
    name.target = "_blank";
    name.rel = "noreferrer";
    name.style.cssText = "font-weight:600";
    name.title = tool.url;
    left.appendChild(name);

    const state = el("div", "hint", tool.installed ? (tool.version || "установлен") : "не установлен");
    state.style.cssText = "font-size:11.5px;color:" + (tool.installed ? "#6fd1a8" : "#9aa4b2") + ";margin-top:2px;word-break:break-word";
    left.appendChild(state);

    const mid = el("div");
    mid.style.cssText = "flex:1;min-width:0";
    mid.appendChild(el("div", null, tool.what));
    const ad = el("div", "hint", "A/D: " + tool.ad);
    ad.style.cssText = "font-size:12px;color:#9aa4b2;margin-top:3px";
    mid.appendChild(ad);
    if (!tool.installed && tool.install && tool.install.length) {
      const cmd = el("code", null, tool.install[0].cmd);
      cmd.style.cssText = "display:inline-block;margin-top:6px;font-size:11.5px;word-break:break-all";
      cmd.title = "установка";
      mid.appendChild(cmd);
    }

    const right = el("div");
    right.style.cssText = "flex:0 0 150px;display:flex;flex-wrap:wrap;gap:6px;justify-content:flex-end";
    if (tool.installed && tool.presets.length) {
      tool.presets.forEach((preset) => {
        const button = el("button", "ghost small", preset);
        button.addEventListener("click", () => runTool(tool, preset, button));
        right.appendChild(button);
      });
    } else if (!tool.installed) {
      right.appendChild(el("span", "chip", "нет"));
    } else if (tool.mode === "manual") {
      right.appendChild(el("span", "chip", "ручной"));
    }
    if (tool.mode === "active") {
      right.lastChild && (right.lastChild.title = "меняет состояние цели");
    }

    row.appendChild(left);
    row.appendChild(mid);
    row.appendChild(right);
    return row;
  }

  function renderGroups(data) {
    const host = $("#scanner-groups");
    if (!host) return;
    host.textContent = "";
    const byKey = {};
    data.tools.forEach((tool) => { byKey[tool.key] = tool; });
    data.by_category.forEach((group) => {
      const card = el("div", "card");
      card.style.marginBottom = "14px";
      const head = el("div", "row");
      const title = el("h2", null, group.title);
      title.style.margin = "0";
      head.appendChild(title);
      const spacer = el("div", "spacer");
      head.appendChild(spacer);
      const chip = el("span", "chip", group.installed + "/" + group.tools.length);
      head.appendChild(chip);
      card.appendChild(head);
      const note = el("p", "hint", CATEGORY_NOTE[group.key] || "");
      note.style.margin = "4px 0 6px";
      card.appendChild(note);
      group.tools.forEach((key) => {
        if (byKey[key]) card.appendChild(toolRow(byKey[key]));
      });
      host.appendChild(card);
    });
  }

  async function loadTools() {
    const status = $("#scan-status");
    if (status) status.textContent = "статус: загрузка…";
    const data = await api("/api/tools");
    if (!data || data.error) {
      if (status) status.textContent = "каталог недоступен: " + ((data && data.error) || "нет ответа");
      return;
    }
    CATALOG = data;
    renderStatus(data);
    renderGroups(data);
  }

  // -------------------------------------------------------------- запуск

  function showLog(text) {
    const box = $("#scan-log");
    if (!box) return;
    box.hidden = !text;
    box.textContent = text || "";
  }

  function severityClass(severity) {
    const key = String(severity || "info").toLowerCase();
    if (key === "critical" || key === "high" || key === "error") return "sev-high";
    if (key === "medium" || key === "warning") return "sev-medium";
    return "sev-low";
  }

  function renderFindings(tableId, wrapId, rows) {
    const wrap = $("#" + wrapId);
    const table = $("#" + tableId);
    if (!wrap || !table) return;
    const body = table.querySelector("tbody");
    body.textContent = "";
    if (!rows.length) {
      wrap.hidden = true;
      return;
    }
    wrap.hidden = false;
    rows.forEach((item) => {
      const tr = el("tr");
      const sev = el("td");
      const badge = el("span", "chip " + severityClass(item.severity), SEV_RU[String(item.severity || "").toLowerCase()] || item.severity);
      sev.appendChild(badge);
      tr.appendChild(sev);
      tr.appendChild(el("td", null, item.kind || ""));
      tr.appendChild(el("td", null, item.where || item.file || ""));
      tr.appendChild(el("td", null, item.evidence || item.why || ""));
      const tail = el("td");
      const text = item.patch || item.why || "";
      if (text) {
        const details = el("details");
        details.appendChild(el("summary", null, "закрыть"));
        details.appendChild(el("div", "hint", text));
        tail.appendChild(details);
      }
      tr.appendChild(tail);
      body.appendChild(tr);
    });
  }

  async function runTool(tool, preset, button) {
    if (tool.mode === "active" && !allowActive()) {
      toast(tool.name + ": сначала включите боевой режим — инструмент меняет состояние цели");
      return;
    }
    const label = button.textContent;
    button.disabled = true;
    button.textContent = "…";
    showLog("");
    try {
      const data = await api("/api/tools/run", {
        method: "POST",
        body: JSON.stringify({
          tool: tool.key,
          preset: preset,
          base: base(),
          path: preset === "ad" || preset === "dir" || preset === "lockfile" ? ($("#sast-path") && $("#sast-path").value.trim()) || "." : "",
          allow_active: allowActive(),
          timeout: 90,
        }),
      });
      if (!data) {
        toast(tool.name + ": нет ответа");
        return;
      }
      if (data.error) {
        showLog(data.error + (data.install ? "\n\nустановка:\n" + data.install : ""));
        toast(tool.name + ": " + data.error);
        return;
      }
      const findings = data.findings || [];
      renderFindings("scan-table", "scan-wrap", findings);
      const head = tool.name + " · " + preset + " · " + (data.elapsed || 0) + " с · находок " + findings.length;
      showLog(head + "\n$ " + (data.command || []).join(" ") +
        (data.stderr ? "\n\n" + data.stderr : ""));
      toast(head);
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  }

  // -------------------------------------------------------------- SAST

  function sastRow(item) {
    const tr = el("tr");
    const sev = el("td");
    sev.appendChild(el("span", "chip " + severityClass(item.severity), SEV_RU[item.severity] || item.severity));
    tr.appendChild(sev);
    tr.appendChild(el("td", null, item.kind));
    tr.appendChild(el("td", null, item.file + ":" + item.line));
    const why = el("td", null, item.why);
    why.title = item.snippet || "";
    tr.appendChild(why);
    const tail = el("td");
    const details = el("details");
    details.appendChild(el("summary", null, "патч"));
    const box = el("div", "hint");
    box.appendChild(el("div", null, item.patch || ""));
    if (item.snippet) {
      const code = el("code", null, item.snippet);
      code.style.cssText = "display:block;margin-top:6px;font-size:11.5px;word-break:break-all";
      box.appendChild(code);
    }
    if (item.cwe) box.appendChild(el("div", null, item.cwe + " · уверенность: " + (item.confidence || "средняя")));
    details.appendChild(box);
    tail.appendChild(details);
    tr.appendChild(tail);
    return tr;
  }

  async function runSast(button) {
    const input = $("#sast-path");
    const path = (input && input.value.trim()) || "";
    if (!path) {
      toast("укажите каталог с исходниками сервиса");
      return;
    }
    const label = button.textContent;
    button.disabled = true;
    button.textContent = "разбор…";
    try {
      const data = await api("/api/sast?path=" + encodeURIComponent(path));
      if (!data || data.error) {
        toast("разбор: " + ((data && data.error) || "нет ответа"));
        return;
      }
      const wrap = $("#sast-wrap");
      const table = $("#sast-table");
      const body = table.querySelector("tbody");
      body.textContent = "";
      const rows = data.findings || [];
      if (!rows.length) {
        wrap.hidden = false;
        const tr = el("tr");
        const td = el("td", "empty", "чисто: " + data.files + " файлов, ни одного срабатывания");
        td.colSpan = 5;
        tr.appendChild(td);
        body.appendChild(tr);
      } else {
        wrap.hidden = false;
        rows.forEach((item) => body.appendChild(sastRow(item)));
      }
      const high = (data.by_severity || {}).high || 0;
      toast("разбор: " + rows.length + " находок, высоких " + high + ", файлов " + data.files);
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  }

  // -------------------------------------------------------------- старт

  function init() {
    const refresh = $("#scanners-refresh");
    if (refresh) refresh.addEventListener("click", loadTools);
    const run = $("#sast-run");
    if (run) run.addEventListener("click", () => runSast(run));
    const path = $("#sast-path");
    if (path) {
      path.addEventListener("keydown", (event) => {
        if (event.key === "Enter") runSast($("#sast-run"));
      });
    }
    loadTools();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
