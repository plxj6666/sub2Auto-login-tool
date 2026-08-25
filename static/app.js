"use strict";

const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));

// ---------- API with token ----------
let API_TOKEN = localStorage.getItem("autoauth_token") || "";

async function api(path, opts = {}) {
  opts.headers = Object.assign({}, opts.headers, { "X-AutoAuth-Token": API_TOKEN });
  if (opts.body && typeof opts.body !== "string") {
    opts.body = JSON.stringify(opts.body);
    opts.headers["Content-Type"] = "application/json";
  }
  const r = await fetch(path, opts);
  if (r.status === 401) {
    showTokenGate();
    throw new Error("unauthorized");
  }
  return r.json();
}

function showTokenGate() {
  $("#token-gate").classList.remove("hidden");
  $("#token-input").focus();
}
$("#token-save").onclick = () => {
  const v = $("#token-input").value.trim();
  if (!v) return;
  API_TOKEN = v;
  localStorage.setItem("autoauth_token", v);
  $("#token-gate").classList.add("hidden");
  boot();
};
$("#token-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("#token-save").click();
});

function toast(msg, ok = true) {
  const el = document.createElement("div");
  el.className = "toast card px-4 py-3 text-sm " + (ok ? "text-emerald-300" : "text-red-300");
  el.style.borderColor = ok ? "#064e3b" : "#7f1d1d";
  el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

// ---------- tabs ----------
$$(".tab-btn").forEach((b) => (b.onclick = () => {
  $$(".tab-btn").forEach((x) => x.classList.remove("active"));
  b.classList.add("active");
  ["accounts", "import", "vault", "tasks", "settings"].forEach((t) =>
    $("#tab-" + t).classList.toggle("hidden", t !== b.dataset.tab));
}));

// ---------- event delegation (no inline handlers) ----------
document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-action]");
  if (!el) return;
  const action = el.dataset.action;
  if (action === "reauth") reauth(el.dataset.id, el);
  else if (action === "del-vault") delVault(el.dataset.email);
  else if (action === "rm-staging") {
    staging.splice(parseInt(el.dataset.idx, 10), 1);
    renderStaging();
  }
});

// ---------- status ----------
async function refreshStatus() {
  try {
    const s = await api("/api/status");
    setDot("#dot-db", s.db);
    setDot("#dot-proxy", !!s.proxy && s.proxy !== "直连");
    $("#proxy-text").textContent = s.proxy ? "代理 " + s.proxy : "代理断开";
    setDot("#dot-chromium", s.chromium);
    setDot("#dot-monitor", s.monitor);
  } catch (e) {
    if (e.message !== "unauthorized") setDot("#dot-db", false);
  }
}
function setDot(sel, ok) {
  $(sel).className = "dot " + (ok ? "dot-ok" : "dot-bad");
}
$("#monitor-pill").onclick = async () => {
  const r = await api("/api/monitor/toggle", { method: "POST" });
  toast(r.enabled ? "监控已开启" : "监控已暂停");
  refreshStatus();
};

// ---------- groups ----------
let groupsCache = [];
async function refreshGroups() {
  const { groups } = await api("/api/groups");
  groupsCache = (groups || []).filter((g) => g.platform === "openai");
  renderGroupPickers();
}
function renderGroupPickers() {
  $$(".group-picker").forEach((el) => {
    const checked = new Set([...el.querySelectorAll("input:checked")].map((i) => i.value));
    el.innerHTML = "";
    groupsCache.forEach((g) => {
      const label = document.createElement("label");
      label.className = "badge badge-src cursor-pointer select-none hover:border-emerald-700 has-[:checked]:bg-emerald-950 has-[:checked]:border-emerald-700 has-[:checked]:text-emerald-300";
      label.style.padding = "6px 12px";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.className = "hidden grp-check";
      input.value = g.id;
      if (checked.has(String(g.id))) input.checked = true;
      label.appendChild(input);
      label.appendChild(document.createTextNode(g.name));
      const count = document.createElement("span");
      count.className = "text-zinc-600 ml-1";
      count.textContent = g.account_count;
      label.appendChild(count);
      el.appendChild(label);
    });
  });
}
function pickedGroups(forKey) {
  const el = document.querySelector(`.group-picker[data-for="${forKey}"]`);
  return el ? [...el.querySelectorAll("input:checked")].map((i) => parseInt(i.value, 10)) : [];
}

// ---------- accounts ----------
let accountsCache = [];
function relTime(iso) {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (!t) return "—";
  const diff = t - Date.now();
  const abs = Math.abs(diff);
  const d = Math.floor(abs / 86400000), h = Math.floor((abs % 86400000) / 3600000);
  const s = d > 0 ? `${d} 天` : `${h} 小时`;
  return diff > 0 ? s + " 后" : s + " 前";
}
function planBadge(plan) {
  const p = (plan || "").toLowerCase() || "free";
  const cls = p.includes("pro") ? "badge-pro" : p.includes("plus") ? "badge-plus" : "badge-free";
  return `<span class="badge ${cls}">${esc(plan || "free")}</span>`;
}
function statusCell(a) {
  if (a.dead) return `<span class="inline-flex items-center gap-2 text-red-400" title="${esc(a.dead_reason || "授权确认失效")}"><span class="dot dot-bad"></span>已失效</span>`;
  if (a.status === "error") return `<span class="inline-flex items-center gap-2 text-red-400"><span class="dot dot-bad"></span>error</span>`;
  if (a.temp_reason) return `<span class="inline-flex items-center gap-2 text-amber-300" title="${esc(a.temp_reason)}"><span class="dot dot-warn"></span>临时挂起</span>`;
  if (a.status === "active") return `<span class="inline-flex items-center gap-2 text-emerald-300"><span class="dot dot-ok"></span>active</span>`;
  return `<span class="text-zinc-500">${esc(a.status)}</span>`;
}
async function refreshAccounts() {
  const { accounts } = await api("/api/accounts");
  accountsCache = accounts || [];
  renderAccounts();
}
function accountRow(a) {
  const email = a.email || "";
  return `<tr>
    <td><input type="checkbox" class="acc-check accent-emerald-500" data-email="${esc(email)}" ${a.has_vault ? "" : "disabled"}></td>
    <td><div class="text-zinc-100">${esc(a.name)}</div><div class="text-xs text-zinc-500">${esc(email)}</div></td>
    <td>${planBadge(a.plan)}</td>
    <td>${statusCell(a)}</td>
    <td class="text-zinc-400">${relTime(a.expires_at)}</td>
    <td class="text-zinc-400">${a.schedulable ? "是" : "否"}</td>
    <td>${a.has_vault ? '<span class="badge badge-vault">已托管</span>' : '<span class="text-zinc-600">—</span>'}</td>
    <td class="text-right">
      <button class="btn" data-action="reauth" data-id="${esc(a.id)}" ${a.has_vault ? "" : "disabled title='凭证库无此账号'"}>${a.dead ? "重试授权" : "重新授权"}</button>
      ${a.dead ? `<div class="text-xs text-red-400/80 mt-1 max-w-52 text-right" style="margin-left:auto">${esc(a.dead_reason || "")}</div>` : ""}
    </td>
  </tr>`;
}
function renderAccounts() {
  const q = $("#account-search").value.trim().toLowerCase();
  const rows = accountsCache.filter((a) => !q || (a.email || "").toLowerCase().includes(q) || (a.name || "").toLowerCase().includes(q));
  $("#account-count").textContent = `共 ${accountsCache.length} 个 OAuth 账号`;

  const byGroup = new Map();
  rows.forEach((a) => {
    const gs = a.groups && a.groups.length ? a.groups : [{ id: 0, name: "未分组" }];
    gs.forEach((g) => {
      if (!byGroup.has(g.id)) byGroup.set(g.id, { name: g.name, accounts: [] });
      byGroup.get(g.id).accounts.push(a);
    });
  });
  const sections = [...byGroup.entries()].sort((x, y) => (x[0] === 0 ? 1 : y[0] === 0 ? -1 : x[0] - y[0]));

  $("#accounts-groups").innerHTML = sections.map(([gid, g]) => `
    <div class="card">
      <div class="flex items-center gap-2.5 px-5 pt-4 pb-1">
        <span class="text-sm font-medium text-zinc-100">${esc(g.name)}</span>
        <span class="badge badge-src">${g.accounts.length}</span>
      </div>
      <div class="overflow-x-auto px-1 pb-2">
        <table>
          <thead><tr>
            <th class="w-8"></th><th>账号</th><th>计划</th><th>状态</th><th>凭证过期</th><th>调度</th><th>托管</th><th class="text-right">操作</th>
          </tr></thead>
          <tbody>${g.accounts.map(accountRow).join("")}</tbody>
        </table>
      </div>
    </div>`).join("") || `<div class="card p-8 text-center text-zinc-600">暂无账号</div>`;
}
async function reauth(id, btn) {
  btn.disabled = true;
  const r = await api(`/api/accounts/${encodeURIComponent(id)}/reauth`, { method: "POST" });
  toast(r.ok ? "已加入授权队列" : r.msg, r.ok);
  setTimeout(() => (btn.disabled = false), 1500);
}
$("#btn-refresh-accounts").onclick = refreshAccounts;
$("#account-search").oninput = renderAccounts;
$("#btn-batch-reauth").onclick = async () => {
  const emails = [...$$(".acc-check:checked")].map((c) => c.dataset.email);
  if (!emails.length) return toast("先勾选已托管的账号", false);
  let n = 0;
  for (const a of accountsCache.filter((x) => emails.includes(x.email))) {
    const r = await api(`/api/accounts/${a.id}/reauth`, { method: "POST" });
    if (r.ok) n++;
  }
  toast(`已加入 ${n} 个授权任务`);
};

// ---------- smart parse ----------
const SMART_DELIMS = ["----", "––––", "——", "---", "--", "｜", "|", "\t", "；", ";", "，", ","];
const isEmailField = (s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const isTotpField = (s) => /^[A-Za-z2-7]{16,64}={0,2}$/.test(s.replace(/\s+/g, ""));

function parseSmartLine(line) {
  const raw = line.trim();
  if (!raw) return null;
  let parts = null;
  for (const d of SMART_DELIMS) {
    if (raw.includes(d)) {
      parts = raw.split(d).map((s) => s.trim()).filter(Boolean);
      if (parts.length >= 2) break;
      parts = null;
    }
  }
  if (!parts) parts = raw.split(/\s+/).filter(Boolean);
  if (parts.length < 3) return { ok: false, reason: "字段不足 3 个", raw };

  let email = "", password = "", totp = "";
  const rest = [...parts];

  const ei = rest.findIndex(isEmailField);
  if (ei >= 0) email = rest.splice(ei, 1)[0];

  for (let i = rest.length - 1; i >= 0; i--) {
    if (isTotpField(rest[i])) {
      totp = rest.splice(i, 1)[0].replace(/\s+/g, "").toUpperCase();
      break;
    }
  }
  if (rest.length) password = rest.shift();

  if ((!email || !password || !totp) && parts.length === 3) {
    email = parts[0];
    password = parts[1];
    totp = parts[2].replace(/\s+/g, "").toUpperCase();
  }

  if (!email || !password || !totp) {
    const missing = [!email && "邮箱", !password && "密码", !totp && "2FA"].filter(Boolean).join("/");
    return { ok: false, reason: `识别不出${missing}`, raw };
  }
  const warn = !isEmailField(email) ? "邮箱格式可疑（缺 @）" : !isTotpField(totp) ? "2FA 格式可疑" : "";
  return { ok: true, email, password, "2fa": totp, warn, raw };
}

function parseSmartInput() {
  return $("#smart-input").value.split("\n").map(parseSmartLine).filter(Boolean);
}

function maskMid(s) {
  if (!s) return "—";
  if (s.length <= 6) return s[0] + "•••";
  return s.slice(0, 4) + "•••" + s.slice(-2);
}

function renderSmartPreview() {
  const parsed = parseSmartInput();
  const box = $("#smart-preview");
  const btn = $("#btn-smart-import");
  if (!parsed.length) {
    box.innerHTML = "";
    btn.disabled = true;
    $("#smart-hint").textContent = "凭证仅保存在本机 data/vault.json（权限 600）";
    return;
  }
  const usable = parsed.filter((p) => p.ok).length;
  btn.disabled = !usable;
  btn.textContent = usable ? `导入并授权（${usable}）` : "导入并授权";
  $("#smart-hint").textContent = `识别 ${parsed.length} 行，可导入 ${usable} 个`;
  box.innerHTML = `<div class="border border-[#1f1f22] rounded-xl overflow-hidden"><table>
    <thead><tr><th class="w-6">#</th><th>邮箱</th><th>密码</th><th>2FA</th><th>状态</th></tr></thead>
    <tbody>${parsed.map((p, i) => p.ok ? `
      <tr>
        <td class="text-zinc-600">${i + 1}</td>
        <td class="text-zinc-200">${esc(p.email)}</td>
        <td class="text-zinc-500">${esc(maskMid(p.password))}</td>
        <td class="text-zinc-500">${esc(maskMid(p["2fa"]))}</td>
        <td>${p.warn ? `<span class="text-amber-300 text-xs">⚠ ${esc(p.warn)}</span>` : '<span class="text-emerald-400 text-xs">✓ 可导入</span>'}</td>
      </tr>` : `
      <tr>
        <td class="text-zinc-600">${i + 1}</td>
        <td colspan="3" class="text-zinc-600 text-xs" title="${esc(p.raw)}">${esc(p.raw.length > 60 ? p.raw.slice(0, 60) + "…" : p.raw)}</td>
        <td><span class="text-red-400 text-xs">✗ ${esc(p.reason)}</span></td>
      </tr>`).join("")}
    </tbody></table></div>`;
}

$("#smart-input").oninput = renderSmartPreview;

$("#btn-smart-import").onclick = async () => {
  const items = parseSmartInput().filter((p) => p.ok).map((p) => ({ email: p.email, password: p.password, "2fa": p["2fa"] }));
  if (!items.length) return;
  await importOAuthAccounts(items, $("#btn-smart-import"));
};

async function importOAuthAccounts(items, btn) {
  btn.disabled = true;
  const origText = btn.textContent;
  btn.textContent = "提交中…";
  try {
    const r = await api("/api/import/oauth", { method: "POST", body: { accounts: items, group_ids: pickedGroups("oauth") } });
    renderResults("#oauth-results", r.results || []);
    const okEmails = (r.results || []).filter((x) => x.ok).map((x) => x.email);
    if (okEmails.length) {
      staging.length = 0; renderStaging();
      $("#smart-input").value = ""; renderSmartPreview();
      $("#oauth-json").value = "";
      startProgress(okEmails);
      refreshAccounts(); refreshVault(); refreshGroups();
    } else {
      toast(r.msg || "导入失败", false);
    }
  } catch (e) {
    if (e.message !== "unauthorized") toast("请求失败：" + e.message, false);
  } finally {
    btn.disabled = false;
    btn.textContent = origText;
  }
}

// ---------- import: manual / json ----------
const staging = [];
$("#btn-oauth-add").onclick = () => {
  const email = $("#oauth-email").value.trim(), password = $("#oauth-password").value, totp = $("#oauth-totp").value.trim();
  if (!email || !password || !totp) return toast("三项都要填", false);
  staging.push({ email, password, "2fa": totp });
  $("#oauth-email").value = $("#oauth-password").value = $("#oauth-totp").value = "";
  renderStaging();
};
function renderStaging() {
  $("#oauth-staging").innerHTML = staging.map((s, i) => `
    <div class="flex items-center justify-between bg-[#0c0c0e] border border-[#1f1f22] rounded-lg px-3 py-2 text-sm">
      <span class="text-zinc-300">${esc(s.email)}</span>
      <button class="text-zinc-600 hover:text-red-400 text-xs" data-action="rm-staging" data-idx="${i}">移除</button>
    </div>`).join("");
}
$("#btn-oauth-import").onclick = async () => {
  let items = [...staging];
  const raw = $("#oauth-json").value.trim();
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      items = items.concat(Array.isArray(parsed) ? parsed : [parsed]);
    } catch (e) { return toast("JSON 解析失败：" + e.message, false); }
  }
  if (!items.length) return toast("没有可导入的账号", false);
  await importOAuthAccounts(items, $("#btn-oauth-import"));
};

function renderResults(sel, results) {
  $(sel).innerHTML = results.map((r) =>
    `<div class="text-xs ${r.ok ? "text-emerald-300" : "text-red-300"}">${r.ok ? "✓" : "✗"} ${esc(r.email)} — ${esc(r.msg)}</div>`
  ).join("");
}

// ---------- import progress ----------
let progressEmails = [];
let progressTimer = null;

function startProgress(emails) {
  progressEmails = emails.map((e) => e.toLowerCase());
  $("#oauth-progress").classList.remove("hidden");
  if (progressTimer) clearInterval(progressTimer);
  renderProgress([]);
  progressTimer = setInterval(updateProgress, 2000);
  updateProgress();
}

async function updateProgress() {
  const { tasks } = await api("/api/tasks");
  const mine = (tasks || []).filter((t) => progressEmails.includes((t.email || "").toLowerCase()));
  renderProgress(mine);
  const done = progressEmails.filter((e) =>
    mine.some((t) => (t.email || "").toLowerCase() === e && t.status !== "running")
  ).length;
  $("#oauth-progress-count").textContent = `${done} / ${progressEmails.length}`;
  $("#oauth-progress-bar").style.width = (progressEmails.length ? (done / progressEmails.length) * 100 : 0) + "%";
  if (done >= progressEmails.length) {
    clearInterval(progressTimer);
    progressTimer = null;
    const failed = mine.filter((t) => t.status === "failed").length;
    $("#oauth-progress-label").textContent = failed ? `完成，${failed} 个失败` : "全部授权成功";
    refreshAccounts();
  }
}

function renderProgress(mine) {
  const byEmail = {};
  mine.forEach((t) => (byEmail[(t.email || "").toLowerCase()] = t));
  $("#oauth-progress-rows").innerHTML = progressEmails.map((e) => {
    const t = byEmail[e];
    let icon = '<span class="text-zinc-600">○</span>', step = "排队中";
    if (t) {
      if (t.status === "running") {
        icon = '<span class="spinner"></span>';
        step = t.logs.length ? t.logs[t.logs.length - 1].replace(/^\d{2}:\d{2}:\d{2} /, "") : "进行中";
      } else if (t.status === "success") {
        icon = '<span class="text-emerald-400">✓</span>'; step = t.result || "成功";
      } else {
        icon = '<span class="text-red-400">✗</span>'; step = t.result || "失败";
      }
    }
    return `<div class="flex items-center gap-2.5 text-sm bg-[#0c0c0e] border border-[#1f1f22] rounded-lg px-3 py-2">
      ${icon}<span class="text-zinc-300">${esc(e)}</span>
      <span class="text-xs text-zinc-500 ml-auto">${esc(step)}</span>
    </div>`;
  }).join("");
}

// ---------- import: json files ----------
function bindImport(kind) {
  $(`#btn-${kind}-import`).onclick = async () => {
    const raw = $(`#${kind}-json`).value.trim();
    if (!raw) return toast("先粘贴或选择文件", false);
    let payload;
    try { payload = JSON.parse(raw); } catch (e) { return toast("JSON 解析失败：" + e.message, false); }
    const r = await api(`/api/import/${kind}`, { method: "POST", body: { data: payload, group_ids: pickedGroups(kind) } });
    renderResults(`#${kind}-results`, r.results || [{ ok: false, email: "", msg: r.msg || "失败" }]);
    refreshAccounts(); refreshGroups();
  };
}
bindImport("sub2api"); bindImport("cpa");
$$(".drop-zone").forEach((z) => {
  const input = z.querySelector("input[type=file]");
  z.onclick = () => input.click();
  z.ondragover = (e) => { e.preventDefault(); z.classList.add("drag"); };
  z.ondragleave = () => z.classList.remove("drag");
  z.ondrop = (e) => { e.preventDefault(); z.classList.remove("drag"); if (e.dataTransfer.files[0]) readFile(e.dataTransfer.files[0], z.dataset.target); };
  input.onchange = () => input.files[0] && readFile(input.files[0], z.dataset.target);
});
function readFile(file, target) {
  const reader = new FileReader();
  reader.onload = () => {
    $(target === "sub2api-file" ? "#sub2api-json" : "#cpa-json").value = reader.result;
    toast("已读取 " + file.name);
  };
  reader.readAsText(file);
}

// ---------- vault ----------
async function refreshVault() {
  const { items } = await api("/api/vault");
  $("#vault-body").innerHTML = (items || []).map((v) => `
    <tr>
      <td class="text-zinc-100">${esc(v.email)}</td>
      <td class="text-zinc-500">••••••••</td>
      <td class="text-zinc-500">••••••</td>
      <td class="text-zinc-500 text-xs">${esc((v.added_at || "").slice(0, 16).replace("T", " "))}</td>
      <td class="text-right"><button class="btn btn-danger" data-action="del-vault" data-email="${esc(v.email)}">删除</button></td>
    </tr>`).join("") || `<tr><td colspan="5" class="text-center text-zinc-600 py-8">凭证库为空</td></tr>`;
}
async function delVault(email) {
  if (!confirm(`删除 ${email} 的凭证？删除后该账号无法自动重授权。`)) return;
  await api("/api/vault/" + encodeURIComponent(email), { method: "DELETE" });
  refreshVault(); refreshAccounts();
}
$("#btn-refresh-vault").onclick = refreshVault;

// ---------- tasks ----------
async function refreshTasks() {
  const { tasks } = await api("/api/tasks");
  $("#tasks-list").innerHTML = (tasks || []).map((t) => {
    const icon = t.status === "running" ? '<span class="spinner"></span>'
      : t.status === "success" ? '<span class="text-emerald-400">✓</span>'
      : '<span class="text-red-400">✗</span>';
    const dur = t.finished_at ? ` · ${((new Date(t.finished_at) - new Date(t.started_at)) / 1000).toFixed(0)}s` : "";
    return `<div class="bg-[#0c0c0e] border border-[#1f1f22] rounded-xl px-4 py-3">
      <div class="flex items-center justify-between">
        <div class="flex items-center gap-3 text-sm">
          ${icon}<span class="text-zinc-100">${esc(t.email)}</span>
          <span class="badge badge-src">${esc(t.source)}</span>
          <span class="text-zinc-600 text-xs">${esc(t.started_at.slice(11, 19))}${dur}</span>
        </div>
        <span class="text-xs ${t.status === "failed" ? "text-red-400" : "text-zinc-500"}">${esc(t.result || t.status)}</span>
      </div>
      ${t.logs.length ? `<details class="logs mt-2"><summary>日志（${t.logs.length}）</summary><pre>${esc(t.logs.join("\n"))}</pre></details>` : ""}
    </div>`;
  }).join("") || `<div class="text-center text-zinc-600 py-8 text-sm">暂无任务</div>`;
}

// ---------- setup & settings ----------
let discoverHandle = { w: null, s: null };

function readDbFields(pfx) {
  return {
    host: $(`#${pfx}-db-host`).value.trim(),
    port: $(`#${pfx}-db-port`).value.trim() || "5432",
    name: $(`#${pfx}-db-name`).value.trim() || "sub2api",
    user: $(`#${pfx}-db-user`).value.trim() || "sub2api",
    pass: $(`#${pfx}-db-pass`).value,
  };
}
function fillDbFields(pfx, d) {
  $(`#${pfx}-db-host`).value = d.host || "";
  $(`#${pfx}-db-port`).value = d.port || "5432";
  $(`#${pfx}-db-name`).value = d.dbname || "sub2api";
  $(`#${pfx}-db-user`).value = d.user || "sub2api";
  $(`#${pfx}-db-pass`).value = "";
  $(`#${pfx}-db-pass`).placeholder = "已通过自动发现获取";
}
function dbPayload(pfx) {
  if (discoverHandle[pfx]) return { discover_handle: discoverHandle[pfx] };
  const f = readDbFields(pfx);
  if (!f.host) return null;
  return { db: f };
}
function showDbResult(pfx, r) {
  const el = $(`#${pfx}-db-result`);
  if (!r) { el.innerHTML = ""; return false; }
  el.innerHTML = r.ok
    ? `<span class="text-emerald-300">✓ 连接成功，sub2api 里有 ${esc(r.account_count)} 个账号</span>`
    : `<span class="text-red-300">✗ ${esc(r.msg)}</span>`;
  return !!r.ok;
}
async function discoverDocker(pfx) {
  showDbResult(pfx, null);
  const r = await api("/api/setup/discover-docker", { method: "POST" });
  if (r.ok) {
    discoverHandle[pfx] = r.handle;
    fillDbFields(pfx, r);
    showDbResult(pfx, { ok: true, account_count: r.account_count });
    toast(`已发现容器 ${r.container}`);
    return true;
  }
  showDbResult(pfx, r);
  return false;
}
async function testDb(pfx) {
  const body = dbPayload(pfx);
  if (!body) return showDbResult(pfx, { msg: "先填主机" }), false;
  const r = await api("/api/setup/test-db", { method: "POST", body });
  return showDbResult(pfx, r);
}

function proxyPayload(pfx) {
  const direct = $(`#${pfx}-proxy-direct`)?.checked;
  if (direct) return "";
  return $(`#${pfx}-proxy-input`).value.trim();
}
function proxyTestBody(pfx) {
  const direct = $(`#${pfx}-proxy-direct`)?.checked;
  if (direct) return { proxy: "" };
  const val = $(`#${pfx}-proxy-input`).value.trim();
  return val ? { proxy: val } : { proxy: "", use_current: true };
}
function renderProxyResult(pfx, html) {
  $(`#${pfx}-proxy-result`).innerHTML = html;
}
async function testProxyLatency(pfx) {
  renderProxyResult(pfx, '<span class="text-zinc-500 text-xs">测试中…</span>');
  const r = await api("/api/setup/test-proxy", { method: "POST", body: proxyTestBody(pfx) });
  if (!r.ok) return renderProxyResult(pfx, `<span class="text-red-300 text-xs">✗ ${esc(r.msg)}</span>`), false;
  if (r.direct) return renderProxyResult(pfx, `<span class="text-zinc-400 text-xs">将使用直连</span>`), true;
  renderProxyResult(pfx, `<span class="text-emerald-300 text-xs">✓ 延迟 ${esc(r.latency_ms)}ms · 出口 IP ${esc(r.exit_ip)}</span>`);
  return true;
}
async function testProxyPurity(pfx) {
  renderProxyResult(pfx, '<span class="text-zinc-500 text-xs">查询中…</span>');
  const r = await api("/api/setup/test-purity", { method: "POST", body: proxyTestBody(pfx) });
  if (!r.ok) return renderProxyResult(pfx, `<span class="text-red-300 text-xs">✗ ${esc(r.msg)}</span>`), false;
  const color = r.level === "good" ? "text-emerald-300 border-emerald-900" : r.level === "warn" ? "text-amber-300 border-amber-900" : "text-red-300 border-red-900";
  renderProxyResult(pfx, `
    <div class="border rounded-xl p-3 proxy-result-card ${color}">
      <div class="text-sm font-medium">${esc(r.verdict)}</div>
      <div class="text-xs mt-1 opacity-80">${esc(r.detail)}</div>
      <div class="text-xs mt-2 text-zinc-500">${esc(r.ip)} · ${esc(r.country)} ${esc(r.region)} ${esc(r.city)} · ${esc(r.isp || r.org || r.asn)}</div>
      <div class="text-xs text-zinc-600 mt-1">hosting=${esc(r.hosting)} proxy=${esc(r.proxy_flag)}</div>
    </div>`);
  return r.level !== "bad";
}

// wizard
let wizardDbOk = false;
$("#w-btn-discover").onclick = async () => { wizardDbOk = await discoverDocker("w"); $("#w-btn-next").disabled = !wizardDbOk; };
$("#w-btn-testdb").onclick = async () => { wizardDbOk = await testDb("w"); $("#w-btn-next").disabled = !wizardDbOk; };
$("#w-btn-next").onclick = () => {
  $("#w-step-1").classList.add("hidden");
  $("#w-step-2").classList.remove("hidden");
  $("#w-step1-dot").querySelector(".dot").className = "dot dot-ok";
  $("#w-step2-dot").querySelector(".dot").className = "dot dot-warn";
};
$("#w-btn-back").onclick = () => {
  $("#w-step-2").classList.add("hidden");
  $("#w-step-1").classList.remove("hidden");
  $("#w-step2-dot").querySelector(".dot").className = "dot dot-off";
};
$("#w-btn-proxy-latency").onclick = () => testProxyLatency("w");
$("#w-btn-proxy-purity").onclick = () => testProxyPurity("w");
$("#w-btn-finish").onclick = async () => {
  const body = dbPayload("w") || {};
  body.proxy = proxyPayload("w");
  const r = await api("/api/setup/save", { method: "POST", body });
  if (r.ok) {
    toast("初始化完成");
    $("#setup-wizard").classList.add("hidden");
    bootMain();
  } else {
    toast(r.msg || "保存失败", false);
  }
};

// settings tab
async function loadSettings() {
  const s = await api("/api/setup/state");
  $("#s-dsn-current").textContent = s.dsn_masked || "未配置";
  $("#s-proxy-current").textContent = s.proxy_set ? s.proxy_masked : "直连";
  $("#s-monitor-interval").textContent = s.monitor_interval;
  $("#s-monitor-switch").classList.toggle("on", !!s.monitor_enabled);
}
$("#s-btn-discover").onclick = () => discoverDocker("s");
$("#s-btn-testdb").onclick = () => testDb("s");
$("#s-btn-save-db").onclick = async () => {
  const body = dbPayload("s");
  if (!body) return showDbResult("s", { msg: "先填主机" });
  const r = await api("/api/setup/save", { method: "POST", body });
  if (r.ok) { toast("连接已保存"); loadSettings(); refreshStatus(); } else toast(r.msg, false);
};
$("#s-btn-proxy-latency").onclick = () => testProxyLatency("s");
$("#s-btn-proxy-purity").onclick = () => testProxyPurity("s");
$("#s-btn-save-proxy").onclick = async () => {
  const direct = $("#s-proxy-direct").checked;
  const val = $("#s-proxy-input").value.trim();
  if (!direct && !val) return toast("填代理地址，或勾选直连", false);
  const r = await api("/api/setup/save", { method: "POST", body: { proxy: proxyPayload("s") } });
  if (r.ok) { toast("代理已保存"); $("#s-proxy-input").value = ""; loadSettings(); refreshStatus(); } else toast(r.msg, false);
};
$("#s-monitor-switch").onclick = async () => {
  const r = await api("/api/monitor/toggle", { method: "POST" });
  $("#s-monitor-switch").classList.toggle("on", r.enabled);
  toast(r.enabled ? "监控已开启" : "监控已暂停");
  refreshStatus();
};

// ---------- boot ----------
async function boot() {
  try {
    const s = await api("/api/setup/state");
    if (!s.initialized) {
      $("#setup-wizard").classList.remove("hidden");
      return;
    }
  } catch (e) {
    if (e.message === "unauthorized") return;
    // older server without setup endpoints: just boot
  }
  bootMain();
}
function bootMain() {
  loadSettings();
  refreshStatus(); refreshGroups(); refreshAccounts(); refreshVault(); refreshTasks();
  setInterval(refreshStatus, 15000);
  setInterval(refreshAccounts, 10000);
  setInterval(refreshTasks, 2000);
  setInterval(refreshGroups, 30000);
}
boot();
