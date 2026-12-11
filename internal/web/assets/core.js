// --- Общее для обеих сборок: выбор интерфейса и вкладки (чтение — не
// мутация), поэтому этот блок вне read-only-гейта шаблона. ---

const ifaceIDs = Array.from(document.querySelectorAll(".iface"), button => button.dataset.iface);
function ifaceFromHash() {
  const id = location.hash.slice(1);
  return ifaceIDs.includes(id) ? id : ifaceIDs[0];
}

const state = {
  iface: ifaceFromHash(),
  selection: 0,
  tab: "peers",
  // Кэш умолчаний текущего интерфейса: используется и модалкой правки пира
  // (плейсхолдеры наследования), и вкладкой «Умолчания». null — «не
  // загружены» ИЛИ «протухли» (после смены интерфейса или сохранения
  // умолчаний) — оба места сами перезапрашивают их лениво при следующем
  // обращении, см. openEdit/loadDefaultsTab.
  defaults: null,
  // Подстрока фильтра списка пиров. Живёт в state, а не читается из поля по
  // месту, ровно по одной причине: автообновление раз в 10 секунд
  // перерисовывает строки, и фильтр обязан пережить перерисовку.
  query: "",
  peerFilter: "all",
  // Время последнего УСПЕШНОГО ответа сервера, unix-секунды. Отдельно от
  // «когда мы в последний раз спрашивали»: человеку важно, насколько свежи
  // цифры перед ним, а не насколько усердно панель их запрашивает.
  updatedAt: 0,
  peersRequest: 0,
  summaryRequest: 0,
  peersApplied: 0,
  summaryApplied: 0,
  defaultsRequest: 0,
  manageRequest: 0,
  pendingRequest: 0,
};

function apiURL(path, iface = state.iface) {
  return "/api/ifaces/" + encodeURIComponent(iface) + path;
}

async function copyText(text) {
  if (!navigator.clipboard || !navigator.clipboard.writeText) {
    throw new Error("Буфер обмена доступен при открытии панели через HTTPS.");
  }
  await navigator.clipboard.writeText(text);
}

function responseError(status, text) {
  let cause = text.trim();
  try {
    const parsed = JSON.parse(text);
    cause = typeof parsed?.error === "string" ? parsed.error : "";
  } catch { /* Plain-text errors from auth or the proxy. */ }
  if (cause.startsWith("<")) cause = "";
  const err = new Error(cause ? status + " — " + cause.slice(0, 1000) : String(status));
  err.status = status;
  return err;
}

// api — тонкая обёртка над fetch с телом JSON и разбором ошибок панели:
// обработчики отвечают {"error":"текст"} на 4xx (writeError, internal/web/
// server.go), и этот текст обязан дойти до человека дословно (constraint 6
// брифа задачи 11), а не потонуть в «что-то пошло не так».
async function api(method, path, body, iface = state.iface) {
  const r = await fetch(apiURL(path, iface), {
    method, cache: "no-store",
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  if (!r.ok) throw responseError(r.status, text);
  return text ? JSON.parse(text) : {};
}

// showToast — общий механизм всплывающих сообщений (задача 6, заменяет
// прежнюю единственную строку #err под шапкой). Ошибка живёт заметно дольше
// успеха: её нужно успеть прочитать и осмыслить, тогда как успех — это лишь
// подтверждение, что задуманное произошло, и глаза уже вернулись к таблице.
// MAX_TOASTS — защита от бесконечного накопления при череде быстрых ошибок
// (например, потерянная сеть и повторные попытки пользователя): старейший
// тост убирается принудительно, не дожидаясь своего таймера.
const MAX_TOASTS = 4;
function showToast(text, kind) {
  const box = document.getElementById("toasts");
  while (box.children.length >= MAX_TOASTS) box.firstChild.remove();
  const el = document.createElement("div");
  el.className = "toast " + (kind || "err");
  el.textContent = text;
  el.title = "Нажмите, чтобы закрыть";
  el.onclick = () => el.remove();
  box.append(el);
  setTimeout(() => el.remove(), kind === "ok" ? 3000 : 8000);
}

// showErr — сохраняет дословность текста ошибки панели (constraint 6 брифа
// задачи 11): сервер отвечает {"error":"текст"}, и этот текст обязан дойти
// до человека как есть, без превращения в общее «что-то пошло не так».
function showErr(e) { showToast("Ошибка: " + e.message, "err"); }

function markActive() {
  document.querySelectorAll(".iface").forEach(b => {
    const active = b.dataset.iface === state.iface;
    b.classList.toggle("active", active);
    b.setAttribute("aria-pressed", String(active));
  });
  document.querySelectorAll("#tabs [data-tab]").forEach(b => {
    const active = b.dataset.tab === state.tab;
    b.classList.toggle("active", active);
    b.setAttribute("aria-pressed", String(active));
  });
  document.querySelectorAll("section[data-tab]").forEach(s => {
    s.hidden = s.dataset.tab !== state.tab;
  });
}

// switchIface — ЕДИНСТВЕННОЕ место, что означает «сменить интерфейс».
// Раньше клик по кнопке интерфейса и hashchange (кнопки «назад»/«вперёд»
// браузера) дублировали одну и ту же последовательность шагов каждый сам
// по себе, и hashchange-путь забыл один из них (находка ревью задачи 11) —
// вкладка «Умолчания» оставалась заполненной значениями СТАРОГО интерфейса
// после навигации по истории, и «Сохранить» тихо улетало не туда. Общая
// функция делает такое расхождение невозможным структурно: обоим путям
// физически нечем отличаться, кроме способа, которым они её вызывают.
function switchIface(id) {
  state.iface = id;
  state.selection++;
  state.defaults = null; // умолчания у каждого интерфейса свои
  state.updatedAt = 0;
  window.__peers = [];
  window.closeInterfaceDialogs?.();
  renderRows();
  if (typeof renderDraftSources === "function") renderDraftSources();
  renderUpdated();
  clearSummary();
  markActive();
  refresh();
  refreshSummary(); // сводка привязана к интерфейсу так же, как список пиров
  // loadDefaultsTab существует только в полной сборке (см. defaults.js,
  // внутри read-only-гейта шаблона) — typeof вместо прямого вызова, чтобы
  // read-only сборка не падала ReferenceError, если вкладка «Умолчания»
  // всё-таки была активна (в ней самой её нет, но защита дешёвая).
  if (state.tab === "defaults" && typeof loadDefaultsTab === "function") loadDefaultsTab();
  // «Интерфейсы» (задача 10) — тот же приём typeof: loadManageTab существует
  // только в полной сборке (manage.js — внутри гейта not .ReadOnly), а
  // этот код общий для обеих. Без guard'а read-only сборка упала бы
  // ReferenceError при заходе по хэшу истории на несуществующую вкладку.
  if (state.tab === "manage" && typeof loadManageTab === "function") loadManageTab();
}

document.getElementById("ifaces").addEventListener("click", e => {
  const b = e.target.closest(".iface");
  if (!b || b.dataset.iface === state.iface) return;
  location.hash = b.dataset.iface;
  switchIface(b.dataset.iface);
});

// #tabs целиком отсутствует в read-only разметке (см. комментарий у нав
// выше) — опциональная цепочка на случай отсутствия элемента.
document.getElementById("tabs")?.addEventListener("click", e => {
  const b = e.target.closest("[data-tab]");
  if (b) selectTab(b.dataset.tab);
});

function selectTab(tab) {
  state.tab = tab;
  markActive();
  if (state.tab === "defaults" && typeof loadDefaultsTab === "function") loadDefaultsTab();
  // «Интерфейсы» (задача 10) — тот же приём typeof: loadManageTab существует
  // только в полной сборке (manage.js — внутри гейта not .ReadOnly), а
  // этот код общий для обеих. Без guard'а read-only сборка упала бы
  // ReferenceError при заходе по хэшу истории на несуществующую вкладку.
  if (state.tab === "manage" && typeof loadManageTab === "function") loadManageTab();
  if (state.tab === "junktune" && typeof loadJunkTuneTab === "function") loadJunkTuneTab();
  if (typeof renderDraftSources === "function") renderDraftSources();
}

// Переключение назад/вперёд в истории браузера должно возвращать и вид
// панели — иначе «сохранить вкладку в закладке» (константа 5 брифа) была бы
// правдой только для первого перехода, а не для навигации по истории.
// location.hash = ... в switchIface выше сама порождает hashchange, но
// асинхронно (следующей задачей): к моменту, когда браузер её доставит,
// state.iface уже равен id, и условие ниже эту повторную доставку отсеет —
// двойного refresh() на обычный клик не будет.
window.addEventListener("hashchange", () => {
  const id = ifaceFromHash();
  if (id !== state.iface) switchIface(id);
});

// --- Общее для обеих сборок: сводка по интерфейсу, список пиров и их
// обновление. ---

const ICON_COPY = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"></rect><path d="M5 15V5a2 2 0 012-2h8"></path></svg>';
const ICON_CLOCK = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"></circle><path d="M12 7v5l3 2"></path></svg>';

const fmtBytes = n => {
  if (!n) return "—";
  const u = ["Б","КБ","МБ","ГБ","ТБ"];
  let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + " " + u[i];
};
const fmtAgo = ts => {
  if (!ts) return null;
  const s = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (s < 60) return s + " с назад";
  if (s < 3600) return Math.floor(s / 60) + " мин назад";
  if (s < 86400) return Math.floor(s / 3600) + " ч назад";
  return Math.floor(s / 86400) + " дн назад";
};
const esc = s => String(s).replace(/[&<>"]/g, c =>
  ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;" }[c]));
// Русское склонение числительного: «1 пир», «2 пира», «5 пиров». Плитка
// сводки печатает число и слово рядом, и «3 пиров» в ней читается как
// опечатка панели, а не как состояние сервера.
const plural = (n, one, few, many) => {
  const d = n % 10, dd = n % 100;
  if (d === 1 && dd !== 11) return one;
  if (d >= 2 && d <= 4 && (dd < 12 || dd > 14)) return few;
  return many;
};

// --- Сводка по интерфейсу ---

// Сводка живёт отдельным запросом от списка пиров: у них разная цена и
// разный смысл отказа. Ошибка сводки не должна прятать список — поэтому её
// отказ гасит блок сводки (пустой блок скрыт правилом :empty), а не уводит
// всю страницу в общую строку ошибки.
async function refreshSummary() {
  const request = ++state.summaryRequest;
  const {selection} = state;
  try {
    const s = await api("GET", "/summary");
    if (selection !== state.selection || request < state.summaryApplied) return;
    state.summaryApplied = request;
    renderSrvLine(s);
    renderKPIs(s);
    renderMimicryWarn(s);
    renderIfaceWarn(s);
    renderDPIWarn(s);
  } catch (e) {
    if (selection !== state.selection || request < state.summaryApplied) return;
    state.summaryApplied = request;
    clearSummary();
    document.getElementById("srvline").textContent = "Сводка недоступна: " + e.message;
  }
}

function clearSummary() {
  for (const id of ["srvline", "kpis", "mimicrywarn", "ifacewarn", "dpiwarn"]) {
    const el = document.getElementById(id);
    if (el) el.textContent = "";
  }
}

// renderMimicryWarn — раздел 5.6 спеки 2026-08-25 (задача 5). Текст берётся
// как есть: summary.mimicry_mismatch уже составлен на сервере (issuer.
// mimicryMismatch) и называет порт, профиль и что делать — пересобирать его
// здесь смысла нет. Пусто — ничего не показываем, #mimicrywarn:empty гасит
// блок сама.
function renderMimicryWarn(s) {
  document.getElementById("mimicrywarn").textContent = s.mimicry_mismatch || "";
}

// renderIfaceWarn — summary.config_warnings (issuer.interfaceWarnings) по
// строке на нарушение; textContent, а не innerHTML: текст содержит значения
// из серверного конфига.
function renderIfaceWarn(s) {
  const w = s.config_warnings || [];
  document.getElementById("ifacewarn").textContent =
    w.map(x => "Конфиг сервера: " + x).join("\n");
}

function renderDPIWarn(s) {
  const el = document.getElementById("dpiwarn");
  if (!el) return;
  const w = s.dpi_warnings || [];
  el.textContent = w.map(x => "Диагностика сети: " + x).join("\n");
}


function renderSrvLine(s) {
  const key = s.public_key || "";
  // Ключ показываем сокращённым — целиком он в строку не влезает и вытесняет
  // всё остальное, — но КОПИРУЕТСЯ полный: сокращение здесь для глаза, а в
  // буфер человеку нужно то, что вставится в конфиг.
  const short = key.length > 20 ? key.slice(0, 8) + "…" + key.slice(-8) : key;
  document.getElementById("srvline").innerHTML =
      '<span>устройство <span class="mono v">' + esc(s.interface) + '</span></span>'
    + '<span>udp/<span class="mono v">' + esc(s.listen_port) + '</span></span>'
    + (s.mtu ? '<span>MTU <span class="mono num v">' + esc(s.mtu) + '</span></span>' : "")
    // Версия бинаря — единственное поле сводки, которое сервер вправе не
    // отдать (пустая строка при отказе Runner.Version, см. issuer.Summary).
    // Показываем плитку, только если оно непустое: пустое место в строке
    // честнее слова вроде "неизвестно", которое ничего не значит оператору.
    + (s.version ? '<span>версия <span class="mono v">' + esc(s.version) + '</span></span>' : "")
    + (key
        ? '<span class="keybox">ключ <span class="mono v">' + esc(short) + '</span>'
          + '<button class="copykey" title="скопировать публичный ключ сервера" '
          + 'data-key="' + esc(key) + '">' + ICON_COPY + '</button></span>'
        : "");
}

document.getElementById("srvline").addEventListener("click", async e => {
  const b = e.target.closest(".copykey");
  if (!b) return;
  try {
    // navigator.clipboard существует только в защищённом контексте (https
    // или localhost). Панель наружу опубликована через прокси с TLS, но
    // открытая по http на голом адресе она обязана сказать, почему копия не
    // получилась, а не сделать вид, что скопировала.
    await copyText(b.dataset.key);
    b.classList.add("ok");
    setTimeout(() => b.classList.remove("ok"), 1200);
  } catch (err) { showErr(err); }
});

function syncFilterKPIs() {
  document.querySelectorAll(".kpi-filter").forEach(tile => {
    const active = tile.dataset?.kpiFilter === state.peerFilter;
    tile.classList?.toggle?.("active", active);
    tile.setAttribute?.("aria-pressed", String(active));
  });
}

function applyPeerFilter(next) {
  state.peerFilter = next || "all";
  if (peerFilter) peerFilter.value = state.peerFilter;
  syncFilterKPIs();
  renderRows();
}

function renderKPIs(s) {
  const pct = s.peers_total ? Math.round(s.peers_online / s.peers_total * 100) : 0;
  // Плитка печатает число крупно, а единицу мелко — отсюда разбор готовой
  // строки fmtBytes по пробелу вместо второй копии той же арифметики.
  // fmtBytes(0) отдаёт "—" без пробела, поэтому единица может отсутствовать.
  const tx = fmtBytes(s.tx_bytes).split(" ");
  const stale = s.peers_stale;
  const liveActive = state.peerFilter === "live";
  const attnActive = state.peerFilter === "attention";
  document.getElementById("kpis").innerHTML =
      '<div class="kpi kpi-filter' + (liveActive ? " active" : "") + '" data-kpi-filter="live" role="button" tabindex="0" aria-pressed="' + liveActive + '" title="Фильтровать активные подключения"><div class="kpi-cap">Активные подключения</div>'
    + '<div class="kpi-val"><b>' + s.peers_online + '</b><span>из ' + s.peers_total + '</span></div>'
    + '<div class="meter"><i style="width:' + pct + '%"></i></div></div>'

    + '<div class="kpi"><div class="kpi-cap">Отдано за аптайм</div>'
    + '<div class="kpi-val"><b>' + esc(tx[0]) + '</b><span>' + esc(tx[1] || "") + '</span></div>'
    + '<div class="kpi-sub">принято ' + esc(fmtBytes(s.rx_bytes)) + '</div></div>'

    + '<div class="kpi"><div class="kpi-cap">Последнее рукопожатие</div>'
    + '<div class="kpi-text">' + esc(fmtAgo(s.last_handshake) || "—") + '</div>'
    + '<div class="kpi-sub">' + esc(s.last_handshake_peer || "—") + '</div></div>'

    + '<div class="kpi kpi-filter' + (attnActive ? " active" : "") + '" data-kpi-filter="attention" role="button" tabindex="0" aria-pressed="' + attnActive + '" title="Фильтровать подключения без свежей связи"><div class="kpi-cap">Без связи дольше суток</div>'
    + '<div class="kpi-val"><b' + (stale ? ' class="warn"' : "") + '>' + stale + '</b>'
    + '<span>' + plural(stale, "подключение", "подключения", "подключений") + '</span></div>'
    + '<div class="kpi-sub">' + (stale ? ICON_CLOCK + "стоит проверить" :
      s.peers_never ? "Без первого хендшейка: " + esc(s.peers_never) : "Нет пиров в этой категории") + '</div></div>';
}

const kpisEl = document.getElementById("kpis");
kpisEl.addEventListener("click", e => {
  const tile = e.target?.closest?.(".kpi-filter");
  if (!tile) return;
  const target = tile.dataset?.kpiFilter;
  if (!target) return;
  applyPeerFilter(state.peerFilter === target ? "all" : target);
});
kpisEl.addEventListener("keydown", e => {
  if (e.key !== "Enter" && e.key !== " ") return;
  const tile = e.target?.closest?.(".kpi-filter");
  if (!tile) return;
  e.preventDefault?.();
  const target = tile.dataset?.kpiFilter;
  if (target) applyPeerFilter(state.peerFilter === target ? "all" : target);
});

// --- Список пиров ---

// Пороги дублируют issuer.OnlineWindow и issuer.StaleAfter (180 секунд и 24
// часа): сервер считает ими плитки сводки, браузер — подписи строк, и
// разъехаться им нельзя. Дубль осознанный — тащить два числа через API ради
// устранения дубля значило бы завести поля, которые больше никто не читает.
const ONLINE_WINDOW = 180, STALE_AFTER = 86400;

// peerState — единственное место, где состояние пира получает имя и цвет.
// «Никогда» подсвечивается намеренно и отдельно от «нет связи»: это
// единственный видимый симптом клиента со старой версией AWG, отбрасывающей
// поля v3, — то есть не «давно не заходил», а «не смог подключиться ни разу».
function peerState(p) {
  if (!p.enabled) return { key: "off", label: "выключен" };
  if (p.never_connected) return { key: "never", label: "Без подключения" };
  const age = Math.floor(Date.now() / 1000) - p.last_handshake;
  if (age <= ONLINE_WINDOW) return { key: "live", label: "Активно" };
  // Строго "больше", а не "не меньше": сервер (internal/issuer/summary.go,
  // summarize) относит пира к peers_stale по условию LastHandshake <
  // staleBefore, то есть тоже строго. Граница обязана совпадать буквально —
  // иначе ровно на 86400-й секунде плитка сводки «Без связи дольше суток» и
  // чип строки этого же пира противоречили бы друг другу.
  if (age > STALE_AFTER) return { key: "stale", label: "Давно без связи" };
  return { key: "wait", label: "Нет свежей связи" };
}

// Фильтр поиска: по имени и по адресу — по тому же, что человек видит в
// первой колонке. Регистр не важен, подстрока — не префикс: «11.0.6» должно
// находить «10.11.0.6».
function matchesQuery(p) {
  if (!state.query) return true;
  return (p.name + " " + p.address).toLowerCase().includes(state.query);
}

// renderRows отделена от refresh() намеренно: перерисовать список по нажатию
// буквы в поиске нужно без запроса на сервер, а по таймеру — только после
// ответа. Обе точки рисуют одно и то же одним кодом.
function renderRows() {
  window.renderConnectionStatus?.();
  const all = window.__peers || [];
  const peers = all.filter(p => {
    if (!matchesQuery(p)) return false;
    if (state.peerFilter === "all") return true;
    const key = peerState(p).key;
    if (state.peerFilter === "attention") return key !== "live" && key !== "off";
    return state.peerFilter === key;
  });
  const countEl = document.getElementById("peercount");
  if (countEl) {
    if (!all.length) {
      countEl.textContent = "";
    } else if (peers.length !== all.length || state.query || state.peerFilter !== "all") {
      countEl.textContent = "Показано " + peers.length + " из " + all.length;
    } else {
      countEl.textContent = all.length + " " + plural(all.length, "подключение", "подключения", "подключений");
    }
  }
  const tb = document.getElementById("rows");
  const focused = document.activeElement;
  const control = focused?.dataset;
  const cols = document.querySelectorAll("thead th").length || 5;
  if (!peers.length) {
    const filtered = Boolean(state.query || state.peerFilter !== "all");
    tb.innerHTML = '<tr><td class="empty" colspan="' + cols + '">'
      + (filtered
          ? 'Подходящих подключений нет. <button type="button" class="link-btn" data-reset-filter="1">Сбросить фильтр</button>'
          : "Подключений пока нет.")
      + '</td></tr>';
    if (control?.id) document.getElementById("search").focus();
    return;
  }
  const renderRow = p => {
    const st = peerState(p);
    const hs = p.never_connected ? "—" : (fmtAgo(p.last_handshake) || "—");
    const act = window.rowActions ? window.rowActions(p) : "";
    const name = window.rowActions
      ? '<button class="peer-open" type="button" data-act="connection" data-id="' + encodeURIComponent(p.id) + '">' + esc(p.name) + '</button>'
      : "<b>" + esc(p.name) + "</b>";
    const ipBtn = '<button type="button" class="peer-ip mono" data-copy-ip="' + esc(p.address) + '" title="Скопировать адрес">' + esc(p.address) + '</button>';
    return `<tr class="st-${st.key}${p.enabled ? "" : " off"}">
      <td>
        <div class="peer">
          <span class="dot"></span>
          <span class="peer-id">${name}${ipBtn}</span>
        </div>
      </td>
      <td class="peer-status"><span class="chip">${st.label}</span></td>
      <td class="num hs"><span class="cell-label" aria-hidden="true">Рукопожатие</span>${hs}</td>
      <td class="num r traffic"><span class="cell-label" aria-hidden="true">Отдано</span>${fmtBytes(p.tx_bytes)}</td>
      <td class="num r traffic"><span class="cell-label" aria-hidden="true">Принято</span>${fmtBytes(p.rx_bytes)}</td>
      ${act}
    </tr>`;
  };
  const online = peers.filter(p => peerState(p).key === "live");
  const other = peers.filter(p => peerState(p).key !== "live");
  tb.innerHTML = [...online, ...other].map(renderRow).join("");
  // Меню «⋯» есть только в полной сборке, и открытое меню обязано пережить
  // перерисовку — см. restoreMenu в мутирующем скрипте выше.
  if (window.restoreMenu) window.restoreMenu();
  if (control?.id) {
    const replacement = Array.from(tb.querySelectorAll("[data-id]")).find(el =>
      el.dataset.id === control.id && el.dataset.act === control.act && el.dataset.focus === control.focus);
    (replacement || document.getElementById("search")).focus({preventScroll: true});
  }
}

document.getElementById("rows").addEventListener("click", async e => {
  const reset = e.target?.closest?.("[data-reset-filter]");
  if (reset) {
    if (searchEl) searchEl.value = "";
    state.query = "";
    applyPeerFilter("all");
    return;
  }
  const ipBtn = e.target?.closest?.("[data-copy-ip]");
  if (ipBtn) {
    const addr = ipBtn.dataset?.copyIp || "";
    try {
      await copyText(addr);
      showToast("Адрес " + addr + " скопирован.", "ok");
    } catch (err) { showErr(err); }
  }
});

async function refresh() {
  const request = ++state.peersRequest;
  const {selection} = state;
  const reloadBtn = document.getElementById("reload");
  reloadBtn?.classList?.add?.("spinning");
  try {
    const peers = await api("GET", "/peers");
    if (selection !== state.selection || request < state.peersApplied) return;
    state.peersApplied = request;
    // Тосты гаснут сами по таймеру (showToast) — очищать их здесь вручную не
    // нужно и, в отличие от прежней строки #err, было бы неверно: успешный
    // тост о мутации не обязан исчезать только потому, что подоспел
    // очередной десятисекундный опрос.
    // Список нужен обработчикам действий: подтверждение удаления сверяет
    // введённое имя с настоящим, окно QR подписывается им же, а правка
    // берёт из него текущие overrides пира (см. openEdit). Тут же его берёт
    // и поиск — фильтр работает по этому массиву, без запроса на сервер.
    window.__peers = peers;
    if (typeof renderDraftSources === "function") renderDraftSources();
    state.updatedAt = Math.floor(Date.now() / 1000);
    renderUpdated();
    renderRows();
  } catch (e) {
    if (selection === state.selection && request >= state.peersApplied) {
      state.peersApplied = request;
      showErr(e);
    }
  } finally {
    if (request === state.peersRequest) reloadBtn?.classList?.remove?.("spinning");
  }
}

// «обновлено N назад» считается от последнего УСПЕШНОГО ответа: если сервер
// перестал отвечать, надпись продолжает стареть на глазах — это и есть
// сигнал, что цифры на экране больше не про сейчас.
function renderUpdated() {
  document.getElementById("updated").textContent =
    state.updatedAt ? "обновлено " + fmtAgo(state.updatedAt) : "";
}

const searchEl = document.getElementById("search");
searchEl.addEventListener("input", () => {
  state.query = searchEl.value.trim().toLowerCase();
  renderRows();
});

const peerFilter = document.getElementById("peerfilter");
peerFilter.addEventListener("change", () => {
  applyPeerFilter(peerFilter.value);
});

function handleGlobalKeydown(e) {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (document.querySelector("dialog[open]")) return;
  const tag = e.target?.tagName;
  if (e.key === "/" && state.tab === "peers") {
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.target?.isContentEditable) return;
    e.preventDefault?.();
    searchEl?.focus?.();
    searchEl?.select?.();
    return;
  }
  if (e.key === "Escape" && document.activeElement === searchEl && searchEl?.value) {
    searchEl.value = "";
    state.query = "";
    renderRows();
  }
}
document.addEventListener("keydown", handleGlobalKeydown);

document.getElementById("reload").onclick = () => {
  refresh();
  refreshSummary();
  if (state.tab === "defaults" && typeof loadDefaultsTab === "function") loadDefaultsTab();
  if (state.tab === "manage" && typeof loadManageTab === "function") loadManageTab();
  if (state.tab === "junktune" && typeof loadJunkTuneTab === "function") loadJunkTuneTab();
};


function applyTheme(theme) {
  const next = theme === "dark" ? "dark" : "light";
  document.documentElement?.setAttribute?.("data-theme", next);
  const toggle = document.getElementById("themetoggle");
  if (toggle) {
    const isDark = next === "dark";
    toggle.setAttribute?.("aria-pressed", String(isDark));
    toggle.title = isDark ? "Включить светлую тему" : "Включить тёмную тему";
  }
  return next;
}

function initTheme() {
  let saved = null;
  try { saved = typeof localStorage !== "undefined" ? localStorage.getItem("awg3-theme") : null; } catch {}
  const initial = (saved === "dark" || saved === "light")
    ? saved
    : (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)")?.matches ? "dark" : "light");
  applyTheme(initial);
  const toggle = document.getElementById("themetoggle");
  if (toggle) {
    toggle.onclick = () => {
      const current = document.documentElement?.getAttribute?.("data-theme") === "dark" ? "dark" : "light";
      const next = applyTheme(current === "dark" ? "light" : "dark");
      try { if (typeof localStorage !== "undefined") localStorage.setItem("awg3-theme", next); } catch {}
    };
  }
}

function bootConsole() {
  initTheme();
  markActive();
  refresh();
  refreshSummary();
  // Полоса неприменённых заявок (задача 10) — обновляется отсюда, а не
  // только при заходе на вкладку «Интерфейсы»: она вынесена в шапку и
  // обязана быть актуальной независимо от того, какая вкладка сейчас
  // открыта (круг ревью 2). typeof — refreshPending существует только в
  // полной сборке (manage.js, гейт not .ReadOnly, см. index.html).
  if (typeof refreshPending === "function") refreshPending();
  if (typeof initUpdaterUI === "function") initUpdaterUI();
  setInterval(() => {
    refresh();
    refreshSummary();
    if (typeof refreshPending === "function") refreshPending();
  }, 10000);
  // Отдельный секундный таймер только на надпись возраста данных: запросов он
  // не делает, а обновлять её раз в 10 секунд значило бы показывать «обновлено
  // 9 с назад» сразу после свежего ответа.
  setInterval(renderUpdated, 1000);
}
