// --- Мутирующая часть (задача 11): добавление, правка, ротация, QR. Внутри
// read-only-гейта шаблона целиком — в read-only сборке этих обработчиков в
// разметке нет вовсе (см. TestReadOnlyIndexShowsBadge). ---

// Иконки строки — inline SVG, потому что внешних зависимостей у панели нет
// вовсе (ни шрифта иконок, ни спрайта): всё, что не пришло с этой
// страницей, на хосте без интернета не нарисуется.
const ICON_DOTS = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M6 12h.01M12 12h.01M18 12h.01"></path></svg>';
const ICON_ROTATE = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 10-2.3 6.3"></path><path d="M20 5v6h-6"></path></svg>';
const ICON_POWER = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M12 4v8"></path><path d="M7.5 7a7 7 0 109 0"></path></svg>';
const ICON_TRASH = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M5 7h14"></path><path d="M9 7V5h6v2"></path><path d="M7 7l1 12h8l1-12"></path></svg>';

function clearQRDialog() {
  const qr = document.getElementById("qrdlg");
  qr.dataset.peer = "";
  qr.dataset.iface = "";
  document.getElementById("qrimg").removeAttribute("src");
  for (const id of ["qrdl", "qrbaseline", "qrvariant"]) {
    document.getElementById(id)?.removeAttribute?.("href");
  }
  for (const id of ["qrwarn", "qrjittervalues", "qrjitterstatus", "qrjittererror", "qrmimicry", "qrcomparehint"]) {
    const el = document.getElementById(id);
    if (el) el.textContent = "";
  }
  const warnEl = document.getElementById("qrwarn");
  if (warnEl?.style) warnEl.style.display = "none";
  const preview = document.getElementById("qrjitterpreview");
  if (preview) preview.hidden = true;
}

document.getElementById("qrdlg").addEventListener("close", clearQRDialog);
document.getElementById("qrclose").addEventListener("click", () => document.getElementById("qrdlg").close());
const adddlg = document.getElementById("adddlg");
let addDialogVersion = 0;
document.getElementById("addopen").onclick = () => {
  addDialogVersion++;
  document.getElementById("adderr").textContent = "";
  adddlg.showModal();
};
document.getElementById("addclose").onclick = () => adddlg.close();
document.getElementById("addform").addEventListener("submit", e => {
  e.preventDefault();
  addPeer();
});

let configDialogVersion = 0;
let editDialogVersion = 0;

function formatJitter(jitter) {
  return "Jc = " + jitter.jc + "\nJmin = " + jitter.jmin + "\nJmax = " + jitter.jmax + "\n";
}

function showPeerConfig(name, id, iface) {
  const path = "/peers/" + encodeURIComponent(id);
  showQR(name, "", apiURL(path + "/config", iface), "", id, iface);
}

function bindConfigJitter(path, iface, current, refreshCode) {
  const generate = document.getElementById("qrgeneratejitter");
  const save = document.getElementById("qrsavejitter");
  const preview = document.getElementById("qrjitterpreview");
  const status = document.getElementById("qrjitterstatus");
  const error = document.getElementById("qrjittererror");
  let jitter = null;
  generate.hidden = !path;
  generate.disabled = save.disabled = false;
  preview.hidden = true;
  status.textContent = error.textContent = "";

  generate.onclick = async () => {
    if (!current() || !path || generate.disabled) return;
    generate.disabled = true;
    preview.hidden = true;
    jitter = null;
    status.textContent = error.textContent = "";
    try {
      jitter = await api("POST", "/generate/jitter", undefined, iface);
      if (!current()) return;
      document.getElementById("qrjittervalues").textContent = formatJitter(jitter);
      preview.hidden = false;
    } catch (err) {
      if (current()) error.textContent = "Ошибка: " + err.message;
    } finally {
      if (current()) generate.disabled = false;
    }
  };

  save.onclick = async () => {
    if (!current() || !jitter || save.disabled) return;
    generate.disabled = save.disabled = true;
    error.textContent = "";
    try {
      await api("PATCH", path, { jitter }, iface);
      if (!current()) return;
      refreshCode();
      refresh();
      status.textContent = "Параметры сохранены. Импортируйте обновлённый конфиг на клиенте.";
    } catch (err) {
      if (current()) {
        error.textContent = "Ошибка: " + err.message;
        generate.disabled = save.disabled = false;
      }
    }
  };
}

const mimicryLabels = {
  quic: "QUIC", dns: "DNS", stun: "STUN", sip: "SIP", dtls: "DTLS",
};

async function showPeerMimicry(path, iface, current) {
  const details = document.getElementById("qrmimicry");
  const comparison = document.getElementById("qrcompare");
  const hint = document.getElementById("qrcomparehint");
  const baseline = document.getElementById("qrbaseline");
  const variant = document.getElementById("qrvariant");
  comparison.hidden = !path;
  comparison.open = false;
  hint.textContent = "";
  if (!path) {
    details.textContent = "";
    return;
  }
  baseline.href = apiURL(path + "/config", iface);
  variant.href = apiURL(path + "/config-compare", iface);
  details.textContent = "Мимикрия: загрузка…";
  details.style.color = "";
  try {
    const status = await api("GET", path + "/mimicry", undefined, iface);
    if (!current()) return;
    const profile = mimicryLabels[status.profile] || (status.has_cps ? "профиль не распознан" : "без CPS");
    const source = {
      peer: "настройки пира",
      defaults: status.profile ? "личный I1 по умолчаниям" : "умолчания",
      port: "авто по порту сервера",
    }[status.source];
    const endpoint = status.endpoint_port ? " · Endpoint UDP " + status.endpoint_port : "";
    const mismatch = status.port_mismatch ? ". Порт профиля UDP " + status.profile_port + " не совпадает" : "";
    details.textContent = "Мимикрия: " + profile + (source ? " · " + source : "") + endpoint + mismatch;
    details.style.color = status.port_mismatch ? "var(--warn)" : "";
    hint.textContent = status.has_cps
      ? "Вариант B без I1–I5. Размеры и число мусорных пакетов такие же, как в A."
      : "В исходном профиле нет I1–I5. Вариант B переключает только мусорные пакеты (Jc, Jmin и Jmax).";
  } catch {
    if (current()) details.textContent = "Мимикрия: данные недоступны.";
  }
}


function showQR(name, src, dl, warn, id, iface = state.iface) {
  const qr = document.getElementById("qrdlg");
  const version = ++configDialogVersion;
  const path = id ? "/peers/" + encodeURIComponent(id) : "";
  const qrURL = mode => apiURL(path + (mode ? "/vpnqr" : "/qr") + "?v=" + version, iface);
  const current = () => qr.open && version === configDialogVersion && iface === state.iface;
  qr.dataset.peer = id || "";
  qr.dataset.iface = iface;
  bindConfigJitter(path, iface, current, () => showQR(name, "", dl, warn, id, iface));

  const vpnBtn = document.getElementById("qrvpn");
  const copyBtn = document.getElementById("qrvpncopy");
  const confSrc = src || qrURL(false);
  let vpnMode = false;
  vpnBtn.textContent = "QR для AmneziaVPN";
  vpnBtn.style.display = copyBtn.style.display = id ? "" : "none";
  vpnBtn.onclick = () => {
    vpnMode = !vpnMode;
    document.getElementById("qrimg").src = vpnMode
      ? qrURL(true) : confSrc;
    vpnBtn.textContent = vpnMode ? "QR .conf" : "QR для AmneziaVPN";
  };
  // Safari считает жест пользователя законченным после await fetch и
  // отказывает в записи в буфер — поэтому промис запроса передаётся внутрь
  // ClipboardItem, а сам вызов write делается синхронно в обработчике клика.
  copyBtn.onclick = async () => {
    const clipboard = navigator.clipboard;
    if (!clipboard) {
      showErr(new Error("Буфер обмена доступен при открытии панели через HTTPS."));
      return;
    }
    const text = fetch(apiURL(path + "/vpnuri", iface), {cache: "no-store"})
      .then(async r => {
        if (!r.ok) throw responseError(r.status, await r.text());
        return r.text();
      });
    try {
      if (window.ClipboardItem && clipboard.write) {
        await clipboard.write([new ClipboardItem({
          "text/plain": text.then(t => new Blob([t], {type: "text/plain"})),
        })]);
      } else {
        await clipboard.writeText(await text);
      }
      showToast("Ссылка vpn:// скопирована.", "ok");
    } catch (e) { showErr(e); }
  };
  // Ошибку /vpnqr <img> не покажет — переспрашиваем текстом.
  document.getElementById("qrimg").onerror = async () => {
    if (!id || !current()) return;
    const mode = vpnMode;
    try {
      const r = await fetch(qrURL(mode), {cache: "no-store"});
      if (current() && mode === vpnMode && !r.ok) showErr(responseError(r.status, await r.text()));
    } catch (e) { if (current()) showErr(e); }
  };
  const warnEl = document.getElementById("qrwarn");
  warnEl.textContent = warn || "";
  warnEl.style.display = warn ? "block" : "none";
  document.getElementById("qrname").textContent = name;
  document.getElementById("qrimg").src = confSrc;
  document.getElementById("qrdl").href = dl;
  if (!qr.open) qr.showModal();
  window.renderConnectionStatus();
  showPeerMimicry(path, iface, current);
  const edit = document.getElementById("qredit");
  edit.hidden = !id;
  edit.onclick = () => current() && openEdit(id, current);
  const tune = document.getElementById("qropentune");
  const binding = document.getElementById("qrtune").dataset;
  tune.hidden = !id || iface !== binding.iface || id !== binding.peer;
  tune.onclick = () => {
    if (tune.hidden || !current()) return;
    qr.close();
    selectTab("junktune");
  };
}

window.renderConnectionStatus = () => {
  const qr = document.getElementById("qrdlg");
  if (!qr.open || qr.dataset.iface !== state.iface) return;
  const p = window.__peers?.find(peer => peer.id === qr.dataset.peer);
  const message = !p || p.never_connected ? "Ожидаем первое подключение."
    : peerState(p).label + " • Последнее рукопожатие " + (fmtAgo(p.last_handshake) || "—") +
      " • Принято " + fmtBytes(p.rx_bytes) + ", отправлено " + fmtBytes(p.tx_bytes);
  const status = document.getElementById("qrconnectionstatus");
  const text = p && !p.enabled ? "Подключение выключено." : message;
  if (status.textContent !== text) status.textContent = text;
};

async function addPeer() {
  const el = document.getElementById("newname");
  const name = el.value.trim();
  if (!name) return;
  const {iface, selection} = state;
  const version = addDialogVersion;
  const stillOpen = () => selection === state.selection && version === addDialogVersion && adddlg.open;
  const button = document.getElementById("addbtn");
  if (button.disabled) return;
  button.disabled = true;
  try {
    const res = await api("POST", "/peers", { name }, iface);
    showToast("Пир «" + res.name + "» добавлен.", "ok");
    if (selection !== state.selection) return;
    if (!stillOpen()) { refresh(); return; }
    el.value = "";
    adddlg.close();
    showQR(res.name, "data:image/png;base64," + res.qr_png_base64,
           apiURL("/peers/" + encodeURIComponent(res.id) + "/config", iface), "", res.id, iface);
    refresh();
  } catch (e) {
    if (stillOpen()) {
      document.getElementById("adderr").textContent = e.message;
    } else {
      showErr(e);
    }
  } finally { button.disabled = false; }
}

// Колонка действий рисуется только здесь: в read-only сборке этот блок
// шаблона не выводится вовсе, поэтому rowActions не существует, а refresh()
// ниже просто не добавляет ячейку — и заголовок колонки действий там тоже
// отсутствует, так что таблица остаётся согласованной.
//
window.rowActions = p => {
  const id = encodeURIComponent(p.id);
  const toggle = p.enabled
    ? '<button class="mi" data-id="' + id + '" data-act="disable">' + ICON_POWER + 'Выключить</button>'
    : '<button class="mi" data-id="' + id + '" data-act="enable">' + ICON_POWER + 'Включить</button>';
  return '<td class="act">'
    + '<div class="acts">'
    + '<button class="row-action" type="button" data-id="' + id + '" data-act="qr">Открыть</button>'
    + '<button class="row-action" type="button" data-id="' + id + '" data-act="edit">Настроить</button>'
    + '<a class="button row-action" aria-label="Скачать .conf" data-id="' + id + '" data-focus="download" href="' + apiURL("/peers/" + id + "/config") + '">.conf</a>'
    + '<button class="ib" title="Другие действия" aria-label="Другие действия" aria-expanded="false" data-id="' + id + '" data-act="menu">' + ICON_DOTS + '</button>'
    + '</div>'
    + '<div class="rowmenu" data-menu="' + id + '">'
    + '<button class="mi" data-id="' + id + '" data-act="rotate">' + ICON_ROTATE + 'Ротировать ключи</button>'
    + toggle
    + '<div class="msep"></div>'
    + '<button class="mi danger" data-id="' + id + '" data-act="delete">' + ICON_TRASH + 'Удалить</button>'
    + '</div>'
    + '</td>';
};

// --- Меню «⋯» ---
//
// Открытое меню — состояние, которое обязано пережить перерисовку строк:
// автообновление приходит раз в 10 секунд и легко попадает ровно между
// «открыл меню» и «выбрал пункт». Отсюда id открытого меню в переменной, а
// не только в классе на элементе, который следующий innerHTML сотрёт.
let openMenu = null;

function closeMenu() {
  openMenu = null;
  document.querySelectorAll(".rowmenu.open").forEach(m => m.classList.remove("open"));
  document.querySelectorAll('.ib.on[data-act="menu"]').forEach(b => {
    b.classList.remove("on");
    b.setAttribute("aria-expanded", "false");
  });
}

// Хук для refresh(): та функция общая для обеих сборок, а меню есть только
// здесь — поэтому необязательный window-хук, а не прямой вызов.
window.restoreMenu = () => {
  if (!openMenu) return;
  const m = document.querySelector('.rowmenu[data-menu="' + openMenu + '"]');
  if (!m) { openMenu = null; return; } // пир исчез из выдачи — меню больше не к чему привязать
  m.classList.add("open");
  // Направление раскрытия считается по факту, а не по номеру строки: у
  // нижних строк длинного списка меню иначе уезжает за нижний край окна, и
  // «Удалить» оказывается там, куда не доскроллить.
  m.classList.remove("up");
  const cell = m.parentElement.getBoundingClientRect();
  if (cell.top + 46 + m.offsetHeight > window.innerHeight) m.classList.add("up");
  const button = m.parentElement.querySelector('[data-act="menu"]');
  button?.classList.add("on");
  button?.setAttribute("aria-expanded", "true");
};

// Обработчик один на всю таблицу: строки перерисовываются каждые 10 секунд,
// и вешать слушатели на каждую кнопку заново — лишний способ их потерять.
document.addEventListener("click", e => {
  const b = e.target.closest("[data-act]");
  // Клик мимо кнопки «⋯» закрывает открытое меню — и клик по пункту самого
  // меню тоже: действие выбрано, держать его раскрытым больше незачем.
  if (!b || b.dataset.act !== "menu") closeMenu();
  if (!b) return;
  if (b.dataset.act === "menu") {
    const wasOpen = openMenu === b.dataset.id;
    closeMenu();
    if (!wasOpen) { openMenu = b.dataset.id; window.restoreMenu(); }
    return;
  }
  peerAction(b.dataset.id, b.dataset.act);
});
document.addEventListener("keydown", e => { if (e.key === "Escape") closeMenu(); });

// confirmByName — подтверждение необратимого действия вводом имени. Одна
// функция на все такие действия: правило «случайно нажать нельзя» обязано
// работать одинаково у удаления пира, у ротации ключей и (задача 10) у
// отвязки интерфейса, а два экземпляра одной проверки со временем
// расходятся. name здесь — не всегда имя пира (см. window.manageAction):
// формулировка приглашения ниже поэтому нейтральная, а не «имя пира».
//
// Возвращает true, только если имя введено точно. Отказ (Esc или «Отмена») —
// молчалив: человек передумал, сообщать ему об этом нечего. А вот ПРОМАХ при
// наборе обязан быть сказан вслух, и это не косметика. Прежняя редакция
// молча выходила при ЛЮБОМ расхождении, поэтому опечатка выглядела ровно как
// неработающая кнопка: ни плашки, ни запроса на сервер, ни строки в журнале
// панели. На боевом awg3 пять пиров из шести назывались «peer-<12 hex>» —
// панель тогда читала имя только из своего же комментария «# awg3panel:» и
// чужих не узнавала (см. wgconf.PeerName), — ввести такое имя без промаха
// практически нельзя, и оператор обоснованно заключил, что эти пиры не
// удаляются вовсе. Диагностика стоила отдельной сессии, потому что серверный
// журнал был чист: запрос до сервера не доходил.
//
// Пробелы по краям введённого срезаются: имя в peers.json уже обрезано
// (issuer.validateName), а пробел, прилипший при вставке имени из таблицы, —
// самый вероятный источник промаха, и превращать его в отказ незачем.
function confirmByName(name, warning) {
  const typed = prompt(warning + '\nВведите имя для подтверждения:\n' + name);
  if (typed === null) return false;
  if (typed.trim() !== name) {
    showToast('Имя не совпало — ничего не сделано. Ожидалось «' + name + '».', "err");
    return false;
  }
  return true;
}

window.peerAction = async (id, action) => {
  const {iface, selection} = state;
  try {
    const p = window.__peers.find(x => x.id === id);
    if (!p) return;
    if (action === "delete") {
      if (!confirmByName(p.name, 'Удаление пира «' + p.name + '»: его конфиг перестанет работать немедленно.')) return;
      await api("DELETE", "/peers/" + id, undefined, iface);
      showToast("Пир «" + p.name + "» удалён.", "ok");
    } else if (action === "qr" || action === "connection") {
      showPeerConfig(p.name, id, iface);
      return;
    } else if (action === "edit") {
      await openEdit(id);
      return;
    } else if (action === "rotate") {
      // Ротация из меню строки — тот же сценарий, что кнопкой в модалке
      // правки, и потому та же функция: подтверждение именем и показ нового
      // конфига обязаны совпадать до буквы, а два экземпляра одного
      // сценария — способ их разъехать.
      await rotatePeer(id, p.name);
      return;
    } else {
      // Единственные действия, доходящие сюда, — enable/disable (rowActions
      // рисует только их для этой ветки), отсюда фиксированная пара реплик,
      // а не подстановка action в текст: "action" — служебное имя маршрута,
      // не то, что стоит показывать человеку дословно.
      await api("POST", "/peers/" + encodeURIComponent(id) + "/" + action, undefined, iface);
      const name = p.name;
      showToast(action === "enable" ? "Пир «" + name + "» включён." : "Пир «" + name + "» выключен.", "ok");
    }
    if (selection === state.selection) refresh();
  } catch (e) { showErr(e); }
};

// Ротация — с подтверждением по имени пира, как удаление (constraint 4
// брифа задачи 11): старый конфиг перестаёт работать немедленно, и человек
// обязан понимать, что делает, прежде чем это станет необратимо.
//
// beforeQR — точка, в которой вызывающий закрывает свою модалку: показывать
// QR поверх ещё открытой формы правки значило бы навалить два диалога друг
// на друга. Ошибки наружу не глушатся: их показывает вызывающий — в своём
// месте (строка ошибки формы или общая строка ошибки страницы).
async function rotatePeer(id, name, beforeQR) {
  const {iface, selection} = state;
  if (!confirmByName(name, 'Ротация ключей пира «' + name + '»: старый конфиг перестанет работать немедленно.')) return;
  const res = await api("POST", "/peers/" + encodeURIComponent(id) + "/rotate", undefined, iface);
  showToast("Ключи пира «" + res.name + "» заменены.", "ok");
  if (selection !== state.selection) return;
  if (beforeQR) beforeQR();
  showQR(res.name, "data:image/png;base64," + res.qr_png_base64,
         apiURL("/peers/" + encodeURIComponent(res.id) + "/config", iface),
         "Ключи заменены — старый конфиг больше не работает.", res.id, iface);
  refresh();
}

// --- Форма правки пира: наследование от умолчаний и явная пустота ---
//
// У каждого оверрайда клиента свой источник наследования и своя допустимость
// явной пустоты — оба свойства продиктованы сервером и здесь не угадываются:
//   inherited  — issuer.Effective (internal/issuer/params.go): для mtu это НЕ
//                defaults.json, а живой MTU серверного [Interface], и панель
//                его нигде не запрашивает (вкладка «Сервер» — фаза 2,
//                отменена целиком поправкой контролёра к этой задаче).
//   emptyable  — issuer.ValidateOverrides: dns/keepalive принимают "" без
//                проверки формата, а endpoint (net.SplitHostPort) и mtu
//                (диапазон 576..9000) отклоняют пустую строку как невалидный
//                ввод. Предлагать галочку «пусто» там, где сервер её не
//                примет, — обещание, которое не выполнится. allowed_ips —
//                тоже false, хотя формат у него не строже dns: явно пустой
//                allowed_ips сервер тоже отклоняет (issuer.RenderClientConfig
//                печатает строку AllowedIPs, только когда она непуста, — то
//                есть явная пустота обрывала бы клиенту маршрутизацию в
//                туннель целиком, а не наследовала умолчание). Раньше
//                галочка здесь была, и это расходилось с соседней
//                ValidateDefaults, которая то же самое поле уже требовала
//                непустым (находка финального ревью, I2).
//   numeric    — jc/jmin/jmax это store.Overrides.*int, а не *string: у них
//                вообще нет состояния «явно пусто», только «не задано»
//                (наследовать) или «задано числом N» (включая 0).
const OVR_META = {
  dns:         { emptyable: true,  numeric: false, inherited: d => d.dns },
  allowed_ips: { emptyable: false, numeric: false, inherited: d => d.allowed_ips },
  keepalive:   { emptyable: true,  numeric: false, inherited: d => d.keepalive },
  endpoint:    { emptyable: false, numeric: false, inherited: d => d.endpoint },
  mtu:         { emptyable: false, numeric: false, inherited: () => undefined },
  jc:          { emptyable: false, numeric: true,  inherited: d => d.jc },
  jmin:        { emptyable: false, numeric: true,  inherited: d => d.jmin },
  jmax:        { emptyable: false, numeric: true,  inherited: d => d.jmax },
};

// emptyToggle создаёт галочку «пусто (не наследовать)» рядом с полем: явно
// пустое значение отличается от наследования (constraint 3 брифа) — иначе
// это различие, которое хранится указателем через весь бэкенд
// (store.Overrides, PeerPatch), обрывалось бы на последнем шаге, в форме.
//
// Обёртка — span, а не label: поле data-ovr уже лежит внутри своего <label>
// (например, "DNS <input data-ovr>"), а вложенные <label> — невалидный HTML
// с непредсказуемым кликом мимо своего чекбокса. Ценой чуть меньшей area —
// текст "пусто" не кликабелен, только сам чекбокс.
function emptyToggle(el, checked) {
  const wrap = document.createElement("span");
  wrap.className = "setempty-wrap";
  const box = document.createElement("input");
  box.type = "checkbox";
  box.className = "setempty";
  box.checked = checked;
  box.title = "задать явно пустым, а не наследовать умолчание";
  box.onchange = () => {
    el.disabled = box.checked;
    if (box.checked) el.value = "";
  };
  wrap.append(box, document.createTextNode(" пусто"));
  return wrap;
}

function fillEditForm(peer, defaults) {
  const f = document.getElementById("editform");
  f.dataset.id = peer.id;
  f.dataset.origName = peer.name;
  document.getElementById("edittitle").textContent = "Настроить «" + peer.name + "»";
  document.getElementById("editerr").textContent = "";
  f.name.value = peer.name;
  f.address.value = peer.address || "";
  const ovr = peer.overrides || {};
  for (const el of f.querySelectorAll("[data-ovr]")) {
    const meta = OVR_META[el.name];
    const inh = meta.inherited(defaults);
    const inheritedIsEmpty = inh === undefined || inh === null || inh === "";
    el.placeholder = el.name === "mtu"
      ? "наследуется MTU сервера"
      : "наследуется: " + (inheritedIsEmpty ? "(пусто)" : inh);
    const cur = ovr[el.name];
    el.value = (cur === undefined || cur === null) ? "" : String(cur);
    const oldWrap = el.parentElement.querySelector(".setempty-wrap");
    if (oldWrap) oldWrap.remove();
    // Галочку показываем только когда есть смысл различать «наследовать» и
    // «явно пусто»: если и умолчание уже пусто, оба варианта дают один и
    // тот же результат, а не давать её вовсе — значит не оставлять поле
    // навсегда disabled без единого способа его снова включить.
    const showToggle = meta.emptyable && !inheritedIsEmpty;
    if (showToggle) {
      const forcedEmpty = cur === "";
      el.disabled = forcedEmpty;
      el.parentElement.append(emptyToggle(el, forcedEmpty));
    } else {
      el.disabled = false;
    }
  }
  const extra = {...(ovr.extra || {})};
  document.getElementById("editexactcps").checked = Array.isArray(ovr.cps);
  if (Array.isArray(ovr.cps)) {
    for (const key of Object.keys(extra)) if (/^i[1-5]$/i.test(key)) delete extra[key];
    ovr.cps.forEach((value, i) => { if (value) extra["I" + (i + 1)] = value; });
  }
  f.extra.value = Object.entries(extra).map(([k, v]) => k + " = " + v).join("\n");
}

// parseExtra разбирает textarea вида "Ключ = значение" (по одной паре на
// строку) в объект — общий формат для оверрайдов пира и умолчаний
// интерфейса, отсюда и общая функция (была продублирована дословно, находка
// ревью задачи 11).
function parseExtra(text) {
  const extra = {};
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    const i = line.indexOf("=");
    if (i < 0) throw new Error("строка extra без знака =: " + line);
    extra[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return extra;
}

// fillJitter (задача 8) заполняет поля jc/jmin/jmax формы случайной тройкой
// с сервера (issuer.GenerateJitter) — и ТОЛЬКО заполняет: сохранение всегда
// остаётся отдельным явным действием оператора (кнопка формы), потому что
// генератор, который сам пишет на диск, отнимает у оператора шаг «посмотреть,
// что получилось», прежде чем это уедет в defaults.json или оверрайд пира.
// Общая для editform и defaultsform: обе несут поля jc/jmin/jmax с теми же
// именами, а маршрут /generate/jitter один на оба места.
async function fillJitter(form) {
  const {selection} = state;
  const editID = form.dataset.id;
  try {
    const j = await api("POST", "/generate/jitter");
    if (selection !== state.selection || editID !== form.dataset.id) return;
    form.jc.value = j.jc; form.jmin.value = j.jmin; form.jmax.value = j.jmax;
    showToast("Параметры мусорных пакетов сгенерированы — сохраните форму", "ok");
  } catch (e) { showErr(e); }
}

// setExtraLine (задача 3, спека 2026-08-24) подставляет строку "key = value"
// в текст textarea «Дополнительные поля», ЗАМЕНЯЯ существующую строку с тем
// же ключом (без учёта регистра — тем же способом, каким его ищет
// knownClientKeys на сервере), а не дописывая вторую: два одинаковых ключа в
// конфиге дают неопределённое поведение у клиента. Ключ ищется тем же
// разбором, что и parseExtra выше (первое "=" в строке разделяет ключ и
// значение), поэтому результат остаётся совместим с ней.
function setExtraLine(text, key, value) {
  const lines = text.split("\n");
  const idx = lines.findIndex(line => {
    const i = line.indexOf("=");
    return i >= 0 && line.slice(0, i).trim().toLowerCase() === key.toLowerCase();
  });
  const newLine = key + " = " + value;
  if (idx >= 0) {
    lines[idx] = newLine;
    return lines.join("\n");
  }
  // Пустая textarea после split даёт один пустой элемент — заменяем его,
  // а не оставляем пустую строку перед новой.
  if (lines.length === 1 && lines[0].trim() === "") {
    return newLine;
  }
  lines.push(newLine);
  return lines.join("\n");
}

// fillI1 (задача 3, спека 2026-08-24; профиль — задача 5, спека 2026-08-25)
// заполняет строку I1 в textarea «Дополнительные поля» сгенерированным
// сигнатурным пакетом — и ТОЛЬКО заполняет: та же дисциплина, что и у
// fillJitter выше (сохранение — отдельное явное действие оператора).
//
// profileSelect — селектор профиля рядом с кнопкой (editi1profile или
// defaultsi1profile). Его значение уходит в теле запроса КАК ЕСТЬ, включая
// пустую строку: маршрут generate/signature трактует пустой profile как
// «не указан» и сам выводит профиль из порта живого интерфейса — то же
// самое происходило бы, если бы тело не отправлялось вовсе (раздел 5.5
// спеки). Явный выбор в селекторе просто подменяет собой этот вывод.
//
// Поле I1 ОДНОСТОРОННЕЕ: README amneziawg-go говорит «no need to specify it
// on both sides». В отличие от S/H-параметров и ключа защиты заголовка,
// которые двусторонние, I1 можно выдать клиенту уже работающего пира или
// интерфейса, не трогая сервер и никого не отключая, — поэтому кнопка имеет
// смысл в обеих формах, где стоит рядом с ней (модалка правки пира и
// вкладка «Умолчания»).
function setCPSLines(text, cps) {
  const kept = text.split("\n").filter(line => {
    if (!line.trim()) return false;
    const i = line.indexOf("=");
    if (i < 0) return true;
    return !/^i[1-5]$/i.test(line.slice(0, i).trim());
  });
  cps.forEach((value, idx) => {
    if (value) kept.push("I" + (idx + 1) + " = " + value);
  });
  return kept.join("\n");
}

async function fillI1(form, profileSelect, presetSelect, multiCheck) {
  const {selection} = state;
  const editID = form.dataset.id;
  try {
    const profile = profileSelect ? profileSelect.value : "";
    const host_preset = presetSelect ? presetSelect.value : "";
    const multi = multiCheck ? Boolean(multiCheck.checked) : false;
    const body = (host_preset && host_preset !== "default") || multi
      ? { profile, host_preset: host_preset || "default", multi }
      : { profile };
    const r = await api("POST", "/generate/signature", body);
    if (selection !== state.selection || editID !== form.dataset.id) return;
    if (Array.isArray(r.cps) && r.cps.some(Boolean)) {
      form.extra.value = setCPSLines(form.extra.value, r.cps);
      if (form.id === "editform") {
        const exact = document.getElementById("editexactcps");
        if (exact) exact.checked = true;
      }
      const keys = r.cps.flatMap((v, idx) => v ? ["I" + (idx + 1)] : []);
      const range = keys.length > 1 ? keys[0] + "–" + keys[keys.length - 1] : (keys[0] || "I1");
      const meta = r.domain ? r.profile + ", " + r.domain : r.profile;
      showToast(range + " сгенерированы (" + meta + ") — не забудьте сохранить", "ok");
    } else {
      form.extra.value = setExtraLine(form.extra.value, "I1", r.i1);
      showToast("I1 сгенерирован (" + r.profile + ") — не забудьте сохранить", "ok");
    }
  } catch (e) { showErr(e); }
}

function collectOverrides() {
  const f = document.getElementById("editform");
  const o = {};
  for (const el of f.querySelectorAll("[data-ovr]")) {
    const meta = OVR_META[el.name];
    const box = meta.emptyable ? el.parentElement.querySelector(".setempty") : null;
    if (box && box.checked) { o[el.name] = ""; continue; }
    if (el.value.trim() === "") continue; // наследуем
    if (meta.numeric) {
      if (!/^-?\d+$/.test(el.value.trim())) {
        throw new Error("поле " + el.name + " должно быть целым числом");
      }
      o[el.name] = Number(el.value.trim());
    } else {
      o[el.name] = el.value.trim();
    }
  }
  const extra = parseExtra(f.extra.value);
  if (document.getElementById("editexactcps").checked) {
    o.cps = ["", "", "", "", ""];
    for (const [key, value] of Object.entries(extra)) {
      if (!/^i[1-5]$/i.test(key)) continue;
      const i = Number(key[1]) - 1;
      if (o.cps[i]) throw new Error("Повторяется поле I" + (i + 1));
      o.cps[i] = value;
      delete extra[key];
    }
  }
  if (Object.keys(extra).length) o.extra = extra;
  return o;
}

async function openEdit(id, fromConfig) {
  const {iface, selection} = state;
  const version = ++editDialogVersion;
  const stillOpening = () => selection === state.selection && version === editDialogVersion &&
    (!fromConfig || fromConfig());
  try {
    let p = window.__peers?.find(x => x.id === id);
    if (!p && fromConfig) {
      // A newly issued peer can be opened before the list refresh returns.
      const peers = await api("GET", "/peers", undefined, iface);
      if (!stillOpening()) return;
      p = peers.find(x => x.id === id);
    }
    if (!p) throw new Error("Подключение больше недоступно.");
    const defaults = state.defaults ?? await api("GET", "/defaults", undefined, iface);
    if (!stillOpening()) return;
    state.defaults = defaults;
    fillEditForm(p, defaults);
    document.getElementById("editi1profile").value = "";
    const editPreset = document.getElementById("editi1preset");
    if (editPreset) editPreset.value = "default";
    const editMulti = document.getElementById("editi1multi");
    if (editMulti) editMulti.checked = true;
    bindEditRecommendation(iface, () => editdlg.open && version === editDialogVersion && selection === state.selection);
    if (fromConfig) document.getElementById("qrdlg").close();
    editdlg.showModal();
  } catch (e) { if (stillOpening()) showErr(e); }
}

function bindEditRecommendation(iface, current) {
  const {iface: labIface, peer: labPeer} = document.getElementById("qrtune").dataset;
  const box = document.getElementById("edittune");
  const button = document.getElementById("edittunefill");
  const status = document.getElementById("edittunestatus");
  const form = document.getElementById("editform");
  const exact = document.getElementById("editexactcps");
  const fields = [form.jc, form.jmin, form.jmax, form.extra];
  box.hidden = !labPeer || labIface !== iface;
  button.disabled = false;
  status.textContent = "";
  button.onclick = async () => {
    if (box.hidden || button.disabled || !current()) return;
    const starting = fields.map(field => field.value);
    const wasExact = exact.checked;
    button.disabled = true;
    status.textContent = "";
    try {
      const job = await api("GET", "/peers/" + encodeURIComponent(labPeer) + "/junktune", undefined, iface);
      if (!current()) return;
      if (fields.some((field, index) => field.value !== starting[index]) || exact.checked !== wasExact) {
        status.textContent = "Форма уже изменена. Нажмите кнопку ещё раз, чтобы заменить параметры маскировки.";
        return;
      }
      const best = job.result?.best;
      const attempt = job.result?.attempts?.[best];
      // The Go API omits the all-zero CPS array for an unsigned profile.
      const packets = attempt?.cps ?? (attempt?.profile === "none" ? ["", "", "", "", ""] : null);
      if (job.running || !job.options || !job.can_apply || !(best > 0) ||
          attempt?.runs !== 3 || !attempt.successes || packets?.length !== 5) {
        status.textContent = "Подходящей рекомендации пока нет. Запустите «Автоподбор» на Keenetic.";
        return;
      }
      const extra = Object.entries(parseExtra(form.extra.value)).filter(([key]) => !/^i[1-5]$/i.test(key));
      packets.forEach((value, index) => { if (value) extra.push(["I" + (index + 1), value]); });
      form.extra.value = extra.map(([key, value]) => key + " = " + value).join("\n");
      form.jc.value = attempt.jitter.jc;
      form.jmin.value = attempt.jitter.jmin;
      form.jmax.value = attempt.jitter.jmax;
      exact.checked = true;
      status.textContent = "Вариант подставлен. Проверьте поля, сохраните и скачайте новый .conf для проверки у клиента.";
    } catch (err) {
      if (current()) status.textContent = err.message;
    } finally {
      if (current()) button.disabled = false;
    }
  };
}

const editdlg = document.getElementById("editdlg");
window.closeInterfaceDialogs = () => {
  closeMenu();
  adddlg.close();
  editdlg.close();
  const qr = document.getElementById("qrdlg");
  qr.close();
  clearQRDialog();
};

// Перехватываем submit, а не полагаемся на закрытие method="dialog": иначе
// диалог схлопнется РАНЬШЕ ответа PATCH, и неудачный запрос пришлось бы
// показывать поверх уже закрытой формы. Кнопка «Отмена» (formnovalidate,
// value="cancel") сюда не попадает содержательно — при submitter.value !==
// "save" просто не вызываем preventDefault, и диалог закрывается штатно.
document.getElementById("editform").addEventListener("submit", async e => {
  if (e.submitter && e.submitter.value !== "save") return;
  e.preventDefault();
  const f = e.target;
  const submit = f.querySelector?.('button[value="save"]') || e.submitter;
  if (submit?.disabled) return;
  if (submit) submit.disabled = true;
  const {iface, selection} = state;
  const id = f.dataset.id;
  const version = editDialogVersion;
  const errEl = document.getElementById("editerr");
  errEl.textContent = "";
  try {
    const overrides = collectOverrides();
    const name = f.name.value.trim();
    await api("PATCH", "/peers/" + encodeURIComponent(id), {
      name, address: f.address.value.trim(), overrides,
    }, iface);
    if (selection === state.selection) refresh();
    if (selection !== state.selection || version !== editDialogVersion || !editdlg.open) return;
    editdlg.close();
    // Находка ревью задачи 6: соседняя кнопка этой же модалки (ротация,
    // editrotate ниже) закрывает диалог и всё равно показывает тост — молчать
    // здесь для сохранения было единственной мутацией без подтверждения во
    // всём приложении и выглядело как забытый вызов. Имя в тосте — то, что
    // реально сохранилось (введённое в форме), а не то, что было у пира до
    // правки: если правка как раз переименовала пира, старое имя в
    // подтверждении сбивало бы с толку.
    showToast("Пир «" + name + "» изменён.", "ok");
    showPeerConfig(name, id, iface);
  } catch (err) {
    if (selection === state.selection && version === editDialogVersion && editdlg.open) {
      errEl.textContent = "Ошибка: " + err.message;
    }
  } finally {
    if (submit) submit.disabled = false;
  }
});

document.getElementById("editrotate").onclick = async () => {
  const f = document.getElementById("editform");
  const btn = document.getElementById("editrotate");
  if (btn.disabled) return;
  btn.disabled = true;
  const {selection} = state;
  const version = editDialogVersion;
  const errEl = document.getElementById("editerr");
  errEl.textContent = "";
  try {
    await rotatePeer(f.dataset.id, f.dataset.origName || f.name.value, () => {
      if (selection === state.selection && version === editDialogVersion) editdlg.close();
    });
  } catch (err) {
    if (selection === state.selection && version === editDialogVersion && editdlg.open) {
      errEl.textContent = "Ошибка: " + err.message;
    }
  } finally {
    btn.disabled = false;
  }
};

document.getElementById("editgenjitter").onclick = () => fillJitter(document.getElementById("editform"));
document.getElementById("editgeni1").onclick = () =>
  fillI1(
    document.getElementById("editform"),
    document.getElementById("editi1profile"),
    document.getElementById("editi1preset"),
    document.getElementById("editi1multi"),
  );
