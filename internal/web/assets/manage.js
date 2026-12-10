document.getElementById("manage-new-draft").onclick = () => selectTab("newiface");

// --- Вкладка «Интерфейсы» (задача 10). Консоль здесь пишет ЗАЯВКИ
// (/api/manage/requests) — правила 1 и 2 CLAUDE.md в силе буквально: ни
// один обработчик этой вкладки не вызывает awg setconf и не переписывает
// [Interface] серверного конфига, оба живут только в исполнителе
// (`awg3panel iface apply`), запускаемом человеком отдельно. ---

// Полоса неприменённых заявок. Консоль ничего не выполняет сама, и человек
// не должен гадать, применилось ли нажатие: пока заявка лежит в каталоге,
// панель говорит об этом прямо и называет команду (спека 2026-08-25,
// раздел 9).
async function refreshPending() {
  const el = document.getElementById("pending");
  if (!el) return;
  const req = ++state.pendingRequest;
  try {
    const r = await fetch("/api/manage/requests", { headers: { "Accept": "application/json" } });
    if (!r.ok) return;
    const { requests } = await r.json();
    if (req !== state.pendingRequest) return;
    el.hidden = !requests || !requests.length;
    if (!el.hidden) {
      el.textContent = "есть неприменённые заявки (" + requests.length +
        ") — выполните на хосте: awg3panel iface apply";
    }
  } catch (e) { /* полоса необязательна: её отсутствие не ломает консоль */ }
}

// Таблица управляемых интерфейсов — свежим запросом к /api/ifaces (тому же
// реестру, что рисует переключатель в шапке), а не чтением DOM шапки:
// вкладка обязана сама отвечать за то, что показывает, а не полагаться на
// то, что шапка уже отрисована именно в этом порядке и именно сейчас.
async function loadManageTab() {
  const req = ++state.manageRequest;
  try {
    const r = await fetch("/api/ifaces", { headers: { "Accept": "application/json" } });
    const t = await r.text();
    if (!r.ok) throw responseError(r.status, t);
    if (req !== state.manageRequest) return;
    const ifaces = JSON.parse(t);
    document.getElementById("mgtb").innerHTML = (ifaces || []).map(m =>
      "<tr><td>" + esc(m.title) + "</td>"
      + "<td class=\"mono dim\">" + esc(m.interface) + "</td>"
      + "<td class=\"act\"><button data-mgact=\"detach\" data-mgid=\"" + esc(m.id) + "\">Отвязать</button></td></tr>"
    ).join("");
  } catch (e) { if (req === state.manageRequest) showErr(e); }

  try {
    // r.ok обязателен: отказ сервера (500 с {"error":...}) без него
    // выглядел бы как обычный пустой список — деструктуризация тела дала
    // бы conf = undefined молча, ни исключения, ни тоста, и оператор видел
    // бы «нет свободных .conf» ровно как при настоящем пустом состоянии,
    // не в силах отличить одно от другого (круг ревью 2, находка 1).
    const r = await fetch("/api/manage/adoptable", { headers: { "Accept": "application/json" } });
    const t = await r.text();
    if (!r.ok) throw new Error(JSON.parse(t || "{}").error || String(r.status));
    if (req !== state.manageRequest) return;
    const { conf } = JSON.parse(t);
    document.getElementById("adopt-conf").innerHTML = (conf && conf.length)
      ? conf.map(c => "<option value=\"" + esc(c) + "\">" + esc(c) + "</option>").join("")
      : "<option value=\"\">нет свободных .conf</option>";
  } catch (e) { if (req === state.manageRequest) showErr(e); }

  refreshPending();
}

// Один слушатель на всю таблицу управляемых интерфейсов — data-mgact/
// data-mgid, а не data-act/data-id: те имена уже заняты обработчиком строк
// пиров (см. document.addEventListener("click", …) выше) и висят на всём
// document, совпадение имён увело бы клик к peerAction вместо manageAction.
document.getElementById("mgtb").addEventListener("click", e => {
  const b = e.target.closest("[data-mgact]");
  if (!b) return;
  manageAction(b.dataset.mgid, b.dataset.mgact);
});

async function manageJSON(path, body) {
  const r = await fetch("/api/manage/" + path, {
    method: body === undefined ? "GET" : "POST",
    cache: "no-store",
    headers: body === undefined ? { "Accept": "application/json" } : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  if (!r.ok) throw responseError(r.status, text);
  return JSON.parse(text);
}

async function managePreview(input) {
  const { preview_token, ...request } = await manageJSON("preview", input);
  const dialog = document.getElementById("manage-preview");
  if (dialog.open || state.tab !== "manage") return;
  document.getElementById("adopt-preview").textContent = JSON.stringify(request, null, 2);
  dialog.returnValue = "";
  const closed = new Promise(resolve => dialog.addEventListener("close", resolve, { once: true }));
  dialog.showModal();
  await closed;
  if (dialog.returnValue === "save") return preview_token;
}

async function saveManageRequest(preview_token) {
  await manageJSON("requests", { preview_token });
  showToast("Заявка записана. Выполните на хосте: awg3panel iface apply", "ok");
  refreshPending();
}

window.manageAction = async (id, action) => {
  try {
    const token = await managePreview({ action, id });
    const warning = "Отвязка интерфейса «" + id + "»: панель перестанет его видеть. " +
      "Туннель и клиенты продолжат работать.";
    if (token && confirmByName(id, warning)) await saveManageRequest(token);
  } catch (e) { showErr(e); }
};

document.getElementById("adopt").addEventListener("submit", async e => {
  e.preventDefault();
  const form = e.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  submit.disabled = true;
  const readInput = () => ({
    action: "attach",
    id: document.getElementById("adopt-id").value.trim(),
    title: document.getElementById("adopt-title").value.trim(),
    conf: document.getElementById("adopt-conf").value,
  });
  const input = readInput();
  try {
    const token = await managePreview(input);
    if (!token || JSON.stringify(readInput()) !== JSON.stringify(input)) return;
    if (!confirmByName(input.id, "Подключение интерфейса «" + input.id + "» из " + input.conf + ".")) return;
    await saveManageRequest(token);
    if (JSON.stringify(readInput()) === JSON.stringify(input)) form.reset();
    loadManageTab();
  } catch (err) { showErr(err); }
  finally { submit.disabled = false; }
});
