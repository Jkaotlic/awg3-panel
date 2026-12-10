// --- Вкладка «Умолчания» (задача 11, Step 7 брифа). В отличие от
// оверрайдов пира, у Defaults нет наследования — это сам корень, от
// которого наследуют, поэтому здесь нет ни плейсхолдеров, ни галочек
// «пусто»: форма всегда показывает и всегда шлёт полный конкретный набор
// значений. endpoint/allowed_ips обязаны быть непустыми (issuer.
// ValidateDefaults) — это же выражено атрибутом required. ---

async function loadDefaultsTab() {
  const f = document.getElementById("defaultsform");
  const errEl = document.getElementById("defaultserr");
  const {iface, selection} = state;
  const request = ++state.defaultsRequest;
  const title = document.querySelector(".iface.active")?.textContent.trim() || iface;
  document.getElementById("defaultsiface").textContent = "Текущий интерфейс · " + title;
  const save = document.getElementById("defaults-save");
  save.disabled = true;
  f.inert = true;
  errEl.textContent = "Загружаем настройки…";
  try {
    const d = state.defaults ?? await api("GET", "/defaults", undefined, iface);
    if (selection !== state.selection || request !== state.defaultsRequest) return;
    state.defaults = d;
    f.endpoint.value = d.endpoint || "";
    f.allowed_ips.value = d.allowed_ips || "";
    f.dns.value = d.dns || "";
    f.keepalive.value = d.keepalive || "";
    f.jc.value = d.jc;
    f.jmin.value = d.jmin;
    f.jmax.value = d.jmax;
    f.extra.value = Object.entries(d.extra || {}).map(([k, v]) => k + " = " + v).join("\n");
    document.getElementById("defaultsi1profile").value = "";
    const defPreset = document.getElementById("defaultsi1preset");
    if (defPreset) defPreset.value = "default";
    const defMulti = document.getElementById("defaultsi1multi");
    if (defMulti) defMulti.checked = true;
    errEl.textContent = "";
    f.inert = false;
    save.disabled = false;
  } catch (e) {
    if (selection === state.selection && request === state.defaultsRequest) {
      errEl.textContent = "Ошибка: " + e.message;
    }
  }
}

document.getElementById("defaultsform").addEventListener("submit", async e => {
  e.preventDefault();
  const f = e.target;
  const {iface, selection} = state;
  const save = document.getElementById("defaults-save");
  if (save.disabled || f.inert) return;
  save.disabled = true;
  const errEl = document.getElementById("defaultserr");
  errEl.textContent = "";
  try {
    for (const key of ["jc", "jmin", "jmax"]) {
      if (!/^-?\d+$/.test(f[key].value.trim())) {
        throw new Error("поле " + key + " должно быть целым числом");
      }
    }
    const extra = parseExtra(f.extra.value);
    await api("PUT", "/defaults", {
      endpoint: f.endpoint.value.trim(),
      allowed_ips: f.allowed_ips.value.trim(),
      dns: f.dns.value.trim(),
      keepalive: f.keepalive.value.trim(),
      jc: Number(f.jc.value.trim()),
      jmin: Number(f.jmin.value.trim()),
      jmax: Number(f.jmax.value.trim()),
      extra,
    }, iface);
    if (selection !== state.selection) return;
    // Плейсхолдеры наследования в модалке правки пира обязаны отразить
    // новые умолчания при следующем открытии — сброс кэша, не рефетч:
    // openEdit загрузит их заново лениво, когда действительно понадобятся.
    state.defaults = null;
    // Раньше подтверждение писалось прямо сюда («Сохранено.», зелёным) —
    // теперь тостом (задача 6): #defaultserr остаётся местом только для
    // ОШИБКИ этой формы, поэтому переключать её цвет туда-обратно больше
    // не нужно, он всегда var(--bad) по инлайновому стилю в разметке.
    showToast("Настройки по умолчанию сохранены.", "ok");
    refresh();
  } catch (e) {
    if (selection === state.selection) errEl.textContent = "Ошибка: " + e.message;
  } finally {
    if (selection === state.selection) save.disabled = false;
  }
});

document.getElementById("defaultsback").onclick = () => selectTab("peers");
document.getElementById("defaultsgenjitter").onclick = () => fillJitter(document.getElementById("defaultsform"));
document.getElementById("defaultsgeni1").onclick = () =>
  fillI1(
    document.getElementById("defaultsform"),
    document.getElementById("defaultsi1profile"),
    document.getElementById("defaultsi1preset"),
    document.getElementById("defaultsi1multi"),
  );
