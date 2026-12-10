let junkTuneVisit = 0;

function loadJunkTuneTab() {
  const panel = document.getElementById("qrtune");
  const {iface, peer} = panel.dataset;
  const visit = ++junkTuneVisit;
  const current = () => state.tab === "junktune" && visit === junkTuneVisit;
  const start = document.getElementById("qrtunestart");
  const cancel = document.getElementById("qrtunecancel");
  const status = document.getElementById("qrtunestatus");
  const attempts = document.getElementById("qrtuneattempts");
  const choice = document.getElementById("qrtunechoice");
  const select = document.getElementById("qrtuneselection");
  const apply = document.getElementById("qrtuneapply");
  const fields = document.getElementById("tunefields");
  const profile = document.getElementById("tuneprofile");
  const hostPreset = document.getElementById("tunepreset");
  const domains = document.getElementById("tunedomains");
  const maxAttempts = document.getElementById("tunemaxattempts");
  const optionsSummary = document.getElementById("tuneoptionssummary");
  const threshold = document.getElementById("tunethreshold");
  const autoApply = document.getElementById("tuneautoapply");
  const preview = document.getElementById("tunedpreview");
  const packets = document.getElementById("tunedpackets");
  const copyPackets = document.getElementById("copytunedpackets");
  const setup = document.getElementById("tunesetup");
  const target = document.getElementById("tunetarget");
  const download = document.getElementById("tunedconfig");
  const wizard = document.getElementById("tuneguide");
  const ready = Boolean(iface && peer);
  const jumpResults = document.getElementById("tunejumpresults");
  const focusResults = () => document.getElementById("tuneresultheading").focus();
  jumpResults.onclick = focusResults;
  jumpResults.hidden = true;
  wizard.hidden = !ready;
  setup.hidden = ready;
  document.getElementById("tuneadvanced").open = false;
  profile.value = "random";
  hostPreset.value = "default";
  domains.value = "";
  maxAttempts.value = 10;
  threshold.value = 95;
  start.disabled = true;
  autoApply.checked = false;
  cancel.hidden = choice.hidden = download.hidden = true;
  attempts.replaceChildren();
  fields.disabled = !ready;
  target.hidden = !ready;
  if (!ready) {
    status.textContent = "Подключите отдельный тестовый туннель Keenetic, чтобы начать подбор.";
    return;
  }
  const lab = iface === state.iface && window.__peers?.find(p => p.id === peer);
  target.textContent = lab
    ? "На Keenetic проверяется «" + lab.name + "» (" + iface + ")."
    : "На Keenetic проверяется выделенный туннель интерфейса " + iface + ".";
  const path = "/peers/" + encodeURIComponent(peer);
  const base = path + "/junktune";
  let job;
  let generation = 0;

  function updateOptionsSummary() {
    optionsSummary.textContent = "Профиль «" + (findJunkProfileLabels[profile.value] || "Случайный") +
      "», лимит вариантов — " + (Number(maxAttempts.value) || 10) + ".";
  }

  function updateDomainControls() {
    document.getElementById("tunedomaincontrol").hidden = profile.value === "none";
    document.getElementById("tunecustomdomains").hidden = profile.value === "none" || hostPreset.value !== "custom";
    updateOptionsSummary();
  }
  profile.onchange = hostPreset.onchange = updateDomainControls;
  maxAttempts.oninput = updateOptionsSummary;
  updateDomainControls();

  function renderSelection() {
    const item = job?.result?.attempts?.[Number(select.value)];
    const lines = (item?.cps || []).flatMap((v, i) => v ? ["I" + (i + 1) + " = " + v] : []);
    packets.textContent = job?.options ? (lines.join("\n") || "Без I1–I5") : "Текущие I1–I5 сохраняются";
    preview.href = apiURL(base + "/export?" + new URLSearchParams({id: job.id, attempt: select.value}), iface);
  }
  select.onchange = renderSelection;
  if (copyPackets) {
    copyPackets.onclick = async () => {
      const text = packets.textContent;
      if (!text || text === "Без I1–I5" || text === "Текущие I1–I5 сохраняются") {
        showToast("Сигнатурные пакеты не заданы.", "warn");
        return;
      }
      try {
        await copyText(text);
        showToast("Пакеты I1–I5 скопированы.", "ok");
      } catch (err) { showErr(err); }
    };
  }

  function render(next) {
    if (!job && next.options) {
      profile.value = next.options.profile || "random";
      hostPreset.value = next.options.host_preset || "default";
      domains.value = next.options.domains || "";
      maxAttempts.value = next.options.max_attempts || 10;
      threshold.value = next.options.threshold_pct || 95;
      updateDomainControls();
    }
    job = next;
    attempts.replaceChildren();
    select.replaceChildren();
    const result = next.result || {};
    const options = [];
    for (const [index, item] of (result.attempts || []).entries()) {
      const row = document.createElement("li");
      const j = item.jitter;
      const name = index === 0 ? "Исходный профиль" : "Вариант " + index;
      const signature = item.profile && item.profile !== "current" ? (findJunkProfileLabels[item.profile] || item.profile) : "";
      const description = [signature, item.domain].filter(Boolean).join(" / ");
      const recommended = index === result.best;
      const latency = next.options ? item.avg_ms : item.median_ms;
      row.className = recommended ? "attempt recommended" : "attempt";
      const title = document.createElement("strong");
      title.textContent = name + (recommended ? " — рекомендован" : "");
      const detail = document.createElement("span");
      detail.textContent = [description, j.jc + " пак., " + j.jmin + "–" + j.jmax + " Б"].filter(Boolean).join(" • ");
      const score = document.createElement("span");
      score.className = "attempt-score";
      score.textContent = item.runs ? item.successes + " из " + item.runs + (item.successes ? " · " + latency + " мс" : "") : "Ожидает замера";
      row.append(title, detail, score);
      attempts.append(row);
      if (item.successes && !next.running && (next.can_apply ?? !next.error) && (!next.options || item.runs === 3)) {
        const option = document.createElement("option");
        option.value = String(index);
        option.textContent = name + (recommended ? " (рекомендован)" : "");
        options.push(option);
      }
    }
    select.replaceChildren(...options);
    if (options.length) {
      const preferred = String(result.best);
      select.value = options.some(option => option.value === preferred) ? preferred : options[0].value;
      renderSelection();
    }
    jumpResults.hidden = !next.id;
    jumpResults.textContent = next.running ? "К ходу проверки" : "К последнему результату";
    start.disabled = Boolean(next.running);
    fields.disabled = Boolean(next.running);
    cancel.hidden = !next.running;
    cancel.disabled = false;
    apply.disabled = false;
    choice.hidden = !options.length;
    download.hidden = next.applied == null;
    if (next.applied != null) {
      download.href = apiURL(path + "/config", iface);
      download.hidden = false;
    }
    if (next.error) {
      status.textContent = next.error + (options.length ? " Завершённые попытки доступны ниже." : "");
    } else if (next.running) {
      status.textContent = "Keenetic проверяет варианты. Здесь появятся замеры каждого.";
    } else if (next.applied != null) {
      status.textContent = "Вариант сохранён в тестовом профиле. Скачайте обновлённый .conf.";
    } else if (!next.id) {
      status.textContent = "Нажмите «Начать проверку». Здесь появится результат.";
    } else if (!options.length) {
      status.textContent = "Рабочих вариантов не найдено. Проверьте доступность тестового туннеля и попробуйте снова.";
    } else {
      status.textContent = result.best === 0
        ? "Текущий профиль оказался лучшим на маршруте Keenetic."
        : "Рекомендуемый на маршруте Keenetic вариант уже выбран.";
    }
  }

  async function update(method, suffix = "", body) {
    const request = ++generation;
    try {
      const next = await api(method, base + suffix, body, iface);
      if (!current() || request !== generation) return;
      render(next);
      if (next.running) {
        setTimeout(() => {
          if (current() && request === generation) update("GET");
        }, 1200);
      }
    } catch (err) {
      if (!current() || request !== generation) return;
      status.textContent = "Не удалось обновить подбор. " + err.message + " Проверьте подключение к AWG Manager.";
      start.disabled = Boolean(job?.running);
      fields.disabled = start.disabled;
      cancel.disabled = false;
      const clientErr = err?.status >= 400 && err?.status < 500;
      if (job?.running || (method === "GET" && !clientErr)) {
        setTimeout(() => {
          if (current() && request === generation) update("GET");
        }, 2000);
      }
    }
  }

  status.textContent = "Загрузка состояния подбора…";
  start.onclick = () => {
    if (!current() || start.disabled) return;
    start.disabled = true;
    fields.disabled = true;
    choice.hidden = download.hidden = true;
    status.textContent = "Запускаем проверку на Keenetic…";
    focusResults();
    const chosenProfile = profile.value || "random";
    const preset = chosenProfile === "none" ? "default" : hostPreset.value || "default";
    const options = {
      profile: chosenProfile, host_preset: preset,
      domains: preset === "custom" ? domains.value.trim() : "",
      max_attempts: Number(maxAttempts.value) || 10,
      threshold_pct: Number(threshold.value) || 95,
      auto_apply: Boolean(autoApply.checked),
    };
    autoApply.checked = false;
    return update("POST", "", options);
  };
  cancel.onclick = () => {
    if (!current() || !job?.running || cancel.disabled) return;
    cancel.disabled = true;
    return update("POST", "/cancel", {id: job.id});
  };
  apply.onclick = async () => {
    if (!current() || choice.hidden || apply.disabled) return;
    apply.disabled = start.disabled = true;
    try {
      await api("POST", base + "/apply", {id: job.id, attempt: Number(select.value)}, iface);
      if (!current()) return;
      status.textContent = "Вариант сохранён в тестовом профиле. Скачайте обновлённый .conf.";
      download.href = apiURL(path + "/config", iface);
      download.hidden = false;
      apply.disabled = start.disabled = false;
      refresh();
    } catch (err) {
      if (current()) {
        status.textContent = "Ошибка применения: " + err.message;
        apply.disabled = start.disabled = false;
      }
    }
  };
  update("GET");
}

const findJunkProfileLabels = {
  random: "Случайный", quic_initial: "QUIC Initial", dns: "DNS", sip: "SIP",
  stun: "STUN", dtls: "DTLS", none: "Без I1–I5",
};
