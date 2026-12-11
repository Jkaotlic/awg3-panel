// Проверка релизов на GitHub и запуск фонового systemd.path-апдейтера (только полная сборка).

const updateState = {
  report: null,
  pollTimer: 0,
  wasRunning: false,
  restarting: false,
  inFlight: false,
};

function updateEl(id) {
  return document.getElementById(id);
}

function updateStateLabel(st) {
  switch (st) {
    case "queued": return "В очереди";
    case "running": return "Выполняется";
    case "succeeded": return "Успешно обновлено";
    case "failed": return "Ошибка обновления (выполнен откат)";
    default: return "Ожидание";
  }
}

function setUpdateError(err) {
  const box = updateEl("updateerr");
  if (!box) return;
  if (!err) {
    box.textContent = "";
    return;
  }
  box.textContent = err instanceof Error ? err.message : String(err);
}

function scheduleUpdatePoll() {
  if (updateState.pollTimer && typeof clearTimeout === "function") {
    clearTimeout(updateState.pollTimer);
  }
  updateState.pollTimer = setTimeout(() => {
    updateState.pollTimer = 0;
    return refreshUpdateStatus(false);
  }, 3000);
}

function renderUpdateUI(rep) {
  if (!rep) return;
  const active = rep.state === "queued" || rep.state === "running";
  if (active) updateState.wasRunning = true;

  const btn = updateEl("updatebtn");
  const badge = updateEl("updatebadge");
  const dot = updateEl("updatedot");
  if (badge) {
    if (rep.state === "running" || rep.state === "queued") {
      badge.textContent = "Обновление…";
    } else if (rep.update_available && rep.latest_tag) {
      badge.textContent = rep.latest_tag + " ↑";
    } else {
      badge.textContent = rep.current_version || "dev";
    }
  }
  if (dot) dot.hidden = !(rep.update_available && !active);
  if (btn) {
    btn.classList.toggle("has-update", Boolean(rep.update_available));
    btn.classList.toggle("is-running", active);
    btn.title = rep.update_available && rep.latest_tag
      ? "Доступно обновление панели: " + rep.latest_tag
      : "Версия панели и проверка обновлений";
  }

  const curEl = updateEl("updatecur");
  const latEl = updateEl("updatelatest");
  const engEl = updateEl("updateengine");
  const stEl = updateEl("updatestate");
  if (curEl) curEl.textContent = rep.current_version || "dev";
  if (latEl) {
    latEl.textContent = rep.latest_tag
      ? (rep.update_available ? rep.latest_tag + " (доступно обновление)" : rep.latest_tag + " (актуально)")
      : "не определена";
  }
  if (engEl) {
    engEl.textContent = rep.engine_version
      ? rep.engine_version + (rep.go_toolchain ? " · " + rep.go_toolchain : "")
      : "—";
  }
  if (stEl) {
    const step = rep.step ? " (" + rep.step + ")" : "";
    stEl.textContent = updateStateLabel(rep.state) + step;
  }

  const link = updateEl("updatelink");
  if (link) {
    if (rep.release_url) {
      link.href = rep.release_url;
      link.hidden = false;
    } else {
      link.hidden = true;
    }
  }

  const notes = updateEl("updatenotes");
  if (notes) {
    if (rep.notes) {
      notes.textContent = rep.notes;
      notes.hidden = false;
    } else {
      notes.textContent = "";
      notes.hidden = true;
    }
  }

  const msg = updateEl("updatemsg");
  if (msg) {
    if (rep.message) {
      msg.textContent = rep.message;
      msg.hidden = false;
    } else {
      msg.textContent = "";
      msg.hidden = true;
    }
  }

  const logBox = updateEl("updatelog");
  if (logBox) {
    if (rep.log_tail) {
      logBox.textContent = rep.log_tail;
      logBox.hidden = false;
    } else {
      logBox.textContent = "";
      logBox.hidden = true;
    }
  }

  const notInst = updateEl("updatenotinstalled");
  if (notInst) notInst.hidden = Boolean(rep.updater_installed);

  const applyBtn = updateEl("updateapplybtn");
  if (applyBtn) {
    const canOffer = Boolean(rep.update_available && rep.latest_tag);
    applyBtn.hidden = !canOffer && !active;
    applyBtn.disabled = updateState.inFlight || active || !rep.updater_installed || !canOffer;
    applyBtn.textContent = active
      ? "Обновляется до " + (rep.target_tag || rep.latest_tag || "…")
      : (rep.latest_tag ? "Обновить до " + rep.latest_tag : "Обновить");
  }

  const reloadPageBtn = updateEl("updatereloadbtn");
  if (reloadPageBtn) {
    reloadPageBtn.hidden = !(updateState.wasRunning && rep.state === "succeeded");
  }

  if (rep.check_error) setUpdateError(rep.check_error);
  else if (!updateState.restarting) setUpdateError("");

  if (active) {
    scheduleUpdatePoll();
  } else if (updateState.wasRunning) {
    updateState.wasRunning = false;
    if (rep.state === "succeeded") {
      showToast("Панель обновлена до " + (rep.target_tag || rep.current_version), "ok");
    } else if (rep.state === "failed") {
      showToast("Обновление не удалось, выполнен откат", "warn");
    }
  }
}

async function refreshUpdateStatus(forceRefresh = false) {
  const url = forceRefresh ? "/api/update/status?refresh=1" : "/api/update/status";
  const checkBtn = updateEl("updatecheckbtn");
  if (forceRefresh && checkBtn) checkBtn.disabled = true;
  try {
    const r = await fetch(url);
    const text = await r.text();
    if (!r.ok) throw responseError(r.status, text);
    const rep = text ? JSON.parse(text) : {};
    updateState.restarting = false;
    updateState.report = rep;
    renderUpdateUI(rep);
    return rep;
  } catch (err) {
    if (updateState.wasRunning) {
      updateState.restarting = true;
      const msg = updateEl("updatemsg");
      if (msg) {
        msg.textContent = "Панель перезапускается, переподключаемся…";
        msg.hidden = false;
      }
      scheduleUpdatePoll();
      return null;
    }
    if (forceRefresh) setUpdateError(err);
    return null;
  } finally {
    if (forceRefresh && checkBtn) checkBtn.disabled = false;
  }
}

async function applyPanelUpdate() {
  const targetTag = updateState.report?.latest_tag;
  if (!targetTag || updateState.inFlight) return;
  updateState.inFlight = true;
  setUpdateError("");
  const applyBtn = updateEl("updateapplybtn");
  if (applyBtn) applyBtn.disabled = true;
  try {
    const r = await fetch("/api/update/apply", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_tag: targetTag }),
    });
    const text = await r.text();
    if (!r.ok) throw responseError(r.status, text);
    const rep = text ? JSON.parse(text) : {};
    updateState.wasRunning = true;
    updateState.report = rep;
    renderUpdateUI(rep);
    showToast("Запущено обновление до " + targetTag, "ok");
  } catch (err) {
    setUpdateError(err);
    showErr(err);
  } finally {
    updateState.inFlight = false;
    const rep = updateState.report;
    if (applyBtn && rep) {
      const active = rep.state === "queued" || rep.state === "running";
      applyBtn.disabled = active || !rep.updater_installed || !rep.update_available;
    }
  }
}

function initUpdaterUI() {
  const btn = updateEl("updatebtn");
  const dlg = updateEl("updatedlg");
  if (!btn || !dlg) return;

  btn.onclick = () => {
    setUpdateError("");
    if (typeof dlg.showModal === "function") dlg.showModal();
    if (typeof focusDialog === "function") focusDialog(dlg);
    refreshUpdateStatus(false);
  };

  const closeBtn = updateEl("updateclose");
  if (closeBtn) closeBtn.onclick = () => dlg.close();

  const checkBtn = updateEl("updatecheckbtn");
  if (checkBtn) checkBtn.onclick = () => refreshUpdateStatus(true);

  const applyBtn = updateEl("updateapplybtn");
  if (applyBtn) applyBtn.onclick = () => applyPanelUpdate();

  const reloadBtn = updateEl("updatereloadbtn");
  if (reloadBtn) reloadBtn.onclick = () => location.reload();

  refreshUpdateStatus(false);
}
