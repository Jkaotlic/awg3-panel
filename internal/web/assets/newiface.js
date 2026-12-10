// --- Вкладка «Новый интерфейс» (задача 9). Скрипт ничего не сохраняет и
// никуда не отправляет: он получает готовый текст с сервера и кладёт его на
// страницу. Текст блока СЧИТАН НА СЕРВЕРЕ (issuer.ServerBlock) — здесь его
// намеренно не собирают из полей ответа строками, иначе формат секции
// [Interface] существовал бы в двух местах и однажды разошёлся бы молча. ---

// Последний показанный блок держится в переменной, а не вычитывается из DOM
// при копировании: textContent <pre> совпадает с исходным текстом только
// пока никто не тронул разметку, а буфер обмена должен получить ровно то,
// что прислал сервер.
let lastIfaceBlock = "";
let lastIfaceClientBlock = "";
let ifaceParamsRequest = 0;

document.getElementById("ifaceopentune").onclick = () => selectTab("junktune");
document.getElementById("draftpreset").onchange = e => {
  document.getElementById("draftcustomdomains").hidden = e.target.value !== "custom";
};
document.getElementById("draftpaddingon").onchange = e => {
  document.getElementById("draftpadding").disabled = !e.target.checked;
};

const draftSource = document.getElementById("draftsource");
const draftJitterFields = ["jc", "jmin", "jmax"];
draftSource.onchange = () => {
  const copying = Boolean(draftSource.value);
  for (const id of ["genifaceprofile", "draftpreset", "draftdomains", "draftfields", ...draftJitterFields.map(key => "draft" + key)]) {
    document.getElementById(id).disabled = copying;
  }
};

function renderDraftSources() {
  if (state.tab !== "newiface") return;
  const selected = draftSource.value;
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "Выберите пира…";
  const enabled = (window.__peers || []).filter(peer => peer.enabled);
  draftSource.replaceChildren(placeholder, ...enabled.map(peer => {
    const option = document.createElement("option");
    option.value = peer.id;
    option.textContent = peer.name;
    return option;
  }));
  draftSource.value = enabled.some(peer => peer.id === selected) ? selected : "";
  draftSource.onchange();
}

function renderIfaceJitter(jitter, updateInputs = false) {
  document.getElementById("ifacejitter").textContent = formatJitter(jitter);
  if (updateInputs) {
    for (const key of draftJitterFields) document.getElementById("draft" + key).value = jitter[key];
  }
  if (lastIfaceClientBlock) {
    const stripped = lastIfaceClientBlock.replace(/^J(c|min|max) = .*(?:\r?\n)?/gm, "").replace(/\n{2,}/g, "\n").trimEnd();
    lastIfaceClientBlock = jitter.jc > 0
      ? (stripped ? stripped + "\n" : "") + formatJitter(jitter).trimEnd() + "\n"
      : (stripped ? stripped + "\n" : "");
    document.getElementById("ifaceclientblock").textContent = lastIfaceClientBlock;
  }
}

document.getElementById("genifacebtn").onclick = async () => {
  const {iface, selection} = state;
  const request = ++ifaceParamsRequest;
  try {
    const profile = document.getElementById("genifaceprofile").value || "quic_initial";
    const preset = profile === "none" ? "default" : document.getElementById("draftpreset").value || "default";
    const values = draftJitterFields.map(key => String(document.getElementById("draft" + key).value).trim());
    if (!draftSource.value && values.some(Boolean) && !values.every(v => /^\d+$/.test(v))) {
      throw new Error("Укажите все три значения Jc, Jmin и Jmax или оставьте их пустыми.");
    }
    const jitter = values.every(Boolean) ? Object.fromEntries(draftJitterFields.map((key, i) => [key, Number(values[i])])) : undefined;
    const r = await api("POST", "/generate/obfuscation-draft", draftSource.value ? {source_peer: draftSource.value} : {
      profile, host_preset: preset,
      domains: preset === "custom" ? document.getElementById("draftdomains").value.trim() : "",
      timing_jitter: Boolean(document.getElementById("drafttiming").checked),
      content_padding: document.getElementById("draftpaddingon").checked ? document.getElementById("draftpadding").value.trim() : "",
      disable_cookies: Boolean(document.getElementById("draftcookies").checked),
      random_trailers: Boolean(document.getElementById("drafttrailers").checked),
      jitter,
    }, iface);
    if (selection !== state.selection || request !== ifaceParamsRequest) return;
    const label = findJunkProfileLabels[r.profile] || r.profile;
    document.getElementById("ifacemimicry").textContent = "Мимикрия " + label +
      (r.domain ? " · " + r.domain : "") + " · UDP " + r.listen_port;
    lastIfaceBlock = r.server_block;
    document.getElementById("ifaceblock").textContent = r.server_block;
    lastIfaceClientBlock = r.client_block;
    renderIfaceJitter(r.jitter, !jitter);
    document.getElementById("ifacei1").textContent =
      r.cps.flatMap((value, i) => value ? ["I" + (i + 1) + " = " + value] : []).join("\n");
    document.getElementById("ifacekeepalive").textContent = "Для [Peer] клиента\nPersistentKeepalive = " + r.keepalive;
    document.getElementById("ifaceout").hidden = false;
    document.getElementById("ifaceempty").hidden = true;
    showToast("Комплект сгенерирован. Ничего не применено — вставьте его руками.", "warn");
  } catch (e) {
    if (selection === state.selection && request === ifaceParamsRequest) showErr(e);
  }
};

const ifaceJitterButton = document.getElementById("genifacejitter");
ifaceJitterButton.onclick = async () => {
  const {iface, selection} = state;
  const request = ifaceParamsRequest;
  ifaceJitterButton.disabled = true;
  try {
    const jitter = await api("POST", "/generate/jitter", undefined, iface);
    if (selection === state.selection && request === ifaceParamsRequest) renderIfaceJitter(jitter);
  } catch (err) {
    if (selection === state.selection && request === ifaceParamsRequest) showErr(err);
  } finally {
    ifaceJitterButton.disabled = false;
  }
};

async function copyIfaceBlock(block) {
  try {
    // navigator.clipboard существует только в защищённом контексте — то же
    // рассуждение и та же честность отказа, что у кнопки копирования
    // публичного ключа сервера в #srvline.
    await copyText(block);
    showToast("Блок скопирован в буфер обмена.", "ok");
  } catch (err) { showErr(err); }
}
document.getElementById("copyifaceblock").onclick = () => copyIfaceBlock(lastIfaceBlock);
document.getElementById("copyifaceclient").onclick = () => copyIfaceBlock(lastIfaceClientBlock);
const copyIfaceI1Btn = document.getElementById("copyifacei1");
if (copyIfaceI1Btn) {
  copyIfaceI1Btn.onclick = () => {
    const text = document.getElementById("ifacei1").textContent;
    if (!text) {
      showToast("Сигнатурные пакеты не заданы.", "warn");
      return;
    }
    copyIfaceBlock(text);
  };
}
