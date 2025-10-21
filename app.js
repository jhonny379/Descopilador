// Utilidades de UI
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const STEPS = ["init", "manifest", "components", "files", "signature", "dex", "diff", "done"];

function renderBadge(text, type = "") {
  const cls = type ? `badge ${type}` : "badge";
  return `<span class="${cls}">${text}</span>`;
}

function setProgress(id, pct) {
  const el = $(id);
  if (!el) return;
  el.style.width = `${Math.max(0, Math.min(100, pct))}%`;
}

function renderSteps(containerSel) {
  const container = $(containerSel);
  if (!container) return;
  container.innerHTML = STEPS.map(s => `<span class="step" data-step="${s}"><span class="dot"></span>${s}</span>`).join("");
}

function setStepState(containerSel, phase) {
  const container = $(containerSel);
  if (!container) return;
  const idx = STEPS.indexOf(phase);
  $$(".step", container).forEach((el, i) => {
    el.classList.remove("active", "done");
    if (i < idx) el.classList.add("done");
    if (i === idx) el.classList.add("active");
  });
}

function renderBadges(containerSel, payload) {
  const container = $(containerSel);
  if (!container) return;
  const badges = [];
  if (payload.phase) badges.push(renderBadge(`Etapa: ${payload.phase}`, "primary"));
  if (payload.elapsed_ms != null) badges.push(renderBadge(`Tempo: ${(payload.elapsed_ms/1000).toFixed(1)}s`));
  if (payload.eta_ms != null) badges.push(renderBadge(`ETA: ${(payload.eta_ms/1000).toFixed(1)}s`, "warning"));

  const d = payload.details || {};
  if (d.permissions != null) badges.push(renderBadge(`Permissões: ${d.permissions}`));
  if (d.files != null) badges.push(renderBadge(`Arquivos: ${d.files}`));
  if (d.dex_total != null) badges.push(renderBadge(`DEX: ${d.dex_total}`));
  if (d.dex_current != null && d.dex_total != null) badges.push(renderBadge(`DEX ${d.dex_current}/${d.dex_total}`));
  if (d.classes != null) badges.push(renderBadge(`Classes: ${d.classes}`));
  if (d.methods != null) badges.push(renderBadge(`Métodos: ${d.methods}`));
  if (d.signature != null) badges.push(renderBadge(`Assinatura: ${d.signature}`, "success"));

  container.innerHTML = badges.join("");
}

function renderUnifiedFiles(listDiff) {
  const container = $("#filesUnifiedList");
  if (!container || !listDiff) return;
  const items = [
    ...(listDiff.only_a || []).map(name => ({ name, source: "A" })),
    ...(listDiff.only_b || []).map(name => ({ name, source: "B" })),
    ...(listDiff.both || []).map(name => ({ name, source: "Ambos" })),
  ].sort((a, b) => a.name.localeCompare(b.name));
  window.__filesUnifiedItems = items;
  const html = items.map(({name, source}) => (
    `<div class="file-item"><span>${name}</span><span class="chips">${source === 'A' ? '<span class="chip a">A</span>' : source === 'B' ? '<span class="chip b">B</span>' : '<span class="chip ambos">Ambos</span>'}</span></div>`
  )).join("");
  container.innerHTML = html;
}

function filterUnifiedFiles(term) {
  const container = $("#filesUnifiedList");
  const items = window.__filesUnifiedItems || [];
  const filtered = (term ? items.filter(i => i.name.toLowerCase().includes(term.toLowerCase())) : items);
  const html = filtered.map(({name, source}) => (
    `<div class="file-item"><span>${name}</span><span class="chips">${source === 'A' ? '<span class="chip a">A</span>' : source === 'B' ? '<span class="chip b">B</span>' : '<span class="chip ambos">Ambos</span>'}</span></div>`
  )).join("");
  container.innerHTML = html;
}

// Lógica principal
function setup() {
  const btn = $("#analyzeBtn");
  const fileA = $("#apkA");
  const fileB = $("#apkB");

  renderSteps("#stepsA");
  renderSteps("#stepsB");
  renderSteps("#stepsAll");

  $("#fileSearch").addEventListener("input", (e) => filterUnifiedFiles(e.target.value));

  btn.addEventListener("click", async () => {
    const a = fileA.files[0];
    const b = fileB.files[0];
    if (!a || !b) {
      alert("Selecione os dois APKs para comparar.");
      return;
    }

    // Reset UI
    setProgress("#progressA", 0);
    setProgress("#progressB", 0);
    setProgress("#progressAll", 0);
    $("#detailsA").innerHTML = "";
    $("#detailsB").innerHTML = "";
    $("#detailsAll").innerHTML = "";
    renderSteps("#stepsA");
    renderSteps("#stepsB");
    renderSteps("#stepsAll");

    const fd = new FormData();
    fd.append("apk1", a);
    fd.append("apk2", b);

    const resInit = await fetch("/api/analyze", { method: "POST", body: fd });
    if (!resInit.ok) {
      alert("Falha na análise. Verifique os APKs e tente novamente.");
      return;
    }
    const { task_id } = await resInit.json();

    const es = new EventSource(`/api/progress/${task_id}`);
    es.onmessage = async (evt) => {
      try {
        const payload = JSON.parse(evt.data);
        const { type, progress, apk, phase } = payload;

        if (type === "progress") {
          if (apk === "APK A") {
            setProgress("#progressA", progress || 0);
            renderBadges("#detailsA", payload);
            setStepState("#stepsA", phase);
          } else if (apk === "APK B") {
            setProgress("#progressB", progress || 0);
            renderBadges("#detailsB", payload);
            setStepState("#stepsB", phase);
          } else {
            setProgress("#progressAll", progress || 0);
            renderBadges("#detailsAll", payload);
            setStepState("#stepsAll", phase);
          }
        } else if (type === "done") {
          es.close();
          const r = await fetch(`/api/result/${task_id}`);
          const data = await r.json();
          const diff = data.diff || {};
          renderReport(diff);
          const listDiff = (diff.files || {}).list;
          renderUnifiedFiles(listDiff);
        } else if (type === "error") {
          es.close();
          alert(payload.message || "Erro durante a análise.");
        }
      } catch (e) { /* ignore parse errs */ }
    };
  });
}

function renderReport(diff) {
  const root = $("#report");
  const blocks = [];

  const summary = diff.summary || {};
  blocks.push(`<div class="card"><h3>Resumo</h3><div class="list"><div>Pacote A: ${summary.package_a || '-'} </div><div>Pacote B: ${summary.package_b || '-'} </div></div></div>`);

  const sdk = diff.sdk || {};
  blocks.push(`<div class="card"><h3>SDK</h3><div class="list"><div>minSdk: A ${sdk.a?.min ?? '-'} / B ${sdk.b?.min ?? '-'}</div><div>targetSdk: A ${sdk.a?.target ?? '-'} / B ${sdk.b?.target ?? '-'}</div></div></div>`);

  const permissions = diff.permissions || {};
  blocks.push(`<div class="card"><h3>Permissões</h3><div class="list">` +
    `<div>Somente A: ${(permissions.removed || permissions.only_a || []).length}</div>` +
    `<div>Somente B: ${(permissions.added || permissions.only_b || []).length}</div>` +
    `<div>Ambas: ${(permissions.common || permissions.both || []).length}</div>` +
  `</div></div>`);

  const components = diff.components || {};
  blocks.push(`<div class="card"><h3>Componentes</h3><div class="list">` +
    `<div>Somente A: ${(components.removed || components.only_a || []).length}</div>` +
    `<div>Somente B: ${(components.added || components.only_b || []).length}</div>` +
    `<div>Ambas: ${(components.common || components.both || []).length}</div>` +
  `</div></div>`);

  const dex = diff.dex || {};
  const agg = dex.aggregate || {};
  blocks.push(`<div class="card"><h3>DEX</h3><div class="list">` +
    `<div>Classes A/B: ${agg.classes?.a ?? '-'} / ${agg.classes?.b ?? '-'}</div>` +
    `<div>Métodos A/B: ${agg.methods?.a ?? '-'} / ${agg.methods?.b ?? '-'}</div>` +
    `<div>Campos A/B: ${agg.fields?.a ?? '-'} / ${agg.fields?.b ?? '-'}</div>` +
  `</div></div>`);

  const files = diff.files || {};
  const counts = files.counts || {};
  blocks.push(`<div class="card"><h3>Arquivos (Contagem)</h3><div class="list">` +
    `<div>Total A/B: ${counts.total?.a ?? '-'} / ${counts.total?.b ?? '-'}</div>` +
    `<div>DEX A/B: ${counts.dex_files?.a ?? '-'}/${counts.dex_files?.b ?? '-'}</div>` +
    `<div>Nativos A/B: ${counts.native_libs?.a ?? '-'}/${counts.native_libs?.b ?? '-'}</div>` +
    `<div>Assets A/B: ${counts.assets?.a ?? '-'}/${counts.assets?.b ?? '-'}</div>` +
    `<div>Resources A/B: ${counts.resources?.a ?? '-'}/${counts.resources?.b ?? '-'}</div>` +
  `</div></div>`);

  const signature = diff.signature || {};
  blocks.push(`<div class="card"><h3>Assinatura</h3><div class="list">` +
    `<div>Mesma SHA256: ${signature.same_sha256 ? 'Sim' : 'Não'}</div>` +
    `<div>Presença A/B: ${(signature.present_a ? 'Sim' : 'Não')} / ${(signature.present_b ? 'Sim' : 'Não')}</div>` +
  `</div></div>`);

  root.innerHTML = blocks.join("");
}

window.addEventListener("DOMContentLoaded", setup);