"use strict";

// Toutes les données affichées viennent de tiers (sources TI, DNS, RDAP…) : on construit le DOM avec textContent uniquement.
const $ = (id) => document.getElementById(id);

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "style") Object.assign(node.style, v); // CSSOM : autorisé par la CSP (pas d'attribut style)
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) if (c != null) node.append(c.nodeType ? c : document.createTextNode(String(c)));
  return node;
}
const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); };

const VERDICTS = {
  CONFIRMED_MALICIOUS: ["Malveillante (confirmée)", "v-malicious"],
  HIGH_RISK: ["Risque élevé", "v-high"],
  SUSPICIOUS: ["Suspecte", "v-suspicious"],
  CLEAN: ["Aucune menace détectée", "v-clean"],
  UNKNOWN: ["Indéterminé", "v-unknown"],
};
const SOURCE_VERDICTS = {
  MALICIOUS: ["Malveillant", "v-malicious"], SUSPICIOUS: ["Suspect", "v-suspicious"],
  CLEAN: ["Rien trouvé", "v-clean"], UNKNOWN: ["Inconnu", "v-unknown"], ERROR: ["Erreur", "v-unknown"],
};
const BOOL_FEATURES_UNIT = "bool";
let lastJson = null;
let countdownTimer = null;
let busy = false;
let features = [];

function pill(map, key) {
  const [label, cls] = map[key] || [key, "v-unknown"];
  return el("span", { class: "pill " + cls, text: label });
}

function formatDomainMatches(matches) {
  if (!matches.length) return "Aucune ressemblance détectée";
  return el("ul", {}, matches.map((m) => {
    const details = [m.technique_label];
    if (m.distance != null) details.push(`distance ${m.distance}`);
    const description = details.filter(Boolean).join(", ");
    const characters = (m.characters || []).map(c => `${c.character} (${c.codepoint}) → ${c.looks_like}`).join(", ");
    return el("li", { text: `${m.legitimate_domain}${description ? ` — ${description}` : ""}${characters ? ` ; ${characters}` : ""}` });
  }));
}

function formatValue(f) {
  if (f.status === "not_applicable") return "Non applicable";
  if (f.missing_suspected) return el("span", { class: "na", text: "Non disponible" });
  if (f.name === "typosquatting_matches" && Array.isArray(f.value)) return formatDomainMatches(f.value);
  if (f.unit === BOOL_FEATURES_UNIT || typeof f.value === "boolean") return f.value ? "Oui" : "Non";
  if (Array.isArray(f.value)) {
    if (!f.value.length) return "Aucun";
    if (f.value.every(v => typeof v !== "object")) return f.value.join(" · ");
    return el("pre", { text: JSON.stringify(f.value, null, 2) });
  }
  if (typeof f.value === "object" && f.value !== null) return el("pre", { text: JSON.stringify(f.value, null, 2) });
  if (f.value === null || f.value === undefined || f.value === "") return el("span", { class: "na", text: "—" });
  if (typeof f.value === "number") {
    const v = Number.isInteger(f.value) ? f.value : Math.round(f.value * 100) / 100;
    return f.unit ? `${v.toLocaleString("fr-FR")} ${f.unit}` : v.toLocaleString("fr-FR");
  }
  return String(f.value);
}

function showError(message, retryAfter) {
  clear($("error"));
  $("error").append(el("p", { text: message }));
  $("error").hidden = false;
  $("result").hidden = true;
  $("error").focus();
  if (retryAfter) startCountdown(retryAfter);
}

function startCountdown(seconds) {
  clearInterval(countdownTimer);
  const btn = $("submit");
  let left = seconds;
  btn.disabled = true;
  const tick = () => {
    if (left <= 0) { clearInterval(countdownTimer); countdownTimer = null; btn.disabled = false; btn.textContent = "Analyser le lien ↗"; return; }
    btn.textContent = `Patientez ${left} s`;
    left -= 1;
  };
  tick();
  countdownTimer = setInterval(tick, 1000);
}

function renderVerdict(r) {
  const risk = r.risk;
  const [label, cls] = VERDICTS[risk.verdict] || VERDICTS.UNKNOWN;
  const badge = $("verdict-badge");
  badge.textContent = label;
  badge.className = "badge " + cls;
  const pct = risk.score == null ? 0 : Math.round(risk.score * 100);
  const meter = $("score-meter");
  meter.hidden = risk.score == null;
  meter.className = "meter " + cls;
  meter.setAttribute("aria-valuenow", String(pct));
  meter.setAttribute("aria-valuetext", risk.score == null ? "indéterminé" : `${pct} sur 100`);
  meter.value = pct;
  $("score-text").textContent = risk.score == null
    ? "Indéterminé" : `${pct} / 100 — confiance ${Math.round(risk.confidence * 100)} %`;
  $("target").textContent = r.target.url;

  const reasons = $("reasons");
  clear(reasons);
  for (const reason of risk.reasons) reasons.append(el("li", { text: reason }));

  const caveats = [];
  if (risk.verdict === "CLEAN") caveats.push("Aucune détection n'est pas une preuve d'innocuité : les attaques récentes sont souvent inconnues des bases.");
  if (risk.verdict === "HIGH_RISK" && !risk.decisive_source) caveats.push("Verdict issu du modèle et des indices de forme, sans confirmation d'une base de menaces : à vérifier.");
  for (const n of r.notes || []) caveats.push(n);
  $("caveat").textContent = caveats.join(" ");

  const c = r.cache || {};
  $("cache-note").textContent = c.hit
    ? `Résultat en cache (analysé il y a ${c.age_seconds < 90 ? c.age_seconds + " s" : Math.round(c.age_seconds / 60) + " min"}).`
    : `Analysé en ${((r.meta.scan_duration_ms || 0) / 1000).toFixed(1)} s.`;
}

function renderSources(r) {
  const body = $("sources").querySelector("tbody");
  clear(body);
  if (!r.sources.length) {
    body.append(el("tr", {}, el("td", { colspan: "4", class: "na", text: "Aucune source configurée sur ce serveur." })));
    return;
  }
  for (const s of r.sources) {
    const name = s.authoritative ? `${s.name} (autoritaire)` : s.name;
    body.append(el("tr", {},
      el("td", { text: name }), el("td", {}, pill(SOURCE_VERDICTS, s.verdict)),
      el("td", { text: s.error || s.detections || "—" }),
      el("td", { class: "num", text: s.response_time_ms ? `${s.response_time_ms} ms` : "—" })));
  }
}

function renderML(r) {
  const summary = $("ml-summary");
  clear(summary);
  const ml = r.ml;
  if (!ml || ml.score === undefined) {
    let msg = "Modèle indisponible.";
    if (ml && ml.status === "training") {
      msg = "Le modèle d'apprentissage automatique est en cours d'entraînement : il n'est pas utilisé pour l'instant. "
        + "Le verdict repose sur les sources de Threat Intelligence et sur les indices de forme de l'URL.";
    } else if (ml && ml.enabled === false) {
      msg = "Modèle non utilisé pour cette cible (hôte non public).";
    }
    summary.append(el("p", { class: "na", text: msg }));
    return;
  }
  const labels = { MALICIOUS: "malveillante", SUSPICIOUS: "à surveiller", BENIGN: "bénigne" };
  summary.append(el("p", {}, "Le modèle estime l'URL ", el("strong", { text: labels[ml.label] || ml.label }),
    ` (probabilité ${Math.round(ml.score * 100)} %, seuil de décision ${Math.round(ml.threshold * 100)} %). `,
    "Il sert d'indice complémentaire : seul, il ne confirme jamais une URL malveillante."));
  if (ml.input_url && ml.input_url !== r.target.url) {
    summary.append(el("p", { class: "hint", text: `URL fournie au modèle : ${ml.input_url} (« www. » retiré : le modèle le surestime comme sous-domaine).` }));
  }

}

function renderCollected() {
  const container = $("collected");
  clear(container);
  const query = $("feature-search").value.trim().toLocaleLowerCase("fr");
  const groupFilter = $("feature-group").value;
  const availableOnly = $("available-only").checked;
  const selected = features.filter(f => (!groupFilter || f.group === groupFilter)
    && (!availableOnly || !f.missing_suspected)
    && (!query || [f.label, f.name, f.description, f.source, JSON.stringify(f.value)].join(" ").toLocaleLowerCase("fr").includes(query)));
  $("filtered-count").textContent = `${selected.length} / ${features.length} caractéristiques`;
  if (!selected.length) {
    container.append(el("p", { class: "na", text: "Aucune caractéristique ne correspond. Modifiez la recherche ou les filtres." }));
    return;
  }
  const groups = new Map();
  for (const feature of selected) {
    if (!groups.has(feature.group)) groups.set(feature.group, []);
    groups.get(feature.group).push(feature);
  }
  for (const [group, items] of groups) {
    const det = el("details", { class: "group" }, el("summary", {},
      el("span", { text: group }), el("span", { class: "caption", text: `${items.filter(f => !f.missing_suspected).length} / ${items.length} observées` })));
    det.open = Boolean(query || groupFilter);
    const list = el("dl", { class: "feature-list" });
    for (const f of items) {
      list.append(el("div", { class: "feature-row" },
        el("dt", { class: "feature-name" }, f.label, el("small", { text: f.source || f.group })),
        el("dd", { class: "feature-value" }, f.status === "not_applicable" ? "Non applicable" : formatValue(f)),
        el("dd", { class: "feature-description", text: f.description })));
    }
    det.append(list);
    container.append(det);
  }
}

function kv(dl, pairs) {
  clear(dl);
  for (const [k, v] of pairs) dl.append(el("dt", { text: k }), el("dd", {}, v));
}

function renderUrlAnalysis(r) {
  const f = r.url_features;
  const yn = (b) => (b ? "Oui" : "Non");
  const comparison = r.domain_comparison;
  const typo = r.typosquatting.detected
    ? formatDomainMatches(r.typosquatting.matches) : "Aucune ressemblance détectée";
  const b64 = (r.embedded_base64 || []).map((p) => p.decoded).join(" ; ") || "Aucun";
  kv($("url-analysis"), [
    ["Hôte", r.target.hostname + (r.target.public ? "" : " (non public : aucune connexion effectuée)")],
    ["HTTPS", yn(f.uses_https)], ["Hôte = adresse IP", yn(f.has_ip_in_url)],
    ["« @ » dans l'URL", yn(f.has_userinfo)], ["Domaine punycode", yn(f.is_punycode)],
    ["Longueur / profondeur / paramètres", `${f.url_length} car. / ${f.path_depth} niveaux / ${f.param_count} param.`],
    ["Entropie", String(f.entropy)],
    ["Mots-clés suspects", f.suspicious_keywords.join(", ") || "Aucun"],
    ["Domaine de référence reconnu", comparison?.known_domain || "Aucun"],
    ["Catalogue comparé", comparison ? `${comparison.reference_count.toLocaleString("fr-FR")} domaines · ${comparison.decoded_hostname}` : "Non disponible"],
    ["Ressemblances avec des domaines connus", typo],
    ...(comparison?.truncated ? [["Autres correspondances", `${comparison.match_count} au total ; les 5 premières sont affichées.`]] : []),
    ["Contenu base64 décodé", b64],
  ]);
}

function renderNetwork(r) {
  const pairs = [];
  if (r.ssl) {
    pairs.push(["Certificat valide", r.ssl.valid ? "Oui" : `Non${r.ssl.error ? " — " + r.ssl.error : ""}`]);
    if (r.ssl.valid) {
      pairs.push(["Émetteur", r.ssl.issuer || "—"], ["Sujet", r.ssl.subject || "—"],
        ["Expire dans", r.ssl.days_remaining == null ? "—" : `${r.ssl.days_remaining} jours`],
        ["Protocole", r.ssl.protocol || "—"]);
    }
  } else pairs.push(["Certificat", "Non vérifié"]);
  if (r.url_shortener) pairs.push(["Lien raccourci vers", r.url_shortener.final_url]);
  kv($("net-analysis"), pairs);

  const chain = $("redirects");
  clear(chain);
  const hops = r.redirects ? r.redirects.chain : [];
  if (hops.length > 1) for (const h of hops) chain.append(el("li", { text: h }));
  const blocked = r.redirects && r.redirects.blocked;
  if (blocked) chain.append(el("li", { text: `Bloqué (hôte non public) : ${blocked}` }));
  chain.hidden = !chain.childElementCount;
}

function render(r) {
  lastJson = r;
  features = r.observations || r.collected?.features || [];
  $("feature-search").value = ""; $("available-only").checked = false;
  clear($("feature-group"));
  $("feature-group").append(el("option", { value: "", text: "Toutes les catégories" }));
  for (const group of new Set(features.map(f => f.group))) $("feature-group").append(el("option", { value: group, text: group }));
  $("feature-count").textContent = features.length.toLocaleString("fr-FR");
  $("observed-count").textContent = features.filter(f => !f.missing_suspected).length.toLocaleString("fr-FR");
  $("source-count").textContent = r.sources.length;
  $("duration").textContent = `${((r.meta.scan_duration_ms || 0) / 1000).toFixed(1)} s`;
  renderVerdict(r); renderSources(r); renderML(r); renderCollected(); renderUrlAnalysis(r); renderNetwork(r);
  $("welcome").hidden = true;
  $("raw").textContent = JSON.stringify(r, null, 2);
  $("error").hidden = true;
  $("result").hidden = false;
  $("result").focus({ preventScroll: false });
  $("result").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}

async function analyze(url) {
  if (busy || countdownTimer) return;
  busy = true;
  $("loading").hidden = false; $("error").hidden = true; $("result").hidden = true;
  $("welcome").hidden = true; $("submit").disabled = true; $("submit").textContent = "Analyse en cours…";
  $("form").setAttribute("aria-busy", "true");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 90000);
  try {
    const resp = await fetch("/api/analyze", {
      signal: controller.signal, method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }),
    });
    let data = null;
    try { data = await resp.json(); } catch (_) { /* corps non JSON */ }
    if (!resp.ok) {
      const msg = (data && data.error && data.error.message)
        || (resp.status === 422 ? "URL invalide." : `Erreur ${resp.status}`);
      if (resp.status === 422) { $("url").setAttribute("aria-invalid", "true"); $("field-error").textContent = msg; $("field-error").hidden = false; }
      showError(msg, resp.status === 429 || resp.status === 503 ? parseInt(resp.headers.get("Retry-After") || "0", 10) : 0);
      return;
    }
    render(data);
  } catch (_) {
    showError("Impossible de joindre le service. Vérifiez votre connexion.");
  } finally {
    clearTimeout(timeout); busy = false;
    $("form").removeAttribute("aria-busy");
    $("loading").hidden = true;
    if (!countdownTimer) { $("submit").disabled = false; $("submit").textContent = "Analyser le lien ↗"; }
  }
}

async function loadStatus() {
  try {
    const s = await (await fetch("/api/status")).json();
    const q = s.quota;
    $("status").textContent = `${s.sources.length} source${s.sources.length > 1 ? "s" : ""} TI configurée${s.sources.length > 1 ? "s" : ""} · Modèle ${{ training: "en entraînement", loaded: "chargé" }[s.ml] || "indisponible"}`;
    $("quota").textContent = `${q.daily_remaining} / ${q.daily_limit} analyses disponibles aujourd’hui · ${s.limits.per_ip_per_minute} / min`;

  } catch (_) {
    $("status").textContent = "État du service indisponible.";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadStatus();
  $("theme").value = document.documentElement.dataset.theme || "system";
  $("theme").addEventListener("change", () => {
    const theme = $("theme").value;
    if (theme === "system") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("bt-url-theme", theme); } catch (_) { /* Choix appliqué pour la session. */ }
  });
  for (const id of ["feature-search", "feature-group", "available-only"]) $(id).addEventListener(id === "feature-search" ? "input" : "change", renderCollected);
  $("form").addEventListener("submit", (e) => {
    e.preventDefault();
    const url = $("url").value.trim();
    if (url.length < 3) {
      $("field-error").textContent = "Saisissez une URL pour lancer l’analyse.";
      $("field-error").hidden = false; $("url").setAttribute("aria-invalid", "true"); $("url").focus(); return;
    }
    $("url").removeAttribute("aria-invalid"); $("field-error").hidden = true;
    analyze(url).then(loadStatus);
  });
  for (const b of document.querySelectorAll("[data-example]")) {
    b.addEventListener("click", () => { $("url").value = b.dataset.example; $("url").focus(); });
  }
  $("copy-json").addEventListener("click", async (e) => {
    try { await navigator.clipboard.writeText($("raw").textContent); e.target.textContent = "Copié ✓"; $("announcer").textContent = "Réponse JSON copiée."; }
    catch (_) { e.target.textContent = "Copie impossible"; }
    setTimeout(() => (e.target.textContent = "Copier"), 1500);
  });
  const download = () => {
    if (!lastJson) return;
    const a = el("a", { href: URL.createObjectURL(new Blob([JSON.stringify(lastJson, null, 2)], { type: "application/json" })),
      download: "bt-url-analyse.json" });
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  $("download-json").addEventListener("click", download);
  $("export-report").addEventListener("click", download);
});
