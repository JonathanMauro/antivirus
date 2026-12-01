"use strict";
// Página VPN. Usa os utilitários de main.js ($, h, toast, confirmDialog, invoke, listen, dialog).

const PHASE_TITLE = {
  disconnected: "Desconectado",
  connecting: "Conectando…",
  connected: "Conectado",
  reconnecting: "Reconectando…",
  failed: "Falha na conexão",
};

const INELIGIBLE_LABEL = {
  offline: "Offline",
  no_key: "Não configurado",
  unreachable: "Sem resposta",
  too_slow: "Latência alta",
  overloaded: "Sobrecarregado",
  unstable: "Instável",
  recent_failure: "Falhou há pouco",
};

const vpn = {
  info: null,
  tab: "home",
  status: null,
  servers: [],
  latencies: {},
  ranking: [],
  busy: false,
  loadingServers: false,
};

function formatBits(bps) {
  if (!bps) return "0 kbit/s";
  if (bps < 1e6) return `${(bps / 1e3).toFixed(0)} kbit/s`;
  if (bps < 1e9) return `${(bps / 1e6).toFixed(1)} Mbit/s`;
  return `${(bps / 1e9).toFixed(2)} Gbit/s`;
}

function formatUptime(sinceUnix) {
  if (!sinceUnix) return "–";
  let s = Math.max(0, Math.floor(Date.now() / 1000 - sinceUnix));
  const hh = Math.floor(s / 3600); s %= 3600;
  const mm = Math.floor(s / 60); const ss = s % 60;
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(hh)}:${pad(mm)}:${pad(ss)}`;
}

function serverLabel(s) {
  return s ? `${s.code}` : "–";
}

// ------------------------------------------------------------------ carregamento

async function vpnLoadInfo() {
  try {
    vpn.info = await invoke("vpn_info");
  } catch (e) {
    toast(`VPN: ${e}`, true);
  }
}

async function vpnOpen() {
  await vpnLoadInfo();
  vpnRender();
  await vpnRefreshStatus();
}

function vpnRender() {
  const info = vpn.info;
  if (!info) return;
  $("vpn-service-warn").classList.toggle("hidden", info.service_ok);
  $("vpn-service-msg").textContent = info.service_error ? `(${info.service_error})` : "";

  const logged = info.logged_in;
  $("vpn-login").classList.toggle("hidden", logged);
  $("vpn-tabs").classList.toggle("hidden", !logged);
  if (!logged) {
    $("vl-url").value = $("vl-url").value || info.api_url;
    $("vl-email").value = $("vl-email").value || info.email;
    document.querySelectorAll(".vpn-tab").forEach((t) => t.classList.add("hidden"));
    return;
  }
  vpnShowTab(vpn.tab);
}

function vpnShowTab(tab) {
  vpn.tab = tab;
  document.querySelectorAll("[data-vpn-tab]").forEach((b) =>
    b.classList.toggle("active", b.dataset.vpnTab === tab));
  document.querySelectorAll(".vpn-tab").forEach((t) =>
    t.classList.toggle("hidden", t.id !== `vpn-tab-${tab}`));
  if (tab === "servers") vpnLoadServers(vpn.servers.length === 0);
  if (tab === "settings") vpnFillSettings();
  if (tab === "account") vpnFillAccount();
}

document.querySelectorAll("[data-vpn-tab]").forEach((b) =>
  b.addEventListener("click", () => vpnShowTab(b.dataset.vpnTab)));
document.querySelectorAll("[data-vpn-goto]").forEach((b) =>
  b.addEventListener("click", () => vpnShowTab(b.dataset.vpnGoto)));

// ------------------------------------------------------------------ status

async function vpnRefreshStatus() {
  try {
    vpn.status = await invoke("vpn_status");
  } catch (_) {
    return;
  }
  vpnRenderStatus();
}

function vpnRenderStatus() {
  const s = vpn.status;
  const info = vpn.info;
  if (!s) return;
  const phase = s.phase;
  const connected = phase === "connected";
  const busy = phase === "connecting" || phase === "reconnecting";

  $("nav-vpn-dot").classList.toggle("hidden", phase === "disconnected");
  $("nav-vpn-dot").classList.toggle("on", connected);

  if (!$("page-vpn").classList.contains("active") || !info || !info.logged_in) return;

  const hero = $("vpn-hero");
  hero.dataset.phase = phase;
  let title = PHASE_TITLE[phase] || phase;
  if (phase === "reconnecting" && s.reconnect_attempt > 0) title += ` (tentativa ${s.reconnect_attempt + 1})`;
  $("vpn-title").textContent = title;

  const ksOn = info.settings.protection.kill_switch;
  let sub;
  if (connected && s.server) sub = `Tráfego protegido por ${s.server.city}, ${s.server.country}.`;
  else if (phase === "connecting") sub = "Estabelecendo o túnel e verificando a conexão…";
  else if (phase === "reconnecting") sub = s.firewall_active && ksOn
    ? "Conexão perdida. O Kill Switch está bloqueando o tráfego até reconectar."
    : "Conexão perdida. Tentando novamente…";
  else if (phase === "failed") sub = !s.firewall_active
    ? "Não foi possível conectar."
    : ksOn
      ? "O Kill Switch continua bloqueando a internet. Desconecte para liberar."
      : "A proteção de DNS/IPv6 continua ativa. Desconecte para liberar.";
  else sub = "Seu tráfego não está passando pela VPN.";
  $("vpn-sub").textContent = sub;

  const settings = info.settings;
  const manual = settings.mode === "manual";
  const btn = $("vpn-connect-auto");
  if (phase === "disconnected") {
    btn.disabled = vpn.busy;
    btn.className = "btn primary";
    const manualServer = manual && vpn.servers.find((x) => x.id === settings.manual_server);
    btn.textContent = manual
      ? (manualServer ? `Conectar a ${manualServer.code}` : "Conectar ao servidor escolhido")
      : "Conectar ao melhor servidor";
  } else {
    btn.disabled = false;
    btn.className = "btn danger";
    btn.textContent = busy ? "Cancelar" : "Desconectar";
  }

  $("vc-server").textContent = serverLabel(s.server);
  $("vc-server-foot").textContent = s.server ? `${s.server.city}, ${s.server.country} · carga ${Math.round(s.server.load * 100)}%` : "";
  $("vc-public-ip").textContent = s.public_ip || "–";
  $("vc-exit-ip").textContent = s.exit_ip || "–";
  $("vc-uptime").textContent = connected ? formatUptime(s.connected_since_unix) : "–";
  $("vc-handshake").textContent = connected && s.last_handshake_secs != null
    ? `último handshake há ${s.last_handshake_secs} s` : "";
  $("vc-down").textContent = connected ? formatBits(s.rx_bps) : "–";
  $("vc-up").textContent = connected ? formatBits(s.tx_bps) : "–";
  $("vc-down-total").textContent = connected ? `${formatBytes(s.rx_bytes)} recebidos` : "";
  $("vc-up-total").textContent = connected ? `${formatBytes(s.tx_bytes)} enviados` : "";

  const ks = $("vc-ks");
  ks.textContent = s.firewall_active ? "Ativo" : settings.protection.kill_switch ? "Pronto" : "Desligado";
  ks.classList.toggle("on", s.firewall_active);
  $("vc-ks-foot").textContent = s.firewall_active
    ? "bloqueando tráfego fora do túnel"
    : settings.protection.kill_switch ? "ativa ao conectar" : "ative em Configurações";
  $("vc-mode").textContent = (s.phase === "disconnected" ? settings.mode : s.mode) === "manual" ? "Manual" : "Automático";
  $("vc-mode-foot").textContent = settings.failover ? "troca de servidor em falhas" : "sem troca em falhas";

  const notice = $("vpn-switch-notice");
  if (s.last_switch) {
    const at = new Date(s.last_switch.at_unix * 1000).toLocaleTimeString("pt-BR");
    notice.textContent = `Servidor trocado às ${at}: ${s.last_switch.from || "—"} → ${s.last_switch.to} (${s.last_switch.reason}).`;
    notice.classList.remove("hidden");
  } else {
    notice.classList.add("hidden");
  }
  const err = $("vpn-error");
  const showErr = s.last_error && phase !== "connected";
  err.textContent = showErr ? s.last_error : "";
  err.classList.toggle("hidden", !showErr);
}

// ------------------------------------------------------------------ conectar

async function vpnConnect({ serverId = null, auto = false } = {}) {
  if (vpn.busy) return;
  vpn.busy = true;
  vpnShowTab("home");
  vpn.status = { ...(vpn.status || {}), phase: "connecting" };
  vpnRenderStatus();
  try {
    await invoke("vpn_connect", { serverId, auto });
    toast("VPN conectada.");
  } catch (e) {
    toast(`Não foi possível conectar: ${e}`, true);
  } finally {
    vpn.busy = false;
    await vpnLoadInfo();
    await vpnRefreshStatus();
  }
}

async function vpnDisconnect() {
  try {
    await invoke("vpn_disconnect");
    toast("VPN desconectada.");
  } catch (e) {
    toast(`Erro ao desconectar: ${e}`, true);
  }
  await vpnRefreshStatus();
}

function vpnToggle() {
  const phase = vpn.status ? vpn.status.phase : "disconnected";
  if (phase === "disconnected") vpnConnect();
  else vpnDisconnect();
}

$("vpn-power").addEventListener("click", vpnToggle);
$("vpn-connect-auto").addEventListener("click", vpnToggle);
$("vs-auto").addEventListener("click", () => vpnConnect({ auto: true }));

// ------------------------------------------------------------------ servidores

function loadBar(pct) {
  const fill = h("div", { class: `load-fill ${pct >= 80 ? "high" : pct >= 50 ? "mid" : ""}` });
  fill.style.width = `${pct}%`; // via CSSOM: a CSP não permite atributo style
  return h("div", { class: "load" }, fill);
}

async function vpnLoadServers(measure) {
  if (vpn.loadingServers) return;
  vpn.loadingServers = true;
  $("vs-refresh").disabled = true;
  $("vs-refresh").textContent = measure ? "Medindo…" : "Medir latência";
  try {
    const r = await invoke("vpn_servers", { measure });
    vpn.servers = r.servers;
    vpn.latencies = r.latencies;
    vpn.ranking = r.ranking;
    vpnRenderServers();
  } catch (e) {
    toast(`Servidores: ${e}`, true);
  } finally {
    vpn.loadingServers = false;
    $("vs-refresh").disabled = false;
    $("vs-refresh").textContent = "Medir latência";
  }
}

$("vs-refresh").addEventListener("click", () => vpnLoadServers(true));
$("vs-country").addEventListener("change", vpnRenderServers);
$("vs-fav-only").addEventListener("change", vpnRenderServers);

function vpnRenderServers() {
  const favs = new Set(vpn.info ? vpn.info.favorites : []);
  const select = $("vs-country");
  const current = select.value;
  const countries = [...new Map(vpn.servers.map((s) => [s.country_code, s.country])).entries()]
    .sort((a, b) => a[1].localeCompare(b[1], "pt-BR"));
  select.replaceChildren(h("option", { value: "" }, "Todos os países"),
    ...countries.map(([cc, name]) => h("option", { value: cc }, `${name} (${cc})`)));
  select.value = countries.some(([cc]) => cc === current) ? current : "";

  const order = new Map(vpn.ranking.map((r, i) => [r.id, i]));
  const scored = new Map(vpn.ranking.map((r) => [r.id, r]));
  const connectedId = vpn.status && vpn.status.phase !== "disconnected" && vpn.status.server ? vpn.status.server.id : null;
  const manualId = vpn.info && vpn.info.settings.manual_server;

  const list = vpn.servers
    .filter((s) => !select.value || s.country_code === select.value)
    .filter((s) => !$("vs-fav-only").checked || favs.has(s.id))
    .sort((a, b) => (favs.has(b.id) - favs.has(a.id)) || ((order.get(a.id) ?? 1e9) - (order.get(b.id) ?? 1e9)));

  const body = $("vs-body");
  body.replaceChildren();
  $("vs-empty").classList.toggle("hidden", list.length > 0);

  list.forEach((s) => {
    const lat = vpn.latencies[s.id];
    const sc = scored.get(s.id);
    const elig = sc && sc.eligible && sc.eligible.Err;
    const available = s.online && s.public_key;
    let stateText = available ? "Disponível" : (!s.online ? "Offline" : "Não configurado");
    let stateCls = available ? "ok" : "off";
    if (available && elig) { stateText = INELIGIBLE_LABEL[elig] || elig; stateCls = "warn"; }

    const star = h("button", { class: `star ${favs.has(s.id) ? "on" : ""}`, title: "Favorito" }, "★");
    star.addEventListener("click", async () => {
      try {
        const on = await invoke("vpn_toggle_favorite", { serverId: s.id });
        vpn.info.favorites = on ? [...vpn.info.favorites, s.id] : vpn.info.favorites.filter((x) => x !== s.id);
        vpnRenderServers();
      } catch (e) { toast(`${e}`, true); }
    });

    const isCurrent = connectedId === s.id;
    const btn = h("button", {
      class: `btn small ${isCurrent ? "ghost" : "primary"}`,
      title: available ? "" : "Servidor indisponível no momento",
    }, isCurrent ? "Conectado" : "Conectar");
    btn.disabled = !available || isCurrent || vpn.busy;
    btn.addEventListener("click", () => vpnConnect({ serverId: s.id }));

    const loadPct = Math.round(s.load * 100);
    body.append(h("tr", { class: isCurrent ? "current" : "" },
      h("td", {}, star),
      h("td", {}, h("strong", {}, s.code), manualId === s.id ? h("span", { class: "pill category" }, " escolhido") : null),
      h("td", {}, h("span", { class: "pill category" }, s.country_code), ` ${s.city}, ${s.country}`),
      h("td", { class: "num" }, lat == null ? "—" : `${lat.toFixed(0)} ms`),
      h("td", {}, loadBar(loadPct), h("span", { class: "load-num" }, `${loadPct}%`)),
      h("td", { class: "num" }, `${(s.stability * 100).toFixed(1)}%`),
      h("td", {}, h("span", { class: `pill state-${stateCls}` }, stateText)),
      h("td", { class: "num" }, btn)));
  });

  const connected = vpn.status && vpn.status.phase !== "disconnected";
  $("vs-note").textContent = connected
    ? "Com a VPN ligada, a latência não é medida de novo (passaria pelo túnel). Os valores são da última medição direta."
    : "Latência: melhor de 3 conexões TCP ao servidor. Carga: maior entre CPU, memória e uso de banda.";
}

// ------------------------------------------------------------------ configurações

function vpnFillSettings() {
  const info = vpn.info;
  if (!info) return;
  const st = info.settings;
  document.querySelectorAll("#vss-mode [data-mode]").forEach((b) =>
    b.classList.toggle("active", b.dataset.mode === st.mode));
  $("vss-remember").checked = info.remember_server;
  $("vss-reconnect").checked = st.auto_reconnect;
  $("vss-failover").checked = st.failover;
  $("vss-autoswitch").checked = st.auto_switch;
  $("vss-killswitch").checked = st.protection.kill_switch;
  $("vss-lan").checked = st.protection.allow_lan;
  $("vss-dns").checked = st.protection.block_dns_leak;
  $("vss-ipv6").checked = st.protection.block_ipv6_leak;
  $("vss-country").value = st.requirements.preferred_country || "";
  $("vss-maxlat").value = Math.round(st.requirements.max_latency_ms);

  const s = vpn.status || {};
  const server = s.server;
  const rows = [
    ["Protocolo", "WireGuard (driver WireGuardNT)"],
    ["Criptografia", "ChaCha20-Poly1305 · troca de chaves Curve25519 · hash BLAKE2s"],
    ["Transporte", server ? `UDP ${server.endpoint_host}:${server.endpoint_port}` : "UDP (porta do servidor)"],
    ["Chave pública do dispositivo", info.public_key || "—"],
    ["Endereços no túnel", [info.device_ipv4, info.device_ipv6].filter(Boolean).join("  ·  ") || "—"],
    ["Chave privada", "gerada e guardada só no serviço do Windows (cifrada, nunca enviada)"],
    ["Serviço", info.service_ok ? `TKVVpn ${info.service_version}` : "indisponível"],
  ];
  $("vss-proto").replaceChildren(...rows.flatMap(([k, v]) => [h("dt", {}, k), h("dd", { class: "mono" }, v)]));
}

document.querySelectorAll("#vss-mode [data-mode]").forEach((b) =>
  b.addEventListener("click", () => document.querySelectorAll("#vss-mode [data-mode]").forEach((x) =>
    x.classList.toggle("active", x === b))));

$("vss-save").addEventListener("click", async () => {
  const st = structuredClone(vpn.info.settings);
  st.mode = document.querySelector("#vss-mode .active")?.dataset.mode || "automatic";
  st.auto_reconnect = $("vss-reconnect").checked;
  st.failover = $("vss-failover").checked;
  st.auto_switch = $("vss-autoswitch").checked;
  st.protection.kill_switch = $("vss-killswitch").checked;
  st.protection.allow_lan = $("vss-lan").checked;
  st.protection.block_dns_leak = $("vss-dns").checked;
  st.protection.block_ipv6_leak = $("vss-ipv6").checked;
  const cc = $("vss-country").value.trim().toUpperCase();
  if (cc && !/^[A-Z]{2}$/.test(cc)) { toast("País preferido: use 2 letras (ex.: BR).", true); return; }
  st.requirements.preferred_country = cc || null;
  const ml = Number($("vss-maxlat").value);
  if (!Number.isFinite(ml) || ml < 20 || ml > 2000) { toast("Latência máxima: entre 20 e 2000 ms.", true); return; }
  st.requirements.max_latency_ms = ml;
  if (st.mode === "manual" && !st.manual_server) {
    toast("Modo manual: escolha e conecte a um servidor na aba Servidores para defini-lo.");
  }
  try {
    await invoke("vpn_save_settings", { settings: st, rememberServer: $("vss-remember").checked });
    toast("Configurações da VPN salvas.");
  } catch (e) {
    toast(`${e}`, true);
  }
  await vpnLoadInfo();
  vpnRenderStatus();
});

// ------------------------------------------------------------------ conta

function vpnFillAccount() {
  const info = vpn.info;
  const rows = [
    ["Conta", info.email],
    ["API de gerenciamento", info.api_url],
    ["Certificado da API", info.has_ca ? "CA própria (somente ela é aceita)" : "autoridades do sistema"],
    ["Este dispositivo", info.device_name],
  ];
  $("va-info").replaceChildren(...rows.flatMap(([k, v]) => [h("dt", {}, k), h("dd", { class: "mono" }, v)]));
}

$("va-logout").addEventListener("click", async () => {
  const ok = await confirmDialog("Sair da conta da VPN", "O token de sessão será apagado deste computador.", "Sair");
  if (!ok) return;
  try {
    await invoke("vpn_logout");
    vpn.servers = [];
    toast("Você saiu da conta da VPN.");
  } catch (e) {
    toast(`${e}`, true);
  }
  await vpnOpen();
});

// ------------------------------------------------------------------ login

$("vl-ca-file").addEventListener("click", async () => {
  const path = await dialog.open({
    multiple: false,
    title: "Certificado da CA da VPN",
    filters: [{ name: "Certificado PEM", extensions: ["pem", "crt", "cer"] }],
  });
  if (!path) return;
  try {
    $("vl-ca").value = await invoke("vpn_read_ca", { path });
  } catch (e) {
    toast(`${e}`, true);
  }
});

$("vl-submit").addEventListener("click", async () => {
  const apiUrl = $("vl-url").value.trim();
  const caPem = $("vl-ca").value.trim();
  const email = $("vl-email").value.trim();
  const password = $("vl-pass").value;
  if (!apiUrl.startsWith("https://")) { toast("O endereço precisa começar com https://", true); return; }
  if (!email || !password) { toast("Informe e-mail e senha.", true); return; }
  $("vl-submit").disabled = true;
  try {
    await invoke("vpn_login", { apiUrl, caPem, email, password });
    $("vl-pass").value = "";
    toast("Conta conectada. Este computador foi registrado como dispositivo.");
    vpn.tab = "home";
    await vpnOpen();
  } catch (e) {
    toast(`Não foi possível entrar: ${e}`, true);
  } finally {
    $("vl-submit").disabled = false;
  }
});

// ------------------------------------------------------------------ eventos e atualização

listen("vpn-event", (event) => {
  const p = event.payload;
  if (p.kind === "switched") {
    toast(`VPN: servidor trocado para ${p.notice.to} (${p.notice.reason}).`);
  }
  vpnRefreshStatus();
});

// Status a cada 1 s com a página aberta; o ponto do menu, a cada 3 s.
setInterval(() => {
  if (!document.hidden && $("page-vpn").classList.contains("active")) vpnRefreshStatus();
}, 1000);
setInterval(() => {
  if (!document.hidden && !$("page-vpn").classList.contains("active")) vpnRefreshStatus();
}, 3000);
