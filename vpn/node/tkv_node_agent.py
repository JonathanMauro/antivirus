#!/usr/bin/env python3
"""Agente do nó VPN do TKV (só biblioteca padrão; roda como root via systemd).

A cada intervalo:
  1. mede CPU, memória, tráfego da interface de saída e peers ativos;
  2. envia o heartbeat para a API (com a chave pública do nó);
  3. busca a lista de dispositivos autorizados e sincroniza os peers do wg0.

Também mantém uma porta TCP aberta (probe) que o aplicativo usa para medir
latência. Ela não devolve nenhuma informação.

Não registra tráfego, endereços de destino nem histórico de navegação.

Configuração: /etc/tkv-node/agent.json
{
  "api_url": "https://203.0.113.10:8443",
  "node_token": "...",
  "api_ca_file": "/etc/tkv-node/api-ca.pem",
  "interface": "wg0",
  "wan_interface": "eth0",
  "probe_port": 51821,
  "interval_s": 30
}
"""

from __future__ import annotations

import json
import logging
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional

CONFIG_PATH = "/etc/tkv-node/agent.json"
# Peer com handshake mais recente que isto conta como conectado.
ACTIVE_HANDSHAKE_S = 180

log = logging.getLogger("tkv-node")


# ---------------------------------------------------------------- métricas


@dataclass
class CpuTimes:
    idle: int
    total: int


def parse_proc_stat(text: str) -> CpuTimes:
    for line in text.splitlines():
        if line.startswith("cpu "):
            values = [int(v) for v in line.split()[1:]]
            idle = values[3] + (values[4] if len(values) > 4 else 0)  # idle + iowait
            return CpuTimes(idle=idle, total=sum(values[:8]))
    raise ValueError("linha 'cpu' não encontrada")


def cpu_usage(prev: CpuTimes, cur: CpuTimes) -> float:
    total = cur.total - prev.total
    if total <= 0:
        return 0.0
    return min(max(1.0 - (cur.idle - prev.idle) / total, 0.0), 1.0)


def parse_meminfo(text: str) -> float:
    """Fração de memória em uso (1 - MemAvailable/MemTotal)."""
    info = {}
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts:
            info[key] = int(parts[0])
    total = info.get("MemTotal", 0)
    if total <= 0:
        return 0.0
    return min(max(1.0 - info.get("MemAvailable", total) / total, 0.0), 1.0)


@dataclass
class WgPeer:
    public_key: str
    allowed_ips: frozenset
    latest_handshake: int


def parse_wg_dump(text: str) -> tuple[Optional[str], dict[str, WgPeer]]:
    """Interpreta `wg show <if> dump`. Retorna (chave pública do nó, peers)."""
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return None, {}
    own = lines[0].split("\t")
    public_key = own[1] if len(own) > 1 else None
    peers = {}
    for line in lines[1:]:
        f = line.split("\t")
        if len(f) < 8:
            continue
        ips = frozenset(ip for ip in f[3].split(",") if ip and ip != "(none)")
        peers[f[0]] = WgPeer(public_key=f[0], allowed_ips=ips, latest_handshake=int(f[4] or 0))
    return public_key, peers


def plan_peer_changes(current: dict[str, WgPeer], desired: dict[str, frozenset]):
    """Retorna (adicionar/atualizar: {chave: ips}, remover: [chaves])."""
    upsert = {k: ips for k, ips in desired.items() if k not in current or current[k].allowed_ips != ips}
    remove = sorted(k for k in current if k not in desired)
    return upsert, remove


# ---------------------------------------------------------------- probe de latência


class ProbeServer(threading.Thread):
    """Aceita conexões TCP e fecha em seguida; serve só para medir o RTT."""

    def __init__(self, port: int) -> None:
        super().__init__(daemon=True)
        self.port = port

    def run(self) -> None:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::", self.port))
        sock.listen(128)
        while True:
            try:
                conn, _ = sock.accept()
                conn.close()
            except OSError:
                time.sleep(0.1)


# ---------------------------------------------------------------- agente


class Agent:
    def __init__(self, cfg: dict) -> None:
        self.api = cfg["api_url"].rstrip("/")
        self.token = cfg["node_token"]
        self.iface = cfg.get("interface", "wg0")
        self.wan = cfg.get("wan_interface", "eth0")
        self.interval = int(cfg.get("interval_s", 30))
        self.ctx = ssl.create_default_context(cafile=cfg.get("api_ca_file"))
        self.prev_cpu: Optional[CpuTimes] = None
        self.prev_net: Optional[tuple[float, int, int]] = None

    # --- HTTP

    def _request(self, method: str, path: str, body: Optional[dict] = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.api + path, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, context=self.ctx, timeout=15) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else None

    # --- leitura do sistema

    @staticmethod
    def _read(path: str) -> str:
        with open(path, encoding="ascii") as f:
            return f.read()

    def _wg(self, *args: str) -> str:
        return subprocess.run(["wg", *args], check=True, capture_output=True, text=True).stdout

    def measure(self, peers: dict[str, WgPeer]) -> dict:
        cur_cpu = parse_proc_stat(self._read("/proc/stat"))
        cpu = cpu_usage(self.prev_cpu, cur_cpu) if self.prev_cpu else 0.0
        self.prev_cpu = cur_cpu

        base = f"/sys/class/net/{self.wan}/statistics/"
        now = time.monotonic()
        rx = int(self._read(base + "rx_bytes"))
        tx = int(self._read(base + "tx_bytes"))
        rx_mbps = tx_mbps = 0.0
        if self.prev_net:
            dt = max(now - self.prev_net[0], 0.001)
            rx_mbps = max(rx - self.prev_net[1], 0) * 8 / dt / 1e6
            tx_mbps = max(tx - self.prev_net[2], 0) * 8 / dt / 1e6
        self.prev_net = (now, rx, tx)

        cutoff = time.time() - ACTIVE_HANDSHAKE_S
        active = sum(1 for p in peers.values() if p.latest_handshake >= cutoff)
        return {
            "cpu": round(cpu, 4),
            "mem": round(parse_meminfo(self._read("/proc/meminfo")), 4),
            "rx_mbps": round(rx_mbps, 3),
            "tx_mbps": round(tx_mbps, 3),
            "peers": active,
        }

    # --- ciclo

    def sync_peers(self, current: dict[str, WgPeer]) -> None:
        desired = {p["public_key"]: frozenset(p["allowed_ips"]) for p in self._request("GET", "/v1/agent/peers")}
        upsert, remove = plan_peer_changes(current, desired)
        for key, ips in upsert.items():
            self._wg("set", self.iface, "peer", key, "allowed-ips", ",".join(sorted(ips)))
        for key in remove:
            self._wg("set", self.iface, "peer", key, "remove")
        if upsert or remove:
            log.info("peers sincronizados: +%d -%d", len(upsert), len(remove))

    def tick(self) -> None:
        public_key, peers = parse_wg_dump(self._wg("show", self.iface, "dump"))
        if not public_key:
            raise RuntimeError(f"interface {self.iface} sem chave")
        body = self.measure(peers)
        body["public_key"] = public_key
        self._request("POST", "/v1/agent/heartbeat", body)
        # Se a API estiver fora, a exceção acima preserva os peers atuais.
        self.sync_peers(peers)

    def run(self) -> None:
        while True:
            started = time.monotonic()
            try:
                self.tick()
            except urllib.error.HTTPError as e:
                log.error("API respondeu %s em %s", e.code, e.url)
            except Exception as e:  # noqa: BLE001 - o agente não pode parar
                log.error("falha no ciclo: %s", e)
            time.sleep(max(self.interval - (time.monotonic() - started), 1))


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    path = sys.argv[1] if len(sys.argv) > 1 else CONFIG_PATH
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    ProbeServer(int(cfg.get("probe_port", 51821))).start()
    Agent(cfg).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
