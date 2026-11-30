"""Regras de negócio independentes do HTTP (endereçamento, carga, estabilidade)."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import Settings
from .models import Device, Server

# Peso de cada heartbeat na média móvel de estabilidade.
STABILITY_ALPHA = 0.02
# Limite de intervalos perdidos contabilizados de uma vez (servidor desligado
# por dias não deve levar a estabilidade exatamente a zero).
MAX_MISSED = 500


def device_addresses(settings: Settings, device: Device) -> tuple[str, str]:
    ipv4 = settings.ipv4_net.network_address + device.address_index
    ipv6 = settings.ipv6_net.network_address + device.address_index
    return str(ipv4), str(ipv6)


def next_address_index(db: Session, settings: Settings) -> int:
    current = db.scalar(select(func.max(Device.address_index)))
    index = (current or 1) + 1  # 1 é o próprio servidor
    if settings.ipv4_net.network_address + index >= settings.ipv4_net.broadcast_address:
        raise RuntimeError("rede do túnel sem endereços livres")
    return index


def is_online(settings: Settings, server: Server, now: datetime) -> bool:
    if not server.enabled or server.public_key is None or server.last_seen is None:
        return False
    return (now - server.last_seen).total_seconds() <= settings.heartbeat_timeout_s


def server_load(server: Server) -> tuple[float, float]:
    """Retorna (carga 0..1, banda livre em Mbps)."""
    used = max(server.rx_mbps, server.tx_mbps)
    capacity = max(server.capacity_mbps, 1)
    net = min(used / capacity, 1.0)
    load = max(server.cpu, server.mem, net)
    return round(load, 4), round(max(capacity - used, 0.0), 2)


def update_stability(settings: Settings, server: Server, now: datetime) -> None:
    """Atualiza a média móvel: cada intervalo sem heartbeat conta como falha."""
    s = server.stability
    if server.last_seen is not None:
        gap = (now - server.last_seen).total_seconds()
        missed = int(gap // settings.heartbeat_interval_s) - 1
        missed = max(0, min(missed, MAX_MISSED))
        s *= (1 - STABILITY_ALPHA) ** missed
    s = s * (1 - STABILITY_ALPHA) + STABILITY_ALPHA
    server.stability = round(min(max(s, 0.0), 1.0), 6)


def active_device(db: Session, user_id: int, device_id: int) -> Optional[Device]:
    device = db.get(Device, device_id)
    if device is None or device.user_id != user_id or device.revoked_at is not None:
        return None
    return device
