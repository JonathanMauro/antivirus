"""Configuração lida de variáveis de ambiente (arquivo /etc/tkv-api/env no servidor)."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str
    # Validade do token de sessão do aplicativo.
    token_ttl_hours: int = 24 * 30
    # Intervalo esperado entre heartbeats dos agentes.
    heartbeat_interval_s: int = 30
    # Sem heartbeat por este tempo, o servidor é considerado offline.
    heartbeat_timeout_s: int = 90
    # Redes do túnel. Cada dispositivo recebe o mesmo endereço em todos os
    # servidores; o primeiro endereço de cada rede é o próprio servidor (DNS).
    tunnel_ipv4_net: str = "10.66.0.0/16"
    tunnel_ipv6_net: str = "fd66:7476:6b76::/64"
    keepalive_s: int = 25
    # Tentativas de login com falha permitidas por IP na janela abaixo.
    login_max_failures: int = 10
    login_window_s: int = 15 * 60

    @classmethod
    def from_env(cls) -> "Settings":
        url = os.environ.get("TKV_DATABASE_URL")
        if not url:
            raise RuntimeError("defina TKV_DATABASE_URL (ex.: postgresql+psycopg://tkv:senha@localhost/tkv)")
        kwargs = {}
        for field, env, conv in (
            ("token_ttl_hours", "TKV_TOKEN_TTL_HOURS", int),
            ("heartbeat_interval_s", "TKV_HEARTBEAT_INTERVAL_S", int),
            ("heartbeat_timeout_s", "TKV_HEARTBEAT_TIMEOUT_S", int),
            ("tunnel_ipv4_net", "TKV_TUNNEL_IPV4_NET", str),
            ("tunnel_ipv6_net", "TKV_TUNNEL_IPV6_NET", str),
        ):
            if env in os.environ:
                kwargs[field] = conv(os.environ[env])
        return cls(database_url=url, **kwargs)

    @property
    def ipv4_net(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.tunnel_ipv4_net)

    @property
    def ipv6_net(self) -> ipaddress.IPv6Network:
        return ipaddress.IPv6Network(self.tunnel_ipv6_net)

    def dns_servers(self) -> list[str]:
        return [str(self.ipv4_net.network_address + 1), str(self.ipv6_net.network_address + 1)]
