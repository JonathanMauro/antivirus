"""Formatos de entrada e saída da API."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator

from .security import is_wireguard_key


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class TokenOut(BaseModel):
    token: str
    expires_at: datetime


class IpOut(BaseModel):
    ip: str


class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    public_key: str

    @field_validator("public_key")
    @classmethod
    def _key(cls, v: str) -> str:
        if not is_wireguard_key(v):
            raise ValueError("chave pública WireGuard inválida")
        return v


class DeviceOut(BaseModel):
    id: int
    name: str
    public_key: str
    ipv4: str
    ipv6: str
    created_at: datetime


class MeOut(BaseModel):
    email: str
    devices: list[DeviceOut]


class ServerOut(BaseModel):
    id: int
    code: str
    country_code: str
    country: str
    city: str
    endpoint_host: str
    endpoint_port: int
    probe_port: int
    public_key: Optional[str]
    online: bool
    # Carga combinada 0..1: maior entre CPU, memória e uso da banda.
    load: float
    cpu: float
    mem: float
    capacity_mbps: int
    # Banda livre estimada (capacidade - tráfego atual).
    free_mbps: float
    peers: int
    stability: float
    last_seen: Optional[datetime]


class TunnelOut(BaseModel):
    """O necessário para o dispositivo montar o túnel. A chave privada fica no cliente."""

    server_id: int
    server_public_key: str
    endpoint: str
    addresses: list[str]
    dns: list[str]
    allowed_ips: list[str]
    persistent_keepalive: int


class HeartbeatIn(BaseModel):
    public_key: str
    cpu: float = Field(ge=0, le=1)
    mem: float = Field(ge=0, le=1)
    rx_mbps: float = Field(ge=0)
    tx_mbps: float = Field(ge=0)
    peers: int = Field(ge=0)

    @field_validator("public_key")
    @classmethod
    def _key(cls, v: str) -> str:
        if not is_wireguard_key(v):
            raise ValueError("chave pública WireGuard inválida")
        return v


class PeerOut(BaseModel):
    public_key: str
    allowed_ips: list[str]
