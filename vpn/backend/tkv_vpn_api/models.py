"""Tabelas do banco."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base, utcnow


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    devices: Mapped[list["Device"]] = relationship(back_populates="user")


class ApiToken(Base):
    """Token de sessão do aplicativo. Só o hash SHA-256 é guardado."""

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)

    user: Mapped[User] = relationship()


class Device(Base):
    """Dispositivo do usuário: chave pública WireGuard e endereço no túnel."""

    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    public_key: Mapped[str] = mapped_column(String(44), unique=True, index=True)
    # Deslocamento dentro das redes do túnel (2, 3, ...). Nunca é reutilizado.
    address_index: Mapped[int] = mapped_column(Integer, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    user: Mapped[User] = relationship(back_populates="devices")


class Server(Base):
    """Nó WireGuard. As métricas são atualizadas pelo agente do nó."""

    __tablename__ = "servers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(32), unique=True)  # ex.: br-sao-1
    country_code: Mapped[str] = mapped_column(String(2))
    country: Mapped[str] = mapped_column(String(64))
    city: Mapped[str] = mapped_column(String(64))
    endpoint_host: Mapped[str] = mapped_column(String(255))
    endpoint_port: Mapped[int] = mapped_column(Integer, default=51820)
    # Porta TCP usada pelo aplicativo para medir latência.
    probe_port: Mapped[int] = mapped_column(Integer, default=51821)
    capacity_mbps: Mapped[int] = mapped_column(Integer, default=1000)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    node_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)

    # Informado pelo agente no primeiro heartbeat.
    public_key: Mapped[Optional[str]] = mapped_column(String(44), nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    cpu: Mapped[float] = mapped_column(Float, default=0.0)  # 0..1
    mem: Mapped[float] = mapped_column(Float, default=0.0)  # 0..1
    rx_mbps: Mapped[float] = mapped_column(Float, default=0.0)
    tx_mbps: Mapped[float] = mapped_column(Float, default=0.0)
    peers: Mapped[int] = mapped_column(Integer, default=0)
    # Média móvel de heartbeats recebidos (1 = nunca falhou).
    stability: Mapped[float] = mapped_column(Float, default=1.0)
