"""Aplicação FastAPI.

Execução no servidor (ver vpn/deploy/install-api.sh):
    uvicorn tkv_vpn_api.main:app --host 0.0.0.0 --port 8443 \
        --ssl-keyfile key.pem --ssl-certfile cert.pem
"""

import ipaddress
from datetime import timedelta
from typing import Annotated, Iterator, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import __version__
from .config import Settings
from .db import Base, make_engine, make_sessionmaker, utcnow
from .logic import (
    active_device,
    device_addresses,
    is_online,
    next_address_index,
    server_load,
    update_stability,
)
from .models import ApiToken, Device, Server, User
from .schemas import (
    DeviceIn,
    DeviceOut,
    HeartbeatIn,
    IpOut,
    LoginIn,
    MeOut,
    PeerOut,
    ServerOut,
    TokenOut,
    TunnelOut,
)
from .security import LoginLimiter, new_token, token_hash, verify_password

UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="não autenticado",
    headers={"WWW-Authenticate": "Bearer"},
)


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise UNAUTHORIZED
    return token.strip()


def create_app(settings: Settings) -> FastAPI:
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    SessionLocal = make_sessionmaker(engine)
    limiter = LoginLimiter(settings.login_max_failures, settings.login_window_s)

    app = FastAPI(title="TKV VPN API", version=__version__, docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.engine = engine
    app.state.sessionmaker = SessionLocal

    def get_db() -> Iterator[Session]:
        with SessionLocal() as session:
            yield session

    DB = Annotated[Session, Depends(get_db)]

    def current_user(request: Request, db: DB) -> User:
        row = db.scalar(select(ApiToken).where(ApiToken.token_hash == token_hash(_bearer(request))))
        if row is None or row.expires_at <= utcnow() or not row.user.active:
            raise UNAUTHORIZED
        return row.user

    def current_node(request: Request, db: DB) -> Server:
        server = db.scalar(select(Server).where(Server.node_token_hash == token_hash(_bearer(request))))
        if server is None or not server.enabled:
            raise UNAUTHORIZED
        return server

    CurrentUser = Annotated[User, Depends(current_user)]
    CurrentNode = Annotated[Server, Depends(current_node)]

    def device_out(device: Device) -> DeviceOut:
        ipv4, ipv6 = device_addresses(settings, device)
        return DeviceOut(
            id=device.id,
            name=device.name,
            public_key=device.public_key,
            ipv4=ipv4,
            ipv6=ipv6,
            created_at=device.created_at,
        )

    # ------------------------------------------------------------ geral

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/v1/ip", response_model=IpOut)
    def my_ip(request: Request, _user: CurrentUser) -> IpOut:
        """IP de origem visto pela API: o IP público sem VPN ou o de saída com VPN.

        Se a API roda no mesmo servidor do nó, o pedido feito pelo túnel chega
        com o endereço interno do túnel (sem NAT). Nesse caso, o IP de saída é
        o próprio IP público do servidor, que é o endereço usado para chamar a API.
        """
        host = request.client.host if request.client else ""
        try:
            addr = ipaddress.ip_address(host)
            if addr in settings.ipv4_net or addr in settings.ipv6_net:
                host = request.url.hostname or host
        except ValueError:
            pass
        return IpOut(ip=host)

    # ------------------------------------------------------------ sessão

    @app.post("/v1/auth/login", response_model=TokenOut)
    def login(body: LoginIn, request: Request, db: DB) -> TokenOut:
        client = request.client.host if request.client else "?"
        if limiter.blocked(client):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "muitas tentativas; aguarde alguns minutos")
        user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
        if not verify_password(user.password_hash if user else None, body.password) or not user.active:
            limiter.fail(client)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "e-mail ou senha incorretos")
        limiter.reset(client)
        now = utcnow()
        # Limpa tokens vencidos do usuário.
        db.execute(delete(ApiToken).where(ApiToken.user_id == user.id, ApiToken.expires_at <= now))
        token, hashed = new_token()
        expires = now + timedelta(hours=settings.token_ttl_hours)
        db.add(ApiToken(user_id=user.id, token_hash=hashed, expires_at=expires))
        db.commit()
        return TokenOut(token=token, expires_at=expires)

    @app.post("/v1/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
    def logout(request: Request, db: DB, _user: CurrentUser) -> Response:
        db.execute(delete(ApiToken).where(ApiToken.token_hash == token_hash(_bearer(request))))
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/v1/me", response_model=MeOut)
    def me(user: CurrentUser) -> MeOut:
        devices = [device_out(d) for d in user.devices if d.revoked_at is None]
        return MeOut(email=user.email, devices=devices)

    # ------------------------------------------------------------ dispositivos

    @app.post("/v1/devices", response_model=DeviceOut)
    def register_device(body: DeviceIn, db: DB, user: CurrentUser) -> DeviceOut:
        existing = db.scalar(select(Device).where(Device.public_key == body.public_key))
        if existing is not None:
            if existing.user_id != user.id or existing.revoked_at is not None:
                raise HTTPException(status.HTTP_409_CONFLICT, "chave pública já utilizada")
            if existing.name != body.name:
                existing.name = body.name
                db.commit()
            return device_out(existing)
        for _ in range(3):  # corrida na alocação de endereço: tenta de novo
            try:
                device = Device(
                    user_id=user.id,
                    name=body.name,
                    public_key=body.public_key,
                    address_index=next_address_index(db, settings),
                )
                db.add(device)
                db.commit()
                return device_out(device)
            except IntegrityError:
                db.rollback()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "não foi possível registrar o dispositivo")

    @app.get("/v1/devices", response_model=list[DeviceOut])
    def list_devices(user: CurrentUser) -> list[DeviceOut]:
        return [device_out(d) for d in user.devices if d.revoked_at is None]

    @app.delete("/v1/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
    def revoke_device(device_id: int, db: DB, user: CurrentUser) -> Response:
        device = active_device(db, user.id, device_id)
        if device is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "dispositivo não encontrado")
        device.revoked_at = utcnow()
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # ------------------------------------------------------------ servidores

    def server_out(server: Server, now) -> ServerOut:
        load, free = server_load(server)
        return ServerOut(
            id=server.id,
            code=server.code,
            country_code=server.country_code,
            country=server.country,
            city=server.city,
            endpoint_host=server.endpoint_host,
            endpoint_port=server.endpoint_port,
            probe_port=server.probe_port,
            public_key=server.public_key,
            online=is_online(settings, server, now),
            load=load,
            cpu=server.cpu,
            mem=server.mem,
            capacity_mbps=server.capacity_mbps,
            free_mbps=free,
            peers=server.peers,
            stability=server.stability,
            last_seen=server.last_seen,
        )

    @app.get("/v1/servers", response_model=list[ServerOut])
    def list_servers(db: DB, _user: CurrentUser) -> list[ServerOut]:
        now = utcnow()
        servers = db.scalars(select(Server).where(Server.enabled.is_(True)).order_by(Server.code))
        return [server_out(s, now) for s in servers]

    @app.get("/v1/servers/{server_id}/tunnel", response_model=TunnelOut)
    def tunnel(server_id: int, device_id: int, db: DB, user: CurrentUser) -> TunnelOut:
        device = active_device(db, user.id, device_id)
        if device is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "dispositivo não encontrado")
        server = db.get(Server, server_id)
        if server is None or not server.enabled:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "servidor não encontrado")
        if not is_online(settings, server, utcnow()):
            raise HTTPException(status.HTTP_409_CONFLICT, "servidor indisponível")
        ipv4, ipv6 = device_addresses(settings, device)
        host = server.endpoint_host
        endpoint = f"[{host}]:{server.endpoint_port}" if ":" in host else f"{host}:{server.endpoint_port}"
        return TunnelOut(
            server_id=server.id,
            server_public_key=server.public_key,
            endpoint=endpoint,
            addresses=[f"{ipv4}/32", f"{ipv6}/128"],
            dns=settings.dns_servers(),
            allowed_ips=["0.0.0.0/0", "::/0"],
            persistent_keepalive=settings.keepalive_s,
        )

    # ------------------------------------------------------------ agentes dos nós

    @app.post("/v1/agent/heartbeat", status_code=status.HTTP_204_NO_CONTENT)
    def heartbeat(body: HeartbeatIn, db: DB, server: CurrentNode) -> Response:
        now = utcnow()
        update_stability(settings, server, now)
        server.public_key = body.public_key
        server.cpu = body.cpu
        server.mem = body.mem
        server.rx_mbps = body.rx_mbps
        server.tx_mbps = body.tx_mbps
        server.peers = body.peers
        server.last_seen = now
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/v1/agent/peers", response_model=list[PeerOut])
    def peers(db: DB, _server: CurrentNode) -> list[PeerOut]:
        rows = db.scalars(
            select(Device).join(User).where(Device.revoked_at.is_(None), User.active.is_(True))
        )
        out = []
        for d in rows:
            ipv4, ipv6 = device_addresses(settings, d)
            out.append(PeerOut(public_key=d.public_key, allowed_ips=[f"{ipv4}/32", f"{ipv6}/128"]))
        return out

    return app


def _app_from_env() -> Optional[FastAPI]:
    try:
        return create_app(Settings.from_env())
    except RuntimeError:
        return None


# Usado pelo uvicorn (`tkv_vpn_api.main:app`); None quando importado sem configuração (testes).
app = _app_from_env()
