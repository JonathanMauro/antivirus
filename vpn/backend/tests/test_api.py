import base64
import os
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from tkv_vpn_api.config import Settings
from tkv_vpn_api.db import utcnow
from tkv_vpn_api.logic import update_stability
from tkv_vpn_api.main import create_app
from tkv_vpn_api.models import Server, User
from tkv_vpn_api.security import hash_password, is_wireguard_key, new_token

PASSWORD = "senha-forte-123"


def wg_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


@pytest.fixture
def env():
    settings = Settings(database_url="sqlite://", login_max_failures=3)
    app = create_app(settings)
    Session = app.state.sessionmaker
    with Session() as db:
        db.add(User(email="a@x.com", password_hash=hash_password(PASSWORD)))
        db.add(User(email="b@x.com", password_hash=hash_password(PASSWORD)))
        db.commit()
    return TestClient(app), Session, settings


def login(client, email="a@x.com"):
    r = client.post("/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def add_server(Session, code="br-sao-1", online=True):
    token, hashed = new_token()
    with Session() as db:
        s = Server(
            code=code,
            country_code="BR",
            country="Brasil",
            city="São Paulo",
            endpoint_host="203.0.113.10",
            node_token_hash=hashed,
            capacity_mbps=100,
        )
        db.add(s)
        db.commit()
        sid = s.id
    headers = {"Authorization": f"Bearer {token}"}
    return sid, headers


def heartbeat(client, headers, **kw):
    body = {"public_key": wg_key(), "cpu": 0.2, "mem": 0.3, "rx_mbps": 10, "tx_mbps": 50, "peers": 1}
    body.update(kw)
    return client.post("/v1/agent/heartbeat", json=body, headers=headers)


def test_login_wrong_password_and_rate_limit(env):
    client, _, _ = env
    for _ in range(3):
        r = client.post("/v1/auth/login", json={"email": "a@x.com", "password": "errada"})
        assert r.status_code == 401
    r = client.post("/v1/auth/login", json={"email": "a@x.com", "password": PASSWORD})
    assert r.status_code == 429


def test_requires_auth(env):
    client, _, _ = env
    assert client.get("/v1/servers").status_code == 401
    assert client.get("/v1/servers", headers={"Authorization": "Bearer xyz"}).status_code == 401


def test_logout_invalidates_token(env):
    client, _, _ = env
    h = login(client)
    assert client.get("/v1/me", headers=h).status_code == 200
    assert client.post("/v1/auth/logout", headers=h).status_code == 204
    assert client.get("/v1/me", headers=h).status_code == 401


def test_device_registration_is_idempotent_and_owned(env):
    client, _, _ = env
    ha, hb = login(client), login(client, "b@x.com")
    key = wg_key()
    d1 = client.post("/v1/devices", json={"name": "PC", "public_key": key}, headers=ha).json()
    d2 = client.post("/v1/devices", json={"name": "PC", "public_key": key}, headers=ha).json()
    assert d1["id"] == d2["id"]
    assert d1["ipv4"] == "10.66.0.2"
    assert d1["ipv6"] == "fd66:7476:6b76::2"
    # A mesma chave não pode ser registrada por outra conta.
    assert client.post("/v1/devices", json={"name": "X", "public_key": key}, headers=hb).status_code == 409
    other = client.post("/v1/devices", json={"name": "Note", "public_key": wg_key()}, headers=hb).json()
    assert other["ipv4"] == "10.66.0.3"


def test_invalid_public_key_rejected(env):
    client, _, _ = env
    h = login(client)
    r = client.post("/v1/devices", json={"name": "PC", "public_key": "abc"}, headers=h)
    assert r.status_code == 422


def test_server_offline_until_heartbeat(env):
    client, Session, _ = env
    h = login(client)
    _, node = add_server(Session)
    servers = client.get("/v1/servers", headers=h).json()
    assert servers[0]["online"] is False
    assert heartbeat(client, node).status_code == 204
    s = client.get("/v1/servers", headers=h).json()[0]
    assert s["online"] is True
    # Carga = maior entre cpu, mem e banda (50 de 100 Mbps).
    assert s["load"] == pytest.approx(0.5)
    assert s["free_mbps"] == pytest.approx(50)


def test_tunnel_config(env):
    client, Session, _ = env
    h = login(client)
    sid, node = add_server(Session)
    dev = client.post("/v1/devices", json={"name": "PC", "public_key": wg_key()}, headers=h).json()
    r = client.get(f"/v1/servers/{sid}/tunnel", params={"device_id": dev["id"]}, headers=h)
    assert r.status_code == 409  # offline
    heartbeat(client, node)
    t = client.get(f"/v1/servers/{sid}/tunnel", params={"device_id": dev["id"]}, headers=h).json()
    assert t["endpoint"] == "203.0.113.10:51820"
    assert t["addresses"] == ["10.66.0.2/32", "fd66:7476:6b76::2/128"]
    assert t["dns"] == ["10.66.0.1", "fd66:7476:6b76::1"]
    assert is_wireguard_key(t["server_public_key"])


def test_tunnel_denied_for_other_users_device(env):
    client, Session, _ = env
    ha, hb = login(client), login(client, "b@x.com")
    sid, node = add_server(Session)
    heartbeat(client, node)
    dev = client.post("/v1/devices", json={"name": "PC", "public_key": wg_key()}, headers=ha).json()
    r = client.get(f"/v1/servers/{sid}/tunnel", params={"device_id": dev["id"]}, headers=hb)
    assert r.status_code == 404


def test_agent_peers_exclude_revoked(env):
    client, Session, _ = env
    h = login(client)
    _, node = add_server(Session)
    k1, k2 = wg_key(), wg_key()
    d1 = client.post("/v1/devices", json={"name": "A", "public_key": k1}, headers=h).json()
    client.post("/v1/devices", json={"name": "B", "public_key": k2}, headers=h)
    assert client.delete(f"/v1/devices/{d1['id']}", headers=h).status_code == 204
    peers = client.get("/v1/agent/peers", headers=node).json()
    assert [p["public_key"] for p in peers] == [k2]
    assert peers[0]["allowed_ips"] == ["10.66.0.3/32", "fd66:7476:6b76::3/128"]


def test_user_token_cannot_call_agent(env):
    client, _, _ = env
    h = login(client)
    assert client.get("/v1/agent/peers", headers=h).status_code == 401


def test_ip_echo(env):
    client, _, _ = env
    h = login(client)
    assert client.get("/v1/ip", headers=h).json() == {"ip": "testclient"}


def test_stability_drops_with_missed_heartbeats():
    settings = Settings(database_url="sqlite://")
    s = Server(stability=1.0)
    now = utcnow()
    s.last_seen = now - timedelta(seconds=30)
    update_stability(settings, s, now)
    assert s.stability == pytest.approx(1.0)
    s.last_seen = now - timedelta(seconds=30 * 11)  # 10 heartbeats perdidos
    update_stability(settings, s, now)
    assert s.stability < 0.85
