"""Administração pela linha de comando (executar no servidor da API).

    python -m tkv_vpn_api.admin create-user voce@exemplo.com
    python -m tkv_vpn_api.admin add-server --code br-sao-1 --country-code BR \
        --country Brasil --city "São Paulo" --endpoint 203.0.113.10
    python -m tkv_vpn_api.admin list-servers

Lê a conexão do banco de TKV_DATABASE_URL (o instalador grava em /etc/tkv-api/env).
"""

from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import select

from .config import Settings
from .db import Base, make_engine, make_sessionmaker, utcnow
from .logic import is_online
from .models import ApiToken, Server, User
from .security import hash_password, new_token

MIN_PASSWORD = 10


def _session(settings: Settings):
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    return make_sessionmaker(engine)()


def cmd_create_user(db, args) -> int:
    email = args.email.strip().lower()
    if db.scalar(select(User).where(User.email == email)):
        print(f"usuário já existe: {email}", file=sys.stderr)
        return 1
    password = getpass.getpass("Senha: ")
    if len(password) < MIN_PASSWORD:
        print(f"a senha precisa ter ao menos {MIN_PASSWORD} caracteres", file=sys.stderr)
        return 1
    if getpass.getpass("Repita a senha: ") != password:
        print("as senhas não conferem", file=sys.stderr)
        return 1
    db.add(User(email=email, password_hash=hash_password(password)))
    db.commit()
    print(f"usuário criado: {email}")
    return 0


def cmd_set_password(db, args) -> int:
    user = db.scalar(select(User).where(User.email == args.email.strip().lower()))
    if user is None:
        print("usuário não encontrado", file=sys.stderr)
        return 1
    password = getpass.getpass("Nova senha: ")
    if len(password) < MIN_PASSWORD:
        print(f"a senha precisa ter ao menos {MIN_PASSWORD} caracteres", file=sys.stderr)
        return 1
    user.password_hash = hash_password(password)
    # Encerra as sessões abertas.
    for t in db.scalars(select(ApiToken).where(ApiToken.user_id == user.id)):
        db.delete(t)
    db.commit()
    print("senha alterada; sessões encerradas")
    return 0


def cmd_add_server(db, args) -> int:
    if db.scalar(select(Server).where(Server.code == args.code)):
        print(f"servidor já existe: {args.code}", file=sys.stderr)
        return 1
    token, hashed = new_token()
    db.add(
        Server(
            code=args.code,
            country_code=args.country_code.upper(),
            country=args.country,
            city=args.city,
            endpoint_host=args.endpoint,
            endpoint_port=args.port,
            probe_port=args.probe_port,
            capacity_mbps=args.capacity_mbps,
            node_token_hash=hashed,
        )
    )
    db.commit()
    print(f"servidor cadastrado: {args.code}")
    print("Token do nó (exibido só agora; use no install-node.sh):")
    print(token)
    return 0


def cmd_rotate_node_token(db, args) -> int:
    server = db.scalar(select(Server).where(Server.code == args.code))
    if server is None:
        print("servidor não encontrado", file=sys.stderr)
        return 1
    token, server.node_token_hash = new_token()
    db.commit()
    print("Novo token do nó (atualize /etc/tkv-node/agent.json no nó):")
    print(token)
    return 0


def cmd_set_enabled(db, args, enabled: bool) -> int:
    server = db.scalar(select(Server).where(Server.code == args.code))
    if server is None:
        print("servidor não encontrado", file=sys.stderr)
        return 1
    server.enabled = enabled
    db.commit()
    print(f"{args.code}: {'ativado' if enabled else 'desativado'}")
    return 0


def cmd_list_servers(db, settings: Settings) -> int:
    now = utcnow()
    for s in db.scalars(select(Server).order_by(Server.code)):
        state = "online" if is_online(settings, s, now) else ("desativado" if not s.enabled else "offline")
        print(
            f"{s.code:<14} {s.country_code} {s.city:<18} {s.endpoint_host}:{s.endpoint_port:<6} "
            f"{state:<10} cpu={s.cpu:.0%} mem={s.mem:.0%} peers={s.peers} estab={s.stability:.3f}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tkv_vpn_api.admin")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("create-user")
    p.add_argument("email")
    p = sub.add_parser("set-password")
    p.add_argument("email")

    p = sub.add_parser("add-server")
    p.add_argument("--code", required=True)
    p.add_argument("--country-code", required=True)
    p.add_argument("--country", required=True)
    p.add_argument("--city", required=True)
    p.add_argument("--endpoint", required=True, help="IP público ou nome do nó")
    p.add_argument("--port", type=int, default=51820)
    p.add_argument("--probe-port", type=int, default=51821)
    p.add_argument("--capacity-mbps", type=int, default=1000)

    for name in ("rotate-node-token", "enable-server", "disable-server"):
        p = sub.add_parser(name)
        p.add_argument("code")
    sub.add_parser("list-servers")

    args = parser.parse_args(argv)
    settings = Settings.from_env()
    with _session(settings) as db:
        if args.cmd == "create-user":
            return cmd_create_user(db, args)
        if args.cmd == "set-password":
            return cmd_set_password(db, args)
        if args.cmd == "add-server":
            return cmd_add_server(db, args)
        if args.cmd == "rotate-node-token":
            return cmd_rotate_node_token(db, args)
        if args.cmd == "enable-server":
            return cmd_set_enabled(db, args, True)
        if args.cmd == "disable-server":
            return cmd_set_enabled(db, args, False)
        return cmd_list_servers(db, settings)


if __name__ == "__main__":
    sys.exit(main())
