"""Administração do servidor pela linha de comando.

    python -m server.manage create-admin --username ana [--role admin|viewer]
    python -m server.manage public-key
    python -m server.manage create-enrollment-token --name "Piloto TI" [--days 30 --max-uses 500]
    python -m server.manage user-exists --username emergencia      # código 0 se existe (instalador)

No Windows Server, defina AIDLP_ENV_FILE=C:\\ProgramData\\AI-DLP-Server\\server.env para
usar o mesmo banco do serviço.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from datetime import timedelta

from sqlalchemy import select

import os
from pathlib import Path

from . import migrate
from .db import make_engine, make_sessionmaker
from .models import AdminUser, AuditLog, EnrollmentToken, utcnow
from .security import (hash_password, load_or_create_signing_key, new_secret, password_problems, public_key_b64,
                       sha256_hex)
from .settings import Settings, load_env_file


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="server.manage")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("create-admin")
    p.add_argument("--username", required=True)
    p.add_argument("--role", choices=["admin", "viewer"], default="admin")
    p.add_argument("--password-stdin", action="store_true", help="lê a senha da entrada padrão (automação)")
    sub.add_parser("public-key")
    p = sub.add_parser("user-exists")
    p.add_argument("--username", required=True)
    p = sub.add_parser("create-enrollment-token")
    p.add_argument("--name", required=True)
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--max-uses", type=int, default=500)
    args = ap.parse_args(argv)

    if os.environ.get("AIDLP_ENV_FILE"):  # Windows Server: mesmo server.env do serviço
        load_env_file(Path(os.environ["AIDLP_ENV_FILE"]))
    st = Settings.from_env()
    st.data_dir.mkdir(parents=True, exist_ok=True)
    engine = make_engine(st.database_url)
    migrate.upgrade(engine)
    Session = make_sessionmaker(engine)

    if args.cmd == "public-key":
        print(public_key_b64(load_or_create_signing_key(st.signing_key_file)))
        return 0

    with Session() as db:
        if args.cmd == "user-exists":
            return 0 if db.scalars(select(AdminUser).where(AdminUser.username == args.username)).first() else 1
        if args.cmd == "create-admin":
            if db.scalars(select(AdminUser).where(AdminUser.username == args.username)).first():
                print("Usuário já existe.", file=sys.stderr)
                return 1
            pw = sys.stdin.readline().rstrip("\n") if args.password_stdin else getpass.getpass("Senha: ")
            problems = password_problems(pw)
            if problems:
                print("Senha fraca: " + "; ".join(problems), file=sys.stderr)
                return 1
            if not args.password_stdin and getpass.getpass("Confirme: ") != pw:
                print("As senhas não conferem.", file=sys.stderr)
                return 1
            db.add(AdminUser(username=args.username, password_hash=hash_password(pw), role=args.role))
            db.add(AuditLog(actor="cli", action="admin.create", target=args.username, detail={"role": args.role}))
            db.commit()
            print(f"Usuário {args.username} criado ({args.role}).")
            return 0
        if args.cmd == "create-enrollment-token":
            token = new_secret(32)
            db.add(EnrollmentToken(name=args.name, token_hash=sha256_hex(token), created_by="cli",
                                   expires_at=utcnow() + timedelta(days=args.days), max_uses=args.max_uses))
            db.add(AuditLog(actor="cli", action="enrollment.create", target=args.name))
            db.commit()
            print(token)
            return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
