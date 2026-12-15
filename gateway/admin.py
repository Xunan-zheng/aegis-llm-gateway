"""Key and usage administration.

Usage:
    python -m gateway.admin init
    python -m gateway.admin create-key --name demo --quota 100
    python -m gateway.admin list-keys
    python -m gateway.admin revoke-key --name demo
    python -m gateway.admin usage
    python -m gateway.admin approve --tool delete_file --ttl 300
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from .config import GatewaySettings
from .store import Store


def _build_store(args: argparse.Namespace) -> Store:
    settings = GatewaySettings()
    if args.db:
        settings = settings.model_copy(update={"db_path": args.db})

    store = Store(
        settings.db_path,
        bootstrap_api_key=settings.bootstrap_api_key,
        default_daily_quota=settings.default_daily_quota,
    )
    store.init()
    return store


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="python -m gateway.admin",
        description="Manage gateway API keys and inspect usage.",
    )
    parser.add_argument("--db", help="override GATEWAY_DB_PATH for this command")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="create the SQLite tables")

    create = subparsers.add_parser("create-key", help="create a key and print it once")
    create.add_argument("--name", required=True, help="unique key name")
    create.add_argument("--quota", type=int, default=None, help="requests per day")

    subparsers.add_parser("list-keys", help="list keys without plaintext")

    revoke = subparsers.add_parser("revoke-key", help="revoke a key by name")
    revoke.add_argument("--name", required=True)

    usage = subparsers.add_parser("usage", help="show aggregated usage")
    usage.add_argument("--day", default=None, help="YYYY-MM-DD, defaults to today")

    approve = subparsers.add_parser(
        "approve", help="issue a one-time tool approval token"
    )
    approve.add_argument("--tool", required=True, help="tool name to approve")
    approve.add_argument(
        "--ttl", type=int, default=300, help="validity in seconds"
    )

    args = parser.parse_args(argv)
    store = _build_store(args)

    if args.command == "init":
        print(f"initialized {store.path}")
        return

    if args.command == "create-key":
        plaintext, key = store.create_key(args.name, args.quota)
        print(f"created key: {key.name} (id={key.id}, quota={key.daily_quota}/day)")
        print(f"API key (shown once): {plaintext}")
        return

    if args.command == "list-keys":
        keys = store.list_keys()
        if not keys:
            print("no keys")
            return
        for key in keys:
            state = "revoked" if key.revoked else "active"
            print(
                f"{key.id}\t{key.name}\t{key.key_prefix}...\t"
                f"{key.daily_quota}/day\t{state}"
            )
        return

    if args.command == "revoke-key":
        changed = store.revoke_key(args.name)
        print("revoked" if changed else "not found or already revoked")
        return

    if args.command == "usage":
        summary = store.usage_summary(args.day)
        print(json.dumps(asdict(summary), ensure_ascii=False, indent=2))
        return

    if args.command == "approve":
        token, _ = store.create_approval(args.tool, args.ttl)
        print(f"approval token for {args.tool} (valid {args.ttl}s, shown once):")
        print(token)
        return


if __name__ == "__main__":
    main()
