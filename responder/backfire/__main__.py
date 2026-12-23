from __future__ import annotations

import argparse
import logging
import os
import threading
import tomllib

from .engine import Engine
from .executors import DryRun, Wazuh
from .policy import Policy
from .server import make_server
from .store import Store


def main() -> None:
    ap = argparse.ArgumentParser(prog="backfire")
    ap.add_argument("--config", default="/etc/backfire/backfire.toml")
    ap.add_argument("--db", default="/data/backfire.db")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--dry-run", action="store_true", help="decide and record, touch nothing")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    with open(args.config, "rb") as f:
        raw = tomllib.load(f)
    if os.environ.get("BACKFIRE_PROFILE"):
        raw["profile"] = os.environ["BACKFIRE_PROFILE"]
    policy, env = Policy.from_dict(raw), os.environ
    executor = DryRun() if args.dry_run else Wazuh(
        env["WAZUH_API_URL"], env["WAZUH_API_USER"], env["WAZUH_API_PASSWORD"],
        verify=env.get("WAZUH_API_VERIFY", "true").lower() != "false")
    engine = Engine(policy, Store(args.db), executor)
    server = make_server(engine, (args.host, args.port),
                         env["BACKFIRE_WEBHOOK_KEY"].encode(), env["BACKFIRE_OPERATOR_TOKEN"])
    engine.recover()
    stop = threading.Event()
    threading.Thread(target=engine.run_timer, args=(stop,), daemon=True).start()
    logging.info("profile=%s executor=%s", policy.profile, type(executor).__name__)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()


if __name__ == "__main__":
    main()
