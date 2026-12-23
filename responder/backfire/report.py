"""Turn the audit trail into the numbers that go in the write-up.

    python -m backfire.report --db /data/backfire.db

Every figure starts at the Windows event, not at the alert, so the time the
agent and Wazuh need is included.
"""
from __future__ import annotations

import argparse
import sqlite3
from statistics import median

_STEPS = (("detected", "alert_time"), ("executed", "executed"), ("confirmed", "confirmed"))


def summarise(rows: list[dict]) -> list[dict]:
    groups: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        groups.setdefault((row["technique"], row["kind"]), []).append(row)
    out = []
    for (technique, kind), items in sorted(groups.items()):
        line = {"technique": technique, "kind": kind, "actions": len(items),
                "failed": sum(i["state"] == "failed" for i in items),
                "denied": sum(i["state"] == "denied" for i in items)}
        for name, column in _STEPS:
            # Waiting for a person is not machine time, so approved actions only
            # count towards detection.
            times = [i[column] - i["event_time"] for i in items
                     if i[column] is not None and i["event_time"] is not None
                     and (name == "detected" or i["verdict"] == "auto")]
            line[name] = median(times) if times else None
            line[name + "_worst"] = max(times) if times else None
        out.append(line)
    return out


def markdown(lines: list[dict]) -> str:
    def cell(line, name):
        if line[name] is None:
            return "-"
        return f"{line[name]:.1f} s ({line[name + '_worst']:.1f} s)"
    out = ["| Technique | Action | Actions | Failed | Denied | Detected | Executed | Confirmed on host |",
           "|---|---|---|---|---|---|---|---|"]
    for x in lines:
        out.append(f"| {x['technique']} | {x['kind']} | {x['actions']} | {x['failed']} | {x['denied']} | "
                   + " | ".join(cell(x, n) for n, _ in _STEPS) + " |")
    return "\n".join(out + ["", "Median, worst case in brackets, measured from the Windows event."])


def load(path: str) -> list[dict]:
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in db.execute(
            "SELECT x.*, a.technique, a.event_time, a.alert_time"
            " FROM actions x JOIN alerts a ON a.id=x.alert_id")]
    finally:
        db.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(prog="backfire.report")
    ap.add_argument("--db", default="/data/backfire.db")
    print(markdown(summarise(load(ap.parse_args().db))))
