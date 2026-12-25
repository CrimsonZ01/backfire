"""Feed the sample events to a real Wazuh manager and check which rules fire.

Runs inside the manager container (see lab/test-rules.ps1). Samples arrive on
stdin; each one is wrapped in the XML a Windows agent sends and written to the
analysis queue, so Wazuh's own decoder and rule engine do all the work.
"""
import json
import socket
import sys
import time
from datetime import datetime, timezone
from xml.sax.saxutils import escape

QUEUE = "/var/ossec/queue/sockets/queue"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
OURS = {"100198", "100200", "100201", "100210", "100220", "100230", "100231", "100232",
        "100233", "100240"}
KEYWORDS = {"AUDIT_SUCCESS": "0x8020000000000000", "AUDIT_FAILURE": "0x8010000000000000",
            "WARNING": "0x80000000000000"}


def message(event, record, source="EventChannel"):
    # Single-quoted attributes, as Windows sends them: Wazuh rejects double quotes here.
    system = event["system"]
    data = "".join(f"<Data Name='{k[0].upper() + k[1:]}'>{escape(v)}</Data>"
                   for k, v in event["eventdata"].items())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           f"<Provider Name='{system.get('providerName', 'Microsoft-Windows-Security-Auditing')}' "
           "Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>"
           f"<EventID>{system['eventID']}</EventID><Version>0</Version>"
           f"<Level>{3 if system['severityValue'] == 'WARNING' else 0}</Level>"
           f"<Task>0</Task><Opcode>0</Opcode><Keywords>{KEYWORDS[system['severityValue']]}</Keywords>"
           f"<TimeCreated SystemTime='{now}'/><EventRecordID>{record}</EventRecordID><Correlation/>"
           f"<Execution ProcessID='1' ThreadID='1'/><Channel>{system.get('channel', 'Security')}</Channel>"
           "<Computer>DC01.corp.lab</Computer><Security/></System>"
           f"<EventData>{data}</EventData></Event>")
    return f"f:{source}:" + json.dumps({"Message": "", "Event": xml})


def failures(event_id, users, ips, **extra):
    return [{"system": {"eventID": event_id, "severityValue": "AUDIT_FAILURE"},
             "eventdata": {"targetUserName": u, "ipAddress": ip, **extra}} for u, ip in zip(users, ips)]


def inject(agent):
    """--as-agent 001:DC01  send the events on stdin as if that agent had reported them."""
    number, name = agent.split(":")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as queue:
        queue.connect(QUEUE)
        for i, line in enumerate(filter(str.strip, sys.stdin)):
            queue.send(message(json.loads(line), int(time.time() * 1000) + i,
                               f"[{number}] ({name}) any->EventChannel").encode())


def main():
    cases = [(s["name"], [s["win"]], set(s["expect"])) for s in map(json.loads, sys.stdin)]
    many, one = [f"user{i:02}" for i in range(10)], ["jdoe"] * 10
    kerberos, ntlm = {"status": "0x18"}, {"status": "0xc000006d", "subStatus": "0xc000006a", "logonType": "3"}
    for name, event_id, extra, rule, base in (("kerberos", "4771", kerberos, "100200", {"100198"}),
                                              ("ntlm", "4625", ntlm, "100201", set())):
        n = {"kerberos": 1, "ntlm": 2}[name]
        cases += [
            (f"{name}: 10 users, one address", failures(event_id, many, [f"10.10.10.6{n}"] * 10, **extra), base | {rule}),
            (f"{name}: one user, 10 mistakes", failures(event_id, one, [f"10.10.10.7{n}"] * 10, **extra), base),
            (f"{name}: 10 users, 10 addresses", failures(event_id, many, [f"10.10.{100 + n}.{i + 1}" for i in range(10)], **extra), base),
        ]
        # Regression: bursts inside one millisecond used to slip past the correlation.
        cases += [(f"{name}: burst {b}", failures(event_id, many, [f"10.10.{120 + n}.{b}"] * 10, **extra),
                   base | {rule}) for b in range(1, 6)]
    with open(ALERTS, encoding="utf-8") as alerts:
        alerts.seek(0, 2)
        base, owner = int(time.time()) * 1000, {}
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as queue:
            queue.connect(QUEUE)
            record = base
            for i, (name, events, _) in enumerate(cases):
                for event in events:
                    record += 1
                    owner[str(record)] = i
                    queue.send(message(event, record).encode())
                    if "burst" not in name:
                        time.sleep(0.02)
                time.sleep(0.1)
        fired, quiet, pending = [set() for _ in cases], time.time() + 8, ""
        while time.time() < quiet:
            chunk = alerts.readline()
            if not chunk:
                time.sleep(0.2)
                continue
            pending += chunk
            if not pending.endswith("\n"):
                continue
            alert, pending = json.loads(pending), ""
            record = alert.get("data", {}).get("win", {}).get("system", {}).get("eventRecordID")
            if record in owner and alert["rule"]["id"] in OURS:
                fired[owner[record]].add(alert["rule"]["id"])
    bad = 0
    for (name, _, expected), got in zip(cases, fired):
        ok = got == expected
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {sorted(got) or '-'}"
              + ("" if ok else f"  expected {sorted(expected) or '-'}"))
    print(f"{len(cases) - bad}/{len(cases)} correct")
    return bool(bad)


if __name__ == "__main__":
    sys.stdin.reconfigure(encoding="utf-8-sig")  # a UTF-8 PowerShell console puts a mark in front
    sys.exit(inject(sys.argv[2]) if sys.argv[1:2] == ["--as-agent"] else main())
