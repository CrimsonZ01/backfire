"""Turn a raw Wazuh alert into the few fields the policy is allowed to trust.

Everything under data.win comes from an event an attacker can influence, so it
is validated here, once, before any decision is made.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone

# Characters Active Directory forbids in a sAMAccountName.
_BAD_USER_CHARS = set('"/\\[]:;|=,+*?<>@')
# Identities in a certificate request: "SAN:upn=ana@corp.lab&dns=ws01.corp.lab".
_ASKED_NAME = re.compile(r"\b(?:upn|dns)=([^&\s]+)", re.IGNORECASE)


class InvalidAlert(ValueError):
    pass


def clean_user(raw: object) -> str | None:
    """DOMAIN\\User, user@domain or User -> user. None if it is not an account name."""
    if not isinstance(raw, str):
        return None
    name = raw.strip()
    if "\\" in name:
        name = name.rsplit("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    name = name.lower()
    if not name or name == "-" or len(name) > 64:
        return None
    if any(c in _BAD_USER_CHARS or not c.isprintable() for c in name):
        return None
    return name


def asked_name(raw: object, requester: str | None) -> str | None:
    """First identity in a certificate request that is not the requester's own."""
    names = map(clean_user, _ASKED_NAME.findall(raw)) if isinstance(raw, str) else ()
    return next((n for n in names if n and n != requester), None)


def clean_number(raw: object) -> str | None:
    """Request number in the certificate authority. It ends up in a command on the server."""
    return raw if isinstance(raw, str) and re.fullmatch(r"[0-9]{1,9}", raw) else None


def fold(name: str) -> str:
    """Comparison key that ignores accents and width variants.

    Directory lookups can be looser than Python's ==, so 'administratör' must
    not slip past a list that protects 'administrator'.
    """
    text = unicodedata.normalize("NFKD", name)
    return "".join(c for c in text if not unicodedata.combining(c)).casefold()


def clean_ip(raw: object) -> str | None:
    """Return a canonical address, unwrapping ::ffff:a.b.c.d. None if unusable."""
    if not isinstance(raw, str):
        return None
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return None
    return str(ip)


def parse_time(raw: object) -> float | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.strip().replace("Z", "+00:00")
    # Windows writes 7 fractional digits; Python accepts at most 6.
    if "." in text:
        head, _, tail = text.partition(".")
        digits = ""
        while tail and tail[0].isdigit():
            digits, tail = digits + tail[0], tail[1:]
        text = f"{head}.{digits[:6].ljust(6, '0')}{tail}"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


@dataclass(frozen=True)
class Alert:
    id: str
    rule_id: str
    technique: str
    agent_id: str
    source_ip: str | None
    actor: str | None      # account that authenticated and did the thing
    target: str | None     # account that was merely named in the request
    event_time: float | None
    alert_time: float | None
    certificate: str | None = None    # number of the certificate request
    done: float | None = None         # when the host acted by itself, without waiting for an order


# rule id -> (technique, field holding the actor, field holding the target)
RULES: dict[str, tuple[str, str | None, str | None]] = {
    "100200": ("password_spray", None, "targetUserName"),
    "100201": ("password_spray", None, "targetUserName"),
    "100210": ("kerberoast", "targetUserName", None),
    "100220": ("asrep_roast", None, "targetUserName"),
    "100230": ("cert_logon", "targetUserName", None),
    "100231": ("cert_request", "requester", "attributes"),
    "100232": ("cert_issued", "requester", "attributes"),
    "100234": ("cert_suspended", "backfire_requester", "backfire_named"),
    "100240": ("dcsync", "subjectUserName", None),
}


def parse(raw: object) -> Alert | None:
    """None means 'valid alert, but not one of ours'. InvalidAlert means malformed."""
    if not isinstance(raw, dict):
        raise InvalidAlert("alert is not an object")
    rule, agent = raw.get("rule"), raw.get("agent")
    if not isinstance(rule, dict) or not isinstance(agent, dict):
        raise InvalidAlert("alert has no rule or agent")
    alert_id, agent_id = str(raw.get("id") or ""), str(agent.get("id") or "")
    if not alert_id or len(alert_id) > 64 or not agent_id.isdigit():
        raise InvalidAlert("alert has no usable id or agent id")
    spec = RULES.get(str(rule.get("id")))
    if spec is None:
        return None
    technique, actor_field, target_field = spec
    data = raw.get("data")
    win = data.get("win") if isinstance(data, dict) else None
    win = win if isinstance(win, dict) else {}
    event = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    system = win.get("system") if isinstance(win.get("system"), dict) else {}
    done = None
    if actor_field and actor_field.startswith("backfire_"):    # our own script speaks, not Windows
        event = data if isinstance(data, dict) else {}
        done = parse_time(event.get("time"))
    actor = clean_user(event.get(actor_field)) if actor_field else None
    named = event.get(target_field) if target_field else None
    return Alert(
        id=alert_id,
        rule_id=str(rule["id"]),
        technique=technique,
        agent_id=agent_id,
        source_ip=clean_ip(event.get("ipAddress")),
        actor=actor,
        target=asked_name(named, actor) if target_field == "attributes" else clean_user(named),
        event_time=parse_time(system.get("systemTime")),
        alert_time=parse_time(raw.get("timestamp")),
        certificate=clean_number(event.get("requestId") or event.get("backfire_revoked")),
        done=done,
    )
