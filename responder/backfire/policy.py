"""Decide what to do about an alert. Pure functions: no clock, no I/O.

Two profiles exist on purpose:

naive     reacts to whatever name or address appears in the alert, which is how
          many home-lab playbooks work. It is the control group.
hardened  only punishes an identity the attacker had to authenticate as, never
          touches protected assets, and stops trusting itself when it is acting
          suspiciously often.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field

from .alert import Alert, fold

AUTO, APPROVAL, DENY = "auto", "approval", "deny"
BLOCK_IP, DISABLE_USER, REVOKE_CERT = "block_ip", "disable_user", "revoke_cert"


@dataclass(frozen=True)
class Policy:
    profile: str = "hardened"
    protected_users: frozenset[str] = frozenset()
    protected_networks: tuple = ()
    allowed_networks: tuple = ()
    budgets: dict[str, int] = field(default_factory=lambda: {BLOCK_IP: 5, DISABLE_USER: 2, REVOKE_CERT: 20})
    budget_window: int = 600
    # 0: never undone by itself. A revocation that expired would hand the certificate back.
    ttl: dict[str, int] = field(default_factory=lambda: {BLOCK_IP: 900, DISABLE_USER: 1800, REVOKE_CERT: 0})

    @classmethod
    def from_dict(cls, raw: dict) -> "Policy":
        profile = raw.get("profile", "hardened")
        if profile not in ("naive", "hardened"):
            raise ValueError(f"unknown profile: {profile!r}")
        base = cls()
        networks = lambda key: tuple(ipaddress.ip_network(n) for n in raw.get(key, []))
        return cls(
            profile=profile,
            protected_users=frozenset(fold(u) for u in raw.get("protected_users", [])),
            protected_networks=networks("protected_networks"),
            allowed_networks=networks("allowed_networks"),
            budgets={**base.budgets, **raw.get("budgets", {})},
            budget_window=int(raw.get("budget_window", base.budget_window)),
            ttl={**base.ttl, **raw.get("ttl", {})},
        )


@dataclass(frozen=True)
class Decision:
    kind: str
    target: str
    verdict: str
    reason: str


# What the hardened profile wants per technique: (action, needs a human?)
_HARDENED = {
    "password_spray": [(BLOCK_IP, False)],
    "asrep_roast": [(BLOCK_IP, False)],
    "kerberoast": [(BLOCK_IP, False), (DISABLE_USER, True)],
    "cert_logon": [(BLOCK_IP, True), (DISABLE_USER, True)],
    # Disabling the account does not cancel the certificate, and revoking it hurts nobody else.
    "cert_request": [(DISABLE_USER, True)],
    "cert_issued": [(REVOKE_CERT, False)],
    # The server suspends forged certificates by itself; only the account is left to decide.
    "cert_suspended": [(DISABLE_USER, True)],
    "dcsync": [(DISABLE_USER, False)],
}


def _in(ip: str, networks: tuple) -> bool:
    address = ipaddress.ip_address(ip)
    return any(address in n for n in networks if n.version == address.version)


def _naive(alert: Alert) -> list[Decision]:
    out = []
    if alert.source_ip:
        out.append(Decision(BLOCK_IP, alert.source_ip, AUTO, "address seen in the alert"))
    user = alert.actor or alert.target
    if user:
        out.append(Decision(DISABLE_USER, user, AUTO, "account seen in the alert"))
    return out


def _guard(kind: str, target: str, human: bool, policy: Policy,
           recent_auto: Callable[[str], int]) -> Decision:
    if kind == BLOCK_IP:
        if _in(target, policy.protected_networks):
            return Decision(kind, target, DENY, "protected address")
        if policy.allowed_networks and not _in(target, policy.allowed_networks):
            return Decision(kind, target, APPROVAL, "address outside the known networks")
    elif kind == DISABLE_USER:
        if fold(target) in policy.protected_users:
            return Decision(kind, target, DENY, "protected account")
        if target.endswith("$"):
            return Decision(kind, target, DENY, "machine account")
    if human:
        return Decision(kind, target, APPROVAL, "high impact: needs an analyst")
    if recent_auto(kind) >= policy.budgets[kind]:
        return Decision(kind, target, APPROVAL, "automatic budget spent: possible abuse")
    return Decision(kind, target, AUTO, "attributable and within budget")


def decide(alert: Alert, policy: Policy, recent_auto: Callable[[str], int]) -> list[Decision]:
    """recent_auto(kind) -> automatic actions of that kind inside the budget window."""
    if policy.profile == "naive":
        return _naive(alert)
    # alert.target is never punished: the attacker chose that name for free.
    subjects = {BLOCK_IP: alert.source_ip, DISABLE_USER: alert.actor, REVOKE_CERT: alert.certificate}
    out = []
    for kind, human in _HARDENED[alert.technique]:
        if subjects[kind]:
            out.append(_guard(kind, subjects[kind], human, policy, recent_auto))
    return out
