# The attacks, step by step

[Español](../es/ataques.md) | [Back to the front page](../../README.md)

On 24 December 2026, between 11:40 and 12:07, five attacks were launched by hand from Kali against the lab's domain controller. For each one this page shows what the attacker saw, what Wazuh saw and what Backfire decided.

The attacker starts inside the network, with a list of twelve employee names and no password.

![The five attacks in Wazuh](../img/wazuh-alerts.png)

<sub>Every alert raised by Backfire's rules in that half hour, from the original records. In the same period Wazuh produced 211 alerts in total: these seven were the attacks, and there was no false alarm among them. DCSync raises three because Windows recorded three uses of the replication permissions.</sub>

## 1. Password spraying

**What the attacker does.** Tries a single, predictable password against the twelve accounts. One attempt per account never locks anyone out. In 0.3 seconds they have the password of `carlos.diaz`.

![Kali: eleven failures and one success](../img/1-spraying-attack.png)

**What gives it away.** Eight different users failing from the same address within two minutes (event 4625, rule 100201).

![Wazuh: password spraying alert](../img/1-spraying-alert.png)

**What Backfire does.** Blocks the address without asking. The alert took 1.4 seconds and the block was confirmed at 26.8, the slowest response of the day.

![Backfire: address blocked](../img/1-spraying-panel-en.png)

**Result.** Detected, not stopped. The right password came 0.14 seconds after the attempt that triggered the rule.

## 2. AS-REP roasting

**What the attacker does.** Asks for tickets in the name of other accounts. `legacy_app` does not require pre-authentication, so the server hands over data encrypted with its password, which can be cracked offline. No credential is needed.

![Kali: the hash of legacy_app, redacted](../img/2-asrep-attack.png)

**What gives it away.** A ticket granted without pre-authentication (event 4768, rule 100220).

![Wazuh: AS-REP roasting alert](../img/2-asrep-alert.png)

**What Backfire does.** Blocks the address and **leaves `legacy_app` alone**. This is the heart of the project: the attacker wrote that name. A SOC that disables whoever appears in the alert would let anyone lock out the whole company without a password.

![Backfire: the named account is left alone](../img/2-asrep-panel-en.png)

**Result.** Detected in 1.2 seconds, not stopped. The hash travels in the very event that gives the attack away.

## 3. Kerberoasting

**What the attacker does.** With the account of `carlos.diaz`, asks for a ticket of the service account `svc_backup`. It arrives with weak encryption, ready to be cracked offline.

![Kali: the service account and its ticket](../img/3-kerberoast-attack.png)

**What gives it away.** A service ticket with RC4 encryption, asked for by a person (event 4769, rule 100210).

![Wazuh: Kerberoasting alert](../img/3-kerberoast-alert.png)

**What Backfire does.** Blocks the address and proposes disabling `carlos.diaz`, but **waits for a person**. That employee may be a victim: someone stole their password.

![Backfire: address blocked, account up to a person](../img/3-kerberoast-panel-en.png)

**Result.** Detected in 1.0 seconds, not stopped.

## 4. Forged certificate (ADCS ESC1)

**What the attacker does.** A badly configured certificate template lets any employee choose the name on the certificate. `carlos.diaz` asks for one in the name of `administrator` and logs on with it. From that moment the domain is theirs.

![Kali: session as administrator, with the hash redacted](../img/4-certificate-attack.png)

**What gives it away.** A logon with a certificate (event 4768 with a certificate, rule 100230).

![Wazuh: certificate logon alert](../img/4-certificate-alert.png)

**What Backfire does.** Refuses to disable the administrator, because that would leave the company without its main account, and asks a person about the rest.

![Backfire: disabling the administrator is refused](../img/4-certificate-panel-en.png)

**Result.** Detected 1.0 seconds after the logon, not stopped. Worse: the server had recorded the forged request **two minutes earlier** and no rule was looking. That was the most useful finding of the day, and the reason for [the second part](#the-certificate-attack-again).

## 5. DCSync

**What the attacker does.** `svc_backup` has permissions it should not have: those that domain controllers use to copy passwords between themselves. The attacker uses them to ask for `krbtgt`, the key that signs every logon in the domain.

![Kali: the krbtgt hash, redacted](../img/5-dcsync-attack.png)

**What gives it away.** Replication permissions used by an account that is not a domain controller (event 4662, rule 100240).

![Wazuh: DCSync alerts](../img/5-dcsync-alert.png)

**What Backfire does.** Disables `svc_backup` without asking. Here there is no doubt about who did it.

![Backfire: account disabled](../img/5-dcsync-panel-en.png)

**Result.** Detected in 1.0 seconds, not stopped: the copy finishes before any response can arrive.

This is how the panel looked when the five attacks ended:

![Backfire: the seven decisions of the session](../img/incident-panel-en.png)

## The certificate attack, again

Detecting everything and stopping nothing was not good enough. The most serious attack was improved and launched again, the same day.

### Second attempt: a revocation that arrives late

Two new rules warn when somebody asks for a certificate in another name, and the engine revokes it on its own. The attacker got in anyway: they used the certificate **8.1 seconds** after it was issued, and the revocation took **11.5**.

![Kali: the attacker logs on again](../img/6-certificate-late-attack.png)

![Wazuh: the revocation comes after the logon](../img/6-certificate-late-alert.png)

![Backfire: the order leaves at 2.7 seconds and is confirmed at 12.3](../img/6-certificate-late-panel-en.png)

The warning travelled from the server to Wazuh, from there to the engine, and back to the server. Making that trip faster was not enough: it would always be a race.

### Fourth attempt: the attacker does not get in

Now the server itself checks every certificate it issues. This time it suspended the forged one **0.36 seconds** after issuing it, before the alert even existed. When the attacker used it at 4.5 seconds, the controller answered `KDC_ERROR_CLIENT_NOT_TRUSTED`.

![Kali: the certificate is issued, but the controller rejects it](../img/7-certificate-stopped-attack.png)

![Wazuh: requested, issued, suspended and rejected](../img/7-certificate-stopped-alert.png)

![Backfire: the server acted on its own, before the alert](../img/7-certificate-stopped-panel-en.png)

The third attempt gave no result: the request failed because of a fault in the lab, which was fixed, so it does not count as a success of the defence.

It is one good result against an attacker who types by hand. It proves that the design works, not that it is infallible: a program that requests and uses the certificate in a single step could get ahead. The limits are in the [incident report](incident-report.md#what-remains).

---

<sub>The screenshots of Kali and Wazuh are the originals of that day. Hashes are redacted, and the passwords that can be seen belong to the lab and are public in its configuration. The screenshots of Backfire show the original records of each session in the current version of the panel, which was redesigned afterwards.</sub>
