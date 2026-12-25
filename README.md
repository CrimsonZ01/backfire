<p align="center"><img src="responder/backfire/web/icon.svg" width="84" alt=""></p>
<h1 align="center">Backfire</h1>
<p align="center"><b>An Active Directory SOC that responds to attacks on its own,<br>and gets attacked itself to see whether its defence can be turned against its owner.</b></p>

<p align="center">
<a href="https://github.com/CrimsonZ01/backfire/actions/workflows/tests.yml"><img src="https://github.com/CrimsonZ01/backfire/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
<img src="https://img.shields.io/badge/Wazuh-4.14-3595f6" alt="Wazuh 4.14">
<img src="https://img.shields.io/badge/Python-3.13%2C%20no%20dependencies-3776ab" alt="Python 3.13, no dependencies">
<img src="https://img.shields.io/badge/Windows%20Server-2022-0078d4" alt="Windows Server 2022">
<a href="#detections"><img src="https://img.shields.io/badge/MITRE%20ATT%26CK-5%20techniques-c8372d" alt="MITRE ATT&CK, 5 techniques"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-555" alt="MIT licence"></a>
</p>

<p align="center"><b>English</b> | <a href="README.es.md">Español</a></p>

![Replay of the five attacks as the panel saw them](docs/img/replay-en.gif)

<sub>Replay of the session of 24 December 2026. Every action appears in the order, and with the times, it really had.</sub>

## Results

| | |
|---|---|
| **Attacks launched** | Five real techniques from Kali against a Windows Server 2022 domain |
| **Detected** | Five of five, in 1 to 1.4 seconds |
| **Stopped in the first round** | None. Every response arrived when the attacker already had what they wanted |
| **After two rounds of improvements** | The certificate attack, which gave full control of the domain, **no longer works**: the server suspended the forged certificate in 0.36 seconds and turned the attacker away |
| **Innocent accounts disabled** | None. With the usual playbook, five out of five |
| **Built again from a clean clone** | 24 minutes unattended, and every test passes |

## Where to look

| If you care about | Start here |
|---|---|
| How each attack went, with screenshots | [Attacks, step by step](docs/en/attacks.md) |
| Offensive work: what was exploited and how to fix it | [Pentest report](docs/en/pentest-report.md) |
| Incident response | [Incident report](docs/en/incident-report.md) |
| Detection engineering | [Wazuh rules](detections/wazuh/backfire_rules.xml) and [Sigma rules](detections/sigma), with their tests |
| Python | [Response engine](responder/backfire) and [its tests](responder/tests) |
| PowerShell and automation | [Lab](lab), from an empty PC to a working domain |
| What went wrong along the way | [Eleven failures and how they were fixed](docs/en/lessons-learned.md) |

## The idea

Many home labs disable the account, or block the address, that appears in the alert. But sometimes the attacker chooses that value: with AS-REP roasting they can name other people's accounts without holding a single credential. If the SOC punishes whoever appears, the attacker gets a mass lockout for free.

Backfire ships two profiles so they can be compared:

| | `naive` | `hardened` |
|---|---|---|
| Which account it disables | Whichever appears | Only the one that authenticated |
| Protected assets | Those the server protects | Also addresses and accounts in the engine |
| Limit of automatic actions | No | Yes. Once spent, a person decides |
| Undoes itself | Yes | Yes |

Given the same five injected events and the real domain controller, `naive` disabled all five innocent accounts. `hardened` disabled none. Both blocked the address.

## How it works

![Architecture](docs/img/architecture-en.png)

1. Kali attacks the domain controller.
2. The Wazuh agent sends the Windows events, and Wazuh detects with its own rules, also written in Sigma.
3. The engine receives a signed alert and decides which data can be trusted and what it deserves.
4. The order travels through the Wazuh API. Before obeying, the server checks for itself that the account is not protected, or that the certificate really lets someone log on as another person.
5. The server reports what it actually did. Until then the action is shown as "sent, not confirmed".

Actions expire and undo themselves. The exception is revoking a forged certificate: if that expired, it would work for the attacker again.

Some things cannot wait for that round trip. The server checks every certificate it issues on its own, and suspends at once any that let someone log on as another person. The engine records it and lets a person undo it.

## The attacks

| Attack | What the attacker got | Alert | Response |
|---|---|---|---|
| [Password spraying](docs/en/attacks.md#1-password-spraying) | The password of an employee | 1.4 s | Address blocked |
| [AS-REP roasting](docs/en/attacks.md#2-as-rep-roasting) | A hash to crack offline | 1.2 s | Address blocked. The named account, left alone |
| [Kerberoasting](docs/en/attacks.md#3-kerberoasting) | A ticket of a service account | 1.0 s | Address blocked. The account, up to a person |
| [Forged certificate](docs/en/attacks.md#4-forged-certificate-adcs-esc1) | A session as domain administrator | 1.0 s | Up to a person. Disabling the administrator, refused |
| [DCSync](docs/en/attacks.md#5-dcsync) | The master key of the domain | 1.0 s | Account disabled |

The certificate attack was repeated after each round of improvements. This is how it ended:

| The attacker holds the certificate, but the controller turns them away | The server had suspended it 0.36 seconds after issuing it |
|---|---|
| ![Kali: the domain controller rejects the certificate](docs/img/7-certificate-stopped-attack.png) | ![Backfire: suspended by the server on its own](docs/img/7-certificate-stopped-panel-en.png) |

## What the analyst sees

![The panel, with the certificate that the server suspended on its own](docs/img/panel-en.png)

| | |
|---|---|
| ![Search and filters](docs/img/search-en.png) | ![Approval of an action](docs/img/approve-en.png) |
| Search by account, address, technique or rule, and combine filters | What could hurt someone innocent waits for a person |
| ![The five attacks in Wazuh](docs/img/wazuh-alerts.png) | ![Light theme](docs/img/light-en.png) |
| The five attacks in Wazuh, with the original alerts | Light theme |
| ![Wazuh dashboard: severity and ATT&CK techniques](docs/img/wazuh-dashboard.png) | <p align="center"><img src="docs/img/phone-en.png" width="230" alt="The panel on a phone"></p> |
| The same half hour by severity and by ATT&CK technique | It also works on a phone, in English and Spanish |

Some of the names it shows are chosen by the attacker, so the page never treats them as code, and the browser is forbidden to run anything that does not come from the panel itself.

## Detections

| Technique | ATT&CK | Rule | Response |
|---|---|---|---|
| Password spraying | T1110.003 | 100200, 100201 | Blocks the address |
| AS-REP roasting | T1558.004 | 100220 | Blocks the address |
| Kerberoasting | T1558.003 | 100210 | Blocks the address. The account, with approval |
| Certificate requested in another name (ADCS) | T1649 | 100231 | Disabling the account, with approval |
| Certificate issued in another name (ADCS) | T1649 | 100232, 100234 | The server suspends it at once. If it has not, the engine orders it |
| Certificate logon (ADCS) | T1649 | 100230 | Everything with approval |
| Certificate rejected, for instance because it was revoked | T1649 | 100233 | Only warns |
| DCSync | T1003.006 | 100240 | Disables the account |

[Open the coverage in ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2FCrimsonZ01%2Fbackfire%2Fmain%2Fdocs%2Fattack-navigator-layer.json).

### Known blind spots

What it would miss today, or see badly:

- **Slow or distributed password spraying.** The rule needs 8 different users failing from the same address within 2 minutes.
- **Kerberoasting with AES encryption.** It only looks for RC4 tickets.
- **DCSync from a machine account.** They are left out so as not to confuse them with domain controllers.
- **A certificate used instantly.** The server takes less than a second to suspend a forged one. A program that requests and uses it in a single step could get ahead. The real cure is to fix the template.
- **Programs that request certificates for others.** In a company with Intune or NDES that is normal, and those accounts would have to be excluded.
- **Networks with several controllers.** Here the authority and the controller are the same server, so a revocation counts at once. Elsewhere, each controller may accept the certificate until it refreshes its copy of the list.
- **Legitimate certificates.** It warns about any certificate logon, normal ones included. That is why every response to that alert needs approval.

Also, the lab has only been built on one PC.

## Tests

| What | How | Latest result |
|---|---|---|
| Engine, rules and panel server, without the lab | `cd responder`, then `python -m unittest discover -s tests` with `PYTHONPATH=.:tests` | 63 of 63 |
| Rules in the real Wazuh | `lab\test-rules.ps1` | 51 of 51 |
| Response on the real server | `lab\vm.ps1 test` | 55 of 55 |
| The whole circuit | `lab\test-circuit.ps1` | Correct |

The results are from 25 December 2026. Those of the lab were obtained after building it from scratch from a clean clone. The full output is in [test results](docs/en/test-results.md).

## Build it

It fits in a PC with 16 GB of RAM. Instructions in [lab/README.md](lab/README.md).

> [!WARNING]
> This lab is **vulnerable on purpose**. Use it only in the isolated network it creates, never connected to the internet.

```
responder/    response engine and panel, in Python with no external dependencies
detections/   Wazuh and Sigma rules, with test events
lab/          Wazuh in Docker, domain and Kali in VMware
docs/         reports, attacks step by step, lessons learned and test results
```

## Credits

It uses [Wazuh](https://github.com/wazuh/wazuh) and its official Docker deployment. The idea of planting controlled flaws in the domain comes from [PurpleForest](https://github.com/zebracherry/PurpleForest) and [GOAD](https://github.com/Orange-Cyberdefense/GOAD).

[MIT](LICENSE) licence.
