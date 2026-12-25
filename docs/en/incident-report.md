# Incident report: compromise of the corp.lab domain

[Español](../es/informe-incidente.md) | [Back to the front page](../../README.md)

| | |
|---|---|
| **Author** | CrimsonZ01 |
| **Date of the incident** | 24 December 2026, 11:40 to 12:07 (Spanish time, UTC+1) |
| **Severity** | Critical |
| **Affected machine** | `DC01.corp.lab` (10.10.10.10) |
| **Source** | 10.10.10.130 |
| **Environment** | Exercise in our own, isolated lab |

The same activity, seen from the attacker, is in the [penetration test report](pentest-report.md).

## 1. Summary

A machine on the internal network obtained the password of an employee and, in less than 24 minutes, full control of the domain.

**The SOC detected all five techniques but stopped none.** Every alert fired within 1 to 1.4 seconds. Even so, by the time each response arrived the attacker already had what they wanted.

The automatic response did no harm either: it disabled no innocent user and refused to disable the administrator.

The most useful conclusion is another one. **The certificate attack left a trace two minutes before it was completed, and no rule was looking at it.** That is the improvement with the greatest impact. It was applied after the incident and **the same attack no longer works**: see the [appendix](#10-appendix-what-happened-when-the-attack-was-repeated).

## 2. Timeline

Spanish time. The detail in UTC is in [timeline.csv](../timeline.csv).

| Time | What happened | Who |
|---|---|---|
| 11:40:53.293 | First failed logon from 10.10.10.130 | Attacker |
| 11:40:53.435 | Eighth different user: the condition of the rule is met | Attacker |
| 11:40:53.578 | **Successful logon as `carlos.diaz`** | Attacker |
| 11:40:54.8 | Alert 100201, password spraying | Wazuh |
| 11:41:19.6 | Address blocked on the server | Engine |
| 11:45:30 | Block lifted to continue the exercise | Analyst |
| 11:46:44.4 | **Hash of `legacy_app` handed over** | Attacker |
| 11:46:45.6 | Alert 100220, AS-REP roasting | Wazuh |
| 11:46:50.0 | Address blocked | Engine |
| 11:47:55 | Block lifted | Analyst |
| 11:50:30.9 | **Ticket of `svc_backup` handed over** to `carlos.diaz` | Attacker |
| 11:50:32.0 | Alert 100210, Kerberoasting | Wazuh |
| 11:50:32.8 | Disabling `carlos.diaz` waits for approval | Engine |
| 11:50:35.8 | Address blocked | Engine |
| 11:51:49 | Block lifted | Analyst |
| 12:02:23.4 | Certificate request in the name of `administrator`. No alert | Attacker |
| 12:02:33.6 | **Certificate issued in the name of `administrator`** (request 3). No alert | Attacker |
| 12:02:46.7 | Second certificate (request 4). No alert | Attacker |
| 12:04:26.2 | **Logon as `administrator`** with a certificate | Attacker |
| 12:04:27.2 | Alert 100230, certificate logon | Wazuh |
| 12:04:28.1 | Block waits for approval; disabling `administrator`, refused | Engine |
| 12:07:06.4 | **Directory replication** with `svc_backup` | Attacker |
| 12:07:07.3 | Alert 100240, DCSync | Wazuh |
| 12:07:12.6 | `svc_backup` disabled | Engine |

The blocks were lifted **on purpose**, to test the five techniques in a single session. In a real incident they would have stayed.

## 3. What was compromised

| Asset | State at the end |
|---|---|
| `krbtgt` | Hash and keys copied. Logons can be forged for any user |
| `administrator` | Hash obtained, and two valid certificates in its name |
| `svc_backup` | Password known, with permission to replicate the domain |
| `carlos.diaz` | Password known |
| `legacy_app` | Hash obtained, with a password that is in public dictionaries |

**The whole domain must be considered compromised.** Disabling individual accounts is not enough.

## 4. How the SOC responded

![The seven decisions of the engine at the end of the incident](../img/incident-panel-en.png)

<sub>The original records of the incident, in the current version of the panel.</sub>

| Technique | Alert | Order sent | Applied on the server | Did the attacker already have what they wanted? |
|---|---|---|---|---|
| Password spraying | 1.4 s | 10.3 s | 26.1 s | Yes, 0.14 s after the attempt that triggered the rule |
| AS-REP roasting | 1.2 s | 2.3 s | 5.6 s | Yes, in the event itself |
| Kerberoasting | 1.0 s | 2.8 s | 4.8 s | Yes, in the event itself |
| Certificate logon | 1.0 s | Waiting | — | Yes, in the event itself |
| DCSync | 1.0 s | 3.7 s | 6.2 s | Yes |

Times are counted from the Windows event that triggered each rule. The panel shows somewhat longer ones because it counts until the engine receives the confirmation.

### What worked

- **Complete detection.** Five techniques, five correct alerts.
- **It did not punish the innocent.** `legacy_app` appeared in the AS-REP roasting alert, but the attacker chose that name without having its password. The engine blocked the address and left the account alone.
- **It protected what is critical.** It refused to disable the administrator. Otherwise the attacker would have used the SOC to leave the company without its main account.
- **It asked where it should.** Disabling an employee and responding to a certificate logon were left to a person.

### What did not work

- **It was late in all five cases.** Reacting faster does not fix it: three of the techniques reach their goal in the same event that gives them away, and in the password spraying the margin was 0.14 seconds. Blocking helps to cut the next step, not the current one.
- **The certificate request went unnoticed.** The server recorded both requests with everything needed: `carlos.diaz` made them and asked for the name of `administrator`.
- **Nobody linked the failures to the success.** The SOC saw the password spraying and saw `carlos.diaz` log on from the same address a moment later, but it only left a generic level 6 alert. Nothing said that the account had fallen.
- **The first block took 26 seconds;** the other two, about 5. Every stage after the alert was slow, not just one, which points to the load on the PC. The cause is not confirmed.

## 5. Root cause

1. The password of `carlos.diaz` followed a predictable pattern.
2. The `BackfireVPN` template let any user request a certificate in someone else's name.
3. `svc_backup` had replication permissions it did not need.

The technical detail and the fixes are in the [penetration test report](pentest-report.md).

## 6. What should be done

In this exercise the lab is restored from a clean copy. In a real company, in this order:

**Contain**

1. Isolate 10.10.10.130 and preserve its disk and memory.
2. Approve disabling `carlos.diaz` and keep `svc_backup` disabled.
3. Revoke the certificates of requests **3 and 4**. The first one gave an error on the attacker's machine and is easy to overlook.

**Eradicate**

4. Fix the `BackfireVPN` template and remove the replication permissions from `svc_backup`.
5. Change the passwords of `administrator`, `carlos.diaz`, `svc_backup` and `legacy_app`.
6. Change that of `krbtgt` twice, waiting in between for the tickets to expire.
7. Look for accounts, tasks or permissions created since 11:40.

**Recover**

8. Update `DC01`, which has had no patches since March 2022.
9. Watch any use of the affected accounts for weeks.

## 7. Detection improvements

| Priority | Improvement | What it would have changed |
|---|---|---|
| 1 | Alert when the name requested in a certificate is not that of the requester (event 4886) | Warning **about 2 minutes before** the logon as administrator |
| 2 | Alert on a successful logon from an address that has just failed with many users, and propose disabling that account | `carlos.diaz` would have been flagged as compromised within the first minute |
| 3 | Measure the times with several repetitions and the PC under load | Knowing whether 26 seconds is the exception or the rule |

The first is the only one that gives enough margin to **prevent** the attack, not just to find out.

**Status:** improvement 1 is done, and it does more than warn: forged certificates are suspended automatically. The first version was not fast enough and the second was, as told in the [appendix](#10-appendix-what-happened-when-the-attack-was-repeated). The other two are still pending.

## 8. Indicators

| Type | Value |
|---|---|
| Source address | `10.10.10.130` |
| Accounts used by the attacker | `carlos.diaz`, `administrator`, `svc_backup` |
| Certificate requests | 3 and 4, template `BackfireVPN`, `SAN:upn=administrator` |
| Certificate used (serial number) | `3D00000004F3A0194C1619C0E1000000000004` |
| Windows events | 4625, 4624, 4768, 4769, 4886, 4887, 4662 |

## 9. Limits of this analysis

- In this incident each technique was run **only once**. The times are a sample, not an average.
- Our own rules fired only because of the attack, but there was hardly any legitimate activity. **This says nothing about false positives** in a company.
- After the exercise there were logons with `svc_backup` from the same address. They were checks that the account had been re-enabled and are not part of the attack.
- The blocks are recorded as applied because the server confirmed it. This was not also checked from the attacking machine.

## 10. Appendix: what happened when the attack was repeated

That same day the certificate attack alone, the one that gave full control of the domain, was repeated after each round of improvements.

| | Original incident | Second attempt | Fourth attempt |
|---|---|---|---|
| First warning | When the certificate was used | When it was requested | When it was requested |
| The certificate stopped being valid | Never | At 11.5 s | **At 0.36 s** |
| The attacker used it | At 99 s | At 8.1 s | At 4.5 s |
| Did they log on as administrator? | Yes | Yes | **No** |

Times are counted from the moment the authority issued the certificate that was used.

### Second attempt: detected in time, revoked too late

With the new rules, and the engine revoking on its own, **the attacker logged on as administrator again.**

| Time | What happened | Since issue |
|---|---|---|
| 13:25:24.6 | `carlos.diaz` requests a certificate in the name of `administrator` | |
| 13:25:25.5 | Alert 100231: **a clear improvement**, there was no warning before | |
| 13:25:34.1 | The authority issues the certificate | 0 s |
| 13:25:36.8 | The engine orders its revocation | 2.7 s |
| 13:25:42.2 | **The attacker uses it and gets in** | 8.1 s |
| 13:25:45.5 | The certificate is revoked | 11.5 s |

It was 3.4 seconds short. The attacker used no automation: they typed the commands by hand.

![Alerts of the second attempt: the revocation comes after the logon](../img/6-certificate-late-alert.png)

The cause was the route. The warning left the server, went through Wazuh and the engine, and came back to the server to start a script that took almost nine seconds from cold. Speeding it up was not enough, because it would always be a race between that trip and a person.

### What changed

The server itself checks every certificate as soon as it issues it, and suspends those that let someone log on as another account. It waits for nobody. The engine records it, lets a person undo it, and still gives the order if the server has not acted. Because it looks at the certificate, and not at the Windows event, it also catches those that hide the other name.

In 18 tests with forged certificates created by the lab administrator, six of them with the server just started, it took between 0.13 and 0.48 seconds.

### Third attempt: no result

The request timed out and the attacker never received the certificate, so **it does not count as a success of the defence**. The server had issued it and suspended it at 0.75 seconds. The error belonged to the lab and was fixed before going on.

### Fourth attempt: the attacker does not get in

| Time | What happened | Since issue |
|---|---|---|
| 14:22:26.24 | `carlos.diaz` requests a certificate in the name of `administrator` | |
| 14:22:26.29 | The authority issues it | 0 s |
| 14:22:26.65 | **The server suspends it on its own** (alert 100234) | 0.36 s |
| 14:22:30.80 | The attacker uses it and **Windows rejects it**: "The certificate is revoked" (alert 100233) | 4.5 s |

![Alerts of the fourth attempt: suspended, and rejected when used](../img/7-certificate-stopped-alert.png)

![The attacker holds the certificate, but the controller does not accept it](../img/7-certificate-stopped-attack.png)

It was verified on the server that there was no logon as administrator from the attacking machine.

### What remains

- A program that requests and uses the certificate in a single step could get ahead of those tenths of a second. The real cure is to fix the template (finding H-01 of the penetration test report).
- Here the certificate authority and the controller are the same server. With several controllers, each may take a while to find out.
- In a company with programs that request certificates for others, such as Intune or NDES, those accounts would have to be excluded.
- The good result is **a single attempt** with an attacker who types by hand. It proves that the design works, not that it is infallible.
