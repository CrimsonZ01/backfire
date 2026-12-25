# Failures I found while building it

[Español](../es/hallazgos.md) | [Back to the front page](../../README.md)

Each one appeared when running the system, not by reading the code.

## 1. The password spraying rules could be silenced

**What happened.** The rules carried `ignore="60"` so as not to repeat alerts. In Wazuh that silence applies to the whole rule, not to each address: after detecting one attacker, any other went unnoticed for a minute. It was enough to trigger an alert from one address to work in peace from another.

**Fix.** Remove the silence. The engine already discards duplicates, by machine, action and target.

## 2. A very fast burst was sometimes not correlated

**What happened.** Wazuh evaluates rules in several threads. If the failed passwords arrived in the same millisecond, the count of "8 in 120 s" sometimes did not reach 8. With the previous failure already fixed, 1 burst in 10 escaped.

**Fix.** `analysisd.rule_matching_threads=1`. After that, 30 bursts in a row without losing one. In a high-volume environment the cost would have to be measured first.

## 3. My simulator approved the rules, and that was not enough

**What happened.** The unit tests evaluate the rules with an imitation of Wazuh's engine. They all passed, and the two failures above were still there.

**Fix.** `lab/test-rules.ps1` injects the same events into the real Wazuh, bursts included.

## 4. The panel said "applied" when the server had refused

**What happened.** The engine considered an action done as soon as Wazuh accepted the message. After a restart, the server received the order to disable an account before its directory service was up, and rejected it. The account was still active and the panel showed it as contained. It is the worst failure on the list: a defence that lies is worse than one that fails.

**Fix.** The server reports the result of each order. If it rejects it, the action becomes failed; until it answers, it shows as "sent, not confirmed". Only the machine that received the order may report on it. If what was rejected is an undo, it is retried.

## 5. The first confirmation of a new installation was lost

**What happened.** The Wazuh agent does not read the first line of a file that did not exist when it started. It worked on my test machine, because the file was already there. It only appeared when rebuilding the lab from scratch.

**Fix.** Create the empty file before starting the agent.

## 6. Blocking an address took 50 seconds after a boot

**What happened.** The first use of PowerShell's firewall commands after starting the server took 50 seconds. The Active Directory module took almost 6, and failed if its web service was not ready yet.

**Fix.** `netsh` for the firewall and direct LDAP for the accounts: looking up an account went from 5.7 s to 0.3 s. When building the LDAP filter the name must be escaped, because the attacker chooses it; there is an injection test for that.

## 7. A single message could shut down the engine

**What happened.** A JSON with thousands of nested brackets overflowed the stack in the Alpine image and killed the process. On Windows the same test passed, because there Python raises a normal error. Sending it required the signing key, but an engine that shuts down because of one message is no good.

**Fix.** Reject messages with too many brackets before parsing them. The tests on GitHub run inside the same image that is deployed.

## 8. The forged certificate was requested without any warning

**What happened.** It came up when launching the real attacks. The alert fired when the certificate was used to log on as administrator, but the server had recorded the request two minutes earlier, with who was asking and in whose name. No rule was looking at it.

**Fix.** Two rules, 100231 for the request and 100232 for the issue, and a new action: the engine revokes the certificate without waiting for anyone. In Wazuh a rule compares a field with a pattern, not two fields with each other, so the pattern reads both at once from the event already converted to JSON.

Before revoking, the server opens the certificate and checks that it lets someone log on as another account. That way nobody can use the SOC to cancel legitimate certificates. It was not enough, as the next point tells.

## 9. The revocation arrived late

**What happened.** When the attack was repeated with automatic revocation, the attacker got in again. They used the certificate at 8.1 seconds, typing by hand, and the revocation arrived at 11.5. The warning went from the server to Wazuh, from there to the engine, and back to the server to start a script that takes almost nine seconds from cold.

**Fix.** The server itself checks each certificate as soon as it is issued. It asks the certificate authority ten times a second and suspends those that let someone log on as another account. In 18 tests it took between 0.13 and 0.48 seconds, also right after booting. The engine remains as a second barrier, a record and an undo button. And because it looks at the certificate, not at the Windows event, it also catches those that hide the other name.

**Result.** In the next real attack the certificate was suspended at 0.36 seconds. The attacker used it at 4.5 and the controller rejected it.

**What it does not solve.** A program that requests and uses the certificate in a single step can get ahead. The real cure is to fix the template.

**What I learned.** Not every response can wait for a central SOC. The less margin an attack leaves, the closer the defence has to be.

## 10. A lab without internet that was waiting for the internet

**What happened.** In two of the four real certificate attacks, the request timed out on the attacking machine even though the server did issue the certificate.

**How I found it.** I suspected DNS, but testing it in a hurry did not reproduce it. I had to repeat it the way it really happened, after more than a minute of inactivity, and record which names the server looked up. Before issuing, the certificate authority tried to reach a Microsoft update site, and without internet the lookup took 9.4 seconds to fail.

**Fix.** Disable the lookup of external names in the lab's DNS. Issuing a certificate now takes less than a tenth of a second.

## 11. A pending action protected the attacker

**What happened.** The engine does not open the same action against the same account twice. Kerberoasting leaves "disable the account" waiting for a person. If that account then ran DCSync, which is answered without asking, the engine saw the action already open and did nothing. The attacker only had to do something less serious first.

**How I found it.** While testing the new panel. I injected a DCSync from an account that already had a pending action, and nothing appeared on the screen.

**Fix.** If the new alert needs nobody, the action that was waiting runs at that moment and counts towards the limit of automatic actions. The test of the whole circuit now goes through that case.

## Known limit

The limit of automatic actions can also be exhausted on purpose: whoever triggers many alerts makes the following ones wait for a person. It is a deliberate decision, because I prefer a slower response to a mass lockout.
