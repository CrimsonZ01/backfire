# Test results

[Español](../es/pruebas.md) | [Back to the front page](../../README.md)

25 December 2026. The lab was built **from scratch from a clean clone of the repository**, and the tests were run on it.

| What | Result |
|---|---|
| Engine, simulated rules and panel server | 63 of 63 |
| Setting up Wazuh and the engine | 47 seconds, and almost 2 more minutes until Wazuh is ready |
| Setting up the server: Windows, domain, certificate authority and agent | 24 minutes unattended |
| Rules in the newly installed Wazuh | 51 of 51 |
| Response on the newly installed server | 55 of 55 |
| The whole circuit, from the alert to the undo | The account was disabled at 11.5 s and the address blocked at 12.2 s. Both were undone |
| Adding and removing the firewall rule | 8 of 8 |

The times of the circuit are those of a server that has just been installed. The day before, in the usual lab, they ranged from 4 to 13 seconds.

It does not include the Kali machine, which is prepared separately. The real attacks are in the [penetration test](pentest-report.md) and [incident](incident-report.md) reports.

## Output

<details>
<summary>Rules in the real Wazuh (<code>lab\test-rules.ps1</code>)</summary>

```text
ok   kerberoast rc4: ['100210']
ok   tgs aes: -
ok   tgs rc4 for a machine service: -
ok   tgs rc4 krbtgt renewal: -
ok   tgs rc4 requested by a machine: -
ok   tgs failed: -
ok   service name containing krbtgt: ['100210']
ok   asrep roast: ['100220']
ok   normal tgt: -
ok   machine tgt: -
ok   unknown user: -
ok   certificate logon: ['100230']
ok   empty thumbprint: -
ok   dcsync: ['100240']
ok   replication between controllers: -
ok   unrelated directory read: -
ok   bad password over kerberos: ['100198']
ok   clock skew: -
ok   certificate for another user: ['100231']
ok   certificate for another user, full name: ['100231']
ok   certificate: own name first, another one after: ['100231']
ok   certificate for a user whose name starts like mine: ['100231']
ok   certificate: a user asks for a computer: ['100231']
ok   certificate: a user named like the computer asks for it: ['100231']
ok   certificate: a computer asks for another computer: ['100231']
ok   own certificate: -
ok   own certificate, short name: -
ok   own certificate of a computer: -
ok   certificate request without a declared name: -
ok   automatic renewal: -
ok   certificate issued in another name: ['100232']
ok   own certificate issued: -
ok   revoked certificate used to log on: ['100233']
ok   another warning of the same service: -
ok   same number, another service: -
ok   kerberos: 10 users, one address: ['100198', '100200']
ok   kerberos: one user, 10 mistakes: ['100198']
ok   kerberos: 10 users, 10 addresses: ['100198']
ok   kerberos: burst 1: ['100198', '100200']
ok   kerberos: burst 2: ['100198', '100200']
ok   kerberos: burst 3: ['100198', '100200']
ok   kerberos: burst 4: ['100198', '100200']
ok   kerberos: burst 5: ['100198', '100200']
ok   ntlm: 10 users, one address: ['100201']
ok   ntlm: one user, 10 mistakes: -
ok   ntlm: 10 users, 10 addresses: -
ok   ntlm: burst 1: ['100201']
ok   ntlm: burst 2: ['100201']
ok   ntlm: burst 3: ['100201']
ok   ntlm: burst 4: ['100201']
ok   ntlm: burst 5: ['100201']
51/51 correct
```

</details>

<details>
<summary>Response on the real server (<code>lab\vm.ps1 test</code>)</summary>

```text
ok    disable an account
ok      it is disabled
ok    undo
ok      it is enabled again
ok    account that was already disabled
ok      undo runs
ok      but does not enable it
ok    protected through a nested group
ok      still enabled
ok    built-in administrator
ok      still enabled
ok    accented administrator
ok      still enabled
ok    name with a quote
ok      it is disabled
ok    filter injection
ok      nobody was disabled
ok    wildcard is not a name
ok    unknown account
ok    block an address
ok      the rule exists
ok      it blocks that address, inbound
ok    the same order twice
ok      still one rule
ok    unblock
ok      the rule is gone
ok    something that is not an address
ok      no rule
ok    certificate in another name
ok      revoke it
ok      Windows sees it revoked
ok      the same order twice
ok      undo
ok      it is valid again
ok    own name first, a computer after
ok      Windows sees it revoked
ok    certificate somebody had already revoked
ok      undo runs
ok      but does not give it back
ok    certificate in the own name
ok      still valid
ok    web server certificate
ok    the certificate of the controller
ok    a request that was turned down
ok    unknown request
ok    something that is not a number
ok    watch: issued while it was stopped
ok      the honest one is left alone
ok    watch: a new forged certificate
ok      it tells the SOC
ok      the late order agrees
ok      a person can undo it
ok      and the watch respects that
ok    watch: a certificate in the own name
ok    unknown action
55 ok, 0 failed
```

</details>

<details>
<summary>The whole circuit (<code>lab\test-circuit.ps1</code>)</summary>

```text
disable nora.cano                  executed 1,8 s, confirmed by the server 11,5 s after the event
disable nora.cano                  undone
block 10.10.10.251                 executed 1,3 s, confirmed by the server 12,2 s after the event
block 10.10.10.251                 undone
```

</details>
