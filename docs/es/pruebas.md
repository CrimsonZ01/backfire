# Resultados de las pruebas

[English](../en/test-results.md) | [Volver a la portada](../../README.es.md)

25 de diciembre de 2026. El laboratorio se montó **desde cero con una copia limpia del repositorio**, y las pruebas se pasaron sobre él.

| Qué | Resultado |
|---|---|
| Motor, reglas simuladas y servidor del panel | 63 de 63 |
| Montaje de Wazuh y el motor | 47 segundos, y casi 2 minutos más hasta que Wazuh atiende |
| Montaje del servidor: Windows, dominio, autoridad de certificados y agente | 24 minutos sin tocar nada |
| Reglas en el Wazuh recién instalado | 51 de 51 |
| Respuesta en el servidor recién instalado | 55 de 55 |
| Circuito completo, de la alerta a la marcha atrás | La cuenta quedó desactivada a los 11,5 s y la IP bloqueada a los 12,2 s. Las dos se deshicieron |
| Poner y quitar la regla del cortafuegos | 8 de 8 |

Los tiempos del circuito son los de un servidor que acaba de instalarse. El día anterior, en el laboratorio de siempre, fueron de 4 a 13 segundos.

No incluye la máquina de Kali, que se prepara aparte. Los ataques de verdad están en los informes de [pentest](informe-pentest.md) y de [incidente](informe-incidente.md).

## Salidas

<details>
<summary>Reglas en el Wazuh real (<code>lab\test-rules.ps1</code>)</summary>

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
<summary>Respuesta en el servidor real (<code>lab\vm.ps1 test</code>)</summary>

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
<summary>Circuito completo (<code>lab\test-circuit.ps1</code>)</summary>

```text
disable nora.cano                  executed 1,8 s, confirmed by the server 11,5 s after the event
disable nora.cano                  undone
block 10.10.10.251                 executed 1,3 s, confirmed by the server 12,2 s after the event
block 10.10.10.251                 undone
```

</details>
