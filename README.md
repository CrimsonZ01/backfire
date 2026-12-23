# Backfire

Un SOC para Active Directory que responde solo a los ataques. Y que también es atacado, para comprobar si su propia defensa se puede volver en su contra.

> **Estado.** El laboratorio completo funciona: detección en Wazuh, decisión, orden al controlador de dominio, confirmación y marcha atrás. Está probado con **eventos inyectados** en el Wazuh real. La validación con ataques reales está pendiente y los resultados se publicarán aquí, incluidos los que salgan mal.

## La idea

Muchos laboratorios desactivan la cuenta o bloquean la IP que aparece en la alerta. Pero a veces ese dato lo elige el atacante: con AS-REP roasting puede nombrar cuentas ajenas sin tener ninguna credencial. Si el SOC castiga a quien aparece, el atacante consigue un bloqueo masivo gratis.

Backfire trae dos perfiles para comparar:

| | `naive` | `hardened` |
|---|---|---|
| Cuenta que desactiva | Cualquiera que aparezca | Solo la que se autenticó |
| Activos protegidos | Los que protege el servidor | Además, IPs y cuentas en el motor |
| Límite de acciones automáticas | No | Sí; al agotarse decide una persona |
| Marcha atrás automática | Sí | Sí |

Con los mismos cinco eventos inyectados y el controlador de dominio real, `naive` desactivó las cinco cuentas inocentes. `hardened`, ninguna. Los dos bloquearon la IP.

## Cómo funciona

```mermaid
flowchart LR
    K[Kali] -->|ataque| DC[Controlador de dominio]
    DC -->|eventos| W[Wazuh]
    W -->|alerta firmada| B[Backfire]
    B -->|automática o con aprobación| W2[API de Wazuh]
    W2 -->|orden| DC
    DC -->|resultado real| W
```

1. Wazuh detecta con reglas propias, escritas también en Sigma.
2. El motor decide qué dato de la alerta es de fiar y qué acción merece.
3. El agente ejecuta la orden y vuelve a comprobar por SID que la cuenta no esté protegida.
4. El servidor informa del resultado. Hasta entonces la acción consta como «sin confirmar».
5. Toda acción caduca y se deshace sola.

| Técnica | ATT&CK | Regla | Respuesta |
|---|---|---|---|
| Password spraying | T1110.003 | 100200, 100201 | Bloquea la IP |
| AS-REP roasting | T1558.004 | 100220 | Bloquea la IP |
| Kerberoasting | T1558.003 | 100210 | Bloquea la IP; la cuenta, con aprobación |
| Inicio de sesión con certificado (ADCS) | T1649 | 100230 | Todo con aprobación |
| DCSync | T1003.006 | 100240 | Desactiva la cuenta |

## Puntos ciegos conocidos

Lo que hoy no vería, o vería mal:

- **Password spraying lento o repartido.** La regla necesita 8 usuarios distintos fallando desde la misma IP en 2 minutos.
- **Kerberoasting con cifrado AES.** Solo busca tickets RC4.
- **DCSync desde una cuenta de equipo.** Las excluye para no confundirlas con los controladores de dominio.
- **Certificados legítimos.** Avisa ante cualquier inicio de sesión con certificado, también los normales. Por eso toda respuesta a esa alerta necesita aprobación.

Además, el laboratorio solo se ha montado en un equipo.

## Lo que aprendí construyéndolo

Siete fallos que solo aparecieron al probar contra sistemas reales, entre ellos reglas que un atacante podía silenciar y un panel que daba por contenida una cuenta activa: [docs/hallazgos.md](docs/hallazgos.md).

## Pruebas

| Qué | Cómo |
|---|---|
| Motor y reglas, sin laboratorio | `cd responder` y `python -m unittest discover -s tests` con `PYTHONPATH=.:tests` |
| Reglas en el Wazuh real | `lab\test-rules.ps1` |
| Respuesta en el servidor real | `lab\vm.ps1 test` |
| Circuito completo | `lab\test-circuit.ps1` |

## Montarlo

Cabe en un PC con 16 GB de RAM. Instrucciones en [lab/README.md](lab/README.md).

Es un laboratorio **vulnerable a propósito**. Úsalo solo en la red aislada que crea, nunca conectado a internet.

## Estructura

- `responder/` motor de respuesta en Python, sin dependencias externas
- `detections/` reglas en Sigma y Wazuh, y eventos de prueba
- `lab/` Wazuh en Docker, dominio y Kali en VMware
- `docs/` hallazgos

## Créditos

Usa [Wazuh](https://github.com/wazuh/wazuh) y su despliegue oficial en Docker. La idea de activar fallos controlados en el dominio viene de [PurpleForest](https://github.com/zebracherry/PurpleForest) y [GOAD](https://github.com/Orange-Cyberdefense/GOAD).

## Licencia

[MIT](LICENSE).
