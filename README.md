# Backfire

[![Pruebas](https://github.com/CrimsonZ01/backfire/actions/workflows/tests.yml/badge.svg)](https://github.com/CrimsonZ01/backfire/actions/workflows/tests.yml)

Un SOC para Active Directory que responde solo a los ataques. Y que también es atacado, para comprobar si su propia defensa se puede volver en su contra.

> **Estado.** El laboratorio completo funciona y se ha probado con **ataques reales**. En la primera ronda el SOC detectó las cinco técnicas y no desactivó a ningún inocente, pero no impidió ninguna. Tras dos rondas de mejoras, el ataque de certificados, que daba el control total del dominio, **ya no funciona**: el servidor suspendió el certificado falso en 0,36 segundos y rechazó al atacante cuando intentó usarlo. Está contado, con los intentos fallidos incluidos, en el [informe de pentest](docs/informes/pentest.md) y en el [informe de incidente](docs/informes/incidente.md).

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

## El panel

![Panel de Backfire con las acciones de los ataques reales](docs/capturas/panel.png)

Pone primero lo que espera a una persona y cuenta de cada acción qué ha pasado, por qué se decidió así y cuánto tardó cada paso. Se puede buscar por cuenta, IP, técnica o regla (`cuenta:carlos.diaz estado:aplicada`), filtrar y exportar a CSV.

Los nombres que muestra los elige a veces el atacante, así que la página nunca los interpreta como código, y el navegador tiene prohibido ejecutar nada que no venga del propio panel.

<sub>Acciones reales del 24 de diciembre de 2026, reunidas de dos sesiones del laboratorio.</sub>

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
3. Antes de ejecutar la orden, el agente comprueba por sí mismo que la cuenta no esté protegida, o que el certificado sirva de verdad para entrar como otro.
4. El servidor informa del resultado. Hasta entonces la acción consta como «sin confirmar».
5. Las acciones caducan y se deshacen solas. La excepción es revocar un certificado falso: si caducara, volvería a servirle al atacante.
6. Hay cosas que no pueden esperar ese viaje. El servidor revisa por su cuenta cada certificado que emite y suspende al momento los que sirven para entrar como otro. El motor lo registra y permite deshacerlo.

| Técnica | ATT&CK | Regla | Respuesta |
|---|---|---|---|
| Password spraying | T1110.003 | 100200, 100201 | Bloquea la IP |
| AS-REP roasting | T1558.004 | 100220 | Bloquea la IP |
| Kerberoasting | T1558.003 | 100210 | Bloquea la IP; la cuenta, con aprobación |
| Petición de certificado a nombre de otro (ADCS) | T1649 | 100231 | Desactivar la cuenta, con aprobación |
| Certificado emitido a nombre de otro (ADCS) | T1649 | 100232, 100234 | El servidor lo suspende al momento; si no lo ha hecho, lo ordena el motor |
| Inicio de sesión con certificado (ADCS) | T1649 | 100230 | Todo con aprobación |
| Certificado rechazado, por ejemplo por estar revocado | T1649 | 100233 | Solo avisa |
| DCSync | T1003.006 | 100240 | Desactiva la cuenta |

## Puntos ciegos conocidos

Lo que hoy no vería, o vería mal:

- **Password spraying lento o repartido.** La regla necesita 8 usuarios distintos fallando desde la misma IP en 2 minutos.
- **Kerberoasting con cifrado AES.** Solo busca tickets RC4.
- **DCSync desde una cuenta de equipo.** Las excluye para no confundirlas con los controladores de dominio.
- **Certificado usado al instante.** El servidor tarda menos de un segundo en suspender uno falso. Un programa que lo pida y lo use en un solo paso podría adelantarse. Lo que lo evita del todo es corregir la plantilla.
- **Programas que piden certificados para otros.** En una empresa con Intune o NDES es normal, y habría que excluir esas cuentas para no suspender certificados buenos.
- **Redes con varios controladores.** Aquí la autoridad de certificados y el controlador son el mismo servidor, y la revocación vale al momento. En otra red, cada controlador puede seguir aceptando el certificado hasta que renueve su copia de la lista.
- **Certificados legítimos.** Avisa ante cualquier inicio de sesión con certificado, también los normales. Por eso toda respuesta a esa alerta necesita aprobación.

Además, el laboratorio solo se ha montado en un equipo.

## Lo que aprendí construyéndolo

Once fallos que solo aparecieron al probar el sistema en marcha, entre ellos reglas que un atacante podía silenciar y un panel que daba por contenida una cuenta activa: [docs/hallazgos.md](docs/hallazgos.md).

## Pruebas

| Qué | Cómo | Último resultado |
|---|---|---|
| Motor, reglas y servidor del panel, sin laboratorio | `cd responder` y `python -m unittest discover -s tests` con `PYTHONPATH=.:tests` | 62 de 62 |
| Reglas en el Wazuh real | `lab\test-rules.ps1` | 51 de 51 |
| Respuesta en el servidor real | `lab\vm.ps1 test` | 55 de 55 |
| Circuito completo | `lab\test-circuit.ps1` | Correcto |

Los resultados son del 25 de diciembre de 2026, con el laboratorio montado desde cero a partir de una copia limpia del repositorio. Las salidas completas están en [docs/pruebas.md](docs/pruebas.md).

## Montarlo

Cabe en un PC con 16 GB de RAM. Instrucciones en [lab/README.md](lab/README.md).

Es un laboratorio **vulnerable a propósito**. Úsalo solo en la red aislada que crea, nunca conectado a internet.

## Estructura

- `responder/` motor de respuesta en Python, sin dependencias externas
- `detections/` reglas en Sigma y Wazuh, y eventos de prueba
- `lab/` Wazuh en Docker, dominio y Kali en VMware
- `docs/` informes, hallazgos, capturas y resultados de las pruebas

## Créditos

Usa [Wazuh](https://github.com/wazuh/wazuh) y su despliegue oficial en Docker. La idea de activar fallos controlados en el dominio viene de [PurpleForest](https://github.com/zebracherry/PurpleForest) y [GOAD](https://github.com/Orange-Cyberdefense/GOAD).

## Licencia

[MIT](LICENSE).
