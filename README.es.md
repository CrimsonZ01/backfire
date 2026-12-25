<p align="center"><img src="responder/backfire/web/icon.svg" width="84" alt=""></p>
<h1 align="center">Backfire</h1>
<p align="center"><b>Un SOC para Active Directory que responde solo a los ataques,<br>y que también es atacado para ver si su defensa se puede volver contra su dueño.</b></p>

<p align="center">
<a href="https://github.com/CrimsonZ01/backfire/actions/workflows/tests.yml"><img src="https://github.com/CrimsonZ01/backfire/actions/workflows/tests.yml/badge.svg" alt="Pruebas"></a>
<img src="https://img.shields.io/badge/Wazuh-4.14-3595f6" alt="Wazuh 4.14">
<img src="https://img.shields.io/badge/Python-3.13%2C%20sin%20dependencias-3776ab" alt="Python 3.13, sin dependencias">
<img src="https://img.shields.io/badge/Windows%20Server-2022-0078d4" alt="Windows Server 2022">
<a href="#detecciones"><img src="https://img.shields.io/badge/MITRE%20ATT%26CK-5%20t%C3%A9cnicas-c8372d" alt="MITRE ATT&CK, 5 técnicas"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/licencia-MIT-555" alt="Licencia MIT"></a>
</p>

<p align="center"><a href="README.md">English</a> | <b>Español</b></p>

![Reproducción de los cinco ataques tal como los vio el panel](docs/img/replay-es.gif)

<sub>Reproducción de la sesión del 24 de diciembre de 2026. Cada acción aparece en el orden y con los tiempos que tuvo de verdad.</sub>

## Resultados

| | |
|---|---|
| **Ataques lanzados** | Cinco técnicas reales desde Kali contra un dominio con Windows Server 2022 |
| **Detectados** | Cinco de cinco, en 1 a 1,4 segundos |
| **Impedidos en la primera ronda** | Ninguno. Cada respuesta llegó cuando el atacante ya tenía lo que buscaba |
| **Tras dos rondas de mejoras** | El ataque de certificados, que daba el control total del dominio, **ya no funciona**: el servidor suspendió el certificado falso en 0,36 segundos y rechazó al atacante |
| **Cuentas inocentes desactivadas** | Ninguna. Con el procedimiento habitual, cinco de cinco |
| **Montado otra vez desde una copia limpia** | 24 minutos sin tocar nada, y pasan todas las pruebas |

## Por dónde empezar

| Si te interesa | Empieza por aquí |
|---|---|
| Cómo fue cada ataque, con capturas | [Los ataques, paso a paso](docs/es/ataques.md) |
| La parte ofensiva: qué se explotó y cómo arreglarlo | [Informe de pentest](docs/es/informe-pentest.md) |
| La respuesta a incidentes | [Informe de incidente](docs/es/informe-incidente.md) |
| La ingeniería de detección | [Reglas de Wazuh](detections/wazuh/backfire_rules.xml) y [reglas Sigma](detections/sigma), con sus pruebas |
| Python | [Motor de respuesta](responder/backfire) y [sus pruebas](responder/tests) |
| PowerShell y automatización | [Laboratorio](lab), de un PC vacío a un dominio funcionando |
| Lo que falló por el camino | [Once fallos y cómo se arreglaron](docs/es/hallazgos.md) |

## La idea

Muchos laboratorios desactivan la cuenta o bloquean la IP que aparece en la alerta. Pero a veces ese dato lo elige el atacante: con AS-REP roasting puede nombrar cuentas ajenas sin tener ninguna credencial. Si el SOC castiga a quien aparece, el atacante consigue un bloqueo masivo gratis.

Backfire trae dos perfiles para comparar:

| | `naive` | `hardened` |
|---|---|---|
| Cuenta que desactiva | Cualquiera que aparezca | Solo la que se autenticó |
| Activos protegidos | Los que protege el servidor | Además, IPs y cuentas en el motor |
| Límite de acciones automáticas | No | Sí. Al agotarse decide una persona |
| Marcha atrás automática | Sí | Sí |

Con los mismos cinco eventos inyectados y el controlador de dominio real, `naive` desactivó las cinco cuentas inocentes. `hardened`, ninguna. Los dos bloquearon la IP.

## Cómo funciona

![Arquitectura](docs/img/architecture-es.png)

1. Kali ataca al controlador de dominio.
2. El agente de Wazuh envía los eventos de Windows, y Wazuh detecta con reglas propias, escritas también en Sigma.
3. El motor recibe una alerta firmada y decide qué dato es de fiar y qué acción merece.
4. La orden viaja por la API de Wazuh. Antes de obedecer, el servidor comprueba por sí mismo que la cuenta no esté protegida, o que el certificado sirva de verdad para entrar como otro.
5. El servidor informa de lo que ha hecho de verdad. Hasta entonces la acción consta como «enviada, sin confirmar».

Las acciones caducan y se deshacen solas. La excepción es revocar un certificado falso: si caducara, volvería a servirle al atacante.

Hay cosas que no pueden esperar ese viaje. El servidor revisa por su cuenta cada certificado que emite y suspende al momento los que sirven para entrar como otro. El motor lo registra y permite deshacerlo.

## Los ataques

| Ataque | Qué consiguió el atacante | Alerta | Respuesta |
|---|---|---|---|
| [Password spraying](docs/es/ataques.md#1-password-spraying) | La contraseña de un empleado | 1,4 s | IP bloqueada |
| [AS-REP roasting](docs/es/ataques.md#2-as-rep-roasting) | Un hash para descifrar sin conexión | 1,2 s | IP bloqueada. La cuenta nombrada no se toca |
| [Kerberoasting](docs/es/ataques.md#3-kerberoasting) | Un ticket de una cuenta de servicio | 1,0 s | IP bloqueada. Sobre la cuenta decide una persona |
| [Certificado falso](docs/es/ataques.md#4-certificado-falso-adcs-esc1) | Una sesión como administrador del dominio | 1,0 s | Decide una persona. Desactivar al administrador, denegado |
| [DCSync](docs/es/ataques.md#5-dcsync) | La clave maestra del dominio | 1,0 s | Cuenta desactivada |

El ataque de certificados se repitió después de cada ronda de mejoras. Así acabó:

| El atacante tiene el certificado, pero el controlador lo rechaza | El servidor lo había suspendido 0,36 segundos después de emitirlo |
|---|---|
| ![Kali: el controlador de dominio rechaza el certificado](docs/img/7-certificate-stopped-attack.png) | ![Backfire: suspendido por el propio servidor](docs/img/7-certificate-stopped-panel-es.png) |

## Lo que ve el analista

![El panel, con el certificado que el servidor suspendió por su cuenta](docs/img/panel-es.png)

| | |
|---|---|
| ![Buscador y filtros](docs/img/search-es.png) | ![Aprobación de una acción](docs/img/approve-es.png) |
| Busca por cuenta, IP, técnica o regla, y combina filtros | Lo que puede dañar a un inocente espera a una persona |
| ![Los cinco ataques en Wazuh](docs/img/wazuh-alerts.png) | ![Tema claro](docs/img/light-es.png) |
| Los cinco ataques en Wazuh, con las alertas originales | Tema claro |
| ![Panel de Wazuh: gravedad y técnicas de ATT&CK](docs/img/wazuh-dashboard.png) | <p align="center"><img src="docs/img/phone-es.png" width="230" alt="El panel en el móvil"></p> |
| La misma media hora por gravedad y por técnica de ATT&CK | También funciona en el móvil, en inglés y en castellano |

Algunos de los nombres que muestra los elige el atacante, así que la página nunca los interpreta como código, y el navegador tiene prohibido ejecutar nada que no venga del propio panel.

## Detecciones

| Técnica | ATT&CK | Regla | Respuesta |
|---|---|---|---|
| Password spraying | T1110.003 | 100200, 100201 | Bloquea la IP |
| AS-REP roasting | T1558.004 | 100220 | Bloquea la IP |
| Kerberoasting | T1558.003 | 100210 | Bloquea la IP. La cuenta, con aprobación |
| Certificado pedido a nombre de otro (ADCS) | T1649 | 100231 | Desactivar la cuenta, con aprobación |
| Certificado emitido a nombre de otro (ADCS) | T1649 | 100232, 100234 | El servidor lo suspende al momento. Si no lo ha hecho, lo ordena el motor |
| Inicio de sesión con certificado (ADCS) | T1649 | 100230 | Todo con aprobación |
| Certificado rechazado, por ejemplo por estar revocado | T1649 | 100233 | Solo avisa |
| DCSync | T1003.006 | 100240 | Desactiva la cuenta |

[Abrir la cobertura en ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2FCrimsonZ01%2Fbackfire%2Fmain%2Fdocs%2Fattack-navigator-layer.json).

### Puntos ciegos conocidos

Lo que hoy no vería, o vería mal:

- **Password spraying lento o repartido.** La regla necesita 8 usuarios distintos fallando desde la misma IP en 2 minutos.
- **Kerberoasting con cifrado AES.** Solo busca tickets RC4.
- **DCSync desde una cuenta de equipo.** Las excluye para no confundirlas con los controladores de dominio.
- **Certificado usado al instante.** El servidor tarda menos de un segundo en suspender uno falso. Un programa que lo pida y lo use en un solo paso podría adelantarse. Lo que lo evita del todo es corregir la plantilla.
- **Programas que piden certificados para otros.** En una empresa con Intune o NDES es normal, y habría que excluir esas cuentas.
- **Redes con varios controladores.** Aquí la autoridad y el controlador son el mismo servidor, y la revocación vale al momento. En otra red, cada controlador puede seguir aceptando el certificado hasta que renueve su copia de la lista.
- **Certificados legítimos.** Avisa ante cualquier inicio de sesión con certificado, también los normales. Por eso toda respuesta a esa alerta necesita aprobación.

Además, el laboratorio solo se ha montado en un equipo.

## Pruebas

| Qué | Cómo | Último resultado |
|---|---|---|
| Motor, reglas y servidor del panel, sin laboratorio | `cd responder` y `python -m unittest discover -s tests` con `PYTHONPATH=.:tests` | 63 de 63 |
| Reglas en el Wazuh real | `lab\test-rules.ps1` | 51 de 51 |
| Respuesta en el servidor real | `lab\vm.ps1 test` | 55 de 55 |
| Circuito completo | `lab\test-circuit.ps1` | Correcto |

Los resultados son del 25 de diciembre de 2026. Los del laboratorio se obtuvieron tras montarlo desde cero con una copia limpia. Las salidas completas están en [resultados de las pruebas](docs/es/pruebas.md).

## Montarlo

Cabe en un PC con 16 GB de RAM. Instrucciones en [lab/README.es.md](lab/README.es.md).

> [!WARNING]
> Es un laboratorio **vulnerable a propósito**. Úsalo solo en la red aislada que crea, nunca conectado a internet.

```
responder/    motor de respuesta y panel, en Python sin dependencias externas
detections/   reglas de Wazuh y Sigma, con eventos de prueba
lab/          Wazuh en Docker, dominio y Kali en VMware
docs/         informes, ataques paso a paso, hallazgos y resultados de las pruebas
```

## Créditos

Usa [Wazuh](https://github.com/wazuh/wazuh) y su despliegue oficial en Docker. La idea de activar fallos controlados en el dominio viene de [PurpleForest](https://github.com/zebracherry/PurpleForest) y [GOAD](https://github.com/Orange-Cyberdefense/GOAD).

Licencia [MIT](LICENSE).
