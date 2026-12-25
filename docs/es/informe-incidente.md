# Informe de incidente: compromiso del dominio corp.lab

[English](../en/incident-report.md) | [Volver a la portada](../../README.es.md)

| | |
|---|---|
| **Autor** | CrimsonZ01 |
| **Fecha del incidente** | 24 de diciembre de 2026, de 11:40 a 12:07 (hora de España, UTC+1) |
| **Gravedad** | Crítica |
| **Equipo afectado** | `DC01.corp.lab` (10.10.10.10) |
| **Origen** | 10.10.10.130 |
| **Entorno** | Ejercicio en un laboratorio propio y aislado |

La misma actividad, vista desde el atacante, está en el [informe de pentest](informe-pentest.md).

## 1. Resumen

Un equipo de la red interna consiguió la contraseña de un empleado y, en menos de 24 minutos, el control total del dominio.

**El SOC detectó las cinco técnicas, pero no impidió ninguna.** Todas las alertas saltaron en 1 a 1,4 segundos. Aun así, cuando llegó cada respuesta el atacante ya tenía lo que buscaba.

La respuesta automática tampoco causó daños: no desactivó a ningún usuario inocente y se negó a desactivar al administrador.

La conclusión más útil es otra. **El ataque con certificados dejó rastro dos minutos antes de completarse, y ninguna regla lo miraba.** Es la mejora con más impacto. Se aplicó después del incidente y **el mismo ataque ya no funciona**: está en el [anexo](#10-anexo-qué-pasó-al-repetir-el-ataque).

## 2. Cronología

Horas de España. El detalle en UTC está en [timeline.csv](../timeline.csv).

| Hora | Qué ocurrió | Quién |
|---|---|---|
| 11:40:53,293 | Primer inicio de sesión fallido desde 10.10.10.130 | Atacante |
| 11:40:53,435 | Octavo usuario distinto: se cumple la condición de la regla | Atacante |
| 11:40:53,578 | **Acceso correcto como `carlos.diaz`** | Atacante |
| 11:40:54,8 | Alerta 100201, password spraying | Wazuh |
| 11:41:19,6 | IP bloqueada en el servidor | Motor |
| 11:45:30 | Bloqueo retirado para continuar el ejercicio | Analista |
| 11:46:44,4 | **Hash de `legacy_app` entregado** | Atacante |
| 11:46:45,6 | Alerta 100220, AS-REP roasting | Wazuh |
| 11:46:50,0 | IP bloqueada | Motor |
| 11:47:55 | Bloqueo retirado | Analista |
| 11:50:30,9 | **Ticket de `svc_backup` entregado** a `carlos.diaz` | Atacante |
| 11:50:32,0 | Alerta 100210, Kerberoasting | Wazuh |
| 11:50:32,8 | Desactivar `carlos.diaz` queda a la espera de aprobación | Motor |
| 11:50:35,8 | IP bloqueada | Motor |
| 11:51:49 | Bloqueo retirado | Analista |
| 12:02:23,4 | Petición de un certificado a nombre de `administrator`. Sin alerta | Atacante |
| 12:02:33,6 | **Certificado emitido a nombre de `administrator`** (petición 3). Sin alerta | Atacante |
| 12:02:46,7 | Segundo certificado (petición 4). Sin alerta | Atacante |
| 12:04:26,2 | **Inicio de sesión como `administrator`** con certificado | Atacante |
| 12:04:27,2 | Alerta 100230, inicio de sesión con certificado | Wazuh |
| 12:04:28,1 | Bloqueo a la espera de aprobación; desactivar `administrator`, denegado | Motor |
| 12:07:06,4 | **Replicación del directorio** con `svc_backup` | Atacante |
| 12:07:07,3 | Alerta 100240, DCSync | Wazuh |
| 12:07:12,6 | `svc_backup` desactivada | Motor |

Los bloqueos se retiraron **a propósito**, para probar las cinco técnicas en una misma sesión. En un incidente real no se habrían retirado.

## 3. Qué quedó comprometido

| Activo | Estado al terminar |
|---|---|
| `krbtgt` | Hash y claves copiados. Permite fabricar accesos de cualquier usuario |
| `administrator` | Hash obtenido y dos certificados válidos a su nombre |
| `svc_backup` | Contraseña conocida, con permiso para replicar el dominio |
| `carlos.diaz` | Contraseña conocida |
| `legacy_app` | Hash obtenido, con una contraseña que está en diccionarios públicos |

**El dominio entero debe darse por comprometido.** Desactivar cuentas sueltas no basta.

## 4. Cómo respondió el SOC

![Las siete decisiones del motor al terminar el incidente](../img/incident-panel-es.png)

<sub>Los registros originales del incidente, en la versión actual del panel.</sub>

| Técnica | Alerta | Orden enviada | Aplicada en el servidor | ¿El atacante ya tenía su objetivo? |
|---|---|---|---|---|
| Password spraying | 1,4 s | 10,3 s | 26,1 s | Sí, 0,14 s después del intento que activó la regla |
| AS-REP roasting | 1,2 s | 2,3 s | 5,6 s | Sí, en el propio evento |
| Kerberoasting | 1,0 s | 2,8 s | 4,8 s | Sí, en el propio evento |
| Inicio de sesión con certificado | 1,0 s | En espera | — | Sí, en el propio evento |
| DCSync | 1,0 s | 3,7 s | 6,2 s | Sí |

Los tiempos se cuentan desde el evento de Windows que activó cada regla. El panel muestra unos algo mayores porque cuenta hasta que el motor recibe la confirmación.

### Lo que funcionó

- **Detección completa.** Cinco técnicas, cinco alertas correctas.
- **No castigó a inocentes.** `legacy_app` aparecía en la alerta de AS-REP roasting, pero ese nombre lo eligió el atacante sin tener su contraseña. El motor bloqueó la IP y no tocó la cuenta.
- **Protegió lo crítico.** Se negó a desactivar al administrador. Si lo hubiera hecho, el atacante habría usado el SOC para dejar a la empresa sin su cuenta principal.
- **Pidió permiso donde debía.** Desactivar a un empleado y responder a un inicio de sesión con certificado quedaron en manos de una persona.

### Lo que no funcionó

- **Llegó tarde en los cinco casos.** Reaccionar más rápido no lo arregla: tres de las técnicas consiguen su objetivo en el mismo evento que las delata, y en el password spraying el margen fue de 0,14 segundos. El bloqueo sirve para cortar el paso siguiente, no el actual.
- **La petición de certificados pasó sin alerta.** El servidor registró las dos peticiones con todo lo necesario: la hizo `carlos.diaz` y pedía el nombre de `administrator`.
- **Nadie relacionó los fallos con el acierto.** El SOC vio el password spraying y vio entrar a `carlos.diaz` desde la misma IP un instante después, pero solo dejó una alerta genérica de nivel 6. Nada avisó de que esa cuenta había caído.
- **El primer bloqueo tardó 26 segundos;** los otros dos, unos 5. Fueron lentas todas las etapas posteriores a la alerta, no una sola, lo que apunta a la carga del equipo. La causa no está confirmada.

## 5. Causa raíz

1. La contraseña de `carlos.diaz` seguía un patrón predecible.
2. La plantilla `BackfireVPN` permitía a cualquier usuario pedir un certificado a nombre de otro.
3. `svc_backup` tenía permisos de replicación que no necesitaba.

El detalle técnico y las correcciones están en el [informe de pentest](informe-pentest.md).

## 6. Qué habría que hacer

En este ejercicio el laboratorio se restaura desde una copia limpia. En una empresa real, por orden:

**Contener**

1. Aislar 10.10.10.130 y conservar su disco y su memoria.
2. Aprobar la desactivación de `carlos.diaz` y mantener desactivada `svc_backup`.
3. Revocar los certificados de las peticiones **3 y 4**. La primera dio error en el equipo del atacante y es fácil pasarla por alto.

**Erradicar**

4. Corregir la plantilla `BackfireVPN` y quitar los permisos de replicación a `svc_backup`.
5. Cambiar las contraseñas de `administrator`, `carlos.diaz`, `svc_backup` y `legacy_app`.
6. Cambiar la de `krbtgt` dos veces, esperando entre ambas a que caduquen los tickets.
7. Buscar cuentas, tareas o permisos creados desde las 11:40.

**Recuperar**

8. Actualizar `DC01`, que no recibe parches desde marzo de 2022.
9. Vigilar durante semanas cualquier uso de las cuentas afectadas.

## 7. Mejoras de detección

| Prioridad | Mejora | Qué habría cambiado |
|---|---|---|
| 1 | Alertar cuando el nombre pedido en un certificado no coincide con quien lo pide (evento 4886) | Aviso **unos 2 minutos antes** del inicio de sesión como administrador |
| 2 | Alertar de un acceso correcto desde una IP que acaba de fallar con muchos usuarios, y proponer desactivar esa cuenta | `carlos.diaz` se habría señalado como comprometida en el primer minuto |
| 3 | Medir los tiempos con varias repeticiones y el equipo cargado | Saber si los 26 segundos son la excepción o lo normal |

La primera es la única que da margen para **impedir** el ataque, no solo para enterarse.

**Estado:** la mejora 1 está hecha, y no solo avisa: los certificados falsos se suspenden solos. La primera versión no fue bastante rápida y la segunda sí, como cuenta el [anexo](#10-anexo-qué-pasó-al-repetir-el-ataque). Las otras dos siguen pendientes.

## 8. Indicadores

| Tipo | Valor |
|---|---|
| IP de origen | `10.10.10.130` |
| Cuentas usadas por el atacante | `carlos.diaz`, `administrator`, `svc_backup` |
| Peticiones de certificado | 3 y 4, plantilla `BackfireVPN`, `SAN:upn=administrator` |
| Certificado usado (número de serie) | `3D00000004F3A0194C1619C0E1000000000004` |
| Eventos de Windows | 4625, 4624, 4768, 4769, 4886, 4887, 4662 |

## 9. Límites de este análisis

- En este incidente cada técnica se ejecutó **una sola vez**. Los tiempos son una muestra, no una media.
- Las reglas propias solo saltaron por el ataque, pero apenas había actividad legítima. **No sirve para estimar los falsos positivos** en una empresa.
- Después del ejercicio hubo accesos con `svc_backup` desde la misma IP. Fueron comprobaciones de que la cuenta se había reactivado y no forman parte del ataque.
- Los bloqueos constan como aplicados porque lo confirmó el servidor. No se comprobó además desde el equipo atacante.

## 10. Anexo: qué pasó al repetir el ataque

El mismo día se repitió solo el ataque de certificados, el que daba el control total del dominio, después de cada ronda de mejoras.

| | Incidente original | Segundo intento | Cuarto intento |
|---|---|---|---|
| Primer aviso | Al usar el certificado | Al pedirlo | Al pedirlo |
| El certificado dejó de valer | Nunca | A los 11,5 s | **A los 0,36 s** |
| El atacante lo usó | A los 99 s | A los 8,1 s | A los 4,5 s |
| ¿Entró como administrador? | Sí | Sí | **No** |

Los tiempos se cuentan desde que la autoridad emitió el certificado que se usó.

### Segundo intento: detectado a tiempo, revocado tarde

Con las reglas nuevas y el motor revocando por su cuenta, **el atacante volvió a entrar como administrador.**

| Hora | Qué ocurrió | Desde la emisión |
|---|---|---|
| 13:25:24,6 | `carlos.diaz` pide un certificado a nombre de `administrator` | |
| 13:25:25,5 | Alerta 100231: **una mejora clara**, antes no había ningún aviso | |
| 13:25:34,1 | La autoridad emite el certificado | 0 s |
| 13:25:36,8 | El motor ordena revocarlo | 2,7 s |
| 13:25:42,2 | **El atacante lo usa y entra** | 8,1 s |
| 13:25:45,5 | El certificado queda revocado | 11,5 s |

Faltaron 3,4 segundos. El atacante no usó ninguna automatización: escribió los comandos a mano.

![Alertas del segundo intento: la revocación llega después de la entrada](../img/6-certificate-late-alert.png)

La causa fue el recorrido. El aviso salía del servidor, pasaba por Wazuh y por el motor, y volvía al servidor para arrancar un script que tardó casi nueve segundos en frío. Acelerarlo no bastaba, porque siempre sería una carrera entre ese viaje y una persona.

### Qué cambió

El propio servidor revisa cada certificado en cuanto lo emite y suspende los que sirven para entrar como otra cuenta. No espera a nadie. El motor lo registra, permite deshacerlo y sigue dando la orden si el servidor no lo ha hecho. Como mira el certificado, y no el aviso de Windows, también detecta los que esconden el nombre ajeno.

En 18 pruebas con certificados falsos creados por el administrador del laboratorio, seis de ellas con el servidor recién arrancado, tardó entre 0,13 y 0,48 segundos.

### Tercer intento: sin resultado

La petición dio error de tiempo de espera y el atacante no llegó a recibir el certificado, así que **no se cuenta como éxito de la defensa**. El servidor lo había emitido y lo suspendió a los 0,75 segundos. El error era del laboratorio y se corrigió antes de seguir.

### Cuarto intento: el atacante no entra

| Hora | Qué ocurrió | Desde la emisión |
|---|---|---|
| 14:22:26,24 | `carlos.diaz` pide un certificado a nombre de `administrator` | |
| 14:22:26,29 | La autoridad lo emite | 0 s |
| 14:22:26,65 | **El servidor lo suspende por su cuenta** (alerta 100234) | 0,36 s |
| 14:22:30,80 | El atacante lo usa y **Windows lo rechaza**: «The certificate is revoked» (alerta 100233) | 4,5 s |

![Alertas del cuarto intento: suspendido, y rechazado al usarlo](../img/7-certificate-stopped-alert.png)

![El atacante tiene el certificado, pero el controlador no lo acepta](../img/7-certificate-stopped-attack.png)

Se comprobó en el servidor que desde el equipo atacante no hubo ningún inicio de sesión como administrador.

### Límites que quedan

- Un programa que pida y use el certificado en un solo paso puede adelantarse a esas décimas de segundo. Lo que lo evita del todo es corregir la plantilla (hallazgo H-01 del informe de pentest).
- La autoridad de certificados y el controlador son aquí el mismo servidor. Con varios controladores, cada uno puede tardar en enterarse.
- En una empresa con programas que piden certificados para otros, como Intune o NDES, habría que excluir esas cuentas.
- El resultado bueno es **un solo intento** con un atacante que escribe a mano. Demuestra que el diseño funciona, no que sea infalible.
