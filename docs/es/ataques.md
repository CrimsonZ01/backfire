# Los ataques, paso a paso

[English](../en/attacks.md) | [Volver a la portada](../../README.es.md)

El 24 de diciembre de 2026, entre las 11:40 y las 12:07, se lanzaron a mano cinco ataques desde Kali contra el controlador de dominio del laboratorio. De cada uno, esta página enseña qué vio el atacante, qué vio Wazuh y qué decidió Backfire.

El atacante empieza dentro de la red, con una lista de doce nombres de empleados y ninguna contraseña.

![Los cinco ataques en Wazuh](../img/wazuh-alerts.png)

<sub>Todas las alertas de las reglas de Backfire en esa media hora, sacadas de los registros originales. En el mismo tiempo Wazuh generó 211 alertas en total: estas siete eran los ataques, y ninguna fue una falsa alarma. DCSync deja tres porque Windows registró tres usos de los permisos de replicación.</sub>

## 1. Password spraying

**Qué hace el atacante.** Prueba una sola contraseña, predecible, contra las doce cuentas. Con un intento por cuenta no se bloquea ninguna. En 0,3 segundos tiene la contraseña de `carlos.diaz`.

![Kali: once fallos y un acierto](../img/1-spraying-attack.png)

**Qué lo delata.** Ocho usuarios distintos fallando desde la misma IP en menos de dos minutos (evento 4625, regla 100201).

![Wazuh: alerta de password spraying](../img/1-spraying-alert.png)

**Qué hace Backfire.** Bloquea la IP sin preguntar. La alerta tardó 1,4 segundos y el bloqueo se confirmó a los 26,8, la respuesta más lenta del día.

![Backfire: IP bloqueada](../img/1-spraying-panel-es.png)

**Resultado.** Detectado, no impedido. El acierto llegó 0,14 segundos después del intento que activó la regla.

## 2. AS-REP roasting

**Qué hace el atacante.** Pide tickets a nombre de otras cuentas. `legacy_app` no exige preautenticación, así que el servidor entrega un dato cifrado con su contraseña, que se puede atacar sin conexión. No hace falta ninguna credencial.

![Kali: el hash de legacy_app, tapado](../img/2-asrep-attack.png)

**Qué lo delata.** Un ticket concedido sin preautenticación (evento 4768, regla 100220).

![Wazuh: alerta de AS-REP roasting](../img/2-asrep-alert.png)

**Qué hace Backfire.** Bloquea la IP y **no toca `legacy_app`**. Es la idea central del proyecto: ese nombre lo escribió el atacante. Un SOC que desactiva a quien aparece en la alerta permitiría a cualquiera dejar fuera a toda la empresa sin una sola contraseña.

![Backfire: la cuenta nombrada no se toca](../img/2-asrep-panel-es.png)

**Resultado.** Detectado en 1,2 segundos, no impedido. El hash viaja en el mismo evento que delata el ataque.

## 3. Kerberoasting

**Qué hace el atacante.** Con la cuenta de `carlos.diaz`, pide un ticket de la cuenta de servicio `svc_backup`. Llega con cifrado débil, listo para atacarlo sin conexión.

![Kali: la cuenta de servicio y su ticket](../img/3-kerberoast-attack.png)

**Qué lo delata.** Un ticket de servicio con cifrado RC4 pedido por una persona (evento 4769, regla 100210).

![Wazuh: alerta de Kerberoasting](../img/3-kerberoast-alert.png)

**Qué hace Backfire.** Bloquea la IP y propone desactivar a `carlos.diaz`, pero **espera a una persona**. Ese empleado puede ser una víctima a la que le han robado la contraseña.

![Backfire: IP bloqueada; sobre la cuenta decide una persona](../img/3-kerberoast-panel-es.png)

**Resultado.** Detectado en 1,0 segundos, no impedido.

## 4. Certificado falso (ADCS ESC1)

**Qué hace el atacante.** Una plantilla de certificados mal configurada deja que cualquier empleado elija el nombre del certificado. `carlos.diaz` pide uno a nombre de `administrator` y entra con él. Desde ese momento el dominio es suyo.

![Kali: sesión como administrator, con el hash tapado](../img/4-certificate-attack.png)

**Qué lo delata.** Un inicio de sesión con certificado (evento 4768 con certificado, regla 100230).

![Wazuh: alerta de inicio de sesión con certificado](../img/4-certificate-alert.png)

**Qué hace Backfire.** Se niega a desactivar al administrador, porque dejaría a la empresa sin su cuenta principal, y pregunta a una persona por lo demás.

![Backfire: desactivar al administrador, denegado](../img/4-certificate-panel-es.png)

**Resultado.** Detectado 1,0 segundos después de entrar, no impedido. Peor aún: el servidor había registrado la petición falsa **dos minutos antes** y ninguna regla la miraba. Fue el hallazgo más útil del día, y el motivo de [la segunda parte](#el-ataque-de-certificados-otra-vez).

## 5. DCSync

**Qué hace el atacante.** `svc_backup` tiene unos permisos que no debería: los que usan los controladores de dominio para copiarse las contraseñas entre sí. El atacante los usa para pedir `krbtgt`, la clave que firma todos los accesos del dominio.

![Kali: el hash de krbtgt, tapado](../img/5-dcsync-attack.png)

**Qué lo delata.** Permisos de replicación usados por una cuenta que no es un controlador de dominio (evento 4662, regla 100240).

![Wazuh: alertas de DCSync](../img/5-dcsync-alert.png)

**Qué hace Backfire.** Desactiva `svc_backup` sin preguntar. Aquí no hay duda de quién lo hizo.

![Backfire: cuenta desactivada](../img/5-dcsync-panel-es.png)

**Resultado.** Detectado en 1,0 segundos, no impedido: la copia termina antes de que pueda llegar ninguna respuesta.

Así estaba el panel al terminar los cinco ataques:

![Backfire: las siete decisiones de la sesión](../img/incident-panel-es.png)

## El ataque de certificados, otra vez

Detectarlo todo y no impedir nada no era suficiente. El ataque más grave se mejoró y se lanzó de nuevo el mismo día.

### Segundo intento: una revocación que llega tarde

Dos reglas nuevas avisan cuando alguien pide un certificado a nombre de otro, y el motor lo revoca por su cuenta. El atacante entró igualmente: usó el certificado **8,1 segundos** después de emitirse, y la revocación tardó **11,5**.

![Kali: el atacante vuelve a entrar](../img/6-certificate-late-attack.png)

![Wazuh: la revocación llega después de la entrada](../img/6-certificate-late-alert.png)

![Backfire: la orden sale a los 2,7 segundos y se confirma a los 12,3](../img/6-certificate-late-panel-es.png)

El aviso iba del servidor a Wazuh, de ahí al motor, y volvía al servidor. Acelerar ese viaje no bastaba: siempre sería una carrera.

### Cuarto intento: el atacante no entra

Ahora el propio servidor revisa cada certificado que emite. Esta vez suspendió el falso **0,36 segundos** después de emitirlo, antes incluso de que existiera la alerta. Cuando el atacante lo usó, a los 4,5 segundos, el controlador respondió `KDC_ERROR_CLIENT_NOT_TRUSTED`.

![Kali: el certificado se emite, pero el controlador lo rechaza](../img/7-certificate-stopped-attack.png)

![Wazuh: pedido, emitido, suspendido y rechazado](../img/7-certificate-stopped-alert.png)

![Backfire: el servidor actuó por su cuenta, antes que la alerta](../img/7-certificate-stopped-panel-es.png)

El tercer intento no dio resultado: la petición falló por un problema del laboratorio, ya corregido, así que no cuenta como éxito de la defensa.

Es un solo resultado bueno, contra un atacante que escribe a mano. Demuestra que el diseño funciona, no que sea infalible: un programa que pida y use el certificado en un solo paso podría adelantarse. Los límites están en el [informe de incidente](informe-incidente.md#límites-que-quedan).

---

<sub>Las capturas de Kali y de Wazuh son las originales de aquel día. Los hashes están tapados, y las contraseñas que se ven son las del laboratorio y figuran en su configuración pública. Las capturas de Backfire muestran los registros originales de cada sesión en la versión actual del panel, que se rediseñó después.</sub>
