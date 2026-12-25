# Fallos que encontré al construirlo

[English](../en/lessons-learned.md) | [Volver a la portada](../../README.es.md)

Cada uno apareció al poner el sistema en marcha, no leyendo el código.

## 1. Las reglas de password spraying se podían silenciar

**Qué pasaba.** Las reglas llevaban `ignore="60"` para no repetir alertas. En Wazuh ese silencio es de la regla entera, no de cada IP: tras detectar a un atacante, cualquier otro pasaba desapercibido durante un minuto. Bastaba con provocar una alerta desde una dirección para trabajar tranquilo desde otra.

**Arreglo.** Quitar el silencio. Los duplicados ya los descarta el motor, por equipo, acción y objetivo.

## 2. Una ráfaga muy rápida a veces no se correlacionaba

**Qué pasaba.** Wazuh evalúa reglas en varios hilos. Si los fallos de contraseña llegaban en el mismo milisegundo, la cuenta de «8 en 120 s» a veces no llegaba a 8. Con el fallo anterior ya corregido, se escapó 1 ráfaga de 10.

**Arreglo.** `analysisd.rule_matching_threads=1`. Después, 30 ráfagas seguidas sin perder ninguna. En un entorno con mucho volumen habría que medir antes el coste.

## 3. Mi simulador daba por buenas las reglas y no bastaba

**Qué pasaba.** Las pruebas unitarias evalúan las reglas con una imitación del motor de Wazuh. Pasaban todas, y aun así los dos fallos anteriores seguían ahí.

**Arreglo.** `lab/test-rules.ps1` inyecta los mismos eventos en el Wazuh real, incluidas las ráfagas.

## 4. El panel decía «aplicada» cuando el servidor se había negado

**Qué pasaba.** El motor daba por hecha una acción en cuanto Wazuh aceptaba el envío. Tras un reinicio, el servidor recibió la orden de desactivar una cuenta antes de que arrancara su servicio de directorio, y la rechazó. La cuenta seguía activa y el panel la mostraba como contenida. Es el peor fallo de la lista: una defensa que miente es peor que una que falla.

**Arreglo.** El servidor informa del resultado de cada orden. Si la rechaza, la acción pasa a fallida; mientras no conteste, aparece como «enviada, sin confirmar». Solo vale lo que diga la máquina que recibió la orden. Si lo rechazado es una marcha atrás, se reintenta.

## 5. La primera confirmación de una instalación nueva se perdía

**Qué pasaba.** El agente de Wazuh no lee la primera línea de un archivo que no existía cuando arrancó. En mi máquina de pruebas funcionaba, porque el archivo ya estaba creado de antes. Solo apareció al reconstruir el laboratorio desde cero.

**Arreglo.** Crear el archivo vacío antes de arrancar el agente.

## 6. Bloquear una IP tardaba 50 segundos después de un arranque

**Qué pasaba.** El primer uso de los comandos de cortafuegos de PowerShell tras arrancar el servidor tardó 50 segundos. El módulo de Active Directory, casi 6, y fallaba si su servicio web aún no estaba listo.

**Arreglo.** `netsh` para el cortafuegos y LDAP directo para las cuentas: consultar una cuenta pasó de 5,7 s a 0,3 s. Al construir el filtro LDAP hay que escapar el nombre, que lo elige el atacante; hay una prueba de inyección para eso.

## 7. Un solo mensaje podía apagar el motor

**Qué pasaba.** Un JSON con miles de corchetes anidados desbordaba la pila en la imagen Alpine y mataba el proceso. En Windows la misma prueba pasaba, porque allí Python lanza un error normal. Para enviarlo hacía falta la clave de firma, pero un motor que se apaga con un mensaje no vale.

**Arreglo.** Rechazar los mensajes con demasiados corchetes antes de interpretarlos. Las pruebas de GitHub se ejecutan dentro de la misma imagen que se despliega.

## 8. El certificado falso se pedía sin que nadie avisara

**Qué pasaba.** Apareció al lanzar los ataques de verdad. La alerta saltó cuando el certificado se usó para entrar como administrador, pero el servidor había registrado la petición dos minutos antes, con quién la hacía y a nombre de quién. Ninguna regla lo miraba.

**Arreglo.** Dos reglas, 100231 para la petición y 100232 para la emisión, y una acción nueva: el motor revoca el certificado sin esperar a nadie. En Wazuh una regla compara un campo con un patrón, no dos campos entre sí, así que el patrón lee los dos a la vez del evento ya convertido a JSON.

Antes de revocar, el servidor abre el certificado y comprueba que sirve para entrar como otra cuenta. Así nadie puede usar el SOC para anular certificados legítimos. No fue suficiente, como cuenta el punto siguiente.

## 9. La revocación llegaba tarde

**Qué pasaba.** Al repetir el ataque con la revocación automática, el atacante volvió a entrar. Usó el certificado a los 8,1 segundos, escribiendo a mano, y la revocación llegó a los 11,5. El aviso iba del servidor a Wazuh, de ahí al motor, y volvía al servidor para arrancar un script que en frío tarda casi nueve segundos.

**Arreglo.** El propio servidor revisa cada certificado en cuanto se emite. Pregunta a la autoridad de certificados diez veces por segundo y suspende los que sirven para entrar como otra cuenta. En 18 pruebas tardó entre 0,13 y 0,48 segundos, también recién arrancado. El motor queda como segunda barrera, registro y botón de deshacer. Y como mira el certificado, no el aviso de Windows, también caza los que esconden el nombre ajeno.

**Resultado.** En el siguiente ataque real, el certificado quedó suspendido a los 0,36 segundos. El atacante lo usó a los 4,5 y el controlador lo rechazó.

**Lo que no resuelve.** Un programa que pida y use el certificado en un solo paso puede adelantarse. Lo que lo evita del todo es corregir la plantilla.

**Lo que aprendí.** No toda respuesta puede esperar a un SOC central. Cuanto menos margen deja un ataque, más cerca tiene que estar la defensa.

## 10. Un laboratorio sin internet que esperaba a internet

**Qué pasaba.** En dos de los cuatro ataques reales con certificados, la petición daba error de tiempo de espera en el equipo atacante, aunque el servidor sí emitía el certificado.

**Cómo lo encontré.** Sospeché del DNS, pero al probarlo con prisas no se reproducía. Tuve que repetirlo como ocurría de verdad, tras más de un minuto sin actividad, y registrar qué nombres buscaba el servidor. Antes de emitir, la autoridad de certificados intentaba llegar a un sitio de actualizaciones de Microsoft, y sin internet la búsqueda tardaba 9,4 segundos en fallar.

**Arreglo.** Desactivar la búsqueda de nombres externos en el DNS del laboratorio. Emitir un certificado pasó a costar menos de una décima.

## 11. Una acción a la espera protegía al atacante

**Qué pasaba.** El motor no abre dos veces la misma acción contra la misma cuenta. Kerberoasting deja «desactivar la cuenta» esperando a una persona. Si después esa cuenta hacía DCSync, que se responde sin preguntar, el motor veía la acción ya abierta y no hacía nada. Al atacante le bastaba con hacer antes algo menos grave.

**Cómo lo encontré.** Probando el panel nuevo. Inyecté un DCSync de una cuenta que ya tenía una acción pendiente y en la pantalla no apareció nada.

**Arreglo.** Si la alerta nueva no necesita a nadie, la acción que esperaba se ejecuta en ese momento y cuenta para el límite de acciones automáticas. La prueba del circuito completo pasa ahora por ese caso.

## Límite conocido

El tope de acciones automáticas también se puede agotar a propósito: quien provoque muchas alertas hace que las siguientes esperen a una persona. Es una decisión consciente, porque prefiero una respuesta más lenta a un bloqueo masivo.
