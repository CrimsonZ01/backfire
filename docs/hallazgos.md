# Fallos que encontré al construirlo

Cada uno apareció al probar contra el sistema real, no leyendo el código.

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

## Límite conocido

El tope de acciones automáticas también se puede agotar a propósito: quien provoque muchas alertas hace que las siguientes esperen a una persona. Es una decisión consciente, porque prefiero una respuesta más lenta a un bloqueo masivo.
