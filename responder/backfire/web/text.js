// Every word of the panel. After the equals sign it is plain JSON, so the tests can check that no language falls behind.
const TEXT = {
 "en": {
  "locale": "en-GB",
  "other": "Español",
  "techniques": {
   "password_spray": [
    "Password spraying",
    "{ip} failed to log on with many different accounts in a very short time."
   ],
   "asrep_roast": [
    "AS-REP roasting",
    "{ip} asked for the hash of {named}, which does not require pre-authentication."
   ],
   "kerberoast": [
    "Kerberoasting",
    "{actor} asked for a weakly encrypted ticket of a service account."
   ],
   "cert_request": [
    "Impersonating certificate requested",
    "{actor} asked for a certificate in the name of {named}."
   ],
   "cert_issued": [
    "Impersonating certificate issued",
    "{actor} got a certificate in the name of {named}."
   ],
   "cert_suspended": [
    "Impersonating certificate found",
    "The server found out that {actor} held a certificate in the name of {named}."
   ],
   "cert_logon": [
    "Certificate logon",
    "{actor} logged on with a certificate from {ip}."
   ],
   "dcsync": [
    "DCSync",
    "{actor} asked for a copy of the domain's passwords."
   ]
  },
  "unknown_alert": "The engine received an alert this panel does not know.",
  "someone": "someone",
  "somewhere": "an unknown machine",
  "somebody": "another account",
  "certificate": "request {id}, in the name of {named}",
  "kinds": {
   "block_ip": "Block IP",
   "disable_user": "Disable account",
   "revoke_cert": "Revoke certificate"
  },
  "states": {
   "pending": "Needs approval",
   "running": "Running",
   "sent": "Sent, not confirmed",
   "active": "Applied",
   "reverting": "Reverting",
   "reverted": "Reverted",
   "failed": "Failed",
   "denied": "Refused",
   "rejected": "Rejected"
  },
  "reasons": {
   "attributable and within budget": "It is clear who did it and the limit of automatic actions was not reached, so the engine acted on its own.",
   "high impact: needs an analyst": "It could lock out someone who did nothing wrong, so a person decides.",
   "automatic budget spent: possible abuse": "The limit of automatic actions was reached. That many in a row may be an attempt to abuse the SOC itself.",
   "protected account": "This account is protected. The engine never disables it, whatever the alert says.",
   "protected address": "This address is protected. The engine never blocks it, whatever the alert says.",
   "machine account": "It is the account of a machine, not of a person.",
   "address outside the known networks": "The address is not in any known network, so a person decides.",
   "the server did it by itself": "The server did it on its own, without waiting for the engine.",
   "address seen in the alert": "The profile without safeguards acts against any address that appears in the alert.",
   "account seen in the alert": "The profile without safeguards acts against any account that appears in the alert."
  },
  "periods": {
   "all": "All",
   "hour": "Last hour",
   "day": "Last 24 hours",
   "week": "Last 7 days"
  },
  "verbs": {
   "approve": "Approve",
   "reject": "Reject",
   "revert": "Revert"
  },
  "stages": {
   "detected": "Alert",
   "ordered": "Order",
   "effective": "Confirmation"
  },
  "fields": {
   "account": [
    "account",
    "Who acted or who was named"
   ],
   "ip": [
    "ip",
    "Source machine"
   ],
   "technique": [
    "technique",
    "By name or ATT&CK ID"
   ],
   "rule": [
    "rule",
    "Wazuh rule"
   ],
   "status": [
    "status",
    "Where it stands"
   ]
  },
  "csv": {
   "separator": ",",
   "decimal": ".",
   "headers": [
    "#",
    "date",
    "action",
    "target",
    "status",
    "technique",
    "ATT&CK",
    "rule",
    "source",
    "acted",
    "named",
    "reason",
    "alert (s)",
    "order (s)",
    "confirmation (s)"
   ]
  },
  "units": {
   "moment": "less than a minute",
   "minutes": "{n} min",
   "hours": "{n} h",
   "days": "{n} days"
  },
  "tagline": "Automatic response to attacks on Active Directory.",
  "token": "Operator token",
  "enter": "Sign in",
  "token_help": "It is the value of BACKFIRE_OPERATOR_TOKEN in lab\\docker\\.env. You can paste the whole line.",
  "token_empty": "Type the token.",
  "token_bad": "That token is not right.",
  "engine_down": "The engine does not answer. Is the lab running?",
  "search": "Search account, IP, technique, rule…",
  "search_label": "Search the actions",
  "search_try": "Type what you are looking for, or name the field:",
  "live": "Live",
  "offline": "No connection to the engine",
  "exit": "Sign out",
  "to_light": "Switch to light theme",
  "to_dark": "Switch to dark theme",
  "safe": "Hardened profile",
  "safe_why": "It only acts against whoever authenticated, respects protected accounts and limits automatic actions.",
  "risky": "Profile without safeguards",
  "risky_why": "It acts against anything that appears in the alert. It is there to compare, not to defend.",
  "filters": "Filters",
  "filters_close": "Close filters",
  "period": "Period",
  "state": "Status",
  "technique": "Technique",
  "kind": "Action",
  "queue_one": "One action needs your approval",
  "queue_many": "{n} actions need your approval",
  "queue_label": "Actions waiting for approval",
  "race": "Response time",
  "race_help": "Seconds from the attack to each step. Every mark is an action.",
  "race_none": "None of these actions has measured times.",
  "race_empty": "This is where you will see how long each response takes.",
  "median": "median",
  "race_label": "Seconds between the attack and each step of the response, for {n} actions. The table holds the same data. Use the arrow keys to walk through them.",
  "actions": "Actions",
  "export": "Export CSV",
  "exported": "{n} actions exported.",
  "time": "Time",
  "response": "Response",
  "decide": "Decide",
  "response_help": "Seconds from the attack until the server confirms. The marks are the same as in the chart.",
  "number": "#{id}",
  "rule": "rule {id}",
  "unknown": "unknown",
  "undoes": "Undoes itself in {time}",
  "never": "Does not expire",
  "since": "Waiting for {time}",
  "expired": "On expiry",
  "by_person": "By a person",
  "refused": "The engine refused",
  "human": "A person decides",
  "unmeasured": "Not measured",
  "no_action": "No action taken",
  "count": "{n} of {all}",
  "recent": "the latest {n}",
  "only": "only {all}",
  "clear_all": "Clear all",
  "clear": "Clear filters",
  "drop": "Remove filter {name}",
  "nothing": "Nothing matches this search",
  "nothing_help": "Try fewer words or remove a filter.",
  "calm": "Nothing has happened yet",
  "calm_help": "When Wazuh detects an attack, you will see here what the engine decided and why.",
  "detail": "Action details",
  "detail_close": "Close details",
  "why": "Why",
  "timeline": "Timeline",
  "who": "Who is who",
  "acted": "Acted",
  "named": "Named",
  "from": "From",
  "unsaid": "The alert does not say",
  "named_safe": "Left alone: the attacker chose that name.",
  "named_risky": "This profile punishes it, even though the attacker chose that name.",
  "detection": "Detection",
  "wazuh_rule": "Wazuh rule",
  "host": "Machine",
  "agent": "Agent {id}",
  "alert": "Alert",
  "related": "Search everything related",
  "step_event": "It happens in Windows",
  "step_alert": "Wazuh raises the alert",
  "step_received": "The engine receives it",
  "step_itself": "The server acts on its own",
  "step_order": "The order is sent",
  "step_confirmed": "The server confirms",
  "step_expired": "It expires and is undone",
  "step_reverted": "A person reverts it",
  "cancel": "Cancel",
  "ask_disable": "Disable {target}?",
  "ask_disable_text": "It will not be able to log on.",
  "ask_disable_ttl": "It undoes itself in {time}, or sooner if you revert it.",
  "ask_revoke": "Revert the revocation?",
  "ask_revoke_text": "The certificate will again let its owner log on as {named}. Only do it if you have checked that it is legitimate.",
  "sending": "Sending…",
  "no_answer": "The engine did not answer. Check the status of the action before trying again.",
  "conflict": "It could not be done. Check its status: it may have been decided already, or the server may not have answered.",
  "done_approve": "Approved. Order sent: {what}.",
  "done_reject": "Rejected. Nothing will be done to {subject}.",
  "done_block_ip": "Reverted. {target} is no longer blocked.",
  "done_disable_user": "Reverted. {target} is active again.",
  "done_revoke_cert": "Reverted. Certificate {target} is valid again."
 },
 "es": {
  "locale": "es-ES",
  "other": "English",
  "techniques": {
   "password_spray": [
    "Password spraying",
    "{ip} falló al entrar con muchas cuentas distintas en muy poco tiempo."
   ],
   "asrep_roast": [
    "AS-REP roasting",
    "{ip} pidió el hash de {named}, que no exige preautenticación."
   ],
   "kerberoast": [
    "Kerberoasting",
    "{actor} pidió un ticket con cifrado débil de una cuenta de servicio."
   ],
   "cert_request": [
    "Petición de certificado ajeno",
    "{actor} pidió un certificado a nombre de {named}."
   ],
   "cert_issued": [
    "Certificado ajeno emitido",
    "{actor} consiguió un certificado a nombre de {named}."
   ],
   "cert_suspended": [
    "Certificado ajeno descubierto",
    "El servidor descubrió que {actor} tenía un certificado a nombre de {named}."
   ],
   "cert_logon": [
    "Inicio de sesión con certificado",
    "{actor} entró con un certificado desde {ip}."
   ],
   "dcsync": [
    "DCSync",
    "{actor} pidió una copia de las contraseñas del dominio."
   ]
  },
  "unknown_alert": "El motor recibió una alerta que este panel no conoce.",
  "someone": "alguien",
  "somewhere": "un equipo desconocido",
  "somebody": "otra cuenta",
  "certificate": "petición {id}, a nombre de {named}",
  "kinds": {
   "block_ip": "Bloquear IP",
   "disable_user": "Desactivar cuenta",
   "revoke_cert": "Revocar certificado"
  },
  "states": {
   "pending": "Espera aprobación",
   "running": "Ejecutando",
   "sent": "Enviada, sin confirmar",
   "active": "Aplicada",
   "reverting": "Revirtiendo",
   "reverted": "Revertida",
   "failed": "Fallida",
   "denied": "Denegada",
   "rejected": "Rechazada"
  },
  "reasons": {
   "attributable and within budget": "Se sabe quién fue y no se ha superado el límite de acciones automáticas, así que el motor actuó solo.",
   "high impact: needs an analyst": "Puede dejar sin acceso a alguien que no ha hecho nada, así que decide una persona.",
   "automatic budget spent: possible abuse": "Se agotó el límite de acciones automáticas. Tantas seguidas pueden ser un intento de abusar del propio SOC.",
   "protected account": "Es una cuenta protegida. El motor nunca la desactiva, diga lo que diga la alerta.",
   "protected address": "Es una dirección protegida. El motor nunca la bloquea, diga lo que diga la alerta.",
   "machine account": "Es la cuenta de un equipo, no de una persona.",
   "address outside the known networks": "La dirección no pertenece a ninguna red conocida, así que decide una persona.",
   "the server did it by itself": "El servidor lo hizo por su cuenta, sin esperar la orden del motor.",
   "address seen in the alert": "El perfil sin protecciones actúa contra cualquier dirección que aparezca en la alerta.",
   "account seen in the alert": "El perfil sin protecciones actúa contra cualquier cuenta que aparezca en la alerta."
  },
  "periods": {
   "all": "Todo",
   "hour": "Última hora",
   "day": "Últimas 24 horas",
   "week": "Últimos 7 días"
  },
  "verbs": {
   "approve": "Aprobar",
   "reject": "Rechazar",
   "revert": "Revertir"
  },
  "stages": {
   "detected": "Alerta",
   "ordered": "Orden",
   "effective": "Confirmación"
  },
  "fields": {
   "account": [
    "cuenta",
    "Quién actuó o a quién se nombró"
   ],
   "ip": [
    "ip",
    "Equipo de origen"
   ],
   "technique": [
    "tecnica",
    "Por nombre o por código ATT&CK"
   ],
   "rule": [
    "regla",
    "Regla de Wazuh"
   ],
   "status": [
    "estado",
    "En qué punto está"
   ]
  },
  "csv": {
   "separator": ";",
   "decimal": ",",
   "headers": [
    "n.º",
    "fecha",
    "acción",
    "objetivo",
    "estado",
    "técnica",
    "ATT&CK",
    "regla",
    "origen",
    "actuó",
    "nombrada",
    "motivo",
    "alerta (s)",
    "orden (s)",
    "confirmación (s)"
   ]
  },
  "units": {
   "moment": "menos de un minuto",
   "minutes": "{n} min",
   "hours": "{n} h",
   "days": "{n} días"
  },
  "tagline": "Respuesta automática a ataques contra Active Directory.",
  "token": "Token de operador",
  "enter": "Entrar",
  "token_help": "Es el valor BACKFIRE_OPERATOR_TOKEN de lab\\docker\\.env. Puedes pegar la línea entera.",
  "token_empty": "Escribe el token.",
  "token_bad": "Ese token no es correcto.",
  "engine_down": "El motor no responde. ¿Está encendido el laboratorio?",
  "search": "Buscar cuenta, IP, técnica, regla…",
  "search_label": "Buscar en las acciones",
  "search_try": "Escribe lo que buscas o concreta el campo:",
  "live": "En directo",
  "offline": "Sin conexión con el motor",
  "exit": "Salir",
  "to_light": "Cambiar a tema claro",
  "to_dark": "Cambiar a tema oscuro",
  "safe": "Perfil protegido",
  "safe_why": "Solo actúa contra quien se autenticó, respeta las cuentas protegidas y limita las acciones automáticas.",
  "risky": "Perfil sin protecciones",
  "risky_why": "Actúa contra cualquier dato que aparezca en la alerta. Sirve para comparar, no para defender.",
  "filters": "Filtros",
  "filters_close": "Cerrar filtros",
  "period": "Periodo",
  "state": "Estado",
  "technique": "Técnica",
  "kind": "Acción",
  "queue_one": "Una acción espera tu aprobación",
  "queue_many": "{n} acciones esperan tu aprobación",
  "queue_label": "Acciones que esperan aprobación",
  "race": "Tiempo de respuesta",
  "race_help": "Segundos desde el ataque hasta cada paso. Cada marca es una acción.",
  "race_none": "Ninguna de estas acciones tiene tiempos medidos.",
  "race_empty": "Aquí verás cuánto tarda cada respuesta en llegar.",
  "median": "mediana",
  "race_label": "Segundos entre el ataque y cada paso de la respuesta, en {n} acciones. Los mismos datos están en la tabla. Flechas para recorrerlas.",
  "actions": "Acciones",
  "export": "Exportar CSV",
  "exported": "Exportadas {n} acciones.",
  "time": "Hora",
  "response": "Respuesta",
  "decide": "Decidir",
  "response_help": "Segundos desde el ataque hasta que el servidor confirma. Las marcas son las mismas que en el gráfico.",
  "number": "n.º {id}",
  "rule": "regla {id}",
  "unknown": "desconocida",
  "undoes": "Se deshace sola en {time}",
  "never": "No caduca",
  "since": "Desde hace {time}",
  "expired": "Al caducar",
  "by_person": "Por una persona",
  "refused": "El motor se negó",
  "human": "Decide una persona",
  "unmeasured": "Sin medir",
  "no_action": "No se actúa",
  "count": "{n} de {all}",
  "recent": "las {n} más recientes",
  "only": "solo {all}",
  "clear_all": "Quitar todos",
  "clear": "Quitar filtros",
  "drop": "Quitar filtro {name}",
  "nothing": "Nada coincide con esta búsqueda",
  "nothing_help": "Prueba con menos palabras o quita algún filtro.",
  "calm": "Todavía no ha pasado nada",
  "calm_help": "Cuando Wazuh detecte un ataque, aquí aparecerá qué ha decidido el motor y por qué.",
  "detail": "Detalle de la acción",
  "detail_close": "Cerrar detalle",
  "why": "Por qué",
  "timeline": "Cronología",
  "who": "Quién es quién",
  "acted": "Actuó",
  "named": "Nombrada",
  "from": "Desde",
  "unsaid": "La alerta no lo dice",
  "named_safe": "No se toca: ese nombre lo elige el atacante.",
  "named_risky": "Este perfil la castiga, aunque ese nombre lo elija el atacante.",
  "detection": "Detección",
  "wazuh_rule": "Regla de Wazuh",
  "host": "Equipo",
  "agent": "Agente {id}",
  "alert": "Alerta",
  "related": "Buscar todo lo relacionado",
  "step_event": "Ocurre en Windows",
  "step_alert": "Wazuh avisa",
  "step_received": "El motor lo recibe",
  "step_itself": "El servidor actúa por su cuenta",
  "step_order": "Se envía la orden",
  "step_confirmed": "El servidor confirma",
  "step_expired": "Caduca y se deshace",
  "step_reverted": "Una persona la revierte",
  "cancel": "Cancelar",
  "ask_disable": "¿Desactivar {target}?",
  "ask_disable_text": "No podrá iniciar sesión.",
  "ask_disable_ttl": "Se deshace sola en {time}, o antes si la reviertes.",
  "ask_revoke": "¿Revertir la revocación?",
  "ask_revoke_text": "El certificado volverá a servir para entrar como {named}. Hazlo solo si has comprobado que es legítimo.",
  "sending": "Enviando…",
  "no_answer": "No hay respuesta del motor. Mira el estado de la acción antes de repetirlo.",
  "conflict": "No se ha podido hacer. Mira su estado: puede que ya estuviera decidida o que el servidor no respondiera.",
  "done_approve": "Aprobada. Orden enviada: {what}.",
  "done_reject": "Rechazada. No se hará nada con {subject}.",
  "done_block_ip": "Revertida. {target} ya no está bloqueada.",
  "done_disable_user": "Revertida. {target} vuelve a estar activa.",
  "done_revoke_cert": "Revertida. El certificado {target} vuelve a ser válido."
 }
};
