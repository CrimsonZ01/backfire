# Laboratorio

| Máquina | Dirección | Dónde |
|---|---|---|
| Wazuh y motor de respuesta | 10.10.10.1 (este PC) | Docker |
| DC01, dominio `corp.lab` | 10.10.10.10 | VMware |
| Kali | 10.10.10.128-254 (DHCP) | VMware |

La red VMnet2 no tiene salida a internet. Los paneles solo escuchan en `127.0.0.1`.

## Requisitos

- Windows con VMware Workstation y Docker Desktop, 16 GB de RAM y unos 60 GB libres
- Red VMnet2 de VMware en modo *host-only* con el rango `10.10.10.0/24`
- [ISO de evaluación de Windows Server 2022](https://www.microsoft.com/evalcenter/evaluate-windows-server-2022), [Kali para VMware](https://www.kali.org/get-kali/) y el agente de Wazuh 4.14.12
- Con 16 GB conviene limitar Docker a 5 GB en `%USERPROFILE%\.wslconfig`

## Montaje

Windows bloquea los scripts de PowerShell por defecto. Permítelos solo en la ventana que estés usando, cada vez que abras una:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
```

Después, desde esta carpeta:

```powershell
.\windows\Set-LabFirewall.ps1    # como administrador, una sola vez
.\soc.ps1 up
.\vm.ps1 build -ServerIso <iso> -KaliArchive <7z> -AgentMsi <msi>
.\test-rules.ps1                 # las reglas, contra el Wazuh real
.\vm.ps1 stop
.\vm.ps1 seal                    # punto de partida limpio
```

## Uso

```powershell
.\reset.ps1                      # todo como el primer día
.\reset.ps1 -Responder naive     # lo mismo, con el motor sin protecciones
.\vm.ps1 stop                    # apagar las máquinas
.\soc.ps1 down                   # apagar Wazuh y el motor
```

Las contraseñas se generan al instalar y quedan en `docker\.env` y `secrets.json`, que Git ignora.

## Si algo falla

- **DC01 no conecta con Wazuh.** Aplica `Set-LabFirewall.ps1`. Windows suele tener una regla que bloquea Docker en redes públicas, y un bloqueo gana siempre a un permiso.
- **«DC01 froze while booting».** Junto a Hyper-V, VMware deja a veces el servidor congelado al arrancar. Es aleatorio; el script lo detecta y lo reinicia solo. Si pasa durante la instalación, repite `build` tras borrar la carpeta `dc`.
- **Una acción se queda en espera.** Puede haberse agotado el límite de acciones automáticas (2 cuentas y 5 IPs cada 10 minutos). `.\soc.ps1 clean` lo pone a cero.
