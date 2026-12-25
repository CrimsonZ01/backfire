# Lab

[Español](README.es.md) | [Back to the front page](../README.md)

| Machine | Address | Where |
|---|---|---|
| Wazuh and the response engine | 10.10.10.1 (this PC) | Docker |
| DC01, domain `corp.lab` | 10.10.10.10 | VMware |
| Kali | 10.10.10.128-254 (DHCP) | VMware |

The VMnet2 network has no way out to the internet. The panels only listen on `127.0.0.1`.

## Requirements

- Windows with VMware Workstation and Docker Desktop, 16 GB of RAM and about 60 GB free
- VMware's VMnet2 network in *host-only* mode with the range `10.10.10.0/24`
- [Windows Server 2022 evaluation ISO](https://www.microsoft.com/evalcenter/evaluate-windows-server-2022), [Kali for VMware](https://www.kali.org/get-kali/) and the Wazuh 4.14.12 agent
- With 16 GB it is best to limit Docker to 5 GB in `%USERPROFILE%\.wslconfig`

## Build it

Windows blocks PowerShell scripts by default. Allow them only in the window you are using, every time you open one:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
```

Then, from this folder:

```powershell
.\windows\Set-LabFirewall.ps1    # as administrator, only once
.\soc.ps1 up
.\vm.ps1 build -ServerIso <iso> -KaliArchive <7z> -AgentMsi <msi>
.\test-rules.ps1                 # the rules, against the real Wazuh
.\vm.ps1 stop
.\vm.ps1 seal                    # clean starting point
```

Creating the server takes about 25 minutes and needs nobody. The first time, Wazuh takes a couple of minutes to start completely.

## Use it

```powershell
.\reset.ps1                      # everything as on the first day
.\reset.ps1 -Responder naive     # the same, with the engine without safeguards
.\soc.ps1 up                      # load changes in the rules or the engine
.\vm.ps1 stop                    # turn the machines off
.\soc.ps1 down                   # turn Wazuh and the engine off
```

Passwords are generated during installation and kept in `docker\.env` and `secrets.json`, which Git ignores.

## If something fails

- **DC01 does not connect to Wazuh.** Apply `Set-LabFirewall.ps1`. Windows often has a rule that blocks Docker on public networks, and a block always beats a permission.
- **"DC01 froze while booting".** Next to Hyper-V, VMware sometimes leaves the server frozen as it starts. It is random; the script detects it and restarts it. If it happens during installation, delete the `dc` folder and run `build` again.
- **"Kali started with a read-only disk".** One of Kali's components sometimes fails at start-up and leaves the disk read-only. It is random too, and the script restarts the machine.
- **A certificate appears suspended.** DC01 checks every certificate it issues with a scheduled task, "Backfire certificates", and suspends those that let someone log on as another account. Undo it with *Revert* in the panel.
- **An action stays waiting.** The limit of automatic actions may be spent (2 accounts, 5 addresses and 20 certificates every 10 minutes). `.\soc.ps1 clean` resets it.
