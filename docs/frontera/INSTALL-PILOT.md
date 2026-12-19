# Frontera on a locked computer: install the pilot and go back

This is for one test computer that already has the private Frontera pilot. It is not for customers. Use the installers that you were
given directly. They are signed by **8 West Ventures, LLC**.

| Installer | Version | When |
|---|---|---|
| `Milepost-Agent-1.33.8.msi` | Agent 1.33.8, Westy 0.1.33 | First. It brings the new part for a locked computer. |
| `FronteraHelper-0.1.21.msi` | Frontera helper 0.1.21 | Right after it. |
| `Milepost-Agent-1.33.9-go-back.msi` | Agent 1.33.9, Westy 0.1.34 | Only to go back. Keep it on the computer. |

The helper is the same program as before with a new signature. The Agent, Westy and the helper only work together when the same
certificate signed them, and the signing certificate can change. So always use installers from one set.

## Before you start

1. Check that you can reach the computer with RustDesk. That stays your other way in. Frontera stops while you install.
2. In Westy, choose **Pause new Frontera sessions**. Wait until no Frontera session is open.
3. In Milepost, check that the computer's Agent updates are on **hold**. Otherwise a later normal release replaces the pilot.
4. Copy all three installers to the computer, for example to `C:\Frontera`.
5. Open PowerShell with **Run as administrator** and look at what is installed now:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
  Where-Object DisplayName -in 'Milepost Agent', '8 West Frontera Helper' | Select-Object DisplayName, DisplayVersion
```

You should see Milepost Agent **1.33.7.0** and 8 West Frontera Helper **0.1.20**. If you see anything else, stop and ask.

6. Check the signatures. Every line must say `Valid` and name 8 West Ventures, LLC:

```powershell
Get-AuthenticodeSignature C:\Frontera\Milepost-Agent-1.33.8.msi, C:\Frontera\FronteraHelper-0.1.21.msi, C:\Frontera\Milepost-Agent-1.33.9-go-back.msi | Format-Table Status, @{ n = 'Signer'; e = { $_.SignerCertificate.Subject } }, Path
```

## Install

Run these lines one by one. After each installer, the number must be **0**. A **3010** means it worked and Windows wants a restart:
save your work, restart, and go on. With any other number, stop and go to [If something goes wrong](#if-something-goes-wrong).

```powershell
(Start-Process msiexec -Wait -PassThru -ArgumentList '/i C:\Frontera\Milepost-Agent-1.33.8.msi /passive /norestart /l*v C:\Frontera\agent.log').ExitCode
Stop-Service EightWestAgent
(Start-Process msiexec -Wait -PassThru -ArgumentList '/i C:\Frontera\FronteraHelper-0.1.21.msi /passive /norestart /l*v C:\Frontera\helper.log').ExitCode
Start-Service EightWestAgent
```

The computer keeps its place in Milepost. You do not enroll it again, and you do not need a key.

## What you should see

- The version check from above now says Milepost Agent **1.33.8.0** and 8 West Frontera Helper **0.1.21**.
- `Get-Service EightWestAgent, EightWestFronteraPeer` shows the Agent **Running** and **Milepost Frontera Media** **Stopped**. Stopped is
  right. The Agent starts it only for a connection, and it stops again afterwards.
- Milepost shows the computer online with version 1.33.8 after about a minute.
- RustDesk works as before.
- Start **Milepost - Westy** from the Start menu if its icon is missing. In its tray menu, choose **Allow Frontera sessions again**.

A locked computer offers **Connect with Frontera** only after this pilot has also been switched on in Milepost for exactly this
computer and this installer. Until then Frontera behaves as it did before.

## Go back

You can go back at any time. Windows does not install an older version over a newer one. That is why the way back is called
**1.33.9**: inside it is the Agent that you had as 1.33.7. It removes the two new programs and the media service.

1. Ask for the pilot to be switched off in Milepost, or choose **Pause new Frontera sessions** in Westy. Wait until no Frontera session is open before going back.
2. Run this in PowerShell as administrator. The number must be **0**, or **3010** for a restart.

```powershell
(Start-Process msiexec -Wait -PassThru -ArgumentList '/i C:\Frontera\Milepost-Agent-1.33.9-go-back.msi /passive /norestart /l*v C:\Frontera\back.log').ExitCode
```

3. Check that it worked:

```powershell
Get-Service EightWestAgent                                         # Running
Get-Service EightWestFronteraPeer -ErrorAction SilentlyContinue    # shows nothing
Test-Path 'C:\Program Files\8 West IT\Agent\Frontera\Frontera.Peer.exe'    # False
```

The version check now says Milepost Agent **1.33.9.0**. The helper stays at 0.1.21, because it fits both. The computer stays enrolled.
You cannot put 1.33.8 back over 1.33.9. Another try gets a new number.

## If something goes wrong

- **An installer ends with another number.** Do not assume Windows restored the previous installation. Check the versions and services, keep the `.log` file from
  `C:\Frontera`, and send it. It contains this computer's enrollment key, so do not post it anywhere.
- **Milepost shows the computer offline.** Run `Start-Service EightWestAgent`. If that does not help, go back as described above.
- **The Agent installed, the helper did not.** The Agent works, Frontera does not. After checking the error, stop the Agent, run the helper installer again, and start the Agent. Or go back.
- Do not uninstall the Agent to fix something. Going back is safer and keeps the enrollment.
