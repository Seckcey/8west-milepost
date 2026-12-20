# Frontera on a locked computer: install the pilot and go back

Use this procedure only for an approved private pilot on one test computer. Wait for the verified signed set before installing.

| Installer | Version | When |
|---|---|---|
| `Milepost-Agent-1.40.0.msi` | Agent 1.40.0, Westy 0.1.43 | First. It updates the Windows screen part. |
| `FronteraHelper-0.1.26.msi` | Frontera helper 0.1.26 | Right after it. |
| `Milepost-Agent-1.40.1-go-back.msi` | Agent 1.40.1, Westy 0.1.44 | Only to go back. Keep it on the computer. |

The Agent, Westy and the helper only work together when the same
certificate signed them, and the signing certificate can change. So always use installers from one set.

## Before you start

The viewer and PC can be updated in either order from 1.35.0. Both use `frontera_console_v2`. No relay or portal code change is needed. Install the Windows parts as one matching set.

1. Check that you can reach the computer with RustDesk. That stays your other way in. Frontera stops while you install.
2. In Westy, choose **Pause new Frontera sessions**. Wait until no Frontera session is open.
3. In Milepost, check that the computer's Agent updates are on **hold**. Otherwise a later normal release replaces the pilot.
4. Copy all three installers to the computer, for example to `C:\Frontera`.
5. Open PowerShell with **Run as administrator** and look at what is installed now:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
  Where-Object DisplayName -in 'Milepost Agent', '8 West Frontera Helper' | Select-Object DisplayName, DisplayVersion
```

You should see Milepost Agent **1.35.0.0** and 8 West Frontera Helper **0.1.24**. If you see anything else, stop and ask.

6. Check the signatures. Every line must say `Valid` and name 8 West Ventures, LLC:

```powershell
Get-AuthenticodeSignature C:\Frontera\Milepost-Agent-1.40.0.msi, C:\Frontera\FronteraHelper-0.1.26.msi, C:\Frontera\Milepost-Agent-1.40.1-go-back.msi | Format-Table Status, @{ n = 'Signer'; e = { $_.SignerCertificate.Subject } }, Path
```

## Install

Run these lines one by one. After each installer, the number must be **0**. A **3010** means it worked and Windows wants a restart:
save your work, restart, and go on. With any other number, stop and go to [If something goes wrong](#if-something-goes-wrong).

```powershell
(Start-Process msiexec -Wait -PassThru -ArgumentList '/i C:\Frontera\Milepost-Agent-1.40.0.msi /passive /norestart /l*v C:\Frontera\agent.log').ExitCode
Stop-Service EightWestAgent
(Start-Process msiexec -Wait -PassThru -ArgumentList '/i C:\Frontera\FronteraHelper-0.1.26.msi /passive /norestart /l*v C:\Frontera\helper.log').ExitCode
Start-Service EightWestAgent
```

The computer keeps its place in Milepost. You do not enroll it again, and you do not need a key.

## What you should see

- The version check from above now says Milepost Agent **1.40.0.0** and 8 West Frontera Helper **0.1.26**.
- `Get-Service EightWestAgent, EightWestFronteraPeer` shows the Agent **Running** and **Milepost Frontera Media** **Stopped**. Stopped is
  right. The Agent starts it only for a connection, and it stops again afterwards.
- Milepost shows the computer online with version 1.40.0 after about a minute.
- RustDesk works as before.
- During a session, drag the tab on the right edge up or down, or fold it to a slim handle. Open the handle to reach **Stop**. A blue glow around the open desktop shows that somebody is connected.
- On the ordinary desktop with control, point well away from the right edge and press **Alt+Up** or **Alt+Down** to move the Stop tab one step. This also works when nobody is at the PC. The viewer never moves the shared pointer automatically. You can also click the **Stop tab** arrows or use Tab and Enter. Only the person at the PC can fold it. Hold Enter and verify that only one step is requested. Confirm that local input, including a finger or pen resting on the tab, wins. Check the old Stop position during a move over a harmless button. Confirm the viewer reports a declined step and resumes control after fresh pictures.
- Hover over or focus the connection label for the round trip from the viewer to the Frontera service and recent gaps while the tab was visible. This excludes the connection to the computer. A slow reply can have several causes. After 1.5 seconds without a fresh desktop, keyboard and mouse pause. A blocked action is reported in the status bar and never replayed. At five seconds the stale desktop is covered. Check the screen after it recovers before typing again. On sign-in, click again when asked.
- Start **Milepost - Westy** from the Start menu if its icon is missing. In its tray menu, choose **Allow Frontera sessions again**.

A locked computer offers **Connect with Frontera** only after this pilot has also been switched on in Milepost for exactly this
computer and this installer. Until then Frontera behaves as it did before.

## Go back

You can go back at any time. Windows does not install an older version over a newer one. That is why the way back is called
**1.40.1**, with Westy **0.1.44**. It is built from the Agent without the Windows screen part and removes its two programs and media service. Helper 0.1.26 stays; it fits both versions.

1. Ask for the pilot to be switched off in Milepost, or choose **Pause new Frontera sessions** in Westy. Wait until no Frontera session is open before going back.
2. Run this in PowerShell as administrator. The number must be **0**, or **3010** for a restart.

```powershell
(Start-Process msiexec -Wait -PassThru -ArgumentList '/i C:\Frontera\Milepost-Agent-1.40.1-go-back.msi /passive /norestart /l*v C:\Frontera\back.log').ExitCode
```

3. Check that it worked:

```powershell
Get-Service EightWestAgent                                         # Running
Get-Service EightWestFronteraPeer                                  # Shows nothing
Test-Path 'C:\Program Files\8 West IT\Agent\Frontera\Frontera.Peer.exe' # False
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
  Where-Object DisplayName -in 'Milepost Agent', '8 West Frontera Helper' | Select-Object DisplayName, DisplayVersion
```

The version check now says Milepost Agent **1.40.1.0** and helper **0.1.26**. The computer stays enrolled.
You cannot put 1.40.0 back over 1.40.1. Another try gets a new number.

To read the reason for the last end, open PowerShell as administrator:

```powershell
Select-String -Path 'C:\ProgramData\8WestIT\Agent\agent.log' -SimpleMatch 'Frontera: ended, trigger=' | Select-Object -Last 1
```

The value after `trigger=` is the reason. The line does not contain typed text, names or window titles.

## If something goes wrong

- **An installer ends with another number.** Do not assume Windows restored the previous installation. Check the versions and services, keep the `.log` file from
  `C:\Frontera`, and keep it private. Share only a redacted diagnostic excerpt with authorized support.
- **Milepost shows the computer offline.** Run `Start-Service EightWestAgent`. If that does not help, go back as described above.
- **The Agent installed, the helper did not.** The Agent works, Frontera does not. After checking the error, stop the Agent, run the helper installer again, and start the Agent. Or go back.
- Do not uninstall the Agent to fix something. Going back is safer and keeps the enrollment.
