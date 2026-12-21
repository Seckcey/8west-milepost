# Frontera on a locked computer: install the pilot and go back

Use this procedure only for an approved private pilot on one test computer. Wait for the verified signed set before installing.

| Installer | Version | When |
|---|---|---|
| `Milepost-Agent-1.40.0.msi` | Agent 1.40.0, Westy 0.1.43 | First. It includes the matching console helper and media peer. |
| `FronteraHelper-0.1.26.msi` | Frontera helper 0.1.26 | Right after it. |
| `Milepost-Agent-1.40.1-go-back.msi` | Agent 1.40.1, Westy 0.1.44 | Only to go back. Keep all three signed installers available. |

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
(Get-Item -LiteralPath 'C:\Program Files\8 West IT\Agent\Westy\WestyDesktop.exe').VersionInfo.FileVersion
```

Verify Milepost Agent **1.35.0.0** and 8 West Frontera Helper **0.1.24**. The last command reads the installed Westy file version. Compare its first three numbers at each check. They should be **0.1.39** now. If you see anything else, stop and ask.

6. Check the signatures. Every line must say `Valid` and name 8 West Ventures, LLC:

```powershell
Get-AuthenticodeSignature C:\Frontera\Milepost-Agent-1.40.0.msi, C:\Frontera\FronteraHelper-0.1.26.msi, C:\Frontera\Milepost-Agent-1.40.1-go-back.msi | Format-Table Status, @{ n = 'Signer'; e = { $_.SignerCertificate.Subject } }, Path
```

## Install

Keep updates on hold, new sessions paused and the computer idle throughout installation and verification. Run the lines one at a time. Install the separate Helper while the Agent service is stopped. Continue after **0**. If Windows Installer returns **3010**, save work, restart Windows manually and verify the installed files and service state before continuing. For any other installer result, stop and follow [If something goes wrong](#if-something-goes-wrong).

```powershell
(Start-Process msiexec -Wait -PassThru -ArgumentList '/i C:\Frontera\Milepost-Agent-1.40.0.msi /passive /norestart /l*v C:\Frontera\agent.log').ExitCode
Stop-Service EightWestAgent
(Start-Process msiexec -Wait -PassThru -ArgumentList '/i C:\Frontera\FronteraHelper-0.1.26.msi /passive /norestart /l*v C:\Frontera\helper.log').ExitCode
Start-Service EightWestAgent
```

The computer keeps its place in Milepost. You do not enroll it again, and you do not need a key.

## Verify the installation while paused

- Run both version commands from above again. Verify Milepost Agent **1.40.0.0**, 8 West Frontera Helper **0.1.26** and Westy **0.1.43**.
- `Get-Service EightWestAgent, EightWestFronteraPeer` shows the Agent **Running** and **Milepost Frontera Media** **Stopped**. Stopped is
  right. The Agent starts it only for a connection, and it stops again afterwards.
- Milepost shows the computer online with version 1.40.0 after about a minute.
- Verify the same enrollment and working RustDesk access. Confirm the matching console helper and media peer and the approved candidate digest for this exact computer and enrollment in Milepost. Check current staff access and standing approval. Keep normal Agent updates on hold.

## Allow sessions and check the pilot

Start **Milepost - Westy** from the Start menu if its icon is missing. In the tray menu, choose **Allow Frontera sessions again**. Wait for Ready. Use RustDesk normally. For this check, choose **RustDesk didn't connect?** then **Connect with Frontera**, or **Connect with Frontera** directly when offered.

- Check that the compact right-edge tab opens with **Stop** visible. Drag it up or down, fold it to a connected indicator and select the handle to show Stop again. The blue edge appears only when capture exclusion is available.
- On the ordinary desktop with control, point well away from the right edge and press **Alt+Up** or **Alt+Down** to move the Stop tab one step. With nobody at the PC, verify that the tab moves one step and remains reachable. The viewer never moves the shared pointer automatically. You can also click the **Stop tab** arrows or use Tab and Enter. Only the person at the PC can fold it. Hold Enter and verify that only one step is requested. Confirm that local input, including a finger or pen resting on the tab, wins. Check the old Stop position during a move over a harmless button. Confirm the viewer reports a declined step and resumes control after fresh pictures.
- Hide or minimize the viewer for more than 12 seconds and come back. Check that the session stays connected, no key is sent while hidden, and control waits for a picture received after the viewer is visible again.
- Hover over or focus the connection label for the round trip from the viewer to the Frontera service and recent gaps while the tab was visible. This excludes the connection to the computer. A slow reply can have several causes. After 1.5 seconds without a fresh desktop, keyboard and mouse pause. A blocked action is reported in the status bar and never replayed. At five seconds the stale desktop is covered. Check the screen after it recovers before typing again. On sign-in, click again when asked.
- Check lock and sign-in, where only the technician can stop. Protected screens keep the three-second cover. A screen change, Stop or loss of permission clears the picture immediately.
- Check viewer Stop and local desktop Stop. If unconfirmed, the session may still be connected. Choose **Refresh status**, allow about a minute for cleanup and report a persistent problem. Reconnect when Ready. Viewing can resume while control waits for verified release of held input.

## Go back

You can go back at any time. Windows does not install an older version over a newer one. That is why the way back is called
**1.40.1**, with Westy **0.1.44**. It is built from the Agent without the Windows screen part and removes its two programs and media service. Helper 0.1.26 stays; it fits both versions.

1. Ask for the pilot to be switched off in Milepost, or choose **Pause new Frontera sessions** in Westy. Wait until no Frontera session is open before going back.
2. Run this in PowerShell as administrator. Continue after **0**. Only if Installer returns **3010**, save work and restart Windows manually before checking the result.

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
(Get-Item -LiteralPath 'C:\Program Files\8 West IT\Agent\Westy\WestyDesktop.exe').VersionInfo.FileVersion
```

The version check now says Milepost Agent **1.40.1.0** and Helper **0.1.26**. Verify Westy **0.1.44**, unchanged enrollment and RustDesk.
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
