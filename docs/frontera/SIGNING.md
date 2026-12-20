# Sign the Frontera pilot and its way back

This is the order for the person who signs. The pilot and the way back must be signed in one sitting with one certificate: the Agent
only trusts Westy and the Frontera helper when the same certificate signed all of them. Nothing here publishes anything.

The normal release workflow, `sign-release.yml`, cannot make this pilot. It signs only the newest commit of `main`, and its builds
never contain the programs for the Windows screen. Do not put a pilot under `portal/installers`.

## 1. Build, unsigned

Run everything in Windows PowerShell 5.1 from clean checkouts, with output folders outside of them.

```powershell
# Frontera: use only the two programs in the build folder's `console` folder.
.\native\build.ps1 -Test -BuildDirectory <build> -SodiumDirectory <libsodium-1.0.22-msvc\libsodium>

# Milepost: the pilot and the way back.
.\agent\Build-FronteraPilot.ps1 -OutputDirectory <pilot> -RustDeskInstaller <rustdesk-setup.exe> -ConsoleDirectory <build>\console
.\agent\New-FronteraRecoverySource.ps1 -OutputDirectory <recovery source>
.\agent\Build-FronteraPilot.ps1 -OutputDirectory <recovery> -RustDeskInstaller <rustdesk-setup.exe> -SourceRoot <recovery source>
.\agent\installer\tests\Test-FronteraPilotPackage.ps1 -PilotDirectory <pilot> -RecoveryDirectory <recovery>
```

Write down the digests that they print. The `inputs` folders hold what is signed next. Take the unsigned `Frontera.exe` from the
accepted helper 0.1.20 review folder; sign a copy without rebuilding it. The unsigned installers are only for checking.

## 2. Sign

SignTool with the Microsoft Artifact Signing library, SHA-256 and the RFC 3161 time stamp, one file at a time:

```powershell
signtool sign /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 /dlib <Azure.CodeSigning.Dlib.dll> /dmdf <metadata.json> <file>
```

It needs an Azure sign-in with the certificate profile signer role. Work on copies and keep the unsigned files. Use a dedicated
signing folder accessible only to the signer, Windows and administrators; the kit refuses folders ordinary users can change.

1. Sign seven programs: the Agent and Westy of the pilot, the Agent and Westy of the way back, `Frontera.exe`, `Frontera.Peer.exe` and
   `Frontera.Console.exe`. Stop if two of them do not have the same certificate. If the certificate is new to this PC, after the first
   signature run `Update-FronteraPublisherEvidence.ps1 -RefreshRevocationEvidence` once, supplying the signed artifact path, its
   SHA-256 and the publisher certificate's leaf DER SHA-256 with `-ArtifactPath`, `-ExpectedSignedSha256` and
   `-ExpectedPublisherLeafDerSha256`. Otherwise the offline checks can refuse for lack of revocation evidence.
2. Put the two signed console programs and `libsodium-LICENSE.txt` into a new folder. Make the manifest from the signed files:

   ```powershell
   . .\agent\installer\CorePackage.ps1
   New-MpFronteraConsoleManifest -AgentExe <signed pilot EightWestAgent.exe> -ConsoleDirectory <signed console folder>
   ```

   It prints the candidate digest for `console_pilot.candidate_sha256` in Milepost's settings.
3. Sign `frontera-console.cat` in that folder.
4. Build the helper MSI with Frontera's `Build-FronteraPackage.ps1 -Candidate`. Build both Agent MSIs with
   `Build-FronteraCoreCandidate.ps1`, the pilot with its three console options, the way back without them and with
   `-MilepostRoot <recovery source>`. These scripts check every signed file first.
5. Sign the three MSIs. Check them with `Test-FronteraSignedSet.ps1` and `Test-FronteraCoreSignedMsi.ps1`, with `-Console` for the pilot.
6. Check the pilot once more with `.\agent\Test-MilepostMsi.ps1 -MsiPath <msi> -ExpectedVersion <version>.0 -FronteraConsole`.
   Both Agent installers are named `agent-template-core.msi`; give each its final name only after every check.

Any change to the Agent, the peer or the console helper needs a new manifest, a new candidate digest and a new version number.

## Version numbers

Numbers from 1.33.1 to 1.33.7 were private pilots. The pilot is 1.33.10 and its way back is always the next number. The next pilot takes
the number after that, and so do the numbers of Westy. A normal release must be higher than all of them before it can reach the pilot computer.

## Rehearsal

`.github/workflows/frontera-pilot.yml` installs the accepted pilot, the new one and the way back on a throwaway Windows runner, with
unsigned packages and stand-ins for the two console programs, refuses the older version, and uninstalls. It runs when anything of the Agent changes on a `claude/frontera-**` branch.
