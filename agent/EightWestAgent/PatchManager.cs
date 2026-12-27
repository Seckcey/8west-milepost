using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    /// <summary>
    /// Windows Update manager (Phase 3: scan / install / rollback). Shells short PowerShell scripts
    /// against the Windows Update Agent COM API (Microsoft.Update.Session) and DISM. Scan queries
    /// applicable, not-yet-installed updates and returns a report body matching /api/patch_report.php
    /// ({ pending:[{kb,title,classification,severity,reboot_required}], reboot_pending }); Install
    /// downloads+installs selected KBs; Rollback best-effort uninstalls them (honest per-KB
    /// reversibility). Never throws; failures return an explicit failed JobResult and never replace
    /// the last known portal status with an empty, apparently compliant report.
    /// </summary>
    public static class PatchManager
    {
        // Uses the same WUA COM query proven against the live agent (IsInstalled=0). Emits compact
        // JSON on stdout. reboot_pending reflects a machine already waiting on a reboot to finish a
        // prior install (the standard CBS / WindowsUpdate reboot-required registry markers).
        private const string ScanScript = @"
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$session=New-Object -ComObject Microsoft.Update.Session
$searcher=$session.CreateUpdateSearcher()
$r=$searcher.Search('IsInstalled=0 and IsHidden=0')
$pending=@()
foreach($u in $r.Updates){
  $kb=@($u.KBArticleIDs | ForEach-Object {'KB' + $_}) -join ','
  $cats=@($u.Categories | ForEach-Object { $_.Name }) -join ','
  $reboot = ($u.InstallationBehavior -ne $null) -and ($u.InstallationBehavior.RebootBehavior -ne 0)
  $pending += [PSCustomObject]@{ kb=$kb; title=[string]$u.Title; classification=$cats; severity=[string]$u.MsrcSeverity; reboot_required=[bool]$reboot }
}
$rp=$false
foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){ if(Test-Path $p){$rp=$true} }
[PSCustomObject]@{ pending=@($pending); reboot_pending=$rp } | ConvertTo-Json -Depth 4 -Compress
";

        private static bool TryScan(out Dictionary<string, object> report, out string error)
        {
            report = null;
            error = "";
            try
            {
                var json = RunPowerShell(ScanScript, 3 * 60 * 1000);
                if (string.IsNullOrWhiteSpace(json))
                {
                    error = "Windows Update scan returned no data.";
                    return false;
                }
                var parsed = new JavaScriptSerializer { MaxJsonLength = 16_000_000 }
                    .Deserialize<Dictionary<string, object>>(json);
                if (parsed == null || !parsed.ContainsKey("pending") || !(parsed["pending"] is System.Collections.ICollection))
                {
                    error = "Windows Update scan returned an invalid report.";
                    return false;
                }
                report = parsed;
                return true;
            }
            catch (Exception ex)
            {
                Log.Warn("Patch scan failed: " + ex.Message);
                error = "Windows Update scan failed: " + ex.Message;
                return false;
            }
        }

        // Set once by Worker (after enroll) so the scan/install JOBS can self-report to the portal.
        private static string _portalUrl;
        private static Func<string> _token;
        public static void Init(string portalUrl, Func<string> tokenProvider)
        {
            _portalUrl = portalUrl;
            _token = tokenProvider;
        }

        /// <summary>Scan Windows Update and POST the result to /api/patch_report.php.</summary>
        public static JobResult ScanAndReport()
        {
            if (!TryScan(out var report, out var error))
                return Failed(error);
            if (!Report(report, out error))
                return Failed("Windows Update scan succeeded, but reporting failed: " + error);
            var pending = report.ContainsKey("pending") ? report["pending"] as System.Collections.ICollection : null;
            return Succeeded("Scan complete: " + (pending?.Count ?? 0) + " update(s) pending.");
        }

        private static bool Report(Dictionary<string, object> report, out string error)
        {
            error = "";
            if (string.IsNullOrEmpty(_portalUrl) || _token == null)
            {
                error = "patch reporting is not initialized";
                return false;
            }
            try
            {
                new ApiClient(_portalUrl, _token()).Post("/api/patch_report.php", report);
                return true;
            }
            catch (Exception ex)
            {
                Log.Warn("Patch report failed: " + ex.Message);
                error = ex.Message;
                return false;
            }
        }

        /// <summary>
        /// Install the given KBs ("KB5049999,KB5000002") via WUA (download + install), then re-scan +
        /// report so the portal refreshes. Long-running; the caller runs this OFF the heartbeat loop.
        /// Never reboots — the summary reports whether a reboot is required. Never throws.
        /// </summary>
        public static JobResult Install(string kbCsv)
        {
            var kbs = SanitizeKbs(kbCsv);
            if (kbs.Count == 0) return Failed("No valid KBs requested.", 2);
            try
            {
                var json = RunPowerShell(InstallScript(string.Join(",", kbs)), 60 * 60 * 1000);   // up to 60 min
                var res = new JavaScriptSerializer { MaxJsonLength = 16_000_000 }
                    .Deserialize<Dictionary<string, object>>(json ?? "");
                if (res == null || !res.ContainsKey("result_code"))
                    return Failed("Install finished without a valid Windows Update result.");

                int code = Convert.ToInt32(res["result_code"]);
                bool reboot = res.ContainsKey("reboot_required") && Convert.ToBoolean(res["reboot_required"]);
                var result = EvaluateInstallResult(code, reboot, kbs.Count);
                var verify = ScanAndReport();
                if (!verify.Success)
                {
                    result.Success = false;
                    if (result.ExitCode == 0) result.ExitCode = 1;
                    result.Output += " Verification failed: " + verify.Output;
                }
                return result;
            }
            catch (Exception ex)
            {
                Log.Warn("Patch install failed: " + ex.Message);
                return Failed("Install failed: " + ex.Message);
            }
        }

        public static JobResult EvaluateInstallResult(int code, bool reboot, int requested)
        {
            string suffix = reboot ? " REBOOT REQUIRED." : "";
            if (code == 2)
                return Succeeded("Install succeeded for " + requested + " update(s)." + suffix);
            if (code == 3)
                return Failed("Install succeeded with errors for " + requested + " update(s)." + suffix, 3);
            if (code == 0)
                return Failed("Install found no matching updates for " + requested + " requested update(s).", 2);
            return Failed("Install failed (Windows Update result code " + code + ") for " + requested + " update(s)." + suffix, code);
        }

        // Accept ONLY KB<digits> tokens — this list is injected into the install PowerShell.
        private static List<string> SanitizeKbs(string csv)
        {
            var list = new List<string>();
            foreach (var raw in (csv ?? "").Split(','))
            {
                var t = raw.Trim().ToUpperInvariant();
                if (System.Text.RegularExpressions.Regex.IsMatch(t, "^KB[0-9]{4,10}$") && !list.Contains(t))
                    list.Add(t);
            }
            return list;
        }

        private static string InstallScript(string kbList) => @"
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$want='" + kbList + @"'.Split(',') | ForEach-Object { $_.Trim().ToUpper() } | Where-Object { $_ }
$session=New-Object -ComObject Microsoft.Update.Session
$searcher=$session.CreateUpdateSearcher()
$r=$searcher.Search('IsInstalled=0 and IsHidden=0')
$coll=New-Object -ComObject Microsoft.Update.UpdateColl
foreach($u in $r.Updates){
  $kbs=@($u.KBArticleIDs | ForEach-Object {'KB'+$_.ToUpper()})
  if(@($kbs | Where-Object { $want -contains $_ }).Count -gt 0){
    if(-not $u.EulaAccepted){ try { $u.AcceptEula() } catch {} }
    [void]$coll.Add($u)
  }
}
if($coll.Count -eq 0){ [PSCustomObject]@{ result_code=0; reboot_required=$false } | ConvertTo-Json -Compress; exit 0 }
$dl=$session.CreateUpdateDownloader(); $dl.Updates=$coll; [void]$dl.Download()
$inst=$session.CreateUpdateInstaller(); $inst.Updates=$coll; $res=$inst.Install()
[PSCustomObject]@{ result_code=[int]$res.ResultCode; reboot_required=[bool]$res.RebootRequired } | ConvertTo-Json -Compress
";

        /// <summary>
        /// Best-effort uninstall of the given KBs, then re-scan + report so the portal refreshes.
        /// DISM (Remove-WindowsPackage) is tried first, wusa second. HONEST reversibility: servicing-stack,
        /// feature, and many cumulative updates cannot be uninstalled — those come back ok=false,
        /// reversible=false with a plain message (fix-forward is the primary path). Long-running; the
        /// caller runs this OFF the heartbeat loop. Never reboots. Never throws.
        /// </summary>
        public static JobResult Rollback(string kbCsv)
        {
            var kbs = SanitizeKbs(kbCsv);
            if (kbs.Count == 0) return Failed("No valid KBs requested.", 2);
            try
            {
                var json = RunPowerShell(RollbackScript(string.Join(",", kbs)), 60 * 60 * 1000);   // up to 60 min
                var res = new JavaScriptSerializer { MaxJsonLength = 16_000_000 }
                    .Deserialize<Dictionary<string, object>>(json ?? "");
                if (res == null || !res.ContainsKey("results"))
                    return Failed("Rollback finished without a valid result.");

                int ok = 0, irreversible = 0, failed = 0, total = 0;
                bool reboot = res.ContainsKey("reboot_required") && Convert.ToBoolean(res["reboot_required"]);
                if (res["results"] is System.Collections.IEnumerable list)
                    foreach (var row in list)
                    {
                        total++;
                        if (!(row is Dictionary<string, object> d)) { failed++; continue; }
                        bool rok = d.ContainsKey("ok") && Convert.ToBoolean(d["ok"]);
                        bool rev = !d.ContainsKey("reversible") || Convert.ToBoolean(d["reversible"]);
                        if (rok) ok++; else if (!rev) irreversible++; else failed++;
                    }
                string summary = "Rollback: " + ok + " removed, " + irreversible + " not reversible, "
                        + failed + " failed (of " + total + ")." + (reboot ? " REBOOT REQUIRED." : "");
                var result = total == kbs.Count && ok == total
                    ? Succeeded(summary)
                    : Failed(summary);
                var verify = ScanAndReport();
                if (!verify.Success)
                {
                    result.Success = false;
                    if (result.ExitCode == 0) result.ExitCode = 1;
                    result.Output += " Verification failed: " + verify.Output;
                }
                return result;
            }
            catch (Exception ex)
            {
                Log.Warn("Patch rollback failed: " + ex.Message);
                return Failed("Rollback failed: " + ex.Message);
            }
        }

        // Per KB: find the matching DISM package and Remove-WindowsPackage; if there's no DISM package,
        // fall back to wusa /uninstall. Anything DISM/wusa refuses is reported reversible=false (honest).
        private static string RollbackScript(string kbList) => @"
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$want='" + kbList + @"'.Split(',') | ForEach-Object { $_.Trim().ToUpper() } | Where-Object { $_ }
$results=@()
$rebootAny=$false
try { $pkgs=@(Get-WindowsPackage -Online) } catch { $pkgs=@() }
foreach($kb in $want){
  $num=$kb -replace '^KB',''
  $ok=$false; $rev=$true; $method=''; $msg=''; $rb=$false
  $match=@($pkgs | Where-Object { $_.PackageName -match ('KB'+$num) })
  if($match.Count -gt 0){
    $method='dism'
    foreach($m in $match){
      try {
        $r=Remove-WindowsPackage -Online -PackageName $m.PackageName -NoRestart -ErrorAction Stop
        $ok=$true; $msg='removed via DISM'
        if(([string]$r.RestartNeeded) -notin @('No','','0')){ $rb=$true }
      } catch {
        $ok=$false; $rev=$false; $msg='DISM cannot remove (likely permanent/SSU/feature): '+$_.Exception.Message
      }
    }
  } else {
    $method='wusa'
    try {
      $p=Start-Process -FilePath 'wusa.exe' -ArgumentList ('/uninstall /kb:'+$num+' /quiet /norestart') -Wait -PassThru
      switch([int]$p.ExitCode){
        0 { $ok=$true; $msg='removed via wusa' }
        3010 { $ok=$true; $rb=$true; $msg='removed via wusa (reboot required)' }
        2149842967 { $ok=$false; $rev=$false; $msg='not uninstallable (0x80240017)' }
        1605 { $ok=$false; $rev=$false; $msg='not installed (1605)' }
        default { $ok=$false; $rev=$false; $msg='wusa exit '+$p.ExitCode }
      }
    } catch { $ok=$false; $rev=$false; $msg='wusa failed: '+$_.Exception.Message }
  }
  if($rb){ $rebootAny=$true }
  $results += [PSCustomObject]@{ kb=$kb; ok=$ok; reversible=$rev; method=$method; message=$msg; reboot_required=$rb }
}
[PSCustomObject]@{ results=@($results); reboot_required=$rebootAny } | ConvertTo-Json -Depth 4 -Compress
";

        private static JobResult Succeeded(string output) =>
            new JobResult { Success = true, ExitCode = 0, Output = output };

        private static JobResult Failed(string output, int exitCode = 1) =>
            new JobResult { Success = false, ExitCode = exitCode, Output = output };

        // Mirrors JobRunner.RunShell: async stdout/stderr reads (no deadlock) + a hard timeout.
        // The script runs from a plain file, like every job (ScriptFile.cs).
        private static string RunPowerShell(string script, int timeoutMs)
        {
            using (var file = ScriptFile.Prepare("patch", script))
            {
                if (file.Refusal != null) throw new Exception(file.Refusal);
                return RunPowerShell(file, timeoutMs);
            }
        }

        private static string RunPowerShell(ScriptFile script, int timeoutMs)
        {
            var psi = new ProcessStartInfo("powershell.exe", script.Arguments)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            var outSb = new StringBuilder();
            var errSb = new StringBuilder();
            var outGate = new object();
            var errGate = new object();
            using (var p = new Process { StartInfo = psi })
            {
                p.OutputDataReceived += (s, e) => SafeAppend(outSb, outGate, e.Data);
                p.ErrorDataReceived  += (s, e) => SafeAppend(errSb, errGate, e.Data);
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch { }
                    throw new Exception("WUA scan timed out");
                }
                p.WaitForExit(); // flush async buffers
                var outStr = Snapshot(outSb, outGate).Trim();
                if (p.ExitCode != 0)
                    throw new Exception("powershell exit " + p.ExitCode + ": "
                        + Snapshot(errSb, errGate).Trim() + script.Missing(p.ExitCode));
                return outStr;
            }
        }

        private static void SafeAppend(StringBuilder buffer, object gate, string line)
        {
            if (line == null) return;
            try { lock (gate) buffer.AppendLine(line); } catch { }
        }

        private static string Snapshot(StringBuilder buffer, object gate)
        {
            try { lock (gate) return buffer.ToString(); } catch { return ""; }
        }
    }
}
