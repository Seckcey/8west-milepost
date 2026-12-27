using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Desktop;

internal static class Program
{
    private static int checks;
    private static void Check(bool value,string label) { if(!value)throw new Exception(label);checks++; }
    public sealed class Fixture { public ShellStage[] plan { get;set; } public string script { get;set; } }
    private static void CheckUnsupported(ShellPolicy policy,ShellStage[] plan)
    {
        try { policy.Compile(plan);Check(false,"expected unsupported_value"); }
        catch(InvalidOperationException e) { Check(e.Message=="unsupported_value","value refusal reason"); }
    }
    private static void CheckValues(ShellPolicy policy,Fixture fixture)
    {
        var json=new JavaScriptSerializer();
        var service=json.Deserialize<Fixture>(json.Serialize(fixture));
        var names=service.plan[0].parameters.Single(p=>p.name=="Name").values;
        var sample=names.Last();
        for(var point=0x20;point<=0x7E;point++) {
            var value="a"+(char)point+"b";
            names[names.Length-1]=value;
            Check(policy.Compile(service.plan)==service.script.Replace(sample,value.Replace("'","''")),"printable value matches PHP quoting");
        }
        names[names.Length-1]=new string('a',200);
        Check(policy.Compile(service.plan)==service.script.Replace(sample,names.Last()),"200-byte value compiles");
        foreach(var value in new[]{"a\nb","a\u007fb","a\u0080b","a\u00e9b","a\u4e00b",new string('a',201)}) {
            names[names.Length-1]=value;
            CheckUnsupported(policy,service.plan);
        }
    }
    private static void CheckEventFilters(ShellPolicy policy)
    {
        ShellStage[] Plan(string filter) => new[] { new ShellStage { command="Get-WinEvent",parameters=new[] {
            new ShellParameter { name="LogName",values=new[]{"System"} },
            new ShellParameter { name="MaxEvents",values=new[]{"1"} },
            new ShellParameter { name="FilterXPath",values=new[]{filter} }
        } } };
        foreach(var filter in new[]{"*[System[(Level<4)]]","Event/System[EventID=1]","Event","Event[System[(Level<4)]]","*/System[(Level<=3)]"}) {
            var script="$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "
                +"Microsoft.PowerShell.Diagnostics\\Get-WinEvent -LogName 'System' -MaxEvents '1' -FilterXPath '"+filter+"'"
                +" | Microsoft.PowerShell.Utility\\Select-Object -First 100 | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress";
            Check(policy.Compile(Plan(filter))==script,"event filter matches PHP output");
        }
        const string query="<QueryList><Query Id=\"0\"><Select Path=\"System\">*</Select></Query></QueryList>";
        foreach(var filter in new[]{query," "+query,"<!--test-->"+query,"*[System]"+query,
            " *"," Event","event","System","*<tag>","Event</tag>","*<!--test-->","*<?xml?>","*<_tag>","*<:tag>"})
            CheckUnsupported(policy,Plan(filter));
    }
    private static ShellCommand Command(string script,ShellStage[] plan=null) => new ShellCommand {
        action_id=Guid.NewGuid().ToString("N"),run_id=Guid.NewGuid().ToString("N"),session_id=Guid.NewGuid().ToString("N"),
        mode=plan==null?"script":"inspect",plan=plan,script=script,fingerprint=DesktopContract.Hash(script),effect="Synthetic test only",
        policy_version=1,timeout_seconds=30,output_limit=16384,expires_at=DesktopContract.Now+120,approval_required=plan==null };
    private static async Task<int> Main(string[] args)
    {
        try { return await Run(args); }
        catch(Exception e) { Console.Error.WriteLine(e);return 1; }
    }
    private static async Task<int> Run(string[] args)
    {
        var policy=ShellPolicy.Load();var json=new JavaScriptSerializer();
        // No process or endpoint execution: reproduce the measured six-second
        // clock skew, then use authenticated timing and a synthetic monotonic clock.
        var serverNow=1800000000L;var ticks=2000L;
        var skewed=Command("'synthetic'");skewed.expires_at=serverNow+180;
        try { policy.Validate(skewed,serverNow-5);Check(false,"old wall-clock path accepted measured skew"); } catch(InvalidOperationException) { checks++; }
        skewed.Deadline=ShellDeadline.FromResponse(skewed.expires_at,(serverNow+1)*1000,1000,2000,()=>ticks,1000);
        policy.Validate(skewed,serverNow-5);Check(skewed.Deadline.RemainingMilliseconds==178000,"six-second behind laptop accepted without extending server expiry");
        policy.Validate(skewed,serverNow-86400);policy.Validate(skewed,serverNow+86400);
        Check(skewed.Deadline.RemainingMilliseconds==178000,"wall-clock jumps do not affect monotonic authority");
        ticks=2017;Check(skewed.Deadline.RemainingMilliseconds==177983,"monotonic elapsed consumes authority");
        var asymmetric=ShellDeadline.FromResponse(serverNow+180,serverNow*1000+100,1000,2017,()=>ticks,1000);
        Check(asymmetric.RemainingMilliseconds==178883,"entire asymmetric RTT is charged, never a midpoint estimate");
        var originalExpiry=skewed.expires_at;skewed.expires_at++;
        try { policy.Validate(skewed,serverNow);Check(false,"expiry mutation accepted"); } catch(InvalidOperationException) { checks++; }
        skewed.expires_at=originalExpiry;ticks=180000;
        try { policy.Validate(skewed,serverNow-86400);Check(false,"expired monotonic authority accepted"); } catch(InvalidOperationException) { checks++; }
        foreach(var serverMs in new[]{(serverNow-1)*1000,(serverNow+180)*1000,0L,long.MaxValue}){
            try { ShellDeadline.FromResponse(serverNow+180,serverMs,1000,2000,()=>2000,1000);Check(false,"invalid timing accepted"); } catch(InvalidOperationException) { checks++; }
        }
        try { ShellDeadline.FromResponse(serverNow+180,serverNow*1000,1000,181000,()=>181000,1000);Check(false,"delayed expired reply accepted"); } catch(InvalidOperationException) { checks++; }
        try { ShellDeadline.FromResponse(serverNow+180,serverNow*1000,1000,2000,()=>1999,1000);Check(false,"backward monotonic sample accepted"); } catch(InvalidOperationException) { checks++; }
        if(args.Length<1)throw new Exception("PHP compiler fixture path required");
        var fixtures=json.Deserialize<Fixture[]>(File.ReadAllText(args[0]));
        foreach(var fixture in fixtures) {
            Check(policy.Compile(fixture.plan)==fixture.script,"PHP and Windows compiler agree byte for byte");
            var command=Command(fixture.script,fixture.plan);policy.Validate(command,DesktopContract.Now);
            command.script+="; throw 'injected'";command.fingerprint=DesktopContract.Hash(command.script);
            try { policy.Validate(command,DesktopContract.Now);Check(false,"modified inspection accepted"); } catch(InvalidOperationException) { checks++; }
        }
        CheckValues(policy,fixtures.Single(f=>f.plan[0].command=="Get-Service"));
        CheckEventFilters(policy);
        var arbitrary=Command("'synthetic'");arbitrary.approval_required=false;
        var unicode=ShellPolicy.Scrub(new string('x',16380)+"😀😀");
        Check(System.Text.Encoding.UTF8.GetByteCount(unicode)<=16384&&!char.IsHighSurrogate(unicode.Last()),"UTF-8 truncation retains whole characters");
        try { policy.Validate(arbitrary,DesktopContract.Now);Check(false,"arbitrary script auto-approved"); } catch(InvalidOperationException) { checks++; }
        try { policy.Compile(new[] { new ShellStage { command="Get-Service",parameters=new[] { new ShellParameter { name="Name",values=new[] { "x’; Stop-Process -Name *; ‘" } } } } });Check(false,"smart quote accepted"); } catch(InvalidOperationException) { checks++; }
        var root=Path.Combine(Path.GetTempPath(),"westy-shell-test-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        try {
            var journal=new ShellJournal(Path.Combine(root,"journal"));var claim=Command("'journal'");
            Check(journal.Claim(claim)&&!journal.Claim(claim),"durable journal rejects duplicate");
            Check(!new ShellJournal(Path.Combine(root,"journal")).Claim(claim),"restart cannot replay command");
            Check(!File.ReadAllText(Directory.GetFiles(Path.Combine(root,"journal"))[0]).Contains("journal"),"journal stores no script");
            if(args.Contains("--execute")) {
                await PlainShellTests.Run(name => ShellExecutor.Arguments(name), ShellExecutor.WriteScript, true);
                var executor=new ShellExecutor(policy);
                var diagnostic=json.Deserialize<Fixture[]>(File.ReadAllText(args[0]))[0];
                var observed=await executor.Execute(Command(diagnostic.script,diagnostic.plan),CancellationToken.None);
                Check(observed.state=="completed"&&observed.exit_code==0&&observed.stdout.Contains("WorkingSet64"),"actual compiled diagnostic runs with expected bounded fields: "+json.Serialize(observed));
                var result=await executor.Execute(Command("'synthetic output'; [Console]::Error.WriteLine('synthetic stderr')"),CancellationToken.None);
                Check(result.state=="completed"&&result.exit_code==0&&result.stdout.Contains("synthetic output")&&result.stderr.Contains("synthetic stderr"),"actual streams and exit code");
                result=await executor.Execute(Command("throw 'expected failure'"),CancellationToken.None);
                Check(result.state=="completed"&&result.exit_code!=0&&result.stderr.Contains("expected failure"),"actual error is not success");
                result=await executor.Execute(Command("'x' * 50000; [Console]::Error.WriteLine('y' * 50000)"),CancellationToken.None);
                Check(result.truncated&&result.stdout.Length<=16384&&result.stderr.Length<=16384,"both streams drain under bounded output");
                using(var cancel=new CancellationTokenSource(700)) {
                    result=await executor.Execute(Command("Start-Sleep -Seconds 20; 'must not finish'"),cancel.Token);
                    Check(result.state=="unknown"&&result.duration_ms<5000&&!result.stdout.Contains("must not finish"),"Stop interrupts real process");
                }
                result=await executor.Execute(Command("Start-Sleep -Seconds 45; 'must not finish'"),CancellationToken.None);
                Check(result.state=="unknown"&&result.duration_ms>=29000&&result.duration_ms<40000&&!result.stdout.Contains("must not finish"),"real deadline bounds execution");
                // The child inherits the job; parent exit must kill it before it can write.
                var marker=Path.Combine(root,"escaped.txt");var script="Start-Sleep -Seconds 3; [IO.File]::WriteAllText('"+marker.Replace("'","''")+"','escaped')";
                var encoded=Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
                result=await executor.Execute(Command("Start-Process powershell.exe -ArgumentList '-NoProfile -NonInteractive -EncodedCommand "+encoded+"'; 'parent complete'"),CancellationToken.None);
                await Task.Delay(3500);Check(!File.Exists(marker),"child cannot outlive parent job");
            }
        } finally { Directory.Delete(root,true); }
        Console.WriteLine("Westy shell: "+checks+" checks passed");return 0;
    }
}
