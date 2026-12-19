using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using EightWest.Endpoint;
using static EightWest.Desktop.SessionEnd;

namespace EightWest.Desktop
{
    internal sealed class CompanionContext : ApplicationContext
    {
        private readonly SessionGate gate = new SessionGate();
        private readonly NativeTransport transport = new NativeTransport();
        private readonly CancellationTokenSource shutdown = new CancellationTokenSource();
        private readonly NotifyIcon tray;
        private readonly FronteraAvailability frontera = new FronteraAvailability();
        private readonly CompanionWindow chat = new CompanionWindow();
        private Label status => chat.Status;
        private Button connect => chat.Connect;
        private readonly ControlBar bar;
        private readonly SessionEndWatcher sessionWatcher;
        private bool sessionEnding;
        private CuaMcpClient cua;
        private CuaMcpClient endingCua;
        // Completes when the current driver has initialized. Always set together with cua.
        private Task cuaReady = Task.CompletedTask;
        private CancellationTokenSource desktopCancellation;
        private Task cuaCleanup = Task.CompletedTask;
        private readonly ConnectionHealth health = new ConnectionHealth();
        private long lastLeaseCheck;
        private int refusedChecks;
        private int shortAgains;
        private const string ControlNotice = "Westy is working on your request. Stop at any time with Ctrl+Alt+F12.";
        // The server holds an idle poll no longer than this. Well inside the 15-second request limit.
        private const int HeldPollMilliseconds = 8000;
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 1000 };
        private readonly System.Windows.Forms.Timer leaseTimer = new System.Windows.Forms.Timer { Interval = 500 };
        private readonly System.Windows.Forms.Timer launchTimer = new System.Windows.Forms.Timer { Interval = 200 };
        private readonly System.Windows.Forms.Timer connectionTimer = new System.Windows.Forms.Timer { Interval = 5000 };
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private readonly ReconnectSchedule reconnect = new ReconnectSchedule();
        private long connectedAt;
        private Resume pendingResume;
        private bool afterLapse, refreshRequested;
        private bool connectionPolling;
        private readonly System.Windows.Forms.Timer inventoryTimer = new System.Windows.Forms.Timer { Interval = 60000 };
        private bool inventoryReporting;
        private readonly ChatProfile chatProfile = new ChatProfile(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Process.GetCurrentProcess().SessionId);
        private bool clearingProfile;
        private WebView2 web;
        private bool connected, polling, exiting, checkingLease, connecting, chatFailed;
        // This server accepted westy-cua-v2: it holds the idle poll of a running task until work
        // arrives, and may send one read with an action. An older server gets one-second polls.
        private bool serverWaits;
        // True only while a held poll is waiting on the server with nothing to do. Terminal and
        // shell polls go ahead during that wait; they still stay out of a poll that is working.
        private bool holding;
        private bool PollBusy => polling && !holding;
        private bool desktopActionInFlight;
        private string declinedTask;
        private readonly ShellPolicy shellPolicy = ShellPolicy.Load();
        private readonly ShellJournal shellJournal = new ShellJournal(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "8WestIT", "Westy", "ShellReceipts"));
        private readonly System.Windows.Forms.Timer shellTimer = new System.Windows.Forms.Timer { Interval = 1200 };
        private ShellCommand shellCommand;
        private CancellationTokenSource shellCancellation;
        private bool shellPolling, shellCheckingLease, checksPaused;
        private readonly TerminalPeer terminal;
        private bool terminalPolling;
        private int terminalRequests, controlPresentationGeneration;
        private bool paired, connectionInterrupted, chatNavigationFailed;
        private string commands = "checking";
        private string chatPortal, disconnectReason;

        public CompanionContext(CompanionInstance instance, bool show)
        {
            var install = Directory.GetParent(Path.GetDirectoryName(CuaMcpClient.InstalledPath)).FullName;
            var store = new ModuleStore(install);
            terminal = new TerminalPeer(() => store.Resolve(ModulePins.Execution, ModulePins.Execution.BundledPath(install)),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".westy-terminal"), SendTerminal,
                checkLaunch: path => store.HoldLaunch(ModulePins.Execution, path));
            bar = new ControlBar(() => Stop("native_stop"));
            tray = new NotifyIcon { Icon = chat.Icon, Text = CompanionLaunch.SignedOutTooltip, Visible = true };
            var menu = new ContextMenuStrip();
            menu.Items.Add("Open Westy", null, (s, e) => ShowChat());
            menu.Items.Add("Stop computer control", null, (s, e) => Stop("native_stop"));
            menu.Items.Add("Resume computer checks", null, (s,e)=> { checksPaused=false; UpdateIdleStatus(); });
            menu.Items.Add(new ToolStripSeparator());
            var fronteraStatus = new ToolStripMenuItem(frontera.Status) { Enabled = false };
            var fronteraPause = new ToolStripMenuItem("Pause new Frontera sessions");
            menu.Items.AddRange(new ToolStripItem[] { fronteraStatus, fronteraPause });
            void UpdateFronteraTray()
            {
                frontera.TrayAlive(!exiting && tray.Visible && tray.Icon != null && ReferenceEquals(tray.ContextMenuStrip, menu)
                    && !menu.IsDisposed && menu.Items.Contains(fronteraPause) && fronteraPause.Available && fronteraPause.Enabled);
                fronteraStatus.Text = frontera.Status;
                fronteraPause.Text = frontera.Paused ? "Resume Frontera" : "Pause new Frontera sessions";
            }
            fronteraPause.Click += (s, e) => { frontera.SetPaused(!frontera.Paused); UpdateFronteraTray(); };
            menu.Opening += (s, e) => { frontera.CheckPause(); UpdateFronteraTray(); };
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit companion", null, (s, e) => ExitThread());
            tray.ContextMenuStrip = menu; tray.MouseClick += (s, e) => { if (e.Button == MouseButtons.Left) ShowChat(); };
            sessionWatcher = new SessionEndWatcher(chat, () => exiting, EndSession);
            connect.Click += async (s, e) => await Connect();
            chat.StopControl.Click += (s, e) => Stop("native_stop");
            SystemEvents.SessionSwitch += SessionSwitch;
            SystemEvents.PowerModeChanged += FronteraPowerMode;
            SystemEvents.DisplaySettingsChanged += FronteraDisplayChanged;
            gate.Stopped += (previous, reason) =>
            {
                if (sessionEnding) return;
                desktopCancellation?.Cancel();
                desktopCancellation?.Dispose(); desktopCancellation = null;
                var owned = cua; cua = null;
                // A driver that has not finished starting holds no session to end: just end it.
                if (owned != null && cuaReady.Status != TaskStatus.RanToCompletion) owned.Dispose();
                else if (owned != null) cuaCleanup = EndCua(owned, previous?.task_id);
                bar.Controlling = false;
                if (terminalRequests == 0) { bar.Hide(); chat.StopControl.Visible = false; }
                if (previous != null) status.Text = "Computer control stopped. You can continue chatting.";
                if (previous != null)
                {
                    declinedTask = previous.task_id;
                    // The server owns completion/expiry receipts. Do not send
                    // those internal states as an unsupported native Stop reason.
                    if (connected && !shutdown.IsCancellationRequested && CompanionLaunch.ReportsNativeStop(reason))
                        _ = ReportStop(previous, reason);
                }
            };
            timer.Tick += async (s, e) => await Poll(); timer.Start();
            leaseTimer.Tick += async (s, e) => { await CheckLease(); }; leaseTimer.Start();
            shellTimer.Tick += async (s, e) => await PollTerminal(); shellTimer.Start();
            launchTimer.Tick += (s, e) =>
            {
                if (instance.TakeUpdateRequest()) { ExitThread(); return; }
                UpdateFronteraTray();
                if (instance.TakeShowRequest()) ShowChat();
            }; launchTimer.Start();
            connectionTimer.Tick += async (s, e) => await CheckConnection(); connectionTimer.Start();
            inventoryTimer.Tick += async (s, e) =>
            {
                if (exiting || connecting || inventoryReporting || shutdown.IsCancellationRequested) return;
                inventoryReporting = true;
                try { await CompanionInventoryReport.Send(shutdown.Token); }
                finally { inventoryReporting = false; }
            };
            inventoryTimer.Start();
            if (show) ShowChat();
            // Every launch, including the hidden --background logon start, makes one ordinary
            // Connect through the agent broker, exactly as the button does. Only the person's
            // own signed-in portal session in this window binds it; without one the portal shows
            // its sign-in here. Only the connection itself can be retried.
            _ = Connect();
        }
        // Even a best-effort pause or receipt can be the first reply to report
        // revocation. End that pairing before the caller handles its own failure.
        private async Task<NativeReply> SendForPairing(string operation, object data, CancellationToken cancellation)
        {
            var expected = transport.PairingId;
            try
            {
                var reply = await transport.Send(operation, data, cancellation);
                if (reply.state == "revoked") throw new InvalidOperationException("revoked");
                return reply;
            }
            catch (InvalidOperationException error) when (!exiting && connected
                && CompanionLaunch.RejectsCurrentPairing(error.Message, expected, transport.PairingId))
            {
                Disconnect(error.Message);
                throw;
            }
        }
        private async Task CheckLease()
        {
            if (terminal.Current != null)
            { if (!DesktopEnvironment.IsDefaultDesktop()) Stop("session_unavailable"); }
            if (shellCommand != null) { await CheckShellLease(); return; }
            if (!connected || !gate.Active || checkingLease || shutdown.IsCancellationRequested) return;
            // One check a second still sees a server Stop within a second, at half the server work.
            var tick = Stopwatch.GetTimestamp();
            if (lastLeaseCheck != 0 && (tick - lastLeaseCheck) * 1000 / Stopwatch.Frequency < 1000) return;
            lastLeaseCheck = tick;
            var expected = gate.Grant;
            var recoveryRevision = gate.ConnectionRevision;
            checkingLease = true;
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
            {
                timeout.CancelAfter(2000);
                try
                {
                    var reply = await SendForPairing("lease", new { }, timeout.Token);
                    if (exiting || !connected) return;
                    // A delayed lease response for the previous task cannot end
                    // a newer grant. A server-ended task is not session loss.
                    var current = gate.Grant;
                    if (expected == null || current?.task_id != expected.task_id || current?.epoch != expected.epoch) return;
                    if (reply.state == "stopped") { Stop("stopped"); return; }
                    if (reply.state != "active" || expected == null
                        || reply.task_id != expected.task_id || reply.epoch != expected.epoch)
                    { Stop("session_unavailable"); return; }
                    health.Confirmed();
                    if (gate.ConnectionInterrupted && gate.RestoreConnection(expected, DesktopContract.Now, recoveryRevision))
                    {
                        connectionInterrupted = false; status.Text = ControlNotice;
                        CompanionDiagnostics.Record("lease", "recovered", expected.task_id);
                    }
                }
                catch (Exception error) when (!shutdown.IsCancellationRequested && CompanionLaunch.TemporaryConnectionFailure(error))
                {
                    // One slow check does not stop an action in flight or end the driver. Only
                    // several unanswered checks in a row are treated as a lost connection.
                    if (health.Missed()) RecoverDesktopConnection(expected, error, "lease");
                    else CompanionDiagnostics.Record("lease", "missed", expected?.task_id, error);
                }
                catch (Exception error)
                {
                    if (exiting || !connected) return;
                    CompanionDiagnostics.Record("lease", "task_stopped", expected?.task_id, error);
                    var current = gate.Grant;
                    if (!exiting && expected != null && current?.task_id == expected.task_id && current?.epoch == expected.epoch)
                        Stop("connection_lost");
                }
                finally { checkingLease = false; if (!exiting) UpdateConnect(); }
            }
        }

        private bool NeedsSignInRefresh => CompanionLaunch.RefreshSignIn(pendingResume, connected, paired, clock.ElapsedMilliseconds - connectedAt);
        private void ShowChat()
        {
            if (exiting) return;
            chat.Present();
            if (!connecting && NeedsSignInRefresh)
            {
                refreshRequested = true;
                UpdateConnect();
            }
        }
        private void UpdateIdleStatus()
        {
            if (connected)
            {
                tray.Text = paired ? "Westy Companion" : CompanionLaunch.SignedOutTooltip;
                if (paired) connect.Visible = false;
            }
            if (connected && !gate.Active && terminal.ActiveCount == 0 && shellCommand == null)
                status.Text = CompanionLaunch.IdleStatus(paired, connectionInterrupted, checksPaused, commands, afterLapse);
        }
        private bool CanConnect => !connecting && !clearingProfile && !polling && !checkingLease && !connectionPolling
            && !shellPolling && !shellCheckingLease && terminalRequests == 0 && !exiting;
        private void UpdateConnect()
        {
            connect.Enabled = CanConnect;
            // A poll in progress when the window opened may have finished sign-in.
            if (!refreshRequested || !CanConnect) return;
            refreshRequested = false;
            if (NeedsSignInRefresh) _ = Connect(automatic: true);
        }
        private void EndConnection(string label)
        {
            if (connected) CompanionDiagnostics.Record("connection", label, ageSeconds: (clock.ElapsedMilliseconds - connectedAt) / 1000);
            else if (connecting) CompanionDiagnostics.Record("connect", label);
            connected = false; paired = false; transport.Disconnect();
        }
        private void Disconnect(string reason, Exception connectError = null)
        {
            disconnectReason = reason;
            // Sign out in this window revokes the pairing; its signed-out page stays readable. A
            // failed Connect (Reconnect pressed on that page) always reports its own reason.
            var signedOut = !connecting && SignedOutPageShowing();
            refreshRequested = false;
            pendingResume = signedOut ? Resume.None : CompanionLaunch.ResumeAfter(reason, paired, connecting, connectError);
            if (!connecting) afterLapse = pendingResume == Resume.Reconnect;
            var label = signedOut ? "revoked" : CompanionDiagnostics.DisconnectClass(reason);
            if (pendingResume == Resume.SignIn) label = "sign_in_needed";
            if (connecting && pendingResume == Resume.Reconnect)
            {
                reconnect.Failed(clock.ElapsedMilliseconds);
                label = "reconnect_failed";
                if (reconnect.Exhausted) { pendingResume = Resume.None; reason = "reconnect_failed"; }
            }
            if (connected || connecting) { EndConnection(label); Stop("connection_lost"); }
            tray.Text = CompanionLaunch.SignedOutTooltip;
            connect.Visible = true; connect.Text = CompanionLaunch.ConnectButton(pendingResume);
            if (signedOut) { web.Visible = true; status.Text = CompanionLaunch.SignedOutMessage; }
            else
            {
                if (web != null) web.Visible = false;
                status.Text = CompanionLaunch.ConnectionMessage(pendingResume == Resume.Reconnect ? reconnect.RetryStatus(clock.ElapsedMilliseconds)
                    : pendingResume == Resume.SignIn ? "sign_in_needed" : reason);
            }
            UpdateConnect();
        }
        private bool SignedOutPageShowing()
        {
            // A chat whose browser process has gone cannot report its page: hide it as before.
            try { return web?.CoreWebView2 != null && CompanionLaunch.KeepsSignedOutPage(disconnectReason, web.CoreWebView2.Source, chatPortal); }
            catch (Exception) { return false; }
        }
        private async Task CheckConnection()
        {
            // Independent of command polling: a running terminal must not prevent
            // current authority/presence checks or connection metadata renewal.
            if (connectionPolling || connecting || exiting) return;
            if (!connected)
            {
                if (pendingResume == Resume.Reconnect && reconnect.Due(clock.ElapsedMilliseconds))
                    await Connect(automatic: true);
                return;
            }
            // Off the default desktop (lock, UAC, screen saver) all computer work stops, as
            // before, but the ordinary signed-in connection and presence continue. Expiry,
            // revocation and integrity failures below still disconnect.
            if (!DesktopEnvironment.IsDefaultDesktop()) Stop("desktop_locked");
            var expected = transport.PairingId; connectionPolling = true;
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
            {
                timeout.CancelAfter(2500);
                try
                {
                    var reply = await transport.Send("connection", new { version = 1 }, timeout.Token);
                    if (exiting || !connected || transport.PairingId != expected) return;
                    if (reply.state == "revoked") { Disconnect("revoked"); return; }
                    paired = reply.state != "pairing"; connectionInterrupted = false; refusedChecks = 0;
                    if (chatNavigationFailed && web?.CoreWebView2 != null)
                    {
                        // Reopen only the fixed GET workspace, never replay a form,
                        // model turn, terminal input or uncertain command.
                        chatNavigationFailed = false; web.CoreWebView2.Navigate(transport.PortalUrl);
                    }
                    UpdateIdleStatus();
                }
                catch(Exception error) when(!shutdown.IsCancellationRequested && CompanionLaunch.TemporaryConnectionFailure(error))
                {
                    // A brief outage does not replace pairing authority or restart a task.
                    // Every command remains inside its original deadline and Stop token.
                    if(!exiting && connected && transport.PairingId==expected)
                    { connectionInterrupted = true; UpdateIdleStatus(); }
                }
                catch (Exception error)
                {
                    if (exiting || !connected || transport.PairingId != expected) return;
                    // A refusal that leaves the pairing itself intact (the sign-in service could
                    // not be read, for example) is checked again like an outage. Computer work
                    // stays refused by the server meanwhile. Only a refusal that lasts two
                    // minutes ends the connection and asks for a new sign-in.
                    if (CompanionLaunch.Scope(error) == FailureScope.Task
                        && ++refusedChecks < CompanionLaunch.RefusedChecksBeforeDisconnect)
                    {
                        connectionInterrupted = true; UpdateIdleStatus();
                        CompanionDiagnostics.Record("connection", "refused", null, error);
                    }
                    else Disconnect(error.Message);
                }
                finally { connectionPolling = false; if (!exiting) UpdateConnect(); }
            }
        }
        private async Task Connect(bool automatic = false)
        {
            // Old poll/lease responses must settle before a fresh pairing can
            // replace the transport. Reconnect never retries an action or grant.
            if (!CanConnect) return;
            if (automatic)
            {
                if (pendingResume != Resume.Reconnect && !NeedsSignInRefresh) return;
                if (!reconnect.Due(clock.ElapsedMilliseconds))
                {
                    // A stale page can still be replaced with the person's own click.
                    if (connected && !paired) { connect.Text = CompanionLaunch.ConnectButton(Resume.SignIn); connect.Visible = true; }
                    return;
                }
                CompanionDiagnostics.Record("connect", "reconnecting");
            }
            else { reconnect.ResetFailures(); afterLapse = false; }
            connecting = true; pendingResume = Resume.None; refreshRequested = false;
            connect.Enabled = false; status.Text = automatic ? CompanionLaunch.ConnectionMessage("reconnecting") : "Connecting…";
            try
            {
                if (connected) EndConnection("ended");
                Stop("connection_lost");
                if (web != null)
                {
                    var previous = web; web = null;
                    chat.Content.Controls.Remove(previous); previous.Dispose();
                }
                await cuaCleanup;
                if (exiting) return;
                await transport.Connect(shutdown.Token);
                if (exiting) return;
                // Offer the newer engine first. A server that does not know it refuses the request
                // as invalid and is then told the first version, exactly as before.
                NativeReply ready;
                try { ready = await transport.Send("cua_ready", new { version = CuaCommand.VersionV2 }, shutdown.Token); serverWaits = true; }
                catch (InvalidOperationException refused) when (refused.Message == "invalid_request")
                {
                    if (exiting) return;
                    serverWaits = false; ready = await transport.Send("cua_ready", new { version = CuaCommand.Version }, shutdown.Token);
                }
                if (exiting) return;
                if (ready.state == "revoked" || ready.state == "expired") throw new InvalidOperationException(ready.state);
                chatFailed = false; chatNavigationFailed = false; disconnectReason = null;
                try { await OpenChat(); if (chatFailed) throw new InvalidOperationException("chat_unavailable"); }
                catch { throw new InvalidOperationException("webview_unavailable"); }
                if (exiting) return;
                if (disconnectReason == "revoked") throw new InvalidOperationException("revoked");
                connectedAt = clock.ElapsedMilliseconds;
                connected = true; paired = false; connectionInterrupted = false; commands = "checking"; refusedChecks = 0;
                if (automatic)
                {
                    reconnect.Connected(connectedAt);
                    CompanionDiagnostics.Record("connect", "reconnected");
                    if (checksPaused) _ = PauseChecks();
                }
                else checksPaused = false;
                connect.Visible = false; UpdateIdleStatus();
            }
            catch (Exception error) { if (!exiting) Disconnect(error.Message, error); }
            finally { connecting = false; if (!exiting) UpdateConnect(); }
        }

        private async Task OpenChat()
        {
            var portal = new Uri(transport.PortalUrl);
            chatPortal = portal.AbsoluteUri;
            var origin = DesktopContract.Origin(portal.AbsoluteUri);
            // A --background start connects before the chat window was ever shown, when it and
            // its panels have no window handles. WinForms would then create the WebView2 control
            // under its message-only parking window, a parent WebView2 documents as never
            // visible. Create the hidden window's own handles first; nothing is shown or focused.
            CreateHandles(chat.Content);
            chat.UseChatSize();
            if (!await chatProfile.OpenAsync(async path =>
            {
                web = new WebView2 { Dock = DockStyle.Fill };
                try
                {
                    chat.Content.Controls.Add(web); web.BringToFront();
                    var environment = await CoreWebView2Environment.CreateAsync(null, path);
                    if (exiting) return;
                    if (!string.Equals(environment.UserDataFolder.TrimEnd(Path.DirectorySeparatorChar), path, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("webview_unavailable");
                    await web.EnsureCoreWebView2Async(environment);
                }
                catch
                {
                    var failed = web; web = null;
                    failed.Dispose();
                    throw;
                }
            })) { chatFailed = true; return; }
            if (exiting) return;
            var currentWeb = web;
            web.CoreWebView2.Settings.AreHostObjectsAllowed = false;
            web.CoreWebView2.Settings.IsWebMessageEnabled = false;
            web.CoreWebView2.Settings.AreDevToolsEnabled = false;
            web.CoreWebView2.Settings.AreDefaultScriptDialogsEnabled = false;
            web.CoreWebView2.Settings.IsPasswordAutosaveEnabled = false;
            web.CoreWebView2.Settings.IsGeneralAutofillEnabled = false;
            web.CoreWebView2.PermissionRequested += (s, e) => e.State = CoreWebView2PermissionState.Deny;
            web.CoreWebView2.DownloadStarting += (s, e) => e.Cancel = true;
            web.CoreWebView2.NewWindowRequested += (s, e) =>
            {
                e.Handled = true;
                // Explicit user gestures can open safe HTTPS links in the system
                // browser. Page scripts cannot silently launch arbitrary protocols.
                if (e.IsUserInitiated && DesktopContract.Origin(e.Uri) != "")
                    Process.Start(new ProcessStartInfo(e.Uri) { UseShellExecute = true });
            };
            ulong? signOutNavigation = null;
            web.CoreWebView2.NavigationStarting += (s, e) =>
            {
                if (DesktopContract.Origin(e.Uri) != origin) { e.Cancel = true; return; }
                if (exiting || !ReferenceEquals(web, currentWeb)) return;
                signOutNavigation = null;
                if (!CompanionLaunch.ShowsSignedOutPage(e.Uri, chatPortal)) return;
                signOutNavigation = e.NavigationId;
                // Sign out wins even if the local expiry arrived first or the page loads slowly.
                pendingResume = Resume.None; refreshRequested = false;
                if (connected) Disconnect("revoked");
                else if (connecting) disconnectReason = "revoked";
            };
            web.CoreWebView2.FrameNavigationStarting += (s, e) => e.Cancel = true;
            web.CoreWebView2.ProcessFailed += (s, e) =>
            {
                if (exiting || !ReferenceEquals(web, currentWeb)) return;
                var failure = CompanionLaunch.ChatProcessFailure(e.ProcessFailedKind.ToString());
                if (failure == "close") { chatFailed = true; if (!connecting) Disconnect("webview_unavailable"); }
                // As after a failed navigation, the next connection check reopens only
                // the fixed workspace. The pairing and any computer work continue.
                else if (failure == "reopen" && !connected) web.Visible = false; // nothing reopens it until Reconnect
                else if (failure == "reopen") { chatNavigationFailed = true; connectionInterrupted = true; UpdateIdleStatus(); }
            };
            web.CoreWebView2.NavigationCompleted += async (s, e) =>
            {
                if (!exiting && ReferenceEquals(web, currentWeb) && e.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled)
                {
                    chatNavigationFailed = !e.IsSuccess;
                    if (chatNavigationFailed) { connectionInterrupted = true; UpdateIdleStatus(); }
                    // The revoked pairing can disconnect before Sign out's page has loaded. Once it
                    // has, show it again with Reconnect, rather than leaving an empty window.
                    else if (!connected && !connecting && SignedOutPageShowing())
                    {
                        pendingResume = Resume.None; refreshRequested = false;
                        connect.Text = CompanionLaunch.ConnectButton(pendingResume);
                        web.Visible = true; status.Text = CompanionLaunch.SignedOutMessage;
                    }
                    if (e.IsSuccess && e.NavigationId == signOutNavigation && !clearingProfile)
                    {
                        var navigation = e.NavigationId;
                        try
                        {
                            var page = currentWeb.CoreWebView2.Source;
                            if (!CompanionLaunch.ShowsSignedOutPage(page, chatPortal)) return;
                            var cookies = await currentWeb.CoreWebView2.CookieManager.GetCookiesAsync(page);
                            var current = ReferenceEquals(web, currentWeb) && navigation == signOutNavigation;
                            var source = current && !exiting ? currentWeb.CoreWebView2.Source : null;
                            if (!CompanionLaunch.ClearSignedOutProfile(chatPortal, page, source, cookies?.Count, current, exiting)) return;
                        }
                        catch (Exception) { return; }
                        signOutNavigation = null;
                        clearingProfile = true;
                        connect.Enabled = false;
                        await chatProfile.ResetAsync(async () =>
                        {
                            try { currentWeb.CoreWebView2.CookieManager.DeleteAllCookies(); }
                            finally { await currentWeb.CoreWebView2.Profile.ClearBrowsingDataAsync(); }
                        });
                        clearingProfile = false;
                        if (!exiting) UpdateConnect();
                    }
                }
            };
            web.CoreWebView2.Navigate(portal.AbsoluteUri);
        }
        // Parent before child, so each handle is created inside its real (hidden) parent.
        private static void CreateHandles(Control control)
        {
            if (control == null || control.IsHandleCreated) return;
            CreateHandles(control.Parent);
            _ = control.Handle;
        }

        private async Task Poll()
        {
            if (!connected || polling || shellPolling || shutdown.IsCancellationRequested) return;
            polling = true;
            DesktopGrant expected = null;
            var deliveringResult = false;
            var again = false;
            try
            {
                if (gate.Grant != null && gate.Grant.expires_at <= DesktopContract.Now) Stop("task_expired");
                if (gate.Active && !DesktopEnvironment.IsDefaultDesktop()) Stop("desktop_locked");
                // Resume only through an exact active lease. A presence response
                // or an old poll cannot restore input after an interruption.
                if (gate.ConnectionInterrupted) return;
                expected = gate.Grant;
                // While a task runs, ask the server to hold this poll until an action is queued
                // or the task changes. The action then starts at once, not on the next tick.
                var wait = serverWaits && gate.Active;
                var asked = Stopwatch.GetTimestamp();
                HeldPoll.Outcome polled;
                holding = wait;
                try { polled = await HeldPoll.Send(data => transport.Send("poll", data, shutdown.Token), wait, HeldPollMilliseconds); }
                finally { holding = false; }
                var reply = polled.Reply;
                if (wait && !polled.Waits)
                {
                    // This server no longer knows the held poll: it was rolled back to an older
                    // release. The plain poll was sent in its place, and is used from now on.
                    serverWaits = false; wait = false;
                    CompanionDiagnostics.Record("poll", "hold_unsupported", expected?.task_id);
                }
                if (exiting || !connected) return;
                health.Confirmed();
                // Ask again at once after a poll the server really held, or one it cut short to
                // say that something changed. A poll that came straight back with nothing leaves
                // the next one to the one-second timer, so a server that is not holding is never
                // asked in a tight loop.
                var held = HeldPoll.AskAgain(wait, reply.again, (Stopwatch.GetTimestamp() - asked) * 1000 / Stopwatch.Frequency, ref shortAgains);
                if (reply.state == "revoked" || reply.state == "expired")
                { Disconnect(reply.state); return; }
                if (reply.state == "stopped") { if (gate.Active) Stop(reply.state); return; }
                if (reply.state != "pairing") paired = true;
                UpdateIdleStatus();
                if (reply.grant != null && !gate.Active && reply.grant.task_id != declinedTask)
                    await Consent(reply.grant);
                if (!gate.CanObserve(DesktopContract.Now)) return;
                expected = gate.Grant;
                if (reply.cua != null)
                {
                    var command = reply.cua;
                    var reason = gate.ClaimCua(command, DesktopContract.Now);
                    CuaResult result;
                    if (reason != null) result = CuaResult.For(command, "refused", reason: reason);
                    else
                    {
                        desktopActionInFlight = true;
                        var dispatched = false;
                        // Stop and exit only. The time limits below are separate, so a call that
                        // ran out of time is never mistaken for one the person stopped.
                        using (var stopped = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token, desktopCancellation.Token))
                        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopped.Token))
                        {
                            deadline.CancelAfter(TimeSpan.FromSeconds(Math.Max(1, Math.Min(55, command.expires_at - DesktopContract.Now))));
                            try
                            {
                                await cuaCleanup;
                                if (!gate.Matches(expected)) return;
                                var active = await ReadyCua(expected, deadline.Token);
                                if (!gate.Matches(expected)) return;
                                dispatched = true;
                                var outcome = await CuaStep.Run(active, command, command.expires_at - DesktopContract.Now, stopped.Token);
                                // A driver that did not answer was ended with its call. The next
                                // call starts a fresh one; nothing is sent again.
                                if (outcome.DriverLost)
                                {
                                    CompanionDiagnostics.Record("cua", outcome.Result.state == "unknown" ? "action_interrupted" : "read_failed", expected.task_id);
                                    if (ReferenceEquals(cua, active)) { cua = null; active.Dispose(); }
                                }
                                result = outcome.Result;
                            }
                            catch (Exception error)
                            {
                                CompanionDiagnostics.Record("cua", dispatched ? "action_interrupted" : "runtime_unavailable", expected.task_id, error);
                                if (!dispatched && cua != null) { var failed = cua; cua = null; await EndCua(failed, expected.task_id); }
                                result = CuaResult.For(command, dispatched ? "unknown" : "refused",
                                    reason: dispatched ? "cua_interrupted" : "cua_runtime_unavailable");
                            }
                        }
                    }
                    // No replay after Stop, loss of authority or an uncertain RPC.
                    if (!gate.Matches(expected)) return;
                    deliveringResult = true;
                    await SendForPairing("cua_result", result.Wire(), shutdown.Token);
                    if (result.state == "unknown") Stop("result_unknown");
                    // The next action can be queued any moment now: wait for it on the server.
                    held = wait; shortAgains = 0;
                }
                else if (reply.LegacyDesktopRequested)
                {
                    // Old tools cannot be translated into new targets or guessed
                    // Cua tokens. The server/model must use the advertised engine.
                    Stop("session_unavailable");
                    status.Text = "This task needs the current computer tools. Westy can start a fresh task.";
                }
                // Reached only when this poll ended without an error or an early return.
                again = held;
            }
            catch (Exception) when (expected != null && !gate.Matches(expected))
            {
                // An asynchronous result/read can return after Stop or
                // server completion. It cannot replace the grant or log us out.
                if (!exiting && connected && deliveringResult)
                    status.Text = "Computer control stopped. An action receipt could not be delivered; it has not been retried.";
            }
            catch (Exception error) when (!shutdown.IsCancellationRequested && CompanionLaunch.TaskEndReason(error) != null)
            {
                // The server replaced this task, or Windows left the default desktop,
                // before its reply was delivered. End only this task, as the lease and
                // desktop checks do. The pairing and signed-in chat stay connected.
                if (!exiting && expected != null && gate.Matches(expected)) Stop(CompanionLaunch.TaskEndReason(error));
                if (!exiting && deliveringResult)
                    status.Text = "Computer control stopped. An action receipt could not be delivered; it has not been retried.";
            }
            catch (Exception error) when (!shutdown.IsCancellationRequested && CompanionLaunch.TemporaryConnectionFailure(error))
            {
                // A result that could not be delivered is final for its action, as before. An
                // idle poll that went unanswered is one missed check, like a missed lease.
                if (deliveringResult || desktopActionInFlight || health.Missed())
                    RecoverDesktopConnection(expected, error, deliveringResult ? "result" : "poll");
                else CompanionDiagnostics.Record("poll", "missed", expected?.task_id, error);
            }
            catch (Exception error) when (!shutdown.IsCancellationRequested && CompanionLaunch.Scope(error) == FailureScope.Task)
            {
                // The server refused this request and the pairing itself is still good: a policy
                // or preference changed, the computer is busy, or the sign-in service could not
                // be read. End only this task. The signed-in chat stays connected, so the person
                // is not sent back through Reconnect and sign-in.
                CompanionDiagnostics.Record(deliveringResult ? "result" : "poll", "refused", expected?.task_id, error);
                if (!exiting && expected != null && gate.Matches(expected)) Stop("session_unavailable");
                if (!exiting && deliveringResult)
                    status.Text = "Computer control stopped. An action receipt could not be delivered; it has not been retried.";
            }
            catch (Exception error)
            {
                if (!exiting && connected) Disconnect(error.Message);
            }
            finally
            {
                desktopActionInFlight = false; polling = false; if (!exiting) UpdateConnect();
                // Only a poll that ended without an error asks again here; every failure path
                // above leaves the next poll to the timer.
                if (again && !exiting && connected && gate.Active && !shutdown.IsCancellationRequested)
                    SynchronizationContext.Current?.Post(async _ => await Poll(), null);
            }
        }

        // The driver for this task: the one started when the task was activated, or a new one.
        private async Task<CuaMcpClient> ReadyCua(DesktopGrant expected, CancellationToken cancellation)
        {
            var active = cua;
            // A driver started at activation that failed to start is replaced now, so this first
            // action gets a working driver and is not refused for a start it never asked for.
            if (active != null && CuaStep.StartFailed(cuaReady)) { cua = null; active.Dispose(); active = null; }
            if (active == null)
            {
                // Publish ownership before the first await so Stop/exit can end even a starting driver.
                cua = active = CuaMcpClient.Start(expected);
                cuaReady = active.Initialize(cancellation);
            }
            // A driver started at activation is still bound by this call's own time limit.
            var ready = cuaReady;
            using (var waiting = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                if (await Task.WhenAny(ready, Task.Delay(Timeout.Infinite, waiting.Token)) != ready)
                    throw new OperationCanceledException(cancellation);
                waiting.Cancel();
            }
            await ready;
            return active;
        }

        // Start the driver as soon as the task is authorized, so the first action does not wait
        // for it. A failure here is not reported: the first action starts the driver again and
        // reports that outcome as before.
        private void WarmCua(DesktopGrant grant)
        {
            try
            {
                var client = CuaMcpClient.Start(grant);
                cua = client; cuaReady = client.Initialize(desktopCancellation.Token);
                _ = cuaReady.ContinueWith(t => { var observed = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
            }
            catch (Exception error) { CompanionDiagnostics.Record("cua", "runtime_unavailable", grant.task_id, error); }
        }

        private void RecoverDesktopConnection(DesktopGrant expected, Exception error, string operation)
        {
            if (exiting || expected != null && !gate.Matches(expected)) return;
            CompanionDiagnostics.Record(operation, desktopActionInFlight ? "action_interrupted" : "connection_interrupted", expected?.task_id, error);
            connectionInterrupted = true;
            // Never resume a partially delivered action or replay its result.
            // Only presence/poll failures take the recoverable path.
            if (desktopActionInFlight) { Stop("connection_lost"); return; }
            if (gate.InterruptConnection(expected))
            {
                var owned = cua; cua = null;
                if (owned != null) cuaCleanup = EndCua(owned, expected.task_id);
                status.Text = "Connection interrupted. Westy is checking this task's connection. Take control or Stop remains available.";
            }
            else UpdateIdleStatus();
        }

        private async Task Consent(DesktopGrant grant)
        {
            if (!grant.Valid(DesktopContract.Now)) throw new InvalidOperationException("invalid_grant");
            if (grant.contract != DesktopContract.ControlVersion || checksPaused || !DesktopEnvironment.IsDefaultDesktop())
            {
                declinedTask = grant.task_id;
                await SendForPairing("decline", new { task_id = grant.task_id, epoch = grant.epoch }, shutdown.Token);
                return;
            }
            await cuaCleanup;
            var activated = await SendForPairing("activate", new { task_id = grant.task_id, epoch = grant.epoch }, shutdown.Token);
            if (activated.state != "active" || exiting || !connected || checksPaused) return;
            desktopCancellation = new CancellationTokenSource();
            gate.StartAuthorizedTask(grant, DesktopContract.Now);
            health.Confirmed(); lastLeaseCheck = 0;
            WarmCua(grant);
            bar.Controlling = true;
            bar.Text = "Westy is working on your requested task"; bar.Show(); chat.StopControl.Visible = true;
            status.Text = ControlNotice;
        }

        private async Task EndCua(CuaMcpClient owned, string task)
        {
            endingCua = owned;
            var clean = false;
            try { clean = await owned.End().ConfigureAwait(false); }
            finally
            {
                try { owned.Dispose(); }
                finally { Interlocked.CompareExchange(ref endingCua, null, owned); }
            }
            if (!clean)
            {
                CompanionDiagnostics.Record("cua", "cleanup_unconfirmed", task);
                if (!exiting && !bar.IsDisposed && bar.IsHandleCreated)
                    try { bar.BeginInvoke(new Action(() => {
                        if (!exiting && connected && !gate.Active)
                            status.Text = "Computer control stopped. Driver cleanup could not be confirmed; interrupted actions have not been repeated.";
                    })); } catch (InvalidOperationException) { }
            }
        }

        private void Stop(string reason)
        {
            if (sessionEnding)
            {
                Try(() => gate.Stop(reason));
                Try(() => shellCancellation?.Cancel());
                Try(terminal.Stop);
                Try(() => desktopCancellation?.Cancel());
                return;
            }
            // Task completion, a lost receipt or a connection error is not a
            // user choice to pause every future computer request.
            if (CompanionLaunch.PausesNewWork(reason))
            {
                checksPaused = true;
                if (connected) _ = PauseChecks();
            }
            gate.Stop(reason);
            if (!CompanionLaunch.StopsAllWork(reason)) return;
            // Hide immediately, even while cancelled terminal requests settle.
            // Their delayed UI callbacks must not bring the bar/glow back.
            controlPresentationGeneration++;
            bar.Hide(); chat.StopControl.Visible = false;
            terminal.Stop();
            if(shellCommand != null)
            {
                shellCancellation?.Cancel();
                _ = StopShell(shellCommand);
            }
        }
        private async Task PauseChecks()
        { try { await SendForPairing("shell_pause",new { },shutdown.Token); } catch { } }
        private async Task StopShell(ShellCommand command)
        { try { await SendForPairing("shell_stop", new { action_id=command.action_id, fingerprint=command.fingerprint }, shutdown.Token); } catch { } }
        private async Task RefuseShell(NativeShellRefusalException refusal)
        {
            var confirmed=false;
            try
            {
                var reply=await SendForPairing("shell_refuse",new { action_id=refusal.ActionId,fingerprint=refusal.Fingerprint,reason=refusal.Reason },shutdown.Token);
                confirmed=reply.state=="refused"||reply.state=="cancelled";
            }
            catch { /* Receipt loss never repeats the command or the refusal request. */ }
            if(!exiting && connected)status.Text=confirmed?"The computer check was not executed because its request could not be validated. Westy has the saved refusal."
                :"The computer check could not be validated. Check its saved status; it has not been retried.";
        }
        private async Task CheckShellLease()
        {
            if(shellCheckingLease || shellCommand == null || shutdown.IsCancellationRequested)return;
            if(!DesktopEnvironment.IsDefaultDesktop()){Stop("session_unavailable");return;}
            var current=shellCommand; shellCheckingLease=true;
            using(var deadline=CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
            {
                deadline.CancelAfter(2000);
                try
                {
                    var lease=await SendForPairing("shell_lease",new { action_id=current.action_id,fingerprint=current.fingerprint },deadline.Token);
                    if(ReferenceEquals(current,shellCommand) && lease.state!="claimed" && lease.state!="running")shellCancellation?.Cancel();
                }
                catch { if(ReferenceEquals(current,shellCommand))shellCancellation?.Cancel(); }
                finally { shellCheckingLease=false; if (!exiting) UpdateConnect(); }
            }
        }
        private async Task<TerminalReply> SendTerminal(string operation, object data, CancellationToken cancellation)
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                deadline.CancelAfter(3000);
                var result = await transport.Send(operation, data, deadline.Token);
                return result.Terminal ?? throw new InvalidOperationException("terminal_response_invalid");
            }
        }
        private void PresentTerminalPhase(int generation, string phase)
        {
            if (exiting || generation != controlPresentationGeneration) return;
            if (phase == "claimed" || phase == "running")
            {
                bar.Text = "Westy is working on this computer"; bar.Show(); chat.StopControl.Visible = true;
                status.Text = "Westy is running a command as your Windows user. You can stop at any time.";
            }
            else status.Text = phase == "completed" ? "The command returned. Westy is reviewing its output."
                : "The command stopped. Westy will check its recorded outcome before continuing.";
        }
        private async Task PollTerminal()
        {
            if (!connected || !paired || terminalPolling || terminalRequests >= 20 || shellPolling || PollBusy || checkingLease || shutdown.IsCancellationRequested
                || !DesktopEnvironment.IsDefaultDesktop()) return;
            terminalPolling = true;
            terminalRequests++;
            var presentationGeneration = controlPresentationGeneration;
            var pollingReleased = false;
            Action releasePolling = () => { if (!pollingReleased) { pollingReleased = true; terminalPolling = false; } };
            var legacy = false;
            try
            {
                var state = await terminal.RunOnce((grant, effect) =>
                {
                    var accepted = sessionWatcher.Review(() => TerminalApprovalDialog.Review(chat, grant, effect));
                    shutdown.Token.ThrowIfCancellationRequested();
                    return Task.FromResult(accepted && !checksPaused && DesktopEnvironment.IsDefaultDesktop());
                }, (grant, phase) =>
                {
                    // A claimed process now has its own runtime/receipt lease. The
                    // next timer may claim independent work while it keeps running.
                    if (phase == "claimed") releasePolling();
                    PresentTerminalPhase(presentationGeneration, phase);
                }, shutdown.Token, evidenceOnly: checksPaused);
                legacy = state == "unsupported" || state == "idle";
                commands = state == "unsupported" ? "unavailable" : "ready";
            }
            catch { if (!exiting) commands = "unavailable"; }
            finally
            {
                releasePolling(); terminalRequests--;
                if (!exiting && !gate.Active && terminalRequests == 0) { bar.Hide(); chat.StopControl.Visible = false; }
                if (!exiting) UpdateConnect();
                if (!exiting) UpdateIdleStatus();
            }
            if (legacy && !checksPaused && terminalRequests == 0) await PollShell();
        }
        private async Task PollShell()
        {
            if(!connected || checksPaused || shellPolling || PollBusy || checkingLease || shutdown.IsCancellationRequested||!DesktopEnvironment.IsDefaultDesktop())return;
            shellPolling=true;
            ShellCommand candidate=null;var journalAttempted=false;
            try
            {
                var reply=await SendForPairing("shell_poll",new { policy_version=ShellPolicy.Version,clock_version=1 },shutdown.Token);
                if(reply.shell==null || exiting || !connected)return;
                var command=reply.shell;candidate=command;
                if(command.Deadline==null)throw new InvalidOperationException("native_clock_invalid");
                shellPolicy.Validate(command,DesktopContract.Now);
                if(command.session_id!=transport.PairingId)throw new InvalidOperationException("shell_pairing_changed");
                if(checksPaused||!DesktopEnvironment.IsDefaultDesktop()){await StopShell(command);return;}
                shellCommand=command;
                using(var cancellation=CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
                {
                    shellCancellation=cancellation;
                    try {
                    command.Deadline.Require(command.expires_at);
                    cancellation.CancelAfter(command.Deadline.RemainingMilliseconds);
                    bar.Text="Westy is investigating this computer";bar.Show();chat.StopControl.Visible=true;
                    status.Text="Westy is running computer checks. You can stop at any time.";
                    var approved=false;
                    if(command.approval_required)
                    {
                        if(gate.Active)gate.BeginHumanReview();
                        try { approved=sessionWatcher.Review(() => ShellApprovalDialog.Review(chat,command)); }
                        finally { if(gate.Active)gate.EndHumanReview(); }
                        if(exiting)return;
                        if(!approved){await StopShell(command);return;}
                    }
                    cancellation.Token.ThrowIfCancellationRequested();
                    shellPolicy.Validate(command,DesktopContract.Now);
                    journalAttempted=true;
                    if(!shellJournal.Claim(command))throw new InvalidOperationException("shell_already_claimed");
                    // Never repeat this start after a lost response. The durable local claim already exists.
                    var start=await SendForPairing("shell_start",new { action_id=command.action_id,fingerprint=command.fingerprint,approved },cancellation.Token);
                    if(start.state!="running")throw new InvalidOperationException("shell_start_refused");
                    var result=await new ShellExecutor(shellPolicy).Execute(command,cancellation.Token);
                    if(exiting)return;
                    // Only the result is sent here. No retry can execute the script again.
                    await SendForPairing("shell_finish",new { action_id=command.action_id,fingerprint=command.fingerprint,result },shutdown.Token);
                    status.Text=result.state=="completed"?"Computer check returned. Westy is reviewing the result.":"The command stopped; its outcome needs review.";
                    } finally { shellCancellation=null; }
                }
            }
            catch(NativeShellRefusalException refusal)
            { await RefuseShell(refusal); }
            catch(Exception error)
            {
                if(exiting)return;
                var refusal=!journalAttempted&&candidate!=null?NativeShellRefusalException.Correlate(candidate.action_id,candidate.fingerprint,
                    candidate.session_id,transport.PairingId,NativeShellRefusalException.SafeReason(error)):null;
                if(refusal!=null)await RefuseShell(refusal);
                else
                {
                    if(shellCommand!=null)await StopShell(shellCommand);
                    if(!exiting && connected)status.Text="Computer work could not be confirmed. Check its saved status; it has not been retried.";
                }
            }
            finally
            {
                shellCommand=null;shellCancellation=null;shellPolling=false;
                if(!exiting && !gate.Active){bar.Hide();chat.StopControl.Visible=false;UpdateConnect();}
                else if(!exiting){bar.Text="Westy is working on your requested task";UpdateConnect();}
            }
        }
        private async Task ReportStop(DesktopGrant previous, string reason)
        {
            try { await SendForPairing("stop", new { task_id = previous.task_id, epoch = previous.epoch, reason }, shutdown.Token); }
            catch { /* Local Stop already took effect. The server lease expires independently. */ }
        }
        private void SessionSwitch(object sender, SessionSwitchEventArgs e)
        {
            if (exiting) return;
            frontera.ConsoleChanged();
            if (e.Reason == SessionSwitchReason.SessionLock || e.Reason == SessionSwitchReason.SessionLogoff
                || e.Reason == SessionSwitchReason.ConsoleDisconnect || e.Reason == SessionSwitchReason.RemoteDisconnect)
            {
                if (!bar.IsDisposed && bar.IsHandleCreated)
                    try { bar.BeginInvoke(new Action(() => Stop("desktop_locked"))); }
                    catch (InvalidOperationException) { gate.Stop("desktop_locked"); }
            }
        }

        private void FronteraDisplayChanged(object sender, EventArgs e) => frontera.ConsoleChanged();

        private void FronteraPowerMode(object sender, PowerModeChangedEventArgs e)
        {
            if (e.Mode == PowerModes.Suspend) frontera.SetSuspended(true);
            else if (e.Mode == PowerModes.Resume) frontera.SetSuspended(false);
        }
        private void EndSession()
        {
            if (exiting) return;
            sessionEnding = true;
            ExitThread();
        }

        private void StopTimers()
        {
            foreach (var item in new[] { inventoryTimer, timer, leaseTimer, shellTimer, launchTimer, connectionTimer })
            {
                Try(item.Stop);
                Try(item.Dispose);
            }
        }

        private void StopForExit()
        {
            Try(() => Stop("companion_closed"));
            Try(shutdown.Cancel);
        }

        protected override void ExitThreadCore()
        {
            if (exiting) return;
            exiting = true; pendingResume = Resume.None; refreshRequested = false;
            Try(frontera.Dispose);
            Try(() => SystemEvents.PowerModeChanged -= FronteraPowerMode);
            Try(() => SystemEvents.DisplaySettingsChanged -= FronteraDisplayChanged);
            if (sessionEnding)
            {
                var grant = gate.Grant;
                var shell = shellCommand;
                Try(() => SessionEnd.Exit(() => { StopTimers(); bar.Hide(); }, web, () => (int?)web?.CoreWebView2?.BrowserProcessId,
                    StopForExit, chatProfile, cua ?? endingCua, cua == null || cuaReady.Status == TaskStatus.RanToCompletion,
                    cuaCleanup, token => Farewell(transport.Send, grant, shell?.action_id, shell?.fingerprint, token)));
            }
            else
            {
                StopTimers();
                StopForExit();
            }
            Try(() => EndConnection("ended"));
            if (!sessionEnding) Try(() => cuaCleanup.GetAwaiter().GetResult());
            Try(terminal.Dispose);
            Try(() => SystemEvents.SessionSwitch -= SessionSwitch);
            Try(() => tray.Visible = false);
            Try(tray.Dispose);
            Try(bar.Dispose);
            if (!sessionEnding)
            {
                Try(chat.Close);
                Try(() => web?.Dispose());
                Try(chatProfile.Dispose);
            }
            Try(transport.Dispose);
            Try(sessionWatcher.Dispose);
            Try(base.ExitThreadCore);
        }
    }

}
