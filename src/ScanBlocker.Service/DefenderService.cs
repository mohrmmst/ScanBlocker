using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

namespace ScanBlocker.Service;

public sealed class ManagedBlock
{
    public required string Ip { get; set; }
    public required Guid Id { get; set; }
    public DateTimeOffset CreatedUtc { get; set; }
    public DateTimeOffset ExpiresUtc { get; set; }
    public string Reason { get; set; } = "";
    public bool Pending { get; set; }
}

public sealed class DefenderSnapshot
{
    public string Health { get; set; } = "Starting";
    public DateTimeOffset LastPollUtc { get; set; }
    public string LastError { get; set; } = "";
    public DefenderSettings Settings { get; set; } = new();
    public List<ManagedBlock> Blocks { get; set; } = [];
    public List<PrivateScanAlert> Alerts { get; set; } = [];
    public List<string> Events { get; set; } = [];
}

public sealed record PrivateScanAlert(string Ip, DateTimeOffset DetectedUtc, int DistinctPorts, int Attempts, int DeniedPorts);

public sealed class PanelRequest
{
    public string Action { get; set; } = "status";
    public string? Ip { get; set; }
    public DefenderSettings? Settings { get; set; }
}

public sealed class PanelResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public DefenderSnapshot? Snapshot { get; set; }
}

public sealed class DefenderService
{
    public const string Name = "ScanBlockerDefender";
    public const string Pipe = "ScanBlockerControl";
    private const string Group = "Inbound Port Scan Defender";
    private static readonly string DataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ScanBlocker");
    private static readonly string SettingsPath = Path.Combine(DataDir, "settings.json");
    private static readonly string StatePath = Path.Combine(DataDir, "service-state.json");
    private static readonly string AlertsPath = Path.Combine(DataDir, "private-alerts.json");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<string> _events = [];
    private Dictionary<string, ManagedBlock> _blocks = new(StringComparer.Ordinal);
    private Dictionary<string, PrivateScanAlert> _alerts = new(StringComparer.Ordinal);
    private DefenderSettings _settings = new();
    private ScanPolicy _policy = new(new DefenderSettings());
    private ScanPolicy _privateSlowPolicy = new(new DefenderSettings(), 900);
    private long _lastRecordId;
    private DateTimeOffset _lastPoll;
    private string _error = "";

    public async Task RunAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(DataDir);
        _settings = Load<DefenderSettings>(SettingsPath) ?? new DefenderSettings();
        _settings.Validate();
        _blocks = Load<Dictionary<string, ManagedBlock>>(StatePath) ?? new(StringComparer.Ordinal);
        _alerts = Load<Dictionary<string, PrivateScanAlert>>(AlertsPath) ?? new(StringComparer.Ordinal);
        _policy = new ScanPolicy(_settings);
        _privateSlowPolicy = new ScanPolicy(_settings, 900);
        try
        {
            await EnableAuditingAsync(ct);
            AddEvent("Service started with WFP Security auditing enabled.");
        }
        catch (Exception ex) { SetError("WFP auditing: " + ex.Message); }
        try
        {
            _lastRecordId = GetLatestRecordId();
            foreach (var item in ReadEvents(0, ct, recentOnly: true).OrderBy(x => x.RecordId))
                if (item.RecordId <= _lastRecordId && IPAddress.TryParse(item.Source, out var source) && ScanPolicy.IsPrivateIpv4(source))
                {
                    var finding = _privateSlowPolicy.Observe(item);
                    if (finding is not null) RecordPrivateAlert(finding);
                }
        }
        catch (Exception ex) { SetError("Event log startup: " + ex.Message); }
        await Task.WhenAll(PollLoopAsync(ct), PipeLoopAsync(ct));
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        do
        {
            try
            {
                await _gate.WaitAsync(ct);
                try
                {
                    await ReconcilePendingAsync(ct);
                    await ExpireAsync(ct);
                    var incoming = ReadEvents(_lastRecordId, ct);
                    foreach (var item in incoming.OrderBy(x => x.RecordId))
                    {
                        if (item.RecordId <= _lastRecordId) continue;
                        _lastRecordId = item.RecordId;
                        if (_blocks.ContainsKey(item.Source)) continue;
                        var finding = _policy.Observe(item);
                        if (IPAddress.TryParse(item.Source, out var source) && ScanPolicy.IsPrivateIpv4(source))
                            finding ??= _privateSlowPolicy.Observe(item);
                        if (finding is not null)
                        {
                            if (IPAddress.TryParse(finding.Ip, out var address) && ScanPolicy.IsPrivateIpv4(address))
                                RecordPrivateAlert(finding);
                            else await BlockAsync(finding, ct);
                        }
                    }
                    _policy.Sweep(DateTimeOffset.UtcNow);
                    _privateSlowPolicy.Sweep(DateTimeOffset.UtcNow);
                    _lastPoll = DateTimeOffset.UtcNow;
                    if (!_error.StartsWith("WFP auditing:", StringComparison.Ordinal)) _error = "";
                }
                finally { _gate.Release(); }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { SetError("Monitoring: " + ex.Message); }
            try { if (!await timer.WaitForNextTickAsync(ct)) break; }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
        } while (!ct.IsCancellationRequested);
    }

    private async Task ReconcilePendingAsync(CancellationToken ct)
    {
        foreach (var block in _blocks.Values.Where(x => x.Pending).ToArray())
        {
            await RemoveRuleAsync(block, ct);
            _blocks.Remove(block.Ip);
            try { Save(StatePath, _blocks); }
            catch { _blocks[block.Ip] = block; throw; }
            AddEvent("Recovered interrupted block operation for " + block.Ip);
        }
    }

    private async Task ExpireAsync(CancellationToken ct)
    {
        foreach (var block in _blocks.Values.Where(x => x.ExpiresUtc <= DateTimeOffset.UtcNow).ToArray())
            await UnblockAsync(block, ct);
    }

    private void RecordPrivateAlert(ScanFinding finding)
    {
        var now = DateTimeOffset.UtcNow;
        if (_alerts.TryGetValue(finding.Ip, out var previous) && (now - previous.DetectedUtc).TotalSeconds < 60) return;
        _alerts[finding.Ip] = new PrivateScanAlert(finding.Ip, now, finding.DistinctPorts, finding.Attempts, finding.DeniedPorts);
        if (_alerts.Count > 100) _alerts.Remove(_alerts.MinBy(x => x.Value.DetectedUtc).Key);
        Save(AlertsPath, _alerts);
        AddEvent($"PRIVATE SCAN ALERT {finding.Ip}: {finding.DistinctPorts} ports, {finding.Attempts} attempts, {finding.DeniedPorts} denied ports");
    }

    private async Task BlockAsync(ScanFinding finding, CancellationToken ct, bool manualPrivate = false)
    {
        if (!IPAddress.TryParse(finding.Ip, out var ip) ||
            !(ScanPolicy.IsPublicIpv4(ip) || manualPrivate && ScanPolicy.IsPrivateIpv4(ip)) ||
            _settings.Whitelist.Any(x => IpRange.TryParse(x, out var range) && range.Contains(ip)))
            throw new InvalidOperationException("The address is not eligible for blocking.");
        var block = new ManagedBlock
        {
            Ip = ip.ToString(), Id = Guid.NewGuid(), CreatedUtc = DateTimeOffset.UtcNow,
            ExpiresUtc = BlockExpiry.FromMinutes(DateTimeOffset.UtcNow, _settings.BlockMinutes),
            Reason = $"{finding.DistinctPorts} ports, {finding.Attempts} attempts, {finding.DeniedPorts} denied ports",
            Pending = true
        };
        string rule = "ScanBlocker.Block." + block.Id.ToString("N");
        string command = "$ErrorActionPreference='Stop'; New-NetFirewallRule -Name '" + rule +
            "' -DisplayName 'IPSD - " + block.Ip + "' -Group '" + Group +
            "' -Direction Inbound -Action Block -RemoteAddress '" + block.Ip +
            "' -Profile Any -Protocol Any -Enabled True | Out-Null";
        // Persist the intended rule before touching the firewall, so interruption can be recovered.
        _blocks.Add(block.Ip, block);
        try { Save(StatePath, _blocks); }
        catch { _blocks.Remove(block.Ip); throw; }
        try
        {
            await RunPowerShellAsync(command, ct);
            block.Pending = false;
            Save(StatePath, _blocks);
        }
        catch (Exception failure)
        {
            block.Pending = true;
            try
            {
                // Do not use a cancelled request token for rollback.
                await RemoveRuleAsync(block, CancellationToken.None);
                _blocks.Remove(block.Ip);
                try { Save(StatePath, _blocks); }
                catch { _blocks[block.Ip] = block; throw; }
            }
            catch (Exception cleanup)
            {
                throw new AggregateException("Block operation failed; pending firewall cleanup will be retried.", failure, cleanup);
            }
            throw;
        }
        AddEvent($"BLOCK {block.Ip}: {block.Reason}; " +
            (block.ExpiresUtc == DateTimeOffset.MaxValue ? "until manually removed" : $"expires {block.ExpiresUtc:u}"));
    }

    private async Task UnblockAsync(ManagedBlock block, CancellationToken ct)
    {
        await RemoveRuleAsync(block, ct);
        _blocks.Remove(block.Ip);
        Save(StatePath, _blocks);
        AddEvent("UNBLOCK " + block.Ip);
    }

    private static async Task RemoveRuleAsync(ManagedBlock block, CancellationToken ct)
    {
        string rule = "ScanBlocker.Block." + block.Id.ToString("N");
        string command = "$ErrorActionPreference='Stop'; $r=Get-NetFirewallRule -Name '" + rule +
            "' -ErrorAction SilentlyContinue; if ($r) { if ($r.Group -ne '" + Group +
            "' -or $r.DisplayName -ne 'IPSD - " + block.Ip +
            "' -or $r.Action -ne 'Block') { throw 'Rule mismatch' }; " +
            "Remove-NetFirewallRule -Name '" + rule + "' -ErrorAction Stop; " +
            "if (Get-NetFirewallRule -Name '" + rule +
            "' -ErrorAction SilentlyContinue) { throw 'Rule remains after removal' } }";
        await RunPowerShellAsync(command, ct);
    }

    private const string ScanEventFilter = "EventID=5156 or EventID=5157 or EventID=5152";

    private static long GetLatestRecordId()
    {
        var query = new EventLogQuery("Security", PathType.LogName,
            "*[System[(" + ScanEventFilter + ")]]") { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        using var last = reader.ReadEvent();
        return last?.RecordId ?? 0;
    }

    private static List<TrafficEvent> ReadEvents(long afterId, CancellationToken ct, bool recentOnly = false)
    {
        string filter = "*[System[(" + ScanEventFilter + ") and EventRecordID > " +
            afterId.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            (recentOnly ? " and TimeCreated[timediff(@SystemTime) <= 900000]" : "") + "]]";
        var query = new EventLogQuery("Security", PathType.LogName, filter) { ReverseDirection = recentOnly };
        using var reader = new EventLogReader(query);
        var result = new List<TrafficEvent>();
        for (int count = 0; count < 5000; count++)
        {
            ct.ThrowIfCancellationRequested();
            using var record = reader.ReadEvent();
            if (record is null) break;
            long id = record.RecordId ?? 0;
            if (id <= afterId) continue;
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                var xml = XDocument.Parse(record.ToXml());
                foreach (var data in xml.Descendants().Where(x => x.Name.LocalName == "Data"))
                {
                    string? name = (string?)data.Attribute("Name");
                    if (name is not null) fields[name] = data.Value;
                }
            }
            catch (System.Xml.XmlException) { /* Record ID still advances. */ }
            string source = fields.GetValueOrDefault("SourceAddress") ?? "";
            int port = int.TryParse(fields.GetValueOrDefault("DestPort"), out int parsedPort) ? parsedPort : 0;
            string direction = fields.GetValueOrDefault("Direction") ?? "";
            string protocol = fields.GetValueOrDefault("Protocol") ?? "";
            if (direction != "%%14592" && !direction.Contains("Inbound", StringComparison.OrdinalIgnoreCase) ||
                protocol is not ("6" or "TCP"))
                port = 0;
            result.Add(new TrafficEvent(id, new DateTimeOffset(record.TimeCreated ?? DateTime.UtcNow),
                source, port, record.Id));
        }
        return result;
    }

    private static async Task<string> RunPowerShellAsync(string command, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-EncodedCommand");
        psi.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(command)));
        using var process = Process.Start(psi) ?? throw new IOException("PowerShell could not start.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(90));
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
        Task<string> stderr = process.StandardError.ReadToEndAsync(timeout.Token);
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw;
        }
        string result = await stdout;
        string error = await stderr;
        if (process.ExitCode != 0) throw new IOException("PowerShell: " + error.Trim()[..Math.Min(300, error.Trim().Length)]);
        return result.Trim();
    }

    private static async Task EnableAuditingAsync(CancellationToken ct)
    {
        // GUIDs are stable across localized Windows installations.
        foreach (string id in new[]
        {
            "{0CCE9225-69AE-11D9-BED3-505054503030}",
            "{0CCE9226-69AE-11D9-BED3-505054503030}"
        })
        {
            var psi = new ProcessStartInfo("auditpol.exe")
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            psi.ArgumentList.Add("/set");
            psi.ArgumentList.Add("/subcategory:" + id);
            psi.ArgumentList.Add("/success:enable");
            psi.ArgumentList.Add("/failure:enable");
            using var process = Process.Start(psi) ?? throw new IOException("auditpol could not start.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            Task<string> output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            Task<string> error = process.StandardError.ReadToEndAsync(timeout.Token);
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                throw;
            }
            if (process.ExitCode != 0) throw new IOException((await error) + " " + (await output));
        }
    }

    private async Task PipeLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var server = CreatePipe();
                await server.WaitForConnectionAsync(ct);
                await ServeClientAsync(server, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                SetError("Control pipe: " + ex.Message);
                try { await Task.Delay(TimeSpan.FromSeconds(5), ct); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            }
        }
    }

    private static NamedPipeServerStream CreatePipe()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(Pipe, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
    }

    private async Task ServeClientAsync(NamedPipeServerStream stream, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(180));
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, timeout.Token);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 1 or > 65536) return;
        byte[] payload = new byte[length];
        await stream.ReadExactlyAsync(payload, timeout.Token);
        // A pipe client cannot be impersonated reliably before it has sent data.
        bool authorized = false;
        stream.RunAsClient(() =>
        {
            using var identity = WindowsIdentity.GetCurrent();
            authorized = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || identity.IsSystem;
        });
        if (!authorized) return;
        PanelRequest? request = JsonSerializer.Deserialize<PanelRequest>(payload, Json);
        PanelResponse response = await HandleAsync(request, timeout.Token);
        byte[] serialized = JsonSerializer.SerializeToUtf8Bytes(response, Json);
        if (serialized.Length > 65536) throw new IOException("Response exceeds pipe limit.");
        BinaryPrimitives.WriteInt32LittleEndian(header, serialized.Length);
        await stream.WriteAsync(header, timeout.Token);
        await stream.WriteAsync(serialized, timeout.Token);
        await stream.FlushAsync(timeout.Token);
    }

    private async Task<PanelResponse> HandleAsync(PanelRequest? request, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            switch (request?.Action)
            {
                case "status": return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "settings" when request.Settings is not null:
                    request.Settings.Validate();
                    Save(SettingsPath, request.Settings);
                    _settings = request.Settings;
                    _policy = new ScanPolicy(_settings);
                    _privateSlowPolicy = new ScanPolicy(_settings, 900);
                    AddEvent("Detection settings updated.");
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "unblock" when request.Ip is not null && _blocks.TryGetValue(request.Ip, out var block):
                    await UnblockAsync(block, ct);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "allowPrivate" when request.Ip is not null && _alerts.TryGetValue(request.Ip, out var allowedAlert):
                    var updatedSettings = PrivateAllowlist.Add(_settings, allowedAlert.Ip);
                    Save(SettingsPath, updatedSettings);
                    _settings = updatedSettings;
                    _policy = new ScanPolicy(_settings);
                    _privateSlowPolicy = new ScanPolicy(_settings, 900);
                    _alerts.Remove(allowedAlert.Ip);
                    Save(AlertsPath, _alerts);
                    AddEvent("WHITELIST " + allowedAlert.Ip);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "blockPrivate" when request.Ip is not null && _alerts.TryGetValue(request.Ip, out var alert):
                    if (_blocks.ContainsKey(alert.Ip)) return new PanelResponse { Message = "Address is already blocked." };
                    await BlockAsync(new ScanFinding(alert.Ip, alert.DistinctPorts, alert.Attempts, alert.DeniedPorts), ct, manualPrivate: true);
                    _alerts.Remove(alert.Ip);
                    Save(AlertsPath, _alerts);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                default: return new PanelResponse { Message = "Invalid action or block not found." };
            }
        }
        catch (Exception ex) { return new PanelResponse { Message = ex.Message }; }
        finally { _gate.Release(); }
    }

    private DefenderSnapshot Snapshot() => new()
    {
        Health = _error.Length == 0 ? "Monitoring" : "Degraded",
        LastError = _error, LastPollUtc = _lastPoll, Settings = _settings,
        Blocks = _blocks.Values.OrderByDescending(x => x.CreatedUtc).Take(100).ToList(),
        Alerts = _alerts.Values.OrderByDescending(x => x.DetectedUtc).Take(100).ToList(),
        Events = _events.TakeLast(40).Reverse().ToList()
    };

    private void AddEvent(string message)
    {
        string line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}  {message}";
        _events.Add(line);
        if (_events.Count > 200) _events.RemoveAt(0);
        Log(line);
    }

    private void SetError(string message)
    {
        _error = message;
        AddEvent("ERROR " + message);
    }

    public static void Log(string message)
    {
        try
        {
            Directory.CreateDirectory(DataDir);
            File.AppendAllText(Path.Combine(DataDir, "service.log"), message + Environment.NewLine);
        }
        catch { /* Logging must not stop firewall cleanup. */ }
    }

    private static T? Load<T>(string path) => File.Exists(path)
        ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), Json) : default;

    private static void Save<T>(string path, T value)
    {
        string temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(value, Json));
        if (File.Exists(path)) File.Replace(temp, path, null);
        else File.Move(temp, path);
    }
}
