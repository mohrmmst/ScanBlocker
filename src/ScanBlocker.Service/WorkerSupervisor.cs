namespace ScanBlocker.Service;

public static class WorkerSupervisor
{
    public static async Task RunAsync(IEnumerable<Func<CancellationToken, Task>> workers, CancellationToken ct)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var tasks = workers.Select(worker => Task.Run(() => worker(lifetime.Token), CancellationToken.None)).ToArray();
        var completed = await Task.WhenAny(tasks);
        lifetime.Cancel();
        try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(15)); }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        if (ct.IsCancellationRequested) return;
        await completed;
        throw new IOException("A monitoring worker stopped unexpectedly.");
    }
}
