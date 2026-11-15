using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public sealed class WorkerSupervisorTests
{
    [Fact]
    public async Task WorkerFailureCancelsPeersAndEscapesToServiceRecovery()
    {
        var peerStopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await Assert.ThrowsAsync<IOException>(() => WorkerSupervisor.RunAsync([
            async ct => { try { await Task.Delay(Timeout.Infinite, ct); } finally { peerStopped.SetResult(); } },
            ct => Task.FromException(new IOException("test failure"))
        ], CancellationToken.None));
        Assert.True(peerStopped.Task.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task UnexpectedNormalWorkerExitIsNotReportedAsHealthy()
    {
        await Assert.ThrowsAsync<IOException>(() => WorkerSupervisor.RunAsync([
            ct => Task.CompletedTask,
            ct => Task.Delay(Timeout.Infinite, ct)
        ], CancellationToken.None));
    }

    [Fact]
    public async Task RequestedStopIsClean()
    {
        using var stop = new CancellationTokenSource();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var run = WorkerSupervisor.RunAsync([async ct => {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, ct);
        }], stop.Token);
        await started.Task;
        stop.Cancel();
        await run;
    }
}
