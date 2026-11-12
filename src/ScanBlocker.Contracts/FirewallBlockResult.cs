namespace ScanBlocker.Contracts;

public sealed record FirewallBlockResult
{
    public required Guid RequestId { get; init; }

    public required DateTimeOffset CompletedAtUtc { get; init; }

    public required EnforcementMode EffectiveMode { get; init; }

    public required FirewallOperationStatus Status { get; init; }

    public bool Succeeded => Status is
        FirewallOperationStatus.Applied or
        FirewallOperationStatus.AlreadySatisfied or
        FirewallOperationStatus.Simulated;

    public bool ChangeApplied =>
        Status == FirewallOperationStatus.Applied;

    public string? RuleName { get; init; }

    public string? ErrorCode { get; init; }

    public required string Message { get; init; }
}
