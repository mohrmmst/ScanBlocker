namespace ScanBlocker.Contracts;

public enum FirewallOperationStatus
{
    Unknown = 0,
    Applied = 1,
    AlreadySatisfied = 2,
    Simulated = 3,
    Skipped = 4,
    Rejected = 5,
    Failed = 6
}
