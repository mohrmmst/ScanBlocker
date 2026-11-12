namespace ScanBlocker.Contracts;

/// <summary>
/// Requests an inbound firewall operation.
/// The receiving service must independently authenticate,
/// authorize, and validate the request.
/// </summary>
public sealed record FirewallBlockRequest
{
    public required Guid RequestId { get; init; }

    public required Guid DetectionId { get; init; }

    public required DateTimeOffset CreatedAtUtc { get; init; }

    public required string SourceAddress { get; init; }

    /// <summary>
    /// Null requests all local addresses, subject to service policy.
    /// </summary>
    public string? DestinationAddress { get; init; }

    public required TransportProtocol Protocol { get; init; }

    /// <summary>
    /// Both port boundaries must be specified together.
    /// Both being null requests all ports for the selected protocol.
    /// </summary>
    public ushort? LocalPortFrom { get; init; }

    public ushort? LocalPortTo { get; init; }

    public required BlockType BlockType { get; init; }

    /// <summary>
    /// Required for temporary blocks and null for permanent blocks.
    /// Expiration is enforced by the service, not by this contract.
    /// </summary>
    public DateTimeOffset? ExpiresAtUtc { get; init; }

    /// <summary>
    /// The service must restrict operations to rules it owns.
    /// A matching rule name alone does not establish ownership.
    /// </summary>
    public required string RuleName { get; init; }

    /// <summary>
    /// Untrusted audit label, not an authenticated caller identity.
    /// </summary>
    public required string RequestedBy { get; init; }

    public bool IsRemoval { get; init; }
}
