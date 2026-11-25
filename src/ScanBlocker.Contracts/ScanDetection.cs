namespace ScanBlocker.Contracts;

/// <summary>
/// Represents a scan detection produced by the detection engine.
/// This contract does not authorize firewall enforcement.
/// </summary>
public sealed record ScanDetection
{
    /// <summary>
    /// Gets the unique identifier assigned to this detection.
    /// </summary>
    public required Guid DetectionId { get; init; }

    /// <summary>
    /// Gets the UTC timestamp at which the detection was produced.
    /// </summary>
    public required DateTimeOffset DetectedAtUtc { get; init; }

    /// <summary>
    /// Gets the UTC timestamp of the first event in the detection window.
    /// </summary>
    public required DateTimeOffset WindowStartUtc { get; init; }

    /// <summary>
    /// Gets the UTC timestamp of the last event in the detection window.
    /// </summary>
    public required DateTimeOffset WindowEndUtc { get; init; }

    /// <summary>
    /// Gets the source IPv4 or IPv6 address in normalized textual form.
    /// Host names and CIDR ranges are not valid values.
    /// </summary>
    public required string SourceAddress { get; init; }

    /// <summary>
    /// Gets the destination IPv4 or IPv6 address in normalized textual form.
    /// Host names and CIDR ranges are not valid values.
    /// </summary>
    public required string DestinationAddress { get; init; }

    /// <summary>
    /// Gets the transport protocol shared by the aggregated events.
    /// </summary>
    public required TransportProtocol Protocol { get; init; }

    /// <summary>
    /// Gets the trusted service protocol of the scan when the detection was
    /// produced by a trusted service (see <see cref="TrustedProtocols"/>).
    /// Null when the detection did not identify such a service.
    /// </summary>
    public TrustedProtocol? TrustedProtocol { get; init; }

    /// <summary>
    /// Gets the total number of matching events in the detection window.
    /// </summary>
    public required long EventCount { get; init; }

    /// <summary>
    /// Gets the number of distinct destination ports observed
    /// for this source, destination, and protocol.
    /// </summary>
    public required int DistinctDestinationPortCount { get; init; }

    /// <summary>
    /// Gets the stable identifier of the detection policy that matched.
    /// </summary>
    public required string PolicyId { get; init; }

    /// <summary>
    /// Gets the human-readable explanation of the detection.
    /// This text must not be interpreted as an executable command.
    /// </summary>
    public required string Reason { get; init; }
}
