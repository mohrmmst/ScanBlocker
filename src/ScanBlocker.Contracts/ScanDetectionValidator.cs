using System.Net;
using System.Net.Sockets;

namespace ScanBlocker.Contracts;

/// <summary>
/// Validates scan detection data without performing I/O or authorization.
/// Returns the first validation failure.
/// </summary>
public static class ScanDetectionValidator
{
    private const int MaximumPolicyIdLength = 128;
    private const int MaximumReasonLength = 2048;
    private const int MaximumDistinctPortCount = 65536;

    public static ContractValidationResult Validate(
        ScanDetection? detection)
    {
        if (detection is null)
        {
            return ContractValidationResult.Failure(
                "Detection.Required",
                "A detection is required.");
        }

        if (detection.DetectionId == Guid.Empty)
        {
            return ContractValidationResult.Failure(
                "Detection.IdRequired",
                "The detection identifier must not be empty.");
        }

        if (!IsNormalizedIpAddress(detection.SourceAddress))
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidSourceAddress",
                "The source must be a normalized IPv4 or IPv6 address without a scope identifier.");
        }

        if (!IsNormalizedIpAddress(detection.DestinationAddress))
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidDestinationAddress",
                "The destination must be a normalized IPv4 or IPv6 address without a scope identifier.");
        }

        if (detection.Protocol is not
            (TransportProtocol.Tcp or TransportProtocol.Udp))
        {
            return ContractValidationResult.Failure(
                "Detection.UnsupportedProtocol",
                "Only TCP and UDP detections are supported.");
        }

        if (detection.TrustedProtocol is not null &&
            !Enum.IsDefined(detection.TrustedProtocol.Value))
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidTrustedProtocol",
                "The trusted protocol is not a defined protocol value.");
        }

        if (!IsSpecifiedUtc(detection.DetectedAtUtc) ||
            !IsSpecifiedUtc(detection.WindowStartUtc) ||
            !IsSpecifiedUtc(detection.WindowEndUtc))
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidTimestamp",
                "All timestamps must be specified with a zero UTC offset.");
        }

        if (detection.WindowStartUtc > detection.WindowEndUtc)
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidWindow",
                "The window start must not follow the window end.");
        }

        if (detection.WindowEndUtc > detection.DetectedAtUtc)
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidDetectionTime",
                "The detection timestamp must not precede the window end.");
        }

        if (detection.EventCount <= 0)
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidEventCount",
                "The event count must be positive.");
        }

        if (detection.DistinctDestinationPortCount < 1 ||
            detection.DistinctDestinationPortCount > MaximumDistinctPortCount)
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidPortCount",
                "The distinct destination port count must be between 1 and 65536.");
        }

        if (detection.DistinctDestinationPortCount > detection.EventCount)
        {
            return ContractValidationResult.Failure(
                "Detection.InconsistentCounts",
                "The distinct destination port count must not exceed the event count.");
        }

        if (!IsValidPolicyId(detection.PolicyId))
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidPolicyId",
                "The policy identifier must contain 1 to 128 ASCII letters, digits, periods, underscores, or hyphens.");
        }

        if (!IsValidReason(detection.Reason))
        {
            return ContractValidationResult.Failure(
                "Detection.InvalidReason",
                "The reason must contain 1 to 2048 characters without control characters or surrounding whitespace.");
        }

        return ContractValidationResult.Success;
    }

    private static bool IsSpecifiedUtc(DateTimeOffset value)
    {
        return value != default && value.Offset == TimeSpan.Zero;
    }

    private static bool IsNormalizedIpAddress(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > 45 ||
            value.Contains('%'))
        {
            return false;
        }

        if (!IPAddress.TryParse(value, out IPAddress? address))
        {
            return false;
        }

        if (address.AddressFamily is not
            (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            return false;
        }

        return string.Equals(
            value,
            address.ToString(),
            StringComparison.Ordinal);
    }

    private static bool IsValidPolicyId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > MaximumPolicyIdLength)
        {
            return false;
        }

        foreach (char character in value)
        {
            bool allowed = character is
                >= 'a' and <= 'z' or
                >= 'A' and <= 'Z' or
                >= '0' and <= '9' or
                '.' or '_' or '-';

            if (!allowed)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidReason(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > MaximumReasonLength ||
            !string.Equals(value, value.Trim(), StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char character in value)
        {
            if (char.IsControl(character))
            {
                return false;
            }
        }

        return true;
    }
}
