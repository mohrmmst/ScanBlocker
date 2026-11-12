using System.Net;
using System.Net.Sockets;

namespace ScanBlocker.Contracts;

/// <summary>
/// Validates request data without authorizing or executing an operation.
/// </summary>
public static class FirewallBlockRequestValidator
{
    private const string RuleNamePrefix = "ScanBlocker-";

    public static ContractValidationResult Validate(
        FirewallBlockRequest? request,
        DateTimeOffset nowUtc)
    {
        if (!IsSpecifiedUtc(nowUtc))
        {
            return Fail(
                "Request.InvalidReferenceTime",
                "The reference time must be specified in UTC.");
        }

        if (request is null)
        {
            return Fail(
                "Request.Required",
                "A firewall request is required.");
        }

        if (request.RequestId == Guid.Empty)
        {
            return Fail(
                "Request.IdRequired",
                "The request identifier must not be empty.");
        }

        if (request.DetectionId == Guid.Empty)
        {
            return Fail(
                "Request.DetectionIdRequired",
                "The detection identifier must not be empty.");
        }

        if (!IsSpecifiedUtc(request.CreatedAtUtc) ||
            request.CreatedAtUtc > nowUtc)
        {
            return Fail(
                "Request.InvalidCreationTime",
                "The creation time must be UTC and not in the future.");
        }

        if (!IsValidRuleName(request.RuleName))
        {
            return Fail(
                "Request.InvalidRuleName",
                "The rule name must use the ScanBlocker- prefix and allowed ASCII characters, with a maximum length of 128.");
        }

        if (!IsValidAuditLabel(request.RequestedBy))
        {
            return Fail(
                "Request.InvalidRequestedBy",
                "The caller label must contain 1 to 128 characters without control characters or surrounding whitespace.");
        }

        IPAddress? sourceAddress = ParseNormalizedAddress(
            request.SourceAddress);

        if (sourceAddress is null)
        {
            return Fail(
                "Request.InvalidSourceAddress",
                "The source must be a normalized IP address without a scope identifier.");
        }

        if (request.DestinationAddress is not null)
        {
            IPAddress? destinationAddress = ParseNormalizedAddress(
                request.DestinationAddress);

            if (destinationAddress is null)
            {
                return Fail(
                    "Request.InvalidDestinationAddress",
                    "The destination must be null or a normalized IP address without a scope identifier.");
            }

            if (sourceAddress.AddressFamily != destinationAddress.AddressFamily)
            {
                return Fail(
                    "Request.AddressFamilyMismatch",
                    "Source and destination must use the same address family.");
            }
        }

        if (request.Protocol is not
            (TransportProtocol.Tcp or TransportProtocol.Udp))
        {
            return Fail(
                "Request.UnsupportedProtocol",
                "Only TCP and UDP are supported.");
        }

        if (request.LocalPortFrom.HasValue != request.LocalPortTo.HasValue)
        {
            return Fail(
                "Request.IncompletePortRange",
                "Both port boundaries must be specified or both must be null.");
        }

        if (request.LocalPortFrom is ushort firstPort &&
            request.LocalPortTo is ushort lastPort &&
            firstPort > lastPort)
        {
            return Fail(
                "Request.InvalidPortRange",
                "The first port must not exceed the last port.");
        }

        if (request.BlockType is not
            (BlockType.None or BlockType.Temporary or BlockType.Permanent))
        {
            return Fail(
                "Request.InvalidBlockType",
                "The block type is not supported.");
        }

        if (request.ExpiresAtUtc is DateTimeOffset suppliedExpiry &&
            !IsSpecifiedUtc(suppliedExpiry))
        {
            return Fail(
                "Request.InvalidExpirationTime",
                "The expiration time must be specified in UTC.");
        }

        if (request.IsRemoval)
        {
            return ContractValidationResult.Success;
        }

        if (request.BlockType == BlockType.None)
        {
            return Fail(
                "Request.BlockTypeRequired",
                "Creation and update require a temporary or permanent block.");
        }

        if (request.BlockType == BlockType.Temporary)
        {
            if (request.ExpiresAtUtc is not DateTimeOffset expiresAtUtc)
            {
                return Fail(
                    "Request.ExpirationRequired",
                    "A temporary block requires an expiration time.");
            }

            if (expiresAtUtc <= nowUtc)
            {
                return Fail(
                    "Request.ExpirationNotInFuture",
                    "A temporary block must expire after the reference time.");
            }
        }

        if (request.BlockType == BlockType.Permanent &&
            request.ExpiresAtUtc is not null)
        {
            return Fail(
                "Request.UnexpectedExpiration",
                "A permanent block must not have an expiration time.");
        }

        return ContractValidationResult.Success;
    }

    private static bool IsSpecifiedUtc(DateTimeOffset value)
    {
        return value != default && value.Offset == TimeSpan.Zero;
    }

    private static IPAddress? ParseNormalizedAddress(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > 45 ||
            value.Contains('%'))
        {
            return null;
        }

        if (!IPAddress.TryParse(value, out IPAddress? address))
        {
            return null;
        }

        if (address.AddressFamily is not
            (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            return null;
        }

        return string.Equals(
            value,
            address.ToString(),
            StringComparison.Ordinal)
            ? address
            : null;
    }

    private static bool IsValidRuleName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > 128 ||
            !value.StartsWith(RuleNamePrefix, StringComparison.Ordinal) ||
            value.Length == RuleNamePrefix.Length)
        {
            return false;
        }

        foreach (char character in value)
        {
            if (character is not
                (>= 'a' and <= 'z' or
                 >= 'A' and <= 'Z' or
                 >= '0' and <= '9' or
                 '.' or '_' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidAuditLabel(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > 128 ||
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

    private static ContractValidationResult Fail(
        string code,
        string message)
    {
        return ContractValidationResult.Failure(code, message);
    }
}
