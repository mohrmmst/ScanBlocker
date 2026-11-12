using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Validates the correlation between a removal request and its result.
///
/// Does not authenticate the sender, authorize operations, verify
/// firewall state, detect replay, or guarantee persistent completion.
/// </summary>
public static class FirewallBlockRemovalResultValidator
{
    /// <summary>
    /// Determines whether a result matches the expected request.
    ///
    /// Returns false if either argument is null or either identifier
    /// does not match.
    /// </summary>
    public static bool MatchesRequest(
        FirewallBlockRemovalRequest? request,
        FirewallBlockRemovalResult? result)
    {
        if (request is null || result is null)
        {
            return false;
        }

        return request.RequestId == result.RequestId
            && request.BlockId == result.BlockId;
    }

    /// <summary>
    /// Requires the result to match the expected request.
    ///
    /// A successful check establishes identifier correlation only.
    /// It does not mean that removal succeeded.
    /// </summary>
    /// <exception cref="ArgumentNullException">
    /// The request or result is null.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// The result does not match the expected request.
    /// </exception>
    public static void ValidateAndThrow(
        FirewallBlockRemovalRequest request,
        FirewallBlockRemovalResult result)
    {
        if (request is null)
        {
            throw new ArgumentNullException(nameof(request));
        }

        if (result is null)
        {
            throw new ArgumentNullException(nameof(result));
        }

        if (result.RequestId != request.RequestId)
        {
            throw new ArgumentException(
                "The result request identifier does not match the expected request.",
                nameof(result));
        }

        if (result.BlockId != request.BlockId)
        {
            throw new ArgumentException(
                "The result block identifier does not match the expected block.",
                nameof(result));
        }
    }
}
