using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Creates and parses canonical names for managed firewall rules.
/// A valid name alone does not prove ownership or authorize changes.
/// </summary>
public static class FirewallRuleIdentity
{
    public const string RuleNamePrefix = "ScanBlocker.Block.";

    private const int IdentifierLength = 32;

    /// <summary>
    /// Creates a canonical rule name from a non-empty block identifier.
    /// </summary>
    public static string CreateRuleName(Guid blockId)
    {
        if (blockId == Guid.Empty)
        {
            throw new ArgumentException(
                "The block identifier must not be empty.",
                nameof(blockId));
        }

        return string.Concat(
            RuleNamePrefix,
            blockId.ToString("N"));
    }

    /// <summary>
    /// Parses an exact canonical rule name.
    /// Rejects alternate casing, whitespace, empty identifiers,
    /// additional characters, and alternate GUID formats.
    /// </summary>
    public static bool TryParseRuleName(
        string? ruleName,
        out Guid blockId)
    {
        blockId = Guid.Empty;

        if (ruleName is null)
        {
            return false;
        }

        int expectedLength = RuleNamePrefix.Length + IdentifierLength;

        if (ruleName.Length != expectedLength)
        {
            return false;
        }

        if (!ruleName.StartsWith(
                RuleNamePrefix,
                StringComparison.Ordinal))
        {
            return false;
        }

        string identifier = ruleName.Substring(RuleNamePrefix.Length);

        if (!Guid.TryParseExact(identifier, "N", out Guid parsedId))
        {
            return false;
        }

        if (parsedId == Guid.Empty)
        {
            return false;
        }

        string canonicalName = CreateRuleName(parsedId);

        if (!string.Equals(
                ruleName,
                canonicalName,
                StringComparison.Ordinal))
        {
            return false;
        }

        blockId = parsedId;
        return true;
    }
}
