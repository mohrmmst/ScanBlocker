using System;
using System.Globalization;

namespace ScanBlocker.Contracts;

/// <summary>
/// Structural validation for <c>WhitelistEntry</c>-shaped inputs. Expired entries are
/// still structurally valid; expiry handling is not this validator's concern.
/// </summary>
public static class WhitelistEntryValidator
{
    public const int MaxReasonLength = 1024;
    public const int MaxCreatedByLength = 256;

    private const string CodeNullEntry = "WL_ENTRY_NULL";
    private const string CodeEmptyId = "WL_ENTRY_ID_EMPTY";
    private const string CodeInvalidNetwork = "WL_ENTRY_NETWORK_INVALID";
    private const string CodeReasonInvalid = "WL_ENTRY_REASON_INVALID";
    private const string CodeCreatedByInvalid = "WL_ENTRY_CREATEDBY_INVALID";
    private const string CodeCreatedAtInvalid = "WL_ENTRY_CREATEDAT_INVALID";
    private const string CodeExpiresAtInvalid = "WL_ENTRY_EXPIRESAT_INVALID";
    private const string CodeNowInvalid = "WL_NOW_INVALID";

    // EntryId: Guid, NetworkCidr: string, Reason: string, CreatedBy: string,
    // CreatedAtUtc: DateTimeOffset, ExpiresAtUtc: DateTimeOffset?
    public static ContractValidationResult Validate(WhitelistEntry? entry, DateTimeOffset nowUtc)
    {
        if (nowUtc.Offset != TimeSpan.Zero)
        {
            return ContractValidationResult.Failure(CodeNowInvalid, "nowUtc must be a UTC (zero offset) timestamp and not default.");
        }

        if (nowUtc == default)
        {
            return ContractValidationResult.Failure(CodeNowInvalid, "nowUtc must be a UTC (zero offset) timestamp and not default.");
        }

        if (entry is null)
        {
            return ContractValidationResult.Failure(CodeNullEntry, "Whitelist entry must not be null.");
        }

        if (entry.EntryId == Guid.Empty)
        {
            return ContractValidationResult.Failure(CodeEmptyId, "EntryId must not be empty.");
        }

        if (!IpNetwork.TryParse(entry.NetworkCidr, out _))
        {
            return ContractValidationResult.Failure(CodeInvalidNetwork, "NetworkCidr must be a canonical CIDR network (IPv4 or IPv6).");
        }

        if (!IsValidTextField(entry.Reason, MaxReasonLength))
        {
            return ContractValidationResult.Failure(CodeReasonInvalid, $"Reason must be 1..{MaxReasonLength} UTF-16 code units, trimmed, with no control/format/unassigned characters and at least one non-whitespace, non-combining-mark character.");
        }

        if (!IsValidTextField(entry.CreatedBy, MaxCreatedByLength))
        {
            return ContractValidationResult.Failure(CodeCreatedByInvalid, $"CreatedBy must be 1..{MaxCreatedByLength} UTF-16 code units, trimmed, with no control/format/unassigned characters and at least one non-whitespace, non-combining-mark character.");
        }

        if (entry.CreatedAtUtc.Offset != TimeSpan.Zero || entry.CreatedAtUtc == default)
        {
            return ContractValidationResult.Failure(CodeCreatedAtInvalid, "CreatedAtUtc must be a UTC (zero offset) timestamp and not default.");
        }

        if (entry.CreatedAtUtc > nowUtc)
        {
            return ContractValidationResult.Failure(CodeCreatedAtInvalid, "CreatedAtUtc must not be in the future.");
        }

        if (entry.ExpiresAtUtc is DateTimeOffset expires)
        {
            if (expires.Offset != TimeSpan.Zero)
            {
                return ContractValidationResult.Failure(CodeExpiresAtInvalid, "ExpiresAtUtc must be a UTC (zero offset) timestamp when present.");
            }

            if (expires <= entry.CreatedAtUtc)
            {
                return ContractValidationResult.Failure(CodeExpiresAtInvalid, "ExpiresAtUtc, when present, must be later than CreatedAtUtc.");
            }
        }

        return ContractValidationResult.Success;
    }

    private static bool IsValidTextField(string? text, int maxLength)
    {
        if (string.IsNullOrEmpty(text) || text.Length > maxLength)
        {
            return false;
        }

        if (text[0].IsWhiteSpaceChar() || text[^1].IsWhiteSpaceChar())
        {
            return false;
        }

        bool hasMeaningfulChar = false;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];

            // No unpaired / invalid surrogates.
            if (char.IsSurrogate(c))
            {
                if (i + 1 >= text.Length || !char.IsSurrogatePair(c, text[i + 1]))
                {
                    return false;
                }

                int scalar = char.ConvertToUtf32(c, text[i + 1]);
                if (IsDisallowedCategory(scalar))
                {
                    return false;
                }

                if (!IsWhitespaceOrCombining(scalar))
                {
                    hasMeaningfulChar = true;
                }

                i++; // consume low surrogate
                continue;
            }

            if (IsDisallowedCategory(c))
            {
                return false;
            }

            if (!IsWhitespaceOrCombining(c))
            {
                hasMeaningfulChar = true;
            }
        }

        return hasMeaningfulChar;
    }

    private static bool IsDisallowedCategory(int codePoint)
    {
        var category = CharUnicodeInfo.GetUnicodeCategory(codePoint);
        return category is UnicodeCategory.Control
            or UnicodeCategory.Format
            or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator
            or UnicodeCategory.OtherNotAssigned;
    }

    private static bool IsWhitespaceOrCombining(int codePoint)
    {
        var category = CharUnicodeInfo.GetUnicodeCategory(codePoint);
        return category is UnicodeCategory.SpaceSeparator
            or UnicodeCategory.Control // e.g. tab/newline count as whitespace; already rejected anyway
            or UnicodeCategory.NonSpacingMark
            or UnicodeCategory.SpacingCombiningMark
            or UnicodeCategory.EnclosingMark;
    }
}

internal static class CharExtensions
{
    public static bool IsWhiteSpaceChar(this char c) => char.IsWhiteSpace(c);
}
