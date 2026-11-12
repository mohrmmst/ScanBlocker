using System;
using System.Net;
using System.Net.Sockets;

namespace ScanBlocker.Contracts
{
    /// <summary>
    /// Evaluates a single whitelist entry against a source address without
    /// performing any authorization decision, I/O, logging, or firewall changes.
    ///
    /// IMPORTANT SEMANTIC NOTE: a <c>false</c> return value means the inputs or the
    /// whitelist entry could not be evaluated (invalid). It must NOT be interpreted
    /// as "no whitelist exemption exists". Callers need an explicit error policy for
    /// the <paramref name="errorCode"/> result (e.g. fail-open vs fail-closed).
    /// </summary>
    public static class WhitelistEntryMatcher
    {
        /// <summary>
        /// Attempts to match a source address against a whitelist entry as of
        /// <paramref name="nowUtc"/>.
        /// </summary>
        /// <param name="entry">The whitelist entry to evaluate (may be null).</param>
        /// <param name="sourceAddress">The source address string to test (may be null/malformed).</param>
        /// <param name="nowUtc">Current UTC time; must be a valid non-default UTC instant.</param>
        /// <param name="isMatch">
        /// True if the entry validly matches the source address; false otherwise.
        /// Only meaningful when the method returns true.
        /// </param>
        /// <param name="errorCode">
        /// Validation/parse error code when the method returns false; null otherwise.
        /// </param>
        /// <returns>
        /// True when the evaluation completed successfully (matched or not matched);
        /// false when inputs were invalid and the match result is undetermined.
        /// </returns>
        public static bool TryMatch(
            WhitelistEntry? entry,
            string? sourceAddress,
            DateTimeOffset nowUtc,
            out bool isMatch,
            out string? errorCode)
        {
            isMatch = false;
            errorCode = null;

            // The clock must be a real, non-default UTC instant.
            if (nowUtc == default || nowUtc.Offset != TimeSpan.Zero)
            {
                errorCode = "WhitelistMatch.InvalidReferenceTime";
                return false;
            }

            if (entry is null)
            {
                errorCode = "WhitelistMatch.EntryRequired";
                return false;
            }

            // Strict, canonical parse of the source address. Rejects mapped IPv4,
            // scope IDs, zone indices, brackets, whitespace, and non-canonical text.
            if (!TryParseSource(sourceAddress, out IPAddress? source))
            {
                errorCode = "WhitelistMatch.InvalidSourceAddress";
                return false;
            }

            // Validate the whole entry (shape, CIDR, expiry consistency, etc.).
            ContractValidationResult validation = WhitelistEntryValidator.Validate(entry, nowUtc);
            if (!validation.IsValid)
            {
                errorCode = validation.ErrorCode ?? "WhitelistMatch.InvalidEntry";
                return false;
            }

            // Defensive re-parse of the CIDR even though validation succeeded.
            if (!IpNetwork.TryParse(entry.NetworkCidr, out IpNetwork? network) || network is null)
            {
                errorCode = "WhitelistMatch.InvalidNetwork";
                return false;
            }

            // Disabled entries never match, but that is a successful evaluation.
            if (!entry.IsEnabled)
            {
                return true;
            }

            // Expired entries never match, but that is a successful evaluation.
            if (entry.ExpiresAtUtc.HasValue && entry.ExpiresAtUtc.Value <= nowUtc)
            {
                return true;
            }

            // Use '!' (null-forgiving operator) because TryParseSource ensures 'source' is non-null if returning true.
            isMatch = network.Contains(source!);
            return true;
        }

        /// <summary>
        /// Strictly parses a source address string. Handles null and malformed input
        /// by returning false. Only plain IPv4 or IPv6 addresses are accepted:
        /// no IPv4-mapped IPv6, no scope/zone IDs, no brackets, no surrounding or
        /// embedded whitespace, and the text must be the canonical IPAddress.ToString()
        /// form (ordinal comparison, max 45 characters).
        /// </summary>
        private static bool TryParseSource(string? sourceAddress, out IPAddress? source)
        {
            source = null;

            if (string.IsNullOrWhiteSpace(sourceAddress))
            {
                return false;
            }

            if (sourceAddress.Length > 45)
            {
                return false;
            }

            // Reject whitespace anywhere, brackets, scope/zone separators, and '%' escapes.
            foreach (char c in sourceAddress)
            {
                if (char.IsWhiteSpace(c) || c == '[' || c == ']' || c == '%')
                {
                    return false;
                }
            }

            if (!IPAddress.TryParse(sourceAddress, out IPAddress? parsed))
            {
                return false;
            }

            AddressFamily family = parsed.AddressFamily;
            if (family != AddressFamily.InterNetwork && family != AddressFamily.InterNetworkV6)
            {
                return false;
            }

            // Reject IPv4-mapped IPv6 (::ffff:a.b.c.d) and any scoped IPv6.
            if (family == AddressFamily.InterNetworkV6)
            {
                if (parsed.IsIPv4MappedToIPv6 || parsed.ScopeId != 0)
                {
                    return false;
                }
            }

            // Require canonical round-trip text form.
            if (!string.Equals(parsed.ToString(), sourceAddress, StringComparison.Ordinal))
            {
                return false;
            }

            source = parsed;
            return true;
        }
    }
}
