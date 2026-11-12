using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Represents a whitelist entry in an authorized policy snapshot.
///
/// This data contract performs no validation, I/O, authentication,
/// authorization, or firewall operations.
/// </summary>
public sealed record WhitelistEntry
{
    /// <summary>
    /// Gets the persistent, non-empty identifier of this entry.
    /// The trusted policy-management component assigns this value.
    /// </summary>
    public required Guid EntryId { get; init; }

    /// <summary>
    /// Gets the canonical IPv4 or IPv6 network in CIDR notation.
    /// Host bits must be zero.
    /// </summary>
    public required string NetworkCidr { get; init; }

    /// <summary>
    /// Gets the documented justification for this exemption.
    /// </summary>
    public required string Reason { get; init; }

    /// <summary>
    /// Gets the audit label of the principal that created this entry.
    ///
    /// This value is not proof of identity. The trusted service must
    /// derive it from the authenticated caller rather than trusting
    /// a label supplied by the desktop application.
    /// </summary>
    public required string CreatedBy { get; init; }

    /// <summary>
    /// Gets the creation timestamp with a zero UTC offset.
    /// The trusted service assigns this value.
    /// </summary>
    public required DateTimeOffset CreatedAtUtc { get; init; }

    /// <summary>
    /// Gets the exclusive expiration timestamp with a zero UTC offset.
    ///
    /// Null means no scheduled expiration. Allowing such entries
    /// requires a separate authorization and policy decision.
    /// </summary>
    public DateTimeOffset? ExpiresAtUtc { get; init; }

    /// <summary>
    /// Gets whether this entry is enabled.
    ///
    /// Entries are disabled by default. Enabling an entry does not
    /// bypass structural validation, expiration, or authorization.
    /// </summary>
    public bool IsEnabled { get; init; } = false;
}
