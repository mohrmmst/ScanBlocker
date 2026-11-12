using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Represents the immutable lifetime of a firewall block.
///
/// This type does not read the system clock, schedule cleanup,
/// persist state, or modify firewall rules.
/// </summary>
public sealed class BlockLifetime
{
    private BlockLifetime(
        DateTimeOffset createdAtUtc,
        DateTimeOffset? expiresAtUtc)
    {
        CreatedAtUtc = createdAtUtc;
        ExpiresAtUtc = expiresAtUtc;
    }

    /// <summary>
    /// Gets the creation timestamp with a zero UTC offset.
    /// </summary>
    public DateTimeOffset CreatedAtUtc { get; }

    /// <summary>
    /// Gets the exclusive expiration timestamp with a zero UTC offset.
    /// Null indicates a permanent block.
    /// </summary>
    public DateTimeOffset? ExpiresAtUtc { get; }

    /// <summary>
    /// Gets whether the block has no scheduled expiration.
    /// </summary>
    public bool IsPermanent => ExpiresAtUtc is null;

    /// <summary>
    /// Creates a temporary lifetime with an explicit expiration.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// A timestamp does not have a zero UTC offset.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Expiration is not later than creation.
    /// </exception>
    public static BlockLifetime CreateTemporary(
        DateTimeOffset createdAtUtc,
        DateTimeOffset expiresAtUtc)
    {
        EnsureUtc(createdAtUtc, nameof(createdAtUtc));
        EnsureUtc(expiresAtUtc, nameof(expiresAtUtc));

        if (expiresAtUtc <= createdAtUtc)
        {
            throw new ArgumentOutOfRangeException(
                nameof(expiresAtUtc),
                expiresAtUtc,
                "Expiration must be later than creation.");
        }

        return new BlockLifetime(
            createdAtUtc,
            expiresAtUtc);
    }

    /// <summary>
    /// Creates a permanent lifetime without a scheduled expiration.
    ///
    /// This factory does not authorize permanent blocking.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The creation timestamp does not have a zero UTC offset.
    /// </exception>
    public static BlockLifetime CreatePermanent(
        DateTimeOffset createdAtUtc)
    {
        EnsureUtc(createdAtUtc, nameof(createdAtUtc));

        return new BlockLifetime(
            createdAtUtc,
            null);
    }

    /// <summary>
    /// Determines whether the block has expired at the supplied time.
    ///
    /// Expiration is inclusive: a block is expired when the supplied
    /// time equals or exceeds its expiration timestamp.
    /// Permanent blocks never expire.
    ///
    /// A time earlier than creation is accepted to accommodate
    /// historical checks and clock corrections.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The evaluation timestamp does not have a zero UTC offset.
    /// </exception>
    public bool IsExpired(DateTimeOffset nowUtc)
    {
        EnsureUtc(nowUtc, nameof(nowUtc));

        return ExpiresAtUtc is DateTimeOffset expiration
            && nowUtc >= expiration;
    }

    private static void EnsureUtc(
        DateTimeOffset timestamp,
        string parameterName)
    {
        if (timestamp.Offset != TimeSpan.Zero)
        {
            throw new ArgumentException(
                "The timestamp must have a zero UTC offset.",
                parameterName);
        }
    }
}
