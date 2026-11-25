namespace ScanBlocker.Contracts;

/// <summary>
/// Classification of a scan source address as internal or external.
/// </summary>
public enum ScanSourceScope
{
    /// <summary>
    /// The source is within a known internal (private/local) network range.
    /// </summary>
    Internal = 0,

    /// <summary>
    /// The source is external (public, or classification could not place it internally).
    /// </summary>
    External = 1
}
