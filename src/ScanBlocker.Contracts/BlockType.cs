namespace ScanBlocker.Contracts;

/// <summary>
/// Defines the lifetime category of a firewall block.
/// </summary>
public enum BlockType
{
    /// <summary>
    /// No firewall block is requested.
    /// </summary>
    None = 0,

    /// <summary>
    /// The block has an explicit expiration time and must be
    /// removed when that time is reached.
    /// </summary>
    Temporary = 1,

    /// <summary>
    /// The block has no automatic expiration and remains in
    /// effect until explicitly removed by an authorized action.
    /// </summary>
    Permanent = 2
}
