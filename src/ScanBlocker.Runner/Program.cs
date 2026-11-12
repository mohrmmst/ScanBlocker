using System;
using ScanBlocker.Contracts;

// ایجاد یک ورودی معتبر با تمام فیلدهای الزامی
var entry = new WhitelistEntry 
{ 
    EntryId = Guid.NewGuid(),
    NetworkCidr = "10.0.0.0/8", 
    IsEnabled = true,
    Reason = "Testing Runner validation",
    CreatedBy = "SystemAdmin",
    CreatedAtUtc = DateTimeOffset.UtcNow
};

var source = "10.0.0.50";

Console.WriteLine($"Checking {source} against {entry.NetworkCidr}...");

if (WhitelistEntryMatcher.TryMatch(entry, source, DateTimeOffset.UtcNow, out bool isMatch, out string? error))
{
    Console.WriteLine($"Match result: {isMatch}");
}
else
{
    Console.WriteLine($"Error: {error}");
}
