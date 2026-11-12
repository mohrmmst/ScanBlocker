using System;
using ScanBlocker.Contracts;
using Xunit;

namespace ScanBlocker.Tests;

public sealed class WhitelistContractTests
{
    private static readonly DateTimeOffset Now =
        new(2026, 9, 20, 12, 0, 0, TimeSpan.Zero);

    private static WhitelistEntry CreateEntry()
    {
        return new WhitelistEntry
        {
            EntryId = Guid.Parse("790560d2-d7e4-45c8-97af-6333056f1294"),
            NetworkCidr = "192.168.10.0/24",
            Reason = "Authorized monitoring",
            CreatedBy = "test-service",
            CreatedAtUtc = Now.AddDays(-1),
            ExpiresAtUtc = null,
            IsEnabled = true
        };
    }

    private static void AssertValidationError(
        WhitelistEntry? entry,
        DateTimeOffset referenceTime,
        string expectedCode)
    {
        var result = WhitelistEntryValidator.Validate(entry, referenceTime);

        Assert.False(result.IsValid);
        Assert.Equal(expectedCode, result.ErrorCode);
        Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
    }

    private static void AssertEvaluation(
        WhitelistEntry entry,
        string source,
        bool expectedMatch)
    {
        var evaluated = WhitelistEntryMatcher.TryMatch(
            entry,
            source,
            Now,
            out var isMatch,
            out var errorCode);

        Assert.True(evaluated);
        Assert.Equal(expectedMatch, isMatch);
        Assert.Null(errorCode);
    }

    private static void AssertEvaluationError(
        WhitelistEntry? entry,
        string? source,
        DateTimeOffset referenceTime,
        string expectedCode)
    {
        var evaluated = WhitelistEntryMatcher.TryMatch(
            entry,
            source,
            referenceTime,
            out var isMatch,
            out var errorCode);

        Assert.False(evaluated);
        Assert.False(isMatch);
        Assert.Equal(expectedCode, errorCode);
    }

    [Fact]
    public void Validator_AcceptsValidEntry()
    {
        var result = WhitelistEntryValidator.Validate(CreateEntry(), Now);

        Assert.True(result.IsValid);
        Assert.Equal(string.Empty, result.ErrorCode);
        Assert.Equal(string.Empty, result.ErrorMessage);
    }

    [Fact]
    public void Validator_RejectsNullEntry()
    {
        AssertValidationError(null, Now, "WL_ENTRY_NULL");
    }

    [Fact]
    public void Validator_RejectsEmptyIdentifier()
    {
        var entry = CreateEntry() with { EntryId = Guid.Empty };

        AssertValidationError(entry, Now, "WL_ENTRY_ID_EMPTY");
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-network")]
    [InlineData("192.168.10.0/33")]
    [InlineData("2001:db8::/129")]
    public void Validator_RejectsInvalidNetwork(string network)
    {
        var entry = CreateEntry() with { NetworkCidr = network };

        AssertValidationError(entry, Now, "WL_ENTRY_NETWORK_INVALID");
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(" leading")]
    [InlineData("trailing ")]
    [InlineData("line\nbreak")]
    [InlineData("hidden\u200Bcharacter")]
    [InlineData("\u0301")]
    public void Validator_RejectsInvalidReason(string reason)
    {
        var entry = CreateEntry() with { Reason = reason };

        AssertValidationError(entry, Now, "WL_ENTRY_REASON_INVALID");
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(" leading")]
    [InlineData("trailing ")]
    [InlineData("line\tbreak")]
    [InlineData("hidden\u200Bcharacter")]
    [InlineData("\u0301")]
    public void Validator_RejectsInvalidCreator(string createdBy)
    {
        var entry = CreateEntry() with { CreatedBy = createdBy };

        AssertValidationError(entry, Now, "WL_ENTRY_CREATEDBY_INVALID");
    }

    [Fact]
    public void Validator_AcceptsTextAtMaximumLengths()
    {
        var entry = CreateEntry() with
        {
            Reason = new string('R', WhitelistEntryValidator.MaxReasonLength),
            CreatedBy = new string('C', WhitelistEntryValidator.MaxCreatedByLength)
        };

        Assert.True(WhitelistEntryValidator.Validate(entry, Now).IsValid);
    }

    [Fact]
    public void Validator_RejectsReasonAboveMaximumLength()
    {
        var entry = CreateEntry() with
        {
            Reason = new string('R', WhitelistEntryValidator.MaxReasonLength + 1)
        };

        AssertValidationError(entry, Now, "WL_ENTRY_REASON_INVALID");
    }

    [Fact]
    public void Validator_RejectsCreatorAboveMaximumLength()
    {
        var entry = CreateEntry() with
        {
            CreatedBy = new string('C', WhitelistEntryValidator.MaxCreatedByLength + 1)
        };

        AssertValidationError(entry, Now, "WL_ENTRY_CREATEDBY_INVALID");
    }

    [Fact]
    public void Validator_RejectsDefaultReferenceTime()
    {
        AssertValidationError(CreateEntry(), default, "WL_NOW_INVALID");
    }

    [Fact]
    public void Validator_RejectsNonUtcReferenceTime()
    {
        AssertValidationError(
            CreateEntry(),
            Now.ToOffset(TimeSpan.FromHours(3)),
            "WL_NOW_INVALID");
    }

    [Fact]
    public void Validator_RejectsDefaultCreationTime()
    {
        var entry = CreateEntry() with { CreatedAtUtc = default };

        AssertValidationError(entry, Now, "WL_ENTRY_CREATEDAT_INVALID");
    }

    [Fact]
    public void Validator_RejectsNonUtcCreationTime()
    {
        var entry = CreateEntry() with
        {
            CreatedAtUtc = Now.AddDays(-1).ToOffset(TimeSpan.FromHours(3))
        };

        AssertValidationError(entry, Now, "WL_ENTRY_CREATEDAT_INVALID");
    }

    [Fact]
    public void Validator_RejectsFutureCreationTime()
    {
        var entry = CreateEntry() with { CreatedAtUtc = Now.AddTicks(1) };

        AssertValidationError(entry, Now, "WL_ENTRY_CREATEDAT_INVALID");
    }

    [Fact]
    public void Validator_AcceptsCreationAtReferenceTime()
    {
        var entry = CreateEntry() with { CreatedAtUtc = Now };

        Assert.True(WhitelistEntryValidator.Validate(entry, Now).IsValid);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validator_RejectsExpirationNotAfterCreation(int seconds)
    {
        var entry = CreateEntry();
        entry = entry with
        {
            ExpiresAtUtc = entry.CreatedAtUtc.AddSeconds(seconds)
        };

        AssertValidationError(entry, Now, "WL_ENTRY_EXPIRESAT_INVALID");
    }

    [Fact]
    public void Validator_RejectsNonUtcExpiration()
    {
        var entry = CreateEntry() with
        {
            ExpiresAtUtc = Now.AddHours(1).ToOffset(TimeSpan.FromHours(3))
        };

        AssertValidationError(entry, Now, "WL_ENTRY_EXPIRESAT_INVALID");
    }

    [Fact]
    public void Validator_AcceptsStructurallyValidExpiredEntry()
    {
        var entry = CreateEntry() with { ExpiresAtUtc = Now.AddHours(-1) };

        Assert.True(WhitelistEntryValidator.Validate(entry, Now).IsValid);
    }

    [Theory]
    [InlineData("192.168.10.0", true)]
    [InlineData("192.168.10.42", true)]
    [InlineData("192.168.10.255", true)]
    [InlineData("192.168.9.255", false)]
    [InlineData("192.168.11.0", false)]
    public void Matcher_EvaluatesIpv4SubnetBoundaries(
        string source,
        bool expectedMatch)
    {
        AssertEvaluation(CreateEntry(), source, expectedMatch);
    }

    [Theory]
    [InlineData("10.0.0.1", true)]
    [InlineData("10.0.0.2", false)]
    public void Matcher_EvaluatesIpv4HostNetwork(
        string source,
        bool expectedMatch)
    {
        var entry = CreateEntry() with { NetworkCidr = "10.0.0.1/32" };

        AssertEvaluation(entry, source, expectedMatch);
    }

    [Theory]
    [InlineData("2001:db8::1", true)]
    [InlineData("2001:db8:ffff::1", true)]
    [InlineData("2001:db9::1", false)]
    public void Matcher_EvaluatesIpv6Subnet(
        string source,
        bool expectedMatch)
    {
        var entry = CreateEntry() with { NetworkCidr = "2001:db8::/32" };

        AssertEvaluation(entry, source, expectedMatch);
    }

    [Fact]
    public void Matcher_MatchesIpv6LoopbackRegression()
    {
        var entry = CreateEntry() with { NetworkCidr = "::1/128" };

        AssertEvaluation(entry, "::1", true);
    }

    [Theory]
    [InlineData("192.168.10.0/24", "2001:db8::1")]
    [InlineData("2001:db8::/32", "192.168.10.42")]
    public void Matcher_DifferentAddressFamiliesDoNotMatch(
        string network,
        string source)
    {
        var entry = CreateEntry() with { NetworkCidr = network };

        AssertEvaluation(entry, source, false);
    }

    [Fact]
    public void Matcher_DisabledEntryDoesNotMatch()
    {
        var entry = CreateEntry() with { IsEnabled = false };

        AssertEvaluation(entry, "192.168.10.42", false);
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, false)]
    [InlineData(1, true)]
    public void Matcher_ExpirationIsExclusive(
        int ticksFromNow,
        bool expectedMatch)
    {
        var entry = CreateEntry() with
        {
            ExpiresAtUtc = Now.AddTicks(ticksFromNow)
        };

        AssertEvaluation(entry, "192.168.10.42", expectedMatch);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-an-ip")]
    [InlineData(" 192.168.10.42")]
    [InlineData("192.168.10.42 ")]
    [InlineData("192.168.10.42/32")]
    [InlineData("192.168.10.42:443")]
    [InlineData("[::1]")]
    [InlineData("fe80::1%12")]
    [InlineData("::ffff:192.168.10.42")]
    [InlineData("2001:DB8::1")]
    public void Matcher_RejectsInvalidOrNonCanonicalSource(string? source)
    {
        AssertEvaluationError(
            CreateEntry(),
            source,
            Now,
            "WhitelistMatch.InvalidSourceAddress");
    }

    [Fact]
    public void Matcher_RejectsNullEntry()
    {
        AssertEvaluationError(
            null,
            "192.168.10.42",
            Now,
            "WhitelistMatch.EntryRequired");
    }

    [Fact]
    public void Matcher_RejectsDefaultReferenceTime()
    {
        AssertEvaluationError(
            CreateEntry(),
            "192.168.10.42",
            default,
            "WhitelistMatch.InvalidReferenceTime");
    }

    [Fact]
    public void Matcher_RejectsNonUtcReferenceTime()
    {
        AssertEvaluationError(
            CreateEntry(),
            "192.168.10.42",
            Now.ToOffset(TimeSpan.FromHours(3)),
            "WhitelistMatch.InvalidReferenceTime");
    }

    [Fact]
    public void Matcher_PropagatesEntryValidationError()
    {
        var entry = CreateEntry() with { Reason = "" };

        AssertEvaluationError(
            entry,
            "192.168.10.42",
            Now,
            "WL_ENTRY_REASON_INVALID");
    }

    [Fact]
    public void Matcher_DisabledEntryStillRequiresValidStructure()
    {
        var entry = CreateEntry() with
        {
            IsEnabled = false,
            NetworkCidr = "not-a-network"
        };

        AssertEvaluationError(
            entry,
            "192.168.10.42",
            Now,
            "WL_ENTRY_NETWORK_INVALID");
    }

    [Fact]
    public void Matcher_ExpiredEntryStillRequiresValidStructure()
    {
        var entry = CreateEntry() with
        {
            ExpiresAtUtc = Now.AddHours(-1),
            Reason = ""
        };

        AssertEvaluationError(
            entry,
            "192.168.10.42",
            Now,
            "WL_ENTRY_REASON_INVALID");
    }
}
