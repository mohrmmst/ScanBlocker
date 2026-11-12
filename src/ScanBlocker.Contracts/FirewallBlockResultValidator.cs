namespace ScanBlocker.Contracts;

/// <summary>
/// Validates result structure and request correlation.
/// Does not verify the actual Windows Firewall state or sender identity.
/// </summary>
public static class FirewallBlockResultValidator
{
    public static ContractValidationResult Validate(
        FirewallBlockResult? result,
        Guid expectedRequestId)
    {
        if (expectedRequestId == Guid.Empty)
        {
            return Fail(
                "Result.InvalidExpectedRequestId",
                "The expected request identifier must not be empty.");
        }

        if (result is null)
        {
            return Fail(
                "Result.Required",
                "A firewall result is required.");
        }

        if (result.RequestId != expectedRequestId)
        {
            return Fail(
                "Result.RequestIdMismatch",
                "The result must match the expected request identifier.");
        }

        if (result.CompletedAtUtc == default ||
            result.CompletedAtUtc.Offset != TimeSpan.Zero)
        {
            return Fail(
                "Result.InvalidCompletionTime",
                "The completion time must be specified in UTC.");
        }

        if (result.EffectiveMode is not
            (EnforcementMode.MonitorOnly or
             EnforcementMode.DryRun or
             EnforcementMode.Enforce))
        {
            return Fail(
                "Result.InvalidMode",
                "The effective enforcement mode is not supported.");
        }

        bool compatible = result.Status switch
        {
            FirewallOperationStatus.Applied or
            FirewallOperationStatus.AlreadySatisfied =>
                result.EffectiveMode == EnforcementMode.Enforce,

            FirewallOperationStatus.Simulated =>
                result.EffectiveMode == EnforcementMode.DryRun,

            FirewallOperationStatus.Skipped =>
                result.EffectiveMode == EnforcementMode.MonitorOnly,

            FirewallOperationStatus.Rejected or
            FirewallOperationStatus.Failed => true,

            _ => false
        };

        if (!compatible)
        {
            return Fail(
                "Result.InvalidStatusForMode",
                "The status is unknown, unsupported, or incompatible with the effective mode.");
        }

        bool requiresError = result.Status is
            FirewallOperationStatus.Rejected or
            FirewallOperationStatus.Failed;

        if (requiresError)
        {
            if (!IsValidToken(result.ErrorCode, 128))
            {
                return Fail(
                    "Result.InvalidErrorCode",
                    "A rejected or failed result requires an ASCII error code of 1 to 128 characters.");
            }
        }
        else if (result.ErrorCode is not null)
        {
            return Fail(
                "Result.UnexpectedErrorCode",
                "An error code is only allowed for rejected or failed results.");
        }

        bool requiresRuleName = result.Status is
            FirewallOperationStatus.Applied or
            FirewallOperationStatus.AlreadySatisfied or
            FirewallOperationStatus.Simulated;

        if (requiresRuleName && result.RuleName is null)
        {
            return Fail(
                "Result.RuleNameRequired",
                "This outcome requires a resolved rule name.");
        }

        if (result.RuleName is string ruleName &&
            (!IsValidToken(ruleName, 128) ||
             !ruleName.StartsWith("ScanBlocker-", StringComparison.Ordinal) ||
             ruleName.Length <= "ScanBlocker-".Length))
        {
            return Fail(
                "Result.InvalidRuleName",
                "The rule name must use the ScanBlocker- prefix and allowed ASCII characters.");
        }

        if (!IsValidMessage(result.Message))
        {
            return Fail(
                "Result.InvalidMessage",
                "The message must contain 1 to 2048 characters without control characters or surrounding whitespace.");
        }

        return ContractValidationResult.Success;
    }

    private static bool IsValidToken(string? value, int maximumLength)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > maximumLength)
        {
            return false;
        }

        foreach (char character in value)
        {
            if (character is not
                (>= 'a' and <= 'z' or
                 >= 'A' and <= 'Z' or
                 >= '0' and <= '9' or
                 '.' or '_' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidMessage(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > 2048 ||
            !string.Equals(value, value.Trim(), StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char character in value)
        {
            if (char.IsControl(character))
            {
                return false;
            }
        }

        return true;
    }

    private static ContractValidationResult Fail(
        string code,
        string message)
    {
        return ContractValidationResult.Failure(code, message);
    }
}
