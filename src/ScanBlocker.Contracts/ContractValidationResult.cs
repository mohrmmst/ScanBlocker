using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Immutable validation result. Construct via <see cref="Success"/> or <see cref="Failure(string,string)"/>.
/// </summary>
public sealed record ContractValidationResult
{
    public bool IsValid { get; }
    public string ErrorCode { get; }
    public string ErrorMessage { get; }

    private ContractValidationResult(bool isValid, string errorCode, string errorMessage)
    {
        IsValid = isValid;
        ErrorCode = errorCode;
        ErrorMessage = errorMessage;
    }

    public static ContractValidationResult Success { get; } =
        new(true, string.Empty, string.Empty);

    public static ContractValidationResult Failure(string errorCode, string errorMessage)
    {
        if (errorCode is null || string.IsNullOrWhiteSpace(errorCode))
        {
            throw new ArgumentException("Error code must be a non-blank string.", nameof(errorCode));
        }

        if (errorMessage is null || string.IsNullOrWhiteSpace(errorMessage))
        {
            throw new ArgumentException("Error message must be a non-blank string.", nameof(errorMessage));
        }

        return new ContractValidationResult(false, errorCode.Trim(), errorMessage.Trim());
    }
}
