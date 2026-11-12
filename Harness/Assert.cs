using System;

internal static class Assert
{
    public static void Throws<TException>(Action action, string testName)
        where TException : Exception
    {
        if (action is null)
        {
            throw new ArgumentNullException(nameof(action));
        }

        Exception? actualException = null;

        try
        {
            action();
        }
        catch (Exception exception)
        {
            actualException = exception;
        }

        if (actualException is null)
        {
            throw new InvalidOperationException(
                $"{testName}: expected {typeof(TException).Name}, but no exception was thrown.");
        }

        if (actualException is not TException)
        {
            throw new InvalidOperationException(
                $"{testName}: expected {typeof(TException).Name}, " +
                $"but received {actualException.GetType().Name}.",
                actualException);
        }
    }
}