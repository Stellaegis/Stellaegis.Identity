using System.Reflection;

namespace Stellaegis.Identity.Tests;

/// <summary>
/// The accounts of a store, where something else happens just after a service read one for the first time: what two
/// requests at once do, in an order the test chooses. Over a real engine: it takes a store that returns what it read.
/// </summary>
public class InterruptedUserStore : DispatchProxy
{
    private IAuthUserStore _inner = null!;
    private Func<Task>? _meanwhile;

    /// <summary>The store <paramref name="inner"/>, with <paramref name="meanwhile"/> run once, after its first reading.</summary>
    public static IAuthUserStore Around(IAuthUserStore inner, Func<Task> meanwhile)
    {
        var store = Create<IAuthUserStore, InterruptedUserStore>();
        var proxy = (InterruptedUserStore)(object)store;
        proxy._inner = inner;
        proxy._meanwhile = meanwhile;
        return store;
    }

    /// <inheritdoc/>
    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        var result = targetMethod!.Invoke(_inner, args);
        return result is Task<AuthUser?> read && Interlocked.Exchange(ref _meanwhile, null) is { } meanwhile
            ? ThenAsync(read, meanwhile)
            : result;
    }

    private static async Task<AuthUser?> ThenAsync(Task<AuthUser?> read, Func<Task> meanwhile)
    {
        var user = await read;
        await meanwhile();
        return user;
    }
}
