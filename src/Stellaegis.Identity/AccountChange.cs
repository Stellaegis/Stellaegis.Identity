using Stellaegis.Primitives;

namespace Stellaegis.Identity;

/// <summary>
/// What one gesture changes of an account, for <see cref="IAuthUserStore.UpdateAsync"/>: what is set is written, and the
/// rest is left as it is in the store, where another gesture may have changed it since the account was read.
/// </summary>
/// <param name="By">Who changes the account.</param>
/// <param name="At">When.</param>
public sealed record AccountChange(Actor By, DateTimeOffset At)
{
    /// <summary>The new e-mail, and whether it is proven, or <see langword="null"/> to leave both.</summary>
    public AccountEmail? Email { get; init; }

    /// <summary>
    /// The address a code or a link has just proven: the e-mail of the account becomes verified if it is still that one,
    /// and stays as it is otherwise. Not read when <see cref="Email"/> is set, which says it for itself.
    /// </summary>
    public string? ProvenEmail { get; init; }

    /// <summary>The new display name, or <see langword="null"/> to leave it.</summary>
    public string? DisplayName { get; init; }

    /// <summary>The language and the time zone, or <see langword="null"/> to leave both.</summary>
    public AccountPreferences? Preferences { get; init; }

    /// <summary>The new password, or its removal, or <see langword="null"/> to leave it.</summary>
    public AccountPassword? Password { get; init; }

    /// <summary>Whether the person may sign in from now on, or <see langword="null"/> to leave it.</summary>
    public bool? IsEnabled { get; init; }

    /// <summary>Whether the failed logins are forgotten, and the lockout ended.</summary>
    public bool ForgetFailedLogins { get; init; }

    /// <summary>
    /// The hash of the password the person has just confirmed, when the change rests on it: nothing is written if the
    /// account has another one since, was disabled, or is locked out at <see cref="At"/>. Verifying a password takes
    /// long enough for that.
    /// </summary>
    public string? ConfirmedPasswordHash { get; init; }
}

/// <summary>An e-mail given to an account.</summary>
/// <param name="Address">The address, lowercase and trimmed.</param>
/// <param name="Verified">Whether it is proven to reach the person.</param>
public sealed record AccountEmail(string Address, bool Verified);

/// <summary>What the person chose to read the pages in.</summary>
/// <param name="Locale">The language, or <see langword="null"/> for no choice.</param>
/// <param name="TimeZone">The time zone, or <see langword="null"/> for no choice.</param>
public sealed record AccountPreferences(string? Locale, string? TimeZone);

/// <summary>A password given to an account.</summary>
/// <param name="Hash">The hash <see cref="PasswordHasher"/> made of it, or <see langword="null"/> to remove the password.</param>
public sealed record AccountPassword(string? Hash);
