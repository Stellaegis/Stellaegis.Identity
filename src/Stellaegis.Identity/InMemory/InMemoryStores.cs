using System.Collections.Concurrent;
using Stellaegis.Primitives;

namespace Stellaegis.Identity.InMemory;

/// <summary>The accounts and everything attached, in memory: for development and tests, lost with the process.</summary>
public sealed class InMemoryIdentityData
{
    internal ConcurrentDictionary<Guid, AuthUser> Users { get; } = new();
    internal ConcurrentDictionary<(string Email, EmailVerificationPurpose Purpose), EmailVerification> EmailVerifications { get; } = new();
    internal ConcurrentDictionary<string, AccountToken> AccountTokens { get; } = new(StringComparer.Ordinal);
    internal ConcurrentDictionary<Guid, ConcurrentQueue<LoginEvent>> LoginEvents { get; } = new();
    internal ConcurrentDictionary<Guid, MfaRecord> Mfa { get; } = new();
    internal ConcurrentDictionary<Guid, AccountAvatar> Avatars { get; } = new();
    internal ConcurrentDictionary<Guid, ConcurrentDictionary<string, bool>> RecoveryCodes { get; } = new();
    internal ConcurrentDictionary<Guid, LoginCode> LoginCodes { get; } = new();
}

// As a database does, it gives copies and keeps copies: an account read does not follow what is written after, and changing
// it writes nothing.
internal sealed class InMemoryAuthUserStore(InMemoryIdentityData data) : IAuthUserStore, IAccountSearchStore
{
    // One write at a time, on the account as it is.
    private readonly Lock _writing = new();

    public Task<AuthUser?> GetByUniqueIdAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
        => Task.FromResult(data.Users.TryGetValue(userUniqueId, out var user) && !user.IsDeleted ? user.Copy() : null);

    public Task<AuthUser?> GetByEmailAsync(string email, CancellationToken cancellationToken = default)
        => Task.FromResult(data.Users.Values.FirstOrDefault(user => !user.IsDeleted && string.Equals(user.Email, email, StringComparison.Ordinal))?.Copy());

    public Task<IReadOnlyList<AuthUser>> ListByUniqueIdsAsync(IReadOnlyCollection<Guid> userUniqueIds, CancellationToken cancellationToken = default)
    {
        var wanted = userUniqueIds as IReadOnlySet<Guid> ?? userUniqueIds.ToHashSet();
        return Task.FromResult<IReadOnlyList<AuthUser>>(data.Users.Values.Where(user => !user.IsDeleted && wanted.Contains(user.UserUniqueId)).Select(user => user.Copy()).ToList());
    }

    public Task<IReadOnlyList<AuthUser>> ListAsync(int skip, int take, bool includeDeleted = false, CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<AuthUser>>(data.Users.Values
            .Where(user => includeDeleted || !user.IsDeleted)
            .OrderBy(user => user.Email, StringComparer.Ordinal)
            .Skip(skip).Take(take)
            .Select(user => user.Copy())
            .ToList());

    public Task<IReadOnlyList<AuthUser>> ListByEmailAsync(string? afterEmail, int limit, CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<AuthUser>>(data.Users.Values
            .Where(user => !user.IsDeleted && (afterEmail is null || string.CompareOrdinal(user.Email, afterEmail) > 0))
            .OrderBy(user => user.Email, StringComparer.Ordinal)
            .Take(limit)
            .Select(user => user.Copy())
            .ToList());

    public Task<IReadOnlyList<AccountMatch>> SearchAsync(IReadOnlyList<string> prefixes, AccountMatchCursor? after, int limit, CancellationToken cancellationToken = default)
    {
        var matches = new List<AccountMatch>();
        foreach (var user in data.Users.Values.Where(user => !user.IsDeleted))
        {
            var terms = AccountSearchTerms.Of(user.Email, user.DisplayName);
            if (prefixes.All(prefix => terms.Any(term => term.StartsWith(prefix, StringComparison.Ordinal))))
                matches.Add(new AccountMatch(terms.Where(term => term.StartsWith(prefixes[0], StringComparison.Ordinal)).Min(StringComparer.Ordinal)!, user.Copy()));
        }
        return Task.FromResult<IReadOnlyList<AccountMatch>>(matches
            .Where(match => after is null || string.CompareOrdinal(match.Term, after.Term) is var order && (order > 0 || (order == 0 && match.Account.UserUniqueId.CompareTo(after.UserUniqueId) > 0)))
            .OrderBy(match => match.Term, StringComparer.Ordinal).ThenBy(match => match.Account.UserUniqueId)
            .Take(limit)
            .ToList());
    }

    public Task<IReadOnlyList<AuthUser>> ListBlockedAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<AuthUser>>(data.Users.Values.Where(user => user.IsBlockedAtDoor).Select(user => user.Copy()).ToList());

    public Task<int> CountAsync(bool includeDeleted = false, CancellationToken cancellationToken = default)
        => Task.FromResult(data.Users.Values.Count(user => includeDeleted || !user.IsDeleted));

    public Task CreateAsync(AuthUser user, CancellationToken cancellationToken = default)
    {
        Guard.NotEmpty(user.UserUniqueId);
        if (!data.Users.TryAdd(user.UserUniqueId, user.Copy()))
            throw new InvalidOperationException($"An account with the id {user.UserUniqueId:N} exists already.");
        return Task.CompletedTask;
    }

    public Task<bool> UpdateAsync(Guid userUniqueId, AccountChange change, CancellationToken cancellationToken = default)
        => Task.FromResult(Write(userUniqueId, account =>
        {
            if (change.ConfirmedPasswordHash is { } confirmed
                && (!string.Equals(account.PasswordHash, confirmed, StringComparison.Ordinal) || !account.IsEnabled || account.BlockedUntil > change.At))
                return null;
            account.ModifiedAt = change.At;
            account.ModifiedBy = change.By;
            if (change.Email is { } email)
                (account.Email, account.EmailVerified) = (email.Address, email.Verified);
            else if (string.Equals(account.Email, change.ProvenEmail, StringComparison.Ordinal))
                account.EmailVerified = true;
            account.DisplayName = change.DisplayName ?? account.DisplayName;
            if (change.Preferences is { } preferences)
                (account.Locale, account.TimeZone) = (preferences.Locale, preferences.TimeZone);
            if (change.Password is { } password)
                account.PasswordHash = password.Hash;
            account.IsEnabled = change.IsEnabled ?? account.IsEnabled;
            if (change.ForgetFailedLogins)
                ForgetFailedLogins(account);
            return account;
        }) is not null);

    public Task<bool> RenewSecurityStampAsync(Guid userUniqueId, string securityStamp, CancellationToken cancellationToken = default)
    {
        Guard.NotWhiteSpace(securityStamp);
        return Task.FromResult(Write(userUniqueId, account =>
        {
            account.SecurityStamp = securityStamp;
            return account;
        }) is not null);
    }

    public Task<bool> RecordLoginAsync(AuthUser user, DateTimeOffset now, bool completed, string? rehashed = null, CancellationToken cancellationToken = default)
        => Task.FromResult(Write(user.UserUniqueId, account =>
        {
            if (!account.IsEnabled || !account.IsActivated || account.BlockedUntil > now || !string.Equals(account.SecurityStamp, user.SecurityStamp, StringComparison.Ordinal))
                return null;
            account.LastLogin = now;
            if (rehashed is not null && string.Equals(account.PasswordHash, user.PasswordHash, StringComparison.Ordinal))
                account.PasswordHash = rehashed;
            if (completed)
                ForgetFailedLogins(account);
            return account;
        }) is not null);

    public Task<FailedLogin?> RecordFailedLoginAsync(Guid userUniqueId, DateTimeOffset now, int maxAttempts, TimeSpan lockoutDuration, CancellationToken cancellationToken = default)
        => Task.FromResult(Write(userUniqueId, account =>
        {
            account.FailedLoginCount++;
            account.FailedLoginLast = now;
            if (account.FailedLoginCount >= maxAttempts)
                account.BlockedUntil = now.Add(lockoutDuration);
            return account;
        }) is { } failed ? new FailedLogin(failed.FailedLoginCount, failed.BlockedUntil) : null);

    public Task<bool> SoftDeleteAsync(Guid userUniqueId, Actor deletedBy, CancellationToken cancellationToken = default)
    {
        var deleted = Write(userUniqueId, account =>
        {
            account.IsDeleted = true;
            account.DeletedAt = DateTimeOffset.UtcNow;
            account.DeletedBy = deletedBy;
            account.Email = $"deleted:{userUniqueId:N}";
            return account;
        }) is not null;
        if (deleted)
            data.Avatars.TryRemove(userUniqueId, out _);
        return Task.FromResult(deleted);
    }

    private static void ForgetFailedLogins(AuthUser account)
    {
        account.FailedLoginCount = 0;
        account.FailedLoginLast = null;
        account.BlockedUntil = null;
    }

    // What write makes of a copy of the account, kept in its place; null when there is no such account, it is deleted, or
    // write refuses.
    private AuthUser? Write(Guid userUniqueId, Func<AuthUser, AuthUser?> write)
    {
        lock (_writing)
        {
            if (!data.Users.TryGetValue(userUniqueId, out var existing) || existing.IsDeleted || write(existing.Copy()) is not { } written)
                return null;
            return data.Users[userUniqueId] = written;
        }
    }
}

internal sealed class InMemoryLoginEventStore(InMemoryIdentityData data) : ILoginEventStore
{
    private const int Kept = 100;

    public Task AddAsync(LoginEvent loginEvent, CancellationToken cancellationToken = default)
    {
        var queue = data.LoginEvents.GetOrAdd(loginEvent.UserUniqueId, _ => new ConcurrentQueue<LoginEvent>());
        queue.Enqueue(loginEvent);
        while (queue.Count > Kept)
            queue.TryDequeue(out _);
        return Task.CompletedTask;
    }

    public Task<int> DeleteBeforeAsync(DateTimeOffset before, CancellationToken cancellationToken = default)
    {
        var removed = 0;
        foreach (var (id, queue) in data.LoginEvents)
        {
            var kept = queue.Where(e => e.CreatedAt >= before).ToList();
            removed += queue.Count - kept.Count;
            data.LoginEvents[id] = new ConcurrentQueue<LoginEvent>(kept);
        }
        return Task.FromResult(removed);
    }

    public Task<IReadOnlyList<LoginEvent>> GetRecentAsync(Guid userUniqueId, int take = 20, CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<LoginEvent>>(data.LoginEvents.TryGetValue(userUniqueId, out var queue)
            ? queue.OrderByDescending(e => e.CreatedAt).Take(take).ToList()
            : []);
}

internal sealed class InMemoryAccountTokenStore(InMemoryIdentityData data) : IAccountTokenStore
{
    private readonly Lock _gate = new();

    public Task CreateAsync(AccountToken token, CancellationToken cancellationToken = default)
    {
        data.AccountTokens[token.TokenHash] = token;
        return Task.CompletedTask;
    }

    public Task<AccountToken?> GetAsync(string tokenHash, CancellationToken cancellationToken = default)
        => Task.FromResult(data.AccountTokens.TryGetValue(tokenHash, out var found) ? found : null);

    public Task<bool> TryConsumeAsync(string tokenHash, DateTimeOffset consumedAt, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (!data.AccountTokens.TryGetValue(tokenHash, out var token) || token.ConsumedAt is not null || token.RevokedAt is not null)
                return Task.FromResult(false);
            token.ConsumedAt = consumedAt;
            return Task.FromResult(true);
        }
    }

    public Task<int> DeleteExpiredBeforeAsync(DateTimeOffset before, CancellationToken cancellationToken = default)
    {
        var removed = 0;
        foreach (var (hash, token) in data.AccountTokens)
        {
            if (token.ExpiresAt < before && data.AccountTokens.TryRemove(hash, out _))
                removed++;
        }
        return Task.FromResult(removed);
    }

    public Task RevokeOutstandingAsync(Guid userUniqueId, AccountTokenPurpose purpose, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            foreach (var token in data.AccountTokens.Values.Where(t => t.UserUniqueId == userUniqueId && t.Purpose == purpose && t.ConsumedAt is null && t.RevokedAt is null))
                token.RevokedAt = revokedAt;
        }
        return Task.CompletedTask;
    }

    public Task<DateTimeOffset?> LastIssuedAtAsync(Guid userUniqueId, AccountTokenPurpose purpose, CancellationToken cancellationToken = default)
        => Task.FromResult(data.AccountTokens.Values
            .Where(t => t.UserUniqueId == userUniqueId && t.Purpose == purpose)
            .Select(t => (DateTimeOffset?)t.CreatedAt)
            .Max());
}

internal sealed class InMemoryEmailVerificationStore(InMemoryIdentityData data) : IEmailVerificationStore
{
    public Task UpsertAsync(EmailVerification verification, CancellationToken cancellationToken = default)
    {
        data.EmailVerifications[(verification.Email, verification.Purpose)] = verification;
        return Task.CompletedTask;
    }

    public Task<int> DeleteExpiredBeforeAsync(DateTimeOffset before, CancellationToken cancellationToken = default)
    {
        var removed = 0;
        foreach (var (key, verification) in data.EmailVerifications)
        {
            if (verification.ExpiresAt < before && data.EmailVerifications.TryRemove(key, out _))
                removed++;
        }
        return Task.FromResult(removed);
    }

    public Task<EmailVerification?> GetAsync(string email, EmailVerificationPurpose purpose, CancellationToken cancellationToken = default)
        => Task.FromResult(data.EmailVerifications.TryGetValue((email, purpose), out var found) ? found : null);

    public Task IncrementAttemptsAsync(string email, EmailVerificationPurpose purpose, CancellationToken cancellationToken = default)
    {
        if (data.EmailVerifications.TryGetValue((email, purpose), out var found))
            found.Attempts++;
        return Task.CompletedTask;
    }

    public Task MarkVerifiedAsync(string email, EmailVerificationPurpose purpose, CancellationToken cancellationToken = default)
    {
        if (data.EmailVerifications.TryGetValue((email, purpose), out var found))
            found.IsVerified = true;
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string email, EmailVerificationPurpose purpose, CancellationToken cancellationToken = default)
    {
        data.EmailVerifications.TryRemove((email, purpose), out _);
        return Task.CompletedTask;
    }
}

internal sealed class InMemoryAvatarStore(InMemoryIdentityData data) : IAvatarStore
{
    public Task<AccountAvatar?> GetAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
        => Task.FromResult(data.Avatars.TryGetValue(userUniqueId, out var avatar) ? avatar : null);

    public Task<DateTimeOffset?> GetModifiedAtAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
        => Task.FromResult(data.Avatars.TryGetValue(userUniqueId, out var avatar) ? avatar.ModifiedAt : (DateTimeOffset?)null);

    public Task SetAsync(AccountAvatar avatar, CancellationToken cancellationToken = default)
    {
        Guard.NotNull(avatar);
        if (!data.Users.ContainsKey(avatar.UserUniqueId))
            throw new InvalidOperationException($"No account has the id {avatar.UserUniqueId:N}.");
        data.Avatars[avatar.UserUniqueId] = avatar with { Image = [.. avatar.Image] };
        return Task.CompletedTask;
    }

    public Task<bool> DeleteAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
        => Task.FromResult(data.Avatars.TryRemove(userUniqueId, out _));
}

internal sealed class InMemoryMfaStore(InMemoryIdentityData data) : IMfaStore
{
    private readonly Lock _gate = new();

    public Task ReplaceTotpSecretAsync(Guid userUniqueId, string protectedSecret, CancellationToken cancellationToken = default)
    {
        data.Mfa.AddOrUpdate(userUniqueId, _ => new MfaRecord { UserUniqueId = userUniqueId }, (_, old) => old with { TotpSecret = protectedSecret });
        return Task.CompletedTask;
    }

    public Task<bool> TryUseStepAsync(Guid userUniqueId, long step, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (!data.Mfa.TryGetValue(userUniqueId, out var record) || record.LastUsedStep >= step)
                return Task.FromResult(false);
            data.Mfa[userUniqueId] = record with { LastUsedStep = step };
            return Task.FromResult(true);
        }
    }

    public Task<MfaRecord?> GetAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
        => Task.FromResult(data.Mfa.TryGetValue(userUniqueId, out var record) ? record : null);

    public Task<IReadOnlySet<Guid>> GetEnabledUserIdsAsync(IReadOnlyCollection<Guid> userUniqueIds, CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlySet<Guid>>(userUniqueIds.Where(id => data.Mfa.TryGetValue(id, out var record) && record.IsEnabled).ToHashSet());

    public Task SetPendingSecretAsync(Guid userUniqueId, string protectedSecret, CancellationToken cancellationToken = default)
    {
        data.Mfa.AddOrUpdate(userUniqueId,
            _ => new MfaRecord { UserUniqueId = userUniqueId, PendingSecret = protectedSecret },
            (_, old) => old with { PendingSecret = protectedSecret });
        return Task.CompletedTask;
    }

    public Task<bool> EnableAsync(Guid userUniqueId, string pendingSecret, DateTimeOffset enabledAt, CancellationToken cancellationToken = default)
        => Task.FromResult(data.Mfa.TryGetValue(userUniqueId, out var old) && !old.IsEnabled && string.Equals(old.PendingSecret, pendingSecret, StringComparison.Ordinal)
            && data.Mfa.TryUpdate(userUniqueId, old with { TotpSecret = pendingSecret, PendingSecret = null, IsEnabled = true, EnabledAt = enabledAt, Method = MfaMethod.Totp }, old));

    public Task EnableEmailAsync(Guid userUniqueId, DateTimeOffset enabledAt, CancellationToken cancellationToken = default)
    {
        data.Mfa[userUniqueId] = new MfaRecord { UserUniqueId = userUniqueId, IsEnabled = true, EnabledAt = enabledAt, Method = MfaMethod.Email };
        return Task.CompletedTask;
    }

    public Task DisableAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
    {
        data.Mfa.AddOrUpdate(userUniqueId,
            _ => new MfaRecord { UserUniqueId = userUniqueId },
            (_, old) => old with { TotpSecret = null, PendingSecret = null, IsEnabled = false, EnabledAt = null });
        return Task.CompletedTask;
    }
}

internal sealed class InMemoryRecoveryCodeStore(InMemoryIdentityData data) : IRecoveryCodeStore
{
    public Task ReplaceAllAsync(Guid userUniqueId, IReadOnlyList<string> codeHashes, CancellationToken cancellationToken = default)
    {
        var set = new ConcurrentDictionary<string, bool>(StringComparer.Ordinal);
        foreach (var hash in codeHashes)
            set[hash] = false;
        data.RecoveryCodes[userUniqueId] = set;
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<string>> GetUnusedHashesAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<string>>(data.RecoveryCodes.TryGetValue(userUniqueId, out var set)
            ? set.Where(pair => !pair.Value).Select(pair => pair.Key).ToList()
            : []);

    // Flipping false to true is one atomic step: a code spent by two attempts at once is spent by one of them.
    public Task<bool> MarkUsedAsync(Guid userUniqueId, string codeHash, CancellationToken cancellationToken = default)
        => Task.FromResult(data.RecoveryCodes.TryGetValue(userUniqueId, out var set) && set.TryUpdate(codeHash, true, false));

    public Task<int> CountUnusedAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
        => Task.FromResult(data.RecoveryCodes.TryGetValue(userUniqueId, out var set) ? set.Count(pair => !pair.Value) : 0);

    public Task DeleteAllAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
    {
        data.RecoveryCodes.TryRemove(userUniqueId, out _);
        return Task.CompletedTask;
    }
}

internal sealed class InMemoryLoginCodeStore(InMemoryIdentityData data) : ILoginCodeStore
{
    public Task SetAsync(LoginCode code, CancellationToken cancellationToken = default)
    {
        data.LoginCodes[code.UserUniqueId] = code;
        return Task.CompletedTask;
    }

    // The removal holds only for the code compared: a newer one set meanwhile is left in place.
    public Task<bool> TryConsumeAsync(Guid userUniqueId, string codeHash, DateTimeOffset now, CancellationToken cancellationToken = default)
        => Task.FromResult(data.LoginCodes.TryGetValue(userUniqueId, out var code)
            && code.ExpiresAt > now
            && KeyedHashes.AreEqual(code.CodeHash, codeHash)
            && data.LoginCodes.TryRemove(new KeyValuePair<Guid, LoginCode>(userUniqueId, code)));

    public Task<DateTimeOffset?> LastIssuedAtAsync(Guid userUniqueId, CancellationToken cancellationToken = default)
        => Task.FromResult(data.LoginCodes.TryGetValue(userUniqueId, out var code) ? (DateTimeOffset?)code.CreatedAt : null);

    public Task<int> DeleteExpiredBeforeAsync(DateTimeOffset before, CancellationToken cancellationToken = default)
    {
        var removed = 0;
        foreach (var pair in data.LoginCodes)
        {
            if (pair.Value.ExpiresAt < before && data.LoginCodes.TryRemove(pair))
                removed++;
        }
        return Task.FromResult(removed);
    }
}
