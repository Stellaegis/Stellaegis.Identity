using System.Data.Common;
using Microsoft.Extensions.DependencyInjection;
using Stellaegis.Primitives;
using Stellaegis.Primitives.Data;

namespace Stellaegis.Identity.Tests;

/// <summary>A database of an engine for the store tests, installed by the installation of its module.</summary>
public interface IIdentityDatabaseFixture : IAsyncLifetime
{
    /// <summary>The connection string a host is configured with.</summary>
    string AppConnectionString { get; }

    /// <summary>Why the database cannot be used, or <see langword="null"/> when it can.</summary>
    string? Unavailable { get; }

    /// <summary>Skips the calling test when the database cannot be used.</summary>
    void SkipWhenUnavailable();

    /// <summary>Opens a connection to the test database, under the application's role or the installer's.</summary>
    Task<DbConnection> OpenAsync(bool asApplication, CancellationToken cancellationToken);
}

/// <summary>What the schema refuses, whatever the engine says it with.</summary>
public enum Refusal
{
    /// <summary>A key or a unique value already taken.</summary>
    Duplicate,

    /// <summary>A row naming an account that does not exist.</summary>
    MissingAccount,

    /// <summary>A value its check refuses.</summary>
    Check,

    /// <summary>A right the role does not hold.</summary>
    PermissionDenied,
}

/// <summary>
/// The seven stores against a real engine, under the application's role: what the schema and the queries
/// guarantee, each port covered. Every engine runs the same scenarios; a derived class says only how its store is
/// built and how its engine refuses.
/// </summary>
public abstract class IdentityStoreTests(IIdentityDatabaseFixture database) : IDisposable
{
    /// <summary>The frame the database is installed for: the one of an enterprise host.</summary>
    public static readonly ApplicationFrame Frame = ApplicationFrame.SingleCompartment("acme");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly TestClock _clock = new();
    private object? _store;

    /// <summary>The store of the engine on <paramref name="clock"/>, connected under the application's role.</summary>
    protected abstract object CreateStore(TimeProvider clock);

    /// <summary>Asserts that <paramref name="write"/> fails as the engine says <paramref name="refusal"/>.</summary>
    protected abstract Task AssertRefusedAsync(Func<Task> write, Refusal refusal);

    private object Store()
    {
        database.SkipWhenUnavailable();
        return _store ??= CreateStore(_clock);
    }

    private IAuthUserStore Users => (IAuthUserStore)Store();
    private IAccountSearchStore Search => (IAccountSearchStore)Store();
    private ILoginEventStore Logins => (ILoginEventStore)Store();
    private IAccountTokenStore Tokens => (IAccountTokenStore)Store();
    private IEmailVerificationStore Verifications => (IEmailVerificationStore)Store();
    private IMfaStore Mfa => (IMfaStore)Store();
    private IAvatarStore Avatars => (IAvatarStore)Store();
    private IRecoveryCodeStore RecoveryCodes => (IRecoveryCodeStore)Store();
    private ILoginCodeStore LoginCodes => (ILoginCodeStore)Store();

    /// <summary>The declaration of the database of the engine.</summary>
    protected abstract ModuleDatabase Declaration { get; }

    /// <summary>An account nobody else wrote: the tests share one table.</summary>
    private AuthUser NewUser(string? email = null, bool enabled = true) => new()
    {
        UserUniqueId = Guid.NewGuid(),
        Email = email ?? $"{Guid.NewGuid():N}@acme.test",
        DisplayName = "Jane",
        PasswordHash = "pbkdf2_sha256$1000$salt$hash",
        IsEnabled = enabled,
        CreatedAt = _clock.Now,
        CreatedBy = Actor.Parse("admin"),
        ModifiedAt = _clock.Now,
        ModifiedBy = Actor.Parse("admin"),
    };

    /// <inheritdoc/>
    public void Dispose()
    {
        (_store as IDisposable)?.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task An_account_is_created_read_back_by_id_and_by_email_updated_and_counted()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);

        var byId = await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct);
        var byEmail = await Users.GetByEmailAsync(user.Email, Ct);
        Assert.NotNull(byId);
        Assert.Equal(user.Email, byId.Email);
        Assert.Equal(Actor.Parse("admin"), byId.CreatedBy);
        Assert.Equal(_clock.Now, byId.CreatedAt);
        Assert.Null(byId.DeletedBy);
        Assert.False(byId.EmailVerified);
        Assert.Null(byId.Locale);
        Assert.Null(byId.TimeZone);
        Assert.Equal(user.UserUniqueId, byEmail!.UserUniqueId);

        var later = _clock.Now.AddMinutes(1);
        Assert.True(await Users.UpdateAsync(user.UserUniqueId, new AccountChange(byId.AsActor(), later)
        {
            DisplayName = "Jane Doe",
            ProvenEmail = user.Email,
            Preferences = new AccountPreferences("en-GB", "America/Argentina/ComodRivadavia"),
        }, Ct));
        var updated = await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct);
        Assert.Equal("Jane Doe", updated!.DisplayName);
        Assert.True(updated.EmailVerified);
        Assert.Equal("en-GB", updated.Locale);
        Assert.Equal("America/Argentina/ComodRivadavia", updated.TimeZone);
        Assert.Equal(later, updated.ModifiedAt);
        Assert.Equal(byId.AsActor(), updated.ModifiedBy);

        Assert.Contains(user.UserUniqueId, (await Users.ListByUniqueIdsAsync([user.UserUniqueId, Guid.NewGuid()], Ct)).Select(u => u.UserUniqueId));
        Assert.Empty(await Users.ListByUniqueIdsAsync([], Ct));
        // A list written out longer than the 4000 characters of a string parameter: its last identifier is not cut.
        Guid[] many = [.. Enumerable.Range(0, 150).Select(_ => Guid.NewGuid()), user.UserUniqueId];
        Assert.Contains(user.UserUniqueId, (await Users.ListByUniqueIdsAsync(many, Ct)).Select(u => u.UserUniqueId));
        Assert.True(await Users.CountAsync(cancellationToken: Ct) >= 1);
        Assert.Contains((await Users.ListAsync(0, 1000, cancellationToken: Ct)).Select(u => u.UserUniqueId), id => id == user.UserUniqueId);
    }

    [Fact]
    public async Task A_change_writes_what_it_sets_and_leaves_the_rest()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        var admin = Actor.Parse("admin");
        async Task<AuthUser> ChangedAsync(AccountChange change)
        {
            Assert.True(await Users.UpdateAsync(user.UserUniqueId, change, Ct));
            return (await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct))!;
        }

        Assert.True((await ChangedAsync(new(admin, _clock.Now) { Preferences = new("fr", "Europe/Paris") })).IsEnabled);
        await Users.RecordFailedLoginAsync(user.UserUniqueId, _clock.Now, 1, TimeSpan.FromMinutes(15), Ct);
        var disabled = await ChangedAsync(new(admin, _clock.Now) { IsEnabled = false });
        Assert.False(disabled.IsEnabled);
        Assert.Equal(("Jane", user.Email, user.PasswordHash), (disabled.DisplayName, disabled.Email, disabled.PasswordHash));
        Assert.Equal(("fr", "Europe/Paris"), (disabled.Locale, disabled.TimeZone));
        Assert.Equal(1, disabled.FailedLoginCount);
        Assert.NotNull(disabled.BlockedUntil);

        // A proof holds for its own address only.
        Assert.False((await ChangedAsync(new(admin, _clock.Now) { ProvenEmail = "another@acme.test" })).EmailVerified);
        var address = $"{Guid.NewGuid():N}@acme.test";
        var moved = await ChangedAsync(new(admin, _clock.Now) { Email = new(address, Verified: true) });
        Assert.Equal((address, true), (moved.Email, moved.EmailVerified));
        Assert.False((await ChangedAsync(new(admin, _clock.Now) { Email = new(address, Verified: false) })).EmailVerified);

        // A password confirmed is one of an account enabled and not locked out.
        var confirmed = new AccountChange(admin, _clock.Now) { Password = new("chosen"), ConfirmedPasswordHash = user.PasswordHash };
        Assert.False(await Users.UpdateAsync(user.UserUniqueId, confirmed, Ct));
        await ChangedAsync(new(admin, _clock.Now) { IsEnabled = true });
        Assert.False(await Users.UpdateAsync(user.UserUniqueId, confirmed, Ct));
        var forgotten = await ChangedAsync(new(admin, _clock.Now) { ForgetFailedLogins = true });
        Assert.Equal((0, null, null), (forgotten.FailedLoginCount, forgotten.FailedLoginLast, forgotten.BlockedUntil));
        Assert.Equal("chosen", (await ChangedAsync(confirmed)).PasswordHash);
        Assert.False(await Users.UpdateAsync(user.UserUniqueId, confirmed, Ct));

        var cleared = await ChangedAsync(new(admin, _clock.Now) { Password = new(null), Preferences = new(null, null) });
        Assert.Equal((null, null, null), (cleared.PasswordHash, cleared.Locale, cleared.TimeZone));
        Assert.Equal(user.SecurityStamp, cleared.SecurityStamp);
        Assert.False(await Users.UpdateAsync(Guid.NewGuid(), new(admin, _clock.Now) { DisplayName = "Nobody" }, Ct));
    }

    [Fact]
    public async Task An_account_is_found_by_the_beginning_of_its_words_until_they_change_or_it_is_deleted()
    {
        // A word of this test alone: the tests share one table.
        var family = $"q{Guid.NewGuid():N}";
        var user = NewUser($"helene.{family}@acme.test");
        user.DisplayName = $"Hélène {family}-Œuvré 100%_[x] 😀 Straße strasse";
        await Users.CreateAsync(user, Ct);
        var other = NewUser();
        other.DisplayName = $"Paul {family}";
        await Users.CreateAsync(other, Ct);

        async Task<IReadOnlyList<Guid>> FindAsync(string text)
            => (await Search.SearchAsync(AccountSearchTerms.Parse(text), null, 100, Ct)).Select(match => match.Account.UserUniqueId).ToList();

        Assert.Equal(new[] { user.UserUniqueId, other.UserUniqueId }.Order(), (await FindAsync(family)).Order());
        Assert.Equal([user.UserUniqueId], await FindAsync($"{family[..20]} HÉL"));
        Assert.Equal([user.UserUniqueId], await FindAsync($"helene.{family}@ac"));
        Assert.Equal([user.UserUniqueId], await FindAsync($"{family} œuvre"));
        Assert.Equal([other.UserUniqueId], await FindAsync($"pau {family}"));
        Assert.Empty(await FindAsync($"{family} marie"));
        // What a "like" would read as a pattern is what the person typed.
        Assert.Equal([user.UserUniqueId], await FindAsync($"{family} 100%_[x"));
        Assert.Empty(await FindAsync($"{family} 1%0"));
        Assert.Empty(await FindAsync($"{family} 1_0"));

        // A change of something else leaves the words; a new name replaces them, and keeps those of the e-mail.
        Assert.True(await Users.UpdateAsync(user.UserUniqueId, new AccountChange(user.AsActor(), _clock.Now) { Preferences = new("fr", null) }, Ct));
        Assert.Equal([user.UserUniqueId], await FindAsync($"{family} hel"));
        var renamed = $"r{Guid.NewGuid():N}";
        var rename = new AccountChange(user.AsActor(), _clock.Now) { DisplayName = $"Hélène {renamed}" };
        Assert.True(await Users.UpdateAsync(user.UserUniqueId, rename, Ct));
        Assert.Equal([user.UserUniqueId], await FindAsync(renamed));
        Assert.Equal([user.UserUniqueId], await FindAsync($"helene.{family}@ac"));
        Assert.Empty(await FindAsync($"{family} oeuvre"));

        Assert.True(await Users.SoftDeleteAsync(user.UserUniqueId, Actor.Parse("admin"), Ct));
        Assert.Empty(await FindAsync(renamed));
        Assert.Equal([other.UserUniqueId], await FindAsync(family));
        Assert.False(await Users.UpdateAsync(user.UserUniqueId, rename, Ct));
        await using var connection = await database.OpenAsync(asApplication: true, Ct);
        await using var words = connection.CreateCommand();
        words.CommandText = $"select count(*) from ident.user_search_terms where user_unique_id = '{user.UserUniqueId}'";
        Assert.Equal(0, Convert.ToInt32(await words.ExecuteScalarAsync(Ct)));
    }

    [Fact]
    public async Task The_accounts_are_read_after_the_last_of_the_previous_page_each_once()
    {
        var family = $"p{Guid.NewGuid():N}";
        var expected = new List<Guid>();
        for (var i = 0; i < 12; i++)
        {
            // Two words of the same beginning: the account comes under the first, once.
            var user = NewUser($"{family}.{(char)('a' + i)}-{i}@acme.test");
            user.DisplayName = $"{family}{(char)('z' - i)} {family}";
            await Users.CreateAsync(user, Ct);
            expected.Add(user.UserUniqueId);
        }

        var found = new List<AccountMatch>();
        for (IReadOnlyList<AccountMatch> page; (page = await Search.SearchAsync([family], found.Count == 0 ? null : new AccountMatchCursor(found[^1].Term, found[^1].Account.UserUniqueId), 5, Ct)).Count > 0;)
            found.AddRange(page);
        Assert.Equal(expected.Order(), found.Select(match => match.Account.UserUniqueId).Order());
        Assert.All(found, match => Assert.Equal(family, match.Term));

        var listed = new List<AuthUser>();
        for (IReadOnlyList<AuthUser> page; (page = await Search.ListByEmailAsync(listed.Count == 0 ? null : listed[^1].Email, 7, Ct)).Count > 0;)
            listed.AddRange(page);
        Assert.Equal(await Users.CountAsync(cancellationToken: Ct), listed.Count);
        Assert.Equal(listed.Count, listed.Select(user => user.UserUniqueId).Distinct().Count());
        Assert.Equal(expected, listed.Where(user => user.Email.StartsWith(family, StringComparison.Ordinal)).Select(user => user.UserUniqueId));
        // The same order as the paging by a count of rows, which a client may have begun with.
        Assert.Equal((await Users.ListAsync(0, listed.Count, cancellationToken: Ct)).Select(user => user.UserUniqueId), listed.Select(user => user.UserUniqueId));
    }

    [Fact]
    public async Task A_language_or_a_time_zone_out_of_its_bounds_is_refused_by_the_schema()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);

        Task ChooseAsync(string? locale, string? timeZone)
            => Users.UpdateAsync(user.UserUniqueId, new AccountChange(user.AsActor(), _clock.Now) { Preferences = new(locale, timeZone) }, Ct);
        await AssertRefusedAsync(() => ChooseAsync("f", null), Refusal.Check);
        await AssertRefusedAsync(() => ChooseAsync(null, ""), Refusal.Check);
    }

    [Fact]
    public async Task An_avatar_is_set_replaced_read_back_and_removed()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        Assert.Null(await Avatars.GetAsync(user.UserUniqueId, Ct));
        Assert.Null(await Avatars.GetModifiedAtAsync(user.UserUniqueId, Ct));

        byte[] first = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3];
        await Avatars.SetAsync(new AccountAvatar { UserUniqueId = user.UserUniqueId, Image = first, ModifiedAt = _clock.Now, ModifiedBy = user.AsActor() }, Ct);
        var stored = await Avatars.GetAsync(user.UserUniqueId, Ct);
        Assert.Equal(first, stored!.Image);
        Assert.Equal(_clock.Now, stored.ModifiedAt);
        Assert.Equal(user.AsActor(), stored.ModifiedBy);

        var replacedAt = _clock.Now.AddMinutes(5);
        var second = new byte[AccountAvatar.MaxImageLength];
        await Avatars.SetAsync(new AccountAvatar { UserUniqueId = user.UserUniqueId, Image = second, ModifiedAt = replacedAt, ModifiedBy = Actor.Parse("admin") }, Ct);
        Assert.Equal(second, (await Avatars.GetAsync(user.UserUniqueId, Ct))!.Image);
        Assert.Equal(replacedAt, await Avatars.GetModifiedAtAsync(user.UserUniqueId, Ct));

        Assert.True(await Avatars.DeleteAsync(user.UserUniqueId, Ct));
        Assert.False(await Avatars.DeleteAsync(user.UserUniqueId, Ct));
        Assert.Null(await Avatars.GetAsync(user.UserUniqueId, Ct));

        // The account stays when it is deleted; its avatar goes with it, in the same transaction.
        await Avatars.SetAsync(new AccountAvatar { UserUniqueId = user.UserUniqueId, Image = first, ModifiedAt = _clock.Now, ModifiedBy = user.AsActor() }, Ct);
        Assert.True(await Users.SoftDeleteAsync(user.UserUniqueId, user.AsActor(), Ct));
        Assert.Null(await Avatars.GetAsync(user.UserUniqueId, Ct));
    }

    [Fact]
    public async Task An_avatar_is_refused_by_the_schema_beyond_its_bounds_or_without_an_account()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        AccountAvatar Avatar(byte[] image, Guid? owner = null)
            => new() { UserUniqueId = owner ?? user.UserUniqueId, Image = image, ModifiedAt = _clock.Now, ModifiedBy = user.AsActor() };

        await AssertRefusedAsync(() => Avatars.SetAsync(Avatar(new byte[AccountAvatar.MaxImageLength + 1]), Ct), Refusal.Check);
        await AssertRefusedAsync(() => Avatars.SetAsync(Avatar([1, 2, 3]), Ct), Refusal.Check);
        await AssertRefusedAsync(() => Avatars.SetAsync(Avatar(new byte[16], Guid.NewGuid()), Ct), Refusal.MissingAccount);
    }

    [Fact]
    public async Task A_second_account_with_the_same_email_is_refused_by_the_schema()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);

        await AssertRefusedAsync(() => Users.CreateAsync(NewUser(user.Email), Ct), Refusal.Duplicate);
    }

    [Fact]
    public async Task Failed_logins_counted_at_once_all_count_and_the_lockout_falls_where_the_policy_says()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        var lockout = TimeSpan.FromMinutes(15);

        // Twenty attempts in flight together: a count read, raised and written back by each would lose most of them.
        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Users.RecordFailedLoginAsync(user.UserUniqueId, _clock.Now, 5, lockout, Ct)));

        Assert.All(results, result => Assert.NotNull(result));
        Assert.Equal(Enumerable.Range(1, 20), results.Select(result => result!.FailedLoginCount).Order());
        Assert.Equal(4, results.Count(result => result!.BlockedUntil is null));
        Assert.All(results.Where(result => result!.FailedLoginCount >= 5), result => Assert.Equal(_clock.Now.Add(lockout), result!.BlockedUntil));
        var stored = await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct);
        Assert.Equal(20, stored!.FailedLoginCount);
        Assert.Equal(_clock.Now, stored.FailedLoginLast);
        Assert.Equal(_clock.Now.Add(lockout), stored.BlockedUntil);
        Assert.All(results, result => Assert.Equal(result!.FailedLoginCount >= 5, result.IsLockedOutAt(_clock.Now)));

        // A failure counted while the account is locked out starts the lockout again from that failure.
        _clock.Advance(TimeSpan.FromMinutes(1));
        var later = await Users.RecordFailedLoginAsync(user.UserUniqueId, _clock.Now, 5, lockout, Ct);
        Assert.Equal(21, later!.FailedLoginCount);
        Assert.Equal(_clock.Now.Add(lockout), later.BlockedUntil);

        Assert.Null(await Users.RecordFailedLoginAsync(Guid.NewGuid(), _clock.Now, 5, lockout, Ct));
    }

    [Fact]
    public async Task A_login_recorded_forgets_the_failures_once_complete_and_replaces_only_the_hash_that_was_verified()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        await Users.RecordFailedLoginAsync(user.UserUniqueId, _clock.Now, 1, TimeSpan.FromMinutes(15), Ct);
        async Task<AuthUser> ReadAsync() => (await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct))!;

        var locked = await ReadAsync();
        Assert.False(await Users.RecordLoginAsync(locked, _clock.Now, completed: true, cancellationToken: Ct));
        Assert.Equal(1, (await ReadAsync()).FailedLoginCount);

        // The lockout over, a second factor is due: the login is written, the failures stay.
        _clock.Advance(TimeSpan.FromMinutes(15));
        Assert.True(await Users.RecordLoginAsync(locked, _clock.Now, completed: false, "remade", Ct));
        var due = await ReadAsync();
        Assert.Equal(_clock.Now, due.LastLogin);
        Assert.Equal("remade", due.PasswordHash);
        Assert.Equal(1, due.FailedLoginCount);
        Assert.NotNull(due.FailedLoginLast);
        Assert.NotNull(due.BlockedUntil);
        Assert.Equal(user.ModifiedAt, due.ModifiedAt);

        // Read before the hash was remade: two logins at once both hold, and the second remakes nothing.
        Assert.True(await Users.RecordLoginAsync(locked, _clock.Now, completed: true, "remade twice", Ct));
        var complete = await ReadAsync();
        Assert.Equal("remade", complete.PasswordHash);
        Assert.Equal(0, complete.FailedLoginCount);
        Assert.Null(complete.FailedLoginLast);
        Assert.Null(complete.BlockedUntil);

        await Users.RenewSecurityStampAsync(user.UserUniqueId, SecurityStamps.New(), Ct);
        Assert.False(await Users.RecordLoginAsync(complete, _clock.Now, completed: true, cancellationToken: Ct));
        Assert.True(await Users.SoftDeleteAsync(user.UserUniqueId, Actor.Parse("admin"), Ct));
        Assert.False(await Users.RecordLoginAsync(complete, _clock.Now, completed: true, cancellationToken: Ct));
    }

    [Theory]
    [InlineData("blocked")]
    [InlineData("password")]
    [InlineData("locked out")]
    public async Task What_changes_while_a_login_verifies_the_password_holds_and_refuses_the_login(string change)
    {
        using var host = new TestHost();   // the services around the login, in memory; the accounts are those of the engine
        var hasher = host.Get<PasswordHasher>();
        var user = NewUser();
        user.PasswordHash = hasher.Hash("Correct-Horse-9");
        await Users.CreateAsync(user, Ct);
        var chosen = hasher.Hash("Another-Horse-10");
        var login = ActivatorUtilities.CreateInstance<LoginService>(host.Services, InterruptedUserStore.Around(Users, async () =>
        {
            if (change == "locked out")
            {
                await Users.RecordFailedLoginAsync(user.UserUniqueId, host.Clock.Now, 1, TimeSpan.FromMinutes(15), Ct);
                return;
            }
            var admin = new AccountChange(Actor.Parse("admin"), host.Clock.Now);
            Assert.True(await Users.UpdateAsync(user.UserUniqueId, change == "blocked" ? admin with { IsEnabled = false } : admin with { Password = new(chosen) }, Ct));
            Assert.True(await Users.RenewSecurityStampAsync(user.UserUniqueId, SecurityStamps.New(), Ct));
        }));

        var result = await login.AuthenticateAsync(user.Email, "Correct-Horse-9", cancellationToken: Ct);

        Assert.Equal(LoginStep.Failed, result.Step);
        Assert.Equal(IdentityErrors.InvalidCredentials, result.Error);
        var after = (await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct))!;
        Assert.Equal(change != "blocked", after.IsEnabled);
        Assert.Equal(change == "password" ? chosen : user.PasswordHash, after.PasswordHash);
        Assert.Equal(change == "locked out" ? 1 : 0, after.FailedLoginCount);
        Assert.Equal(change == "locked out", after.BlockedUntil is not null);
        Assert.Null(after.LastLogin);
    }

    // A service whose first reading of an account is followed by meanwhile: the accounts of the engine, the rest in memory.
    private TService Interrupted<TService>(TestHost host, Func<Task> meanwhile)
        => ActivatorUtilities.CreateInstance<TService>(host.Services, InterruptedUserStore.Around(Users, meanwhile));

    [Fact]
    public async Task Two_gestures_at_once_on_an_account_both_hold()
    {
        using var host = new TestHost();
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        var administration = ActivatorUtilities.CreateInstance<AccountAdministrationService>(host.Services, Users);
        var profiles = Interrupted<ProfileService>(host, async () =>
        {
            Assert.True((await administration.BlockAsync(user.UserUniqueId, Actor.Parse("admin"), Ct)).IsSuccess);
            await Users.RecordFailedLoginAsync(user.UserUniqueId, _clock.Now, 5, TimeSpan.FromMinutes(15), Ct);
        });

        Assert.True((await profiles.UpdateAsync(user.UserUniqueId, "Jane Doe", "fr", null, Ct)).IsSuccess);

        var after = (await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct))!;
        Assert.Equal("Jane Doe", after.DisplayName);
        Assert.Equal("fr", after.Locale);
        Assert.False(after.IsEnabled);
        Assert.Equal(1, after.FailedLoginCount);
    }

    [Theory]
    [InlineData("blocked")]
    [InlineData("password")]
    [InlineData("locked out")]
    public async Task What_changes_while_the_current_password_is_verified_holds_and_refuses_the_new_one(string change)
    {
        using var host = new TestHost();
        var user = NewUser();
        user.PasswordHash = host.Get<PasswordHasher>().Hash("Correct-Horse-9");
        await Users.CreateAsync(user, Ct);
        var administration = ActivatorUtilities.CreateInstance<AccountAdministrationService>(host.Services, Users);
        AuthUser? meanwhile = null;
        var account = Interrupted<AccountService>(host, async () =>
        {
            if (change == "blocked")
                Assert.True((await administration.BlockAsync(user.UserUniqueId, Actor.Parse("admin"), Ct)).IsSuccess);
            else if (change == "locked out")
                await Users.RecordFailedLoginAsync(user.UserUniqueId, host.Clock.Now, 1, TimeSpan.FromMinutes(15), Ct);
            else
                Assert.True((await ActivatorUtilities.CreateInstance<AccountService>(host.Services, Users).ChangePasswordAsync(user.UserUniqueId, "Correct-Horse-9", "Another-Horse-10", cancellationToken: Ct)).IsSuccess);
            meanwhile = await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct);
        });

        var changed = await account.ChangePasswordAsync(user.UserUniqueId, "Correct-Horse-9", "New-Horse-10", cancellationToken: Ct);

        Assert.Equal(IdentityErrors.InvalidCurrentPassword, changed.Error);
        var after = (await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct))!;
        Assert.Equal(meanwhile!.PasswordHash, after.PasswordHash);
        Assert.Equal(change != "blocked", after.IsEnabled);
        Assert.Equal(change == "locked out", after.BlockedUntil is not null);
        Assert.Equal(meanwhile.SecurityStamp, after.SecurityStamp);
    }

    [Fact]
    public async Task A_deleted_account_stays_hidden_and_keeps_its_id_and_a_disabled_one_is_blocked_at_the_door()
    {
        var deleted = NewUser();
        var address = deleted.Email;
        var disabled = NewUser(enabled: false);
        var fine = NewUser();
        await Users.CreateAsync(deleted, Ct);
        await Users.CreateAsync(disabled, Ct);
        await Users.CreateAsync(fine, Ct);

        Assert.True(await Users.SoftDeleteAsync(deleted.UserUniqueId, Actor.Parse("admin"), Ct));
        Assert.False(await Users.SoftDeleteAsync(deleted.UserUniqueId, Actor.Parse("admin"), Ct));
        Assert.False(await Users.UpdateAsync(deleted.UserUniqueId, new AccountChange(Actor.Parse("admin"), _clock.Now) { IsEnabled = true }, Ct));

        Assert.Null(await Users.GetByUniqueIdAsync(deleted.UserUniqueId, Ct));
        Assert.Null(await Users.GetByEmailAsync(deleted.Email, Ct));
        Assert.DoesNotContain(deleted.UserUniqueId, (await Users.ListAsync(0, 1000, cancellationToken: Ct)).Select(u => u.UserUniqueId));
        var withDeleted = (await Users.ListAsync(0, 1000, includeDeleted: true, Ct)).Single(u => u.UserUniqueId == deleted.UserUniqueId);
        Assert.True(withDeleted.IsDeleted);
        Assert.Equal(Actor.Parse("admin"), withDeleted.DeletedBy);
        Assert.Equal(_clock.Now, withDeleted.DeletedAt);
        // The address went with the deletion: it is free for a new account, under a new identity.
        Assert.Equal($"deleted:{deleted.UserUniqueId:N}", withDeleted.Email);
        await Users.CreateAsync(NewUser(email: address), Ct);
        Assert.NotEqual(deleted.UserUniqueId, (await Users.GetByEmailAsync(address, Ct))!.UserUniqueId);
        Assert.True(await Users.CountAsync(includeDeleted: true, Ct) > await Users.CountAsync(cancellationToken: Ct));

        // The id of a deleted account is taken for good.
        var sameId = NewUser();
        sameId.UserUniqueId = deleted.UserUniqueId;
        await AssertRefusedAsync(() => Users.CreateAsync(sameId, Ct), Refusal.Duplicate);

        var blocked = (await Users.ListBlockedAsync(Ct)).Select(u => u.UserUniqueId).ToList();
        Assert.Contains(deleted.UserUniqueId, blocked);
        Assert.Contains(disabled.UserUniqueId, blocked);
        Assert.DoesNotContain(fine.UserUniqueId, blocked);
    }

    [Fact]
    public async Task Login_events_are_appended_and_read_newest_first()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        await Logins.AddAsync(new LoginEvent { UserUniqueId = user.UserUniqueId, Email = user.Email, Success = false, FailReason = LoginFailureReasons.InvalidCredentials, IpAddress = "10.0.0.1", CreatedAt = _clock.Now }, Ct);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await Logins.AddAsync(new LoginEvent { UserUniqueId = user.UserUniqueId, Email = user.Email, Success = true, UserAgent = "wpf", CreatedAt = _clock.Now }, Ct);
        await Logins.AddAsync(new LoginEvent { UserUniqueId = Guid.Empty, Email = "nobody@acme.test", Success = false, FailReason = LoginFailureReasons.InvalidCredentials, CreatedAt = _clock.Now }, Ct);

        var recent = await Logins.GetRecentAsync(user.UserUniqueId, 20, Ct);

        Assert.Equal(2, recent.Count);
        Assert.True(recent[0].Success);
        Assert.Equal("wpf", recent[0].UserAgent);
        Assert.Equal(LoginFailureReasons.InvalidCredentials, recent[1].FailReason);
        Assert.Equal("10.0.0.1", recent[1].IpAddress);
        Assert.Single(await Logins.GetRecentAsync(user.UserUniqueId, 1, Ct));
    }

    [Fact]
    public async Task An_account_token_is_read_back_by_its_hash_consumed_once_and_revoked()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        AccountToken Issued(string hash, AccountTokenPurpose purpose = AccountTokenPurpose.PasswordReset, Guid? owner = null) => new()
        {
            TokenHash = hash, UserUniqueId = owner ?? user.UserUniqueId, Purpose = purpose, Delivery = TokenDelivery.Hand, Email = user.Email,
            CreatedAt = _clock.Now, CreatedBy = Actor.Parse("admin"), ExpiresAt = _clock.Now.AddHours(1), IpAddress = "10.0.0.2",
        };
        Assert.Null(await Tokens.LastIssuedAtAsync(user.UserUniqueId, AccountTokenPurpose.PasswordReset, Ct));
        var token = Issued(AccountTokens.New().Hash);
        await Tokens.CreateAsync(token, Ct);
        Assert.Equal(_clock.Now, await Tokens.LastIssuedAtAsync(user.UserUniqueId, AccountTokenPurpose.PasswordReset, Ct));
        Assert.Null(await Tokens.LastIssuedAtAsync(user.UserUniqueId, AccountTokenPurpose.Activation, Ct));

        var found = await Tokens.GetAsync(token.TokenHash, Ct);
        Assert.NotNull(found);
        Assert.True(found.IsValidAt(_clock.Now));
        Assert.Equal(user.UserUniqueId, found.UserUniqueId);
        Assert.Equal(TokenDelivery.Hand, found.Delivery);
        Assert.Equal(AccountTokenPurpose.PasswordReset, found.Purpose);
        Assert.Equal("admin", found.CreatedBy.Value);
        Assert.Equal("10.0.0.2", found.IpAddress);
        Assert.Null(await Tokens.GetAsync(AccountTokens.New().Hash, Ct));

        var consumedAt = _clock.Now.AddMinutes(5);
        Assert.True(await Tokens.TryConsumeAsync(token.TokenHash, consumedAt, Ct));
        Assert.False(await Tokens.TryConsumeAsync(token.TokenHash, consumedAt.AddHours(1), Ct));   // the first use holds
        var consumed = await Tokens.GetAsync(token.TokenHash, Ct);
        Assert.Equal(consumedAt, consumed!.ConsumedAt);
        Assert.False(consumed.IsValidAt(_clock.Now));

        // Revoking reaches the usable tokens of the purpose, and a revoked token is not consumed.
        var reset = Issued(AccountTokens.New().Hash);
        var activation = Issued(AccountTokens.New().Hash, AccountTokenPurpose.Activation);
        var revert = Issued(AccountTokens.New().Hash, AccountTokenPurpose.EmailRevert);
        var approval = Issued(AccountTokens.New().Hash, AccountTokenPurpose.EmailChangeApproval);
        await Tokens.CreateAsync(reset, Ct);
        await Tokens.CreateAsync(activation, Ct);
        await Tokens.CreateAsync(revert, Ct);
        await Tokens.CreateAsync(approval, Ct);
        Assert.Equal(AccountTokenPurpose.EmailChangeApproval, (await Tokens.GetAsync(approval.TokenHash, Ct))!.Purpose);
        await Tokens.RevokeOutstandingAsync(user.UserUniqueId, AccountTokenPurpose.PasswordReset, _clock.Now, Ct);
        Assert.NotNull((await Tokens.GetAsync(reset.TokenHash, Ct))!.RevokedAt);
        Assert.False(await Tokens.TryConsumeAsync(reset.TokenHash, _clock.Now, Ct));
        Assert.True((await Tokens.GetAsync(activation.TokenHash, Ct))!.IsValidAt(_clock.Now));
        Assert.Equal(AccountTokenPurpose.EmailRevert, (await Tokens.GetAsync(revert.TokenHash, Ct))!.Purpose);

        // A token of an account that does not exist, or a hash that is not one, is refused by the schema.
        await AssertRefusedAsync(() => Tokens.CreateAsync(Issued(AccountTokens.New().Hash, owner: Guid.NewGuid()), Ct), Refusal.MissingAccount);
        await AssertRefusedAsync(() => Tokens.CreateAsync(Issued(new string('Z', 64)), Ct), Refusal.Check);
        await AssertRefusedAsync(() => Tokens.CreateAsync(Issued(AccountTokens.New().Hash.ToUpperInvariant()), Ct), Refusal.Check);
    }

    [Fact]
    public async Task The_purge_deletes_what_came_due_by_its_date_and_says_how_much()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        var old = _clock.Now.AddDays(-400);
        await Logins.AddAsync(new LoginEvent { UserUniqueId = user.UserUniqueId, Email = user.Email, Success = false, CreatedAt = old }, Ct);
        await Logins.AddAsync(new LoginEvent { UserUniqueId = user.UserUniqueId, Email = user.Email, Success = true, CreatedAt = _clock.Now }, Ct);
        AccountToken Token(DateTimeOffset expiresAt) => new()
        {
            TokenHash = AccountTokens.New().Hash, UserUniqueId = user.UserUniqueId, Purpose = AccountTokenPurpose.PasswordReset,
            Delivery = TokenDelivery.Email, Email = user.Email, CreatedAt = expiresAt.AddHours(-1), CreatedBy = user.AsActor(), ExpiresAt = expiresAt,
        };
        await Tokens.CreateAsync(Token(old), Ct);
        var live = Token(_clock.Now.AddHours(1));
        await Tokens.CreateAsync(live, Ct);
        var email = $"{Guid.NewGuid():N}@acme.test";
        await Verifications.UpsertAsync(new EmailVerification { Email = email, CodeHash = AccountTokens.Hash("1234"), CreatedAt = old, ExpiresAt = old.AddMinutes(15) }, Ct);

        var cutoff = _clock.Now.AddDays(-180);
        Assert.True(await Logins.DeleteBeforeAsync(cutoff, Ct) >= 1);
        Assert.True(await Tokens.DeleteExpiredBeforeAsync(cutoff, Ct) >= 1);
        Assert.True(await Verifications.DeleteExpiredBeforeAsync(cutoff, Ct) >= 1);

        Assert.True(Assert.Single(await Logins.GetRecentAsync(user.UserUniqueId, 10, Ct)).Success);
        Assert.NotNull(await Tokens.GetAsync(live.TokenHash, Ct));
        Assert.Null(await Verifications.GetAsync(email, EmailVerificationPurpose.Registration, Ct));
    }

    [Fact]
    public async Task An_email_verification_is_one_per_email_and_purpose_replaced_by_a_new_request_counted_marked_and_deleted()
    {
        const EmailVerificationPurpose Registration = EmailVerificationPurpose.Registration;
        const EmailVerificationPurpose Change = EmailVerificationPurpose.EmailChange;
        var email = $"{Guid.NewGuid():N}@acme.test";
        await Verifications.UpsertAsync(new EmailVerification { Email = email, Purpose = Registration, CodeHash = AccountTokens.Hash("1234"), CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(15) }, Ct);
        await Verifications.IncrementAttemptsAsync(email, Registration, Ct);
        await Verifications.IncrementAttemptsAsync(email, Registration, Ct);
        Assert.Equal(2, (await Verifications.GetAsync(email, Registration, Ct))!.Attempts);

        // Another purpose on the same e-mail is another row, with its requester; the registration's stays as it was.
        var jane = Guid.NewGuid();
        await Verifications.UpsertAsync(new EmailVerification { Email = email, Purpose = Change, RequestedBy = jane, CodeHash = AccountTokens.Hash("5678"), CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(15) }, Ct);
        var change = await Verifications.GetAsync(email, Change, Ct);
        Assert.Equal(Change, change!.Purpose);
        Assert.Equal(jane, change.RequestedBy);
        Assert.Equal(AccountTokens.Hash("5678"), change.CodeHash);
        Assert.Equal(AccountTokens.Hash("1234"), (await Verifications.GetAsync(email, Registration, Ct))!.CodeHash);
        Assert.Null((await Verifications.GetAsync(email, Registration, Ct))!.RequestedBy);

        _clock.Advance(TimeSpan.FromMinutes(1));
        await Verifications.UpsertAsync(new EmailVerification { Email = email, Purpose = Registration, CodeHash = AccountTokens.Hash("9876543210"), CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(15), IpAddress = "10.0.0.3" }, Ct);
        var replaced = await Verifications.GetAsync(email, Registration, Ct);
        Assert.Equal(AccountTokens.Hash("9876543210"), replaced!.CodeHash);
        Assert.Equal(0, replaced.Attempts);
        Assert.False(replaced.IsVerified);

        await Verifications.MarkVerifiedAsync(email, Registration, Ct);
        Assert.True((await Verifications.GetAsync(email, Registration, Ct))!.IsVerified);
        Assert.False((await Verifications.GetAsync(email, Change, Ct))!.IsVerified);
        await Verifications.DeleteAsync(email, Registration, Ct);
        Assert.Null(await Verifications.GetAsync(email, Registration, Ct));
        Assert.NotNull(await Verifications.GetAsync(email, Change, Ct));
        await Verifications.DeleteAsync(email, Change, Ct);

        // A hash that is not 64 lowercase hexadecimal digits is refused by the schema — a code in clear first —; so is a
        // requester that does not go with the purpose.
        await AssertRefusedAsync(() => Verifications.UpsertAsync(new EmailVerification { Email = email, CodeHash = "123456", CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(15) }, Ct), Refusal.Check);
        await AssertRefusedAsync(() => Verifications.UpsertAsync(new EmailVerification { Email = email, CodeHash = AccountTokens.Hash("1234").ToUpperInvariant(), CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(15) }, Ct), Refusal.Check);
        await AssertRefusedAsync(() => Verifications.UpsertAsync(new EmailVerification { Email = email, Purpose = Registration, RequestedBy = jane, CodeHash = AccountTokens.Hash("1234"), CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(15) }, Ct), Refusal.Check);
        await AssertRefusedAsync(() => Verifications.UpsertAsync(new EmailVerification { Email = email, Purpose = Change, RequestedBy = null, CodeHash = AccountTokens.Hash("1234"), CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(15) }, Ct), Refusal.Check);
    }

    [Fact]
    public async Task A_login_code_is_one_per_account_replaced_spent_once_before_its_expiry_and_purged()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        var id = user.UserUniqueId;
        LoginCode Code(string code, DateTimeOffset at, Guid? owner = null)
            => new() { UserUniqueId = owner ?? id, CodeHash = AccountTokens.Hash(code), CreatedAt = at, ExpiresAt = at.AddMinutes(10) };
        Assert.Null(await LoginCodes.LastIssuedAtAsync(id, Ct));

        await LoginCodes.SetAsync(Code("first", _clock.Now), Ct);
        Assert.Equal(_clock.Now, await LoginCodes.LastIssuedAtAsync(id, Ct));
        _clock.Advance(TimeSpan.FromMinutes(1));
        // Sent together, the replacements leave one row, the last one written.
        await Task.WhenAll(Enumerable.Range(0, 8).Select(i => LoginCodes.SetAsync(Code($"racing{i}", _clock.Now), Ct)));
        await LoginCodes.SetAsync(Code("second", _clock.Now), Ct);
        Assert.Equal(_clock.Now, await LoginCodes.LastIssuedAtAsync(id, Ct));

        Assert.False(await LoginCodes.TryConsumeAsync(id, AccountTokens.Hash("first"), _clock.Now, Ct));
        Assert.False(await LoginCodes.TryConsumeAsync(Guid.NewGuid(), AccountTokens.Hash("second"), _clock.Now, Ct));
        Assert.False(await LoginCodes.TryConsumeAsync(id, AccountTokens.Hash("second"), _clock.Now.AddMinutes(10), Ct));
        var tries = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => LoginCodes.TryConsumeAsync(id, AccountTokens.Hash("second"), _clock.Now, Ct)));
        Assert.Single(tries, spent => spent);
        Assert.Null(await LoginCodes.LastIssuedAtAsync(id, Ct));

        // An expired code stays until the purge.
        await LoginCodes.SetAsync(Code("third", _clock.Now.AddDays(-1)), Ct);
        Assert.NotNull(await LoginCodes.LastIssuedAtAsync(id, Ct));
        Assert.True(await LoginCodes.DeleteExpiredBeforeAsync(_clock.Now, Ct) >= 1);
        Assert.Null(await LoginCodes.LastIssuedAtAsync(id, Ct));

        // A code in clear is refused by the schema, and so is a code for no account.
        await AssertRefusedAsync(() => LoginCodes.SetAsync(new LoginCode { UserUniqueId = id, CodeHash = "123456", CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(10) }, Ct), Refusal.Check);
        await AssertRefusedAsync(() => LoginCodes.SetAsync(Code("orphan", _clock.Now, Guid.NewGuid()), Ct), Refusal.MissingAccount);
    }

    [Fact]
    public async Task The_security_stamp_is_written_at_creation_renewed_alone_and_never_by_an_update()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);
        var read = (await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct))!;
        Assert.Equal(user.SecurityStamp, read.SecurityStamp);

        var renewed = SecurityStamps.New();
        Assert.True(await Users.RenewSecurityStampAsync(user.UserUniqueId, renewed, Ct));
        Assert.True(await Users.UpdateAsync(user.UserUniqueId, new AccountChange(read.AsActor(), _clock.Now) { DisplayName = "Jane Doe" }, Ct));
        var after = (await Users.GetByUniqueIdAsync(user.UserUniqueId, Ct))!;
        Assert.Equal("Jane Doe", after.DisplayName);
        Assert.Equal(renewed, after.SecurityStamp);

        Assert.False(await Users.RenewSecurityStampAsync(Guid.NewGuid(), SecurityStamps.New(), Ct));
        await AssertRefusedAsync(() => Users.RenewSecurityStampAsync(user.UserUniqueId, "NOT-A-STAMP-NOT-A-STAMP-NOT-A-ST", Ct), Refusal.Check);
    }

    [Fact]
    public async Task Upserts_racing_on_the_same_key_leave_one_row()
    {
        var email = $"{Guid.NewGuid():N}@acme.test";
        var user = NewUser();
        await Users.CreateAsync(user, Ct);

        await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Verifications.UpsertAsync(
            new EmailVerification { Email = email, CodeHash = AccountTokens.Hash($"{1000 + i}"), CreatedAt = _clock.Now, ExpiresAt = _clock.Now.AddMinutes(15) }, Ct)));
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Mfa.SetPendingSecretAsync(user.UserUniqueId, "JBSWY3DPEHPK3PXP", Ct)));

        Assert.NotNull(await Verifications.GetAsync(email, EmailVerificationPurpose.Registration, Ct));
        Assert.Equal("JBSWY3DPEHPK3PXP", (await Mfa.GetAsync(user.UserUniqueId, Ct))!.PendingSecret);
    }

    [Fact]
    public async Task The_second_factor_goes_from_pending_to_enabled_by_authenticator_or_by_email_and_back()
    {
        var user = NewUser();
        var other = NewUser();
        await Users.CreateAsync(user, Ct);
        await Users.CreateAsync(other, Ct);
        Assert.Null(await Mfa.GetAsync(user.UserUniqueId, Ct));

        await Mfa.SetPendingSecretAsync(user.UserUniqueId, "JBSWY3DPEHPK3PXP", Ct);
        var pending = await Mfa.GetAsync(user.UserUniqueId, Ct);
        Assert.Equal("JBSWY3DPEHPK3PXP", pending!.PendingSecret);
        Assert.False(pending.IsEnabled);

        var enabledAt = _clock.Now;
        // The secret whose code was checked, and no other: another enrollment may have replaced it meanwhile.
        Assert.False(await Mfa.EnableAsync(user.UserUniqueId, "KRSXG5CTMVRXEZLU", enabledAt, Ct));
        Assert.False((await Mfa.GetAsync(user.UserUniqueId, Ct))!.IsEnabled);
        Assert.True(await Mfa.EnableAsync(user.UserUniqueId, "JBSWY3DPEHPK3PXP", enabledAt, Ct));
        var enabled = await Mfa.GetAsync(user.UserUniqueId, Ct);
        Assert.True(enabled!.IsEnabled);
        Assert.Equal("JBSWY3DPEHPK3PXP", enabled.TotpSecret);
        Assert.Null(enabled.PendingSecret);
        Assert.Equal(enabledAt, enabled.EnabledAt);
        Assert.Equal(MfaMethod.Totp, enabled.Method);
        Assert.Equal(new HashSet<Guid> { user.UserUniqueId }, await Mfa.GetEnabledUserIdsAsync([user.UserUniqueId, other.UserUniqueId], Ct));
        Assert.Empty(await Mfa.GetEnabledUserIdsAsync([], Ct));

        // A second factor enabled is not replaced, even by a secret pending since.
        await Mfa.SetPendingSecretAsync(user.UserUniqueId, "KRSXG5CTMVRXEZLU", Ct);
        Assert.False(await Mfa.EnableAsync(user.UserUniqueId, "KRSXG5CTMVRXEZLU", enabledAt, Ct));
        Assert.Equal("JBSWY3DPEHPK3PXP", (await Mfa.GetAsync(user.UserUniqueId, Ct))!.TotpSecret);

        // A code is accepted once: the step recorded only moves forward, atomically.
        Assert.Null(enabled.LastUsedStep);
        Assert.True(await Mfa.TryUseStepAsync(user.UserUniqueId, 100, Ct));
        Assert.False(await Mfa.TryUseStepAsync(user.UserUniqueId, 100, Ct));
        Assert.False(await Mfa.TryUseStepAsync(user.UserUniqueId, 99, Ct));
        Assert.True(await Mfa.TryUseStepAsync(user.UserUniqueId, 101, Ct));
        Assert.Equal(101, (await Mfa.GetAsync(user.UserUniqueId, Ct))!.LastUsedStep);

        // A protected secret — a slot, a nonce, a ciphertext and a tag — fits, and is replaced under another key.
        var protectedSecret = "2:" + Convert.ToBase64String(new byte[12 + 32 + 16]);
        await Mfa.ReplaceTotpSecretAsync(user.UserUniqueId, protectedSecret, Ct);
        Assert.Equal(protectedSecret, (await Mfa.GetAsync(user.UserUniqueId, Ct))!.TotpSecret);

        await Mfa.EnableEmailAsync(other.UserUniqueId, enabledAt, Ct);
        var byEmail = await Mfa.GetAsync(other.UserUniqueId, Ct);
        Assert.Equal(MfaMethod.Email, byEmail!.Method);
        Assert.True(byEmail.IsEnabled);
        Assert.Null(byEmail.TotpSecret);

        await Mfa.DisableAsync(user.UserUniqueId, Ct);
        var disabled = await Mfa.GetAsync(user.UserUniqueId, Ct);
        Assert.False(disabled!.IsEnabled);
        Assert.Null(disabled.TotpSecret);
        Assert.Null(disabled.EnabledAt);
    }

    [Fact]
    public async Task Recovery_codes_are_replaced_as_a_set_and_each_is_spent_once()
    {
        var user = NewUser();
        await Users.CreateAsync(user, Ct);

        await RecoveryCodes.ReplaceAllAsync(user.UserUniqueId, ["h1", "h2", "h3"], Ct);
        Assert.Equal(3, await RecoveryCodes.CountUnusedAsync(user.UserUniqueId, Ct));
        Assert.True(await RecoveryCodes.MarkUsedAsync(user.UserUniqueId, "h2", Ct));
        Assert.False(await RecoveryCodes.MarkUsedAsync(user.UserUniqueId, "h2", Ct));
        Assert.False(await RecoveryCodes.MarkUsedAsync(user.UserUniqueId, "nope", Ct));
        Assert.Equal(new[] { "h1", "h3" }, (await RecoveryCodes.GetUnusedHashesAsync(user.UserUniqueId, Ct)).Order());

        await RecoveryCodes.ReplaceAllAsync(user.UserUniqueId, ["n1"], Ct);
        Assert.Equal(["n1"], await RecoveryCodes.GetUnusedHashesAsync(user.UserUniqueId, Ct));

        await RecoveryCodes.DeleteAllAsync(user.UserUniqueId, Ct);
        Assert.Equal(0, await RecoveryCodes.CountUnusedAsync(user.UserUniqueId, Ct));
        Assert.Empty(await RecoveryCodes.GetUnusedHashesAsync(user.UserUniqueId, Ct));
    }

    [Fact]
    public async Task The_application_role_has_no_right_on_the_record_of_the_installation()
    {
        database.SkipWhenUnavailable();
        await using var connection = await database.OpenAsync(asApplication: true, Ct);
        await using var command = connection.CreateCommand();
        command.CommandText = $"insert into {Declaration.MigrationsTable} (version, script_name, checksum, applied_by) values (9, 'x', 'x', 'x')";

        await AssertRefusedAsync(() => command.ExecuteNonQueryAsync(Ct), Refusal.PermissionDenied);
    }
}
