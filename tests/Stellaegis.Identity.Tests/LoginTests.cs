using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;
using Stellaegis.Primitives;

namespace Stellaegis.Identity.Tests;

/// <summary>A person signing in.</summary>
public sealed class LoginTests
{
    [Fact]
    public async Task The_right_password_signs_the_person_in_with_their_subject_and_records_the_login()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();

        var result = await host.Get<LoginService>().AuthenticateAsync("JANE@acme.test", "Correct-Horse-9", ipAddress: "10.0.0.1");

        Assert.Equal(LoginStep.Succeeded, result.Step);
        Assert.True(result.Succeeded);
        Assert.Equal(id.ToString("N"), result.Principal!.FindFirst("sub")!.Value);
        Assert.Equal("jane@acme.test", result.Principal.FindFirst("email")!.Value);
        Assert.Equal([AuthenticationMethods.Password], result.Principal.FindAll(AuthenticationMethods.ClaimType).Select(c => c.Value));
        Assert.Equal(LoginService.DefaultAuthenticationType, result.Principal.Identity!.AuthenticationType);
        Assert.Equal(host.Clock.Now.ToUnixTimeSeconds().ToString(), result.Principal.FindFirst(AuthenticationTime.ClaimType)!.Value);
        var user = await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id);
        Assert.Equal(host.Clock.Now, user!.LastLogin);
        var loginEvent = Assert.Single(await host.Get<ILoginEventStore>().GetRecentAsync(id));
        Assert.True(loginEvent.Success);
        Assert.Equal("10.0.0.1", loginEvent.IpAddress);
    }

    [Fact]
    public async Task A_hash_made_with_a_former_iteration_count_is_remade_at_the_login_that_verified_it()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var users = host.Get<IAuthUserStore>();
        var former = new PasswordHasher(Microsoft.Extensions.Options.Options.Create(new IdentityOptions { PasswordHasher = { Pepper = TestHost.Pepper, Iterations = 1500 } }));
        await users.UpdateAsync(id, new AccountChange(Actor.Parse("admin"), host.Clock.Now) { Password = new AccountPassword(former.Hash("Correct-Horse-9")) });
        var user = (await users.GetByUniqueIdAsync(id))!;
        Assert.StartsWith("pbkdf2_sha256$1500$", user.PasswordHash);
        Assert.True(host.Get<PasswordHasher>().NeedsRehash(user.PasswordHash));

        Assert.True((await host.Get<LoginService>().AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Succeeded);

        var remade = (await users.GetByUniqueIdAsync(id))!.PasswordHash!;
        Assert.StartsWith("pbkdf2_sha256$1000$", remade);
        Assert.False(host.Get<PasswordHasher>().NeedsRehash(remade));
        Assert.True(host.Get<PasswordHasher>().Verify("Correct-Horse-9", remade));
    }

    [Fact]
    public async Task A_wrong_password_an_unknown_email_and_a_disabled_account_get_the_same_answer()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var login = host.Get<LoginService>();

        var wrong = await login.AuthenticateAsync("jane@acme.test", "nope");
        var unknown = await login.AuthenticateAsync("nobody@acme.test", "Correct-Horse-9");
        await host.Get<AccountAdministrationService>().BlockAsync(id, Actor.Parse("admin"));
        var disabled = await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9");
        var blank = await login.AuthenticateAsync("", "");

        foreach (var result in new[] { wrong, unknown, disabled, blank })
        {
            Assert.Equal(LoginStep.Failed, result.Step);
            Assert.Equal(IdentityErrors.InvalidCredentials, result.Error);
            Assert.Null(result.Principal);
        }
        Assert.Equal(1, (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.FailedLoginCount);
        Assert.Equal(LoginFailureReasons.InvalidCredentials, (await host.Get<ILoginEventStore>().GetRecentAsync(Guid.Empty)).Single().FailReason);
        Assert.Equal(2, (await host.Get<ILoginEventStore>().GetRecentAsync(id)).Count);
    }

    [Fact]
    public async Task Too_many_failed_logins_lock_the_account_until_the_lockout_ends()
    {
        using var host = new TestHost(o => { o.LoginPolicy.MaxFailedAttempts = 2; o.LoginPolicy.LockoutDuration = TimeSpan.FromMinutes(15); });
        var id = await host.CreateUserAsync();
        var login = host.Get<LoginService>();

        await login.AuthenticateAsync("jane@acme.test", "nope");
        host.Clock.Advance(TimeSpan.FromSeconds(1));
        await login.AuthenticateAsync("jane@acme.test", "nope");
        host.Clock.Advance(TimeSpan.FromSeconds(1));
        var locked = await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9");
        Assert.Equal(LoginStep.LockedOut, locked.Step);
        Assert.Equal(IdentityErrors.InvalidCredentials, locked.Error);   // what anyone is told: the lockout would say the account exists
        Assert.Equal(LoginFailureReasons.LockedOut, (await host.Get<ILoginEventStore>().GetRecentAsync(id)).First().FailReason);

        host.Clock.Advance(TimeSpan.FromMinutes(16));
        var again = await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9");
        Assert.True(again.Succeeded);
        Assert.Equal(0, (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.FailedLoginCount);
    }

    [Fact]
    public async Task A_second_factor_is_asked_when_enabled_and_set_up_when_the_policy_requires_one()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var mfa = host.Get<MfaService>();
        var secret = await mfa.BeginSetupAsync(id);
        var code = new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(host.Clock.Now.UtcDateTime);
        Assert.True((await mfa.ConfirmSetupAsync(id, code)).IsSuccess);

        var result = await host.Get<LoginService>().AuthenticateAsync("jane@acme.test", "Correct-Horse-9");
        Assert.Equal(LoginStep.RequiresMfa, result.Step);
        Assert.Equal(id, result.UserUniqueId);
        Assert.Equal("jane@acme.test", result.Email);
        Assert.False(await mfa.ValidateCodeAsync(id, code));   // spent by the setup
        host.Clock.Advance(TimeSpan.FromSeconds(30));
        Assert.True(await mfa.ValidateCodeAsync(id, new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(host.Clock.Now.UtcDateTime)));
        Assert.False(await mfa.ValidateCodeAsync(id, "000000"));
        var principal = await host.Get<LoginService>().CreatePrincipalAsync(id, AuthenticationMethods.PasswordAndCode);
        Assert.Equal(id.ToString("N"), principal!.FindFirst("sub")!.Value);
        Assert.Equal(["pwd", "otp", "mfa"], principal.FindAll("amr").Select(c => c.Value));
        await Assert.ThrowsAsync<ArgumentException>(() => host.Get<LoginService>().CreatePrincipalAsync(id, []));

        using var required = new TestHost(o => o.Mfa.RequireForAllUsers = true);
        var other = await required.CreateUserAsync();
        var setup = await required.Get<LoginService>().AuthenticateAsync("jane@acme.test", "Correct-Horse-9");
        Assert.Equal(LoginStep.RequiresMfaSetup, setup.Step);
        Assert.Equal(other, setup.UserUniqueId);
    }

    [Fact]
    public async Task A_wrong_second_factor_counts_as_a_failed_login_and_locks_the_account_like_a_wrong_password()
    {
        using var host = new TestHost(o => { o.LoginPolicy.MaxFailedAttempts = 3; o.LoginPolicy.LockoutDuration = TimeSpan.FromMinutes(15); });
        var id = await host.CreateUserAsync();
        var secret = await EnrollAuthenticatorAsync(host, id);
        var login = host.Get<LoginService>();
        Assert.Equal(LoginStep.RequiresMfa, (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Step);
        host.Clock.Advance(TimeSpan.FromSeconds(1));

        var first = await login.CompleteWithSecondFactorAsync(id, "000000", ipAddress: "10.0.0.1");
        Assert.Equal(LoginStep.Failed, first.Step);
        Assert.Equal(IdentityErrors.InvalidMfaCode, first.Error);
        Assert.Equal(1, (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.FailedLoginCount);
        var failure = (await host.Get<ILoginEventStore>().GetRecentAsync(id)).First();
        Assert.Equal(LoginFailureReasons.InvalidSecondFactor, failure.FailReason);
        Assert.Equal("10.0.0.1", failure.IpAddress);

        Assert.Equal(LoginStep.Failed, (await login.CompleteWithSecondFactorAsync(id, "000000")).Step);
        var locked = await login.CompleteWithSecondFactorAsync(id, "000000");
        Assert.Equal(LoginStep.LockedOut, locked.Step);
        Assert.Equal(IdentityErrors.LockedOut, locked.Error);

        // The right code is refused while the lockout holds, and the account answers as a locked one.
        host.Clock.Advance(TimeSpan.FromMinutes(1));
        var refused = await login.CompleteWithSecondFactorAsync(id, CodeOf(secret, host));
        Assert.Equal(LoginStep.LockedOut, refused.Step);
        Assert.Equal(LoginFailureReasons.LockedOut, (await host.Get<ILoginEventStore>().GetRecentAsync(id)).First().FailReason);

        host.Clock.Advance(TimeSpan.FromMinutes(15));
        var completed = await login.CompleteWithSecondFactorAsync(id, CodeOf(secret, host));
        Assert.True(completed.Succeeded);
        Assert.Equal(["pwd", "otp", "mfa"], completed.Principal!.FindAll("amr").Select(c => c.Value));
        Assert.Equal(host.Clock.Now.ToUnixTimeSeconds().ToString(), completed.Principal.FindFirst(AuthenticationTime.ClaimType)!.Value);
        Assert.Equal(0, (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.FailedLoginCount);
    }

    [Theory]
    [InlineData(MfaMethod.Totp, "000000")]
    [InlineData(MfaMethod.Email, "000000")]
    [InlineData(MfaMethod.Totp, "ABCDE-FGHJK")]   // a recovery code
    public async Task The_password_typed_again_does_not_forget_the_wrong_second_factors(string method, string wrong)
    {
        using var host = new TestHost(o => { o.LoginPolicy.MaxFailedAttempts = 3; o.Mfa.AllowedMethods = [MfaMethod.Totp, MfaMethod.Email]; });
        var id = await host.CreateUserAsync();
        if (method == MfaMethod.Email)
            Assert.True((await host.Get<MfaService>().EnableEmailAsync(id)).IsSuccess);
        else
            await EnrollAuthenticatorAsync(host, id);
        await host.Get<RecoveryCodeService>().GenerateAsync(id);
        await host.Get<LoginCodeService>().GenerateAsync(id);
        var login = host.Get<LoginService>();

        Assert.Equal(LoginStep.RequiresMfa, (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Step);
        Assert.Equal(LoginStep.Failed, (await login.CompleteWithSecondFactorAsync(id, wrong)).Step);
        Assert.Equal(LoginStep.Failed, (await login.CompleteWithSecondFactorAsync(id, wrong)).Step);
        Assert.Equal(LoginStep.RequiresMfa, (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Step);

        Assert.Equal(LoginStep.LockedOut, (await login.CompleteWithSecondFactorAsync(id, wrong)).Step);
        Assert.Equal(LoginStep.LockedOut, (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Step);
    }

    [Fact]
    public async Task Wrong_passwords_are_forgotten_by_the_login_and_wait_for_the_second_factor_when_one_is_due()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var login = host.Get<LoginService>();
        async Task<int> CountAsync() => (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.FailedLoginCount;

        await login.AuthenticateAsync("jane@acme.test", "wrong");
        Assert.Equal(1, await CountAsync());
        Assert.True((await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Succeeded);
        Assert.Equal(0, await CountAsync());

        var secret = await EnrollAuthenticatorAsync(host, id);
        await login.AuthenticateAsync("jane@acme.test", "wrong");
        Assert.Equal(LoginStep.RequiresMfa, (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Step);
        Assert.Equal(1, await CountAsync());
        Assert.True((await login.CompleteWithSecondFactorAsync(id, CodeOf(secret, host))).Succeeded);
        Assert.Equal(0, await CountAsync());
    }

    [Fact]
    public async Task Once_locked_out_a_second_factor_is_refused_before_it_is_read_and_counts_nothing_more()
    {
        using var host = new TestHost(o => o.LoginPolicy.MaxFailedAttempts = 5);
        var id = await host.CreateUserAsync();
        var secret = await EnrollAuthenticatorAsync(host, id);
        var login = host.Get<LoginService>();

        var results = new List<LoginResult>();
        for (var i = 0; i < 8; i++)
            results.Add(await login.CompleteWithSecondFactorAsync(id, "000000"));
        var right = await login.CompleteWithSecondFactorAsync(id, CodeOf(secret, host));

        Assert.Equal([LoginStep.Failed, LoginStep.Failed, LoginStep.Failed, LoginStep.Failed, LoginStep.LockedOut, LoginStep.LockedOut, LoginStep.LockedOut, LoginStep.LockedOut], results.Select(r => r.Step));
        Assert.Equal(LoginStep.LockedOut, right.Step);
        Assert.Equal(5, (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.FailedLoginCount);
        // The right code was refused unread: it still works once the lockout ends.
        host.Clock.Advance(TimeSpan.FromMinutes(16));
        Assert.True((await login.CompleteWithSecondFactorAsync(id, CodeOf(secret, host))).Succeeded);
    }

    [Fact]
    public async Task A_recovery_code_an_email_code_and_a_blocked_account_complete_the_login_or_not()
    {
        using var host = new TestHost(o => o.Mfa.AllowedMethods = [MfaMethod.Totp, MfaMethod.Email]);
        var id = await host.CreateUserAsync();
        await EnrollAuthenticatorAsync(host, id);
        var login = host.Get<LoginService>();
        var codes = await host.Get<RecoveryCodeService>().GenerateAsync(id);

        Assert.True(RecoveryCodeService.LooksLikeCode(codes[0]));
        Assert.False(RecoveryCodeService.LooksLikeCode("123456"));
        var recovered = await login.CompleteWithSecondFactorAsync(id, codes[0].ToLowerInvariant());
        Assert.True(recovered.Succeeded);
        Assert.Equal(["pwd", "mfa"], recovered.Principal!.FindAll("amr").Select(c => c.Value));
        Assert.Equal(LoginStep.Failed, (await login.CompleteWithSecondFactorAsync(id, codes[0])).Step);   // spent
        Assert.Equal(LoginStep.Failed, (await login.CompleteWithSecondFactorAsync(id, "ABCDE-FGHJK")).Step);
        Assert.Equal(LoginStep.Failed, (await login.CompleteWithSecondFactorAsync(id, "  ")).Step);
        Assert.Equal(3, (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.FailedLoginCount);

        await host.Get<MfaService>().EnableEmailAsync(id);
        var sent = (await host.Get<LoginCodeService>().GenerateAsync(id)).Value;
        Assert.Equal(LoginStep.Failed, (await login.CompleteWithSecondFactorAsync(id, "000000")).Step);
        var byEmail = await login.CompleteWithSecondFactorAsync(id, sent);
        Assert.True(byEmail.Succeeded);
        Assert.Equal(["pwd", "otp"], byEmail.Principal!.FindAll("amr").Select(c => c.Value));   // the mailbox is not a second factor
        Assert.Equal(0, (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.FailedLoginCount);

        await host.Get<AccountAdministrationService>().BlockAsync(id, Actor.Parse("admin"));
        var blocked = await login.CompleteWithSecondFactorAsync(id, (await host.Get<LoginCodeService>().GenerateAsync(id)).Value);
        Assert.Equal(LoginStep.Failed, blocked.Step);
        Assert.Equal(IdentityErrors.AccountBlocked, blocked.Error);
    }

    private static async Task<string> EnrollAuthenticatorAsync(TestHost host, Guid id)
    {
        var mfa = host.Get<MfaService>();
        var secret = await mfa.BeginSetupAsync(id);
        Assert.True((await mfa.ConfirmSetupAsync(id, CodeOf(secret, host))).IsSuccess);
        host.Clock.Advance(TimeSpan.FromSeconds(30));   // the code that confirmed is spent
        return secret;
    }

    private static string CodeOf(string secret, TestHost host) => new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(host.Clock.Now.UtcDateTime);

    [Fact]
    public async Task A_blocked_account_gets_no_principal_after_its_second_factor()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        await host.Get<AccountAdministrationService>().BlockAsync(id, Actor.Parse("admin"));

        Assert.Null(await host.Get<LoginService>().CreatePrincipalAsync(id, AuthenticationMethods.PasswordAndCode));
    }

    [Fact]
    public async Task An_account_that_lost_its_password_keeps_no_session()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var login = host.Get<LoginService>();
        var session = (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Principal!;
        Assert.NotNull(await login.RenewPrincipalAsync(session));

        var users = host.Get<IAuthUserStore>();
        await users.UpdateAsync(id, new AccountChange(Actor.Parse("admin"), host.Clock.Now) { Password = new AccountPassword(null) });

        Assert.Null(await login.RenewPrincipalAsync(session));
        Assert.Null(await login.CreatePrincipalAsync(id, AuthenticationMethods.PasswordAndCode));
    }

    [Fact]
    public async Task The_login_code_is_spent_on_its_first_match_answers_its_account_only_and_dies_after_its_lifetime()
    {
        using var host = new TestHost();
        var jane = await host.CreateUserAsync();
        var john = await host.CreateUserAsync("john@acme.test", displayName: "John");
        var codes = host.Get<LoginCodeService>();
        Assert.Equal(TimeSpan.FromMinutes(10), codes.Lifetime);

        var code = (await codes.GenerateAsync(jane)).Value;
        Assert.Matches("^[0-9]{6}$", code);
        Assert.False(await codes.ValidateAsync(john, code));
        Assert.False(await codes.ValidateAsync(jane, code == "000000" ? "111111" : "000000"));
        Assert.True(await codes.ValidateAsync(jane, $" {code} "));
        Assert.False(await codes.ValidateAsync(jane, code));   // spent

        // Kept as a hash bound to its account, under the pepper: what the store holds does not give the code.
        code = (await codes.GenerateAsync(jane)).Value;
        Assert.Equal(KeyedHashes.Of(TestHost.Pepper, KeyedHashes.LoginCode, $"{jane:N}:{code}"), host.Get<Stellaegis.Identity.InMemory.InMemoryIdentityData>().LoginCodes[jane].CodeHash);
        host.Clock.Advance(TimeSpan.FromMinutes(10));
        Assert.False(await codes.ValidateAsync(jane, code));   // dead at its expiry
    }

    [Fact]
    public async Task A_login_code_asked_again_within_its_minimum_interval_issues_nothing_and_the_first_still_works()
    {
        using var host = new TestHost(o => o.LoginCode.MinimumInterval = TimeSpan.FromMinutes(1));
        var id = await host.CreateUserAsync();
        var codes = host.Get<LoginCodeService>();

        var first = (await codes.GenerateAsync(id)).Value;
        Assert.Equal(IdentityErrors.LoginCodeThrottled, (await codes.GenerateAsync(id)).Error);
        host.Clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(IdentityErrors.LoginCodeThrottled, (await codes.GenerateAsync(id)).Error);
        Assert.True(await codes.ValidateAsync(id, first));

        // Spent, the code no longer holds the interval: the next login sends one.
        Assert.True((await codes.GenerateAsync(id)).IsSuccess);
    }

    [Fact]
    public async Task A_renewed_session_carries_the_account_as_it_is_now_and_keeps_how_and_when_it_was_proved()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var login = host.Get<LoginService>();
        var signedInAt = host.Clock.Now;
        var session = await login.CreatePrincipalAsync(id, AuthenticationMethods.PasswordAndCode);
        Assert.Equal(signedInAt.ToUnixTimeSeconds(), AuthenticationTime.Of(session!)!.Value.ToUnixTimeSeconds());

        host.Clock.Advance(TimeSpan.FromHours(3));
        Assert.True((await host.Get<ProfileService>().UpdateAsync(id, "Jane Doe", null, null)).IsSuccess);
        var renewed = await login.RenewPrincipalAsync(session!);

        Assert.Equal("Jane Doe", renewed!.FindFirst("name")!.Value);
        Assert.Equal(AuthenticationMethods.PasswordAndCode, renewed.FindAll(AuthenticationMethods.ClaimType).Select(c => c.Value));
        Assert.Equal(signedInAt.ToUnixTimeSeconds(), AuthenticationTime.Of(renewed)!.Value.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task A_session_that_does_not_say_when_it_was_proved_is_renewed_without_a_time_and_one_without_its_account_is_not()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var login = host.Get<LoginService>();
        var stamp = (await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.SecurityStamp;
        var older = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", id.ToString("N")), new Claim(AuthenticationMethods.ClaimType, AuthenticationMethods.Password), new Claim(SecurityStamps.ClaimType, stamp)], "test"));

        var renewed = await login.RenewPrincipalAsync(older);
        Assert.NotNull(renewed);
        Assert.Null(renewed.FindFirst(AuthenticationTime.ClaimType));

        Assert.Null(await login.RenewPrincipalAsync(new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", id.ToString("N"))], "test"))));
        await host.Get<AccountAdministrationService>().DeleteAsync(id, Actor.Parse("admin"));
        Assert.Null(await login.RenewPrincipalAsync(older));
    }
}

/// <summary>The security stamp: what closes the other sessions of an account.</summary>
public sealed class SecurityStampTests
{
    private static readonly Actor Admin = Actor.Parse("admin");

    [Fact]
    public async Task A_session_is_held_against_the_stamp_and_only_its_own_change_lets_it_go_on()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var login = host.Get<LoginService>();
        var here = (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Principal!;
        var elsewhere = (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Principal!;
        Assert.Equal((await host.Get<IAuthUserStore>().GetByUniqueIdAsync(id))!.SecurityStamp, here.FindFirst(SecurityStamps.ClaimType)!.Value);
        Assert.NotNull(await login.RenewPrincipalAsync(elsewhere));

        Assert.True((await host.Get<AccountService>().ChangePasswordAsync(id, "Correct-Horse-9", "New-Horse-10")).IsSuccess);

        Assert.Null(await login.RenewPrincipalAsync(elsewhere));   // closed
        Assert.Null(await login.RenewPrincipalAsync(here));        // a plain renewal never takes the new stamp
        var goesOn = await login.RenewPrincipalAfterOwnChangeAsync(here);
        Assert.NotNull(goesOn);
        Assert.NotNull(await login.RenewPrincipalAsync(goesOn));
    }

    [Fact]
    public async Task A_session_signed_in_before_the_stamp_existed_is_closed()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var session = (await host.Get<LoginService>().AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Principal!;
        var identity = (ClaimsIdentity)session.Identity!;
        identity.RemoveClaim(identity.FindFirst(SecurityStamps.ClaimType));

        Assert.Null(await host.Get<LoginService>().RenewPrincipalAsync(session));
    }

    [Fact]
    public async Task Whatever_must_close_the_other_sessions_renews_the_stamp_and_nothing_else_does()
    {
        var approvals = new TestHandDeliveryApprovals();
        using var host = new TestHost(o => o.Mfa.AllowedMethods = [MfaMethod.Totp, MfaMethod.Email], services => services.AddSingleton<IHandDeliveryApprovals>(approvals));
        var id = await host.CreateUserAsync();
        var users = host.Get<IAuthUserStore>();
        var stamps = new List<string> { (await users.GetByUniqueIdAsync(id))!.SecurityStamp };
        async Task AssertRenewedAsync(string what)
        {
            var now = (await users.GetByUniqueIdAsync(id))!.SecurityStamp;
            Assert.True(!stamps.Contains(now), $"{what} did not renew the stamp");
            stamps.Add(now);
        }
        async Task AssertKeptAsync(string what)
            => Assert.True((await users.GetByUniqueIdAsync(id))!.SecurityStamp == stamps[^1], $"{what} renewed the stamp");

        await host.Get<LoginService>().AuthenticateAsync("jane@acme.test", "Correct-Horse-9");
        await host.Get<ProfileService>().UpdateAsync(id, "Jane Doe", null, null);
        await AssertKeptAsync("a login and a profile change");

        await host.Get<AccountService>().ChangePasswordAsync(id, "Correct-Horse-9", "New-Horse-10");
        await AssertRenewedAsync("a password change");
        await host.Get<MfaService>().EnableEmailAsync(id);
        await AssertRenewedAsync("the second factor by e-mail");
        await host.Get<MfaService>().DisableAsync(id);
        await AssertRenewedAsync("the second factor disabled");
        var mfa = host.Get<MfaService>();
        var secret = await mfa.BeginSetupAsync(id);
        Assert.True((await mfa.ConfirmSetupAsync(id, new OtpNet.Totp(OtpNet.Base32Encoding.ToBytes(secret)).ComputeTotp(host.Clock.Now.UtcDateTime))).IsSuccess);
        await AssertRenewedAsync("an authenticator enrolled");

        var administration = host.Get<AccountAdministrationService>();
        await administration.ResetMfaAsync(id, Admin);
        await AssertRenewedAsync("the second factor reset by an administrator");
        await administration.ChangeEmailAsync(id, "jane.doe@acme.test", Admin);
        await AssertRenewedAsync("the e-mail set by an administrator");
        var approval = (await administration.RequestHandDeliveryAsync(id, Admin)).Value;
        approvals.Approve(approval, Actor.Parse("second"));
        var reset = (await administration.IssuePasswordResetAsync(id, TokenDelivery.Hand, Admin, approval)).Value;
        await AssertKeptAsync("a reset link issued");
        await host.Get<PasswordResetService>().ResetPasswordAsync(reset.Token, "Third-Horse-11");
        await AssertRenewedAsync("a password reset");
        await administration.BlockAsync(id, Admin);
        await AssertRenewedAsync("a block");
    }
}

/// <summary>The second factor and the recovery codes.</summary>
public sealed class MfaTests
{
    [Fact]
    public async Task Setting_up_an_authenticator_needs_a_first_code_and_can_be_disabled()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var mfa = host.Get<MfaService>();

        Assert.Equal(IdentityErrors.MfaNotPending, (await mfa.ConfirmSetupAsync(id, "123456")).Error);
        var secret = await mfa.BeginSetupAsync(id);
        Assert.Equal(IdentityErrors.InvalidMfaCode, (await mfa.ConfirmSetupAsync(id, "000000")).Error);
        Assert.False(await mfa.IsEnabledAsync(id));

        var code = new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(host.Clock.Now.UtcDateTime);
        Assert.True((await mfa.ConfirmSetupAsync(id, code)).IsSuccess);
        var status = await mfa.GetStatusAsync(id);
        Assert.True(status!.IsEnabled);
        Assert.Equal(MfaMethod.Totp, status.Method);
        Assert.Null(status.PendingSecret);
        Assert.Equal(host.Clock.Now, status.EnabledAt);

        // Enabled, it is not replaced: it is disabled first.
        var another = await mfa.BeginSetupAsync(id);
        Assert.Equal(IdentityErrors.MfaNotPending, (await mfa.ConfirmSetupAsync(id, new Totp(Base32Encoding.ToBytes(another)).ComputeTotp(host.Clock.Now.UtcDateTime))).Error);
        Assert.Contains("otpauth://totp/Stellaegis:jane%40acme.test?secret=", MfaService.GetOtpAuthUri(secret, "jane@acme.test"));

        await mfa.DisableAsync(id);
        Assert.False(await mfa.IsEnabledAsync(id));
        Assert.False(await mfa.ValidateCodeAsync(id, code));
    }

    [Fact]
    public async Task A_code_is_accepted_once_and_never_one_of_an_earlier_step()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var mfa = host.Get<MfaService>();
        var secret = await mfa.BeginSetupAsync(id);
        string CodeAt(DateTimeOffset at) => new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(at.UtcDateTime);
        var enrolled = host.Clock.Now;
        Assert.True((await mfa.ConfirmSetupAsync(id, CodeAt(enrolled))).IsSuccess);

        host.Clock.Advance(TimeSpan.FromSeconds(30));
        var current = CodeAt(host.Clock.Now);
        var both = await Task.WhenAll(mfa.ValidateCodeAsync(id, current), mfa.ValidateCodeAsync(id, current));
        Assert.Equal(1, both.Count(accepted => accepted));       // two uses at once: one passes
        Assert.False(await mfa.ValidateCodeAsync(id, current));  // a replay
        Assert.False(await mfa.ValidateCodeAsync(id, CodeAt(enrolled)));   // still within the window, but earlier

        host.Clock.Advance(TimeSpan.FromSeconds(30));
        Assert.True(await mfa.ValidateCodeAsync(id, CodeAt(host.Clock.Now)));
    }

    [Fact]
    public async Task The_secret_is_kept_protected_bound_to_its_account_and_protected_again_under_a_new_key_at_its_use()
    {
        using var host = new TestHost(o => o.Mfa.SecretKeys = new KeySlots { ActiveKeySlot = 1, Keys = { [1] = "k1", [2] = "k2" } });
        var id = await host.CreateUserAsync();
        var mfa = host.Get<MfaService>();
        var secret = await mfa.BeginSetupAsync(id);
        Assert.True((await mfa.ConfirmSetupAsync(id, new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(host.Clock.Now.UtcDateTime))).IsSuccess);

        var stored = (await mfa.GetStatusAsync(id))!.TotpSecret!;
        Assert.StartsWith("1:", stored);
        Assert.DoesNotContain(secret, stored);
        var protector = host.Get<TotpSecretProtector>();
        Assert.Equal((secret, 1), protector.Unprotect(id, stored));
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => protector.Unprotect(Guid.NewGuid(), stored));

        // The key rotates: the secret written under slot 1 still opens, and is protected again under slot 2 at its use.
        host.Get<Microsoft.Extensions.Options.IOptions<IdentityOptions>>().Value.Mfa.SecretKeys = new KeySlots { ActiveKeySlot = 2, Keys = { [1] = "k1", [2] = "k2" } };
        host.Clock.Advance(TimeSpan.FromSeconds(30));
        Assert.True(await mfa.ValidateCodeAsync(id, new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(host.Clock.Now.UtcDateTime)));
        var rotated = (await mfa.GetStatusAsync(id))!.TotpSecret!;
        Assert.StartsWith("2:", rotated);
        Assert.Equal((secret, 2), protector.Unprotect(id, rotated));
    }

    [Fact]
    public async Task The_email_method_needs_no_setup()
    {
        using var host = new TestHost(o => o.Mfa.AllowedMethods = [MfaMethod.Totp, MfaMethod.Email]);
        var id = await host.CreateUserAsync();
        var mfa = host.Get<MfaService>();

        Assert.True((await mfa.EnableEmailAsync(id)).IsSuccess);

        Assert.True(await mfa.IsEnabledAsync(id));
        Assert.Equal(MfaMethod.Email, await mfa.GetMethodAsync(id));
        Assert.Equal([id], await host.Get<IMfaStore>().GetEnabledUserIdsAsync([id, Guid.NewGuid()]));
    }

    [Fact]
    public async Task A_method_the_installation_does_not_allow_cannot_be_enabled_and_an_account_that_has_it_keeps_it()
    {
        using var host = new TestHost();   // the authenticator alone, unless set
        var id = await host.CreateUserAsync();
        var mfa = host.Get<MfaService>();

        Assert.True(mfa.Allows(MfaMethod.Totp));
        Assert.False(mfa.Allows(MfaMethod.Email));
        Assert.Equal(IdentityErrors.MfaMethodNotAllowed, (await mfa.EnableEmailAsync(id)).Error);
        Assert.False(await mfa.IsEnabledAsync(id));

        // Enabled before the installation closed the method — written by the store, as a 6.x did —, the account keeps it and still signs in by it.
        await host.Get<IMfaStore>().EnableEmailAsync(id, host.Clock.Now);
        Assert.Equal(MfaMethod.Email, await mfa.GetMethodAsync(id));
        var login = host.Get<LoginService>();
        Assert.Equal(LoginStep.RequiresMfa, (await login.AuthenticateAsync("jane@acme.test", "Correct-Horse-9")).Step);
        var byEmail = await login.CompleteWithSecondFactorAsync(id, (await host.Get<LoginCodeService>().GenerateAsync(id)).Value);
        Assert.True(byEmail.Succeeded);
        Assert.Equal(["pwd", "otp"], byEmail.Principal!.FindAll("amr").Select(c => c.Value));

        using var closed = new TestHost(o => o.Mfa.AllowedMethods = [MfaMethod.Email]);
        var other = await closed.CreateUserAsync();
        var secret = await closed.Get<MfaService>().BeginSetupAsync(other);
        Assert.Equal(IdentityErrors.MfaMethodNotAllowed, (await closed.Get<MfaService>().ConfirmSetupAsync(other, new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(closed.Clock.Now.UtcDateTime))).Error);
    }

    [Fact]
    public async Task Recovery_codes_are_issued_by_eight_formatted_unique_and_each_spent_once()
    {
        using var host = new TestHost();
        var id = await host.CreateUserAsync();
        var codes = host.Get<RecoveryCodeService>();

        var issued = await codes.GenerateAsync(id);
        Assert.Equal(RecoveryCodeService.CodeCount, issued.Count);
        Assert.All(issued, code => Assert.Matches("^[A-Z2-9]{5}-[A-Z2-9]{5}$", code));
        Assert.Equal(issued.Count, issued.Distinct().Count());

        Assert.True(await codes.TryConsumeAsync(id, issued[0]));
        Assert.False(await codes.TryConsumeAsync(id, issued[0]));
        Assert.True(await codes.TryConsumeAsync(id, issued[1].Replace("-", "").ToLowerInvariant()));
        Assert.False(await codes.TryConsumeAsync(id, "ZZZZZ-ZZZZZ"));
        Assert.False(await codes.TryConsumeAsync(id, ""));
        Assert.Equal(RecoveryCodeService.CodeCount - 2, await codes.CountRemainingAsync(id));

        var fresh = await codes.GenerateAsync(id);
        Assert.False(await codes.TryConsumeAsync(id, issued[2]));
        Assert.True(await codes.TryConsumeAsync(id, fresh[0]));
    }

    [Fact]
    public async Task A_recovery_code_is_kept_as_a_hash_bound_to_its_account_and_to_the_pepper()
    {
        using var host = new TestHost();
        var jane = await host.CreateUserAsync();
        var john = await host.CreateUserAsync("john@acme.test", displayName: "John");
        var codes = host.Get<RecoveryCodeService>();

        var issued = await codes.GenerateAsync(jane);
        var stored = await host.Get<IRecoveryCodeStore>().GetUnusedHashesAsync(jane);
        Assert.All(stored, hash => Assert.Matches("^[0-9a-f]{64}$", hash));
        var code = issued[0].Replace("-", "");
        Assert.Contains(KeyedHashes.Of(TestHost.Pepper, KeyedHashes.RecoveryCode, $"{jane:N}:{code}"), stored);

        // Another account, another pepper: the same code hashes otherwise.
        Assert.False(await codes.TryConsumeAsync(john, issued[0]));
        Assert.DoesNotContain(KeyedHashes.Of(TestHost.Pepper, KeyedHashes.RecoveryCode, $"{john:N}:{code}"), stored);
        Assert.DoesNotContain(KeyedHashes.Of("another-pepper", KeyedHashes.RecoveryCode, $"{jane:N}:{code}"), stored);
        Assert.True(await codes.TryConsumeAsync(jane, issued[0]));
    }
}
