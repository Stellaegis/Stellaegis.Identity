using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;
using Stellaegis.Identity.AspNetCore;
using Stellaegis.Primitives;

namespace Stellaegis.Identity.Tests;

/// <summary>The pages that enroll an authenticator, where a second browser may hold the password too.</summary>
public sealed class MfaSetupPagesTests
{
    private const string Email = "jane@acme.test";
    private const string Password = "Correct-Horse-9";
    private const string SetupPath = "/login/mfa-setup";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static Task<WebApplication> StartAsync() => PagesTestHost.StartAsync(Ct, identity: o => o.Mfa.RequireForAllUsers = true);

    // The key the page shows, by its QR code; empty when it shows none.
    private static string KeyOf(Browser browser)
        => Regex.Match(WebUtility.HtmlDecode(browser.Html), "otpauth://totp/[^\"]*secret=([^&\"]+)").Groups[1].Value;

    private static string CodeOf(string key, int steps = 0)
        => new Totp(Base32Encoding.ToBytes(key)).ComputeTotp(DateTime.UtcNow.AddSeconds(30 * steps));

    // What the form of the page carries: the key it shows, and the code typed.
    private static Dictionary<string, string> Typed(Browser browser, string code) => new() { ["Key"] = KeyOf(browser), ["Code"] = code };

    // A browser whose password held, on the page that enrolls.
    private static async Task<Browser> AtSetupAsync(WebApplication app)
    {
        var browser = new Browser(app);
        var login = await browser.PostFormAsync("/login", new Dictionary<string, string> { ["Input.Email"] = Email, ["Input.Password"] = Password }, Ct);
        Assert.Equal(SetupPath, login.Headers.Location!.ToString());
        await browser.GetAsync(SetupPath, Ct);
        return browser;
    }

    private static async Task<string> EnrollAsync(Browser browser)
    {
        var key = KeyOf(browser);
        await browser.PostReadFormAsync(SetupPath, Typed(browser, CodeOf(key)), Ct);
        Assert.Contains("auth-codes", browser.Html);
        return key;
    }

    private static Task<HttpResponseMessage> ContinueAsync(Browser browser)
        => browser.PostReadFormAsync(SetupPath + "?handler=Continue", new Dictionary<string, string>(), Ct);

    [Fact]
    public async Task The_login_completes_in_the_browser_that_enrolled_once_its_recovery_codes_are_shown()
    {
        await using var app = await StartAsync();
        await app.CreateAccountAsync(Email, Password, Ct);
        var browser = await AtSetupAsync(app);

        // Nothing is skipped: without a code confirmed, the page comes back.
        Assert.Equal(SetupPath, (await ContinueAsync(browser)).Headers.Location!.ToString());
        await browser.GetAsync(SetupPath, Ct);
        await EnrollAsync(browser);
        Assert.False(browser.HasCookie(IdentityCookie.CookieName));

        Assert.Equal("/account", (await ContinueAsync(browser)).Headers.Location!.ToString());
        await browser.GetAsync("/test/amr", Ct);
        Assert.Equal("pwd otp mfa", browser.Html);
    }

    [Fact]
    public async Task A_browser_that_did_not_enroll_does_not_replace_the_authenticator()
    {
        await using var app = await StartAsync();
        var id = await app.CreateAccountAsync(Email, Password, Ct);
        var (first, second) = (await AtSetupAsync(app), await AtSetupAsync(app));
        var key = await EnrollAsync(second);

        // Its form, read before the other enrolled, still holds its antiforgery token.
        var replaced = await first.PostReadFormAsync(SetupPath, Typed(first, CodeOf(KeyOf(first))), Ct);
        Assert.Equal("/login", replaced.Headers.Location?.ToString());
        Assert.Equal("/login", (await first.GetAsync(SetupPath, Ct)).Headers.Location?.ToString());
        using var scope = app.Services.CreateScope();
        Assert.True(await scope.ServiceProvider.GetRequiredService<MfaService>().ValidateCodeAsync(id, CodeOf(key, steps: 1), Ct));
    }

    [Fact]
    public async Task A_browser_that_did_not_enroll_does_not_complete_its_login()
    {
        await using var app = await StartAsync();
        await app.CreateAccountAsync(Email, Password, Ct);
        var (first, second) = (await AtSetupAsync(app), await AtSetupAsync(app));
        await EnrollAsync(second);

        Assert.Equal("/login", (await ContinueAsync(first)).Headers.Location!.ToString());
        Assert.False(first.HasCookie(IdentityCookie.CookieName));
    }

    [Fact]
    public async Task A_pending_enrollment_ends_when_the_password_changes()
    {
        await using var app = await StartAsync();
        var id = await app.CreateAccountAsync(Email, Password, Ct);
        var browser = await AtSetupAsync(app);
        using (var scope = app.Services.CreateScope())
            Assert.True((await scope.ServiceProvider.GetRequiredService<AccountService>().ChangePasswordAsync(id, Password, "New-Horse-10", cancellationToken: Ct)).IsSuccess);

        var posted = await browser.PostReadFormAsync(SetupPath, Typed(browser, CodeOf(KeyOf(browser))), Ct);

        Assert.Equal("/login", posted.Headers.Location?.ToString());
        using var after = app.Services.CreateScope();
        Assert.False(await after.ServiceProvider.GetRequiredService<MfaService>().IsEnabledAsync(id, Ct));
    }

    [Fact]
    public async Task A_wrong_code_shows_again_the_key_this_browser_was_shown_and_never_that_of_another()
    {
        await using var app = await StartAsync();
        await app.CreateAccountAsync(Email, Password, Ct);
        var other = await AtSetupAsync(app);
        var browser = await AtSetupAsync(app);
        var key = KeyOf(browser);

        await browser.PostReadFormAsync(SetupPath, Typed(browser, "000000"), Ct);
        Assert.Contains("auth-error", browser.Html);
        Assert.Equal(key, KeyOf(browser));

        // The key pending is that of the browser above: the other one, its own replaced, gets a new one.
        foreach (var claimed in new[] { KeyOf(other), "" })
        {
            await browser.GetAsync(SetupPath, Ct);
            var pending = KeyOf(browser);
            await other.PostReadFormAsync(SetupPath, new Dictionary<string, string> { ["Key"] = claimed, ["Code"] = "000000" }, Ct);
            Assert.NotEmpty(KeyOf(other));
            Assert.DoesNotContain(pending, other.Html);
        }

        // And the key shown is the one the page confirms.
        await EnrollAsync(other);
    }

    [Fact]
    public async Task A_wrong_code_shows_the_same_key_again_on_the_page_of_the_account()
    {
        await using var app = await PagesTestHost.StartAsync(Ct);
        await app.CreateAccountAsync(Email, Password, Ct);
        var browser = new Browser(app);
        await browser.PostFormAsync("/login", new Dictionary<string, string> { ["Input.Email"] = Email, ["Input.Password"] = Password }, Ct);
        await browser.GetAsync("/account/mfa/setup", Ct);
        var key = KeyOf(browser);

        await browser.PostReadFormAsync("/account/mfa/setup", new Dictionary<string, string>(Typed(browser, "000000")) { ["Password"] = Password }, Ct);
        Assert.Equal(key, KeyOf(browser));

        var confirmed = await browser.PostReadFormAsync("/account/mfa/setup", new Dictionary<string, string>(Typed(browser, CodeOf(key))) { ["Password"] = Password }, Ct);
        Assert.Equal("/account/mfa/recovery-codes", confirmed.Headers.Location!.ToString());
    }
}
