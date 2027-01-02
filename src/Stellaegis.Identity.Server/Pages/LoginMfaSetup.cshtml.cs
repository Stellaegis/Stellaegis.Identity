using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using Stellaegis.Primitives;
using Stellaegis.Identity.AspNetCore;

namespace Stellaegis.Identity.Server.Pages;

/// <summary>
/// The second factor a login must set up, when the policy requires one of everyone and the person has none: the
/// password held, the person is not signed in, and nothing lets them skip this. Once the authenticator is
/// confirmed, the recovery codes are shown once, and the login completes. Another browser may hold the password too, and
/// be here: once one of them has enrolled, the others start their login again, with the second factor.
/// </summary>
internal sealed class LoginMfaSetupModel(
    IAuthUserStore users,
    MfaService mfa,
    RecoveryCodeService recoveryCodes,
    CookieSignIn signIn,
    PendingStates pending,
    IdentityTexts texts,
    IOptions<IdentityPagesOptions> pages) : PageModel
{
    [BindProperty]
    public string? Code { get; set; }

    /// <summary>The key the page had shown, which it shows again after a wrong code.</summary>
    [BindProperty]
    public string? Key { get; set; }

    public MfaEnrollment Enrollment { get; private set; } = new("", "");

    public bool ShowCodes { get; private set; }

    public IReadOnlyList<string> Codes { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        if (await ReadPendingAsync(cancellationToken) is not { Enrolled: false } state)
            return Redirect(IdentityCookie.LoginPath);
        var secret = await mfa.BeginSetupAsync(state.UserUniqueId, cancellationToken);
        Enrollment = MfaEnrollment.Of(secret, state.Email, pages.Value.ApplicationName);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (await ReadPendingAsync(cancellationToken) is not { Enrolled: false } state)
            return Redirect(IdentityCookie.LoginPath);

        var confirmed = string.IsNullOrWhiteSpace(Code)
            ? Result.Failure(IdentityErrors.InvalidMfaCode)
            : await mfa.ConfirmSetupAsync(state.UserUniqueId, Code!, cancellationToken);
        if (confirmed.IsFailure)
        {
            ModelState.AddModelError(nameof(Code), texts["MfaSetup.CodeInvalid"]);
            var secret = await mfa.ResumeSetupAsync(state.UserUniqueId, Key, cancellationToken);
            Enrollment = MfaEnrollment.Of(secret, state.Email, pages.Value.ApplicationName);
            return Page();
        }

        // The enrollment renewed the stamp of the account: this browser goes on with the new one, and the others stop there.
        if (await users.GetByUniqueIdAsync(state.UserUniqueId, cancellationToken) is not { } enrolled)
            return Redirect(IdentityCookie.LoginPath);
        pending.Write(HttpContext, PendingStates.MfaSetup, state.UserUniqueId.ToString("N"), state.ReturnUrl, state.Email, enrolled.SecurityStamp, EnrolledMark);
        Codes = await recoveryCodes.GenerateAsync(state.UserUniqueId, cancellationToken);
        ShowCodes = true;
        return Page();
    }

    /// <summary>Completes the login once the codes were shown. A forged post skips nothing: the login completes only in the browser that enrolled.</summary>
    public async Task<IActionResult> OnPostContinueAsync(CancellationToken cancellationToken)
    {
        if (await ReadPendingAsync(cancellationToken) is not { } state)
            return Redirect(IdentityCookie.LoginPath);
        if (!state.Enrolled)
            return Redirect("/login/mfa-setup");

        pending.Clear(HttpContext, PendingStates.MfaSetup);
        // The authenticator was just enrolled by a code it generated: a second factor used for this login.
        var signedIn = await signIn.SignInAsync(HttpContext, state.UserUniqueId, AuthenticationMethods.PasswordAndCode, cancellationToken: cancellationToken);
        if (signedIn.IsFailure)
            return Redirect(IdentityCookie.LoginPath);
        return LocalRedirect(state.ReturnUrl.Length > 0 ? state.ReturnUrl : pages.Value.DefaultReturnUrl);
    }

    private const string EnrolledMark = "enrolled";

    private sealed record PendingSetup(Guid UserUniqueId, string ReturnUrl, string Email, bool Enrolled);

    // None once the account changed: blocked, given another password, or a second factor, by another browser.
    private async Task<PendingSetup?> ReadPendingAsync(CancellationToken cancellationToken)
    {
        if (pending.Read(HttpContext, PendingStates.MfaSetup) is not { Length: 5 } parts || !Guid.TryParse(parts[0], out var id))
            return null;
        if (await users.GetByUniqueIdAsync(id, cancellationToken) is not { } user || !string.Equals(user.SecurityStamp, parts[3], StringComparison.Ordinal))
            return null;
        return new PendingSetup(id, Links.Local(Url, parts[1]) ?? "", parts[2], parts[4] == EnrolledMark);
    }
}

/// <summary>What a page shows to enroll an authenticator: the <c>otpauth://</c> URI the QR code renders, and the key for a manual entry.</summary>
/// <param name="OtpAuthUri">The URI the authenticator reads from the QR code.</param>
/// <param name="SecretKey">The key, in base32, typed by hand when the QR code cannot be scanned.</param>
internal sealed record MfaEnrollment(string OtpAuthUri, string SecretKey)
{
    /// <summary>The enrollment of <paramref name="secretBase32"/> for <paramref name="email"/>, issued by <paramref name="issuer"/>.</summary>
    public static MfaEnrollment Of(string secretBase32, string email, string issuer)
        => new(MfaService.GetOtpAuthUri(secretBase32, email, issuer), secretBase32);
}
