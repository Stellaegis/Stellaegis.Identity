using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Stellaegis.Identity.AspNetCore;
using Microsoft.Extensions.Options;
using Stellaegis.Primitives;

namespace Stellaegis.Identity.Server.Pages;

/// <summary>
/// The person enrolls an authenticator, their password confirmed with the first code — an authenticator enrolled from a
/// taken session would lock its owner out —; the recovery codes follow, shown once.
/// </summary>
[Authorize]
internal sealed class AccountMfaSetupModel(MfaService mfa, AccountService account, RecoveryCodeService recoveryCodes, CookieSignIn signIn, IdentityTexts texts, IOptions<IdentityPagesOptions> pages) : PageModel
{
    internal const string CodesTempDataKey = "RecoveryCodes";

    [BindProperty]
    public string? Code { get; set; }

    [BindProperty]
    public string? Password { get; set; }

    /// <summary>The key the page had shown, which it shows again after a wrong code.</summary>
    [BindProperty]
    public string? Key { get; set; }

    public MfaEnrollment Enrollment { get; private set; } = new("", "");

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        if (this.UserId() is not { } userId)
            return Forbid();
        if (!mfa.Allows(MfaMethod.Totp))
            return NotFound();
        if (await mfa.IsEnabledAsync(userId, cancellationToken))
            return Redirect("/account/mfa");
        var secret = await mfa.BeginSetupAsync(userId, cancellationToken);
        Enrollment = MfaEnrollment.Of(secret, this.UserEmail(), pages.Value.ApplicationName);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (this.UserId() is not { } userId)
            return Forbid();
        if (await mfa.IsEnabledAsync(userId, cancellationToken))
            return Redirect("/account/mfa");

        if (string.IsNullOrEmpty(Password))
            ModelState.AddModelError(nameof(Password), texts["Field.CurrentPassword.Required"]);
        else if (await account.VerifyCurrentPasswordAsync(userId, Password, this.ClientAddress(), cancellationToken) is { IsFailure: true } refused)
            ModelState.AddModelError(nameof(Password), texts.Describe(refused.Error!));
        var confirmed = !ModelState.IsValid
            ? Result.Failure(IdentityErrors.InvalidCurrentPassword)
            : string.IsNullOrWhiteSpace(Code)
                ? Result.Failure(IdentityErrors.InvalidMfaCode)
                : await mfa.ConfirmSetupAsync(userId, Code!, cancellationToken);
        if (confirmed.IsFailure)
        {
            if (confirmed.Error != IdentityErrors.InvalidCurrentPassword)
                ModelState.AddModelError(nameof(Code), texts["MfaSetup.CodeInvalid"]);
            var secret = await mfa.ResumeSetupAsync(userId, Key, cancellationToken);
            Enrollment = MfaEnrollment.Of(secret, this.UserEmail(), pages.Value.ApplicationName);
            return Page();
        }

        await signIn.RefreshAfterOwnChangeAsync(HttpContext, cancellationToken);   // this session goes on, the others close
        var codes = await recoveryCodes.GenerateAsync(userId, cancellationToken);
        TempData[CodesTempDataKey] = string.Join(' ', codes);
        TempData["Notice"] = "Account.Mfa.AppEnabled";
        return Redirect("/account/mfa/recovery-codes");
    }
}
