using Stellaegis.Primitives;

namespace Stellaegis.Identity;

/// <summary>
/// The errors the module answers its caller, each with the code that lets the caller recognize it: in process
/// through a failed <see cref="Result"/> or a <see cref="UserFacingException"/>, over HTTP through the <c>code</c>
/// of the problem details. The messages are written for the person in front of the screen, and say nothing that
/// would let a caller tell an unknown account from a wrong password.
/// </summary>
public static class IdentityErrors
{
    /// <summary>The code of <see cref="InvalidCredentials"/>: the e-mail or the password is wrong, or the account is disabled or unknown.</summary>
    public const string InvalidCredentialsCode = "Credentials.Invalid";

    /// <summary>The code of <see cref="LockedOut"/>: too many failed logins, the account is locked for a while.</summary>
    public const string LockedOutCode = "Account.LockedOut";

    /// <summary>The code of <see cref="AccountNotFound"/>: no enabled account with that id.</summary>
    public const string AccountNotFoundCode = "Account.NotFound";

    /// <summary>The code of <see cref="AccountBlocked"/>: the account is disabled or deleted.</summary>
    public const string AccountBlockedCode = "Account.Blocked";

    /// <summary>
    /// The code of <see cref="SessionStale"/>: what proves the person changed since the session a token was issued
    /// for, or the token keeps no stamp.
    /// </summary>
    public const string SessionStaleCode = "Session.Stale";

    /// <summary>The code of <see cref="InvalidPage"/>: the size of the page asked for is out of its bounds.</summary>
    public const string InvalidPageCode = "Page.Invalid";

    /// <summary>The code of <see cref="InvalidSearch"/>: the text of a search is too long, or holds too many words.</summary>
    public const string InvalidSearchCode = "Search.Invalid";

    /// <summary>The code of <see cref="InvalidContinuationToken"/>: a token the search did not issue.</summary>
    public const string InvalidContinuationTokenCode = "ContinuationToken.Invalid";

    /// <summary>The code of <see cref="InvalidCurrentPassword"/>: the password given to confirm the operation is wrong.</summary>
    public const string InvalidCurrentPasswordCode = "Password.InvalidCurrent";

    /// <summary>The code of <see cref="PasswordRejected"/>: the new password does not meet the policy.</summary>
    public const string PasswordRejectedCode = "Password.Rejected";

    /// <summary>The code of <see cref="PasswordBlocked"/>: the new password is on the host's blocklist — too common, or breached.</summary>
    public const string PasswordBlockedCode = "Password.Blocked";

    /// <summary>The code of <see cref="EmailTaken"/>: another account has that e-mail.</summary>
    public const string EmailTakenCode = "Email.Taken";

    /// <summary>The code of <see cref="SameEmail"/>: the new e-mail is the current one.</summary>
    public const string SameEmailCode = "Email.Same";

    /// <summary>The code of <see cref="EmailNotVerified"/>: the e-mail must be verified first.</summary>
    public const string EmailNotVerifiedCode = "Email.NotVerified";

    /// <summary>The code of <see cref="EmailAlreadyVerified"/>: the e-mail was verified already.</summary>
    public const string EmailAlreadyVerifiedCode = "Email.AlreadyVerified";

    /// <summary>The code of <see cref="NoPendingVerification"/>: no code was requested for that e-mail.</summary>
    public const string NoPendingVerificationCode = "Verification.NotPending";

    /// <summary>The code of <see cref="VerificationCodeExpired"/>: the code is too old.</summary>
    public const string VerificationCodeExpiredCode = "Verification.Expired";

    /// <summary>The code of <see cref="TooManyVerificationAttempts"/>: the code was tried too many times.</summary>
    public const string TooManyVerificationAttemptsCode = "Verification.TooManyAttempts";

    /// <summary>The code of <see cref="InvalidVerificationCode"/>: the code is wrong.</summary>
    public const string InvalidVerificationCodeCode = "Verification.Invalid";

    /// <summary>The code of <see cref="VerificationThrottled"/>: a code went to that e-mail a moment ago, and no new one is issued yet.</summary>
    public const string VerificationThrottledCode = "Verification.Throttled";

    /// <summary>The code of <see cref="HandDeliveryNeedsApproval"/>: a reset link handed over for an active account waits for a second person.</summary>
    public const string HandDeliveryNeedsApprovalCode = "Delivery.ApprovalRequired";

    /// <summary>The code of <see cref="HandDeliveryNotApproved"/>: the approval given is not one a second person granted for this account and this caller.</summary>
    public const string HandDeliveryNotApprovedCode = "Delivery.NotApproved";

    /// <summary>The code of <see cref="HandDeliveryUnapprovable"/>: nobody can approve a reset link handed over in this host.</summary>
    public const string HandDeliveryUnapprovableCode = "Delivery.NoApprover";

    /// <summary>The code of <see cref="InvitationInvalid"/>: the invitation is unknown, spent, revoked or lapsed — or the host takes none.</summary>
    public const string InvitationInvalidCode = "Invitation.Invalid";

    /// <summary>The code of <see cref="InvitationOtherAddress"/>: the account is not the one of the address invited.</summary>
    public const string InvitationOtherAddressCode = "Invitation.OtherAddress";

    /// <summary>The code of <see cref="OwnAccount"/>: an administration route was called on the caller's own account.</summary>
    public const string OwnAccountCode = "Account.OwnAccount";

    /// <summary>The code of <see cref="LoginCodeThrottled"/>: a login code went to that account a moment ago, and no new one is issued yet.</summary>
    public const string LoginCodeThrottledCode = "LoginCode.Throttled";

    /// <summary>The code of <see cref="MfaMethodNotAllowed"/>: the installation does not allow that second factor.</summary>
    public const string MfaMethodNotAllowedCode = "Mfa.MethodNotAllowed";

    /// <summary>The code of <see cref="InvalidResetToken"/>: the reset link is unknown, consumed, or for a disabled account.</summary>
    public const string InvalidResetTokenCode = "PasswordReset.Invalid";

    /// <summary>The code of <see cref="ResetTokenExpired"/>: the reset link is too old.</summary>
    public const string ResetTokenExpiredCode = "PasswordReset.Expired";

    /// <summary>The code of <see cref="InvalidActivationToken"/>: the activation link is unknown, used, or for an account active or disabled.</summary>
    public const string InvalidActivationTokenCode = "Activation.Invalid";

    /// <summary>The code of <see cref="ActivationTokenExpired"/>: the activation link is too old.</summary>
    public const string ActivationTokenExpiredCode = "Activation.Expired";

    /// <summary>The code of <see cref="InvalidRevertToken"/>: the link that restores the previous e-mail is unknown, used, or for a disabled account.</summary>
    public const string InvalidRevertTokenCode = "EmailRevert.Invalid";

    /// <summary>The code of <see cref="RevertTokenExpired"/>: the link that restores the previous e-mail is too old.</summary>
    public const string RevertTokenExpiredCode = "EmailRevert.Expired";

    /// <summary>The code of <see cref="InvalidApprovalToken"/>: the link that approves a change of e-mail is unknown, used, replaced, or for a disabled account.</summary>
    public const string InvalidApprovalTokenCode = "EmailChange.ApprovalInvalid";

    /// <summary>The code of <see cref="ApprovalTokenExpired"/>: the link that approves a change of e-mail is too old.</summary>
    public const string ApprovalTokenExpiredCode = "EmailChange.ApprovalExpired";

    /// <summary>The code of <see cref="AccountAlreadyActivated"/>: the account has a password already.</summary>
    public const string AccountAlreadyActivatedCode = "Account.AlreadyActivated";

    /// <summary>The code of <see cref="AccountNotActivated"/>: the account waits for its activation.</summary>
    public const string AccountNotActivatedCode = "Account.NotActivated";

    /// <summary>The code of <see cref="RegistrationClosed"/>: the application does not take registrations.</summary>
    public const string RegistrationClosedCode = "Registration.Closed";


    /// <summary>The code of <see cref="MfaNotPending"/>: no second factor is being set up.</summary>
    public const string MfaNotPendingCode = "Mfa.NotPending";

    /// <summary>The code of <see cref="InvalidMfaCode"/>: the one-time code is wrong.</summary>
    public const string InvalidMfaCodeCode = "Mfa.Invalid";

    /// <summary>The code of <see cref="InvalidDisplayName"/>: the name is empty, or longer than the store keeps.</summary>
    public const string InvalidDisplayNameCode = "Profile.NameInvalid";

    /// <summary>The code of <see cref="InvalidLocale"/>: the language is not a culture name in its canonical form.</summary>
    public const string InvalidLocaleCode = "Profile.LocaleInvalid";

    /// <summary>The code of <see cref="InvalidTimeZone"/>: the time zone is not an IANA name the system knows.</summary>
    public const string InvalidTimeZoneCode = "Profile.TimeZoneInvalid";

    /// <summary>The code of <see cref="InvalidAvatar"/>: the image is not a sound PNG of 256 by 256 pixels.</summary>
    public const string InvalidAvatarCode = "Avatar.Invalid";

    /// <summary>The e-mail or the password is wrong, or the account is disabled or unknown: one message for all.</summary>
    public static Error InvalidCredentials { get; } =
        Error.Unauthorized(InvalidCredentialsCode, "The e-mail or the password is incorrect.");

    /// <summary>Too many failed logins: the account is locked for a while.</summary>
    public static Error LockedOut { get; } =
        Error.Unauthorized(LockedOutCode, "The account is temporarily locked. Try again later.");

    /// <summary>No enabled account with that id.</summary>
    public static Error AccountNotFound { get; } =
        Error.NotFound(AccountNotFoundCode, "The account was not found.");

    /// <summary>The account is disabled or deleted.</summary>
    public static Error AccountBlocked { get; } =
        Error.Forbidden(AccountBlockedCode, "The account is blocked.");

    /// <summary>
    /// What proves the person — the password, the second factor, the e-mail — changed since the session a token was
    /// issued for, or the token keeps no stamp: the person signs in again.
    /// </summary>
    public static Error SessionStale { get; } =
        Error.Unauthorized(SessionStaleCode, "The session this token was issued for no longer holds: sign in again.");

    /// <summary>The password given to confirm the operation is wrong.</summary>
    public static Error InvalidCurrentPassword { get; } =
        Error.Unauthorized(InvalidCurrentPasswordCode, "The current password is incorrect.");

    /// <summary>The new password does not meet the policy; <paramref name="violations"/> say what is missing.</summary>
    public static Error PasswordRejected(IReadOnlyList<string> violations)
        => Error.Validation(PasswordRejectedCode, string.Join(' ', Guard.NotNull(violations)));

    /// <summary>The new password is on the host's blocklist: too common, or already in a breach.</summary>
    public static Error PasswordBlocked { get; } =
        Error.Validation(PasswordBlockedCode, "This password is too common to be accepted. Choose another one.");

    /// <summary>Another account has that e-mail.</summary>
    public static Error EmailTaken { get; } =
        Error.Conflict(EmailTakenCode, "This e-mail address is already used by another account.");

    /// <summary>The new e-mail is the current one.</summary>
    public static Error SameEmail { get; } =
        Error.Validation(SameEmailCode, "This is already the e-mail address of the account.");

    /// <summary>The e-mail must be verified before the account is created.</summary>
    public static Error EmailNotVerified { get; } =
        Error.PreconditionFailed(EmailNotVerifiedCode, "The e-mail address must be verified first.");

    /// <summary>The e-mail was verified already.</summary>
    public static Error EmailAlreadyVerified { get; } =
        Error.Conflict(EmailAlreadyVerifiedCode, "This e-mail address has already been verified.");

    /// <summary>No code was requested for that e-mail.</summary>
    public static Error NoPendingVerification { get; } =
        Error.NotFound(NoPendingVerificationCode, "No verification is pending for this e-mail address.");

    /// <summary>The verification code is too old.</summary>
    public static Error VerificationCodeExpired { get; } =
        Error.PreconditionFailed(VerificationCodeExpiredCode, "The verification code has expired. Request a new one.");

    /// <summary>The verification code was tried too many times.</summary>
    public static Error TooManyVerificationAttempts { get; } =
        Error.PreconditionFailed(TooManyVerificationAttemptsCode, "Too many failed attempts. Request a new code.");

    /// <summary>The verification code is wrong.</summary>
    public static Error InvalidVerificationCode { get; } =
        Error.Validation(InvalidVerificationCodeCode, "The verification code is incorrect.");

    /// <summary>
    /// A code went to that e-mail less than <see cref="EmailVerificationOptions.MinimumInterval"/> ago, and no new one
    /// is issued: the one sent still works. A page says nothing of it, and goes on as if a code had been sent.
    /// </summary>
    public static Error VerificationThrottled { get; } =
        Error.Conflict(VerificationThrottledCode, "A code was sent to this e-mail address a moment ago, and still works.");

    /// <summary>The invitation is unknown, spent, revoked or lapsed — or the host takes none.</summary>
    public static Error InvitationInvalid { get; } =
        Error.NotFound(InvitationInvalidCode, "This invitation is invalid, lapsed, revoked or already used.");

    /// <summary>An invitation is bound to its address: it is accepted under the account of that address only.</summary>
    public static Error InvitationOtherAddress { get; } =
        Error.Forbidden(InvitationOtherAddressCode, "This invitation is for another address: only the account of that address accepts it.");

    /// <summary>
    /// A reset link handed over for an active account gives its holder the account: it waits for the approval of a
    /// second person (<see cref="IHandDeliveryApprovals"/>), asked first.
    /// </summary>
    public static Error HandDeliveryNeedsApproval { get; } =
        Error.Forbidden(HandDeliveryNeedsApprovalCode, "Handing over a reset link for an active account needs the approval of a second person: ask for it first.");

    /// <summary>The approval is unknown, not granted yet, granted by its requester, for another account or another caller, or spent.</summary>
    public static Error HandDeliveryNotApproved { get; } =
        Error.Forbidden(HandDeliveryNotApprovedCode, "This approval does not hand this link over: it is not granted by a second person, or it is spent.");

    /// <summary>The host registers no <see cref="IHandDeliveryApprovals"/>: a reset link for an active account is sent by e-mail, never handed over.</summary>
    public static Error HandDeliveryUnapprovable { get; } =
        Error.Forbidden(HandDeliveryUnapprovableCode, "Nobody can approve handing over a reset link in this application: it is sent by e-mail.");

    /// <summary>
    /// An administration route acts on accounts of others, never on the caller's own: a person changes their account
    /// from its pages, which ask what proves them — their password, their second factor.
    /// </summary>
    public static Error OwnAccount { get; } =
        Error.Forbidden(OwnAccountCode, "This account is yours: change it from your account pages, not from the administration.");

    /// <summary>
    /// A login code went to that account less than <see cref="LoginCodeOptions.MinimumInterval"/> ago, and no new one
    /// is issued: the one sent still works. A page says nothing of it, and goes on as if a code had been sent.
    /// </summary>
    public static Error LoginCodeThrottled { get; } =
        Error.Conflict(LoginCodeThrottledCode, "A login code was sent to this account a moment ago, and still works.");

    /// <summary>The reset link is unknown, consumed, or for a disabled account.</summary>
    public static Error InvalidResetToken { get; } =
        Error.NotFound(InvalidResetTokenCode, "This password reset link is invalid or has already been used.");

    /// <summary>The reset link is too old.</summary>
    public static Error ResetTokenExpired { get; } =
        Error.PreconditionFailed(ResetTokenExpiredCode, "This password reset link has expired. Request a new one.");

    /// <summary>The activation link is unknown, used, or for an account active or disabled.</summary>
    public static Error InvalidActivationToken { get; } =
        Error.NotFound(InvalidActivationTokenCode, "This activation link is invalid or has already been used.");

    /// <summary>The activation link is too old.</summary>
    public static Error ActivationTokenExpired { get; } =
        Error.PreconditionFailed(ActivationTokenExpiredCode, "This activation link has expired. Ask the administrator for a new one.");

    /// <summary>The link that restores the previous e-mail is unknown, used, or for a disabled account.</summary>
    public static Error InvalidRevertToken { get; } =
        Error.NotFound(InvalidRevertTokenCode, "This link is invalid or has already been used.");

    /// <summary>The link that restores the previous e-mail is too old.</summary>
    public static Error RevertTokenExpired { get; } =
        Error.PreconditionFailed(RevertTokenExpiredCode, "This link has expired.");

    /// <summary>The link that approves a change of e-mail is unknown, used, replaced by a newer request, or for a disabled account.</summary>
    public static Error InvalidApprovalToken { get; } =
        Error.NotFound(InvalidApprovalTokenCode, "This link is invalid or has already been used.");

    /// <summary>The link that approves a change of e-mail is too old.</summary>
    public static Error ApprovalTokenExpired { get; } =
        Error.PreconditionFailed(ApprovalTokenExpiredCode, "This link has expired. Ask for the change again.");

    /// <summary>The account has a password already: a reset, not an activation.</summary>
    public static Error AccountAlreadyActivated { get; } =
        Error.Conflict(AccountAlreadyActivatedCode, "This account is active already.");

    /// <summary>The account waits for its activation: an activation, not a reset.</summary>
    public static Error AccountNotActivated { get; } =
        Error.Conflict(AccountNotActivatedCode, "This account waits for its activation.");

    /// <summary>The application does not take registrations.</summary>
    public static Error RegistrationClosed { get; } =
        Error.Forbidden(RegistrationClosedCode, "This application does not take registrations.");


    /// <summary>No second factor is being set up.</summary>
    public static Error MfaNotPending { get; } =
        Error.PreconditionFailed(MfaNotPendingCode, "No second factor is being set up.");

    /// <summary>The one-time code is wrong.</summary>
    public static Error InvalidMfaCode { get; } =
        Error.Unauthorized(InvalidMfaCodeCode, "The code is incorrect.");

    /// <summary>The installation does not allow that second factor (<see cref="MfaPolicyOptions.AllowedMethods"/>).</summary>
    public static Error MfaMethodNotAllowed { get; } =
        Error.Forbidden(MfaMethodNotAllowedCode, "This second factor is not allowed here.");

    /// <summary>The name is empty, or longer than the store keeps.</summary>
    public static Error InvalidDisplayName { get; } =
        Error.Validation(InvalidDisplayNameCode, "The name must have 1 to 200 characters.");

    /// <summary>The language is not a culture name in its canonical form.</summary>
    public static Error InvalidLocale { get; } =
        Error.Validation(InvalidLocaleCode, "The language is not recognized.");

    /// <summary>The time zone is not an IANA name the system knows.</summary>
    public static Error InvalidTimeZone { get; } =
        Error.Validation(InvalidTimeZoneCode, "The time zone is not recognized.");

    /// <summary>The image is not a sound PNG of 256 by 256 pixels.</summary>
    public static Error InvalidAvatar { get; } =
        Error.Validation(InvalidAvatarCode, "The image must be a PNG of 256 by 256 pixels.");

    /// <summary>The size of the page asked for is out of its bounds.</summary>
    public static Error InvalidPage { get; } =
        Error.Validation(InvalidPageCode, $"skip is zero or more, take is 1 to {AccountSearchService.MaxTake}.");

    /// <summary>The text of a search is too long, holds too many words, or a control character.</summary>
    public static Error InvalidSearch { get; } =
        Error.Validation(InvalidSearchCode, $"A search takes {AccountSearchService.MaxTextLength} characters and {AccountSearchService.MaxWords} words at most.");

    /// <summary>The continuation token is not one the search issued.</summary>
    public static Error InvalidContinuationToken { get; } =
        Error.Validation(InvalidContinuationTokenCode, "The continuation token is not valid.");
}
