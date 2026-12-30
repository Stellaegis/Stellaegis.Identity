using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Stellaegis.Primitives;
using Stellaegis.Primitives.AspNetCore;

namespace Stellaegis.Identity.AspNetCore;

/// <summary>
/// Maps the administration routes of the accounts module: what an administrator does to accounts, through
/// <see cref="AccountAdministrationService"/>, and the blocked accounts a resource server apart reads, through
/// <c>Stellaegis.Identity.Client</c>.
/// </summary>
/// <remarks>
/// <para>
/// The module has no compartments: its routes read no request context, and the actor of a write is read from the
/// principal the host authenticated. Each route is labelled with an operation that names its gesture, and the host
/// declares who may call it, by operation or on the group. A gesture on an account that exists is decided on that
/// account too: its route loads the person as a <c>Subject</c> and asks the resource-based authorization about it,
/// so that who may block a colleague is not thereby free to block an administrator. The host answers with a handler
/// on <c>OperationRequirement</c> and <c>Subject</c> — its rights system, which knows what each person holds —, or
/// declares <c>AllowAnyResource()</c>, a visible gesture: without either, every such gesture is refused, as an
/// absence. And no route acts on the caller's own account, whatever the host decides: 403 with the code
/// <c>Account.OwnAccount</c> — the person changes their account from its pages. The startup check of
/// <c>Stellaegis.Primitives.AspNetCore</c> refuses a route left without authorization.
/// </para>
/// <list type="bullet">
///   <item><c>GET identity/users?search=&amp;continuationToken=&amp;take=</c> — a page of the accounts, or of those found, <c>users.read</c>; <c>skip</c> instead of the token reads them at a count of rows</item>
///   <item><c>POST identity/users/lookup</c> — the accounts with those ids, <c>users.read</c></item>
///   <item><c>GET identity/users/{id}</c> — one account, <c>users.read</c>; 404 with the code <c>Account.NotFound</c></item>
///   <item><c>POST identity/users</c> — create an account without a password, <c>users.create</c>; 201 with its id, and its activation link when handed over</item>
///   <item><c>POST identity/users/{id}/activation</c> — a new activation link for an account that waits for it, <c>users.create</c>, on that account</item>
///   <item><c>POST identity/users/{id}/block</c>, <c>/unblock</c> — <c>users.block</c>, on that account</item>
///   <item><c>POST identity/users/{id}/reset-failed-logins</c>, <c>/reset-mfa</c>, <c>/sign-out</c> — <c>users.recover</c>, on that account</item>
///   <item><c>POST identity/users/{id}/password-reset</c> — a reset link for an active account, <c>users.recover</c>, on that account: the administrator never sets a password; handed over, it waits for a second person — 202 with the approval to have granted, then the same call with it</item>
///   <item><c>POST identity/users/{id}/email</c> — change the e-mail of an account whose mailbox is lost, not proven, <c>users.recover</c>, on that account</item>
///   <item><c>DELETE identity/users/{id}</c> — delete an account, <c>users.delete</c>, on that account</item>
///   <item><c>GET identity/security/blocked-users</c> — the subjects blocked at the door, <c>security.read</c></item>
/// </list>
/// <para>
/// A link is sent by e-mail through the host's <see cref="IIdentityMailer"/> — <c>"delivery": "email"</c>, the
/// default —, or returned once in the answer for the administrator to hand it over — <c>"delivery": "hand"</c>,
/// when the host declares <see cref="LinkOptions.HandDelivery"/>. A host with neither a mailer nor the hand
/// delivery could activate nobody: mapping the routes refuses it.
/// </para>
/// <para>The routes carry no name, so the module can be mapped several times in one host.</para>
/// </remarks>
/// <example>
/// <code>
/// builder.Services.AddStellaegisIdentityPostgreSQL(builder.Configuration);
/// builder.Services.AddStellaegisIdentityAdministration();
///
/// var app = builder.Build();
/// app.UseAuthentication();
/// app.UseAuthorization();
/// app.MapGroup("/api/admin").MapIdentityAdminEndpoints().RequireAuthorizationPerOperation(op => op.ToString());
/// // the gestures on an account are decided on it: a handler on OperationRequirement and Subject — Registry's —,
/// // or, for a host whose administrators may reach every account, .AllowAnyResource()
/// </code>
/// </example>
public static class IdentityAdminEndpoints
{
    /// <summary>
    /// Registers the startup check of the routes, which <see cref="MapIdentityAdminEndpoints"/> needs: a module
    /// without compartments registers it from its own registration, since no request context does. Harmless when
    /// something else registered it.
    /// </summary>
    public static IServiceCollection AddStellaegisIdentityAdministration(this IServiceCollection services)
    {
        Guard.NotNull(services);
        return services.AddStellaegisStartupCheck();
    }

    /// <summary>
    /// Maps the administration routes of the accounts, relative to <paramref name="endpoints"/>, under
    /// <c>identity</c>. The host declares who may call them on the returned group.
    /// </summary>
    /// <param name="endpoints">The builder to map the routes on — the application, or a route group.</param>
    /// <returns>The group holding the routes, for the host's authorization and further conventions.</returns>
    /// <exception cref="InvalidOperationException">The host has neither an <see cref="IIdentityMailer"/> nor the hand delivery declared.</exception>
    public static RouteGroupBuilder MapIdentityAdminEndpoints(this IEndpointRouteBuilder endpoints)
    {
        Guard.NotNull(endpoints);
        var group = endpoints.MapGroup("identity")
            .BelongsTo<IdentityModule>()
            .AddErrorTranslation();

        var hasMailer = endpoints.ServiceProvider.GetService<IServiceProviderIsService>()?.IsService(typeof(IIdentityMailer)) ?? false;
        if (!hasMailer && !endpoints.ServiceProvider.GetRequiredService<IOptions<IdentityOptions>>().Value.Links.HandDelivery)
        {
            throw new InvalidOperationException(
                $"The administration of the accounts creates them without a password, and their activation link is sent by an {nameof(IIdentityMailer)} "
                + $"or handed over: register a mailer, or declare {IdentityOptions.SectionName}:{nameof(IdentityOptions.Links)}:{nameof(LinkOptions.HandDelivery)}.");
        }

        var users = group.MapGroup("/users");

        users.MapGet("/", async (AccountSearchService accounts, IAuthUserStore store, IMfaStore mfa, CancellationToken ct, string? search = null, string? continuationToken = null, int? skip = null, int take = 50) =>
            {
                // The paging of the versions before 9.3.0, whose cost grows with the rows it skips.
                if (skip is { } skipped)
                {
                    if (skipped < 0 || take is < 1 or > AccountSearchService.MaxTake || !string.IsNullOrWhiteSpace(search) || !string.IsNullOrEmpty(continuationToken))
                        return Result.Failure(IdentityErrors.InvalidPage).ToHttpResult();
                    var rows = await store.ListAsync(skipped, take, cancellationToken: ct);
                    return Results.Ok(new AccountPage(await SummariesAsync(rows, mfa, ct), await store.CountAsync(cancellationToken: ct)));
                }

                var page = await accounts.SearchAsync(search, continuationToken, take, ct);
                return page.IsFailure
                    ? page.ToHttpResult()
                    : Results.Ok(new AccountPage(await SummariesAsync(page.Value.Accounts, mfa, ct), page.Value.TotalCount) { ContinuationToken = page.Value.ContinuationToken });
            })
            .WithMetadata(IdentityOperations.UsersRead)
            .LoadsNoResource()
            .Produces<AccountPage>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status400BadRequest);

        users.MapPost("/lookup", async (LookupAccountsRequest request, IAuthUserStore store, IMfaStore mfa, CancellationToken ct) =>
            {
                var ids = (request?.UserUniqueIds ?? []).Distinct().Take(100).ToList();
                var found = ids.Count == 0 ? [] : await store.ListByUniqueIdsAsync(ids, ct);
                return Results.Ok(new AccountList(await SummariesAsync(found, mfa, ct)));
            })
            .WithMetadata(IdentityOperations.UsersRead)
            .LoadsNoResource()
            .Produces<AccountList>(StatusCodes.Status200OK);

        users.MapGet("/{id:guid}", async (Guid id, IAuthUserStore store, IMfaStore mfa, CancellationToken ct) =>
            {
                var user = await store.GetByUniqueIdAsync(id, ct);
                return user is null
                    ? Result.Failure<AccountSummary>(IdentityErrors.AccountNotFound).ToHttpResult()
                    : Results.Ok(await SummaryAsync(user, mfa, ct));
            })
            .WithMetadata(IdentityOperations.UsersRead)
            .LoadsNoResource()   // reading takes nothing from the person; who reads accounts is the host's grant
            .Produces<AccountSummary>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status404NotFound);

        users.MapPost("/", async (CreateAccountRequest request, HttpContext http, AccountAdministrationService accounts, IOptions<IdentityOptions> options, CancellationToken ct) =>
            {
                if (request is null || string.IsNullOrWhiteSpace(request.Email) || !new EmailAddressAttribute().IsValid(request.Email) || string.IsNullOrWhiteSpace(request.DisplayName))
                    return Result.Failure(Error.Validation("Account.Invalid", "An account has an e-mail address and a display name; its person chooses its password.")).ToHttpResult();
                var delivery = Delivery.Of(request.Delivery, http, options.Value);
                if (delivery.IsFailure)
                    return delivery.ToHttpResult();
                var created = await accounts.CreateAsync(request.Email, request.DisplayName, delivery.Value, Callers.ActorOf(http), ct);
                if (created.IsFailure)
                    return created.ToHttpResult();
                var link = await Delivery.DeliverAsync(http, options.Value, delivery.Value, IdentityLinks.ActivatePath, created.Value.Email, created.Value.ActivationToken, options.Value.Activation.TokenLifetime, ct);
                return Results.Created((string?)null, new AccountCreated(created.Value.UserUniqueId, link));
            })
            .WithMetadata(IdentityOperations.UsersCreate)
            .LoadsNoResource()   // the person does not exist yet
            .Produces<AccountCreated>(StatusCodes.Status201Created)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status409Conflict);

        users.MapPost("/{id:guid}/activation", async (Guid id, IssueLinkRequest? request, HttpContext http, AccountAdministrationService accounts, IOptions<IdentityOptions> options, CancellationToken ct) =>
            {
                var delivery = Delivery.Of(request?.Delivery, http, options.Value);
                if (delivery.IsFailure)
                    return delivery.ToHttpResult();
                var issued = await accounts.IssueActivationAsync(id, delivery.Value, Callers.ActorOf(http), ct);
                if (issued.IsFailure)
                    return issued.ToHttpResult();
                var link = await Delivery.DeliverAsync(http, options.Value, delivery.Value, IdentityLinks.ActivatePath, issued.Value.Email, issued.Value.Token, options.Value.Activation.TokenLifetime, ct);
                return Results.Ok(new IssuedLink(link));
            })
            .WithMetadata(IdentityOperations.UsersCreate)
            .ActsOnAccount()
            .Produces<IssuedLink>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        users.MapPost("/{id:guid}/password-reset", async (Guid id, IssueLinkRequest? request, HttpContext http, AccountAdministrationService accounts, IOptions<IdentityOptions> options, CancellationToken ct) =>
            {
                var delivery = Delivery.Of(request?.Delivery, http, options.Value);
                if (delivery.IsFailure)
                    return delivery.ToHttpResult();
                var actor = Callers.ActorOf(http);
                // Handed over for an active account, the link waits for a second person: asked first, then given.
                if (delivery.Value == TokenDelivery.Hand && request?.Approval is null)
                {
                    var pending = await accounts.RequestHandDeliveryAsync(id, actor, ct);
                    return pending.IsFailure ? pending.ToHttpResult() : Results.Accepted((string?)null, new HandDeliveryPending(pending.Value));
                }
                var issued = await accounts.IssuePasswordResetAsync(id, delivery.Value, actor, request?.Approval, ct);
                if (issued.IsFailure)
                    return issued.ToHttpResult();
                var link = await Delivery.DeliverAsync(http, options.Value, delivery.Value, IdentityLinks.ResetPasswordPath, issued.Value.Email, issued.Value.Token, options.Value.PasswordReset.TokenLifetime, ct);
                return Results.Ok(new IssuedLink(link));
            })
            .WithMetadata(IdentityOperations.UsersRecover)
            .ActsOnAccount()
            .Produces<IssuedLink>(StatusCodes.Status200OK)
            .Produces<HandDeliveryPending>(StatusCodes.Status202Accepted)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        users.MapPost("/{id:guid}/email", async (Guid id, ChangeEmailRequest? request, HttpContext http, AccountAdministrationService accounts, CancellationToken ct) =>
            {
                if (request is null || string.IsNullOrWhiteSpace(request.Email) || !new EmailAddressAttribute().IsValid(request.Email))
                    return Result.Failure(Error.Validation("Email.Invalid", "An e-mail address is expected.")).ToHttpResult();
                return (await accounts.ChangeEmailAsync(id, request.Email, Callers.ActorOf(http), ct)).ToHttpResult();
            })
            .WithMetadata(IdentityOperations.UsersRecover)
            .ActsOnAccount()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        users.MapPost("/{id:guid}/block", async (Guid id, HttpContext http, AccountAdministrationService accounts, CancellationToken ct) =>
                (await accounts.BlockAsync(id, Callers.ActorOf(http), ct)).ToHttpResult())
            .WithMetadata(IdentityOperations.UsersBlock)
            .ActsOnAccount()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        users.MapPost("/{id:guid}/unblock", async (Guid id, HttpContext http, AccountAdministrationService accounts, CancellationToken ct) =>
                (await accounts.UnblockAsync(id, Callers.ActorOf(http), ct)).ToHttpResult())
            .WithMetadata(IdentityOperations.UsersBlock)
            .ActsOnAccount()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        users.MapPost("/{id:guid}/reset-failed-logins", async (Guid id, HttpContext http, AccountAdministrationService accounts, CancellationToken ct) =>
                (await accounts.ResetFailedLoginsAsync(id, Callers.ActorOf(http), ct)).ToHttpResult())
            .WithMetadata(IdentityOperations.UsersRecover)
            .ActsOnAccount()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        users.MapPost("/{id:guid}/reset-mfa", async (Guid id, HttpContext http, AccountAdministrationService accounts, CancellationToken ct) =>
                (await accounts.ResetMfaAsync(id, Callers.ActorOf(http), ct)).ToHttpResult())
            .WithMetadata(IdentityOperations.UsersRecover)
            .ActsOnAccount()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        users.MapPost("/{id:guid}/sign-out", async (Guid id, HttpContext http, AccountAdministrationService accounts, CancellationToken ct) =>
                (await accounts.SignOutEverywhereAsync(id, Callers.ActorOf(http), ct)).ToHttpResult())
            .WithMetadata(IdentityOperations.UsersRecover)
            .ActsOnAccount()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        users.MapDelete("/{id:guid}", async (Guid id, HttpContext http, AccountAdministrationService accounts, CancellationToken ct) =>
                (await accounts.DeleteAsync(id, Callers.ActorOf(http), ct)).ToHttpResult())
            .WithMetadata(IdentityOperations.UsersDelete)
            .ActsOnAccount()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        group.MapGet("/security/blocked-users", async (IBlockedUsersSource blocked, CancellationToken ct) =>
                Results.Ok(await blocked.GetBlockedSubjectsAsync(ct)))
            .WithMetadata(IdentityOperations.SecurityRead)
            .LoadsNoResource()
            .Produces<IReadOnlyCollection<string>>(StatusCodes.Status200OK);

        return group;
    }

    private static async Task<IReadOnlyList<AccountSummary>> SummariesAsync(IReadOnlyList<AuthUser> users, IMfaStore mfa, CancellationToken ct)
    {
        var enabled = users.Count == 0
            ? new HashSet<Guid>()
            : await mfa.GetEnabledUserIdsAsync(users.Select(user => user.UserUniqueId).ToList(), ct);
        return users.Select(user => AccountSummary.Of(user, enabled.Contains(user.UserUniqueId))).ToList();
    }

    private static async Task<AccountSummary> SummaryAsync(AuthUser user, IMfaStore mfa, CancellationToken ct)
        => AccountSummary.Of(user, (await mfa.GetAsync(user.UserUniqueId, ct))?.IsEnabled == true);
}

// The wire of the administration routes.

/// <summary>An account as the administration shows it: nothing secret, and whether a second factor is enabled, read from where the login reads it.</summary>
/// <param name="UserUniqueId">The identity of the account.</param>
/// <param name="Email">Its e-mail, normalized.</param>
/// <param name="DisplayName">Its display name.</param>
/// <param name="IsEnabled">Whether it is enabled; a disabled account is blocked at the door.</param>
/// <param name="IsActivated">Whether it has a password; an account created by an administrator waits for its activation.</param>
/// <param name="EmailVerified">Whether its e-mail was proven; a reset link is not mailed to an address that was not.</param>
/// <param name="MfaEnabled">Whether a second factor is required at login.</param>
/// <param name="BlockedUntil">Until when a lockout holds, or <see langword="null"/>.</param>
/// <param name="FailedLoginCount">How many logins failed since the last success.</param>
/// <param name="LastLogin">When the last login succeeded, or <see langword="null"/>.</param>
/// <param name="CreatedAt">When the account was created.</param>
/// <param name="ModifiedAt">When it was last modified.</param>
public sealed record AccountSummary(
    Guid UserUniqueId,
    string Email,
    string DisplayName,
    bool IsEnabled,
    bool IsActivated,
    bool EmailVerified,
    bool MfaEnabled,
    DateTimeOffset? BlockedUntil,
    int FailedLoginCount,
    DateTimeOffset? LastLogin,
    DateTimeOffset CreatedAt,
    DateTimeOffset ModifiedAt)
{
    internal static AccountSummary Of(AuthUser user, bool mfaEnabled) => new(
        user.UserUniqueId, user.Email, user.DisplayName, user.IsEnabled, user.IsActivated, user.EmailVerified, mfaEnabled,
        user.BlockedUntil, user.FailedLoginCount, user.LastLogin, user.CreatedAt, user.ModifiedAt);
}

/// <summary>A page of the accounts.</summary>
/// <param name="Items">The accounts of the page.</param>
/// <param name="TotalCount">How many accounts there are in all, whatever the search; counted for the first page and kept by the token.</param>
public sealed record AccountPage(IReadOnlyList<AccountSummary> Items, int TotalCount)
{
    /// <summary>The opaque token that asks for the next page of the same search, or <see langword="null"/> when this one is the last, or was asked by <c>skip</c>.</summary>
    public string? ContinuationToken { get; init; }
}

/// <summary>The accounts found by a lookup.</summary>
/// <param name="Items">The accounts, those not found absent.</param>
public sealed record AccountList(IReadOnlyList<AccountSummary> Items);

/// <summary>Which accounts to look up, 100 at most.</summary>
/// <param name="UserUniqueIds">Their ids.</param>
public sealed record LookupAccountsRequest(Guid[]? UserUniqueIds);

/// <summary>An account to create, enabled, without a password: its person chooses it by the activation link.</summary>
/// <param name="Email">Its e-mail.</param>
/// <param name="DisplayName">Its display name.</param>
/// <param name="Delivery">How the activation link reaches the person: <c>email</c>, the default, or <c>hand</c>, when the host declares it.</param>
public sealed record CreateAccountRequest(string? Email, string? DisplayName, string? Delivery = null);

/// <summary>The account just created.</summary>
/// <param name="UserUniqueId">Its id.</param>
/// <param name="ActivationLink">The activation link, to hand over, when it was asked by hand; shown this once.</param>
public sealed record AccountCreated(Guid UserUniqueId, Uri? ActivationLink = null);

/// <summary>How a link issued by an administrator reaches the person.</summary>
/// <param name="Delivery"><c>email</c>, the default, or <c>hand</c>, when the host declares it.</param>
/// <param name="Approval">For a reset link handed over: the approval a second person granted, as the first call answered it.</param>
public sealed record IssueLinkRequest(string? Delivery = null, Guid? Approval = null);

/// <summary>
/// A reset link handed over waits for a second person: the approval to have granted — through the host's
/// <c>IHandDeliveryApprovals</c> — and to send back in <see cref="IssueLinkRequest.Approval"/>.
/// </summary>
/// <param name="Approval">The approval asked.</param>
public sealed record HandDeliveryPending(Guid Approval);

/// <summary>The new e-mail of an account, set by an administrator: not proven until the person verifies it.</summary>
/// <param name="Email">The address.</param>
public sealed record ChangeEmailRequest(string? Email);

/// <summary>A link issued by an administrator.</summary>
/// <param name="Link">The link, to hand over, when it was asked by hand; shown this once. <see langword="null"/> when it was sent by e-mail.</param>
public sealed record IssuedLink(Uri? Link);

/// <summary>How the administration delivers the links it issues.</summary>
internal static class Delivery
{
    /// <summary>The code of the error answered when the link cannot travel the way asked.</summary>
    public const string UnavailableCode = "Delivery.Unavailable";

    /// <summary>
    /// The delivery <paramref name="value"/> names — <c>email</c> unless given —, when the host can do it: a mailer for
    /// <c>email</c>, the hand delivery declared for <c>hand</c>.
    /// </summary>
    public static Result<TokenDelivery> Of(string? value, HttpContext http, IdentityOptions options)
    {
        if (string.IsNullOrWhiteSpace(value) || string.Equals(value, "email", StringComparison.OrdinalIgnoreCase))
        {
            return http.RequestServices.GetService<IIdentityMailer>() is null
                ? Result.Failure<TokenDelivery>(Error.Conflict(UnavailableCode, "No mail is sent by this host: ask for the link by hand, if the host allows it."))
                : Result.Success(TokenDelivery.Email);
        }
        if (string.Equals(value, "hand", StringComparison.OrdinalIgnoreCase))
        {
            return options.Links.HandDelivery
                ? Result.Success(TokenDelivery.Hand)
                : Result.Failure<TokenDelivery>(Error.Forbidden(UnavailableCode, "This host does not hand links over: they are sent by e-mail."));
        }
        return Result.Failure<TokenDelivery>(Error.Validation(UnavailableCode, "The delivery is email or hand."));
    }

    /// <summary>Sends the link of <paramref name="token"/> by e-mail and returns nothing, or returns it to be handed over.</summary>
    public static async Task<Uri?> DeliverAsync(
        HttpContext http, IdentityOptions options, TokenDelivery delivery, string path, string email, string token, TimeSpan lifetime, CancellationToken ct)
    {
        var link = IdentityLinks.Of(options.Links, http.Request, path, token);
        if (delivery == TokenDelivery.Hand)
            return link;
        var mailer = http.RequestServices.GetRequiredService<IIdentityMailer>();
        if (path == IdentityLinks.ActivatePath)
            await mailer.SendActivationLinkAsync(email, link, lifetime, ct);
        else
            await mailer.SendPasswordResetLinkAsync(email, link, lifetime, ct);
        return null;
    }
}
