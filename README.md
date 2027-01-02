# Stellaegis.Identity

Stellaegis.Identity holds the accounts of a .NET application assembled on
[Stellaegis.Primitives](https://github.com/Stellaegis/Stellaegis.Primitives): who a person is, and that they are
who they say. Accounts created by an administrator and activated by their person, or registered by the person
alone; login with a lockout, a second factor by authenticator app or by e-mail, recovery codes, e-mail
verification, password reset, the trace of logins and its purge, the administration of accounts — and, for any
resource server, the one question it asks of the accounts: is this one blocked?

It issues no token. Turning a signed-in person into tokens is the work of `Stellaegis.Issuer`, which takes the
person the host authenticated — by the cookie of this package, or otherwise — and never reads the accounts.
And it decides no right: that is `Stellaegis.Access`. Identity identifies a person, and does nothing else.

The library targets .NET 10 and is released under the MIT license.

## Packages

| Package | Contents | Depends on |
| --- | --- | --- |
| `Stellaegis.Identity` | The services — login, registration, account, password reset, e-mail verification, second factor, recovery codes, administration —, the ports of the stores, the in-memory stores, the module and its operations, the events, the passwords, the mailer port | `Stellaegis.Primitives`, `Stellaegis.Primitives.Hosting`, Otp.NET |
| `Stellaegis.Identity.PostgreSQL` | The stores on PostgreSQL, and the `ident` schema declared as a module database for the installation and the verification | `Stellaegis.Primitives.Data`, Npgsql |
| `Stellaegis.Identity.SqlServer` | The same stores and the same schema on SQL Server | `Stellaegis.Primitives.Data`, Microsoft.Data.SqlClient |
| `Stellaegis.Identity.AspNetCore` | The cookie a person signs in with, the administration routes of the accounts under their operations, and the admission of actors on a resource server | `Stellaegis.Primitives.AspNetCore`, ASP.NET Core |
| `Stellaegis.Identity.Client` | The HTTP source of the blocked accounts, for a resource server apart from the host that holds the accounts | `Stellaegis.Primitives.Hosting` |
| `Stellaegis.Identity.Server` | The pages a person signs in and manages their account with, as a Razor class library the host mounts | `Stellaegis.Identity.AspNetCore`, ASP.NET Core |

The six packages share one version. They started at the major version of Stellaegis.Primitives, 5; 10.0.0 runs
on Primitives 6.1.0.

## A host, in full

An enterprise application — one compartment, the company itself — holding the accounts of its own people. This
is `samples/Stellaegis.Identity.Sample`, which runs as is on a PostgreSQL server; on SQL Server, the host calls
`AddStellaegisIdentitySqlServer` instead, from `Stellaegis:Identity:SqlServer`.

```csharp
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddStellaegisFrame(ApplicationFrame.SingleCompartment("acme"));
builder.Services.AddStellaegisRequestContext();

builder.Services.AddStellaegisIdentityPostgreSQL(builder.Configuration);   // Stellaegis:Identity:PostgreSQL, Stellaegis:Identity
builder.Services.AddStellaegisIdentityCookie();
builder.Services.AddStellaegisIdentityPages(builder.Configuration);        // Stellaegis:Identity:Pages
builder.Services.AddStellaegisIdentityAdministration();
builder.Services.AddStellaegisLocalBlockedUsersSource();
builder.Services.AddStellaegisIdentityAdmission(builder.Configuration);    // Stellaegis:Identity:Admission

builder.Services.AddSingleton<IIdentityMailer, MyMailer>();                 // what the pages send, on the host's messaging
builder.Services.AddAuthorization(options => { /* one policy per operation of IdentityOperations.All */ });

var app = builder.Build();
await app.Services.VerifyStellaegisDatabasesAsync();   // the installation ran before, under another role: prove it

app.MapStaticAssets();
app.UseAuthentication();
app.UseStellaegisActorAdmission();                                    // of Primitives: the blocked accounts, and any other admission
app.UseAuthorization();

app.MapStellaegisIdentityPages();                                           // /login, /register, /account/…
app.MapGroup("/api/admin").MapIdentityAdminEndpoints()
   .RequireAuthorizationPerOperation(operation => operation.ToString())    // "users.read", "users.block", …
   .AllowAnyResource();   // or a handler on Subject that decides on the account: see "The administration routes"

app.Run();
```

What the host brings is its own: its API and its modules, its rights system answering the policies named after
the operations, its messaging behind `IIdentityMailer`, its bus behind `IEventPublisher`.

## Installing, then verifying

The accounts live in the schema `ident` of a PostgreSQL or SQL Server database — the same tables, the same rules.
Two executants, two roles, as everywhere in the family: an installer installs, under a role that owns the schema;
the application verifies at every startup, under its own role, which was granted its data rights and never a DDL
right. On SQL Server, the application's role is a database role, which the login of the application joins.

```csharp
await DatabaseLifecycle.InstallAsync([IdentityDatabase.Value], frame, openAsAdministrator, applicationRole: "myapp_app");
```

The installation creates the schema, applies its scripts once and records each with its checksum, and grants the
application's role what it needs. It is replayable. The application then verifies — `AddStellaegisDatabaseVerification()`
in a generic host, `app.Services.VerifyStellaegisDatabasesAsync()` in an ASP.NET Core host — and refuses to start
when the schema is not installed, or not as the package declares it.

No account is seeded. The first administrator is a gesture of the installation, through the services of the
module, as the example does:

```sh
dotnet run -- install --admin-email admin@acme.test
```

The example's `install` verb creates the database and the application's role if missing, installs the schema
under the administration connection, then calls `AccountAdministrationService.CreateAsync` as the actor
`job:install`. The account has no password: the installation prints its activation link, which the installer
opens once the application runs, and chooses the password there — no password goes through the command line, its
history or the list of processes. Run again, it changes nothing but a new link for an administrator still waiting.

## The accounts

An account is an `AuthUser`: its identity `UserUniqueId`, a random GUID that its `sub` claim carries and that is
never reused; its e-mail, normalized and unique among the accounts, and whether that address was proven; its
display name; the language and the time zone its person chose, absent while they chose none; the hash of its
password, absent while the account waits for its activation; whether it is enabled; its failed logins and its
lockout; who created, modified and deleted it, as `Actor`s, never a default. A deleted account stays, marked, so
that its identity is never given to someone else; its e-mail is replaced by `deleted:{id}`, so that the address is
free again — a person who returns, or the next holder of the address, is a new account, with nothing of the old one.
Its avatar is kept apart, and goes with it.

The services do what a person or an administrator does to accounts, and answer a `Result` whose `Error` carries
a code the caller recognizes — `Credentials.Invalid`, `Account.LockedOut`, `Account.Blocked`, `Email.Taken`,
`Password.Rejected`, `Registration.Closed`, `Account.NotActivated`, and so on, in `IdentityErrors`:

| Service | What it does |
| --- | --- |
| `LoginService` | Verifies an e-mail and a password, counts the failed attempts and locks the account out after too many — the person told by e-mail when the lockout starts, the attempt told what anyone is told —, answers in the same time whether the account exists or not, says whether a second factor is due and completes the login by it — a one-time code or a recovery code, a wrong one counting as a failed login —, and builds the principal — `sub`, `email`, `name`, and `locale`, `zoneinfo`, `picture` when the person chose them — a host signs in |
| `RegistrationService` | Creates an account when the self-registration is open, after the e-mail was proved by a code |
| `ActivationService` | Lets the person of an account an administrator created choose its first password, by the link of its activation |
| `AccountService` | Changes the password, the e-mail, verifies the current address by a code, deletes the account, confirms a password, undoes a change of e-mail from the link the previous address received. A password typed from a session to confirm one of these is a login attempt: refused while the account is locked out, counted toward the lockout when wrong, traced, and answered in the same time |
| `ProfileService` | Reads and changes what a person chose of their own profile: the name of the account, the language, the time zone, the avatar |
| `PasswordResetService` | Issues a reset link sent by e-mail to a proven address, and spends its token once |
| `EmailVerificationService` | Issues and checks the one-time code that proves an e-mail is read, for one purpose — a registration, a change of e-mail, the current address of an account — and to its requester only: a registration pending on an address is not touched by an account asking for the same, and a code proves nothing to who did not ask for it |
| `MfaService`, `LoginCodeService` | Enrolls an authenticator app (TOTP) or the e-mail as second step, checks a code; the codes by e-mail are kept by `ILoginCodeStore`, as every instance of the host reads them |
| `RecoveryCodeService` | Issues the recovery codes of a second factor, hashed, and consumes one |
| `AccountAdministrationService` | What an administrator does: create an account without a password and issue its activation link, issue a reset link, block, unblock, delete, reset the failed logins or the second factor; each write names its actor. An administrator never knows a password |
| `AccountSearchService` | Reads the accounts a page at a time, all of them by e-mail, or those whose words begin with the words of a search |
| `IdentityRetentionService` | Removes what identifies a person once it no longer serves: the trace of the logins, the expired tokens and verifications |

The stores are ports, each atomic: `IAuthUserStore`, `IAccountSearchStore`, `IEmailVerificationStore`, `IAccountTokenStore`,
`ILoginEventStore`, `IMfaStore`, `IAvatarStore`, `IRecoveryCodeStore`. `AddStellaegisIdentityInMemory` registers their in-memory
form, for development and tests; `AddStellaegisIdentityPostgreSQL` and `AddStellaegisIdentitySqlServer` those of
the two engines. A failed login is counted by the store in one write, `IAuthUserStore.RecordFailedLoginAsync`, so
that attempts sent together all count and a lockout cannot be outrun. A login is recorded the same way,
`IAuthUserStore.RecordLoginAsync`: it forgets the failed logins once complete — a right password whose second factor is
still due forgets none —, and is refused when the account was blocked, locked out or given another password while it was
being verified. Every other gesture says what it changes, an `AccountChange`, and `IAuthUserStore.UpdateAsync` writes that
alone: two gestures at once both hold, and none brings back what it had read.

### The links an account receives

An activation or a reset is a link carrying a token: 32 random bytes from the system's generator, of which the
store keeps the SHA-256 alone, so that whoever reads the database holds nothing that works. A token is spent once,
atomically, before the password changes; a newer one of the same purpose revokes the previous ones; opening the
link spends nothing, and its page sends no referrer. The links start with `Links:PublicBaseUrl` when set, with
the address of the request otherwise.

A link reaches its person by e-mail, through `IIdentityMailer`, or by hand — given by the administrator by the
means of their choice — when the host declares `Links:HandDelivery`. A link mailed by the system proves the
address; a link handed over proves only that the person received it. While an address is not proven, no reset
link is mailed there: a mistyped address would hand the account to whoever holds it.

### How the person proved who they are

The principal of a session carries one `amr` claim per method, with the values of RFC 8176: `pwd` after a password
alone; `pwd`, `otp` and `mfa` after the code of an authenticator; `pwd` and `mfa` after a recovery code; `pwd` and
`otp`, without `mfa`, after a code sent by e-mail — the mailbox is the channel of a reset link, so whoever holds it
holds the password too: one factor proven twice, and an operation that requires a second factor refuses the session.
`AuthenticationMethods` names them. An issuer carries the claim into its tokens, so that a decision asks whether a
second factor was used for this session, not whether the account has one.

The methods a person may enable are the installation's to say, `Mfa:AllowedMethods`: the authenticator alone unless
set, the code by e-mail where the host opens it knowingly, `totp` and `email`. The pages offer the allowed ones only,
`MfaService.EnableEmailAsync` and `ConfirmSetupAsync` refuse the others, `Mfa.MethodNotAllowed`, and an account whose
method is no longer allowed keeps it.

It carries the time of the login too, `auth_time`, in seconds since the epoch as OpenID Connect writes it
(`AuthenticationTime`). The time is set at the login and kept for the whole session: a new reading of the account,
`LoginService.RenewPrincipalAsync`, keeps it with the methods, so that an application asking for a recent
authentication — `max_age` — is answered by the login, not by the last request. A session signed in before 6.3.0
says no time, and keeps saying none until its next login.

### The profile

What a person chooses of their account, through `ProfileService`:

- **the name** of the account, 1 to 200 characters — the pages ask 2 to 100, as at the registration;
- **the language**, a culture name in its canonical form: `en-GB`, never `en-gb`. The pages follow it, and the
  session carries it as `locale`;
- **the time zone**, an IANA name the system knows, as written: `Europe/Paris`, never a Windows name. The session
  carries it as `zoneinfo`, for an application that shows dates — a server in a container runs in UTC;
- **the avatar**, a PNG of 256 by 256 pixels. `SetAvatarAsync` checks its structure and its checksums, and keeps it
  rebuilt from the chunks that draw the image — `IHDR`, `PLTE`, `tRNS`, `IDAT`, `IEND` —: a text, an EXIF profile, a
  position go, without an image library. It is kept apart from the account, `IAvatarStore`, so that reading an
  account never carries it, and it is removed with the account.

The claims are the session's, taken at the login: a change reaches the tokens of an issuer at the next one. A page
that has just written the profile signs the session in again, `CookieSignIn.RefreshAsync`, and shows it at once.
`picture` carries `IdentityOptions.AvatarUrl`, versioned by the time the avatar was set, when the host declares
that address — the module does not know where the host maps the pages. It answers the person's own session: an
application on the same site shows it, one on another site reads the avatars of others from its registry.

### What is kept, and for how long

The trace of the logins holds an address and a browser — the address of the connection, so a host behind a proxy
enables `ForwardedHeaders` for the trace to name the client rather than the proxy; the tokens and the verifications
hold an address.
`IdentityRetentionService.PurgeAsync` removes the attempts older than `Retention:LoginEvents` and the tokens and
verifications expired longer than `Retention:Expired`, and says how much it removed. The module schedules nothing:
the host runs the purge every day by its own scheduler, under `IdentityRetentionService.Job`, `job:identity_purge`.
The secrets of the second factor are protected at rest by the application — AES-256-GCM under a key of
`Mfa:SecretKeys`, the account bound to its secret —, the same on every engine, and a code is accepted once.

### Passwords

A password is at least eight characters long, and nothing else unless the host asks for it: the posture of NIST SP
800-63B, revision 4, which forbids requiring kinds of characters — they yield the passwords everyone yields,
`Password1!`, which every list of the common ones holds — and requires a blocklist instead. Every password accepted —
at the registration, the activation, the reset, the change — goes through `PasswordStrengthEvaluator.RefuseAsync`:
the policy, then the `IPasswordBlocklist`. The package registers one, `DefaultPasswordBlocklist`, unless the host
registers its own, in three layers, each enough to refuse, `Password.Blocked`, compared without regard to case:

- **the list the package ships**, the hundred thousand most used passwords published by the NCSC from Have I Been
  Pwned, brought up to date with the package; `PasswordBlocklist:UseEmbeddedList` turns it off;
- **a file of the installation**, `PasswordBlocklist:Path`, one password per line, lines starting with `#` ignored:
  the names of the company, its products, its town. It is read again when it changes, so that an administrator adds
  to it without waiting for a version; it must exist when named;
- **Have I Been Pwned**, `PasswordBlocklist:Hibp:Enabled`, off unless set: asked by the first five characters of
  the SHA-1 of the password, the service answers the suffixes it knows under them, and the match is made here — the
  password never leaves the host. When it does not answer in `Hibp:Timeout`, two seconds, the two other layers stand
  and nothing is thrown. It is the one call the module makes outside the host, and only where the host opened it.

The pages that take a new password show a strength meter, scored on the length first, six points per character past
the sixth up to seventy, then on what the password mixes; the server scores the same, `PasswordStrengthEvaluator.Evaluate`.

### Options

One section, `Stellaegis:Identity`, one sub-section per concern, bound by `AddStellaegisIdentity` and validated
when the host starts:

```text
Stellaegis:Identity:PasswordHasher:Pepper          required; a secret of the deployment, never in the repository
Stellaegis:Identity:PasswordHasher:Iterations      310000
Stellaegis:Identity:PasswordPolicy:MinLength       8, and nothing else unless set: RequireUppercase, RequireLowercase, RequireDigit, RequireSpecialChar, each false
Stellaegis:Identity:PasswordBlocklist:UseEmbeddedList  true: the hundred thousand most used passwords, shipped with the package
Stellaegis:Identity:PasswordBlocklist:Path         none; a file of the installation, one password per line, read again when it changes
Stellaegis:Identity:PasswordBlocklist:Hibp:Enabled false; true asks Have I Been Pwned by range, Timeout 2 seconds, silent when it does not answer
Stellaegis:Identity:LoginPolicy:MaxFailedAttempts  5 wrong passwords or second factors, then a lockout of LockoutDuration, 15 minutes, told to the person by e-mail
Stellaegis:Identity:LoginPolicy:MinResponseTime    300 ms: a login answers no faster, whatever the outcome
Stellaegis:Identity:Mfa:RequireForAllUsers         false; true forces the enrollment at the first login
Stellaegis:Identity:Mfa:AllowedMethods             totp alone; email where the host opens the code by e-mail, which proves the mailbox and no second factor (NIST SP 800-63B rev. 4, 3.1.3.1)
Stellaegis:Identity:Mfa:SecretKeys                 required; ActiveKeySlot and Keys:<slot>, secrets of the deployment
Stellaegis:Identity:EmailVerification:CodeLength   6 digits, for Lifetime, 15 minutes, MaxAttempts 5
Stellaegis:Identity:EmailVerification:MinimumInterval  1 minute between two codes to one address; asked sooner, nothing is sent and the pages say the same
Stellaegis:Identity:LoginCode:Lifetime             10 minutes: the code sent by e-mail at a login whose second step is the e-mail method
Stellaegis:Identity:LoginCode:MinimumInterval      1 minute between two codes to one account; asked sooner, nothing is sent and the page goes on
Stellaegis:Identity:PasswordReset:TokenLifetime    1 hour
Stellaegis:Identity:PasswordReset:MinimumInterval  1 minute between two links to one account; asked sooner, nothing is sent and the page says the same
Stellaegis:Identity:Activation:TokenLifetime       7 days
Stellaegis:Identity:EmailChange:RequireApprovalByPrevious  true: a change of e-mail applies once the previous address approved it
Stellaegis:Identity:EmailChange:ApprovalLifetime   7 days: the link by which the previous address approves the change
Stellaegis:Identity:EmailChange:RevertLifetime     7 days: the link that restores the e-mail, when the change applied without approval
Stellaegis:Identity:Links:PublicBaseUrl            the address of the request unless set; needed outside a request
Stellaegis:Identity:Links:HandDelivery             false; true lets an administrator receive a link to hand over — a reset link of an active account once a second person approved it
Stellaegis:Identity:SelfRegistration               Closed, or Open
Stellaegis:Identity:Retention:LoginEvents          180 days, and never less
Stellaegis:Identity:Retention:Expired              30 days past their expiry, and never less
Stellaegis:Identity:AvatarUrl                      none; the absolute address of /account/avatar, for picture
Stellaegis:Identity:Session:Lifetime               14 days without a request, renewed by each; the cookie's expiry
Stellaegis:Identity:Session:ValidationInterval     5 minutes; 00:00:00 reads the account on every request
```

`SelfRegistration` is `Closed` unless set: a host whose people are created by its administration — an
enterprise, a solution installed for one organization — opens nothing. `Open` lets anyone register alone.

### Events

The module publishes six events through the `IEventPublisher` of Primitives — `UserRegistered`, `UserBlocked`
with its reason, `UserUnblocked`, `UserProfileChanged` when what others see of the person changes, the name or
the avatar, `UserPasswordChanged` with its reason, changed, reset or removed, and `UserSecurityStampRenewed` —,
records implementing `IEvent`. A registry that keeps a copy of the name and the avatar for the people who share a
compartment with the person refreshes it on `UserProfileChanged`. It publishes to whatever bus the host registered,
and nowhere when the host registered none; it subscribes to nothing. A host that wants a block to apply at once
connects its bus to the admission (below).

**`UserSecurityStampRenewed` is published at every renewal of the stamp**, from the one place that renews it, with
its reason: `password` — changed, reset, or removed by the link that undoes a change of e-mail —, `email` —
confirmed, approved by the previous address, set by an administrator —, `mfa` — enrolled, enabled, disabled, reset
by an administrator —, `blocked`. Whatever was obtained before no longer holds: the cookies close at their next
reading, and the refresh tokens of an issuer are refused at the next token request, event or not (§ *At a token
request*). The event is the fast way: **a host that holds an issuer revokes every token of the subject on it**, so
that the access tokens already issued are refused at once rather than at their expiration.

```csharp
case UserSecurityStampRenewedEvent renewed:
    await revoker.RevokeSubjectAsync(renewed.UserUniqueId.ToString("N"), ct);
    break;
```

A password changed and an account blocked publish their own event too, after this one: a host subscribed to
`UserPasswordChanged` as well revokes twice, and the second revocation finds nothing left. A deletion renews no
stamp — the account is refused as deleted — and publishes `UserBlocked`.

## The cookie

`AddStellaegisIdentityCookie()` registers the cookie scheme as the default authentication of the host: the cookie
`stellaegis_identity`, kept out of scripts, sent on same-site navigations, over HTTPS only, lasting
`Session:Lifetime` without a request — fourteen days unless set, renewed by each request —, with `/login` for a
challenge. `CookieSignIn` signs a person in — from the principal `LoginService` built, or by id, refusing a blocked
account — and out. The pages of `Stellaegis.Identity.Server` use it; a host writing its own login page does the
same. A host that authenticates its API otherwise, by a bearer token, registers that scheme too and chooses the
default after this call.

The cookie is held against its account, as the security stamp validator of ASP.NET Core Identity holds its own:
it keeps the time its account was last read, and once `Session:ValidationInterval` elapsed — five minutes unless
set —, the next request reads the account again. A session whose account is gone, deleted or disabled is signed
out, and its person sent to `/login`; the others are issued again with the account as it is now, keeping how the
person proved who they are. A cookie older than the interval is read again on its first request — one kept by a
browser across a database installed again under the same keys, for instance. Zero reads the account on every
request. An `OnValidatePrincipal` the host sets in `AddStellaegisIdentityCookie(options => …)` runs after that
reading, and only when the account holds; an `EventsType` replaces these events, the validation with them.

**A session also carries the security stamp of its account**, `SecurityStamps`, and is held against it at that
reading. The stamp changes with whatever must close the other sessions: the password changed, reset or removed, the
account blocked, the second factor enrolled, changed, disabled or reset by an administrator, the e-mail changed. A
session whose stamp is not the account's — or that carries none, signed in before Identity 9 — is closed like one
whose account is gone. `CookieSignIn.RefreshAsync` holds the session against the stamp too; the session that has just
made such a change itself, the person having proved their password, goes on by `RefreshAfterOwnChangeAsync`, which
takes the new stamp — the account pages call it, and a host's own page calls it right after such a change and never
otherwise. The stores write the stamp at the creation and replace it alone, `IAuthUserStore.RenewSecurityStampAsync`:
an update of the account never writes it.

**The tokens of a token issuer are held against the stamp too.** The claim of the stamp is
`SessionClaims.SecurityStamp` of Primitives, `stellaegis.security_stamp`: a token issuer keeps it from the session,
for the code and the refresh token, which only the issuer reads, never for a token a client or a service reads. When
a code is exchanged or a token refreshed, the admission of the accounts compares it to the account's, below: the
changes that close the other sessions refuse the refresh of their tokens as well, whether or not the host's bus
delivered anything.

## The administration routes

`MapIdentityAdminEndpoints()` maps the administration of the accounts, relative to the group it is called on,
under `identity`. The module has no compartment: its routes read no request context, and the actor of a write
is read from the principal the host authenticated. Each route is labelled with an operation that names its gesture,
by what it does to the person it reaches, and the host declares who may call it.

| Route | Operation | Decided on the account |
| --- | --- | --- |
| `GET identity/users?search=&continuationToken=&take=`, `POST identity/users/lookup`, `GET identity/users/{id}` | `users.read` | no |
| `POST identity/users` | `users.create` | no: the person does not exist yet |
| `POST identity/users/{id}/activation` | `users.create` | yes |
| `POST identity/users/{id}/block`, `/unblock` | `users.block` | yes |
| `POST identity/users/{id}/reset-failed-logins`, `/reset-mfa`, `/password-reset`, `/email`, `/sign-out` | `users.recover` | yes |
| `DELETE identity/users/{id}` | `users.delete` | yes |
| `GET identity/security/blocked-users` | `security.read` | no |

**The list holds however many accounts there are.** `GET identity/users` answers a page, `take` accounts at most, 50
unless given and 500 at most, with a `continuationToken` when another follows: sent back with the same `search`, it
reads the page after, which costs what the first did. Without `search`, every account, by e-mail. With one, the accounts
having, for each word typed, a word that begins with it — in the display name or in the e-mail, whatever the case and
the accents: `dup` finds Marie Dupont, `hel mar` finds Hélène Martin, `@acme.test` everyone at that domain —, in the order
of the word found. It looks at the beginning of the words, never inside them, which is what an index serves.
`totalCount` is every account, whatever the search, counted for the first page. A `take` out of bounds answers 400
`Page.Invalid`, a search over 200 characters or 8 words `Search.Invalid`, a token of something else
`ContinuationToken.Invalid`. `skip`, the paging before 9.3.0, still answers, without a search: its cost grows with the
accounts it skips.

The words of an account are kept in `ident.user_search_terms`, written in the transaction that creates or renames the
account, and deleted with it. A host with a store of its own implements `IAccountSearchStore` beside `IAuthUserStore`.

**A gesture on an account is decided on that account.** Who may block a colleague is not thereby free to block an
administrator, remove their second factor or reset their password: holding the operation would otherwise be holding
every account, the administrator's included. So a route that acts on an account that exists loads the person, a
`Subject` of `Stellaegis.Primitives`, and asks the resource-based authorization about it, the route's operation as
the requirement. The host answers with a handler on `OperationRequirement` and `Subject` — its rights system, which
knows what each person holds; `Stellaegis.Registry` provides one —, or declares that its administrators reach every
account, `AllowAnyResource()` on the group: a host whose administrators are a list in its configuration, as the
example's. With neither, the host does not start; a refusal is answered as an absence, 404 `Account.NotFound`. And
no route acts on the caller's own account, whatever the host decides: 403 `Account.OwnAccount` — a person changes
their account from its pages, which ask what proves them.

`POST identity/users` takes `{ "email", "displayName", "delivery" }` and creates the account without a password;
`/activation` issues a new activation link to an account still waiting, `/password-reset` a reset link to an
active one; `/email` takes `{ "email" }` and sets the address of an account whose mailbox is lost, unproven until
its person verifies it. `delivery` is `email`, the default, or `hand` when the host declares `Links:HandDelivery`: the link is
then in the answer, shown this once. A host with neither a mailer nor the hand delivery could activate nobody, and
`MapIdentityAdminEndpoints()` refuses it.

**No administrator alone gets a reset link of an active account in hand.** Handed over, the link gives its holder
the account — it is the way back for a person who lost both their mailbox and their password, and the way in for an
administrator who would take an account. So it waits for a second person: the first call answers 202 with an
`approval`, a second person grants it through the host's `IHandDeliveryApprovals` — `Stellaegis.Registry` implements
it by its validations —, and the same call with `{ "delivery": "hand", "approval": … }` hands the link over, once. A
host without that port never hands such a link over: 403 `Delivery.NoApprover`, the link goes by e-mail. An
activation link is handed over as before: the account has nothing to protect until its person chose a password.

The module declares these six operations, `IdentityOperations.All`, so that the startup check of Primitives
refuses a route labelled with one the module does not declare, and so that a host harvests its catalogue from the
declarations. `AddStellaegisIdentityAdministration()` registers that startup check: a module without compartments
registers it from its own registration, since no request context does.

## The routes of one's own account

`MapIdentityAccountEndpoints()` maps what a signed-in person calls on their own account from a client of the host,
under `identity/account`, for whoever the cookie signed in: under no operation and no role, on oneself only.

| Route | What it does |
| --- | --- |
| `GET identity/account/profile` | the profile, `AccountProfile` |
| `PUT identity/account/profile` | `{ "displayName", "locale", "timeZone" }`, every field replaced; the session signed in again; 400 with the code of the refusal |

A write is a `PUT` with a JSON body, which a browser does not send cross-site without a preflight the host's CORS
policy answers. The routes belong to the module, and the startup check of Primitives checks them: the host
registers it, `AddStellaegisStartupCheck()` or `AddStellaegisIdentityAdministration()`.

## The admission of actors

A resource server refuses the requests of a blocked account at the door, before any route runs.
`AddStellaegisIdentityAdmission()` keeps the blocked accounts in memory, read from `IBlockedUsersSource` when the
host starts and then every two minutes (`Stellaegis:Identity:Admission:ReconcileInterval`; zero for a single
reading), and registers them as the `IActorAdmission` of the accounts — the contract of
`Stellaegis.Primitives.AspNetCore` since 5.1.0, which every module that knows implements, the token issuer for the
revoked tokens among them. `UseStellaegisActorAdmission()` of Primitives, after `UseAuthentication()`, asks every
admission registered and answers 401 with the code of the first refusal, `Account.Blocked` for a blocked account;
a token issuer asks the same question through `IActorAdmissions`, at the authorization and the refresh.
`UseStellaegisIdentityAdmission()` of the 5.0.0 is kept, deprecated, and enables the same middleware. A source
that cannot be reached is logged as critical, and the host goes on with what it has; no source registered stops
the startup.

The source is local, `AddStellaegisLocalBlockedUsersSource()`, in the host that holds the accounts; or HTTP,
`AddStellaegisIdentityClient(configuration)`, in a resource server apart — `Stellaegis:Identity:Client:BaseUrl` at
the administration routes of the host that holds them, the token for the call coming from an
`IIdentityClientTokenProvider` the host implements.

A block applies without waiting for the next reading when the host connects its bus: on `UserBlocked`, call
`BlockedAccounts.Block(userUniqueId)`; on `UserUnblocked`, `Unblock`. In a single process, the example does it
from its own `IEventPublisher`; with several, from a subscription to `Stellaegis.Backplane`.

### At a token request

`AddStellaegisIdentityAdmission()` registers a second admission, which holds a token request against the account. A
token issuer marks the principal it asks about when a code is exchanged or a token refreshed,
`SessionClaims.TokenRequest` of Primitives, and the principal carries the stamp the issuer kept since the
authorization. The admission reads the account and refuses with `Session.Stale` when the stamp changed — the
password changed, reset or removed, the second factor enrolled, disabled or reset, the e-mail changed —, or when the
token keeps none, one issued before the issuer kept it among them; with `Account.Blocked` when the account is
blocked, deleted or unknown. The issuer answers `invalid_grant`, and the client goes back through the authorization,
without the login page when its session holds.

Without the mark — at the door, on every request — it reads nothing and admits. It reads the account from
`IAuthUserStore`, in the host that holds the accounts: a host that marks token requests without holding them, an
issuer apart, has every token request refused, and the refusal logged as critical. A subject that is not an account
id is not the accounts' to judge. Nothing is to subscribe for it: the account in the database decides, whatever the
bus delivered; the subscriptions to the events stay the way to cut an access token before it expires —
`UserSecurityStampRenewed`, § *Events*.

## Invitations

An invitation lives in the host's rights system — `Stellaegis.Registry` issues it, bound to an address, and applies
what it carries at its acceptance. Identity opens it through a port the host bridges in a few lines,
`IInvitationAcceptance`: `FindAsync(token)` tells the address invited, and whether the link came by e-mail from the
system, without spending the token; `AcceptAsync(token, subject, emailVerified)` has the rights system check
everything again and apply it. Identity creates an account on an invitation only by asking that port, and without it
`/invitation` is not there: an invitation is a gesture of the composition, visible.

`/invitation?token=…` names nothing the invitation carries — neither the compartment, nor who invited, nor the roles —
and sends no referrer. Signed in under the address invited, the person accepts; signed in under another, the page
names both addresses, and "Switch account" closes the session and comes back to the invitation; an account holds the
address, the person signs in to it and comes back; none does, the person chooses a name and a password, the account is
created at the address invited — its own creator, whatever `SelfRegistration` says —, the invitation is accepted, and
the person signs in. A link that came by e-mail proves the address, on the account created as on one that accepts; a
link handed over proves nothing, and an account whose address is unproven does not accept yet: the page tells its
person to verify the address from the account, then open the same link again, which still holds. If the invitation no
longer holds between the creation and the acceptance, the account stays, granted nothing. `InvitationService` carries
the same for a host's own pages.

## The pages

`Stellaegis.Identity.Server` is a Razor class library: `/login`, `/login/mfa`, `/login/mfa-setup`, `/register`,
`/verify-email`, `/forgot-password`, `/reset-password`, `/activate`, `/approve-email`, `/revert-email`, `/invitation`, `/language`, and under `/account` the overview — the
avatar and the profile —, the avatar itself, the password, the e-mail, the second factor and its recovery codes, the
sign-in history, the deletion. With a session open in the browser, `/login` shows it — the avatar, the name
and the address of its account — with "Continue", to the way back, and "Switch account", which signs it out
and shows the form, rather than following it: on a shared computer, or with an account kept for testing, the
account a session names is not always the one meant. Where the policy requires a second factor of everyone,
`/login/mfa-setup` completes the login of the browser that enrolled, and of no other: the password alone opens the page, so
that the first enrollment, like a change of password or a block, ends every other one pending, and an authenticator
enrolled is never replaced there. The host mounts the pages beside what it serves:

```csharp
builder.Services.AddStellaegisIdentityCookie();
builder.Services.AddStellaegisIdentityPages(builder.Configuration);        // Stellaegis:Identity:Pages
builder.Services.AddSingleton<IIdentityMailer, MyMailer>();
...
app.MapStaticAssets();                  // the stylesheet, the scripts and the logo, under /_content/Stellaegis.Identity.Server
app.UseAuthentication();
app.UseAuthorization();
app.MapStellaegisIdentityPages();       // the host's MapRazorPages, with the package's pages among them
```

`MapStaticAssets()` serves the static files of the package from the manifest the build writes, in every
environment. A host on `UseStaticFiles()` serves them too, but only in `Development` or once published.

The pages refuse to be framed — `Content-Security-Policy: frame-ancestors 'none'`, appended beside any policy the host
sets, and `X-Frame-Options: DENY` when the host sets none —, so that no page lays them under a decoy; the pages reached
by a link send no referrer, so that the token in their address goes nowhere. What a host adds of its own — a full
Content-Security-Policy, HSTS, `ForwardedHeaders` behind a proxy — is the host's.

**The pages limit what comes too fast, whatever the host set up.** Every POST of the pages — a GET is never counted —
is counted against the address of the client, `Pages:RateLimiting:RequestsPerClient`, sixty a minute unless set, and
against the e-mail the form names when it names one — the one the person signs in as, registers with, asks a code or
a link for —, `Pages:RateLimiting:RequestsPerEmail`, ten a minute unless set; the window, `Pages:RateLimiting:Window`,
slides. Over either limit the page comes back with the seconds to wait, status 429 and `Retry-After`, and nothing is
tried. Behind a proxy without `ForwardedHeaders` every client has the address of the proxy, and the e-mail is what still
tells the targets apart. A host that limits the pages by a policy of its own names it in `Pages:RateLimitingPolicy`,
which applies to every page, GETs included, and may turn the package's off, `Pages:RateLimiting:Enabled`. Apart from
the pages, a code or a link asked again too soon for one address is not sent — `EmailVerification:MinimumInterval`,
`PasswordReset:MinimumInterval`, a minute unless set —, and the page says what it always says: the one sent still works,
and a stranger neither floods a mailbox nor replaces what the person waits for.

### What the pages send

Eight messages, through `IIdentityMailer`, which the host implements on its own messaging with its own wording: a
verification code, a login code, a password reset link, an activation link, the notice that an e-mail has an
account already, the link by which the previous address approves a change of e-mail, the notice to the previous
address that the e-mail changed, with the link that undoes it, and the notice that the account is locked out after too
many failed attempts — sent once, when the lockout starts, since the login page tells the attempt nothing of it. Without an implementation, a host whose
self-registration is open or whose password reset is enabled refuses to start.

Changing the e-mail, enabling the second factor by e-mail and enrolling an authenticator ask the password first, as
disabling the second factor and deleting the account do: a session taken from its person opens none of them. And the
previous address has its say on a change of e-mail, one of two ways, chosen at the installation by
`EmailChange:RequireApprovalByPrevious`:

- **the change waits for its approval** — the posture unless set. The new address proves itself by a code, then a
  link goes to the previous one, good for `EmailChange:ApprovalLifetime`, seven days unless set; nothing applies until
  it is opened there, `/approve-email`, and a newer request replaces it. A session that is not the person's changes
  nothing. A mailbox that is lost goes through an administrator, `POST identity/users/{id}/email`, which sets the new
  address unproven: the person verifies it from their account page;
- **the change applies, and the previous address is told**, with a link good for `EmailChange:RevertLifetime`, seven
  days unless set, that **restores that address, removes the password, revokes the reset links and removes a second
  factor enrolled since the change**: whoever changed the address knew the password, and does not read the address
  being left. The sessions close at their next reading — an account without a password keeps none —, and a reset link
  goes to the restored address, by which the person chooses a new password. A second change does not kill the link of
  the first: the earliest link restores the earliest address. `/revert-email` carries it.
`AddStellaegisInMemoryIdentityMailer()` keeps the messages in memory, for development and tests.

### Making the pages the host's own

From the lightest gesture to the heaviest, each one leaving the others untouched:

| Gesture | How |
| --- | --- |
| The name, the logo, a support link, the culture | `IdentityPagesOptions`: `ApplicationName`, `LogoPath`, `SupportUrl`, `Culture`, `DefaultCulture`; also `RedirectRoot`, `DefaultReturnUrl`, `PasswordResetEnabled`, `RateLimiting`, `RateLimitingPolicy`, `AvatarCornerRadius`, `GravatarImport` |
| A text or several | `Texts`, per culture, in the configuration: `Stellaegis:Identity:Pages:Texts:fr:Login.Title = Bienvenue`. The keys are those of `IdentityPagesResources.resx` |
| The colors, the typography, the spacing | a stylesheet of the host that redefines the CSS variables of `identity.css`, named in `StylesheetPath` — or served at the same path, which wins over the package's |
| A layout, a page | a file of the host at the same path — `Pages/Shared/_Layout.cshtml`, `_AuthLayout.cshtml`, `_AccountLayout.cshtml`, `Pages/Login.cshtml` — replaces the package's: ASP.NET Core resolves a page in the host first, then in the libraries |

The texts come in English and in French, and the pages follow the light or dark scheme of the device. The logo
is the Stellaegis mark, on a tile that carries its own background, until `LogoPath` names the host's. The French
texts address nobody — the infinitive or an impersonal turn, never « vous » nor « tu » —: the address of a person
is the host's to choose, and a text of the package never contradicts it. They carry the French spaces that do not
break as characters, the pages encoding the text — U+202F before ? ! ;, U+00A0 before : and inside « » —, and a
French text given in `Texts` writes them the same way.

### The language of the pages

`Culture` imposes one, and the pages offer no choice. Otherwise they are read in the first language they have
texts for — English, French, and every culture the host gives `Texts` for — among: the language of the signed-in
person's account; the `ui_locales` of the authorization request the login page returns to; the choice made on the
pages; the culture the host's request localization decided, or the browser's `Accept-Language` when the host
decides none; `DefaultCulture`. The choice is a list at the bottom of the pages, with a button that applies it,
posted to `/language`: it goes to the culture cookie of ASP.NET Core, `.AspNetCore.Culture` — the host's request
localization reads the same, and shows its own pages in it —, and to the account of whoever is signed in.

### The avatar

The account page carries an editor: an image from a file, or a Gravatar when the host turns on `GravatarImport`,
moved and zoomed under a circular mask, exported by the browser as a PNG of 256 by 256 pixels, which the server
checks again. The Gravatar is asked by the person's browser, on their gesture, from an address they choose —
the account's unless they change it —: Automattic receives that address's hash and the person's IP once, and the
image is kept here. The server makes no call. A host that sets a Content-Security-Policy allows
`https://gravatar.com` in `img-src` before turning it on. `/account/avatar` serves the avatar to its person, private
and sandboxed; `AvatarCornerRadius` rounds it where it is shown, from 0 for a square to 50, the default, for a
circle.

### What waits between two pages

A login whose password held and awaits its second factor, a registration that awaits its code, a change of
e-mail that awaits its code: each waits in a cookie of its own, protected by the data protection of the host, out
of scripts, for ten to fifteen minutes. The registration keeps the hash of the password there until the code proves
the e-mail — hashed when typed, never in clear in the cookie —, and the time zone of the browser, written into the
account at its creation. A wrong code on `/login/mfa` is a
failed login: it counts toward the lockout of the account, and the lockout ends the pending login.

## Several instances of a host

A host may run as many instances as it needs, started and stopped by an orchestrator: none of them knows it is
alone, so nothing that must hold relies on it. What each state does when the instances are several:

| State | Where it lives | With several instances |
| --- | --- | --- |
| The accounts, the lockout, the tokens of the links, the e-mail verifications, the login codes by e-mail, the recovery codes, the last authenticator step accepted | the database | held: an instance checks what another issued, and the counts and intervals are the same for all |
| The session cookie and what waits between two pages | the data protection of the host | held **only if the host shares its key ring** among the instances — a volume, a database, a vault. Without it, a cookie written by one instance is unreadable by another: the person is signed out, a pending login or registration fails |
| The rate limiting of the pages | the memory of each instance, by design | each instance counts alone, and the limits hold per instance — N instances let through N times as much. It is a first layer, best effort: the lockout of an account and the intervals between two codes or links are in the database, and hold whatever the number of instances |
| The blocked accounts, on a resource server | the memory of each instance, read from the source | an account blocked on one side is refused everywhere within `Admission:ReconcileInterval`, two minutes unless set, and at once where the events of the host reach |
| An open session against its account | the cookie, read again against the database | a disabled or deleted account closes its sessions within `Session:ValidationInterval`, five minutes unless set |

A state kept in memory is acceptable only where its loss between instances degrades gracefully, never where it
fails a person or opens a gap: the login codes by e-mail were kept so until 7.0.1, and moved to the database in 8.0.0
for that reason.

## Tests

```powershell
$env:STELLAEGIS_TEST_POSTGRESQL = "Host=127.0.0.1;Username=postgres;Database=postgres"
$env:STELLAEGIS_TEST_SQLSERVER = "Server=.\DEV;Integrated Security=true;TrustServerCertificate=true"
dotnet test --solution Stellaegis.Identity.slnx
```

The store and host tests run the same scenarios on both engines. On PostgreSQL, they create the database
`stellaegis_identity_tests` if it does not exist, install the schema as an installer does, under that connection,
and run under an ordinary role they create, `stellaegis_identity_app`. On SQL Server, they create that database at
every run and drop it after, and run as a user without login, member of the application's role, by
`EXECUTE AS USER`: an instance with integrated security only runs them. Without a variable, its tests are skipped.
The publishing workflow runs them against a PostgreSQL and a SQL Server service, and fails on a skipped test.

## License

MIT — see [LICENSE](https://github.com/Stellaegis/Stellaegis.Identity/blob/main/LICENSE). The packages depend on
third-party components listed in
[THIRD-PARTY-NOTICES.md](https://github.com/Stellaegis/Stellaegis.Identity/blob/main/THIRD-PARTY-NOTICES.md).
