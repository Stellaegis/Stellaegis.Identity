using System.Buffers.Binary;
using System.Buffers.Text;
using System.Text;
using Stellaegis.Primitives;

namespace Stellaegis.Identity;

/// <summary>
/// Finds accounts, a page at a time, however many there are: all of them by e-mail, or those whose words begin with
/// the words of a search. The next page starts after the last account of this one rather than at a count of rows, so
/// that the thousandth page costs what the first does.
/// </summary>
public sealed class AccountSearchService(IAuthUserStore users, IAccountSearchStore? search = null)
{
    /// <summary>The most accounts a page holds.</summary>
    public const int MaxTake = 500;

    /// <summary>The longest text a search takes.</summary>
    public const int MaxTextLength = 200;

    /// <summary>The most words a search takes.</summary>
    public const int MaxWords = 8;

    // The key of a cursor is an e-mail or a word of one, and no column holding either is longer.
    private const int MaxKeyLength = 320;
    private const int HeaderLength = sizeof(int) + 16;

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// A page of the accounts, deleted ones excluded. Without a <paramref name="text"/>, all of them, by e-mail. With
    /// one, those having, for each of its words, a word that begins with it — in the display name or in the e-mail,
    /// whatever the case and the accents (<see cref="AccountSearchTerms"/>) —, in the order of the word found.
    /// </summary>
    /// <param name="text">What to look for; blank for every account.</param>
    /// <param name="continuationToken">The token of the previous page, given with the same text; none for the first page.</param>
    /// <param name="take">How many accounts at most, 1 to <see cref="MaxTake"/>.</param>
    /// <param name="cancellationToken">Cancels the reading.</param>
    /// <returns>The page, or <see cref="IdentityErrors.InvalidPage"/>, <see cref="IdentityErrors.InvalidSearch"/>, <see cref="IdentityErrors.InvalidContinuationToken"/>.</returns>
    public async Task<Result<AccountSearchPage>> SearchAsync(string? text, string? continuationToken, int take, CancellationToken cancellationToken = default)
    {
        var store = search ?? throw new InvalidOperationException(
            $"No {nameof(IAccountSearchStore)} is registered: a store of the accounts of the host's own implements it beside {nameof(IAuthUserStore)}.");

        if (take is < 1 or > MaxTake)
            return Result.Failure<AccountSearchPage>(IdentityErrors.InvalidPage);
        if (text is not null && (text.Length > MaxTextLength || text.Any(char.IsControl)))
            return Result.Failure<AccountSearchPage>(IdentityErrors.InvalidSearch);
        Position? after = null;
        if (!string.IsNullOrEmpty(continuationToken) && (after = Decode(continuationToken)) is null)
            return Result.Failure<AccountSearchPage>(IdentityErrors.InvalidContinuationToken);

        // Counted for the first page, and carried by the token: a count reads every account.
        var total = after?.Total ?? await users.CountAsync(cancellationToken: cancellationToken);

        // One more than the page tells whether another follows.
        if (string.IsNullOrWhiteSpace(text))
        {
            var listed = await store.ListByEmailAsync(after?.Key, take + 1, cancellationToken);
            return Result.Success(PageOf(listed, take, total, last => new Position(total, last.Email, last.UserUniqueId), account => account));
        }

        var words = AccountSearchTerms.Parse(text);
        if (words.Count > MaxWords)
            return Result.Failure<AccountSearchPage>(IdentityErrors.InvalidSearch);
        if (words.Count == 0)
            return Result.Success(new AccountSearchPage([], total, null));
        var found = await store.SearchAsync(words, after is null ? null : new AccountMatchCursor(after.Key, after.UserUniqueId), take + 1, cancellationToken);
        return Result.Success(PageOf(found, take, total, last => new Position(total, last.Term, last.Account.UserUniqueId), match => match.Account));
    }

    private static AccountSearchPage PageOf<T>(IReadOnlyList<T> read, int take, int total, Func<T, Position> positionOf, Func<T, AuthUser> accountOf)
        => new(read.Take(take).Select(accountOf).ToList(), total, read.Count > take ? Encode(positionOf(read[take - 1])) : null);

    /// <summary>Where a page ended, and how many accounts there were when the first was read.</summary>
    private sealed record Position(int Total, string Key, Guid UserUniqueId);

    // The token only positions a list the caller may read whole: altered, it moves the page and reaches nothing more.
    private static string Encode(Position position)
    {
        var bytes = new byte[HeaderLength + Utf8.GetByteCount(position.Key)];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, position.Total);
        position.UserUniqueId.TryWriteBytes(bytes.AsSpan(sizeof(int)));
        Utf8.GetBytes(position.Key, bytes.AsSpan(HeaderLength));
        return Base64Url.EncodeToString(bytes);
    }

    private static Position? Decode(string token)
    {
        try
        {
            var bytes = Base64Url.DecodeFromChars(token);
            if (bytes.Length <= HeaderLength)
                return null;
            var total = BinaryPrimitives.ReadInt32LittleEndian(bytes);
            var key = Utf8.GetString(bytes.AsSpan(HeaderLength));
            return total < 0 || key.Length > MaxKeyLength || key.Any(char.IsControl)
                ? null
                : new Position(total, key, new Guid(bytes.AsSpan(sizeof(int), 16)));
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            return null;
        }
    }
}

/// <summary>A page of the accounts found.</summary>
/// <param name="Accounts">The accounts of the page.</param>
/// <param name="TotalCount">How many accounts there are in all, whatever the search, when the first page was read.</param>
/// <param name="ContinuationToken">The opaque token that asks for the next page, or <see langword="null"/> when this one is the last.</param>
public sealed record AccountSearchPage(IReadOnlyList<AuthUser> Accounts, int TotalCount, string? ContinuationToken);

/// <summary>An account found by a search.</summary>
/// <param name="Term">The first of its words, in the order of the store, that begins with the first word of the search.</param>
/// <param name="Account">The account.</param>
public sealed record AccountMatch(string Term, AuthUser Account);

/// <summary>A position in the accounts found, ordered by <see cref="Term"/> then by <see cref="UserUniqueId"/>: a store lists those after it.</summary>
/// <param name="Term">The word of the last account already returned.</param>
/// <param name="UserUniqueId">Its id, which orders the accounts found by the same word.</param>
public sealed record AccountMatchCursor(string Term, Guid UserUniqueId);
