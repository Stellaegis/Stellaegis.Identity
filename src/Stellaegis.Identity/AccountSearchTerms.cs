using System.Globalization;
using System.Text;
using Stellaegis.Primitives;

namespace Stellaegis.Identity;

/// <summary>
/// The words an account is found by, and the words of a search. A person is looked for by their last name, which a
/// display name rarely starts with, and an index serves the beginning of a value only: so each word is a value of its
/// own, which a store keeps beside the account and searches by its beginning.
/// </summary>
/// <remarks>
/// Both sides are folded the same way — lowercase, without accents —, so that <c>helene</c> finds Hélène. An adapter
/// writes the words of <see cref="Of"/> in the transaction that writes the account, and deletes them with it: they
/// identify the person as the account does.
/// </remarks>
public static class AccountSearchTerms
{
    /// <summary>
    /// The words of an account: its e-mail, the domain of its e-mail, the words before the <c>@</c>, and each part of
    /// its display name, whole and cut at its hyphens and apostrophes. Each once, in no order.
    /// </summary>
    public static IReadOnlyCollection<string> Of(string email, string displayName)
    {
        var terms = new HashSet<string>(StringComparer.Ordinal);
        var address = Fold(Guard.NotNull(email));
        terms.Add(address);
        var at = address.LastIndexOf('@');
        if (at >= 0)
            terms.Add(address[(at + 1)..]);
        AddWords(terms, at >= 0 ? address[..at] : address);

        foreach (var part in Parts(Guard.NotNull(displayName)))
        {
            terms.Add(part);
            AddWords(terms, part);
        }
        terms.Remove(string.Empty);
        return terms;
    }

    /// <summary>
    /// The words of a search, each the beginning of a word an account must have, the longest first: the most selective,
    /// by which a store walks its index. Empty when <paramref name="text"/> holds no letter nor digit.
    /// </summary>
    public static IReadOnlyList<string> Parse(string text)
        => Parts(Guard.NotNull(text)).Distinct(StringComparer.Ordinal).OrderByDescending(part => part.Length).ThenBy(part => part, StringComparer.Ordinal).ToList();

    // Cut at the spaces, without the punctuation around: "Dupont," is dupont, "@acme.test" is acme.test.
    private static IEnumerable<string> Parts(string text)
        => Fold(text).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(Trim).Where(part => part.Length > 0);

    private static string Trim(string part)
    {
        var start = 0;
        var end = part.Length;
        while (start < end && !IsWord(part[start]))
            start++;
        while (end > start && !IsWord(part[end - 1]))
            end--;
        return part[start..end];
    }

    private static void AddWords(HashSet<string> terms, string text)
    {
        var start = 0;
        for (var i = 0; i <= text.Length; i++)
        {
            if (i < text.Length && IsWord(text[i]))
                continue;
            if (i > start)
                terms.Add(text[start..i]);
            start = i + 1;
        }
    }

    // A mark belongs to its word in the scripts that write vowels so, and a surrogate is half of a character.
    private static bool IsWord(char c)
        => char.IsLetterOrDigit(c) || char.IsSurrogate(c)
           || char.GetUnicodeCategory(c) is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark;

    // Lowercase, without the combining accents U+0300 to U+036F, recomposed. The scripts 0004 of the adapters fold the
    // accounts already there the same way. Read rune by rune first: Normalize throws on half a surrogate pair.
    private static string Fold(string text)
    {
        var folded = new StringBuilder(text.Length);
        foreach (var rune in string.Concat(text.EnumerateRunes()).Normalize(NormalizationForm.FormD).EnumerateRunes())
        {
            if (rune.Value is >= 0x0300 and <= 0x036F)
                continue;
            folded.Append(rune.Value == 0x2019 ? "'" : Rune.ToLowerInvariant(rune).ToString());   // the typographic apostrophe
        }
        return folded.ToString().Normalize(NormalizationForm.FormC);
    }
}
