using Stellaegis.Primitives;

namespace Stellaegis.Identity.Tests;

/// <summary>The words an account is found by, and the pages of a search, on the in-memory store.</summary>
public sealed class AccountSearchTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void An_account_is_found_by_its_email_its_domain_and_each_part_of_its_name()
        => Assert.Equal(
            ["acme.test", "brien", "dupont", "dupont-o'brien", "helene", "helene.dupont@acme.test", "o"],
            AccountSearchTerms.Of("helene.dupont@acme.test", "Hélène  DUPONT-O’Brien").Order(StringComparer.Ordinal));

    [Theory]
    [InlineData("", "nobody")]
    [InlineData("deleted:0", "\ud800 half a pair")]
    [InlineData("jane@acme.test", "— ! —")]
    public void No_name_nor_address_breaks_the_words(string email, string displayName)
        => Assert.DoesNotContain(string.Empty, AccountSearchTerms.Of(email, displayName));

    [Theory]
    [InlineData("  Dupont,  HÉL ", new[] { "dupont", "hel" })]
    [InlineData("@acme.test", new[] { "acme.test" })]
    [InlineData("marie marie", new[] { "marie" })]
    [InlineData(" --- ", new string[0])]
    public void A_search_is_folded_as_the_words_are_the_longest_first(string text, string[] words)
        => Assert.Equal(words, AccountSearchTerms.Parse(text));

    [Fact]
    public async Task The_pages_follow_one_another_without_a_gap_nor_a_repeat_and_keep_the_count_of_the_first()
    {
        using var host = await SeedAsync(23);
        var accounts = host.Get<AccountSearchService>();

        foreach (var text in new[] { null, "  ", "person" })
        {
            var seen = new List<Guid>();
            string? token = null;
            do
            {
                var page = (await accounts.SearchAsync(text, token, 5, Ct)).Value!;
                Assert.Equal(23, page.TotalCount);
                Assert.True(page.Accounts.Count == 5 || page.ContinuationToken is null);
                seen.AddRange(page.Accounts.Select(account => account.UserUniqueId));
                token = page.ContinuationToken;
            }
            while (token is not null);
            Assert.Equal(23, seen.Count);
            Assert.Equal(23, seen.Distinct().Count());
        }

        // A page that ends on the last account says so.
        Assert.Null((await accounts.SearchAsync(null, null, 23, Ct)).Value!.ContinuationToken);
    }

    [Fact]
    public async Task A_page_a_search_or_a_token_out_of_bounds_is_refused_with_its_code()
    {
        using var host = await SeedAsync(1);
        var accounts = host.Get<AccountSearchService>();

        Assert.Equal(IdentityErrors.InvalidPageCode, (await accounts.SearchAsync(null, null, 0, Ct)).Error!.Code);
        Assert.Equal(IdentityErrors.InvalidPageCode, (await accounts.SearchAsync(null, null, 501, Ct)).Error!.Code);
        Assert.Equal(IdentityErrors.InvalidSearchCode, (await accounts.SearchAsync(new string('a', 201), null, 10, Ct)).Error!.Code);
        Assert.Equal(IdentityErrors.InvalidSearchCode, (await accounts.SearchAsync("a b c d e f g h i", null, 10, Ct)).Error!.Code);
        Assert.Equal(IdentityErrors.InvalidSearchCode, (await accounts.SearchAsync("jane\0", null, 10, Ct)).Error!.Code);
        foreach (var token in new[] { "not a token!", "AAAA", Convert.ToBase64String(new byte[20]), new string('_', 60) })
            Assert.Equal(IdentityErrors.InvalidContinuationTokenCode, (await accounts.SearchAsync(null, token, 10, Ct)).Error!.Code);

        // Nothing to look for in it: nobody, rather than everybody.
        Assert.Empty((await accounts.SearchAsync("---", null, 10, Ct)).Value!.Accounts);
    }

    private static async Task<TestHost> SeedAsync(int count)
    {
        var host = new TestHost();
        for (var i = 0; i < count; i++)
        {
            var created = await host.Get<AccountAdministrationService>().CreateAsync($"person{i}@acme.test", $"Person {i}", TokenDelivery.Hand, Actor.Parse("admin"), Ct);
            Assert.True(created.IsSuccess);
        }
        return host;
    }
}
