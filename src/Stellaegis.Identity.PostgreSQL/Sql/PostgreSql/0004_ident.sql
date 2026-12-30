-- ============================================================================
-- Stellaegis.Identity — the accounts schema, script 0004 (Identity 9.3.0)
-- ============================================================================
-- Applied after 0003 by the installation, replayed as it was the first time: a database installed
-- by an earlier version takes it by running the installation again. It only adds: a host still on
-- the earlier version runs on, and writes no word for the accounts it creates meanwhile — run the
-- installation and the new version together.

-- ── Accounts: the list by e-mail ─────────────────────────────────────────────
-- The list is read a page at a time after the last e-mail of the previous one, in the order of the
-- characters, which is the same in every database, rather than in the one of its collation.

create index ix_users_email_list on ident.users (email collate "C")
  where is_deleted = false;

-- ── Accounts: the words of the search ────────────────────────────────────────
-- The words an account is found by, each a row, so that the last name of a display name is found by
-- its beginning through an index: a "contains" reads every account. Lowercase and without accents;
-- the module writes them with the account and replaces them when its e-mail or its display name
-- changes (AccountSearchTerms.Of), and deletes them with it: they identify the person.
-- The order of the characters, collation "C": what an index needs to serve the beginning of a word.

create table ident.user_search_terms (
  term           varchar(320) collate "C" not null,
  user_unique_id uuid                     not null
);

comment on table  ident.user_search_terms      is 'The words an account is found by, from its e-mail and its display name. Deleted with the account.';
comment on column ident.user_search_terms.term is 'A word, lowercase and without accents.';

-- The accounts present, folded as the module folds the ones to come: decomposed, without the
-- combining accents U+0300 to U+036F, lowercase, recomposed — what plain ASCII, as many bytes as
-- characters, does not need. translate() turns the punctuation into spaces. Filled before its keys
-- are built, and without a regular expression per word: a base of many accounts takes it within the
-- time the installation gives a script.
with folded as materialized (
  select user_unique_id,
         case when octet_length(email) = char_length(email) then lower(email)
              else normalize(lower(regexp_replace(normalize(email, NFD), U&'[\0300-\036F]', '', 'g')), NFC) end as email,
         case when octet_length(display_name) = char_length(display_name) then lower(display_name)
              else replace(normalize(lower(regexp_replace(normalize(display_name, NFD), U&'[\0300-\036F]', '', 'g')), NFC), U&'\2019', '''') end as display_name
  from ident.users
  where is_deleted = false
)
insert into ident.user_search_terms (term, user_unique_id)
select distinct words.term collate "C", folded.user_unique_id
from folded
cross join lateral unnest(
  array[folded.email, split_part(folded.email, '@', 2)]
  || string_to_array(translate(split_part(folded.email, '@', 1), '.-_+''', '     '), ' ')
  || string_to_array(translate(folded.display_name, E'.,;()"\t', '       '), ' ')
  || string_to_array(translate(folded.display_name, E'.-_+'',;()"/&\t', '             '), ' ')
) as words (term)
where words.term <> '';

alter table ident.user_search_terms
  add constraint pk_user_search_terms primary key (term, user_unique_id),
  add constraint fk_user_search_terms_user
    foreign key (user_unique_id) references ident.users (user_unique_id) on delete cascade,
  add constraint ck_user_search_terms_term check (char_length(term) >= 1);

-- The words of one account: its other words, for a search of several, and their replacement.
create index ix_user_search_terms_user on ident.user_search_terms (user_unique_id, term);

-- What the planner knows of a table just filled, without waiting for the automatic analysis.
analyze ident.user_search_terms;
