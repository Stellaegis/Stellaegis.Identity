-- ============================================================================
-- Stellaegis.Identity — the accounts schema on SQL Server, script 0004 (Identity 9.3.0)
-- ============================================================================
-- Applied after 0003 by the installation, replayed as it was the first time: a database installed
-- by an earlier version takes it by running the installation again. The same change as the
-- PostgreSQL script 0004 of Stellaegis.Identity.PostgreSQL. It only adds: a host still on the
-- earlier version runs on, and writes no word for the accounts it creates meanwhile — run the
-- installation and the new version together.
-- The list by e-mail needs no index of its own: ix_users_email_active serves it, in the order of
-- the collation of the database.

-- ── Accounts: the words of the search ────────────────────────────────────────
-- The words an account is found by, each a row, so that the last name of a display name is found by
-- its beginning through an index: a "contains" reads every account. The module writes them with the
-- account and replaces them when its e-mail or its display name changes (AccountSearchTerms.Of),
-- and deletes them with it: they identify the person.
-- The collation ignores the case and the accents, whatever the database's: the words of the
-- accounts already there are taken as they are written, the module folds the ones to come, and both
-- are found the same way. Two words it holds for one are one: they are made distinct under it.

create table ident.user_search_terms (
  term           nvarchar(320) collate Latin1_General_100_CI_AI not null,
  user_unique_id uniqueidentifier                               not null
);
go

-- The accounts present. translate() turns the punctuation of a name or of an address into spaces.
-- Filled before its keys are built: a base of many accounts takes it within the time the
-- installation gives a script.
insert into ident.user_search_terms with (tablock) (term, user_unique_id)
select distinct words.term collate Latin1_General_100_CI_AI, u.user_unique_id
from ident.users as u
cross apply (values (charindex(N'@', u.email + N'@'), replace(u.display_name, nchar(8217), N''''))) as a (at_sign, display_name)
cross apply (
  select u.email as term
  union all select substring(u.email, a.at_sign + 1, 320)
  union all select value from string_split(translate(left(u.email, a.at_sign - 1), N'.-_+''', N'     '), N' ')
  union all select value from string_split(lower(translate(a.display_name, N'.,;()"', N'      ')), N' ')
  union all select value from string_split(lower(translate(a.display_name, N'.-_+'',;()"/&', N'            ')), N' ')
) as words
where u.is_deleted = 0 and words.term <> N'';
go

alter table ident.user_search_terms
  add constraint pk_user_search_terms primary key clustered (term, user_unique_id),
      constraint fk_user_search_terms_user
        foreign key (user_unique_id) references ident.users (user_unique_id) on delete cascade,
      constraint ck_user_search_terms_term check (len(term) >= 1);

-- The words of one account: its other words, for a search of several, and their replacement.
create index ix_user_search_terms_user on ident.user_search_terms (user_unique_id, term);
go
