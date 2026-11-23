-- Adds the admin-editable intake policy to a database created from an older schema.sql.
-- New databases get this from schema.sql and don't need it.
--   docker compose exec -T db psql -U postgres -d forensicvault -v ON_ERROR_STOP=1 < db/migrations/001_policy_config.sql

begin;
set local search_path = forensicvault, public;

create table if not exists policy_config (
    version             integer primary key,
    max_upload_bytes    bigint not null,
    allowed_extensions  text[] not null,
    reason              text not null,
    changed_by          uuid not null references users (id) on delete restrict,
    changed_at          timestamptz not null default now(),
    constraint policy_config_version_positive check (version >= 1),
    constraint policy_config_size_range check (max_upload_bytes between 1 and 2147483648),
    constraint policy_config_extensions_nonempty check (cardinality(allowed_extensions) >= 1),
    constraint policy_config_reason_length check (char_length(reason) between 3 and 500)
);

drop trigger if exists policy_config_no_change on policy_config;
create trigger policy_config_no_change before update or delete on policy_config
    for each row execute function reject_mutation();
drop trigger if exists policy_config_no_truncate on policy_config;
create trigger policy_config_no_truncate before truncate on policy_config
    for each statement execute function reject_mutation();

alter table policy_config enable row level security;
grant select, insert on policy_config to forensicvault_app;
drop policy if exists app_all on policy_config;
create policy app_all on policy_config to forensicvault_app using (true) with check (true);

commit;
