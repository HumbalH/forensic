-- Adds the verification history to a database created from an older schema.sql.
-- New databases get this from schema.sql and don't need it. Apply 001 first.
--   docker compose exec -T db psql -U postgres -d forensicvault -v ON_ERROR_STOP=1 < db/migrations/002_verification_results.sql

begin;
set local search_path = forensicvault, public;

create table if not exists verification_results (
    id                  uuid primary key default gen_random_uuid(),
    evidence_id         uuid not null references evidence (id) on delete restrict,
    verified_by         uuid not null references users (id) on delete restrict,
    verified_at         timestamptz not null default now(),
    ok                  boolean not null,
    -- The decisive rule and its fixed assessment (security_engine/assessment.py).
    rule                text not null,
    reason              text not null,
    severity            text not null,
    confidence          text not null,
    recommended_action  text not null,
    recorded_sha256     char(64) not null,
    -- Empty when part of the file was missing and no whole-file hash could be made.
    calculated_sha256   text not null,
    checks              jsonb not null,
    chunks_checked      integer not null,
    duration_ms         double precision not null,
    engine_version      text not null,
    constraint verification_severity_known check (severity in ('none', 'low', 'medium', 'high', 'critical')),
    constraint verification_confidence_known check (confidence in ('certain', 'high', 'low')),
    constraint verification_recorded_hex check (recorded_sha256 ~ '^[0-9a-f]{64}$'),
    constraint verification_calculated_hex check (calculated_sha256 = '' or calculated_sha256 ~ '^[0-9a-f]{64}$'),
    constraint verification_checks_array check (jsonb_typeof(checks) = 'array'),
    constraint verification_chunks_nonnegative check (chunks_checked >= 0),
    constraint verification_duration_nonnegative check (duration_ms >= 0)
);
create index if not exists verification_results_evidence_idx on verification_results (evidence_id, verified_at desc);

drop trigger if exists verification_results_no_change on verification_results;
create trigger verification_results_no_change before update or delete on verification_results
    for each row execute function reject_mutation();
drop trigger if exists verification_results_no_truncate on verification_results;
create trigger verification_results_no_truncate before truncate on verification_results
    for each statement execute function reject_mutation();

alter table verification_results enable row level security;
grant select, insert on verification_results to forensicvault_app;
drop policy if exists app_all on verification_results;
create policy app_all on verification_results to forensicvault_app using (true) with check (true);

commit;
