-- ForensicVault schema (PostgreSQL 15+ / Supabase).
-- Safe to run on an empty database. Everything lives in its own schema so it is
-- not exposed through Supabase's auto-generated REST API (which serves "public").

begin;

create schema if not exists forensicvault;
set local search_path = forensicvault, public;

-- ---------------------------------------------------------------------------
-- Users and roles (FR-1)
-- ---------------------------------------------------------------------------

create type user_role as enum ('admin', 'analyst', 'viewer');
create type case_role as enum ('analyst', 'viewer');

create table users (
    id              uuid primary key default gen_random_uuid(),
    username        text not null,
    password_hash   text not null,
    role            user_role not null,
    is_active       boolean not null default true,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    last_login_at   timestamptz,
    constraint users_username_format check (username ~ '^[a-z0-9._-]{3,64}$')
);
create unique index users_username_key on users (username);

-- Only the SHA-256 of a session token is stored, so a database leak does not
-- hand out live sessions.
create table sessions (
    id          uuid primary key default gen_random_uuid(),
    user_id     uuid not null references users (id) on delete restrict,
    token_hash  char(64) not null unique,
    created_at  timestamptz not null default now(),
    expires_at  timestamptz not null,
    revoked_at  timestamptz,
    constraint sessions_token_hash_hex check (token_hash ~ '^[0-9a-f]{64}$'),
    constraint sessions_expiry_after_create check (expires_at > created_at)
);
create index sessions_user_idx on sessions (user_id);

create table cases (
    id           uuid primary key default gen_random_uuid(),
    case_number  text not null unique,
    title        text not null,
    status       text not null default 'open',
    created_by   uuid not null references users (id) on delete restrict,
    created_at   timestamptz not null default now(),
    closed_at    timestamptz,
    constraint cases_status_valid check (status in ('open', 'closed')),
    constraint cases_title_length check (char_length(title) between 1 and 200),
    constraint cases_number_format check (case_number ~ '^[A-Za-z0-9-]{1,40}$')
);

-- A user's role on one case. Admins are not listed here: they manage the system
-- but only get the permissions the policy engine grants the admin role.
create table case_members (
    case_id   uuid not null references cases (id) on delete restrict,
    user_id   uuid not null references users (id) on delete restrict,
    role      case_role not null,
    added_by  uuid not null references users (id) on delete restrict,
    added_at  timestamptz not null default now(),
    primary key (case_id, user_id)
);
create index case_members_user_idx on case_members (user_id);

-- ---------------------------------------------------------------------------
-- Evidence, chunked upload and SHA-256 manifests (FR-2, FR-3)
-- ---------------------------------------------------------------------------

create type evidence_status as enum ('uploading', 'sealed', 'rejected');

create table evidence (
    id                    uuid primary key default gen_random_uuid(),
    case_id               uuid not null references cases (id) on delete restrict,
    -- Display only. Files on disk are named by storage_key, never by this value.
    original_filename     text not null,
    media_type            text not null,
    declared_size_bytes   bigint not null,
    chunk_size_bytes      integer not null,
    total_chunks          integer not null,
    status                evidence_status not null default 'uploading',
    sha256                char(64),
    storage_key           text not null unique,
    rejection_rule        text,
    rejection_reason      text,
    current_custodian_id  uuid not null references users (id) on delete restrict,
    uploaded_by           uuid not null references users (id) on delete restrict,
    created_at            timestamptz not null default now(),
    sealed_at             timestamptz,
    constraint evidence_filename_safe check (
        char_length(original_filename) between 1 and 255
        and original_filename !~ '[/\\[:cntrl:]]'
    ),
    constraint evidence_size_positive check (declared_size_bytes > 0),
    constraint evidence_chunk_size_positive check (chunk_size_bytes > 0),
    constraint evidence_total_chunks_positive check (total_chunks > 0),
    constraint evidence_sha256_hex check (sha256 is null or sha256 ~ '^[0-9a-f]{64}$'),
    -- A sealed item always has its hash and seal time; anything else never does.
    constraint evidence_sealed_has_hash check (
        (status = 'sealed' and sha256 is not null and sealed_at is not null)
        or (status <> 'sealed' and sha256 is null and sealed_at is null)
    ),
    constraint evidence_rejected_has_reason check (
        status <> 'rejected' or (rejection_rule is not null and rejection_reason is not null)
    )
);
create index evidence_case_idx on evidence (case_id);
create index evidence_custodian_idx on evidence (current_custodian_id);

-- The primary key makes a re-sent chunk a conflict rather than a second copy.
create table evidence_chunks (
    evidence_id  uuid not null references evidence (id) on delete restrict,
    chunk_index  integer not null,
    size_bytes   integer not null,
    sha256       char(64) not null,
    received_at  timestamptz not null default now(),
    primary key (evidence_id, chunk_index),
    constraint evidence_chunks_index_valid check (chunk_index >= 0),
    constraint evidence_chunks_size_positive check (size_bytes > 0),
    constraint evidence_chunks_sha256_hex check (sha256 ~ '^[0-9a-f]{64}$')
);

create table evidence_manifests (
    id               uuid primary key default gen_random_uuid(),
    evidence_id      uuid not null unique references evidence (id) on delete restrict,
    algorithm        text not null default 'sha256',
    file_sha256      char(64) not null,
    manifest         jsonb not null,
    manifest_sha256  char(64) not null,
    engine_version   text not null,
    created_by       uuid not null references users (id) on delete restrict,
    created_at       timestamptz not null default now(),
    constraint evidence_manifests_algorithm check (algorithm = 'sha256'),
    constraint evidence_manifests_file_hex check (file_sha256 ~ '^[0-9a-f]{64}$'),
    constraint evidence_manifests_self_hex check (manifest_sha256 ~ '^[0-9a-f]{64}$')
);

-- ---------------------------------------------------------------------------
-- Custody events (FR-4)
-- ---------------------------------------------------------------------------

create type custody_event_type as enum ('intake', 'transfer', 'checkout', 'return', 'release');

create table custody_events (
    id               uuid primary key default gen_random_uuid(),
    evidence_id      uuid not null references evidence (id) on delete restrict,
    -- unique (evidence_id, sequence_no): when two transfers race, one of them
    -- fails instead of both landing on the same link of the chain.
    sequence_no      integer not null,
    event_type       custody_event_type not null,
    from_user_id     uuid references users (id) on delete restrict,
    to_user_id       uuid not null references users (id) on delete restrict,
    reason           text not null,
    evidence_sha256  char(64) not null,
    previous_hash    char(64),
    event_hash       char(64) not null,
    recorded_by      uuid not null references users (id) on delete restrict,
    occurred_at      timestamptz not null default now(),
    unique (evidence_id, sequence_no),
    constraint custody_sequence_positive check (sequence_no >= 1),
    constraint custody_reason_length check (char_length(reason) between 1 and 1000),
    constraint custody_evidence_hex check (evidence_sha256 ~ '^[0-9a-f]{64}$'),
    constraint custody_previous_hex check (previous_hash is null or previous_hash ~ '^[0-9a-f]{64}$'),
    constraint custody_event_hex check (event_hash ~ '^[0-9a-f]{64}$'),
    -- Only the first link may have no previous hash or sender.
    constraint custody_first_link check (
        (sequence_no = 1 and previous_hash is null and from_user_id is null and event_type = 'intake')
        or (sequence_no > 1 and previous_hash is not null and from_user_id is not null and event_type <> 'intake')
    ),
    constraint custody_transfer_changes_holder check (
        event_type <> 'transfer' or from_user_id <> to_user_id
    )
);

-- ---------------------------------------------------------------------------
-- Sealed notes (FR-5)
-- ---------------------------------------------------------------------------

create table sealed_notes (
    id               uuid primary key default gen_random_uuid(),
    evidence_id      uuid not null references evidence (id) on delete restrict,
    sequence_no      integer not null,
    author_id        uuid not null references users (id) on delete restrict,
    content          text not null,
    note_sha256      char(64) not null,
    previous_hash    char(64),
    seal_hash        char(64) not null,
    created_at       timestamptz not null default now(),
    unique (evidence_id, sequence_no),
    constraint sealed_notes_sequence_positive check (sequence_no >= 1),
    constraint sealed_notes_content_length check (char_length(content) between 1 and 10000),
    constraint sealed_notes_hash_hex check (note_sha256 ~ '^[0-9a-f]{64}$'),
    constraint sealed_notes_previous_hex check (previous_hash is null or previous_hash ~ '^[0-9a-f]{64}$'),
    constraint sealed_notes_seal_hex check (seal_hash ~ '^[0-9a-f]{64}$'),
    constraint sealed_notes_first_link check (
        (sequence_no = 1 and previous_hash is null)
        or (sequence_no > 1 and previous_hash is not null)
    )
);
create index sealed_notes_evidence_idx on sealed_notes (evidence_id);

-- ---------------------------------------------------------------------------
-- Admin-editable intake policy
-- ---------------------------------------------------------------------------

-- Each change is a new numbered version, never an update, so every upload can be
-- traced to the exact rule set that accepted or rejected it. With no rows the
-- engine's built-in defaults apply (version 0).
create table policy_config (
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

-- ---------------------------------------------------------------------------
-- Verification history (FR-3, FR-7)
-- ---------------------------------------------------------------------------

-- Every verify run is kept, so results can be compared over time. The audit log
-- also records each run in its hash chain; this table is the per-item history.
create table verification_results (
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
create index verification_results_evidence_idx on verification_results (evidence_id, verified_at desc);

-- ---------------------------------------------------------------------------
-- Append-only audit log (FR-6)
-- ---------------------------------------------------------------------------

create type audit_outcome as enum ('success', 'denied', 'failure');

create table audit_log (
    sequence_no     bigint generated always as identity primary key,
    occurred_at     timestamptz not null,
    -- Null for events with no signed-in user, such as a failed login.
    actor_user_id   uuid references users (id) on delete restrict,
    actor_role      text,
    action          text not null,
    outcome         audit_outcome not null,
    target_type     text,
    target_id       text,
    request_id      text,
    source_ip       inet,
    -- Which policy rule decided this, so the decision can be reproduced later.
    rule            text,
    policy_version  text,
    details         jsonb not null default '{}'::jsonb,
    previous_hash   char(64),
    entry_hash      char(64) not null unique,
    constraint audit_action_format check (action ~ '^[a-z_]+(\.[a-z_]+)+$'),
    constraint audit_details_object check (jsonb_typeof(details) = 'object'),
    constraint audit_previous_hex check (previous_hash is null or previous_hash ~ '^[0-9a-f]{64}$'),
    constraint audit_entry_hex check (entry_hash ~ '^[0-9a-f]{64}$')
);
create index audit_occurred_idx on audit_log (occurred_at desc);
create index audit_actor_idx on audit_log (actor_user_id);
create index audit_action_idx on audit_log (action);

-- ---------------------------------------------------------------------------
-- Immutability
-- ---------------------------------------------------------------------------

create function reject_mutation() returns trigger
language plpgsql as $$
begin
    raise exception '% is append-only: % is not allowed', tg_table_name, tg_op
        using errcode = 'restrict_violation';
end;
$$;

create trigger audit_log_no_change before update or delete on audit_log
    for each row execute function reject_mutation();
create trigger audit_log_no_truncate before truncate on audit_log
    for each statement execute function reject_mutation();

create trigger custody_events_no_change before update or delete on custody_events
    for each row execute function reject_mutation();
create trigger custody_events_no_truncate before truncate on custody_events
    for each statement execute function reject_mutation();

create trigger evidence_manifests_no_change before update or delete on evidence_manifests
    for each row execute function reject_mutation();
create trigger evidence_manifests_no_truncate before truncate on evidence_manifests
    for each statement execute function reject_mutation();

create trigger evidence_chunks_no_change before update or delete on evidence_chunks
    for each row execute function reject_mutation();
create trigger evidence_chunks_no_truncate before truncate on evidence_chunks
    for each statement execute function reject_mutation();

create trigger policy_config_no_change before update or delete on policy_config
    for each row execute function reject_mutation();
create trigger policy_config_no_truncate before truncate on policy_config
    for each statement execute function reject_mutation();

create trigger verification_results_no_change before update or delete on verification_results
    for each row execute function reject_mutation();
create trigger verification_results_no_truncate before truncate on verification_results
    for each statement execute function reject_mutation();

create trigger sealed_notes_no_change before update or delete on sealed_notes
    for each row execute function reject_mutation();
create trigger sealed_notes_no_truncate before truncate on sealed_notes
    for each statement execute function reject_mutation();

-- Once sealed, the only thing that may change on an evidence row is who holds it.
create function protect_sealed_evidence() returns trigger
language plpgsql as $$
begin
    if tg_op = 'DELETE' then
        raise exception 'evidence rows cannot be deleted'
            using errcode = 'restrict_violation';
    end if;

    if old.status = 'sealed' and (to_jsonb(new) - 'current_custodian_id')
                              <> (to_jsonb(old) - 'current_custodian_id') then
        raise exception 'sealed evidence is immutable apart from its custodian'
            using errcode = 'restrict_violation';
    end if;

    return new;
end;
$$;

create trigger evidence_protect before update or delete on evidence
    for each row execute function protect_sealed_evidence();
create trigger evidence_no_truncate before truncate on evidence
    for each statement execute function reject_mutation();

create function touch_updated_at() returns trigger
language plpgsql as $$
begin
    new.updated_at = now();
    return new;
end;
$$;

create trigger users_touch before update on users
    for each row execute function touch_updated_at();

-- ---------------------------------------------------------------------------
-- Least privilege
-- ---------------------------------------------------------------------------

-- Row level security is on everywhere, and only forensicvault_app gets a policy
-- (below). Any other role reads nothing, even if the schema gets exposed later.
alter table users             enable row level security;
alter table sessions           enable row level security;
alter table cases              enable row level security;
alter table case_members       enable row level security;
alter table evidence           enable row level security;
alter table evidence_chunks    enable row level security;
alter table evidence_manifests enable row level security;
alter table custody_events     enable row level security;
alter table sealed_notes       enable row level security;
alter table audit_log          enable row level security;
alter table policy_config      enable row level security;
alter table verification_results enable row level security;

revoke all on schema forensicvault from public;

-- Supabase's API roles do not exist on plain Postgres, so only revoke if present.
do $$
declare
    api_role text;
begin
    foreach api_role in array array['anon', 'authenticated'] loop
        if exists (select 1 from pg_roles where rolname = api_role) then
            execute format('revoke all on schema forensicvault from %I', api_role);
            execute format('revoke all on all tables in schema forensicvault from %I', api_role);
        end if;
    end loop;
end;
$$;

-- The role the API connects as. It starts with no login; see the README for
-- giving it a password. It can only INSERT and SELECT the append-only tables.
do $$
begin
    if not exists (select 1 from pg_roles where rolname = 'forensicvault_app') then
        create role forensicvault_app nologin;
    end if;
end;
$$;

grant usage on schema forensicvault to forensicvault_app;
grant select, insert, update on users, sessions, cases, case_members, evidence
    to forensicvault_app;
grant delete on case_members to forensicvault_app;
grant select, insert on evidence_chunks, evidence_manifests, custody_events, sealed_notes, audit_log,
    policy_config, verification_results to forensicvault_app;

-- RLS applies to this role, so it needs an explicit policy per table. The API
-- does row-level authorization itself; this only lets its role through.
create policy app_all on users              to forensicvault_app using (true) with check (true);
create policy app_all on sessions           to forensicvault_app using (true) with check (true);
create policy app_all on cases              to forensicvault_app using (true) with check (true);
create policy app_all on case_members       to forensicvault_app using (true) with check (true);
create policy app_all on evidence           to forensicvault_app using (true) with check (true);
create policy app_all on evidence_chunks    to forensicvault_app using (true) with check (true);
create policy app_all on evidence_manifests to forensicvault_app using (true) with check (true);
create policy app_all on custody_events     to forensicvault_app using (true) with check (true);
create policy app_all on sealed_notes       to forensicvault_app using (true) with check (true);
create policy app_all on audit_log          to forensicvault_app using (true) with check (true);
create policy app_all on policy_config      to forensicvault_app using (true) with check (true);
create policy app_all on verification_results to forensicvault_app using (true) with check (true);

commit;
