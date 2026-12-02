-- Checks that the append-only and validation rules really hold, running as the
-- role the API uses. Rolls everything back, so it is safe to re-run:
--   docker compose exec -T db psql -U postgres -d forensicvault -v ON_ERROR_STOP=1 < db/check_schema.sql

begin;

create function pg_temp.must_fail(statement text, expected_state text) returns void
language plpgsql as $$
begin
    begin
        execute statement;
    exception when others then
        if sqlstate <> expected_state then
            raise exception 'wrong error for [%]: got %, wanted %', statement, sqlstate, expected_state;
        end if;
        raise notice 'ok  rejected [%] with %', statement, sqlstate;
        return;
    end;
    raise exception 'NOT rejected: %', statement;
end;
$$;

grant execute on function pg_temp.must_fail(text, text) to forensicvault_app;
set local search_path = forensicvault;
set local role forensicvault_app;

insert into users (id, username, password_hash, role) values
    ('00000000-0000-0000-0000-000000000001', 'alice', 'x', 'analyst'),
    ('00000000-0000-0000-0000-000000000002', 'bob', 'x', 'analyst');
insert into cases (id, case_number, title, created_by) values
    ('00000000-0000-0000-0000-00000000000a', 'CASE-1', 'Test', '00000000-0000-0000-0000-000000000001');
insert into evidence (id, case_id, original_filename, media_type, declared_size_bytes,
                      chunk_size_bytes, total_chunks, storage_key, current_custodian_id, uploaded_by)
values ('00000000-0000-0000-0000-0000000000e1', '00000000-0000-0000-0000-00000000000a', 'disk.png',
        'image/png', 10, 10, 1, 'k1',
        '00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000001');
insert into audit_log (occurred_at, action, outcome, entry_hash)
values (now(), 'auth.login', 'success', repeat('a', 64));
insert into custody_events (evidence_id, sequence_no, event_type, to_user_id, reason,
                            evidence_sha256, event_hash, recorded_by)
values ('00000000-0000-0000-0000-0000000000e1', 1, 'intake', '00000000-0000-0000-0000-000000000001',
        'intake', repeat('b', 64), repeat('c', 64), '00000000-0000-0000-0000-000000000001');

-- 42501 = no privilege for the app role, so triggers are the second line of defence.
select pg_temp.must_fail($q$update audit_log set action = 'x.y'$q$, '42501');
select pg_temp.must_fail($q$delete from audit_log$q$, '42501');
select pg_temp.must_fail($q$truncate audit_log$q$, '42501');
select pg_temp.must_fail($q$update custody_events set reason = 'x'$q$, '42501');
select pg_temp.must_fail($q$delete from custody_events$q$, '42501');

-- A second event on the same link is what two racing transfers would produce.
select pg_temp.must_fail($q$
    insert into custody_events (evidence_id, sequence_no, event_type, to_user_id, reason,
                                evidence_sha256, event_hash, recorded_by)
    values ('00000000-0000-0000-0000-0000000000e1', 1, 'intake', '00000000-0000-0000-0000-000000000001',
            'dup', repeat('b', 64), repeat('d', 64), '00000000-0000-0000-0000-000000000001')
$q$, '23505');
-- A transfer that does not change the holder.
select pg_temp.must_fail($q$
    insert into custody_events (evidence_id, sequence_no, event_type, from_user_id, to_user_id, reason,
                                evidence_sha256, previous_hash, event_hash, recorded_by)
    values ('00000000-0000-0000-0000-0000000000e1', 2, 'transfer',
            '00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000001',
            'self', repeat('b', 64), repeat('c', 64), repeat('e', 64), '00000000-0000-0000-0000-000000000001')
$q$, '23514');

-- Input rules.
select pg_temp.must_fail($q$
    insert into evidence (case_id, original_filename, media_type, declared_size_bytes, chunk_size_bytes,
                          total_chunks, storage_key, current_custodian_id, uploaded_by)
    values ('00000000-0000-0000-0000-00000000000a', '../../etc/passwd', 'text/plain', 1, 1, 1, 'k2',
            '00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000001')
$q$, '23514');
select pg_temp.must_fail($q$update evidence set status = 'sealed' where id = '00000000-0000-0000-0000-0000000000e1'$q$, '23514');
select pg_temp.must_fail($q$insert into users (username, password_hash, role) values ('Bad Name!', 'x', 'viewer')$q$, '23514');
select pg_temp.must_fail($q$insert into users (username, password_hash, role) values ('alice', 'x', 'viewer')$q$, '23505');

-- Sealed evidence keeps its hash; only the custodian may change.
update evidence
   set status = 'sealed', sha256 = repeat('f', 64), sealed_at = now()
 where id = '00000000-0000-0000-0000-0000000000e1';
update evidence
   set current_custodian_id = '00000000-0000-0000-0000-000000000002'
 where id = '00000000-0000-0000-0000-0000000000e1';
select pg_temp.must_fail($q$update evidence set sha256 = repeat('0', 64) where id = '00000000-0000-0000-0000-0000000000e1'$q$, '23001');
select pg_temp.must_fail($q$update evidence set original_filename = 'other.png' where id = '00000000-0000-0000-0000-0000000000e1'$q$, '23001');

-- Policy versions are append-only too.
insert into policy_config (version, max_upload_bytes, allowed_extensions, reason, changed_by)
values (1, 1048576, array['.pdf'], 'check', '00000000-0000-0000-0000-000000000001');
select pg_temp.must_fail($q$update policy_config set max_upload_bytes = 5$q$, '42501');
select pg_temp.must_fail($q$delete from policy_config$q$, '42501');
select pg_temp.must_fail($q$
    insert into policy_config (version, max_upload_bytes, allowed_extensions, reason, changed_by)
    values (1, 1, array['.pdf'], 'dup', '00000000-0000-0000-0000-000000000001')
$q$, '23505');
select pg_temp.must_fail($q$delete from evidence$q$, '42501');

-- Verification history is append-only, and only known severities are stored.
insert into verification_results (evidence_id, verified_by, ok, rule, reason, severity, confidence,
                                  recommended_action, recorded_sha256, calculated_sha256, checks,
                                  chunks_checked, duration_ms, engine_version)
values ('00000000-0000-0000-0000-0000000000e1', '00000000-0000-0000-0000-000000000001', true,
        'evidence.hash_intact', 'ok', 'none', 'certain', 'none', repeat('f', 64), repeat('f', 64),
        '[]', 1, 1.5, '1.0.0');
select pg_temp.must_fail($q$update verification_results set ok = false$q$, '42501');
select pg_temp.must_fail($q$delete from verification_results$q$, '42501');
select pg_temp.must_fail($q$
    insert into verification_results (evidence_id, verified_by, ok, rule, reason, severity, confidence,
                                      recommended_action, recorded_sha256, calculated_sha256, checks,
                                      chunks_checked, duration_ms, engine_version)
    values ('00000000-0000-0000-0000-0000000000e1', '00000000-0000-0000-0000-000000000001', true,
            'x.y', 'x', 'catastrophic', 'certain', 'x', repeat('f', 64), '', '[]', 0, 0, '1')
$q$, '23514');

reset role;

-- The owner has every grant, so this is where the triggers themselves get tested.
select pg_temp.must_fail($q$update audit_log set action = 'x.y'$q$, '23001');
select pg_temp.must_fail($q$delete from audit_log$q$, '23001');
select pg_temp.must_fail($q$truncate audit_log$q$, '23001');
select pg_temp.must_fail($q$delete from custody_events$q$, '23001');
select pg_temp.must_fail($q$truncate evidence cascade$q$, '23001');
select pg_temp.must_fail($q$update policy_config set reason = 'edited'$q$, '23001');
select pg_temp.must_fail($q$delete from verification_results$q$, '23001');

rollback;

\echo all schema checks passed
