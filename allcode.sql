--
-- PostgreSQL database dump
--

\restrict 3JXWLba7nZRjyBtZroa58mIr254C2UXt3NkxXBrxErKySRn6WF6lbfTtoP6S71S

-- Dumped from database version 18.6 (Ubuntu 18.6-0ubuntu0.26.04.1)
-- Dumped by pg_dump version 18.6 (Ubuntu 18.6-0ubuntu0.26.04.1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: app; Type: SCHEMA; Schema: -; Owner: postgres
--

CREATE SCHEMA app;


ALTER SCHEMA app OWNER TO postgres;

--
-- Name: audit; Type: SCHEMA; Schema: -; Owner: postgres
--

CREATE SCHEMA audit;


ALTER SCHEMA audit OWNER TO postgres;

--
-- Name: ref; Type: SCHEMA; Schema: -; Owner: postgres
--

CREATE SCHEMA ref;


ALTER SCHEMA ref OWNER TO postgres;

--
-- Name: stg; Type: SCHEMA; Schema: -; Owner: postgres
--

CREATE SCHEMA stg;


ALTER SCHEMA stg OWNER TO postgres;

--
-- Name: grant_access_right(integer, integer, date); Type: FUNCTION; Schema: app; Owner: func_owner
--

CREATE FUNCTION app.grant_access_right(p_employee_id integer, p_zone_id integer, p_valid_to date DEFAULT NULL::date) RETURNS TABLE(success boolean, message text, new_rule_id integer)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
declare
    v_params jsonb := jsonb_build_object('employee_id', p_employee_id,
    'zone_id', p_zone_id, 'valid_to', p_valid_to);
    v_emp record; v_zone record; v_err text; v_id int;
    v_caller text := case when current_setting('role') = 'none'
    then session_user::text else current_setting('role') end;
begin
    if p_employee_id is null or p_zone_id is null then
        v_err := 'не указан сотрудник или зона';
    else
        select e.status_id, l.clearance_rank as emp_rank into v_emp
        from app.employees e join ref.access_levels l on l.level_id = e.level_id
        where e.employee_id = p_employee_id;
        if not found then
            v_err := format('сотрудник %s не найден', p_employee_id);
        elsif v_emp.status_id <> 1 then
            v_err := 'право доступа можно выдать только работающему сотруднику';
        else
            select z.is_restricted, l.clearance_rank as zone_rank into v_zone
              from app.zones z join ref.access_levels l on l.level_id = z.required_level_id
             where z.zone_id = p_zone_id;
            if not found then v_err := format('зона %s не найдена', p_zone_id);
            elsif v_emp.emp_rank < v_zone.zone_rank then
                v_err := 'уровень допуска сотрудника ниже требуемого для зоны';
            elsif p_valid_to is not null and p_valid_to < current_date then
                v_err := 'дата окончания права не может быть в прошлом';
            elsif v_zone.is_restricted and p_valid_to is null then
                v_err := 'для режимной зоны необходимо указать срок действия права';
            elsif v_zone.is_restricted and p_valid_to > current_date + 365 then
                v_err := 'срок права в режимную зону не может превышать 365 дней';
            end if;
        end if;
    end if;
    if v_err is not null then
        perform audit.log_function_call('app.grant_access_right', v_params, false, v_err);
        return query select false, v_err, null::int;
        return;
    end if;
    insert into app.access_rules (employee_id, zone_id, valid_from, valid_to, granted_by)
    values (p_employee_id, p_zone_id, current_date, p_valid_to, v_caller)
    on conflict (employee_id, zone_id) do update
    set valid_from = current_date, valid_to = excluded.valid_to, granted_by = excluded.granted_by
    returning rule_id into v_id;
    perform audit.log_function_call('app.grant_access_right', v_params, true,
    format('право доступа %s оформлено', v_id));
    return query select true, format('право доступа %s оформлено', v_id), v_id;
exception when others then
    perform audit.log_function_call('app.grant_access_right', v_params, false, sqlerrm);
    return query select false, 'внутренняя ошибка при выдаче права доступа'::text, null::int;
end $$;


ALTER FUNCTION app.grant_access_right(p_employee_id integer, p_zone_id integer, p_valid_to date) OWNER TO func_owner;

--
-- Name: process_access_attempt(integer, character varying, integer, character varying); Type: FUNCTION; Schema: app; Owner: func_owner
--

CREATE FUNCTION app.process_access_attempt(p_door_id integer, p_cred_hash character varying, p_cred_type_id integer, p_direction character varying) RETURNS TABLE(success boolean, decision character varying, message text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
declare
    v_params jsonb := jsonb_build_object('door_id', p_door_id,
    'cred_hash', left(coalesce(p_cred_hash, ''), 8) || '...',
    'cred_type_id', p_cred_type_id, 'direction', p_direction);
    v_err text; v_door record; v_cred record; v_emp record;
    v_deny text; v_reason int; v_msg text;
begin
    if p_direction is null or p_direction not in ('вход', 'выход') then
        v_err := 'направление прохода должно быть «вход» или «выход»';
    elsif p_cred_hash is null or length(btrim(p_cred_hash)) < 8 then
        v_err := 'идентификатор не передан или имеет недопустимую длину';
    elsif not exists (select 1 from ref.cred_types where cred_type_id = p_cred_type_id) then
        v_err := format('тип идентификатора %s не найден', p_cred_type_id);
    end if;
    if v_err is null then
        select d.zone_id, d.is_active, l.clearance_rank as zone_rank into v_door
          from app.doors d join app.zones z on z.zone_id = d.zone_id
          join ref.access_levels l on l.level_id = z.required_level_id
         where d.door_id = p_door_id;
        if not found then v_err := format('точка прохода %s не найдена', p_door_id);
        elsif not v_door.is_active then v_err := format('точка прохода %s отключена', p_door_id);
        end if;
    end if;
    if v_err is not null then
        perform audit.log_function_call('app.process_access_attempt', v_params, false, v_err);
        return query select false, null::varchar, v_err;
        return;
    end if;
    select c.employee_id, c.is_active, c.expires_at into v_cred
      from app.credentials c where c.cred_hash = p_cred_hash;
    if not found then
        v_deny := 'идентификатор заблокирован';
    else
        select e.status_id, l.clearance_rank into v_emp
        from app.employees e join ref.access_levels l on l.level_id = e.level_id
        where e.employee_id = v_cred.employee_id;
        if not v_cred.is_active then v_deny := 'идентификатор заблокирован';
        elsif v_cred.expires_at <= now() then v_deny := 'срок действия истёк';
        elsif v_emp.status_id = 4 then v_deny := 'сотрудник уволен';
        elsif v_emp.status_id <> 1 then v_deny := 'идентификатор заблокирован';
        elsif v_emp.clearance_rank < v_door.zone_rank or not exists (
              select 1 from app.access_rules r
              where r.employee_id = v_cred.employee_id and r.zone_id = v_door.zone_id
              and r.valid_from <= current_date
              and (r.valid_to is null or r.valid_to >= current_date))
        then v_deny := 'нет права доступа';
        end if;
    end if;
    if v_deny is not null then
    select reason_id into v_reason from ref.deny_reasons where reason_name = v_deny;
    end if;
    insert into app.access_events (employee_id, door_id, cred_type_id, direction, result, reason_id)
    values (v_cred.employee_id, p_door_id, p_cred_type_id, p_direction,
    case when v_deny is null then 'разрешено' else 'отказ' end, v_reason);
    v_msg := case when v_deny is null then 'проход разрешён' else 'отказ: ' || v_deny end;
    perform audit.log_function_call('app.process_access_attempt', v_params, true, v_msg);
    return query select true, (case when v_deny is null then 'разрешено' else 'отказ' end)::varchar, v_msg;
exception when others then
    perform audit.log_function_call('app.process_access_attempt', v_params, false, sqlerrm);
    return query select false, null::varchar, 'внутренняя ошибка при обработке прохода'::text;
end $$;


ALTER FUNCTION app.process_access_attempt(p_door_id integer, p_cred_hash character varying, p_cred_type_id integer, p_direction character varying) OWNER TO func_owner;

--
-- Name: request_temp_privilege(text, integer); Type: FUNCTION; Schema: app; Owner: postgres
--

CREATE FUNCTION app.request_temp_privilege(operation_name text, duration_min integer) RETURNS timestamp with time zone
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'app', 'audit', 'pg_catalog', 'pg_temp'
    AS $$ declare
v_caller text;
v_op text;
v_now timestamptz;
v_expires_at timestamptz;
begin
v_caller := coalesce(nullif(current_setting('role', true), 'none'), session_user);
if v_caller <> 'app_writer' then
    raise exception 'Роли % не разрешён запрос временных привилегий', v_caller;
end if;
v_op := upper(nullif(btrim(operation_name), ''));
if v_op is null or v_op not in ('DELETE_CREDENTIAL') then
    raise exception 'Операция "%" не поддерживается или запрещена для роли %', operation_name, v_caller;
end if;
if duration_min is null or duration_min <= 0 or duration_min > 60 then
    raise exception 'Длительность привилегии должна составлять от 1 до 60 минут';
end if;
v_now := clock_timestamp();
v_expires_at := v_now + make_interval(mins => duration_min);
insert into audit.temp_access_log (request_time, caller_role, operation, expires_at)
values (v_now, v_caller, v_op, v_expires_at);
perform set_config('app.temp_privilege_op', v_op, false);
perform set_config('app.temp_privilege_until', v_expires_at::text, false);
return v_expires_at;
end;
$$;


ALTER FUNCTION app.request_temp_privilege(operation_name text, duration_min integer) OWNER TO postgres;

--
-- Name: set_employee_status(integer, integer, text); Type: FUNCTION; Schema: app; Owner: func_owner
--

CREATE FUNCTION app.set_employee_status(p_employee_id integer, p_new_status_id integer, p_reason text) RETURNS TABLE(success boolean, message text, revoked_credentials integer, revoked_rules integer)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
declare
    v_params jsonb := jsonb_build_object('employee_id', p_employee_id,
    'new_status_id', p_new_status_id, 'reason', p_reason);
    v_old text; v_new text; v_old_id int; v_err text; v_cred int := 0; v_rules int := 0;
begin
    select s.status_id, s.status_name into v_old_id, v_old
    from app.employees e join ref.emp_statuses s on s.status_id = e.status_id
    where e.employee_id = p_employee_id;
    select status_name into v_new from ref.emp_statuses where status_id = p_new_status_id;
    if v_old is null then v_err := format('сотрудник %s не найден', p_employee_id);
    elsif v_new is null then v_err := format('статус %s не найден', p_new_status_id);
    elsif v_old_id = p_new_status_id then v_err := format('сотрудник уже имеет статус «%s»', v_old);
    elsif p_reason is null or length(btrim(p_reason)) < 5 then
        v_err := 'необходимо указать причину изменения статуса (не менее 5 символов)';
    elsif v_old = 'уволен' then
        v_err := 'статус «уволен» является конечным, изменение невозможно';
    elsif v_old = 'заблокирован' and v_new not in ('работает', 'уволен') then
        v_err := format('переход «%s» → «%s» недопустим', v_old, v_new);
    elsif v_old in ('в отпуске', 'на больничном')
          and v_new not in ('работает', 'уволен', 'заблокирован') then
        v_err := format('переход «%s» → «%s» недопустим', v_old, v_new);
    end if;
    if v_err is not null then
        perform audit.log_function_call('app.set_employee_status', v_params, false, v_err);
        return query select false, v_err, 0, 0;
        return;
    end if;
    update app.employees set status_id = p_new_status_id where employee_id = p_employee_id;
    if v_new in ('уволен', 'заблокирован') then
        update app.credentials set is_active = false
        where employee_id = p_employee_id and is_active;
        get diagnostics v_cred = row_count;
        delete from app.access_rules where employee_id = p_employee_id;
        get diagnostics v_rules = row_count;
    end if;
    perform audit.log_function_call('app.set_employee_status', v_params, true,
            format('статус изменён: %s → %s', v_old, v_new));
    return query select true, format('статус изменён: «%s» → «%s»', v_old, v_new), v_cred, v_rules;
exception when others then
    perform audit.log_function_call('app.set_employee_status', v_params, false, sqlerrm);
    return query select false, 'внутренняя ошибка при смене статуса'::text, 0, 0;
end $$;


ALTER FUNCTION app.set_employee_status(p_employee_id integer, p_new_status_id integer, p_reason text) OWNER TO func_owner;

--
-- Name: set_session_ctx(integer, text); Type: FUNCTION; Schema: app; Owner: postgres
--

CREATE FUNCTION app.set_session_ctx(p_segment_id integer, p_actor_id text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'app', 'ref', 'pg_catalog', 'pg_temp'
    AS $$
declare
v_caller text;
v_allowed boolean;
begin
    if p_segment_id is null then
        raise exception 'Не указан идентификатор сегмента';
    end if;

    if not exists (
        select 1 from ref.segments
        where segment_id = p_segment_id and is_active = true
    ) then
        raise exception 'Сегмент % не существует или неактивен', p_segment_id;
    end if;

    v_caller := nullif(current_setting('role', true), 'none');
    if v_caller is null then
        v_caller := session_user;
    end if;

    select exists (
        select 1 from ref.role_segments
        where role_name = v_caller and segment_id = p_segment_id
    ) into v_allowed;

    if not v_allowed then
        raise exception 'Роли % запрещен доступ к сегменту %', v_caller, p_segment_id;
    end if;

    perform set_config('app.segment_id', p_segment_id::text, true);
    perform set_config('app.actor_id', coalesce(nullif(btrim(p_actor_id), ''), v_caller), true);
end;
$$;


ALTER FUNCTION app.set_session_ctx(p_segment_id integer, p_actor_id text) OWNER TO postgres;

--
-- Name: trg_check_temp_delete_privilege(); Type: FUNCTION; Schema: app; Owner: postgres
--

CREATE FUNCTION app.trg_check_temp_delete_privilege() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'app', 'audit', 'pg_catalog', 'pg_temp'
    AS $$
declare
v_caller text;
v_op text;
v_until_str text;
v_until timestamptz;
begin
v_caller := coalesce(nullif(current_setting('role', true), 'none'), session_user);
if v_caller = 'app_writer' then v_op := nullif(current_setting('app.temp_privilege_op', true), '');
    v_until_str := nullif(current_setting('app.temp_privilege_until', true), '');
    if v_op is distinct from 'DELETE_CREDENTIAL' or v_until_str is null then
        raise exception 'Операция удаления запрещена: для роли % не активирована временная привилегия DELETE_CREDENTIAL', v_caller;
    end if;
    v_until := v_until_str::timestamptz;
    if clock_timestamp() > v_until then
        raise exception 'Операция удаления запрещена: срок действия временной привилегии истёк (%)', v_until;
    end if;
    if not exists (select 1 from audit.temp_access_log where caller_role = v_caller
        and operation = 'DELETE_CREDENTIAL' and expires_at = v_until and expires_at >= clock_timestamp()) then
        raise exception 'Операция удаления запрещена: не найдена активная запись в audit.temp_access_log';
    end if;
end if;
return old;
end;
$$;


ALTER FUNCTION app.trg_check_temp_delete_privilege() OWNER TO postgres;

--
-- Name: backup_audit_logs(integer); Type: FUNCTION; Schema: audit; Owner: postgres
--

CREATE FUNCTION audit.backup_audit_logs(days_interval integer) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'audit', 'pg_temp'
    AS $$
declare
    v_moved_count integer;
begin
    if days_interval is null or days_interval < 0 then
        raise exception 'Интервал хранения должен быть неотрицательным целым числом';
    end if;

    with moved_rows as (
        delete from audit.row_change_log
        where changed_at < now() - make_interval(days => days_interval)
        returning change_id, changed_at, table_schema, table_name, operation, record_pk, changed_by, old_data, new_data
    )
    insert into audit.row_change_log_archive (change_id, changed_at, table_schema, table_name, operation, record_pk, changed_by, old_data, new_data)
    select change_id, changed_at, table_schema, table_name, operation, record_pk, changed_by, old_data, new_data
    from moved_rows;

    get diagnostics v_moved_count = row_count;
    return v_moved_count;
end;
$$;


ALTER FUNCTION audit.backup_audit_logs(days_interval integer) OWNER TO postgres;

--
-- Name: fn_login_log(); Type: FUNCTION; Schema: audit; Owner: postgres
--

CREATE FUNCTION audit.fn_login_log() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'audit'
    AS $$
begin
    insert into audit.login_log (username, client_ip, session_role, application)
    values (session_user, inet_client_addr(), new.active_role,
    nullif(current_setting('application_name', true), ''));
    new.is_processed := true;
    return new;
end $$;


ALTER FUNCTION audit.fn_login_log() OWNER TO postgres;

--
-- Name: fn_rule_audit(); Type: FUNCTION; Schema: audit; Owner: postgres
--

CREATE FUNCTION audit.fn_rule_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'audit'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO audit.rule_audit (db_user, operation, rule_id, new_data)
        VALUES (session_user, 'INSERT', NEW.rule_id, to_jsonb(NEW));
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        INSERT INTO audit.rule_audit (db_user, operation, rule_id, old_data, new_data)
        VALUES (session_user, 'UPDATE', NEW.rule_id, to_jsonb(OLD), to_jsonb(NEW));
        RETURN NEW;
    ELSE
        INSERT INTO audit.rule_audit (db_user, operation, rule_id, old_data)
        VALUES (session_user, 'DELETE', OLD.rule_id, to_jsonb(OLD));
        RETURN OLD;
    END IF;
END $$;


ALTER FUNCTION audit.fn_rule_audit() OWNER TO postgres;

--
-- Name: log_function_call(text, jsonb, boolean, text); Type: FUNCTION; Schema: audit; Owner: func_owner
--

CREATE FUNCTION audit.log_function_call(p_name text, p_params jsonb, p_success boolean, p_message text) RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
declare
    v_role text := case when current_setting('role') = 'none'
    then session_user::text else current_setting('role') end;
begin
    insert into audit.function_calls (function_name, caller_role, input_params, success, result_message)
    values (p_name, v_role, p_params, p_success, p_message);
end $$;


ALTER FUNCTION audit.log_function_call(p_name text, p_params jsonb, p_success boolean, p_message text) OWNER TO func_owner;

--
-- Name: trg_audit_access_rules(); Type: FUNCTION; Schema: audit; Owner: postgres
--

CREATE FUNCTION audit.trg_audit_access_rules() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'audit', 'app', 'pg_temp'
    AS $$
begin
insert into audit.row_change_log (table_schema, table_name, operation, record_pk, changed_by, old_data, new_data)
values (
    TG_TABLE_SCHEMA,
    TG_TABLE_NAME,
    TG_OP,
    case when TG_OP = 'DELETE' then OLD.rule_id::text else NEW.rule_id::text end,
    coalesce(nullif(current_setting('role', true), 'none'), session_user),
    to_jsonb(OLD),
    case when TG_OP = 'UPDATE' then to_jsonb(NEW) end);
return null;
end;
$$;


ALTER FUNCTION audit.trg_audit_access_rules() OWNER TO postgres;

--
-- Name: trg_audit_credentials(); Type: FUNCTION; Schema: audit; Owner: postgres
--

CREATE FUNCTION audit.trg_audit_credentials() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'audit', 'app', 'pg_temp'
    AS $$
declare
    v_old jsonb;
    v_new jsonb;
begin
    v_old := to_jsonb(OLD);
    v_old := jsonb_set(v_old, '{cred_hash}', to_jsonb('***sha256:' || left(encode(sha256((v_old->>'cred_hash')::bytea), 'hex'), 12) || '***'));

    if TG_OP = 'UPDATE' then
        v_new := to_jsonb(NEW);
        v_new := jsonb_set(v_new, '{cred_hash}', to_jsonb('***sha256:' || left(encode(sha256((v_new->>'cred_hash')::bytea), 'hex'), 12) || '***'));
    end if;

    insert into audit.row_change_log (table_schema, table_name, operation, record_pk, changed_by, old_data, new_data)
    values (
        TG_TABLE_SCHEMA,
        TG_TABLE_NAME,
        TG_OP,
        case when TG_OP = 'DELETE' then OLD.cred_id::text else NEW.cred_id::text end,
        coalesce(nullif(current_setting('role', true), 'none'), session_user),
        v_old,
        v_new
    );
    return null;
end;
$$;


ALTER FUNCTION audit.trg_audit_credentials() OWNER TO postgres;

--
-- Name: trg_audit_employees(); Type: FUNCTION; Schema: audit; Owner: postgres
--

CREATE FUNCTION audit.trg_audit_employees() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'audit', 'app', 'pg_temp'
    AS $$
declare
v_old jsonb;
v_new jsonb;
begin
v_old := to_jsonb(OLD);
v_old := jsonb_set(v_old, '{birth_date}', to_jsonb('***sha256:' || left(encode(sha256((v_old->>'birth_date')::bytea), 'hex'), 12) || '***'));
v_old := jsonb_set(v_old, '{email}', to_jsonb(left(split_part(v_old->>'email', '@', 1), 1) || '***@' || split_part(v_old->>'email', '@', 2)));
if v_old->>'phone' is not null then
    v_old := jsonb_set(v_old, '{phone}', to_jsonb(left(v_old->>'phone', 5) || '*****' || right(v_old->>'phone', 2)));
end if;
if TG_OP = 'UPDATE' then
    v_new := to_jsonb(NEW);
    v_new := jsonb_set(v_new, '{birth_date}', to_jsonb('***sha256:' || left(encode(sha256((v_new->>'birth_date')::bytea), 'hex'), 12) || '***'));
    v_new := jsonb_set(v_new, '{email}', to_jsonb(left(split_part(v_new->>'email', '@', 1), 1) || '***@' || split_part(v_new->>'email', '@', 2)));
    if v_new->>'phone' is not null then
        v_new := jsonb_set(v_new, '{phone}', to_jsonb(left(v_new->>'phone', 5) || '*****' || right(v_new->>'phone', 2)));
    end if;
end if;
insert into audit.row_change_log (table_schema, table_name, operation, record_pk, changed_by, old_data, new_data)
values (
    TG_TABLE_SCHEMA,
    TG_TABLE_NAME,
    TG_OP,
    case when TG_OP = 'DELETE' then OLD.employee_id::text else NEW.employee_id::text end,
    coalesce(nullif(current_setting('role', true), 'none'), session_user), v_old, v_new);
return null;
end;
$$;


ALTER FUNCTION audit.trg_audit_employees() OWNER TO postgres;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: access_events; Type: TABLE; Schema: app; Owner: app_owner
--

CREATE TABLE app.access_events (
    event_id bigint NOT NULL,
    employee_id integer,
    door_id integer NOT NULL,
    cred_type_id integer NOT NULL,
    direction character varying(10) NOT NULL,
    result character varying(15) NOT NULL,
    reason_id integer,
    event_time timestamp without time zone DEFAULT now() NOT NULL,
    segment_id integer DEFAULT 1 NOT NULL,
    CONSTRAINT access_events_check CHECK ((((result)::text = 'отказ'::text) = (reason_id IS NOT NULL))),
    CONSTRAINT access_events_direction_check CHECK (((direction)::text = ANY ((ARRAY['вход'::character varying, 'выход'::character varying])::text[]))),
    CONSTRAINT access_events_result_check CHECK (((result)::text = ANY ((ARRAY['разрешено'::character varying, 'отказ'::character varying])::text[])))
);

ALTER TABLE ONLY app.access_events FORCE ROW LEVEL SECURITY;


ALTER TABLE app.access_events OWNER TO app_owner;

--
-- Name: access_events_event_id_seq; Type: SEQUENCE; Schema: app; Owner: app_owner
--

CREATE SEQUENCE app.access_events_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE app.access_events_event_id_seq OWNER TO app_owner;

--
-- Name: access_events_event_id_seq; Type: SEQUENCE OWNED BY; Schema: app; Owner: app_owner
--

ALTER SEQUENCE app.access_events_event_id_seq OWNED BY app.access_events.event_id;


--
-- Name: access_rules; Type: TABLE; Schema: app; Owner: app_owner
--

CREATE TABLE app.access_rules (
    rule_id integer NOT NULL,
    employee_id integer NOT NULL,
    zone_id integer NOT NULL,
    valid_from date DEFAULT CURRENT_DATE NOT NULL,
    valid_to date,
    granted_by character varying(100) DEFAULT SESSION_USER NOT NULL,
    segment_id integer DEFAULT 1 NOT NULL,
    CONSTRAINT access_rules_check CHECK (((valid_to IS NULL) OR (valid_to >= valid_from)))
);

ALTER TABLE ONLY app.access_rules FORCE ROW LEVEL SECURITY;


ALTER TABLE app.access_rules OWNER TO app_owner;

--
-- Name: access_rules_rule_id_seq; Type: SEQUENCE; Schema: app; Owner: app_owner
--

CREATE SEQUENCE app.access_rules_rule_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE app.access_rules_rule_id_seq OWNER TO app_owner;

--
-- Name: access_rules_rule_id_seq; Type: SEQUENCE OWNED BY; Schema: app; Owner: app_owner
--

ALTER SEQUENCE app.access_rules_rule_id_seq OWNED BY app.access_rules.rule_id;


--
-- Name: biometric_templates; Type: TABLE; Schema: app; Owner: app_owner
--

CREATE TABLE app.biometric_templates (
    bio_id integer NOT NULL,
    employee_id integer NOT NULL,
    cred_type_id integer NOT NULL,
    template_data bytea NOT NULL,
    algorithm character varying(50) NOT NULL,
    quality_score integer NOT NULL,
    enrolled_at timestamp without time zone DEFAULT now() NOT NULL,
    segment_id integer DEFAULT 1 NOT NULL,
    CONSTRAINT biometric_templates_quality_score_check CHECK (((quality_score >= 0) AND (quality_score <= 100)))
);

ALTER TABLE ONLY app.biometric_templates FORCE ROW LEVEL SECURITY;


ALTER TABLE app.biometric_templates OWNER TO app_owner;

--
-- Name: biometric_templates_bio_id_seq; Type: SEQUENCE; Schema: app; Owner: app_owner
--

CREATE SEQUENCE app.biometric_templates_bio_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE app.biometric_templates_bio_id_seq OWNER TO app_owner;

--
-- Name: biometric_templates_bio_id_seq; Type: SEQUENCE OWNED BY; Schema: app; Owner: app_owner
--

ALTER SEQUENCE app.biometric_templates_bio_id_seq OWNED BY app.biometric_templates.bio_id;


--
-- Name: credentials; Type: TABLE; Schema: app; Owner: app_owner
--

CREATE TABLE app.credentials (
    cred_id integer NOT NULL,
    employee_id integer NOT NULL,
    cred_type_id integer NOT NULL,
    cred_hash character varying(255) NOT NULL,
    issued_at timestamp without time zone DEFAULT now() NOT NULL,
    expires_at timestamp without time zone NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    segment_id integer DEFAULT 1 NOT NULL,
    CONSTRAINT credentials_check CHECK ((expires_at > issued_at))
);

ALTER TABLE ONLY app.credentials FORCE ROW LEVEL SECURITY;


ALTER TABLE app.credentials OWNER TO app_owner;

--
-- Name: credentials_cred_id_seq; Type: SEQUENCE; Schema: app; Owner: app_owner
--

CREATE SEQUENCE app.credentials_cred_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE app.credentials_cred_id_seq OWNER TO app_owner;

--
-- Name: credentials_cred_id_seq; Type: SEQUENCE OWNED BY; Schema: app; Owner: app_owner
--

ALTER SEQUENCE app.credentials_cred_id_seq OWNED BY app.credentials.cred_id;


--
-- Name: doors; Type: TABLE; Schema: app; Owner: app_owner
--

CREATE TABLE app.doors (
    door_id integer NOT NULL,
    zone_id integer NOT NULL,
    door_name character varying(100) NOT NULL,
    reader_ip inet,
    is_active boolean DEFAULT true NOT NULL,
    segment_id integer DEFAULT 1 NOT NULL
);

ALTER TABLE ONLY app.doors FORCE ROW LEVEL SECURITY;


ALTER TABLE app.doors OWNER TO app_owner;

--
-- Name: doors_door_id_seq; Type: SEQUENCE; Schema: app; Owner: app_owner
--

CREATE SEQUENCE app.doors_door_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE app.doors_door_id_seq OWNER TO app_owner;

--
-- Name: doors_door_id_seq; Type: SEQUENCE OWNED BY; Schema: app; Owner: app_owner
--

ALTER SEQUENCE app.doors_door_id_seq OWNED BY app.doors.door_id;


--
-- Name: employees; Type: TABLE; Schema: app; Owner: app_owner
--

CREATE TABLE app.employees (
    employee_id integer NOT NULL,
    tab_number character varying(20) NOT NULL,
    last_name character varying(50) NOT NULL,
    first_name character varying(50) NOT NULL,
    middle_name character varying(50),
    birth_date date NOT NULL,
    email character varying(100) NOT NULL,
    phone character varying(20),
    status_id integer NOT NULL,
    level_id integer NOT NULL,
    hired_at date DEFAULT CURRENT_DATE NOT NULL,
    segment_id integer DEFAULT 1 NOT NULL,
    CONSTRAINT chk_emp_first_name CHECK ((length(btrim((first_name)::text)) > 0)),
    CONSTRAINT chk_emp_last_name CHECK ((length(btrim((last_name)::text)) > 0)),
    CONSTRAINT employees_birth_date_check CHECK ((birth_date > '1900-01-01'::date)),
    CONSTRAINT employees_email_check CHECK (((email)::text ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'::text))
);

ALTER TABLE ONLY app.employees FORCE ROW LEVEL SECURITY;


ALTER TABLE app.employees OWNER TO app_owner;

--
-- Name: employees_employee_id_seq; Type: SEQUENCE; Schema: app; Owner: app_owner
--

CREATE SEQUENCE app.employees_employee_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE app.employees_employee_id_seq OWNER TO app_owner;

--
-- Name: employees_employee_id_seq; Type: SEQUENCE OWNED BY; Schema: app; Owner: app_owner
--

ALTER SEQUENCE app.employees_employee_id_seq OWNED BY app.employees.employee_id;


--
-- Name: segments; Type: TABLE; Schema: ref; Owner: postgres
--

CREATE TABLE ref.segments (
    segment_id integer NOT NULL,
    segment_code character varying(30) NOT NULL,
    segment_name character varying(100) NOT NULL,
    is_active boolean DEFAULT true NOT NULL
);


ALTER TABLE ref.segments OWNER TO postgres;

--
-- Name: v_access_events_summary; Type: VIEW; Schema: app; Owner: app_owner
--

CREATE VIEW app.v_access_events_summary WITH (security_barrier='true', security_invoker='true') AS
 SELECT e.segment_id,
    s.segment_name,
    e.direction,
    e.result,
    count(e.event_id) AS total_events,
    count(DISTINCT e.employee_id) AS unique_employees,
    min(e.event_time) AS first_event_at,
    max(e.event_time) AS last_event_at
   FROM (app.access_events e
     JOIN ref.segments s ON ((e.segment_id = s.segment_id)))
  WHERE ((e.result)::text = ANY ((ARRAY['разрешено'::character varying, 'отказ'::character varying])::text[]))
  GROUP BY e.segment_id, s.segment_name, e.direction, e.result;


ALTER VIEW app.v_access_events_summary OWNER TO app_owner;

--
-- Name: v_active_employees; Type: VIEW; Schema: app; Owner: app_owner
--

CREATE VIEW app.v_active_employees WITH (security_invoker='true') AS
 SELECT employee_id,
    tab_number,
    last_name,
    first_name,
    middle_name,
    status_id,
    level_id,
    hired_at,
    segment_id
   FROM app.employees
  WHERE (status_id = 1)
  WITH CASCADED CHECK OPTION;


ALTER VIEW app.v_active_employees OWNER TO app_owner;

--
-- Name: zones; Type: TABLE; Schema: app; Owner: app_owner
--

CREATE TABLE app.zones (
    zone_id integer NOT NULL,
    zone_name character varying(100) NOT NULL,
    required_level_id integer NOT NULL,
    is_restricted boolean DEFAULT false NOT NULL,
    segment_id integer DEFAULT 1 NOT NULL
);

ALTER TABLE ONLY app.zones FORCE ROW LEVEL SECURITY;


ALTER TABLE app.zones OWNER TO app_owner;

--
-- Name: zones_zone_id_seq; Type: SEQUENCE; Schema: app; Owner: app_owner
--

CREATE SEQUENCE app.zones_zone_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE app.zones_zone_id_seq OWNER TO app_owner;

--
-- Name: zones_zone_id_seq; Type: SEQUENCE OWNED BY; Schema: app; Owner: app_owner
--

ALTER SEQUENCE app.zones_zone_id_seq OWNED BY app.zones.zone_id;


--
-- Name: function_calls; Type: TABLE; Schema: audit; Owner: postgres
--

CREATE TABLE audit.function_calls (
    call_id bigint NOT NULL,
    call_time timestamp without time zone DEFAULT clock_timestamp() NOT NULL,
    function_name character varying(100) NOT NULL,
    caller_role character varying(100) NOT NULL,
    input_params jsonb,
    success boolean NOT NULL,
    result_message text
);


ALTER TABLE audit.function_calls OWNER TO postgres;

--
-- Name: function_calls_call_id_seq; Type: SEQUENCE; Schema: audit; Owner: postgres
--

CREATE SEQUENCE audit.function_calls_call_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE audit.function_calls_call_id_seq OWNER TO postgres;

--
-- Name: function_calls_call_id_seq; Type: SEQUENCE OWNED BY; Schema: audit; Owner: postgres
--

ALTER SEQUENCE audit.function_calls_call_id_seq OWNED BY audit.function_calls.call_id;


--
-- Name: login_log; Type: TABLE; Schema: audit; Owner: postgres
--

CREATE TABLE audit.login_log (
    log_id bigint NOT NULL,
    login_time timestamp without time zone DEFAULT now() NOT NULL,
    username character varying(100) NOT NULL,
    client_ip inet,
    session_role character varying(100) NOT NULL,
    application character varying(100)
);


ALTER TABLE audit.login_log OWNER TO postgres;

--
-- Name: login_log_log_id_seq; Type: SEQUENCE; Schema: audit; Owner: postgres
--

CREATE SEQUENCE audit.login_log_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE audit.login_log_log_id_seq OWNER TO postgres;

--
-- Name: login_log_log_id_seq; Type: SEQUENCE OWNED BY; Schema: audit; Owner: postgres
--

ALTER SEQUENCE audit.login_log_log_id_seq OWNED BY audit.login_log.log_id;


--
-- Name: row_change_log; Type: TABLE; Schema: audit; Owner: postgres
--

CREATE TABLE audit.row_change_log (
    change_id integer NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    table_schema character varying(50) NOT NULL,
    table_name character varying(50) NOT NULL,
    operation character varying(10) NOT NULL,
    record_pk text NOT NULL,
    changed_by text NOT NULL,
    old_data jsonb,
    new_data jsonb,
    CONSTRAINT row_change_log_operation_check CHECK (((operation)::text = ANY ((ARRAY['UPDATE'::character varying, 'DELETE'::character varying])::text[])))
);


ALTER TABLE audit.row_change_log OWNER TO postgres;

--
-- Name: row_change_log_archive; Type: TABLE; Schema: audit; Owner: postgres
--

CREATE TABLE audit.row_change_log_archive (
    change_id integer NOT NULL,
    changed_at timestamp with time zone NOT NULL,
    table_schema character varying(50) NOT NULL,
    table_name character varying(50) NOT NULL,
    operation character varying(10) NOT NULL,
    record_pk text NOT NULL,
    changed_by text NOT NULL,
    old_data jsonb,
    new_data jsonb,
    archived_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE audit.row_change_log_archive OWNER TO postgres;

--
-- Name: row_change_log_change_id_seq; Type: SEQUENCE; Schema: audit; Owner: postgres
--

CREATE SEQUENCE audit.row_change_log_change_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE audit.row_change_log_change_id_seq OWNER TO postgres;

--
-- Name: row_change_log_change_id_seq; Type: SEQUENCE OWNED BY; Schema: audit; Owner: postgres
--

ALTER SEQUENCE audit.row_change_log_change_id_seq OWNED BY audit.row_change_log.change_id;


--
-- Name: rule_audit; Type: TABLE; Schema: audit; Owner: postgres
--

CREATE TABLE audit.rule_audit (
    audit_id bigint NOT NULL,
    changed_at timestamp without time zone DEFAULT now() NOT NULL,
    db_user character varying(100) NOT NULL,
    operation character varying(10) NOT NULL,
    rule_id integer NOT NULL,
    old_data jsonb,
    new_data jsonb,
    CONSTRAINT rule_audit_operation_check CHECK (((operation)::text = ANY ((ARRAY['INSERT'::character varying, 'UPDATE'::character varying, 'DELETE'::character varying])::text[])))
);


ALTER TABLE audit.rule_audit OWNER TO postgres;

--
-- Name: rule_audit_audit_id_seq; Type: SEQUENCE; Schema: audit; Owner: postgres
--

CREATE SEQUENCE audit.rule_audit_audit_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE audit.rule_audit_audit_id_seq OWNER TO postgres;

--
-- Name: rule_audit_audit_id_seq; Type: SEQUENCE OWNED BY; Schema: audit; Owner: postgres
--

ALTER SEQUENCE audit.rule_audit_audit_id_seq OWNED BY audit.rule_audit.audit_id;


--
-- Name: temp_access_log; Type: TABLE; Schema: audit; Owner: postgres
--

CREATE TABLE audit.temp_access_log (
    access_id integer NOT NULL,
    request_time timestamp with time zone DEFAULT now() NOT NULL,
    caller_role text NOT NULL,
    operation text NOT NULL,
    expires_at timestamp with time zone NOT NULL
);


ALTER TABLE audit.temp_access_log OWNER TO postgres;

--
-- Name: temp_access_log_access_id_seq; Type: SEQUENCE; Schema: audit; Owner: postgres
--

CREATE SEQUENCE audit.temp_access_log_access_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE audit.temp_access_log_access_id_seq OWNER TO postgres;

--
-- Name: temp_access_log_access_id_seq; Type: SEQUENCE OWNED BY; Schema: audit; Owner: postgres
--

ALTER SEQUENCE audit.temp_access_log_access_id_seq OWNED BY audit.temp_access_log.access_id;


--
-- Name: access_levels; Type: TABLE; Schema: ref; Owner: postgres
--

CREATE TABLE ref.access_levels (
    level_id integer NOT NULL,
    level_name character varying(50) NOT NULL,
    clearance_rank integer NOT NULL,
    CONSTRAINT access_levels_clearance_rank_check CHECK ((clearance_rank >= 0))
);


ALTER TABLE ref.access_levels OWNER TO postgres;

--
-- Name: access_levels_level_id_seq; Type: SEQUENCE; Schema: ref; Owner: postgres
--

CREATE SEQUENCE ref.access_levels_level_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE ref.access_levels_level_id_seq OWNER TO postgres;

--
-- Name: access_levels_level_id_seq; Type: SEQUENCE OWNED BY; Schema: ref; Owner: postgres
--

ALTER SEQUENCE ref.access_levels_level_id_seq OWNED BY ref.access_levels.level_id;


--
-- Name: cred_types; Type: TABLE; Schema: ref; Owner: postgres
--

CREATE TABLE ref.cred_types (
    cred_type_id integer NOT NULL,
    type_name character varying(50) NOT NULL
);


ALTER TABLE ref.cred_types OWNER TO postgres;

--
-- Name: cred_types_cred_type_id_seq; Type: SEQUENCE; Schema: ref; Owner: postgres
--

CREATE SEQUENCE ref.cred_types_cred_type_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE ref.cred_types_cred_type_id_seq OWNER TO postgres;

--
-- Name: cred_types_cred_type_id_seq; Type: SEQUENCE OWNED BY; Schema: ref; Owner: postgres
--

ALTER SEQUENCE ref.cred_types_cred_type_id_seq OWNED BY ref.cred_types.cred_type_id;


--
-- Name: deny_reasons; Type: TABLE; Schema: ref; Owner: postgres
--

CREATE TABLE ref.deny_reasons (
    reason_id integer NOT NULL,
    reason_name character varying(80) NOT NULL
);


ALTER TABLE ref.deny_reasons OWNER TO postgres;

--
-- Name: deny_reasons_reason_id_seq; Type: SEQUENCE; Schema: ref; Owner: postgres
--

CREATE SEQUENCE ref.deny_reasons_reason_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE ref.deny_reasons_reason_id_seq OWNER TO postgres;

--
-- Name: deny_reasons_reason_id_seq; Type: SEQUENCE OWNED BY; Schema: ref; Owner: postgres
--

ALTER SEQUENCE ref.deny_reasons_reason_id_seq OWNED BY ref.deny_reasons.reason_id;


--
-- Name: emp_statuses; Type: TABLE; Schema: ref; Owner: postgres
--

CREATE TABLE ref.emp_statuses (
    status_id integer NOT NULL,
    status_name character varying(50) NOT NULL
);


ALTER TABLE ref.emp_statuses OWNER TO postgres;

--
-- Name: emp_statuses_status_id_seq; Type: SEQUENCE; Schema: ref; Owner: postgres
--

CREATE SEQUENCE ref.emp_statuses_status_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE ref.emp_statuses_status_id_seq OWNER TO postgres;

--
-- Name: emp_statuses_status_id_seq; Type: SEQUENCE OWNED BY; Schema: ref; Owner: postgres
--

ALTER SEQUENCE ref.emp_statuses_status_id_seq OWNED BY ref.emp_statuses.status_id;


--
-- Name: role_segments; Type: TABLE; Schema: ref; Owner: postgres
--

CREATE TABLE ref.role_segments (
    role_name character varying(50) NOT NULL,
    segment_id integer NOT NULL
);


ALTER TABLE ref.role_segments OWNER TO postgres;

--
-- Name: segments_segment_id_seq; Type: SEQUENCE; Schema: ref; Owner: postgres
--

CREATE SEQUENCE ref.segments_segment_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE ref.segments_segment_id_seq OWNER TO postgres;

--
-- Name: segments_segment_id_seq; Type: SEQUENCE OWNED BY; Schema: ref; Owner: postgres
--

ALTER SEQUENCE ref.segments_segment_id_seq OWNED BY ref.segments.segment_id;


--
-- Name: card_imports; Type: TABLE; Schema: stg; Owner: postgres
--

CREATE TABLE stg.card_imports (
    import_id bigint NOT NULL,
    controller_name character varying(100) NOT NULL,
    raw_line text NOT NULL,
    loaded_at timestamp without time zone DEFAULT now() NOT NULL,
    is_processed boolean DEFAULT false NOT NULL
);


ALTER TABLE stg.card_imports OWNER TO postgres;

--
-- Name: card_imports_import_id_seq; Type: SEQUENCE; Schema: stg; Owner: postgres
--

CREATE SEQUENCE stg.card_imports_import_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE stg.card_imports_import_id_seq OWNER TO postgres;

--
-- Name: card_imports_import_id_seq; Type: SEQUENCE OWNED BY; Schema: stg; Owner: postgres
--

ALTER SEQUENCE stg.card_imports_import_id_seq OWNED BY stg.card_imports.import_id;


--
-- Name: conn_events; Type: TABLE; Schema: stg; Owner: postgres
--

CREATE TABLE stg.conn_events (
    event_id bigint NOT NULL,
    actor character varying(100) DEFAULT SESSION_USER NOT NULL,
    active_role character varying(100) DEFAULT CURRENT_USER NOT NULL,
    client_version character varying(30) NOT NULL,
    connected_at timestamp without time zone DEFAULT now() NOT NULL,
    is_processed boolean DEFAULT false NOT NULL
);


ALTER TABLE stg.conn_events OWNER TO postgres;

--
-- Name: conn_events_event_id_seq; Type: SEQUENCE; Schema: stg; Owner: postgres
--

CREATE SEQUENCE stg.conn_events_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE stg.conn_events_event_id_seq OWNER TO postgres;

--
-- Name: conn_events_event_id_seq; Type: SEQUENCE OWNED BY; Schema: stg; Owner: postgres
--

ALTER SEQUENCE stg.conn_events_event_id_seq OWNED BY stg.conn_events.event_id;


--
-- Name: access_events event_id; Type: DEFAULT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_events ALTER COLUMN event_id SET DEFAULT nextval('app.access_events_event_id_seq'::regclass);


--
-- Name: access_rules rule_id; Type: DEFAULT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_rules ALTER COLUMN rule_id SET DEFAULT nextval('app.access_rules_rule_id_seq'::regclass);


--
-- Name: biometric_templates bio_id; Type: DEFAULT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.biometric_templates ALTER COLUMN bio_id SET DEFAULT nextval('app.biometric_templates_bio_id_seq'::regclass);


--
-- Name: credentials cred_id; Type: DEFAULT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.credentials ALTER COLUMN cred_id SET DEFAULT nextval('app.credentials_cred_id_seq'::regclass);


--
-- Name: doors door_id; Type: DEFAULT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.doors ALTER COLUMN door_id SET DEFAULT nextval('app.doors_door_id_seq'::regclass);


--
-- Name: employees employee_id; Type: DEFAULT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.employees ALTER COLUMN employee_id SET DEFAULT nextval('app.employees_employee_id_seq'::regclass);


--
-- Name: zones zone_id; Type: DEFAULT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.zones ALTER COLUMN zone_id SET DEFAULT nextval('app.zones_zone_id_seq'::regclass);


--
-- Name: function_calls call_id; Type: DEFAULT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.function_calls ALTER COLUMN call_id SET DEFAULT nextval('audit.function_calls_call_id_seq'::regclass);


--
-- Name: login_log log_id; Type: DEFAULT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.login_log ALTER COLUMN log_id SET DEFAULT nextval('audit.login_log_log_id_seq'::regclass);


--
-- Name: row_change_log change_id; Type: DEFAULT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.row_change_log ALTER COLUMN change_id SET DEFAULT nextval('audit.row_change_log_change_id_seq'::regclass);


--
-- Name: rule_audit audit_id; Type: DEFAULT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.rule_audit ALTER COLUMN audit_id SET DEFAULT nextval('audit.rule_audit_audit_id_seq'::regclass);


--
-- Name: temp_access_log access_id; Type: DEFAULT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.temp_access_log ALTER COLUMN access_id SET DEFAULT nextval('audit.temp_access_log_access_id_seq'::regclass);


--
-- Name: access_levels level_id; Type: DEFAULT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.access_levels ALTER COLUMN level_id SET DEFAULT nextval('ref.access_levels_level_id_seq'::regclass);


--
-- Name: cred_types cred_type_id; Type: DEFAULT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.cred_types ALTER COLUMN cred_type_id SET DEFAULT nextval('ref.cred_types_cred_type_id_seq'::regclass);


--
-- Name: deny_reasons reason_id; Type: DEFAULT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.deny_reasons ALTER COLUMN reason_id SET DEFAULT nextval('ref.deny_reasons_reason_id_seq'::regclass);


--
-- Name: emp_statuses status_id; Type: DEFAULT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.emp_statuses ALTER COLUMN status_id SET DEFAULT nextval('ref.emp_statuses_status_id_seq'::regclass);


--
-- Name: segments segment_id; Type: DEFAULT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.segments ALTER COLUMN segment_id SET DEFAULT nextval('ref.segments_segment_id_seq'::regclass);


--
-- Name: card_imports import_id; Type: DEFAULT; Schema: stg; Owner: postgres
--

ALTER TABLE ONLY stg.card_imports ALTER COLUMN import_id SET DEFAULT nextval('stg.card_imports_import_id_seq'::regclass);


--
-- Name: conn_events event_id; Type: DEFAULT; Schema: stg; Owner: postgres
--

ALTER TABLE ONLY stg.conn_events ALTER COLUMN event_id SET DEFAULT nextval('stg.conn_events_event_id_seq'::regclass);


--
-- Name: access_events access_events_pkey; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_events
    ADD CONSTRAINT access_events_pkey PRIMARY KEY (event_id);


--
-- Name: access_rules access_rules_employee_id_zone_id_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_rules
    ADD CONSTRAINT access_rules_employee_id_zone_id_key UNIQUE (employee_id, zone_id);


--
-- Name: access_rules access_rules_pkey; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_rules
    ADD CONSTRAINT access_rules_pkey PRIMARY KEY (rule_id);


--
-- Name: biometric_templates biometric_templates_employee_id_cred_type_id_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.biometric_templates
    ADD CONSTRAINT biometric_templates_employee_id_cred_type_id_key UNIQUE (employee_id, cred_type_id);


--
-- Name: biometric_templates biometric_templates_pkey; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.biometric_templates
    ADD CONSTRAINT biometric_templates_pkey PRIMARY KEY (bio_id);


--
-- Name: credentials credentials_cred_hash_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.credentials
    ADD CONSTRAINT credentials_cred_hash_key UNIQUE (cred_hash);


--
-- Name: credentials credentials_pkey; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.credentials
    ADD CONSTRAINT credentials_pkey PRIMARY KEY (cred_id);


--
-- Name: doors doors_pkey; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.doors
    ADD CONSTRAINT doors_pkey PRIMARY KEY (door_id);


--
-- Name: doors doors_reader_ip_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.doors
    ADD CONSTRAINT doors_reader_ip_key UNIQUE (reader_ip);


--
-- Name: doors doors_zone_id_door_name_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.doors
    ADD CONSTRAINT doors_zone_id_door_name_key UNIQUE (zone_id, door_name);


--
-- Name: employees employees_email_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.employees
    ADD CONSTRAINT employees_email_key UNIQUE (email);


--
-- Name: employees employees_phone_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.employees
    ADD CONSTRAINT employees_phone_key UNIQUE (phone);


--
-- Name: employees employees_pkey; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.employees
    ADD CONSTRAINT employees_pkey PRIMARY KEY (employee_id);


--
-- Name: employees employees_tab_number_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.employees
    ADD CONSTRAINT employees_tab_number_key UNIQUE (tab_number);


--
-- Name: zones zones_pkey; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.zones
    ADD CONSTRAINT zones_pkey PRIMARY KEY (zone_id);


--
-- Name: zones zones_zone_name_key; Type: CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.zones
    ADD CONSTRAINT zones_zone_name_key UNIQUE (zone_name);


--
-- Name: function_calls function_calls_pkey; Type: CONSTRAINT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.function_calls
    ADD CONSTRAINT function_calls_pkey PRIMARY KEY (call_id);


--
-- Name: login_log login_log_pkey; Type: CONSTRAINT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.login_log
    ADD CONSTRAINT login_log_pkey PRIMARY KEY (log_id);


--
-- Name: row_change_log_archive row_change_log_archive_pkey; Type: CONSTRAINT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.row_change_log_archive
    ADD CONSTRAINT row_change_log_archive_pkey PRIMARY KEY (change_id);


--
-- Name: row_change_log row_change_log_pkey; Type: CONSTRAINT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.row_change_log
    ADD CONSTRAINT row_change_log_pkey PRIMARY KEY (change_id);


--
-- Name: rule_audit rule_audit_pkey; Type: CONSTRAINT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.rule_audit
    ADD CONSTRAINT rule_audit_pkey PRIMARY KEY (audit_id);


--
-- Name: temp_access_log temp_access_log_pkey; Type: CONSTRAINT; Schema: audit; Owner: postgres
--

ALTER TABLE ONLY audit.temp_access_log
    ADD CONSTRAINT temp_access_log_pkey PRIMARY KEY (access_id);


--
-- Name: access_levels access_levels_clearance_rank_key; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.access_levels
    ADD CONSTRAINT access_levels_clearance_rank_key UNIQUE (clearance_rank);


--
-- Name: access_levels access_levels_level_name_key; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.access_levels
    ADD CONSTRAINT access_levels_level_name_key UNIQUE (level_name);


--
-- Name: access_levels access_levels_pkey; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.access_levels
    ADD CONSTRAINT access_levels_pkey PRIMARY KEY (level_id);


--
-- Name: cred_types cred_types_pkey; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.cred_types
    ADD CONSTRAINT cred_types_pkey PRIMARY KEY (cred_type_id);


--
-- Name: cred_types cred_types_type_name_key; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.cred_types
    ADD CONSTRAINT cred_types_type_name_key UNIQUE (type_name);


--
-- Name: deny_reasons deny_reasons_pkey; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.deny_reasons
    ADD CONSTRAINT deny_reasons_pkey PRIMARY KEY (reason_id);


--
-- Name: deny_reasons deny_reasons_reason_name_key; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.deny_reasons
    ADD CONSTRAINT deny_reasons_reason_name_key UNIQUE (reason_name);


--
-- Name: emp_statuses emp_statuses_pkey; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.emp_statuses
    ADD CONSTRAINT emp_statuses_pkey PRIMARY KEY (status_id);


--
-- Name: emp_statuses emp_statuses_status_name_key; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.emp_statuses
    ADD CONSTRAINT emp_statuses_status_name_key UNIQUE (status_name);


--
-- Name: role_segments role_segments_pkey; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.role_segments
    ADD CONSTRAINT role_segments_pkey PRIMARY KEY (role_name, segment_id);


--
-- Name: segments segments_pkey; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.segments
    ADD CONSTRAINT segments_pkey PRIMARY KEY (segment_id);


--
-- Name: segments segments_segment_code_key; Type: CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.segments
    ADD CONSTRAINT segments_segment_code_key UNIQUE (segment_code);


--
-- Name: card_imports card_imports_pkey; Type: CONSTRAINT; Schema: stg; Owner: postgres
--

ALTER TABLE ONLY stg.card_imports
    ADD CONSTRAINT card_imports_pkey PRIMARY KEY (import_id);


--
-- Name: conn_events conn_events_pkey; Type: CONSTRAINT; Schema: stg; Owner: postgres
--

ALTER TABLE ONLY stg.conn_events
    ADD CONSTRAINT conn_events_pkey PRIMARY KEY (event_id);


--
-- Name: idx_access_events_seg_id; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_access_events_seg_id ON app.access_events USING btree (segment_id, event_id);


--
-- Name: idx_access_events_segment_result_time; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_access_events_segment_result_time ON app.access_events USING btree (segment_id, result, event_time) INCLUDE (event_id, door_id);


--
-- Name: idx_access_rules_seg_id; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_access_rules_seg_id ON app.access_rules USING btree (segment_id, rule_id);


--
-- Name: idx_biometric_seg_id; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_biometric_seg_id ON app.biometric_templates USING btree (segment_id, bio_id);


--
-- Name: idx_cred_employee; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_cred_employee ON app.credentials USING btree (employee_id);


--
-- Name: idx_credentials_seg_id; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_credentials_seg_id ON app.credentials USING btree (segment_id, cred_id);


--
-- Name: idx_credentials_segment_active; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_credentials_segment_active ON app.credentials USING btree (segment_id, is_active) INCLUDE (cred_id, expires_at);


--
-- Name: idx_doors_seg_id; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_doors_seg_id ON app.doors USING btree (segment_id, door_id);


--
-- Name: idx_doors_zone; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_doors_zone ON app.doors USING btree (zone_id);


--
-- Name: idx_employees_level; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_employees_level ON app.employees USING btree (level_id);


--
-- Name: idx_employees_seg_id; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_employees_seg_id ON app.employees USING btree (segment_id, employee_id);


--
-- Name: idx_employees_status; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_employees_status ON app.employees USING btree (status_id);


--
-- Name: idx_events_denied; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_events_denied ON app.access_events USING btree (event_time) WHERE ((result)::text = 'отказ'::text);


--
-- Name: idx_events_door_time; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_events_door_time ON app.access_events USING btree (door_id, event_time DESC);


--
-- Name: idx_events_emp_time; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_events_emp_time ON app.access_events USING btree (employee_id, event_time DESC);


--
-- Name: idx_rules_zone; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_rules_zone ON app.access_rules USING btree (zone_id);


--
-- Name: idx_zones_level; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_zones_level ON app.zones USING btree (required_level_id);


--
-- Name: idx_zones_seg_id; Type: INDEX; Schema: app; Owner: app_owner
--

CREATE INDEX idx_zones_seg_id ON app.zones USING btree (segment_id, zone_id);


--
-- Name: idx_fcalls_failed; Type: INDEX; Schema: audit; Owner: postgres
--

CREATE INDEX idx_fcalls_failed ON audit.function_calls USING btree (call_time) WHERE (NOT success);


--
-- Name: idx_fcalls_name_time; Type: INDEX; Schema: audit; Owner: postgres
--

CREATE INDEX idx_fcalls_name_time ON audit.function_calls USING btree (function_name, call_time DESC);


--
-- Name: idx_login_user_time; Type: INDEX; Schema: audit; Owner: postgres
--

CREATE INDEX idx_login_user_time ON audit.login_log USING btree (username, login_time DESC);


--
-- Name: idx_row_change_log_archive_changed_at; Type: INDEX; Schema: audit; Owner: postgres
--

CREATE INDEX idx_row_change_log_archive_changed_at ON audit.row_change_log_archive USING btree (changed_at);


--
-- Name: idx_row_change_log_changed_at; Type: INDEX; Schema: audit; Owner: postgres
--

CREATE INDEX idx_row_change_log_changed_at ON audit.row_change_log USING btree (changed_at);


--
-- Name: idx_ruleaudit_rule; Type: INDEX; Schema: audit; Owner: postgres
--

CREATE INDEX idx_ruleaudit_rule ON audit.rule_audit USING btree (rule_id, changed_at DESC);


--
-- Name: idx_conn_unprocessed; Type: INDEX; Schema: stg; Owner: postgres
--

CREATE INDEX idx_conn_unprocessed ON stg.conn_events USING btree (connected_at) WHERE (NOT is_processed);


--
-- Name: access_rules trg_audit_access_rules_changes; Type: TRIGGER; Schema: app; Owner: app_owner
--

CREATE TRIGGER trg_audit_access_rules_changes AFTER DELETE OR UPDATE ON app.access_rules FOR EACH ROW EXECUTE FUNCTION audit.trg_audit_access_rules();


--
-- Name: credentials trg_audit_credentials_changes; Type: TRIGGER; Schema: app; Owner: app_owner
--

CREATE TRIGGER trg_audit_credentials_changes AFTER DELETE OR UPDATE ON app.credentials FOR EACH ROW EXECUTE FUNCTION audit.trg_audit_credentials();


--
-- Name: employees trg_audit_employees_changes; Type: TRIGGER; Schema: app; Owner: app_owner
--

CREATE TRIGGER trg_audit_employees_changes AFTER DELETE OR UPDATE ON app.employees FOR EACH ROW EXECUTE FUNCTION audit.trg_audit_employees();


--
-- Name: credentials trg_enforce_temp_delete_credentials; Type: TRIGGER; Schema: app; Owner: app_owner
--

CREATE TRIGGER trg_enforce_temp_delete_credentials BEFORE DELETE ON app.credentials FOR EACH ROW EXECUTE FUNCTION app.trg_check_temp_delete_privilege();


--
-- Name: access_rules trg_rule_audit; Type: TRIGGER; Schema: app; Owner: app_owner
--

CREATE TRIGGER trg_rule_audit AFTER INSERT OR DELETE OR UPDATE ON app.access_rules FOR EACH ROW EXECUTE FUNCTION audit.fn_rule_audit();


--
-- Name: conn_events trg_login_log; Type: TRIGGER; Schema: stg; Owner: postgres
--

CREATE TRIGGER trg_login_log BEFORE INSERT ON stg.conn_events FOR EACH ROW EXECUTE FUNCTION audit.fn_login_log();


--
-- Name: access_events access_events_cred_type_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_events
    ADD CONSTRAINT access_events_cred_type_id_fkey FOREIGN KEY (cred_type_id) REFERENCES ref.cred_types(cred_type_id);


--
-- Name: access_events access_events_door_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_events
    ADD CONSTRAINT access_events_door_id_fkey FOREIGN KEY (door_id) REFERENCES app.doors(door_id);


--
-- Name: access_events access_events_employee_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_events
    ADD CONSTRAINT access_events_employee_id_fkey FOREIGN KEY (employee_id) REFERENCES app.employees(employee_id) ON DELETE SET NULL;


--
-- Name: access_events access_events_reason_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_events
    ADD CONSTRAINT access_events_reason_id_fkey FOREIGN KEY (reason_id) REFERENCES ref.deny_reasons(reason_id);


--
-- Name: access_rules access_rules_employee_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_rules
    ADD CONSTRAINT access_rules_employee_id_fkey FOREIGN KEY (employee_id) REFERENCES app.employees(employee_id) ON DELETE CASCADE;


--
-- Name: access_rules access_rules_zone_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_rules
    ADD CONSTRAINT access_rules_zone_id_fkey FOREIGN KEY (zone_id) REFERENCES app.zones(zone_id);


--
-- Name: biometric_templates biometric_templates_cred_type_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.biometric_templates
    ADD CONSTRAINT biometric_templates_cred_type_id_fkey FOREIGN KEY (cred_type_id) REFERENCES ref.cred_types(cred_type_id);


--
-- Name: biometric_templates biometric_templates_employee_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.biometric_templates
    ADD CONSTRAINT biometric_templates_employee_id_fkey FOREIGN KEY (employee_id) REFERENCES app.employees(employee_id) ON DELETE CASCADE;


--
-- Name: credentials credentials_cred_type_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.credentials
    ADD CONSTRAINT credentials_cred_type_id_fkey FOREIGN KEY (cred_type_id) REFERENCES ref.cred_types(cred_type_id);


--
-- Name: credentials credentials_employee_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.credentials
    ADD CONSTRAINT credentials_employee_id_fkey FOREIGN KEY (employee_id) REFERENCES app.employees(employee_id) ON DELETE CASCADE;


--
-- Name: doors doors_zone_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.doors
    ADD CONSTRAINT doors_zone_id_fkey FOREIGN KEY (zone_id) REFERENCES app.zones(zone_id);


--
-- Name: employees employees_level_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.employees
    ADD CONSTRAINT employees_level_id_fkey FOREIGN KEY (level_id) REFERENCES ref.access_levels(level_id);


--
-- Name: employees employees_status_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.employees
    ADD CONSTRAINT employees_status_id_fkey FOREIGN KEY (status_id) REFERENCES ref.emp_statuses(status_id);


--
-- Name: access_events fk_access_events_segment; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_events
    ADD CONSTRAINT fk_access_events_segment FOREIGN KEY (segment_id) REFERENCES ref.segments(segment_id);


--
-- Name: access_rules fk_access_rules_segment; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.access_rules
    ADD CONSTRAINT fk_access_rules_segment FOREIGN KEY (segment_id) REFERENCES ref.segments(segment_id);


--
-- Name: biometric_templates fk_biometric_segment; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.biometric_templates
    ADD CONSTRAINT fk_biometric_segment FOREIGN KEY (segment_id) REFERENCES ref.segments(segment_id);


--
-- Name: credentials fk_credentials_segment; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.credentials
    ADD CONSTRAINT fk_credentials_segment FOREIGN KEY (segment_id) REFERENCES ref.segments(segment_id);


--
-- Name: doors fk_doors_segment; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.doors
    ADD CONSTRAINT fk_doors_segment FOREIGN KEY (segment_id) REFERENCES ref.segments(segment_id);


--
-- Name: employees fk_employees_segment; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.employees
    ADD CONSTRAINT fk_employees_segment FOREIGN KEY (segment_id) REFERENCES ref.segments(segment_id);


--
-- Name: zones fk_zones_segment; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.zones
    ADD CONSTRAINT fk_zones_segment FOREIGN KEY (segment_id) REFERENCES ref.segments(segment_id);


--
-- Name: zones zones_required_level_id_fkey; Type: FK CONSTRAINT; Schema: app; Owner: app_owner
--

ALTER TABLE ONLY app.zones
    ADD CONSTRAINT zones_required_level_id_fkey FOREIGN KEY (required_level_id) REFERENCES ref.access_levels(level_id);


--
-- Name: role_segments role_segments_segment_id_fkey; Type: FK CONSTRAINT; Schema: ref; Owner: postgres
--

ALTER TABLE ONLY ref.role_segments
    ADD CONSTRAINT role_segments_segment_id_fkey FOREIGN KEY (segment_id) REFERENCES ref.segments(segment_id) ON DELETE CASCADE;


--
-- Name: access_events; Type: ROW SECURITY; Schema: app; Owner: app_owner
--

ALTER TABLE app.access_events ENABLE ROW LEVEL SECURITY;

--
-- Name: access_events access_events_delete_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY access_events_delete_policy ON app.access_events FOR DELETE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: access_events access_events_insert_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY access_events_insert_policy ON app.access_events FOR INSERT TO app_writer, app_owner, dml_admin WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: access_events access_events_select_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY access_events_select_policy ON app.access_events FOR SELECT TO app_reader, app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: access_events access_events_update_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY access_events_update_policy ON app.access_events FOR UPDATE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER)))))) WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: access_rules; Type: ROW SECURITY; Schema: app; Owner: app_owner
--

ALTER TABLE app.access_rules ENABLE ROW LEVEL SECURITY;

--
-- Name: access_rules access_rules_delete_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY access_rules_delete_policy ON app.access_rules FOR DELETE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: access_rules access_rules_insert_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY access_rules_insert_policy ON app.access_rules FOR INSERT TO app_writer, app_owner, dml_admin WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: access_rules access_rules_select_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY access_rules_select_policy ON app.access_rules FOR SELECT TO app_reader, app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: access_rules access_rules_update_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY access_rules_update_policy ON app.access_rules FOR UPDATE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER)))))) WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: biometric_templates biometric_delete_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY biometric_delete_policy ON app.biometric_templates FOR DELETE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: biometric_templates biometric_insert_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY biometric_insert_policy ON app.biometric_templates FOR INSERT TO app_writer, app_owner, dml_admin WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: biometric_templates biometric_select_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY biometric_select_policy ON app.biometric_templates FOR SELECT TO app_reader, app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: biometric_templates; Type: ROW SECURITY; Schema: app; Owner: app_owner
--

ALTER TABLE app.biometric_templates ENABLE ROW LEVEL SECURITY;

--
-- Name: biometric_templates biometric_update_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY biometric_update_policy ON app.biometric_templates FOR UPDATE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER)))))) WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: credentials; Type: ROW SECURITY; Schema: app; Owner: app_owner
--

ALTER TABLE app.credentials ENABLE ROW LEVEL SECURITY;

--
-- Name: credentials credentials_delete_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY credentials_delete_policy ON app.credentials FOR DELETE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: credentials credentials_insert_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY credentials_insert_policy ON app.credentials FOR INSERT TO app_writer, app_owner, dml_admin WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: credentials credentials_select_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY credentials_select_policy ON app.credentials FOR SELECT TO app_reader, app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: credentials credentials_update_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY credentials_update_policy ON app.credentials FOR UPDATE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER)))))) WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: doors; Type: ROW SECURITY; Schema: app; Owner: app_owner
--

ALTER TABLE app.doors ENABLE ROW LEVEL SECURITY;

--
-- Name: doors doors_delete_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY doors_delete_policy ON app.doors FOR DELETE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: doors doors_insert_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY doors_insert_policy ON app.doors FOR INSERT TO app_writer, app_owner, dml_admin WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: doors doors_select_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY doors_select_policy ON app.doors FOR SELECT TO app_reader, app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: doors doors_update_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY doors_update_policy ON app.doors FOR UPDATE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER)))))) WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: employees; Type: ROW SECURITY; Schema: app; Owner: app_owner
--

ALTER TABLE app.employees ENABLE ROW LEVEL SECURITY;

--
-- Name: employees employees_delete_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY employees_delete_policy ON app.employees FOR DELETE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: employees employees_insert_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY employees_insert_policy ON app.employees FOR INSERT TO app_writer, app_owner, dml_admin WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: employees employees_select_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY employees_select_policy ON app.employees FOR SELECT TO app_reader, app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: employees employees_update_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY employees_update_policy ON app.employees FOR UPDATE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER)))))) WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: zones; Type: ROW SECURITY; Schema: app; Owner: app_owner
--

ALTER TABLE app.zones ENABLE ROW LEVEL SECURITY;

--
-- Name: zones zones_delete_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY zones_delete_policy ON app.zones FOR DELETE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: zones zones_insert_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY zones_insert_policy ON app.zones FOR INSERT TO app_writer, app_owner, dml_admin WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: zones zones_select_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY zones_select_policy ON app.zones FOR SELECT TO app_reader, app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: zones zones_update_policy; Type: POLICY; Schema: app; Owner: app_owner
--

CREATE POLICY zones_update_policy ON app.zones FOR UPDATE TO app_writer, app_owner, dml_admin USING ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER)))))) WITH CHECK ((((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NOT NULL) AND (segment_id = (NULLIF(current_setting('app.segment_id'::text, true), ''::text))::integer)) OR ((NULLIF(current_setting('app.segment_id'::text, true), ''::text) IS NULL) AND (segment_id IN ( SELECT rs.segment_id
   FROM ref.role_segments rs
  WHERE ((rs.role_name)::text = CURRENT_USER))))));


--
-- Name: SCHEMA app; Type: ACL; Schema: -; Owner: postgres
--

GRANT USAGE ON SCHEMA app TO app_reader;
GRANT USAGE ON SCHEMA app TO dml_admin;
GRANT ALL ON SCHEMA app TO ddl_admin;
GRANT USAGE ON SCHEMA app TO func_owner;


--
-- Name: SCHEMA audit; Type: ACL; Schema: -; Owner: postgres
--

GRANT USAGE ON SCHEMA audit TO auditor;
GRANT USAGE ON SCHEMA audit TO func_owner;


--
-- Name: SCHEMA public; Type: ACL; Schema: -; Owner: pg_database_owner
--

REVOKE USAGE ON SCHEMA public FROM PUBLIC;


--
-- Name: SCHEMA ref; Type: ACL; Schema: -; Owner: postgres
--

GRANT USAGE ON SCHEMA ref TO app_reader;
GRANT USAGE ON SCHEMA ref TO dml_admin;
GRANT ALL ON SCHEMA ref TO ddl_admin;
GRANT USAGE ON SCHEMA ref TO func_owner;


--
-- Name: SCHEMA stg; Type: ACL; Schema: -; Owner: postgres
--

GRANT USAGE ON SCHEMA stg TO app_writer;
GRANT USAGE ON SCHEMA stg TO dml_admin;
GRANT ALL ON SCHEMA stg TO ddl_admin;
GRANT USAGE ON SCHEMA stg TO auditor;
GRANT USAGE ON SCHEMA stg TO security_admin;
GRANT USAGE ON SCHEMA stg TO login_reader;
GRANT USAGE ON SCHEMA stg TO login_writer;
GRANT USAGE ON SCHEMA stg TO login_owner;
GRANT USAGE ON SCHEMA stg TO login_auditor;
GRANT USAGE ON SCHEMA stg TO login_ddl;
GRANT USAGE ON SCHEMA stg TO login_dml;
GRANT USAGE ON SCHEMA stg TO login_sec;
GRANT USAGE ON SCHEMA stg TO app_reader;
GRANT USAGE ON SCHEMA stg TO app_owner;


--
-- Name: FUNCTION grant_access_right(p_employee_id integer, p_zone_id integer, p_valid_to date); Type: ACL; Schema: app; Owner: func_owner
--

REVOKE ALL ON FUNCTION app.grant_access_right(p_employee_id integer, p_zone_id integer, p_valid_to date) FROM PUBLIC;
GRANT ALL ON FUNCTION app.grant_access_right(p_employee_id integer, p_zone_id integer, p_valid_to date) TO app_writer;
GRANT ALL ON FUNCTION app.grant_access_right(p_employee_id integer, p_zone_id integer, p_valid_to date) TO app_owner;


--
-- Name: FUNCTION process_access_attempt(p_door_id integer, p_cred_hash character varying, p_cred_type_id integer, p_direction character varying); Type: ACL; Schema: app; Owner: func_owner
--

REVOKE ALL ON FUNCTION app.process_access_attempt(p_door_id integer, p_cred_hash character varying, p_cred_type_id integer, p_direction character varying) FROM PUBLIC;
GRANT ALL ON FUNCTION app.process_access_attempt(p_door_id integer, p_cred_hash character varying, p_cred_type_id integer, p_direction character varying) TO app_reader;
GRANT ALL ON FUNCTION app.process_access_attempt(p_door_id integer, p_cred_hash character varying, p_cred_type_id integer, p_direction character varying) TO app_writer;
GRANT ALL ON FUNCTION app.process_access_attempt(p_door_id integer, p_cred_hash character varying, p_cred_type_id integer, p_direction character varying) TO app_owner;


--
-- Name: FUNCTION request_temp_privilege(operation_name text, duration_min integer); Type: ACL; Schema: app; Owner: postgres
--

REVOKE ALL ON FUNCTION app.request_temp_privilege(operation_name text, duration_min integer) FROM PUBLIC;
GRANT ALL ON FUNCTION app.request_temp_privilege(operation_name text, duration_min integer) TO app_writer;


--
-- Name: FUNCTION set_employee_status(p_employee_id integer, p_new_status_id integer, p_reason text); Type: ACL; Schema: app; Owner: func_owner
--

REVOKE ALL ON FUNCTION app.set_employee_status(p_employee_id integer, p_new_status_id integer, p_reason text) FROM PUBLIC;
GRANT ALL ON FUNCTION app.set_employee_status(p_employee_id integer, p_new_status_id integer, p_reason text) TO app_writer;
GRANT ALL ON FUNCTION app.set_employee_status(p_employee_id integer, p_new_status_id integer, p_reason text) TO app_owner;


--
-- Name: FUNCTION set_session_ctx(p_segment_id integer, p_actor_id text); Type: ACL; Schema: app; Owner: postgres
--

REVOKE ALL ON FUNCTION app.set_session_ctx(p_segment_id integer, p_actor_id text) FROM PUBLIC;
GRANT ALL ON FUNCTION app.set_session_ctx(p_segment_id integer, p_actor_id text) TO app_reader;
GRANT ALL ON FUNCTION app.set_session_ctx(p_segment_id integer, p_actor_id text) TO app_writer;
GRANT ALL ON FUNCTION app.set_session_ctx(p_segment_id integer, p_actor_id text) TO app_owner;
GRANT ALL ON FUNCTION app.set_session_ctx(p_segment_id integer, p_actor_id text) TO dml_admin;


--
-- Name: FUNCTION trg_check_temp_delete_privilege(); Type: ACL; Schema: app; Owner: postgres
--

REVOKE ALL ON FUNCTION app.trg_check_temp_delete_privilege() FROM PUBLIC;


--
-- Name: FUNCTION backup_audit_logs(days_interval integer); Type: ACL; Schema: audit; Owner: postgres
--

REVOKE ALL ON FUNCTION audit.backup_audit_logs(days_interval integer) FROM PUBLIC;
GRANT ALL ON FUNCTION audit.backup_audit_logs(days_interval integer) TO auditor;


--
-- Name: FUNCTION fn_login_log(); Type: ACL; Schema: audit; Owner: postgres
--

REVOKE ALL ON FUNCTION audit.fn_login_log() FROM PUBLIC;


--
-- Name: FUNCTION fn_rule_audit(); Type: ACL; Schema: audit; Owner: postgres
--

REVOKE ALL ON FUNCTION audit.fn_rule_audit() FROM PUBLIC;


--
-- Name: FUNCTION log_function_call(p_name text, p_params jsonb, p_success boolean, p_message text); Type: ACL; Schema: audit; Owner: func_owner
--

REVOKE ALL ON FUNCTION audit.log_function_call(p_name text, p_params jsonb, p_success boolean, p_message text) FROM PUBLIC;


--
-- Name: FUNCTION trg_audit_access_rules(); Type: ACL; Schema: audit; Owner: postgres
--

REVOKE ALL ON FUNCTION audit.trg_audit_access_rules() FROM PUBLIC;


--
-- Name: FUNCTION trg_audit_credentials(); Type: ACL; Schema: audit; Owner: postgres
--

REVOKE ALL ON FUNCTION audit.trg_audit_credentials() FROM PUBLIC;


--
-- Name: FUNCTION trg_audit_employees(); Type: ACL; Schema: audit; Owner: postgres
--

REVOKE ALL ON FUNCTION audit.trg_audit_employees() FROM PUBLIC;


--
-- Name: TABLE access_events; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT ON TABLE app.access_events TO app_reader;
GRANT SELECT ON TABLE app.access_events TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.access_events TO dml_admin;
GRANT SELECT,INSERT ON TABLE app.access_events TO func_owner;


--
-- Name: SEQUENCE access_events_event_id_seq; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,USAGE ON SEQUENCE app.access_events_event_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE app.access_events_event_id_seq TO dml_admin;
GRANT USAGE ON SEQUENCE app.access_events_event_id_seq TO func_owner;


--
-- Name: TABLE access_rules; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT ON TABLE app.access_rules TO app_reader;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.access_rules TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.access_rules TO dml_admin;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.access_rules TO func_owner;


--
-- Name: SEQUENCE access_rules_rule_id_seq; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,USAGE ON SEQUENCE app.access_rules_rule_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE app.access_rules_rule_id_seq TO dml_admin;
GRANT USAGE ON SEQUENCE app.access_rules_rule_id_seq TO func_owner;


--
-- Name: TABLE biometric_templates; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.biometric_templates TO app_writer;
GRANT DELETE ON TABLE app.biometric_templates TO dml_admin;


--
-- Name: COLUMN biometric_templates.bio_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(bio_id) ON TABLE app.biometric_templates TO dml_admin;


--
-- Name: COLUMN biometric_templates.employee_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(employee_id) ON TABLE app.biometric_templates TO dml_admin;


--
-- Name: COLUMN biometric_templates.cred_type_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(cred_type_id) ON TABLE app.biometric_templates TO dml_admin;


--
-- Name: COLUMN biometric_templates.algorithm; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(algorithm) ON TABLE app.biometric_templates TO dml_admin;


--
-- Name: COLUMN biometric_templates.quality_score; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(quality_score) ON TABLE app.biometric_templates TO dml_admin;


--
-- Name: COLUMN biometric_templates.enrolled_at; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(enrolled_at) ON TABLE app.biometric_templates TO dml_admin;


--
-- Name: SEQUENCE biometric_templates_bio_id_seq; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,USAGE ON SEQUENCE app.biometric_templates_bio_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE app.biometric_templates_bio_id_seq TO dml_admin;


--
-- Name: TABLE credentials; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.credentials TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.credentials TO dml_admin;
GRANT SELECT,UPDATE ON TABLE app.credentials TO func_owner;


--
-- Name: COLUMN credentials.cred_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(cred_id) ON TABLE app.credentials TO app_reader;


--
-- Name: COLUMN credentials.employee_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(employee_id) ON TABLE app.credentials TO app_reader;


--
-- Name: COLUMN credentials.cred_type_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(cred_type_id) ON TABLE app.credentials TO app_reader;


--
-- Name: COLUMN credentials.issued_at; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(issued_at) ON TABLE app.credentials TO app_reader;


--
-- Name: COLUMN credentials.expires_at; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(expires_at) ON TABLE app.credentials TO app_reader;


--
-- Name: COLUMN credentials.is_active; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(is_active) ON TABLE app.credentials TO app_reader;


--
-- Name: COLUMN credentials.segment_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(segment_id) ON TABLE app.credentials TO app_reader;


--
-- Name: SEQUENCE credentials_cred_id_seq; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,USAGE ON SEQUENCE app.credentials_cred_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE app.credentials_cred_id_seq TO dml_admin;


--
-- Name: TABLE doors; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT ON TABLE app.doors TO app_reader;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.doors TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.doors TO dml_admin;
GRANT SELECT ON TABLE app.doors TO func_owner;


--
-- Name: SEQUENCE doors_door_id_seq; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,USAGE ON SEQUENCE app.doors_door_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE app.doors_door_id_seq TO dml_admin;


--
-- Name: TABLE employees; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.employees TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.employees TO dml_admin;
GRANT SELECT ON TABLE app.employees TO func_owner;


--
-- Name: COLUMN employees.employee_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(employee_id) ON TABLE app.employees TO app_reader;


--
-- Name: COLUMN employees.tab_number; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(tab_number) ON TABLE app.employees TO app_reader;


--
-- Name: COLUMN employees.last_name; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(last_name) ON TABLE app.employees TO app_reader;


--
-- Name: COLUMN employees.first_name; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(first_name) ON TABLE app.employees TO app_reader;


--
-- Name: COLUMN employees.middle_name; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(middle_name) ON TABLE app.employees TO app_reader;


--
-- Name: COLUMN employees.status_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(status_id) ON TABLE app.employees TO app_reader;
GRANT UPDATE(status_id) ON TABLE app.employees TO func_owner;


--
-- Name: COLUMN employees.level_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(level_id) ON TABLE app.employees TO app_reader;


--
-- Name: COLUMN employees.hired_at; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(hired_at) ON TABLE app.employees TO app_reader;


--
-- Name: COLUMN employees.segment_id; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT(segment_id) ON TABLE app.employees TO app_reader;


--
-- Name: SEQUENCE employees_employee_id_seq; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,USAGE ON SEQUENCE app.employees_employee_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE app.employees_employee_id_seq TO dml_admin;


--
-- Name: TABLE segments; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT ON TABLE ref.segments TO app_reader;
GRANT SELECT ON TABLE ref.segments TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE ref.segments TO app_owner;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE ref.segments TO dml_admin;


--
-- Name: TABLE v_access_events_summary; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT ON TABLE app.v_access_events_summary TO app_reader;
GRANT SELECT ON TABLE app.v_access_events_summary TO app_writer;


--
-- Name: TABLE v_active_employees; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT ON TABLE app.v_active_employees TO app_reader;
GRANT SELECT,INSERT,UPDATE ON TABLE app.v_active_employees TO app_writer;
GRANT SELECT,INSERT,UPDATE ON TABLE app.v_active_employees TO dml_admin;


--
-- Name: TABLE zones; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT ON TABLE app.zones TO app_reader;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.zones TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE app.zones TO dml_admin;
GRANT SELECT ON TABLE app.zones TO func_owner;


--
-- Name: SEQUENCE zones_zone_id_seq; Type: ACL; Schema: app; Owner: app_owner
--

GRANT SELECT,USAGE ON SEQUENCE app.zones_zone_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE app.zones_zone_id_seq TO dml_admin;


--
-- Name: TABLE function_calls; Type: ACL; Schema: audit; Owner: postgres
--

GRANT SELECT ON TABLE audit.function_calls TO auditor;
GRANT INSERT ON TABLE audit.function_calls TO func_owner;


--
-- Name: SEQUENCE function_calls_call_id_seq; Type: ACL; Schema: audit; Owner: postgres
--

GRANT USAGE ON SEQUENCE audit.function_calls_call_id_seq TO func_owner;


--
-- Name: TABLE login_log; Type: ACL; Schema: audit; Owner: postgres
--

GRANT SELECT ON TABLE audit.login_log TO auditor;


--
-- Name: TABLE row_change_log; Type: ACL; Schema: audit; Owner: postgres
--

GRANT SELECT ON TABLE audit.row_change_log TO auditor;


--
-- Name: TABLE row_change_log_archive; Type: ACL; Schema: audit; Owner: postgres
--

GRANT SELECT ON TABLE audit.row_change_log_archive TO auditor;


--
-- Name: SEQUENCE row_change_log_change_id_seq; Type: ACL; Schema: audit; Owner: postgres
--

GRANT SELECT ON SEQUENCE audit.row_change_log_change_id_seq TO auditor;


--
-- Name: TABLE rule_audit; Type: ACL; Schema: audit; Owner: postgres
--

GRANT SELECT ON TABLE audit.rule_audit TO auditor;


--
-- Name: TABLE temp_access_log; Type: ACL; Schema: audit; Owner: postgres
--

GRANT SELECT ON TABLE audit.temp_access_log TO auditor;


--
-- Name: SEQUENCE temp_access_log_access_id_seq; Type: ACL; Schema: audit; Owner: postgres
--

GRANT SELECT ON SEQUENCE audit.temp_access_log_access_id_seq TO auditor;


--
-- Name: TABLE access_levels; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT ON TABLE ref.access_levels TO app_reader;
GRANT INSERT,DELETE,UPDATE ON TABLE ref.access_levels TO app_owner;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE ref.access_levels TO dml_admin;
GRANT SELECT ON TABLE ref.access_levels TO func_owner;


--
-- Name: SEQUENCE access_levels_level_id_seq; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE ref.access_levels_level_id_seq TO app_owner;
GRANT SELECT,USAGE ON SEQUENCE ref.access_levels_level_id_seq TO dml_admin;


--
-- Name: TABLE cred_types; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT ON TABLE ref.cred_types TO app_reader;
GRANT INSERT,DELETE,UPDATE ON TABLE ref.cred_types TO app_owner;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE ref.cred_types TO dml_admin;
GRANT SELECT ON TABLE ref.cred_types TO func_owner;


--
-- Name: SEQUENCE cred_types_cred_type_id_seq; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE ref.cred_types_cred_type_id_seq TO app_owner;
GRANT SELECT,USAGE ON SEQUENCE ref.cred_types_cred_type_id_seq TO dml_admin;


--
-- Name: TABLE deny_reasons; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT ON TABLE ref.deny_reasons TO app_reader;
GRANT INSERT,DELETE,UPDATE ON TABLE ref.deny_reasons TO app_owner;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE ref.deny_reasons TO dml_admin;
GRANT SELECT ON TABLE ref.deny_reasons TO func_owner;


--
-- Name: SEQUENCE deny_reasons_reason_id_seq; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE ref.deny_reasons_reason_id_seq TO app_owner;
GRANT SELECT,USAGE ON SEQUENCE ref.deny_reasons_reason_id_seq TO dml_admin;


--
-- Name: TABLE emp_statuses; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT ON TABLE ref.emp_statuses TO app_reader;
GRANT INSERT,DELETE,UPDATE ON TABLE ref.emp_statuses TO app_owner;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE ref.emp_statuses TO dml_admin;
GRANT SELECT ON TABLE ref.emp_statuses TO func_owner;


--
-- Name: SEQUENCE emp_statuses_status_id_seq; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE ref.emp_statuses_status_id_seq TO app_owner;
GRANT SELECT,USAGE ON SEQUENCE ref.emp_statuses_status_id_seq TO dml_admin;


--
-- Name: TABLE role_segments; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT ON TABLE ref.role_segments TO app_reader;
GRANT SELECT ON TABLE ref.role_segments TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE ref.role_segments TO app_owner;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE ref.role_segments TO dml_admin;


--
-- Name: SEQUENCE segments_segment_id_seq; Type: ACL; Schema: ref; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE ref.segments_segment_id_seq TO app_owner;
GRANT SELECT,USAGE ON SEQUENCE ref.segments_segment_id_seq TO dml_admin;


--
-- Name: TABLE card_imports; Type: ACL; Schema: stg; Owner: postgres
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE stg.card_imports TO app_writer;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE stg.card_imports TO dml_admin;


--
-- Name: SEQUENCE card_imports_import_id_seq; Type: ACL; Schema: stg; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE stg.card_imports_import_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE stg.card_imports_import_id_seq TO dml_admin;


--
-- Name: TABLE conn_events; Type: ACL; Schema: stg; Owner: postgres
--

GRANT SELECT,DELETE ON TABLE stg.conn_events TO dml_admin;


--
-- Name: COLUMN conn_events.client_version; Type: ACL; Schema: stg; Owner: postgres
--

GRANT INSERT(client_version) ON TABLE stg.conn_events TO app_reader;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO app_writer;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO app_owner;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO auditor;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO ddl_admin;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO dml_admin;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO security_admin;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO login_reader;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO login_writer;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO login_owner;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO login_auditor;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO login_ddl;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO login_dml;
GRANT INSERT(client_version) ON TABLE stg.conn_events TO login_sec;


--
-- Name: COLUMN conn_events.is_processed; Type: ACL; Schema: stg; Owner: postgres
--

GRANT UPDATE(is_processed) ON TABLE stg.conn_events TO dml_admin;


--
-- Name: SEQUENCE conn_events_event_id_seq; Type: ACL; Schema: stg; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE stg.conn_events_event_id_seq TO app_writer;
GRANT SELECT,USAGE ON SEQUENCE stg.conn_events_event_id_seq TO dml_admin;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO app_reader;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO app_owner;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO auditor;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO ddl_admin;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO security_admin;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO login_reader;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO login_writer;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO login_owner;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO login_auditor;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO login_ddl;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO login_dml;
GRANT USAGE ON SEQUENCE stg.conn_events_event_id_seq TO login_sec;


--
-- Name: DEFAULT PRIVILEGES FOR SEQUENCES; Type: DEFAULT ACL; Schema: app; Owner: ddl_admin
--

ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA app GRANT SELECT,USAGE ON SEQUENCES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA app GRANT SELECT,USAGE ON SEQUENCES TO app_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA app GRANT SELECT,USAGE ON SEQUENCES TO dml_admin;


--
-- Name: DEFAULT PRIVILEGES FOR TABLES; Type: DEFAULT ACL; Schema: app; Owner: ddl_admin
--

ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA app GRANT SELECT,INSERT,DELETE,UPDATE ON TABLES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA app GRANT ALL ON TABLES TO app_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA app GRANT SELECT,INSERT,DELETE,UPDATE ON TABLES TO dml_admin;


--
-- Name: DEFAULT PRIVILEGES FOR TABLES; Type: DEFAULT ACL; Schema: audit; Owner: postgres
--

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit GRANT SELECT ON TABLES TO auditor;


--
-- Name: DEFAULT PRIVILEGES FOR SEQUENCES; Type: DEFAULT ACL; Schema: ref; Owner: ddl_admin
--

ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA ref GRANT SELECT,USAGE ON SEQUENCES TO app_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA ref GRANT SELECT,USAGE ON SEQUENCES TO dml_admin;


--
-- Name: DEFAULT PRIVILEGES FOR TABLES; Type: DEFAULT ACL; Schema: ref; Owner: ddl_admin
--

ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA ref GRANT SELECT ON TABLES TO app_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA ref GRANT INSERT,DELETE,UPDATE ON TABLES TO app_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA ref GRANT INSERT,DELETE,UPDATE ON TABLES TO dml_admin;


--
-- Name: DEFAULT PRIVILEGES FOR SEQUENCES; Type: DEFAULT ACL; Schema: stg; Owner: ddl_admin
--

ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA stg GRANT SELECT,USAGE ON SEQUENCES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA stg GRANT SELECT,USAGE ON SEQUENCES TO dml_admin;


--
-- Name: DEFAULT PRIVILEGES FOR TABLES; Type: DEFAULT ACL; Schema: stg; Owner: ddl_admin
--

ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA stg GRANT SELECT,INSERT,DELETE,UPDATE ON TABLES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA stg GRANT SELECT,INSERT,DELETE,UPDATE ON TABLES TO dml_admin;


--
-- Name: DEFAULT PRIVILEGES FOR FUNCTIONS; Type: DEFAULT ACL; Schema: -; Owner: postgres
--

ALTER DEFAULT PRIVILEGES FOR ROLE postgres REVOKE ALL ON FUNCTIONS FROM PUBLIC;


--
-- PostgreSQL database dump complete
--

\unrestrict 3JXWLba7nZRjyBtZroa58mIr254C2UXt3NkxXBrxErKySRn6WF6lbfTtoP6S71S

