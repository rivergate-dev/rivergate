-- Install on the PostgreSQL credential target as a target DBA.
-- Set these psql variables to the target database, non-login base role, and
-- Rivergate's dedicated provider login role before running this file.
-- The base role must contain only the application privileges lease users need.

\set ON_ERROR_STOP on

CREATE ROLE rivergate_dynamic_owner NOLOGIN CREATEROLE;
CREATE ROLE rivergate_dynamic_client LOGIN;
\password rivergate_dynamic_client
GRANT pg_signal_backend TO rivergate_dynamic_owner;
GRANT :"base_role" TO rivergate_dynamic_owner WITH ADMIN OPTION;
GRANT CONNECT ON DATABASE :"target_database" TO :"base_role";
GRANT CONNECT ON DATABASE :"target_database" TO rivergate_dynamic_client;

CREATE SCHEMA rivergate_dynamic AUTHORIZATION rivergate_dynamic_owner;
REVOKE ALL ON SCHEMA rivergate_dynamic FROM PUBLIC;

CREATE TABLE rivergate_dynamic.provider_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    base_role NAME NOT NULL
);
ALTER TABLE rivergate_dynamic.provider_settings OWNER TO rivergate_dynamic_owner;
REVOKE ALL ON rivergate_dynamic.provider_settings FROM PUBLIC;
INSERT INTO rivergate_dynamic.provider_settings (singleton, base_role)
VALUES (TRUE, :'base_role'::NAME);

CREATE FUNCTION rivergate_dynamic.issue_lease(p_role_name TEXT, p_password TEXT, p_expires_at TIMESTAMPTZ)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    configured_base_role NAME;
    base_role_flags RECORD;
    role_flags RECORD;
BEGIN
    IF p_role_name !~ '^rg_[0-9a-f]{32}$'
       OR p_password !~ '^[A-Za-z0-9_-]{43,128}$'
       OR p_expires_at <= clock_timestamp()
       OR p_expires_at > clock_timestamp() + INTERVAL '24 hours' THEN
        RAISE EXCEPTION 'invalid dynamic credential request';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_role_name, 0));
    SELECT base_role INTO STRICT configured_base_role
      FROM rivergate_dynamic.provider_settings WHERE singleton;
    SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
      INTO base_role_flags FROM pg_catalog.pg_roles WHERE rolname = configured_base_role;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'configured base role is unavailable';
    END IF;
    IF base_role_flags.rolcanlogin OR base_role_flags.rolsuper
       OR base_role_flags.rolcreatedb OR base_role_flags.rolcreaterole
       OR base_role_flags.rolreplication OR base_role_flags.rolbypassrls THEN
        RAISE EXCEPTION 'configured base role is not restricted';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members membership
        WHERE membership.member = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = configured_base_role)
    ) THEN
        RAISE EXCEPTION 'configured base role inherits another role';
    END IF;
    SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
      INTO role_flags FROM pg_catalog.pg_roles WHERE rolname = p_role_name;
    IF NOT FOUND THEN
        EXECUTE format(
            'CREATE ROLE %I LOGIN INHERIT PASSWORD %L VALID UNTIL %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
            p_role_name, p_password, p_expires_at);
    ELSE
        IF role_flags.rolsuper OR role_flags.rolcreatedb OR role_flags.rolcreaterole
           OR role_flags.rolreplication OR role_flags.rolbypassrls THEN
            RAISE EXCEPTION 'generated role has unsafe attributes';
        END IF;
        IF EXISTS (
            SELECT 1 FROM pg_catalog.pg_auth_members membership
            WHERE membership.member = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = p_role_name)
              AND membership.roleid <> (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = configured_base_role)
        ) THEN
            RAISE EXCEPTION 'generated role has unexpected memberships';
        END IF;
        EXECUTE format(
            'ALTER ROLE %I LOGIN INHERIT PASSWORD %L VALID UNTIL %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
            p_role_name, p_password, p_expires_at);
    END IF;
    EXECUTE format('GRANT %I TO %I', configured_base_role, p_role_name);
EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING MESSAGE = 'Rivergate PostgreSQL credential issuance failed';
END
$function$;

CREATE FUNCTION rivergate_dynamic.renew_lease(p_role_name TEXT, p_password TEXT, p_expires_at TIMESTAMPTZ)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    configured_base_role NAME;
    role_flags RECORD;
    target_pid INTEGER;
    terminated BOOLEAN;
BEGIN
    IF p_role_name !~ '^rg_[0-9a-f]{32}$'
       OR p_password !~ '^[A-Za-z0-9_-]{43,128}$'
       OR p_expires_at <= clock_timestamp()
       OR p_expires_at > clock_timestamp() + INTERVAL '24 hours' THEN
        RAISE EXCEPTION 'invalid dynamic credential request';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_role_name, 0));
    SELECT base_role INTO STRICT configured_base_role
      FROM rivergate_dynamic.provider_settings WHERE singleton;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members membership
        WHERE membership.member = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = configured_base_role)
    ) THEN
        RAISE EXCEPTION 'configured base role inherits another role';
    END IF;
    SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
      INTO role_flags FROM pg_catalog.pg_roles WHERE rolname = p_role_name;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'generated role is unavailable';
    END IF;
    IF role_flags.rolsuper OR role_flags.rolcreatedb OR role_flags.rolcreaterole
       OR role_flags.rolreplication OR role_flags.rolbypassrls THEN
        RAISE EXCEPTION 'generated role is unsafe';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members membership
        WHERE membership.member = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = p_role_name)
          AND membership.roleid <> (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = configured_base_role)
    ) THEN
        RAISE EXCEPTION 'generated role has unexpected memberships';
    END IF;
    EXECUTE format(
        'ALTER ROLE %I LOGIN INHERIT PASSWORD %L VALID UNTIL %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
        p_role_name, p_password, p_expires_at);
    EXECUTE format('GRANT %I TO %I', configured_base_role, p_role_name);
    FOR target_pid IN SELECT pid FROM pg_catalog.pg_stat_activity
      WHERE usename = p_role_name AND pid <> pg_backend_pid()
    LOOP
        SELECT pg_catalog.pg_terminate_backend(target_pid) INTO terminated;
        IF NOT terminated THEN
            RAISE EXCEPTION 'could not terminate prior dynamic credential session';
        END IF;
    END LOOP;
EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING MESSAGE = 'Rivergate PostgreSQL credential renewal failed';
END
$function$;

CREATE FUNCTION rivergate_dynamic.revoke_lease(p_role_name TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    target_pid INTEGER;
    terminated BOOLEAN;
    configured_base_role NAME;
    unexpected_membership BOOLEAN;
BEGIN
    IF p_role_name !~ '^rg_[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'invalid dynamic credential role';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(p_role_name, 0));
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = p_role_name) THEN
        RETURN TRUE;
    END IF;
    SELECT base_role INTO STRICT configured_base_role
      FROM rivergate_dynamic.provider_settings WHERE singleton;
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members membership
        WHERE membership.member = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = p_role_name)
          AND membership.roleid <> (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = configured_base_role)
    ) INTO unexpected_membership;
    EXECUTE format('ALTER ROLE %I NOLOGIN PASSWORD NULL VALID UNTIL %L', p_role_name, 'epoch');
    IF NOT unexpected_membership THEN
        EXECUTE format('REVOKE %I FROM %I', configured_base_role, p_role_name);
    END IF;
    FOR target_pid IN SELECT pid FROM pg_catalog.pg_stat_activity
      WHERE usename = p_role_name AND pid <> pg_backend_pid()
    LOOP
        SELECT pg_catalog.pg_terminate_backend(target_pid) INTO terminated;
        IF NOT terminated THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    RETURN NOT unexpected_membership;
EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING MESSAGE = 'Rivergate PostgreSQL credential revocation failed';
END
$function$;

ALTER FUNCTION rivergate_dynamic.issue_lease(TEXT, TEXT, TIMESTAMPTZ) OWNER TO rivergate_dynamic_owner;
ALTER FUNCTION rivergate_dynamic.renew_lease(TEXT, TEXT, TIMESTAMPTZ) OWNER TO rivergate_dynamic_owner;
ALTER FUNCTION rivergate_dynamic.revoke_lease(TEXT) OWNER TO rivergate_dynamic_owner;
REVOKE ALL ON FUNCTION rivergate_dynamic.issue_lease(TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION rivergate_dynamic.renew_lease(TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION rivergate_dynamic.revoke_lease(TEXT) FROM PUBLIC;
GRANT USAGE ON SCHEMA rivergate_dynamic TO rivergate_dynamic_client;
GRANT EXECUTE ON FUNCTION rivergate_dynamic.issue_lease(TEXT, TEXT, TIMESTAMPTZ) TO rivergate_dynamic_client;
GRANT EXECUTE ON FUNCTION rivergate_dynamic.renew_lease(TEXT, TEXT, TIMESTAMPTZ) TO rivergate_dynamic_client;
GRANT EXECUTE ON FUNCTION rivergate_dynamic.revoke_lease(TEXT) TO rivergate_dynamic_client;
