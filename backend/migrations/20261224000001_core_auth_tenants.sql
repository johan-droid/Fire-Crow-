-- 20261224000001_core_auth_tenants.sql
-- Core tenants, users, RBAC roles, sessions, MFA, and account lifecycle tables.
-- Squashed v1 baseline; dead Phase 1 tables (account_audit_logs, iam_policies,
-- pam_*, payment_records, push_subscriptions, security_events, sso_providers,
-- tenant_memberships) intentionally omitted.


CREATE TABLE public.tenants (
    id character varying(128) NOT NULL,
    name character varying(255) NOT NULL,
    slug character varying(128) NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    usecase character varying(128) DEFAULT 'security_audit'::character varying,
    industry_type character varying(128) DEFAULT 'technology'::character varying,
    credit_balance double precision DEFAULT 0.0,
    billing_email character varying(255),
    domain character varying(255),
    plan character varying(64) DEFAULT 'free'::character varying NOT NULL,
    max_users integer,
    max_storage_gb integer,
    is_active boolean DEFAULT true NOT NULL
);

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_slug_key UNIQUE (slug);

CREATE TABLE public.roles (
    id character varying(128) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    created_at timestamp without time zone DEFAULT now() NOT NULL
);

ALTER TABLE ONLY public.roles
    ADD CONSTRAINT roles_name_key UNIQUE (name);

ALTER TABLE ONLY public.roles
    ADD CONSTRAINT roles_pkey PRIMARY KEY (id);

CREATE TABLE public.role_permissions (
    id character varying(128) NOT NULL,
    role_id character varying(128) NOT NULL,
    permission character varying(128) NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    resource_pattern character varying(255) DEFAULT '*'::character varying NOT NULL
);

ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT role_permissions_pkey PRIMARY KEY (id);

CREATE TABLE public.users (
    id character varying(128) NOT NULL,
    username character varying(128) NOT NULL,
    email character varying(255),
    password_hash text,
    role_id character varying(128),
    is_active boolean DEFAULT true NOT NULL,
    mfa_enabled boolean DEFAULT false NOT NULL,
    mfa_secret text,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    credit_balance double precision DEFAULT 0.0 NOT NULL,
    tenant_id character varying(128),
    github_id character varying(128),
    google_id character varying(128),
    github_access_token text,
    github_token_scopes text,
    github_token_updated_at timestamp without time zone,
    privacy_policy_version character varying(64),
    privacy_policy_accepted_at timestamp without time zone,
    terms_version character varying(64),
    terms_accepted_at timestamp without time zone,
    first_login_at timestamp without time zone,
    last_login_at timestamp without time zone,
    last_logout_at timestamp without time zone,
    region character varying(64),
    timezone character varying(64),
    mfa_enforced boolean DEFAULT false NOT NULL,
    deleted_at timestamp without time zone
);

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_email_key UNIQUE (email);

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_username_key UNIQUE (username);

CREATE TABLE public.service_accounts (
    id character varying(128) NOT NULL,
    name character varying(128) NOT NULL,
    token_hash character varying(255) NOT NULL,
    permissions character varying(255) DEFAULT ''::character varying NOT NULL,
    description text,
    expires_at timestamp without time zone,
    created_by character varying(128) NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamp without time zone DEFAULT now() NOT NULL
);

ALTER TABLE ONLY public.service_accounts
    ADD CONSTRAINT service_accounts_pkey PRIMARY KEY (id);

CREATE TABLE public.auth_exchange_codes (
    id character varying(128) NOT NULL,
    code character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    expires_at timestamp without time zone NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP,
    username character varying(128),
    access_token text
);

ALTER TABLE ONLY public.auth_exchange_codes
    ADD CONSTRAINT auth_exchange_codes_code_key UNIQUE (code);

ALTER TABLE ONLY public.auth_exchange_codes
    ADD CONSTRAINT auth_exchange_codes_pkey PRIMARY KEY (id);

CREATE TABLE public.login_failures (
    id character varying(128) NOT NULL,
    key_hash character varying(128) NOT NULL,
    attempted_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.login_failures
    ADD CONSTRAINT login_failures_pkey PRIMARY KEY (id);

CREATE TABLE public.token_revocations (
    id character varying(128) NOT NULL,
    jti character varying(128) NOT NULL,
    token_family character varying(128) NOT NULL,
    expires_at timestamp without time zone NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.token_revocations
    ADD CONSTRAINT token_revocations_jti_key UNIQUE (jti);

ALTER TABLE ONLY public.token_revocations
    ADD CONSTRAINT token_revocations_pkey PRIMARY KEY (id);

CREATE TABLE public.user_sessions (
    id character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    token_family character varying(128) NOT NULL,
    ip_hash character varying(128) NOT NULL,
    user_agent_hash character varying(128) NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    expires_at timestamp without time zone NOT NULL,
    is_revoked boolean DEFAULT false NOT NULL,
    revocation_reason text
);

ALTER TABLE ONLY public.user_sessions
    ADD CONSTRAINT user_sessions_pkey PRIMARY KEY (id);

CREATE TABLE public.user_activity_events (
    id character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    action character varying(128) NOT NULL,
    details_json jsonb,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.user_activity_events
    ADD CONSTRAINT user_activity_events_pkey PRIMARY KEY (id);

CREATE TABLE public.mfa_configurations (
    id character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    secret text,
    backup_codes_consumed integer DEFAULT 0 NOT NULL,
    last_verified_at timestamp without time zone,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.mfa_configurations
    ADD CONSTRAINT mfa_configurations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.mfa_configurations
    ADD CONSTRAINT uq_mfa_config_user UNIQUE (user_id);

CREATE TABLE public.mfa_recovery_codes (
    id character varying(128) NOT NULL,
    mfa_config_id character varying(128) NOT NULL,
    code_hash character varying(128) NOT NULL,
    used_at timestamp without time zone,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.mfa_recovery_codes
    ADD CONSTRAINT mfa_recovery_codes_pkey PRIMARY KEY (id);

CREATE TABLE public.mfa_audit_logs (
    id character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    action character varying(64) NOT NULL,
    success boolean DEFAULT true NOT NULL,
    ip_hash character varying(128),
    created_at timestamp without time zone DEFAULT now() NOT NULL
);

ALTER TABLE ONLY public.mfa_audit_logs
    ADD CONSTRAINT mfa_audit_logs_pkey PRIMARY KEY (id);

CREATE TABLE public.account_deletion_requests (
    id character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    requested_at timestamp without time zone DEFAULT now() NOT NULL,
    deadline timestamp without time zone NOT NULL,
    status character varying(32) DEFAULT 'requested'::character varying NOT NULL,
    cancellation_token character varying(128) NOT NULL,
    cancelled_at timestamp without time zone,
    last_reminder_sent timestamp without time zone,
    reminder_count integer DEFAULT 0 NOT NULL,
    created_at timestamp without time zone DEFAULT now() NOT NULL,
    CONSTRAINT account_deletion_requests_status_known CHECK (((status)::text = ANY ((ARRAY['requested'::character varying, 'cancelled'::character varying, 'deleted'::character varying])::text[])))
);

ALTER TABLE ONLY public.account_deletion_requests
    ADD CONSTRAINT account_deletion_requests_cancellation_token_key UNIQUE (cancellation_token);

ALTER TABLE ONLY public.account_deletion_requests
    ADD CONSTRAINT account_deletion_requests_pkey PRIMARY KEY (id);

CREATE TABLE public.privacy_audit_logs (
    id character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    tenant_id character varying(128),
    event_type character varying(128) NOT NULL,
    anonymized_ip character varying(128) NOT NULL,
    user_agent_hash character varying(128),
    details_json jsonb,
    is_brand_visible boolean DEFAULT false NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.privacy_audit_logs
    ADD CONSTRAINT privacy_audit_logs_pkey PRIMARY KEY (id);

CREATE TABLE public.security_logs (
    id character varying(128) NOT NULL,
    user_id character varying(128),
    tenant_id character varying(128),
    action character varying(128) NOT NULL,
    details_json text,
    ip_hash character varying(128),
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.security_logs
    ADD CONSTRAINT security_logs_pkey PRIMARY KEY (id);

CREATE TABLE public.domain_verifications (
    id character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    domain character varying(255) NOT NULL,
    verification_token character varying(255) NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    verified_at timestamp without time zone,
    dns_txt_name character varying(255) DEFAULT ''::character varying NOT NULL,
    dns_txt_value character varying(255) DEFAULT ''::character varying NOT NULL,
    html_meta_name character varying(255) DEFAULT ''::character varying NOT NULL,
    html_meta_content character varying(512) DEFAULT ''::character varying NOT NULL,
    well_known_path character varying(512) DEFAULT ''::character varying NOT NULL,
    well_known_content text DEFAULT ''::text NOT NULL
);

ALTER TABLE ONLY public.domain_verifications
    ADD CONSTRAINT domain_verifications_pkey PRIMARY KEY (id);
