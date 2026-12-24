-- 20261224000003_github_webhooks_delivery.sql
-- GitHub App installations, webhook idempotency ledger, and report email delivery.


CREATE TABLE public.github_installations (
    installation_id bigint NOT NULL,
    account_id bigint NOT NULL,
    account_login text NOT NULL,
    account_type text NOT NULL,
    installed_by_user_id text NOT NULL,
    suspended boolean DEFAULT false NOT NULL,
    created_at timestamp without time zone DEFAULT now() NOT NULL,
    updated_at timestamp without time zone DEFAULT now() NOT NULL,
    CONSTRAINT github_installations_account_login_check CHECK (((char_length(account_login) >= 1) AND (char_length(account_login) <= 255))),
    CONSTRAINT github_installations_account_type_check CHECK ((account_type = ANY (ARRAY['User'::text, 'Organization'::text])))
);

ALTER TABLE ONLY public.github_installations
    ADD CONSTRAINT github_installations_pkey PRIMARY KEY (installation_id);

CREATE TABLE public.github_webhook_deliveries (
    delivery_id text NOT NULL,
    event text NOT NULL,
    body_sha256 text NOT NULL,
    installation_id bigint,
    received_at timestamp without time zone DEFAULT now() NOT NULL,
    outcome text DEFAULT 'pending'::text NOT NULL,
    CONSTRAINT github_webhook_deliveries_delivery_id_check CHECK (((char_length(delivery_id) >= 1) AND (char_length(delivery_id) <= 128))),
    CONSTRAINT github_webhook_deliveries_event_check CHECK (((char_length(event) >= 1) AND (char_length(event) <= 64))),
    CONSTRAINT github_webhook_deliveries_outcome_check CHECK ((outcome = ANY (ARRAY['pending'::text, 'processed'::text, 'ignored'::text, 'failed_transient'::text])))
);

ALTER TABLE ONLY public.github_webhook_deliveries
    ADD CONSTRAINT github_webhook_deliveries_pkey PRIMARY KEY (delivery_id);

CREATE TABLE public.audit_deliveries (
    execution_id character varying(128) NOT NULL,
    channel character varying(32) NOT NULL,
    destination_ref character varying(320) NOT NULL,
    delivery_version integer DEFAULT 1 NOT NULL,
    status character varying(32) NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    provider_message_id character varying(128),
    failure_class character varying(64),
    created_at timestamp without time zone DEFAULT now() NOT NULL,
    completed_at timestamp without time zone,
    CONSTRAINT audit_deliveries_channel_known CHECK (((channel)::text = ANY ((ARRAY['email'::character varying, 'telegram'::character varying])::text[]))),
    CONSTRAINT audit_deliveries_destination_present CHECK ((length(btrim((destination_ref)::text)) > 0)),
    CONSTRAINT audit_deliveries_failure_has_class CHECK ((((status)::text <> 'failed'::text) OR (failure_class IS NOT NULL))),
    CONSTRAINT audit_deliveries_status_known CHECK (((status)::text = ANY ((ARRAY['queued'::character varying, 'sending'::character varying, 'sent'::character varying, 'failed'::character varying])::text[]))),
    CONSTRAINT audit_deliveries_terminal_has_timestamp CHECK ((((status)::text <> ALL ((ARRAY['sent'::character varying, 'failed'::character varying])::text[])) OR (completed_at IS NOT NULL))),
    CONSTRAINT audit_deliveries_version_positive CHECK ((delivery_version >= 1))
);

ALTER TABLE ONLY public.audit_deliveries
    ADD CONSTRAINT audit_deliveries_pkey PRIMARY KEY (execution_id, channel, destination_ref, delivery_version);
