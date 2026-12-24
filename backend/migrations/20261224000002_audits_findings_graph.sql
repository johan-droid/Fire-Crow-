-- 20261224000002_audits_findings_graph.sql
-- Audit jobs, immutable executions, scanner runs, canonical findings,
-- phase ledger, persisted reports, optional AI narratives, and attack graph tables.
-- Resolves Phase 0 C-1: single canonical FK per relationship (drops duplicate
-- fk_audit_jobs_user and conflicting fk_findings_execution).


CREATE TABLE public.audit_jobs (
    id character varying(128) NOT NULL,
    user_id character varying(128) NOT NULL,
    repo_url text NOT NULL,
    repo_branch character varying(255) DEFAULT 'main'::character varying NOT NULL,
    status character varying(64) NOT NULL,
    report_id character varying(128),
    score integer,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    budget_usd double precision,
    cost_usd double precision,
    error_message text,
    scanner_output text,
    metadata_json jsonb,
    cancel_requested boolean DEFAULT false NOT NULL,
    cancel_requested_at timestamp without time zone,
    report_pdf_url text,
    security_score double precision,
    finished_at timestamp without time zone,
    legal_hold boolean DEFAULT false NOT NULL,
    tenant_id character varying(128),
    started_at timestamp without time zone,
    email_delivery_status character varying(32),
    commit_sha character varying(64),
    requested_commit_sha character varying(40),
    webhook_delivery_id text,
    github_installation_id bigint,
    CONSTRAINT audit_jobs_requested_sha_shape CHECK (((requested_commit_sha IS NULL) OR ((requested_commit_sha)::text ~ '^[0-9a-f]{40}$'::text))),
    CONSTRAINT audit_jobs_status_known CHECK (((status)::text = ANY ((ARRAY['queued'::character varying, 'running'::character varying, 'completed'::character varying, 'partial'::character varying, 'failed'::character varying, 'cancelled'::character varying, 'engine_unavailable'::character varying])::text[])))
);

ALTER TABLE ONLY public.audit_jobs
    ADD CONSTRAINT audit_jobs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.audit_jobs
    ADD CONSTRAINT audit_jobs_webhook_delivery_id_key UNIQUE (webhook_delivery_id);

CREATE TABLE public.audit_executions (
    id character varying(128) NOT NULL,
    job_id character varying(128) NOT NULL,
    attempt_number integer NOT NULL,
    status character varying(64) DEFAULT 'running'::character varying NOT NULL,
    commit_sha character varying(64),
    started_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    finished_at timestamp without time zone,
    failure_reason text,
    owner_token character varying(128),
    heartbeat_at timestamp without time zone,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    canonical_json jsonb,
    CONSTRAINT audit_executions_attempt_positive CHECK ((attempt_number >= 1)),
    CONSTRAINT audit_executions_status_known CHECK (((status)::text = ANY ((ARRAY['running'::character varying, 'completed'::character varying, 'partial'::character varying, 'failed'::character varying, 'cancelled'::character varying, 'engine_unavailable'::character varying])::text[])))
);

ALTER TABLE ONLY public.audit_executions
    ADD CONSTRAINT audit_executions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.audit_executions
    ADD CONSTRAINT uq_audit_execution_attempt UNIQUE (job_id, attempt_number);

CREATE TABLE public.audit_scanner_runs (
    id character varying(128) NOT NULL,
    execution_id character varying(128) NOT NULL,
    scanner character varying(64) NOT NULL,
    version character varying(64) DEFAULT ''::character varying NOT NULL,
    parser character varying(64) DEFAULT ''::character varying NOT NULL,
    mode character varying(64) DEFAULT ''::character varying NOT NULL,
    image character varying(64) DEFAULT ''::character varying NOT NULL,
    status character varying(64) NOT NULL,
    finding_count integer,
    coverage_known boolean DEFAULT false NOT NULL,
    detail text,
    limitations jsonb DEFAULT '[]'::jsonb NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.audit_scanner_runs
    ADD CONSTRAINT audit_scanner_runs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.audit_scanner_runs
    ADD CONSTRAINT uq_audit_scanner_run UNIQUE (execution_id, scanner);

CREATE TABLE public.findings (
    id character varying(128) NOT NULL,
    job_id character varying(128) NOT NULL,
    agent_source character varying(128) NOT NULL,
    title text NOT NULL,
    description text NOT NULL,
    severity character varying(64) NOT NULL,
    cvss_vector character varying(128),
    cvss_score double precision,
    evidence text,
    remediation text,
    cwe_id character varying(64),
    owasp_category character varying(128),
    confidence character varying(64),
    scanner_name character varying(128),
    scanner_mode character varying(128),
    file_path text,
    line_number integer,
    route text,
    metadata_json jsonb,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    execution_id character varying(128)
);

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_pkey PRIMARY KEY (id);

CREATE TABLE public.phase_ledger (
    id character varying(128) NOT NULL,
    job_id character varying(128) NOT NULL,
    phase_name character varying(128) NOT NULL,
    status character varying(64) NOT NULL,
    mode character varying(64) DEFAULT 'real'::character varying NOT NULL,
    started_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    ended_at timestamp without time zone,
    duration_sec double precision,
    error_message text,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    execution_id character varying(128)
);

ALTER TABLE ONLY public.phase_ledger
    ADD CONSTRAINT phase_ledger_pkey PRIMARY KEY (id);

CREATE TABLE public.audit_reports (
    id character varying(128) NOT NULL,
    job_id character varying(128) NOT NULL,
    markdown_content text,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    html_content text,
    execution_id character varying(128),
    report_json jsonb,
    report_schema_version integer DEFAULT 1 NOT NULL,
    canonical_schema_version integer
);

ALTER TABLE ONLY public.audit_reports
    ADD CONSTRAINT audit_reports_pkey PRIMARY KEY (id);

CREATE TABLE public.audit_artifacts (
    id character varying(128) NOT NULL,
    job_id character varying(128) NOT NULL,
    name character varying(255) NOT NULL,
    file_path text NOT NULL,
    storage_backend character varying(64) NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    user_id character varying(128) NOT NULL,
    organization_id character varying(128) DEFAULT ''::character varying NOT NULL,
    artifact_type character varying(64) DEFAULT 'report'::character varying NOT NULL,
    file_name text DEFAULT ''::text NOT NULL,
    size_bytes bigint DEFAULT 0 NOT NULL,
    sha256 character varying(64) DEFAULT ''::character varying NOT NULL,
    mime_type text,
    storage_key text DEFAULT ''::text NOT NULL,
    sensitivity_level character varying(32) DEFAULT 'internal'::character varying NOT NULL,
    legal_hold boolean DEFAULT false NOT NULL
);

ALTER TABLE ONLY public.audit_artifacts
    ADD CONSTRAINT audit_artifacts_pkey PRIMARY KEY (id);

CREATE TABLE public.ai_narratives (
    id character varying(128) NOT NULL,
    execution_id character varying(128) NOT NULL,
    narrative_json jsonb NOT NULL,
    narrative_schema_version integer NOT NULL,
    created_at timestamp without time zone DEFAULT now() NOT NULL
);

ALTER TABLE ONLY public.ai_narratives
    ADD CONSTRAINT ai_narratives_pkey PRIMARY KEY (id);

CREATE TABLE public.attack_graph_nodes (
    id character varying(128) NOT NULL,
    job_id character varying(128) NOT NULL,
    node_id character varying(128) NOT NULL,
    label text NOT NULL,
    severity character varying(64) NOT NULL,
    node_type character varying(64) DEFAULT 'vulnerability'::character varying NOT NULL,
    metadata_json jsonb,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.attack_graph_nodes
    ADD CONSTRAINT attack_graph_nodes_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.attack_graph_nodes
    ADD CONSTRAINT uq_attack_node_job_id_node_id UNIQUE (job_id, node_id);

CREATE TABLE public.attack_graph_edges (
    id character varying(128) NOT NULL,
    job_id character varying(128) NOT NULL,
    source_node_id character varying(128) NOT NULL,
    target_node_id character varying(128) NOT NULL,
    label text DEFAULT 'chained'::text NOT NULL,
    metadata_json jsonb,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

ALTER TABLE ONLY public.attack_graph_edges
    ADD CONSTRAINT attack_graph_edges_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.attack_graph_edges
    ADD CONSTRAINT uq_attack_edge_job_source_target_label UNIQUE (job_id, source_node_id, target_node_id, label);
