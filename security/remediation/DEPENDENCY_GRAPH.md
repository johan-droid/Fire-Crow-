# Dependency Graph & Workstream Ownership

All 6 specialist agents own **strictly disjoint file sets** (zero overlapping writes). Agent 7 (Independent Security Evaluator) runs read-only **after** all implementation agents complete.

```mermaid
flowchart TD
    A0["Agent 0: Orchestrator<br/>(Baseline, CI test fix, final integration)"] --> A1["Agent 1: Docker Authz & Supply Chain"]
    A0 --> A2["Agent 2: Auth, Sessions & Deletion"]
    A0 --> A3["Agent 3: AuthZ, Tenant, MFA & GitHub"]
    A0 --> A4["Agent 4: SSRF, Egress Proxy & Sandbox"]
    A0 --> A5["Agent 5: DB Integrity, State Machine & Workers"]
    A0 --> A6["Agent 6: Redaction, Error Sanitizer & Integrations"]
    A1 --> A7["Agent 7: Independent Security Evaluator"]
    A2 --> A7
    A3 --> A7
    A4 --> A7
    A5 --> A7
    A6 --> A7
    A7 --> Gate["Stage 6: Workspace Build, PG16 Tests & Final Verdict"]
```

## Non-Overlapping File Ownership

- **Agent 1:** `docker-authz-plugin/src/{lib,main}.rs`, `docker-authz-plugin/tests/engine.rs`, `Dockerfile.authz-plugin`, `Dockerfile.egress-proxy`, `backend/Dockerfile`, `docker-compose.yml`
- **Agent 2:** `backend/src/services/{auth,deletion_lifecycle,account_email_templates}.rs`, `backend/src/api/auth/{exchange,oauth,session,mfa}.rs`
- **Agent 3:** `backend/src/middleware/auth.rs`, `backend/src/api/routes_{tenant,mfa,user,system,github,github_app,verify,storage}.rs`, `backend/src/services/{github_app,domain_verify}.rs`
- **Agent 4:** `backend/src/bin/egress_proxy.rs`, `backend/src/services/{egress_policy,sandbox}.rs`, `backend/src/agents/fetch.rs`, `crates/firecrow-cli/src/main.rs`, `crates/firecrow-core/src/{scanners,engine}.rs`
- **Agent 5:** `backend/migrations/20261226000001_security_remediation_invariants.sql`, `backend/src/orchestrator/{delivery,execution,pipeline,state_machine}.rs`, `backend/src/workers/mod.rs`, `backend/src/api/audit/{export,submit}.rs`, `backend/src/services/housekeeping.rs`, `backend/src/scanners/agent.rs`
- **Agent 6:** `backend/src/middleware/{http_logger,error_sanitizer}.rs`, `backend/src/app.rs`, `backend/src/services/{storage,email,email_artifact,llm,llm_provider,user_activity}.rs`, `backend/src/schemas/ai_narrative.rs`
- **Agent 0:** `security/remediation/*.md`, `backend/tests/scanner_agents_real.rs`, final verification suite
- **Agent 7:** Read-only independent review & adversarial verification across all changed files
