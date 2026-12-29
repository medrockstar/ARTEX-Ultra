# Multi-tenant plan (#39) — schema & enforcement design

Status: **proposal (for approval)** — 2026-12-29. This document is the plan the
backlog asks for *before* any migration is written. No schema change ships with
it.

## 0. Starting point (what already exists)

The premise "no tenant code exists" is out of date. A partial tenant scaffold is
already in place and already decided:

- **ADR-0005** (`docs/security-evolution/01-architecture-decision-records.md`):
  tenant isolation is done with a `tenant_id` column + row-level constraints in
  one shared Postgres, **not** physical DB separation.
- Every table in the security-evolution subsystem (21 tables: `sec_sources`,
  `sec_detection_rules`, `sec_rule_imports`, `sec_threat_indicators`,
  `sec_stix_objects`, `sec_policy_decisions`, `sec_security_events`,
  `sec_approvals`, `sec_lab_*`, `sec_validation_*`, `sec_findings`,
  `sec_upgrade_proposals`, `sec_release_*`, …) already carries
  `tenant_id TEXT NOT NULL DEFAULT 'default'`, with composite UNIQUE/indexes led
  by `tenant_id` (`db/schema.sql:1450+`).
- `db/security_intel.go:21`: `const DefaultTenant = "default"`; the security DB
  layer passes `DefaultTenant` on every read/write (`db/approvals.go`,
  `db/security_lab.go`, …).

What is **not** tenanted: the ~55 core-engine tables — `companies`, `assets`,
`explorations`/`exploration_*`, `tasks`/`task_*`, `findings`/`finding_*`,
`intercept_rules`/`asset_intercept_rules`/`task_intercept_rules`,
`llm_profiles`, `agents`/`agent_*`, `conversations`, `notification_*`,
`remote_executors`, `settings`, and crucially **`sec_users`** (users are not
scoped to a tenant yet; auth is effectively single-org: one admin password +
RBAC roles).

So #39 is **"extend the ADR-0005 `tenant_id` pattern from the security subsystem
to the core engine, and scope identity/auth to a tenant"** — not a greenfield
design. Reusing the existing pattern (not inventing `org_id`) is decision #1.

## 1. Tenant identity

- New registry table `tenants(id TEXT PRIMARY KEY, name TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT true, created_at, updated_at)`. `id` is a
  slug, matching the `TEXT` type the `sec_*` tables already use for `tenant_id`.
- Seed one row `('default','Default', true, …)` = today's single organisation.
- Keep `DefaultTenant = "default"` as the fallback everywhere. Any `tenant_id`
  column added anywhere is `TEXT NOT NULL DEFAULT 'default'` and
  `REFERENCES tenants(id)`. Backfill is therefore trivial and additive (all
  existing rows become `'default'`), matching ADR-0001's "pure increment"
  upgrade rule.

## 2. Enforcement: RLS as the boundary, query-scoping as tagging

Two options were weighed:

- **Query-scoping only** (add `WHERE tenant_id = $cur` to every read): rejected
  as the *sole* mechanism. ~55 tables and hundreds of call sites; a single
  missed `WHERE` is a silent cross-tenant leak, and the security subsystem
  already learned this by leading every index with `tenant_id`.
- **Postgres Row-Level Security (RLS)**: chosen as the hard boundary. It is
  exactly ADR-0005's "行级约束 (row-level constraints)". Policies of the form
  `USING (tenant_id = current_setting('app.tenant_id', true))` make a forgotten
  `WHERE` incapable of leaking.

Decision: **RLS is the enforced isolation boundary; writes still set `tenant_id`
explicitly (so rows are tagged for the policy), and reads keep their natural
`WHERE` clauses as defence-in-depth, not as the guarantee.**

Mechanics and the traps that must be in the migration, not discovered later:

- A request-scoped DB handle sets the tenant with **`SET LOCAL app.tenant_id =
  $tenant`** at the start of each transaction. `SET LOCAL` is tx-scoped and
  auto-resets on commit/rollback — this is what makes it safe over a **pooled**
  connection (the deps use `jackc/puddle` pooling; a plain `SET` would bleed the
  GUC to the next checkout). Non-tx queries must be wrapped in a tx (or run
  through a pool `AfterRelease`/`BeforeAcquire` reset) so no query runs without a
  tenant set.
- RLS is bypassed by the table **owner** and by superusers unless
  `ALTER TABLE … FORCE ROW LEVEL SECURITY` is set and the app connects as a
  **non-owner, non-superuser** role. The migration must create/use a dedicated
  app role, or FORCE RLS on every protected table. This is the single most
  common way RLS silently does nothing — call it out in the migration review.
- `current_setting('app.tenant_id', true)` returns NULL when unset; the policy
  must treat NULL as "no access" in multi-tenant mode. For the single-org
  default (below) RLS is simply not enabled, so NULL never arises in production
  today.
- **Denormalise `tenant_id` onto every protected table** rather than deriving it
  through FKs. RLS `USING` clauses cannot efficiently traverse a join, so e.g.
  `findings` (today scoped only by `task_id`) and `exploration_nodes` (scoped by
  `exploration_id`) each get their own `tenant_id`, kept consistent with the
  parent by the write path (and optionally a trigger). Composite indexes lead
  with `tenant_id`, as the `sec_*` tables already do.

## 3. Default must reproduce today's behaviour

- Feature flag **`ARTEX_MULTI_TENANT`** (env + `settings`), default **off**.
- Flag off → RLS **not** enabled; every row is `'default'`; JWT needs no tenant
  claim; the DB layer passes `DefaultTenant`. Behaviour is byte-for-byte today's
  single-org mode. This is the invariant the migration and tests must prove.
- Flag on → RLS enabled + FORCED; the DB handle sets `SET LOCAL app.tenant_id`
  from the request's resolved tenant; unauthenticated/unknown tenant = deny.
- Because the columns default to `'default'` and are added additively, the flag
  can be turned on later without a data rewrite.

## 4. Impact on the three subsystems the backlog names

### Tasks (and their derived rows)
- `tasks` gets `tenant_id`. `task_categories`, `task_templates`,
  `task_relations`, `task_asset_links`, `task_llm_profiles`, `task_scope`,
  `task_constraints`, `task_intercept_rules`, `task_archives` inherit it
  (denormalised on write from the owning task).
- `explorations` + `exploration_nodes/edges/anchors`, and `findings` +
  `finding_retests/traffic_bindings/chains/chain_items`, `activity`,
  `conversations`, `budget_report`, `task_phases`, `agent_experience`
  (scope-keyed memory) all carry `tenant_id` so recall never crosses tenants.
- The task scheduler/queue (`scheduler_state`, `agent_triggers`) must filter by
  tenant when picking work, and the per-request tenant must be injected into the
  worker/planner run context so a running task writes rows under its own tenant.

### Approvals
- `sec_approvals` is **already** `tenant_id`-scoped, as is the
  `sec_security_events` hash chain ("global per tenant",
  `db/schema.sql:1672`). The remaining gap is the *link*: approval subjects
  (`subject_kind`/`subject_id`) now point at tenanted core rows (tasks,
  findings), so the approval's `tenant_id` must equal the subject's. Enforce
  with the write path + a check (or trust RLS on both sides so a cross-tenant
  subject is simply invisible). No new approval primitive is needed.
- The approver RBAC role (`sec_users.role`) becomes tenant-scoped (next point).

### Rules
- `intercept_rules` (global interception rules, no `task_id` today) and
  `asset_intercept_rules` get `tenant_id` (global-per-tenant / derived from the
  asset). `task_intercept_rules` derive from the task.
- `sec_detection_rules` + `sec_rule_versions`/`sec_rule_imports` are already
  tenanted — no change beyond the users link.
- The intercept match path (`intercept.Match`, guard hook) runs inside a task
  context, so it already has the tenant; it must load only that tenant's rules.

### Identity / auth (prerequisite the backlog folds into #39)
- `sec_users` gets `tenant_id`; the current admin seeds into `'default'`.
- JWT carries `tenant_id` (alongside the existing `token_version`); a missing
  claim resolves to `'default'` (single-org compatibility).
- Add a `super_admin` cross-tenant role for platform operations (manage
  tenants, cross-tenant audit) — phase 2, off by default.

## 5. Rollout (additive, reversible per phase)

1. **P0 schema**: `tenants` table + `tenant_id TEXT NOT NULL DEFAULT 'default'
   REFERENCES tenants` on every core table + leading composite indexes.
   Backfill = no-op (all `'default'`). Ships dark; nothing reads it yet.
2. **P1 write path**: tag `tenant_id` from request/run context on all inserts;
   keep `DefaultTenant` as the resolver default. Still single-org in effect.
3. **P2 RLS**: policies + `FORCE ROW LEVEL SECURITY` + dedicated app role +
   `SET LOCAL app.tenant_id` in the DB handle, all behind `ARTEX_MULTI_TENANT`.
4. **P3 identity**: tenant-scoped `sec_users`, JWT tenant claim, `super_admin`,
   UI tenant switcher.

Each phase is independently shippable and the flag defaults off, so the
mono-organisation deployment is unchanged until P2 is explicitly enabled.

## 6. Risks / open questions for the migration review

- Pooled-connection GUC leakage (the `SET LOCAL`-in-a-tx discipline above is the
  mitigation; a pool reset hook is the backstop).
- RLS owner/superuser bypass — the app must not connect as the table owner, or
  every table needs FORCE. Decide the DB role model before P2.
- Global `BIGSERIAL` ids stay globally unique (no re-keying); cross-tenant id
  probing is blocked by RLS, not by id opacity — fine, but any raw `WHERE id=$1`
  lookup must run under the tenant GUC.
- `settings` is currently global key/value — split into global vs per-tenant
  settings, or prefix tenant keys.
- Confirm no norma-managed tables exist (state lives in the artex DB only), so
  there is nothing upstream to tenant.
- Decide whether `'default'` is a real tenant forever or a migration artifact
  renamed to the customer's org on first multi-tenant onboarding.
