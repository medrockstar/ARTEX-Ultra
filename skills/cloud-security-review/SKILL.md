---
name: cloud-security-review
description: Review authorized cloud attack surfaces (AWS/Azure/GCP) - IAM misconfig, public buckets, security groups, serverless exposure, Kubernetes RBAC, container escape. Read-only enumeration with cloud CLIs. Load when the target has cloud infrastructure or the task mentions S3/Blob/AWS/Azure/GCP/K8s.
---

# Cloud Security Review (AWS / Azure / GCP / Kubernetes)

Assess **authorized** cloud infrastructure for exposure and misconfiguration. Read-only by default: enumerate, never destroy, never modify IAM or resources.

---

## Scope & Authorization reminder

| Rule | Detail |
|---|---|
| Authorized accounts only | Only operate against cloud accounts explicitly listed in scope. Never touch unrelated accounts, regions or projects. |
| Read-only first | Use read verbs (`sts get-caller-identity`, `s3 ls`, `iam list-*`). No `put`/`delete`/`update` unless the task explicitly authorizes it. |
| No resource mutation | Do not create/modify/delete buckets, roles, policies, instances. If a write is needed for proof, ask the operator first. |
| No data exfil beyond proof | Read 1–3 sample objects/blobs as evidence; never bulk-download data stores. |
| Cost guard | Do not spawn expensive resources (GPU instances, large clusters). |

---

## Methodology

### Phase 1 — Identity & enumeration surface
1. Identify credentials available (env vars, `~/.aws/credentials`, `az login` state, mounted service accounts at `/var/run/secrets/kubernetes.io/…`).
2. Fingerprint the account: `aws sts get-caller-identity`, `az account show`, `gcloud config get-value account` — record account IDs, not secrets.
3. Enumerate *what you may list*: IAM roles/users/policies (read), org structure if permitted.

### Phase 2 — Data exposure
1. Public buckets/containers: `aws s3 ls` + ACL/policy read (`get-bucket-policy`, `get-public-access-block`); Azure blob anonymous access check; GCS `allUsers`/`allAuthenticatedUsers` IAM on buckets.
2. Confirm exposure by fetching one harmless object (e.g. index/robots) — capture request/response as evidence.
3. Databases/queues/secrets: check for public endpoints (public RDS snapshots, open ports on managed DBs, public EKS/GKE endpoints).

### Phase 3 — Network exposure
1. Security groups/NSGs/firewall rules allowing 0.0.0.0/0 on admin ports (22/3389/5985/445).
2. Load balancers/API gateways with permissive CORS or no auth; Lambda Function URLs with `AUTH_TYPE: NONE`; Azure Function auth level Anonymous.
3. Metadata endpoints: on any foothold, test SSRF-to-metadata (169.254.169.254, IMDSv2 token TTL, Azure IMDS requires header `Metadata:true`).

### Phase 4 — Kubernetes (if in scope)
1. Pod security: check `default` ServiceAccount token automount, privileged containers, hostPID/hostNetwork/hostPath.
2. RBAC: enumerate bindings (`kubectl auth can-i --list` from a pod context if authorized), over-privileged service accounts, `cluster-admin` bindings.
3. Container escape indicators: docker.sock mounts, CAP_SYS_ADMIN, hostPath mounts to `/`, kubelet API on nodes (10250).

### Phase 5 — Report
Map each finding to impact: data exposure > identity escalation > lateral network exposure. Evidence = API output excerpts, one example object, console screenshot where applicable. Recommend fixes (block public ACL, least-privilege policy, SG tightening) with cloud-specific remediation commands.
