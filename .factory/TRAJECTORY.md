# ARX Product Trajectory (90-Day Gated Plan)

**Current Release:** `v2.0.0` (Epics 1–5 shipped, 16 `@arx-sec/*` packages + `apps/control-plane` + `deploy/`).
**Active Milestone:** **Epic 6 (`v2.1.0`) — Hardening Closure, Empirical Credibility & Public Proof**.

---

## Active Epic: Epic 6 (`v2.1.0`)

### Wave 6A — Red-Team Bucket B Hardening (10 Open GitHub Issues)
Close every known red-team hardening gap before pushing public benchmarks and enterprise pilots:
- **v1.8 Bucket B:** `#18` (atomic `tools/list` hydration), `#19` (DNS/port pinning in generated client wrappers), `#20` (RFC 5816 ESSCertID + critical EKU), `#21` (non-exportable Symbol brand on PlaybookBundlePayload), `#22` (exact-host matching & `STATIC_TOOL_NODE_KINDS` in `graph-diff.ts`), `#23` (Azure KV consecutive-hyphen label check).
- **v2.0 Bucket B:** `#24` (transparent egress proxy ECH rejection, `SO_ORIGINAL_DST` port forensics, DNS rate limiting), `#25` (Windows AppContainer `HANDLE_LIST`, absolute PowerShell path, BatBadBut guard), `#26` (delivery worker DNS-pinned connect, port allowlist, HA Postgres wiring in `main.ts`), `#27` (`pg-wire` SCRAM-SHA-256-PLUS channel binding, row-accumulator cap, SHA-pinned CI actions).

### Wave 6B — Track 4 Empirical Credibility (4 Open GitHub Issues)
Eliminate all empirical caveats so external auditors and CISOs trust ARX's claims:
- `#1`: Expand held-out skill corpus to 200+ real-world skills + malicious corpus + paraphrase fuzzing.
- `#3`: Held-out empirical evaluation of `arx compile` output on unseen tasks (replaces Gate-3 hand-authored test-leakage caveat).
- `#4`: Re-run destructive-agency evaluation with a non-deploy prompt.
- `#5`: Blind external red-team, public bypass challenge, and first 3 outside design-partner runs.

### Wave 6C — Public Proof & 5-Minute Enterprise Demo (Distribution Wedge)
Turn Wave 6A/6B into inbound GitHub stars, npm installs, and CISO pilot requests:
- Publish reproducible **"State of MCP & Agent Skill Security"** benchmark report generated via `$0` ARX scans across top public MCP servers & skills.
- Polish zero-friction `npx @arx-sec/cli scan` + GitHub Marketplace Action + 1-command local `apps/control-plane` + sample MCP fleet Docker demo.

---

## Founder Market Gate #1 (Required Before Starting Epic 7)
- [ ] All 10 Bucket B hardening issues (`#18–#27`) closed and verified green.
- [ ] Empirical proofs (`#1`, `#3`, `#4`) published cleanly in `docs/research/` & public benchmark report.
- [ ] Direct feedback collected from **≥ 3 external engineers / design partners (`#5`)** confirming what they will adopt or pay for.

---

## Gated Future Epics (Do Not Start Without Founder Gate Approval)
- **Epic 7 (`v2.2.0`) — Focused Compliance Profiles (`--compliance`):** Declarative `arx.compliance.yaml` + Two-Column legal/auditor report + top **12–15 highest-demand compliance rules** for **TS/JS, Python, and Terraform/K8s** (driven by `#5` buyer pull—not 55 rules across 5 languages blindly).
- **Epic 8 (`v2.3.0`) — Idiomatic Compliance Rewriting:** `RepoContextPack` convention fingerprinting + Tier-0 `$0` deterministic codemods (`4 → 15+`) + signed playbooks + Dual-Oracle compliance tests.
- **Epic 9 (`v2.4.0`) — Large-Codebase Semantic Scale (100k → 10M LOC):** Persistent incremental SQLite symbol/taint index + affected-test selection (triggered only by real enterprise repo scale).
- **Epic 10 (`v3.0.0`) — Multi-Repo Fleet Operations & Compliance Pack SDK:** Durable multi-repo control-plane campaigns + declarative plugin SDK (triggered only by multi-repo pilot/acquirer demand).
