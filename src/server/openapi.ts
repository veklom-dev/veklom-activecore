/**
 * Veklom ActiveCore — OpenAPI 3.1.0 Specification Generator
 */

export function buildOpenApiSpec(serverOrigin: string): Record<string, unknown> {
  return {
    openapi: '3.1.0',
    info: {
      title: 'Veklom ActiveCore Client Control Plane API',
      version: '3.0.0',
      description:
        'Client REST + MCP JSON-RPC 2.0 + SSE API for branchable SQLite workspaces, real Python 3.11 execution, runtime guardrails, BYOC allowlists, and billing/payments.',
    },
    servers: [{ url: `${serverOrigin}/api/v3`, description: 'ActiveCore v3 API' }],
    paths: {
      '/health': { get: { summary: 'Health, SQLite WAL status, and host runtime metrics' } },
      '/openapi.json': { get: { summary: 'OpenAPI 3.1.0 schema' } },
      '/workspaces': {
        get: { summary: 'List workspaces with per-branch database metadata' },
        post: { summary: 'Create a workspace with an initialized SQLite main branch' },
      },
      '/workspaces/init': { post: { summary: 'Zero-signup instant workspace provisioning' } },
      '/workspaces/{wsId}': {
        get: { summary: 'Fetch workspace by ID or name (supports ETag / 304)' },
        patch: { summary: 'Update workspace security, BYOC transport, or KMS settings' },
        delete: { summary: 'Delete workspace and all branch SQLite files on disk' },
      },
      '/workspaces/{wsId}/claim': { post: { summary: 'Claim a temporary workspace with an email' } },
      '/workspaces/{wsId}/branches': {
        get: { summary: 'List branches with real file sizes, tables, and checkpoints' },
        post: { summary: 'Fork a branch via OS Copy-on-Write file cloning' },
      },
      '/workspaces/{wsId}/branches/{branchId}': {
        get: { summary: 'Inspect a single branch database' },
        delete: { summary: 'Delete a non-main branch and remove its SQLite file' },
      },
      '/workspaces/{wsId}/branches/{branchId}/snapshots': {
        post: { summary: 'Create a real binary point-in-time SQLite snapshot' },
      },
      '/workspaces/{wsId}/branches/{branchId}/rollback': {
        post: { summary: 'Restore branch SQLite database from a binary snapshot' },
      },
      '/workspaces/{wsId}/branches/{branchId}/promote': {
        post: { summary: 'Atomically promote branch SQLite state to main' },
      },
      '/workspaces/{wsId}/branches/{branchId}/hibernate': { post: { summary: 'Hibernate branch compute' } },
      '/workspaces/{wsId}/branches/{branchId}/resume': { post: { summary: 'Resume hibernated branch' } },
      '/workspaces/{wsId}/branches/{branchId}/sql': {
        post: { summary: 'Execute real SQL directly against the branch SQLite database' },
      },
      '/workspaces/{wsId}/branches/{branchId}/functions/run': {
        post: { summary: 'Execute real Python 3.11 code wired to the branch SQLite database' },
      },
      '/workspaces/{wsId}/branches/{branchId}/oci/compile': {
        post: { summary: 'Generate Dockerfile, Kubernetes Deployment YAML, and SHA-256 digest from Python source' },
      },
      '/workspaces/{wsId}/eca-rules': { get: { summary: 'List SQLite database trigger rules' } },
      '/workspaces/{wsId}/eca-rules/{ruleId}': { patch: { summary: 'Install or drop a real SQLite trigger rule' } },
      '/workspaces/{wsId}/egress-allowlist': {
        get: { summary: 'List allowed outbound domains' },
        post: { summary: 'Add a public domain to the egress allowlist' },
      },
      '/workspaces/{wsId}/egress-allowlist/{domain}': { delete: { summary: 'Remove an egress allowlist domain' } },
      '/workspaces/{wsId}/billing': {
        get: { summary: 'Get subscription plan, credit balance, open balance, payment methods, and invoices' },
        patch: { summary: 'Update billing email and enforced monthly spend cap' },
      },
      '/workspaces/{wsId}/billing/checkout': {
        post: { summary: 'Create a live Stripe Checkout session (requires STRIPE_SECRET_KEY)' },
      },
      '/workspaces/{wsId}/billing/payment-methods': {
        get: { summary: 'List tokenized payment methods' },
        post: { summary: 'Save tokenized payment method metadata (last 4 only)' },
      },
      '/workspaces/{wsId}/billing/subscribe': { post: { summary: 'Switch subscription plan' } },
      '/workspaces/{wsId}/billing/topup': { post: { summary: 'Purchase prepaid compute credits' } },
      '/workspaces/{wsId}/billing/pay': { post: { summary: 'Settle open balance or specific invoice' } },
      '/workspaces/{wsId}/billing/invoices': { get: { summary: 'List invoices and payment receipts' } },
      '/workspaces/{wsId}/audit-log': { get: { summary: 'List immutable workspace audit events' } },
      '/guardrails': {
        get: { summary: 'Read enforceable runtime guardrails (timeouts, max rows, read-only lock)' },
        patch: { summary: 'Update enforceable runtime guardrails' },
      },
      '/monitor': {
        get: { summary: 'Live Active Data Fabric memory RSS (>50% RAM cap) and per-core CPU frequency / AVX-512 downclocking snapshot' },
      },
      '/monitor/config': {
        patch: { summary: 'Update RSS physical RAM threshold and AVX-512 frequency downclocking thresholds' },
      },
      '/monitor/samples': {
        post: { summary: 'Ingest real host/node RSS and per-core CPU frequency probe readings for immediate evaluation' },
      },
      '/monitor/alerts': {
        delete: { summary: 'Clear acknowledged fabric monitor alerts' },
      },
      '/telemetry/pod': { get: { summary: 'Snapshot of real Linux host CPU, RAM, disk, monitor state, and measured latencies' } },
      '/telemetry/stream': { get: { summary: 'Server-Sent Events stream of live host telemetry & fabric monitor readings' } },
      '/agentproto/dialogs': {
        get: { summary: 'List active agentproto dialogs bound to CoW branches, thread-affinity stats, and guard events' },
        post: { summary: 'Bind a new MoQT/AGTP agentproto dialog 1:1 to an OS CoW branch + page-aligned mmap state region' },
      },
      '/agentproto/dialogs/{dialogId}': {
        get: { summary: 'Inspect a single agentproto dialog binding, checkpoints, and latest handoff token' },
        delete: { summary: 'Close dialog and clean up mmap state files' },
      },
      '/agentproto/dialogs/{dialogId}/state': { post: { summary: 'Write page-aligned binary state & atomic CoW checkpoint' } },
      '/agentproto/dialogs/{dialogId}/handoff': { post: { summary: 'Verify signed handoff-02 token and transfer dialog across hops with core rebalancing' } },
      '/agentproto/dialogs/{dialogId}/rollback': { post: { summary: 'Atomically roll back both mmap state region and coupled SQLite CoW branch' } },
      '/agentproto/guards': { patch: { summary: 'Update maxActiveDialogs, IPI rebalance threshold, and CoW page-fault rate cap' } },
      '/agentproto/benchmark': { post: { summary: 'Run real 10MB OS mmap(MAP_PRIVATE) + fork() + sched_setaffinity() CoW clone benchmark' } },
      '/agentproto/delegations': {
        get: { summary: 'List attenuated HS256 delegation JWTs, atomic spend totals, and recent gateway decisions' },
        post: { summary: 'Mint or sub-delegate an RFC 8693 attenuated HS256 JWT locked to a workspace, branch, TTL, and USD spend cap' },
      },
      '/agentproto/delegations/authorize': { post: { summary: 'Authorize a delegated spend request via local stateless JWT check or central synchronous check' } },
      '/agentproto/delegations/{jti}/risk': { patch: { summary: 'Toggle token risk tier (normal vs high-risk forced central check)' } },
      '/agentproto/delegations/{jti}/revoke': { post: { summary: 'Immediately revoke an attenuated delegation token centrally' } },
      '/agentproto/delegations/load-test': { post: { summary: 'Run live 10,000-request HS256 + atomic SQLite spend-cap load test' } },
      '/dawn/discovery': { get: { summary: 'Inspect live mTLS unicast gossip listener, X.509 CA fingerprint, peers, and guard events' } },
      '/dawn/peers': { post: { summary: 'Register a private VPC peer and perform a live TLS 1.3 mTLS handshake & gossip table sync' } },
      '/dawn/peers/{peerId}': { delete: { summary: 'Remove a discovered peer from the local gossip table' } },
      '/dawn/guards': { patch: { summary: 'Update DAWN gossip fan-out cap (<= 10) and convergence bounds' } },
      '/dawn/experiment': { post: { summary: 'Run live UDP/5353 mDNS SDN multicast probe vs mTLS unicast gossip & spoof-rejection experiment' } },
      '/attestation/status': { get: { summary: 'Inspect WIMSE SPIFFE workload identity, real Linux TEE/TPM/PMU hardware probe, and adaptive sampling rate' } },
      '/attestation/sign': { post: { summary: 'Build live Fabric Monitor telemetry SHA-256 Merkle tree and sign Ed25519 WIMSE/RATS EAT/JWT within 150us' } },
      '/attestation/verify': { post: { summary: 'Cryptographically verify an Ed25519 WIMSE/RATS attestation token' } },
      '/attestation/benchmark': { post: { summary: 'Benchmark real Ed25519 Merkle-root signing latency (us) and kernel-spoof detection rate' } },
      '/transport/status': { get: { summary: 'Inspect live HTTP/2 multiplexed binary transport, 112B FlatBuffer stats, and 128B frame guard' } },
      '/transport/binary-frame': { get: { summary: 'Fetch raw 112-byte FlatBuffer-aligned binary telemetry frame with IEEE CRC-32' } },
      '/transport/encode-frame': { post: { summary: 'Encode live telemetry frame or test >128B frame-drop guard' } },
      '/transport/benchmark': { post: { summary: 'Benchmark HTTP/1.1 serialized JSON vs HTTP/2 multiplexed 112B binary + 30% blackout damped fence' } },
      '/agentproto/multihop': { get: { summary: 'Inspect hierarchical multi-hop delegation tree, speculative checkpoints, outcomes, and provenance' } },
      '/agentproto/multihop/delegate': { post: { summary: 'Fork a child CoW branch & dialog node under parent_dialog_id (enforcing depth<=5 and loop prevention)' } },
      '/agentproto/checkpoints': { post: { summary: 'Run SQL/Python on an isolated speculative CoW branch and capture real state diff for approval' } },
      '/agentproto/checkpoints/{checkpointId}/resolve': { post: { summary: 'Resolve speculative checkpoint via approve, deny, or approve_with_modifications' } },
      '/agentproto/dialogs/{dialogId}/cancel': { post: { summary: 'Atomically SIGKILL child runners and roll back CoW branches across a multi-hop dialog tree (<5ms watchdog)' } },
      '/dialogs/{dialogId}/outcomes/{reqId}': { get: { summary: 'Query disconnect-safe outcome ledger for an idempotent dialog request' } },
      '/agentproto/dialogs/{dialogId}/provenance': { get: { summary: 'Verify and export self-contained Ed25519 hash-chained provenance log for a dialog' } },
      '/agentproto/cascade-benchmark': { post: { summary: 'Run live 3-hop OS child-process SIGKILL termination latency benchmark (<5ms target)' } },
      '/mmu/status': { get: { summary: 'Inspect 4KB-aligned MMU memory segments, protection modes, and SIGSEGV fault logs' } },
      '/mmu/segments': { post: { summary: 'Allocate a 4KB-aligned shared memory segment (rejecting misaligned allocations)' } },
      '/mmu/segments/{segmentId}/protect': { patch: { summary: 'Toggle MMU page protection (PROT_READ, PROT_NONE, PROT_READ_WRITE)' } },
      '/mmu/segments/{segmentId}/test-fault': { post: { summary: 'Trigger live native C mprotect + SIGSEGV hardware fault trap and verify zero bypasses' } },
      '/mmu/benchmark': { post: { summary: 'Run live native C mprotect + SIGSEGV + pthread concurrent bypass benchmark (<20us target)' } },
      '/workspaces/{wsId}/branches/{branchId}/manifest': { get: { summary: 'Generate Ed25519-signed 4th ABI UnifiedBranchManifest with 5-field IETF agentproto governance tuple' } },
      '/workspaces/{wsId}/branches/{branchId}/manifest/verify': { post: { summary: 'Cryptographically verify canonical SHA-256 and Ed25519 signature of a UnifiedBranchManifest' } },
      '/workspaces/{wsId}/branches/{branchId}/retention': { patch: { summary: 'Configure branch retention policy (persistent vs ephemeral_wipe_on_close)' } },
      '/workspaces/{wsId}/branches/{branchId}/ephemeral-wipe': { post: { summary: 'Execute IETF XO-10 zero-residue wipe: crypto-shred RAM key, x86 clflush scrub, physical zero-fill + unlink, signed receipt' } },
      '/fabric/cache-scrub-benchmark': { post: { summary: 'Benchmark native C x86 clflush + mfence + volatile memory scrub (<5ms p99) & anti-spoof classification' } },
      '/fabric/placement-explain': { post: { summary: 'Evaluate Layer-3 Roofline 12.1 FLOP/B AVX-512 & hostRssPct homeostatic placement router' } },
      '/fabric/audit': {
        get: { summary: 'Real host GPU/DCGM hardware probe + verified late-2026 True-SM & Multiplier Audit' },
        post: { summary: 'Calculate custom True-SM & Multiplier Audit across late-2026 incumbent stacks' },
      },
      '/mcp/tools': { get: { summary: 'List MCP JSON-RPC 2.0 tools' } },
      '/mcp': { post: { summary: 'Execute MCP JSON-RPC 2.0 tool calls' } },
      '/switchboard/overview': { get: { summary: 'Inspect Canadian Private Vault IXPs, CR0-CR4 registers, Cloud GPU Burst Pools, x402 & Pod P&L' } },
      '/switchboard/mode': { patch: { summary: 'Switch CR0 topology mode, Write Fence, Vault Freeze & x402 allowance cap' } },
      '/switchboard/bucket-b/evaluate': { post: { summary: 'Evaluate unverified proposal in Ephemeral Staging Bucket B (commit w/ VFRAC-1 or instant key-shred wipe)' } },
      '/switchboard/arbitrage/evaluate': { post: { summary: 'Evaluate sovereign vs spot vs residential TOPLOC workload arbitrage' } },
      '/economics/pod-pnl': { get: { summary: 'Compute Reference 3-Layer Pod P&L & Unit Gross Margin Sensitivity' } },
      '/x402/challenge': { get: { summary: 'Issue HTTP 402 Payment Required challenge across Base, Solana, Polygon, Algorand' } },
      '/x402/settle': { post: { summary: 'Settle x402 payment with replay protection, Law Zero cap & VFRAC-1 receipt' } },
      '/smartbridge/models': { get: { summary: 'List SmartBridge OpenAI-compatible sovereign virtual models' } },
      '/smartbridge/chat/completions': { post: { summary: 'Execute SmartBridge completion with Cedar+Vault PII blinding & VFRAC-1 receipt' } },
      '/compliance/ism-profiles': { get: { summary: 'Inspect loaded OSCAL ASD ISM SECRET (1,141) & TOP SECRET (1,150) baseline profiles & deltas' } },
      '/compliance/pki/ye1': { get: { summary: 'Inspect bundled X.509 certificate certs/ye1.der and CNSA 2.0 / PQC readiness' } },
      '/compliance/pki/inspect': { post: { summary: 'Inspect custom PEM or Base64 DER X.509 certificate & PQC readiness' } },
      '/ai-security/assess-risk': { post: { summary: '4-Dimension AI Task Risk Assessment (Data, Authority, Autonomy, Consequence)' } },
      '/ai-security/scan-injection': { post: { summary: 'Scan retrieved content for indirect prompt injection & wrap in <untrusted_data> delimiter' } },
      '/ai-security/verify-evidence': { post: { summary: 'Verify AI output Grounding, Applicability, and Completeness before high-impact use' } },
      '/ai-security/shadow-tools': {
        get: { summary: 'List Shadow AI & approved AI tools inventory' },
        post: { summary: 'Register an AI tool or extension connection for governance review' },
      },
      '/ai-security/shadow-tools/{toolId}/revoke': { post: { summary: 'Revoke OAuth token / access for an unmanaged or unused AI tool' } },
      '/network/windows-posture': {
        get: { summary: 'Inspect host network interfaces, Windows Public/Private profile, TCP/IP & DoH posture' },
        patch: { summary: 'Update Windows network profile, IPv4/IPv6 assignment, DoH & plaintext fallback posture' },
      },
    },
  };
}
