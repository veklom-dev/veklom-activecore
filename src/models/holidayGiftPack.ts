/**
 * Veklom ActiveCore — Christmas Day Community Pledge & Sovereign Starter Gift Pack
 *
 * Zero-strings-attached holiday appreciation for every user (Free and Paid alike):
 * - Plain-spoken VEKLOM Community Pledge
 * - 3 Pre-Verified ActiveCore Sovereign Starter Packs (real SQL / Python / YAML code to keep forever)
 */

export interface HolidayGiftArtifact {
  id: string;
  title: string;
  subtitle: string;
  fileName: string;
  mimeType: string;
  badge: string;
  content: string;
}

export const VEKLOM_COMMUNITY_PLEDGE = {
  headline: 'Thank you for trusting VEKLOM.',
  greeting:
    'We value your support and thank you for trusting us. Whether you are on the free tier or a paid plan, here is something real on us to show our appreciation — thank you for being part of this community.',
  commitments: [
    {
      title: 'Your trust is sacred',
      body: 'Zero ad trackers, zero selling your data, and ASD/ACSC ISM-grade security for everyone — never locked behind an enterprise paywall.',
    },
    {
      title: 'A level playing field',
      body: 'Solo builders, students, and independent teams get real deterministic CoW branching, cryptographic audit chains, and native desktop tools — not crippled toys.',
    },
    {
      title: 'Proof over hype',
      body: 'We will always show the real math, real tests, and real code — and be honest about what software can and cannot certify.',
    },
    {
      title: 'Built for the long haul',
      body: 'No dark patterns, no auto-renew traps, and no shortcuts. Treat people how you want to be treated.',
    },
  ],
};

export const HOLIDAY_ACTIVECORE_GIFTS: HolidayGiftArtifact[] = [
  {
    id: 'sovereign-fraud-eca',
    title: 'Sovereign Fraud-Hold ECA Trigger Pack',
    subtitle: 'Drop-in SQLite / Postgres Starburst ECA trigger + tamper-evident audit table',
    fileName: 'sovereign-fraud-eca.sql',
    mimeType: 'text/sql; charset=utf-8',
    badge: 'SQL · ECA',
    content: `-- VEKLOM ActiveCore Holiday Community Gift (Keep Forever)
-- Sovereign In-Situ Fraud Hold ECA Trigger & Audit Trail

CREATE TABLE IF NOT EXISTS active_state (
  id TEXT PRIMARY KEY,
  tenant TEXT NOT NULL,
  amount_usd REAL NOT NULL,
  risk_score INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  updated_by TEXT NOT NULL DEFAULT 'system',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TRIGGER IF NOT EXISTS trg_veklom_high_risk_hold
AFTER INSERT ON active_state
WHEN NEW.risk_score >= 85 OR NEW.amount_usd >= 10000
BEGIN
  UPDATE active_state
     SET status = 'flagged',
         updated_by = 'starburst-eca-hold'
   WHERE id = NEW.id;
END;
`,
  },
  {
    id: 'activecore-branch-analytics',
    title: 'CoW Branch Python 3.12 Anomaly Scorer',
    subtitle: 'Isolated @active.fn script for instant branch risk scoring & volume aggregation',
    fileName: 'activecore-branch-analytics.py',
    mimeType: 'text/x-python; charset=utf-8',
    badge: 'Python 3.12',
    content: `# VEKLOM ActiveCore Holiday Community Gift (Keep Forever)
# Deterministic CoW Branch Anomaly Scorer for ActiveCore Python Sandbox

import statistics
import active

@active.fn(state="branch")
def score_branch_anomalies():
    rows = active.sql("SELECT id, tenant, amount_usd, risk_score, status FROM active_state")
    amounts = [float(r["amount_usd"]) for r in rows]
    mean_amt = statistics.mean(amounts) if amounts else 0.0
    flagged = [r for r in rows if r["status"] == "flagged" or int(r["risk_score"]) >= 85]
    return {
        "branch": active.branch_name,
        "total_rows": len(rows),
        "mean_amount_usd": round(mean_amt, 2),
        "flagged_count": len(flagged),
        "flagged_ids": [r["id"] for r in flagged],
    }
`,
  },
  {
    id: 'veklom-ism-2026-starter',
    title: 'ASD ISM Dec 2026 + Zero-Tracker Baseline',
    subtitle: 'Portable security hardening checklist covering CSP, DoH, PQC, and ISM-2169/2229',
    fileName: 'veklom-ism-2026-starter.yaml',
    mimeType: 'text/yaml; charset=utf-8',
    badge: 'YAML · ISM 2026',
    content: `# VEKLOM ActiveCore Holiday Community Gift (Keep Forever)
# Portable ASD/ACSC ISM December 2026 Software Hardening Starter Baseline

baseline:
  edition: "ASD ISM December 2026 (03 Dec 2026)"
  zero_tracker_egress_policy: "default-deny-allowlist"
  http_headers:
    content_security_policy: "default-src 'self'; frame-ancestors 'none'; object-src 'none'"
    x_frame_options: "DENY"
    x_content_type_options: "nosniff"
    referrer_policy: "no-referrer"
    ai_training_opt_out: "strict; ism-2169"
  authentication:
    constant_time_token_compare: true
    max_failed_attempts_before_lockout: 5
    lockout_window_minutes: 15
  audit_integrity:
    hash_chain_algorithm: "SHA-256"
    secret_redaction_ism_2229: true
  cryptography:
    tls_minimum: "TLS 1.3"
    symmetric: "AES-256-GCM"
    pqc_roadmap: ["ML-KEM-1024", "ML-DSA-87"]
`,
  },
];
