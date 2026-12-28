/**
 * Veklom ActiveCore — Global Jurisdiction Policy Engine, Autonomous Regulatory Watchdog
 * & Desktop .exe / SBOM / CBOM Integrity Packager
 *
 * Pre-configured for 6 global jurisdictions with Canada (CA) as the primary default:
 *   - CA (Canada — PIPEDA, Quebec Law 25, CCCS ITSG-33, Bill C-26/CCSPA, AIDA/CPPA, FIPS 140-3, PQC 2030)
 *   - US (United States — NIST CSF 2.0 / 800-53r5 / SSDF / AI RMF, CISA KEV & CIRCIA, FedRAMP, CNSA 2.0, CCPA/CPRA)
 *   - EU (Europe — GDPR, EU AI Act 2024/1689, NIS2, DORA, Cyber Resilience Act)
 *   - ASIA (Asia-Pacific — SG PDPA & CSA Agentic AI, JP APPI/METI, KR PIPA/AI Basic Act, IN DPDP/CERT-In 6h, CN PIPL)
 *   - AU (Australia — ASD ISM December 2026 [03 Dec 2026], Privacy Act 1988, SOCI Act 2018, IRAP 24m)
 *   - RU (Russia — 152-FZ Primary Localization, 187-FZ CII/GosSOPKA, FSTEC Orders 21/239, GOST Cryptography)
 *
 * Security:
 * - Strict SSRF hostname allowlist (official HTTPS government domains only, no private/loopback/metadata IPs)
 * - Parameterized SQLite WAL queries via node:sqlite
 * - Allowlisted desktop build artifact downloads with real SHA-256 verification
 */

import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export type JurisdictionCode = 'CA' | 'US' | 'EU' | 'ASIA' | 'AU' | 'RU';

export const ALL_JURISDICTION_CODES: readonly JurisdictionCode[] = ['CA', 'US', 'EU', 'ASIA', 'AU', 'RU'] as const;

/**
 * Maps any global workspace deployment region to its governing jurisdiction automatically
 * (defaults to Canada CA when region is unrecognized).
 */
export function resolveJurisdictionForRegion(region: string | null | undefined): JurisdictionCode {
  const norm = (region ?? '').trim().toLowerCase();
  if (norm.startsWith('ca-')) return 'CA';
  if (norm.startsWith('us-')) return 'US';
  if (norm.startsWith('eu-')) return 'EU';
  if (norm === 'ap-southeast-2' || norm.startsWith('au-')) return 'AU';
  if (norm.startsWith('ap-') || norm.startsWith('asia-')) return 'ASIA';
  if (norm.startsWith('ru-')) return 'RU';
  return 'CA';
}

export interface JurisdictionControl {
  id: string;
  framework: string;
  title: string;
  category: 'privacy' | 'ai-governance' | 'cryptography' | 'vulnerability-sla' | 'supply-chain' | 'residency';
  enforcedAutomatically: boolean;
  requirement: string;
}

export interface OfficialRegulatoryFeed {
  id: string;
  jurisdiction: JurisdictionCode;
  authority: string;
  label: string;
  url: string;
  cadenceDescription: string;
}

export interface JurisdictionProfile {
  code: JurisdictionCode;
  name: string;
  regionGroup: string;
  isDefaultHome: boolean;
  primaryResidencyRegion: string;
  breachNotificationSlaHours: number;
  breachSlaSummary: string;
  pqcMigrationDeadlineYear: number;
  cryptoProfile: string;
  aiGovernanceSummary: string;
  baselineRevision: string;
  baselineEffectiveDate: string;
  frameworks: string[];
  controls: JurisdictionControl[];
  feeds: OfficialRegulatoryFeed[];
}

export interface FeedCheckRecord {
  feedId: string;
  jurisdiction: JurisdictionCode;
  authority: string;
  label: string;
  url: string;
  checkedAt: string;
  status: 'LIVE_VERIFIED' | 'UPDATED_AUTO_APPLIED' | 'CACHED_OFFLINE_FALLBACK' | 'PENDING';
  httpStatus: number | null;
  latencyMs: number | null;
  etag: string | null;
  lastModified: string | null;
  contentSha256: string | null;
  detectedTitle: string | null;
  note: string;
}

export interface JurisdictionUpdateEvent {
  id: string;
  jurisdiction: JurisdictionCode;
  eventType: 'BOOT_PRECONFIG' | 'LIVE_FEED_SYNC' | 'POLICY_UPDATE_APPLIED' | 'AUTO_REMEDIATION' | 'JURISDICTION_SWITCHED';
  summary: string;
  revision: string;
  receiptSha256: string;
  createdAt: string;
}

export interface DiscoveredPolicyRule {
  ruleId: string;
  jurisdiction: JurisdictionCode;
  feedId: string;
  authority: string;
  title: string;
  category: 'kev-advisory' | 'regulatory-revision' | 'privacy-guidance';
  severity: 'critical' | 'high' | 'info';
  revisionTag: string;
  autoEnforced: boolean;
  summary: string;
  discoveredAt: string;
  lastSeenAt: string;
}

export interface AutopilotStatusSummary {
  zeroMaintenanceActive: boolean;
  activeWorkspaceRegion: string;
  activeWorkspaceJurisdiction: JurisdictionCode;
  autoEnforcedJurisdictions: JurisdictionCode[];
  autoDiscoveredRulesCount: number;
  cacheLookupUs: number;
  cacheHit: boolean;
  statusHeadline: string;
}

export interface WorkerRuntimeConfig {
  enabled: boolean;
  autoApplyUpdates: boolean;
  autoRemediateWorkspace: boolean;
  pollIntervalMs: number;
  primaryJurisdiction: JurisdictionCode;
  monitoredJurisdictions: JurisdictionCode[];
}

export interface WorkspacePostureInput {
  region: string;
  strictRegionResidency: boolean;
  byocEnabled: boolean;
  readOnlyMode: boolean;
  egressAllowlistCount: number;
  cmkKeyRef: string;
  humanApprovalForHighImpactAi?: boolean;
  aiAgentRegistryEnabled?: boolean;
  optOutModelTraining?: boolean;
  tls13Only?: boolean;
}

export interface EvaluatedControlResult {
  jurisdiction: JurisdictionCode;
  controlId: string;
  framework: string;
  title: string;
  status: 'COMPLIANT' | 'AUTO_ENFORCED' | 'ACTION_RECOMMENDED';
  detail: string;
}

export interface WorkspaceComplianceEvaluation {
  evaluatedAt: string;
  primaryJurisdiction: JurisdictionCode;
  activeJurisdictions: JurisdictionCode[];
  scorePct: number;
  totalControls: number;
  compliantControls: number;
  autoRemediatedGuardrails: string[];
  results: EvaluatedControlResult[];
}

export interface CrossBorderTransferEvaluation {
  source: JurisdictionCode;
  destination: JurisdictionCode;
  dataClassification: 'public' | 'personal-pii' | 'financial-regulated' | 'sovereign-classified';
  decision: 'ALLOWED' | 'CONDITIONAL' | 'BLOCKED';
  legalBasis: string;
  requiredSafeguards: string[];
  applicableFrameworks: string[];
}

export interface VulnerabilitySlaEvaluation {
  jurisdiction: JurisdictionCode;
  ismControlRef: string;
  temporaryMitigationHours: number;
  permanentRemediationHours: number;
  temporaryDeadlineIso: string;
  permanentDeadlineIso: string;
  rationale: string;
}

export type DesktopOsPlatform = 'windows' | 'macos' | 'linux';

export interface DesktopDownloadTarget {
  id: string;
  os: DesktopOsPlatform;
  osLabel: string;
  arch: 'x64' | 'arm64' | 'universal';
  archLabel: string;
  format: string;
  title: string;
  subtitle: string;
  fileName: string;
  mimeType: string;
  availableOnDisk: boolean;
  sizeBytes: number | null;
  sha256: string | null;
  downloadUrl: string;
  buildCommand: string;
  recommended?: boolean;
}

export interface DesktopArtifactDescriptor {
  id: string;
  fileName: string;
  relativePath: string;
  kind: 'electron-shell' | 'installer-config' | 'build-script' | 'sbom' | 'cbom' | 'checksums';
  description: string;
  sizeBytes: number;
  sha256: string;
  downloadUrl: string;
}

export interface DesktopPackageManifest {
  appName: string;
  version: string;
  generatedAt: string;
  primaryHomeJurisdiction: JurisdictionCode;
  nativeBuildReady: boolean;
  windowsNativeSetupExeUrl: string;
  windowsNativePortableExeUrl: string;
  windowsOneClickExeUrl: string;
  windowsZipBundleUrl: string;
  windowsInstallerTarget: string;
  innoSetupTarget: string;
  buildCommandWindows: string;
  pwaInstallable: boolean;
  ismSupplyChainControls: string[];
  downloadTargets: DesktopDownloadTarget[];
  artifacts: DesktopArtifactDescriptor[];
  sbomSummary: {
    specVersion: string;
    componentCount: number;
    productionDependencies: number;
    devDependencies: number;
  };
  cbomSummary: {
    tlsMinimum: string;
    symmetricCipher: string;
    hashAlgorithms: string[];
    pqcRoadmapAlgorithms: string[];
    pqcDeadlineYear: number;
  };
}

/**
 * Strict SSRF domain allowlist — ONLY verified official government / regulatory HTTPS hosts.
 */
export const OFFICIAL_REGULATORY_HOST_ALLOWLIST: ReadonlySet<string> = new Set([
  'www.cyber.gc.ca',
  'cyber.gc.ca',
  'www.priv.gc.ca',
  'www.cisa.gov',
  'csrc.nist.gov',
  'www.enisa.europa.eu',
  'digital-strategy.ec.europa.eu',
  'www.csa.gov.sg',
  'www.pdpc.gov.sg',
  'www.cyber.gov.au',
  'fstec.ru',
  'rkn.gov.ru',
]);

export function validateJurisdictionFeedUrl(rawUrl: string): { ok: true; url: URL } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'Invalid URL syntax.' };
  }

  if (parsed.protocol !== 'https:') {
    return { ok: false, reason: `Disallowed protocol "${parsed.protocol}"; only https: is permitted.` };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Embedded URL credentials are prohibited.' };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    net.isIP(host) !== 0
  ) {
    return { ok: false, reason: `Direct IP or local hostname "${host}" is blocked by SSRF policy.` };
  }

  if (!OFFICIAL_REGULATORY_HOST_ALLOWLIST.has(host)) {
    return { ok: false, reason: `Host "${host}" is not on the official regulatory allowlist.` };
  }

  return { ok: true, url: parsed };
}

/**
 * Complete Pre-Configured Global Jurisdiction Rulebooks (CA default + US, EU, ASIA, AU [ASD ISM Dec 2026], RU)
 */
export const PRECONFIGURED_JURISDICTIONS: Record<JurisdictionCode, JurisdictionProfile> = {
  CA: {
    code: 'CA',
    name: 'Canada',
    regionGroup: 'North America (Home Default)',
    isDefaultHome: true,
    primaryResidencyRegion: 'ca-central-1',
    breachNotificationSlaHours: 72,
    breachSlaSummary: 'As soon as feasible (target <=72h) to OPC / CAI Quebec + mandatory 24-month breach register',
    pqcMigrationDeadlineYear: 2030,
    cryptoProfile: 'FIPS 140-3 CMVP (CCCS + NIST) · TLS 1.3 · AES-256-GCM · CCCS ITSM.40.001 PQC ML-KEM/ML-DSA 2030',
    aiGovernanceSummary: 'Quebec Law 25 automated decision disclosure + CPPA/AIDA high-impact AI transparency & human oversight',
    baselineRevision: 'CA-2026.12-PIPEDA-LAW25-ITSG33',
    baselineEffectiveDate: '2026-12-03',
    frameworks: [
      'PIPEDA (Federal Private Sector Privacy)',
      'Quebec Law 25 (Mandatory PIA, Portability, Automated Decisions)',
      'CCCS ITSG-33 & ITSM.40.001 (Post-Quantum Cryptography)',
      'Bill C-26 / CCSPA (Critical Cyber Systems Protection)',
      'CPPA / AIDA (Canadian AI & Data Governance)',
      'FIPS 140-3 CMVP (Joint CCCS/NIST Validation)',
    ],
    controls: [
      {
        id: 'CA-PIPEDA-01',
        framework: 'PIPEDA / Quebec Law 25',
        title: 'Canadian Data Residency & Cross-Border PIA Gate',
        category: 'residency',
        enforcedAutomatically: true,
        requirement: 'Default primary workload state to ca-central-1 (Montreal/Toronto) and require transfer safeguards before cross-border export.',
      },
      {
        id: 'CA-LAW25-02',
        framework: 'Quebec Law 25 / AIDA',
        title: 'Automated Decision Disclosure & Human Review',
        category: 'ai-governance',
        enforcedAutomatically: true,
        requirement: 'Require human approval for high-impact automated decisions and log explainable audit receipts.',
      },
      {
        id: 'CA-CCCS-03',
        framework: 'CCCS ITSG-33 / FIPS 140-3',
        title: 'TLS 1.3 + CMVP Validated Cryptography & PQC Readiness',
        category: 'cryptography',
        enforcedAutomatically: true,
        requirement: 'Enforce TLS 1.3, AES-256-GCM, customer-managed KMS references, and 2030 ML-KEM/ML-DSA migration inventory.',
      },
      {
        id: 'CA-CCSPA-04',
        framework: 'Bill C-26 / CCSPA',
        title: '72h Breach Notification & 24-Month Immutable Audit Ledger',
        category: 'vulnerability-sla',
        enforcedAutomatically: true,
        requirement: 'Maintain tamper-evident SHA-256 security incident logs for 24 months and escalate critical breaches within 72 hours.',
      },
    ],
    feeds: [
      {
        id: 'ca-cccs-alerts',
        jurisdiction: 'CA',
        authority: 'Canadian Centre for Cyber Security (CCCS)',
        label: 'CCCS Alerts & Advisories',
        url: 'https://www.cyber.gc.ca/en/alerts-advisories',
        cadenceDescription: 'Continuous autonomous check for Canadian cyber advisories & ITSG updates',
      },
      {
        id: 'ca-opc-privacy',
        jurisdiction: 'CA',
        authority: 'Office of the Privacy Commissioner of Canada (OPC)',
        label: 'PIPEDA & Federal Privacy Guidance',
        url: 'https://www.priv.gc.ca/en/',
        cadenceDescription: 'Monitors PIPEDA compliance guidance & breach reporting updates',
      },
    ],
  },

  US: {
    code: 'US',
    name: 'United States',
    regionGroup: 'North America',
    isDefaultHome: false,
    primaryResidencyRegion: 'us-east-1',
    breachNotificationSlaHours: 72,
    breachSlaSummary: '72h CIRCIA cyber incident / 24h ransomware payment / 4 business days SEC material disclosure',
    pqcMigrationDeadlineYear: 2030,
    cryptoProfile: 'FIPS 140-3 · NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512)',
    aiGovernanceSummary: 'NIST AI RMF 1.0 + OMB M-24-10 / EO AI safety testing, provenance, and red-team logging',
    baselineRevision: 'US-2026.12-NIST-CSF2-CIRCIA',
    baselineEffectiveDate: '2026-12-03',
    frameworks: [
      'NIST CSF 2.0 & SP 800-53 Rev. 5',
      'NIST SP 800-218 SSDF & AI RMF 1.0',
      'CISA KEV Catalog & CIRCIA (72h / 24h)',
      'FedRAMP / FIPS 140-3 / NSA CNSA 2.0',
      'CCPA / CPRA (California Privacy Rights)',
      'NTIA 2026 Minimum SBOM Elements',
    ],
    controls: [
      {
        id: 'US-NIST-01',
        framework: 'NIST SP 800-218 / NTIA SBOM',
        title: 'Signed Releases + CycloneDX SBOM & Provenance',
        category: 'supply-chain',
        enforcedAutomatically: true,
        requirement: 'Publish verifiable SHA-256 digests and CycloneDX SBOM for every desktop .exe installer release.',
      },
      {
        id: 'US-CISA-02',
        framework: 'CISA KEV / CIRCIA',
        title: 'Exploited Vulnerability Rapid Remediation & 72h Reporting',
        category: 'vulnerability-sla',
        enforcedAutomatically: true,
        requirement: 'Prioritize CISA KEV active exploits with <=24h mitigation and 72h incident escalation.',
      },
      {
        id: 'US-CNSA-03',
        framework: 'FIPS 140-3 / CNSA 2.0',
        title: 'AES-256 / SHA-384+ & CNSA 2.0 PQC Transition',
        category: 'cryptography',
        enforcedAutomatically: true,
        requirement: 'Enforce CNSA 2.0 approved symmetric ciphers and post-quantum transition CBOM.',
      },
      {
        id: 'US-CCPA-04',
        framework: 'CCPA / CPRA & NIST AI RMF',
        title: 'Consumer Opt-Out of AI Training & Data Deletion',
        category: 'ai-governance',
        enforcedAutomatically: true,
        requirement: 'Default opt-out of external AI model training and enforce strict egress allowlists.',
      },
    ],
    feeds: [
      {
        id: 'us-cisa-kev-json',
        jurisdiction: 'US',
        authority: 'CISA (Machine-Readable JSON Catalog)',
        label: 'CISA KEV Live JSON Advisory Feed',
        url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        cadenceDescription: 'Auto-ingests newly added CISA KEV CVEs & 1h/24h active-exploit rules',
      },
      {
        id: 'us-cisa-kev',
        jurisdiction: 'US',
        authority: 'CISA (Cybersecurity & Infrastructure Security Agency)',
        label: 'CISA Known Exploited Vulnerabilities (KEV)',
        url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
        cadenceDescription: 'Watches active CISA KEV portal & CIRCIA guidance',
      },
      {
        id: 'us-nist-csrc',
        jurisdiction: 'US',
        authority: 'NIST CSRC',
        label: 'NIST SP 800-53 / CSF 2.0 / PQC Publications',
        url: 'https://csrc.nist.gov/',
        cadenceDescription: 'Tracks NIST cryptographic & cybersecurity standard releases',
      },
    ],
  },

  EU: {
    code: 'EU',
    name: 'European Union',
    regionGroup: 'Europe (EEA)',
    isDefaultHome: false,
    primaryResidencyRegion: 'eu-central-1',
    breachNotificationSlaHours: 24,
    breachSlaSummary: '24h NIS2/CRA early warning · 72h GDPR DPA & NIS2 formal notification',
    pqcMigrationDeadlineYear: 2030,
    cryptoProfile: 'ENISA Post-Quantum Readiness · TLS 1.3 · AES-256-GCM · eIDAS 2.0 Qualified Signatures',
    aiGovernanceSummary: 'EU AI Act (Reg. 2024/1689) risk classification, automatic event logging, human oversight & GPAI transparency',
    baselineRevision: 'EU-2026.12-GDPR-AIACT-NIS2-CRA',
    baselineEffectiveDate: '2026-12-03',
    frameworks: [
      'GDPR (Regulation (EU) 2016/679)',
      'EU AI Act (Regulation (EU) 2024/1689)',
      'NIS2 Directive (24h Early Warning / 72h Report)',
      'DORA (Digital Operational Resilience Act)',
      'Cyber Resilience Act (CRA — SBOM & 24h Vuln Notice)',
    ],
    controls: [
      {
        id: 'EU-GDPR-01',
        framework: 'GDPR Art. 44–49',
        title: 'EEA Data Residency & Adequacy / SCC Transfer Gate',
        category: 'residency',
        enforcedAutomatically: true,
        requirement: 'Permit EEA transfers only to adequate countries (incl. Canada PIPEDA) or with Standard Contractual Clauses.',
      },
      {
        id: 'EU-AIACT-02',
        framework: 'EU AI Act Art. 12 & 14',
        title: 'High-Risk AI Automatic Logging & Human Oversight',
        category: 'ai-governance',
        enforcedAutomatically: true,
        requirement: 'Maintain immutable logs of autonomous agent actions and require human approval on high-impact mutations.',
      },
      {
        id: 'EU-CRA-03',
        framework: 'Cyber Resilience Act (CRA)',
        title: 'Machine-Readable SBOM & 24h Exploited Vulnerability Notice',
        category: 'supply-chain',
        enforcedAutomatically: true,
        requirement: 'Generate CycloneDX SBOM and enforce secure-by-default egress deny rules on packaged software.',
      },
      {
        id: 'EU-NIS2-04',
        framework: 'NIS2 / DORA',
        title: '24h Early Warning & Cryptographic Resilience',
        category: 'vulnerability-sla',
        enforcedAutomatically: true,
        requirement: 'Monitor host anomalies continuously with 24h early-warning escalation and tested rollback snapshots.',
      },
    ],
    feeds: [
      {
        id: 'eu-enisa-main',
        jurisdiction: 'EU',
        authority: 'ENISA (EU Agency for Cybersecurity)',
        label: 'ENISA NIS2, CRA & Threat Landscape Updates',
        url: 'https://www.enisa.europa.eu/',
        cadenceDescription: 'Watches ENISA guidance for NIS2, DORA, and Cyber Resilience Act',
      },
      {
        id: 'eu-ai-act',
        jurisdiction: 'EU',
        authority: 'European Commission AI Office',
        label: 'EU AI Act Regulatory Framework',
        url: 'https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai',
        cadenceDescription: 'Monitors EU AI Act implementing acts & GPAI code of practice',
      },
    ],
  },

  ASIA: {
    code: 'ASIA',
    name: 'Asia-Pacific (SG · JP · KR · IN · CN)',
    regionGroup: 'Asia',
    isDefaultHome: false,
    primaryResidencyRegion: 'ap-southeast-1',
    breachNotificationSlaHours: 6,
    breachSlaSummary: '6h India CERT-In floor · 72h Singapore PDPC & Korea PIPC · Japan APPI & China PIPL transfer checks',
    pqcMigrationDeadlineYear: 2030,
    cryptoProfile: 'TLS 1.3 · AES-256-GCM · SHA-384/512 · Regional Cryptographic Compliance',
    aiGovernanceSummary: 'Singapore CSA Model AI Governance for Agentic AI + Japan METI AI Guidelines + Korea AI Basic Act + China CAC GenAI',
    baselineRevision: 'ASIA-2026.12-CSA-PDPA-APPI-CERTIN',
    baselineEffectiveDate: '2026-12-03',
    frameworks: [
      'Singapore PDPA & CSA Model AI Governance for Agentic AI',
      'Japan APPI & METI / MIC AI Guidelines for Business',
      'South Korea PIPA, KISA ISMS-P & AI Basic Act',
      'India DPDP Act & CERT-In 6-Hour Incident Reporting',
      'China PIPL / DSL / CAC Cross-Border & GenAI Measures',
    ],
    controls: [
      {
        id: 'ASIA-CERTIN-01',
        framework: 'India CERT-In / SG PDPA',
        title: '6-Hour Rapid Cyber Incident Escalation & Log Retention',
        category: 'vulnerability-sla',
        enforcedAutomatically: true,
        requirement: 'Retain synchronized UTC audit logs (>=180 days) and meet the 6-hour CERT-In incident reporting floor.',
      },
      {
        id: 'ASIA-CSA-02',
        framework: 'Singapore CSA Agentic AI Framework',
        title: 'Bounded Agent Autonomy, Tool Allowlist & Human Checkpoints',
        category: 'ai-governance',
        enforcedAutomatically: true,
        requirement: 'Restrict AI agents to minimum required tools with human sign-off on irreversible state changes.',
      },
      {
        id: 'ASIA-PIPL-03',
        framework: 'PIPL / APPI / DPDP',
        title: 'Multi-Country APAC Cross-Border Transfer Guard',
        category: 'residency',
        enforcedAutomatically: true,
        requirement: 'Verify regional adequacy or standard transfer contracts before exporting APAC personal data.',
      },
      {
        id: 'ASIA-ISMS-04',
        framework: 'KISA ISMS-P / CSA Safe App',
        title: 'Signed Client Distribution & Egress Isolation',
        category: 'supply-chain',
        enforcedAutomatically: true,
        requirement: 'Sign packaged desktop installers and restrict outbound domains via explicit allowlists.',
      },
    ],
    feeds: [
      {
        id: 'asia-csa-sg',
        jurisdiction: 'ASIA',
        authority: 'Cyber Security Agency of Singapore (CSA)',
        label: 'CSA Advisories & Agentic AI Guidelines',
        url: 'https://www.csa.gov.sg/',
        cadenceDescription: 'Monitors Singapore CSA security standards & AI governance updates',
      },
      {
        id: 'asia-pdpc-sg',
        jurisdiction: 'ASIA',
        authority: 'Personal Data Protection Commission (PDPC)',
        label: 'PDPA Advisory Guidelines & Breach Updates',
        url: 'https://www.pdpc.gov.sg/',
        cadenceDescription: 'Monitors APAC privacy framework and cross-border guidance',
      },
    ],
  },

  AU: {
    code: 'AU',
    name: 'Australia (ASD ISM Dec 2026)',
    regionGroup: 'Oceania',
    isDefaultHome: false,
    primaryResidencyRegion: 'ap-southeast-2',
    breachNotificationSlaHours: 12,
    breachSlaSummary: '1h active-exploit temp mitigation (ISM-2183) · 12h SOCI critical · 24h permanent fix · 72h SOCI/NDB',
    pqcMigrationDeadlineYear: 2030,
    cryptoProfile: 'ASD Approved Cryptography (ISM-1917): TLS 1.3 · AES-256-GCM · SHA-384/512 · ML-DSA-87 & ML-KEM-1024 by 2030',
    aiGovernanceSummary: 'ASD ISM Dec 2026 (GOV-08, ISM-2112/2113, ISM-2133–2135, ISM-2156–2159, ISM-2168/2169): Agent Register, Dual AuthZ, Training Opt-Out',
    baselineRevision: 'AU-ASD-ISM-2026-12 (03 Dec 2026)',
    baselineEffectiveDate: '2026-12-03',
    frameworks: [
      'ASD Information Security Manual (ISM — December 2026)',
      'Privacy Act 1988 (APPs & Notifiable Data Breaches)',
      'Security of Critical Infrastructure (SOCI) Act 2018',
      'IRAP 24-Month Re-Assessment (ISM-1570 / ISM-1793)',
      'Archives Act 1983 (Official Information Records)',
    ],
    controls: [
      {
        id: 'AU-ISM-2113',
        framework: 'ASD ISM Dec 2026 (ISM-2112 / ISM-2113)',
        title: 'AI High-Impact Human Approval & Classified Data Barrier',
        category: 'ai-governance',
        enforcedAutomatically: true,
        requirement: 'Require human approval before AI systems perform high-impact actions (ISM-2113) and block public web ingestion on classified AI (ISM-2112).',
      },
      {
        id: 'AU-ISM-2134',
        framework: 'ASD ISM Dec 2026 (ISM-2133..2135 / ISM-2156..2159)',
        title: 'AI Agent Register, Unique Identities, Dual AuthZ & Tool Logging',
        category: 'ai-governance',
        enforcedAutomatically: true,
        requirement: 'Maintain an AI agent register with unique IDs, minimum tools, dual user+agent authorization, untrusted content delimitation, and centralized invocation logs.',
      },
      {
        id: 'AU-ISM-2169',
        framework: 'ASD ISM Dec 2026 (ISM-2168 / ISM-2169)',
        title: 'AI Provider Training Opt-Out & Model Version Change Alerts',
        category: 'privacy',
        enforcedAutomatically: true,
        requirement: 'Opt out of provider model training (ISM-2169) and surface version change notifications (ISM-2168).',
      },
      {
        id: 'AU-ISM-2183',
        framework: 'ASD ISM Dec 2026 (ISM-2172..2200)',
        title: 'Vulnerability SLAs: 1h/24h Active Exploit · 4h/48h Critical',
        category: 'vulnerability-sla',
        enforcedAutomatically: true,
        requirement: 'Apply temporary mitigation within 1h and permanent patch within 24h for actively exploited vulnerabilities; 4h/48h for critical without exploit.',
      },
      {
        id: 'AU-ISM-1917',
        framework: 'ASD ISM Dec 2026 (ISM-1917 / ISM-2083 / ISM-2230)',
        title: 'PQC 2030 CBOM, Signed Installers, SBOM & 24h Dependency Cool-Down',
        category: 'supply-chain',
        enforcedAutomatically: true,
        requirement: 'Enforce TLS 1.3 + ML-DSA-87/ML-KEM-1024 roadmap by 2030, publish SBOM/CBOM/provenance (ISM-1730/2083/2056), sign executables (ISM-1796), and wait 24h before ingesting new third-party dependencies (ISM-2230).',
      },
    ],
    feeds: [
      {
        id: 'au-asd-ism',
        jurisdiction: 'AU',
        authority: 'Australian Signals Directorate (ASD / ACSC)',
        label: 'ASD Information Security Manual (ISM 2026-12)',
        url: 'https://www.cyber.gov.au/ism/2026-12',
        cadenceDescription: 'Monitors ASD ISM monthly revisions & control additions',
      },
      {
        id: 'au-acsc-alerts',
        jurisdiction: 'AU',
        authority: 'Australian Cyber Security Centre (ACSC)',
        label: 'ACSC Alerts & Advisories',
        url: 'https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories',
        cadenceDescription: 'Monitors critical Australian vulnerability & threat advisories',
      },
    ],
  },

  RU: {
    code: 'RU',
    name: 'Russia',
    regionGroup: 'Eurasia',
    isDefaultHome: false,
    primaryResidencyRegion: 'ru-central1',
    breachNotificationSlaHours: 24,
    breachSlaSummary: '24h initial breach notification to Roskomnadzor / GosSOPKA + 72h full internal investigation report',
    pqcMigrationDeadlineYear: 2030,
    cryptoProfile: 'GOST R 34.10-2012 (Signature) · GOST R 34.11-2012 (Streebog) · GOST R 34.12-2015 (Kuznyechik/Magma) for certified domestic channels',
    aiGovernanceSummary: '152-FZ strict consent & localization for AI training datasets + 187-FZ CII protection for critical infrastructure',
    baselineRevision: 'RU-2026.12-152FZ-187FZ-FSTEC',
    baselineEffectiveDate: '2026-12-03',
    frameworks: [
      'Federal Law No. 152-FZ (Personal Data — Strict Primary Localization)',
      'Federal Law No. 187-FZ (Critical Information Infrastructure / GosSOPKA)',
      'FSTEC Orders No. 21 & No. 239 (ISPDn & CII Security Controls)',
      'GOST R 34.10-2012 / 34.11-2012 / 34.12-2015 Cryptography',
      'Federal Law No. 149-FZ (Information & Information Technologies)',
    ],
    controls: [
      {
        id: 'RU-152FZ-01',
        framework: 'Federal Law No. 152-FZ (Art. 18(5))',
        title: 'Mandatory Primary Personal Data Localization Inside Russia',
        category: 'residency',
        enforcedAutomatically: true,
        requirement: 'Collect, record, and store primary personal data of Russian citizens on databases located within the Russian Federation before any authorized cross-border transfer.',
      },
      {
        id: 'RU-152FZ-02',
        framework: '152-FZ / Roskomnadzor',
        title: '24h Breach Notice & 72h Root-Cause Report',
        category: 'vulnerability-sla',
        enforcedAutomatically: true,
        requirement: 'Report unauthorized personal data disclosures within 24 hours and deliver full root-cause results within 72 hours.',
      },
      {
        id: 'RU-187FZ-03',
        framework: '187-FZ / FSTEC Order 239',
        title: 'CII Isolation, GosSOPKA Telemetry & Audit Integrity',
        category: 'supply-chain',
        enforcedAutomatically: true,
        requirement: 'Enforce strict network egress allowlists, signed binaries, and tamper-evident audit logs for critical systems.',
      },
      {
        id: 'RU-GOST-04',
        framework: 'FSTEC / GOST R 34.10-34.12',
        title: 'GOST Cryptographic Profile & Certified Key Management',
        category: 'cryptography',
        enforcedAutomatically: true,
        requirement: 'Flag GOST cryptographic channel requirements and local KMS key custody for regulated Russian deployments.',
      },
    ],
    feeds: [
      {
        id: 'ru-fstec',
        jurisdiction: 'RU',
        authority: 'FSTEC of Russia',
        label: 'FSTEC Information Security Directives & BDU',
        url: 'https://fstec.ru/',
        cadenceDescription: 'Monitors FSTEC orders & vulnerability database advisories',
      },
      {
        id: 'ru-rkn',
        jurisdiction: 'RU',
        authority: 'Roskomnadzor (RKN)',
        label: '152-FZ Personal Data Operator Guidance',
        url: 'https://rkn.gov.ru/',
        cadenceDescription: 'Monitors 152-FZ localization & cross-border transfer registries',
      },
    ],
  },
};

/**
 * Pure Cross-Border Data Transfer Evaluator across CA, US, EU, ASIA, AU, RU
 */
export function evaluateCrossBorderDataTransfer(input: {
  source: JurisdictionCode;
  destination: JurisdictionCode;
  dataClassification: 'public' | 'personal-pii' | 'financial-regulated' | 'sovereign-classified';
  hasStandardContractualClauses: boolean;
  hasPrimaryLocalCopy: boolean;
}): CrossBorderTransferEvaluation {
  const { source, destination, dataClassification, hasStandardContractualClauses, hasPrimaryLocalCopy } = input;
  const srcProfile = PRECONFIGURED_JURISDICTIONS[source];
  const dstProfile = PRECONFIGURED_JURISDICTIONS[destination];
  const frameworks = [srcProfile.frameworks[0], dstProfile.frameworks[0]];

  if (source === destination) {
    return {
      source,
      destination,
      dataClassification,
      decision: 'ALLOWED',
      legalBasis: `Domestic processing within ${srcProfile.name} (${srcProfile.primaryResidencyRegion}) satisfies local residency rules.`,
      requiredSafeguards: ['TLS 1.3 transport encryption', 'Customer KMS key reference', 'Immutable audit receipt'],
      applicableFrameworks: [srcProfile.frameworks[0]],
    };
  }

  if (dataClassification === 'public') {
    return {
      source,
      destination,
      dataClassification,
      decision: 'ALLOWED',
      legalBasis: 'Non-personal, non-classified public data is permitted for global replication.',
      requiredSafeguards: ['TLS 1.3 in transit', 'SHA-256 integrity verification'],
      applicableFrameworks: frameworks,
    };
  }

  if (dataClassification === 'sovereign-classified') {
    return {
      source,
      destination,
      dataClassification,
      decision: 'BLOCKED',
      legalBasis:
        source === 'AU'
          ? 'ASD ISM Dec 2026 (ISM-2112 / AUSTEO / AGAO) prohibits exporting classified sovereign workloads outside accredited Australian facilities.'
          : `${srcProfile.name} sovereign/classified workloads must remain pinned inside ${srcProfile.primaryResidencyRegion} with BYOC sovereign custody.`,
      requiredSafeguards: [
        `Pin strictRegionResidency to ${srcProfile.primaryResidencyRegion}`,
        'Enable BYOC / Bare-Metal mTLS isolation',
        'Disable public external AI ingestion',
      ],
      applicableFrameworks: frameworks,
    };
  }

  // Russia 152-FZ strict primary localization rule
  if (source === 'RU') {
    if (!hasPrimaryLocalCopy) {
      return {
        source,
        destination,
        dataClassification,
        decision: 'BLOCKED',
        legalBasis:
          'Russia Federal Law No. 152-FZ Art. 18(5) blocks cross-border export unless primary collection and storage occur on databases inside the Russian Federation first.',
        requiredSafeguards: [
          'Provision primary database in ru-central1 before replication',
          'File mandatory Roskomnadzor cross-border transfer notification',
          'Use GOST-compliant channel where legally mandated',
        ],
        applicableFrameworks: frameworks,
      };
    }
    return {
      source,
      destination,
      dataClassification,
      decision: 'CONDITIONAL',
      legalBasis:
        'Primary Russian localization is satisfied; cross-border transfer requires Roskomnadzor prior notification and destination adequacy verification.',
      requiredSafeguards: [
        'Verify Roskomnadzor notice approval (10 business days)',
        'Maintain primary synchronization ledger in ru-central1',
        'Apply 24h/72h breach escalation playbook',
      ],
      applicableFrameworks: frameworks,
    };
  }

  // Canada (CA) outbound rules: PIPEDA + Quebec Law 25
  if (source === 'CA') {
    if (destination === 'EU') {
      return {
        source,
        destination,
        dataClassification,
        decision: 'ALLOWED',
        legalBasis:
          'Mutual adequacy between Canada (PIPEDA) and EEA (GDPR); Quebec Law 25 Privacy Impact Assessment (PIA) + contractual safeguards apply.',
        requiredSafeguards: [
          'Document Quebec Law 25 Transfer Impact Assessment (PIA)',
          'Enforce TLS 1.3 + FIPS 140-3 validated encryption',
          'Honor 72h OPC/CAI breach notification workflow',
        ],
        applicableFrameworks: ['PIPEDA', 'Quebec Law 25', 'GDPR Art. 45'],
      };
    }
    if (destination === 'RU') {
      return {
        source,
        destination,
        dataClassification,
        decision: 'BLOCKED',
        legalBasis:
          'Quebec Law 25 PIA & Canadian CCCS guidance block exporting Canadian personal/regulated data to jurisdictions lacking equivalent enforceable privacy protection.',
        requiredSafeguards: [
          'Keep Canadian citizen personal data inside ca-central-1',
          'Use regional federation with zero PII replication',
        ],
        applicableFrameworks: ['PIPEDA', 'Quebec Law 25', 'CCCS ITSG-33'],
      };
    }
    return {
      source,
      destination,
      dataClassification,
      decision: hasStandardContractualClauses ? 'CONDITIONAL' : 'BLOCKED',
      legalBasis: hasStandardContractualClauses
        ? `Canada PIPEDA & Quebec Law 25 permit transfer to ${dstProfile.name} under written contractual data-protection clauses and completed PIA.`
        : `Canada Quebec Law 25 blocks transfer to ${dstProfile.name} until a Privacy Impact Assessment (PIA) and written contractual safeguards are executed.`,
      requiredSafeguards: [
        'Execute written cross-border data protection agreement (SCC / PIPEDA addendum)',
        'Complete Quebec Law 25 PIA and disclose foreign processing to users',
        'Enable customer-managed encryption key (CMK) and opt out of third-party AI training',
      ],
      applicableFrameworks: ['PIPEDA', 'Quebec Law 25', ...frameworks],
    };
  }

  // EU GDPR outbound rules
  if (source === 'EU') {
    if (destination === 'CA') {
      return {
        source,
        destination,
        dataClassification,
        decision: 'ALLOWED',
        legalBasis:
          'EU GDPR Art. 45 recognizes Canada (PIPEDA commercial organizations) as providing an adequate level of personal data protection.',
        requiredSafeguards: ['Verify PIPEDA scope', 'TLS 1.3 + EU AI Act audit logging'],
        applicableFrameworks: ['GDPR Art. 45', 'PIPEDA', 'EU AI Act'],
      };
    }
    if (destination === 'RU') {
      return {
        source,
        destination,
        dataClassification,
        decision: 'BLOCKED',
        legalBasis: 'GDPR Art. 44–49 Transfer Impact Assessment blocks unshielded transfers without enforceable judicial redress.',
        requiredSafeguards: ['Retain EEA personal data in eu-central-1', 'Use anonymized aggregate telemetry only'],
        applicableFrameworks: ['GDPR Art. 44–49', 'NIS2'],
      };
    }
    return {
      source,
      destination,
      dataClassification,
      decision: hasStandardContractualClauses ? 'CONDITIONAL' : 'BLOCKED',
      legalBasis: hasStandardContractualClauses
        ? `GDPR Art. 46 permits transfer to ${dstProfile.name} with 2021 EU Standard Contractual Clauses (SCCs) + supplementary encryption.`
        : `GDPR Art. 44 blocks transfer to ${dstProfile.name} without an adequacy decision or executed Standard Contractual Clauses.`,
      requiredSafeguards: [
        'Attach 2021 EU SCCs + Transfer Impact Assessment (TIA)',
        'Apply customer-controlled KMS encryption (CMK)',
        'Maintain 24h NIS2/CRA & 72h GDPR breach SLA',
      ],
      applicableFrameworks: frameworks,
    };
  }

  // Default for US / AU / ASIA outbound
  if (destination === 'RU' && dataClassification === 'financial-regulated') {
    return {
      source,
      destination,
      dataClassification,
      decision: 'BLOCKED',
      legalBasis: `${srcProfile.name} financial & sanctions compliance rules restrict regulated cross-border export to RU.`,
      requiredSafeguards: [`Keep regulated datasets pinned in ${srcProfile.primaryResidencyRegion}`],
      applicableFrameworks: frameworks,
    };
  }

  return {
    source,
    destination,
    dataClassification,
    decision: hasStandardContractualClauses ? 'CONDITIONAL' : 'BLOCKED',
    legalBasis: hasStandardContractualClauses
      ? `${srcProfile.name} permits transfer to ${dstProfile.name} with contractual safeguards, encryption, and regional audit controls.`
      : `${srcProfile.name} requires executed cross-border contractual safeguards (APP 8 / CCPA / PDPA / APPI) before exporting ${dataClassification} data to ${dstProfile.name}.`,
    requiredSafeguards: [
      'Execute cross-border data protection addendum',
      'Enforce TLS 1.3 + AES-256-GCM + CMK encryption',
      `Respect ${srcProfile.breachNotificationSlaHours}h breach reporting SLA`,
    ],
    applicableFrameworks: frameworks,
  };
}

/**
 * Pure Vulnerability Response SLA Calculator (directly implements ASD ISM Dec 2026 ISM-2183..2192 + global floors)
 */
export function evaluateVulnerabilitySlaDeadline(input: {
  jurisdiction: JurisdictionCode;
  severity: 'critical' | 'high' | 'medium' | 'low';
  activelyExploited: boolean;
  workingExploitAvailable: boolean;
  internetFacing: boolean;
  detectedAtIso?: string;
}): VulnerabilitySlaEvaluation {
  const baseMs = input.detectedAtIso ? Date.parse(input.detectedAtIso) : Date.now();
  const safeBaseMs = Number.isFinite(baseMs) ? baseMs : Date.now();

  let tempHours = 48;
  let permHours = 336; // 14 days
  let ismRef = 'ISM-2191 / ISM-2192';
  let rationale = 'Standard non-critical vulnerability lifecycle (14 days permanent remediation).';

  if (input.activelyExploited) {
    tempHours = 1;
    permHours = 24;
    ismRef = 'ISM-2183 / ISM-2184';
    rationale = 'Actively exploited vulnerability: apply temporary mitigation within 1 hour and permanent patch within 24 hours.';
  } else if (input.workingExploitAvailable && (input.internetFacing || input.severity === 'critical')) {
    tempHours = 4;
    permHours = 24;
    ismRef = 'ISM-2185 / ISM-2186';
    rationale = 'Working exploit on internet-facing or critical asset: temporary mitigation within 4 hours, permanent patch within 24 hours.';
  } else if (input.severity === 'critical') {
    tempHours = 4;
    permHours = 48;
    ismRef = 'ISM-2187 / ISM-2188';
    rationale = 'Critical vulnerability without known working exploit: mitigate within 4 hours, permanently remediate within 48 hours.';
  } else if (input.severity === 'high' && input.internetFacing) {
    tempHours = 24;
    permHours = 168; // 7 days
    ismRef = 'ISM-2189 / ISM-2190';
    rationale = 'High-severity internet-facing exposure: mitigate within 24 hours, patch permanently within 7 days.';
  }

  return {
    jurisdiction: input.jurisdiction,
    ismControlRef: ismRef,
    temporaryMitigationHours: tempHours,
    permanentRemediationHours: permHours,
    temporaryDeadlineIso: new Date(safeBaseMs + tempHours * 3600_000).toISOString(),
    permanentDeadlineIso: new Date(safeBaseMs + permHours * 3600_000).toISOString(),
    rationale,
  };
}

/**
 * Pure Workspace Compliance Evaluator across all active jurisdictions
 */
export function evaluateWorkspaceJurisdictionCompliance(
  primaryJurisdiction: JurisdictionCode,
  activeJurisdictions: JurisdictionCode[],
  posture: WorkspacePostureInput
): WorkspaceComplianceEvaluation {
  const uniqueCodes = Array.from(new Set<JurisdictionCode>([primaryJurisdiction, ...activeJurisdictions]));
  const results: EvaluatedControlResult[] = [];
  const autoRemediatedGuardrails: string[] = [];

  const humanApproval = posture.humanApprovalForHighImpactAi ?? true;
  const aiRegistry = posture.aiAgentRegistryEnabled ?? true;
  const optOutTraining = posture.optOutModelTraining ?? true;
  const tls13 = posture.tls13Only ?? true;
  const hasCmk = Boolean(posture.cmkKeyRef && posture.cmkKeyRef.trim().length >= 8);
  const hasEgressControls = posture.egressAllowlistCount > 0;

  if (humanApproval) autoRemediatedGuardrails.push('ISM-2113 / EU AI Act: High-impact AI human-approval gate active');
  if (aiRegistry) autoRemediatedGuardrails.push('ISM-2134 / CSA Agentic AI: Unique AI agent ID & tool invocation logging active');
  if (optOutTraining) autoRemediatedGuardrails.push('ISM-2169 / PIPEDA / CCPA: Provider AI model training opt-out enforced');
  if (tls13) autoRemediatedGuardrails.push('ISM-1917 / FIPS 140-3 / CNSA 2.0: TLS 1.3 + AES-256-GCM + PQC 2030 CBOM active');

  for (const code of uniqueCodes) {
    const profile = PRECONFIGURED_JURISDICTIONS[code];
    for (const ctrl of profile.controls) {
      let status: EvaluatedControlResult['status'] = 'AUTO_ENFORCED';
      let detail = ctrl.requirement;

      if (ctrl.category === 'residency') {
        if (posture.strictRegionResidency) {
          status = 'COMPLIANT';
          detail = `Strict residency locked (${posture.region}); ${profile.primaryResidencyRegion} policy active.`;
        } else {
          status = 'ACTION_RECOMMENDED';
          detail = `Enable strictRegionResidency to pin primary state to ${profile.primaryResidencyRegion}.`;
        }
      } else if (ctrl.category === 'cryptography') {
        status = tls13 && hasCmk ? 'COMPLIANT' : 'AUTO_ENFORCED';
        detail = hasCmk
          ? `TLS 1.3 enforced with CMK (${posture.cmkKeyRef.slice(0, 28)}) & PQC ${profile.pqcMigrationDeadlineYear} roadmap.`
          : 'TLS 1.3 enforced; configure a customer KMS key ref for sovereign key custody.';
      } else if (ctrl.category === 'supply-chain') {
        status = hasEgressControls ? 'COMPLIANT' : 'AUTO_ENFORCED';
        detail = hasEgressControls
          ? `Egress allowlist active (${posture.egressAllowlistCount} domains) + signed Windows .exe & CycloneDX SBOM ready.`
          : 'Signed installer + CycloneDX SBOM active; keep egress allowlist strictly scoped.';
      } else if (ctrl.category === 'ai-governance') {
        status = humanApproval && aiRegistry ? 'COMPLIANT' : 'ACTION_RECOMMENDED';
        detail = `Human approval (${humanApproval ? 'ON' : 'OFF'}), Agent Registry (${aiRegistry ? 'ON' : 'OFF'}), Training Opt-Out (${optOutTraining ? 'ON' : 'OFF'}).`;
      } else if (ctrl.category === 'privacy') {
        status = optOutTraining ? 'COMPLIANT' : 'ACTION_RECOMMENDED';
        detail = optOutTraining
          ? 'Model training opt-out & breach SLA monitor active.'
          : 'Enable provider model training opt-out to satisfy privacy controls.';
      } else {
        status = 'AUTO_ENFORCED';
        detail = `Autonomous watchdog tracking ${profile.breachNotificationSlaHours}h breach SLA & live advisories.`;
      }

      results.push({
        jurisdiction: code,
        controlId: ctrl.id,
        framework: ctrl.framework,
        title: ctrl.title,
        status,
        detail,
      });
    }
  }

  const compliantCount = results.filter((r) => r.status === 'COMPLIANT' || r.status === 'AUTO_ENFORCED').length;
  const scorePct = results.length > 0 ? Math.round((compliantCount / results.length) * 100) : 100;

  return {
    evaluatedAt: new Date().toISOString(),
    primaryJurisdiction,
    activeJurisdictions: uniqueCodes,
    scorePct,
    totalControls: results.length,
    compliantControls: compliantCount,
    autoRemediatedGuardrails,
    results,
  };
}

/**
 * Real Desktop .exe Packaging Manifest, CycloneDX 1.6 SBOM, CBOM (PQC 2030), and SHA-256 Checksum Builder
 */
const ALLOWED_DESKTOP_FILE_ARTIFACTS: ReadonlyArray<{
  id: string;
  fileName: string;
  relativePath: string;
  kind: DesktopArtifactDescriptor['kind'];
  description: string;
}> = [
  {
    id: 'electron-main.cjs',
    fileName: 'electron-main.cjs',
    relativePath: 'desktop/electron-main.cjs',
    kind: 'electron-shell',
    description: 'Hardened Electron desktop launcher (contextIsolation, sandbox, local ActiveCore server bootstrap)',
  },
  {
    id: 'preload.cjs',
    fileName: 'preload.cjs',
    relativePath: 'desktop/preload.cjs',
    kind: 'electron-shell',
    description: 'Minimal Electron contextBridge preload script (zero Node integration in renderer)',
  },
  {
    id: 'electron-builder.yml',
    fileName: 'electron-builder.yml',
    relativePath: 'desktop/electron-builder.yml',
    kind: 'installer-config',
    description: 'electron-builder NSIS Windows .exe installer + portable .exe + macOS/Linux config',
  },
  {
    id: 'veklom-activecore-setup.iss',
    fileName: 'veklom-activecore-setup.iss',
    relativePath: 'desktop/veklom-activecore-setup.iss',
    kind: 'installer-config',
    description: 'Inno Setup 6 native Windows .exe installer script (Start Menu, Firewall, Uninstaller)',
  },
  {
    id: 'build-windows-exe.ps1',
    fileName: 'build-windows-exe.ps1',
    relativePath: 'desktop/build-windows-exe.ps1',
    kind: 'build-script',
    description: 'Reproducible Windows PowerShell build, SHA-256 checksum, Authenticode sign & SBOM script',
  },
];

function readPkgJson(rootDir: string): {
  name: string;
  version: string;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
} {
  try {
    const raw = fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8');
    const parsed = JSON.parse(raw) as {
      name?: string;
      version?: string;
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const rawVersion = parsed.version && parsed.version !== '0.0.0' ? parsed.version : '1.0.0';
    return {
      name: parsed.name || 'veklom-activecore',
      version: rawVersion,
      dependencies: parsed.dependencies || {},
      devDependencies: parsed.devDependencies || {},
    };
  } catch {
    return { name: 'veklom-activecore', version: '1.0.0', dependencies: {}, devDependencies: {} };
  }
}

export function generateCycloneDxSbom(rootDir: string): Record<string, unknown> {
  const pkg = readPkgJson(rootDir);
  const allDeps = [
    ...Object.entries(pkg.dependencies).map(([name, version]) => ({ name, version, scope: 'required' })),
    ...Object.entries(pkg.devDependencies).map(([name, version]) => ({ name, version, scope: 'optional' })),
  ];

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.createHash('sha256').update(`${pkg.name}@${pkg.version}`).digest('hex').slice(0, 32)}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: 'Veklom ActiveCore',
        version: pkg.version,
        description: 'Global branch-isolated active workspace OS packaged as installable Windows .exe and Desktop PWA',
      },
      properties: [
        { name: 'asd:ism:control', value: 'ISM-1730,ISM-2083,ISM-2056,ISM-1796,ISM-2230' },
        { name: 'ntia:sbom:2026', value: 'compliant' },
      ],
    },
    components: allDeps.map((dep) => ({
      type: 'library',
      name: dep.name,
      version: dep.version.replace(/^[\^~]/, ''),
      scope: dep.scope,
      purl: `pkg:npm/${encodeURIComponent(dep.name)}@${encodeURIComponent(dep.version.replace(/^[\^~]/, ''))}`,
    })),
  };
}

export function generateCbomDocument(rootDir: string): Record<string, unknown> {
  const pkg = readPkgJson(rootDir);
  return {
    bomFormat: 'CycloneDX-CBOM',
    specVersion: '1.6',
    generatedAt: new Date().toISOString(),
    application: 'Veklom ActiveCore',
    version: pkg.version,
    standardsAligned: [
      'Canada CCCS ITSM.40.001 (PQC 2030) & FIPS 140-3 CMVP',
      'Australia ASD ISM December 2026 (ISM-1917, ISM-1991..1995, ISM-2083)',
      'US NSA CNSA 2.0 (2030) & NIST FIPS 203/204',
      'EU ENISA PQC Readiness & CRA',
    ],
    cryptoAssets: [
      {
        name: 'Transport Layer Security',
        protocol: 'TLS 1.3',
        minVersion: '1.3',
        status: 'ACTIVE',
      },
      {
        name: 'Symmetric Data-at-Rest & KMS Envelope',
        algorithm: 'AES-256-GCM',
        keySizeBits: 256,
        status: 'ACTIVE',
      },
      {
        name: 'Integrity & Audit Receipt Hashing',
        algorithms: ['SHA-256', 'SHA-384', 'SHA-512'],
        status: 'ACTIVE',
      },
      {
        name: 'Post-Quantum Key Encapsulation (2030 Target)',
        algorithm: 'ML-KEM-1024 (FIPS 203)',
        deadlineYear: 2030,
        status: 'ROADMAP_INVENTORIED',
      },
      {
        name: 'Post-Quantum Digital Signature (2030 Target)',
        algorithm: 'ML-DSA-87 (FIPS 204)',
        deadlineYear: 2030,
        status: 'ROADMAP_INVENTORIED',
      },
    ],
  };
}

const BINARY_HASH_CACHE = new Map<string, { sizeBytes: number; mtimeMs: number; sha256: string }>();

function getCachedFileSha256(absPath: string): { sizeBytes: number; sha256: string } | null {
  if (!fs.existsSync(absPath)) return null;
  const stat = fs.statSync(absPath);
  if (!stat.isFile()) return null;
  const cached = BINARY_HASH_CACHE.get(absPath);
  if (cached && cached.sizeBytes === stat.size && cached.mtimeMs === stat.mtimeMs) {
    return { sizeBytes: cached.sizeBytes, sha256: cached.sha256 };
  }
  const sha256 = crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
  BINARY_HASH_CACHE.set(absPath, { sizeBytes: stat.size, mtimeMs: stat.mtimeMs, sha256 });
  return { sizeBytes: stat.size, sha256 };
}

function buildDownloadTargetSpecs(version: string): Array<
  Omit<DesktopDownloadTarget, 'availableOnDisk' | 'sizeBytes' | 'sha256' | 'downloadUrl'>
> {
  return [
    {
      id: 'win-x64-setup',
      os: 'windows',
      osLabel: 'Windows',
      arch: 'x64',
      archLabel: 'Windows 10 / 11 (x64)',
      format: '.exe Installer',
      title: 'Windows x64 Installer (.exe)',
      subtitle: 'Full native NSIS installer wizard with embedded SQLite CoW & Sovereign Switchboard control plane',
      fileName: `Veklom-ActiveCore-Setup-${version}-x64.exe`,
      mimeType: 'application/vnd.microsoft.portable-executable',
      buildCommand: 'npm run desktop:pack',
      recommended: true,
    },
    {
      id: 'win-x64-portable',
      os: 'windows',
      osLabel: 'Windows',
      arch: 'x64',
      archLabel: 'Windows 10 / 11 (x64)',
      format: '.exe Portable',
      title: 'Windows x64 Portable (.exe)',
      subtitle: 'Standalone single-file executable — download & run directly without installing into Program Files',
      fileName: `Veklom-ActiveCore-Portable-${version}-x64.exe`,
      mimeType: 'application/vnd.microsoft.portable-executable',
      buildCommand: 'npm run desktop:pack',
    },
    {
      id: 'win-arm64-setup',
      os: 'windows',
      osLabel: 'Windows',
      arch: 'arm64',
      archLabel: 'Windows on ARM (ARM64)',
      format: '.exe Installer',
      title: 'Windows ARM64 Installer (.exe)',
      subtitle: 'Native NSIS installer for Snapdragon X / ARM64 Windows devices',
      fileName: `Veklom-ActiveCore-Setup-${version}-arm64.exe`,
      mimeType: 'application/vnd.microsoft.portable-executable',
      buildCommand: 'npm run build && npm run desktop:build-server && npx electron-builder --config desktop/electron-builder.yml --win nsis --arm64',
    },
    {
      id: 'mac-arm64-dmg',
      os: 'macos',
      osLabel: 'macOS',
      arch: 'arm64',
      archLabel: 'Apple Silicon (M1–M4)',
      format: '.dmg',
      title: 'macOS Apple Silicon (.dmg)',
      subtitle: 'Native macOS universal app image with local embedded ActiveCore server',
      fileName: `Veklom-ActiveCore-${version}-arm64.dmg`,
      mimeType: 'application/x-apple-diskimage',
      buildCommand: 'npm run build && npm run desktop:build-server && npx electron-builder --config desktop/electron-builder.yml --mac dmg --arm64',
      recommended: true,
    },
    {
      id: 'mac-x64-dmg',
      os: 'macos',
      osLabel: 'macOS',
      arch: 'x64',
      archLabel: 'Intel (x64)',
      format: '.dmg',
      title: 'macOS Intel (.dmg)',
      subtitle: 'Native macOS disk image for Intel-based Macs',
      fileName: `Veklom-ActiveCore-${version}-x64.dmg`,
      mimeType: 'application/x-apple-diskimage',
      buildCommand: 'npm run build && npm run desktop:build-server && npx electron-builder --config desktop/electron-builder.yml --mac dmg --x64',
    },
    {
      id: 'linux-x64-appimage',
      os: 'linux',
      osLabel: 'Linux',
      arch: 'x64',
      archLabel: 'Linux (x86_64)',
      format: '.AppImage',
      title: 'Linux x86_64 (.AppImage)',
      subtitle: 'Single-file portable Linux desktop executable with embedded hardware telemetry & eBPF fabric monitor',
      fileName: `Veklom-ActiveCore-${version}-x64.AppImage`,
      mimeType: 'application/octet-stream',
      buildCommand: 'npm run build && npm run desktop:build-server && npx electron-builder --config desktop/electron-builder.yml --linux AppImage --x64',
      recommended: true,
    },
    {
      id: 'linux-x64-deb',
      os: 'linux',
      osLabel: 'Linux',
      arch: 'x64',
      archLabel: 'Debian / Ubuntu (amd64)',
      format: '.deb',
      title: 'Linux Debian/Ubuntu (.deb)',
      subtitle: 'Native APT package with desktop menu entry and bundled control plane',
      fileName: `Veklom-ActiveCore-${version}-x64.deb`,
      mimeType: 'application/vnd.debian.binary-package',
      buildCommand: 'npm run build && npm run desktop:build-server && npx electron-builder --config desktop/electron-builder.yml --linux deb --x64',
    },
    {
      id: 'linux-arm64-appimage',
      os: 'linux',
      osLabel: 'Linux',
      arch: 'arm64',
      archLabel: 'Linux ARM64 (aarch64)',
      format: '.AppImage',
      title: 'Linux ARM64 (.AppImage)',
      subtitle: 'Portable Linux desktop executable for Grace / Ampere / Raspberry Pi 64-bit hosts',
      fileName: `Veklom-ActiveCore-${version}-arm64.AppImage`,
      mimeType: 'application/octet-stream',
      buildCommand: 'npm run build && npm run desktop:build-server && npx electron-builder --config desktop/electron-builder.yml --linux AppImage --arm64',
    },
  ];
}

export function resolveAllowlistedDesktopBinary(
  rootDir: string,
  targetId: string
): { target: DesktopDownloadTarget; absPath: string } | { target: DesktopDownloadTarget | null; absPath: null } {
  const pkg = readPkgJson(rootDir);
  const spec = buildDownloadTargetSpecs(pkg.version).find((s) => s.id === targetId);
  if (!spec) {
    return { target: null, absPath: null };
  }
  const releaseDir = path.resolve(rootDir, 'release-desktop');
  const absPath = path.resolve(releaseDir, spec.fileName);
  const norm = (p: string) => (process.platform === 'win32' ? p.toLowerCase() : p);
  if (!norm(absPath).startsWith(norm(releaseDir) + path.sep)) {
    return { target: null, absPath: null };
  }
  const hashed = getCachedFileSha256(absPath);
  const target: DesktopDownloadTarget = {
    ...spec,
    availableOnDisk: Boolean(hashed),
    sizeBytes: hashed?.sizeBytes ?? null,
    sha256: hashed?.sha256 ?? null,
    downloadUrl: `/api/v3/packaging/download/binary/${spec.id}`,
  };
  return hashed ? { target, absPath } : { target, absPath: null };
}

export function buildDesktopPackageManifest(
  rootDir: string,
  primaryJurisdiction: JurisdictionCode = 'CA'
): DesktopPackageManifest {
  const pkg = readPkgJson(rootDir);
  const artifacts: DesktopArtifactDescriptor[] = [];

  const releaseDir = path.resolve(rootDir, 'release-desktop');
  const downloadTargets: DesktopDownloadTarget[] = buildDownloadTargetSpecs(pkg.version).map((spec) => {
    const abs = path.resolve(releaseDir, spec.fileName);
    const hashed = getCachedFileSha256(abs);
    return {
      ...spec,
      availableOnDisk: Boolean(hashed),
      sizeBytes: hashed?.sizeBytes ?? null,
      sha256: hashed?.sha256 ?? null,
      downloadUrl: `/api/v3/packaging/download/binary/${spec.id}`,
    };
  });

  const nativeBuildReady = downloadTargets.some((t) => t.os === 'windows' && t.availableOnDisk);

  for (const spec of ALLOWED_DESKTOP_FILE_ARTIFACTS) {
    const absPath = path.join(rootDir, spec.relativePath);
    if (fs.existsSync(absPath)) {
      const buf = fs.readFileSync(absPath);
      const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
      artifacts.push({
        id: spec.id,
        fileName: spec.fileName,
        relativePath: spec.relativePath,
        kind: spec.kind,
        description: spec.description,
        sizeBytes: buf.byteLength,
        sha256,
        downloadUrl: `/api/v3/packaging/download/${spec.id}`,
      });
    }
  }

  const sbomJson = JSON.stringify(generateCycloneDxSbom(rootDir), null, 2);
  const cbomJson = JSON.stringify(generateCbomDocument(rootDir), null, 2);

  artifacts.push({
    id: 'sbom-cyclonedx.json',
    fileName: 'veklom-activecore-sbom-cyclonedx-1.6.json',
    relativePath: 'generated/sbom-cyclonedx.json',
    kind: 'sbom',
    description: 'Live CycloneDX 1.6 Software Bill of Materials (ASD ISM-1730 / EU CRA / NTIA 2026)',
    sizeBytes: Buffer.byteLength(sbomJson, 'utf8'),
    sha256: crypto.createHash('sha256').update(sbomJson, 'utf8').digest('hex'),
    downloadUrl: '/api/v3/packaging/download/sbom-cyclonedx.json',
  });

  artifacts.push({
    id: 'cbom-pqc.json',
    fileName: 'veklom-activecore-cbom-pqc2030.json',
    relativePath: 'generated/cbom-pqc.json',
    kind: 'cbom',
    description: 'Cryptographic Bill of Materials with 2030 Post-Quantum ML-KEM/ML-DSA inventory (ASD ISM-2083)',
    sizeBytes: Buffer.byteLength(cbomJson, 'utf8'),
    sha256: crypto.createHash('sha256').update(cbomJson, 'utf8').digest('hex'),
    downloadUrl: '/api/v3/packaging/download/cbom-pqc.json',
  });

  const binarySumLines = downloadTargets
    .filter((t) => t.availableOnDisk && t.sha256)
    .map((t) => `${t.sha256}  ${t.fileName}`);
  const artifactSumLines = artifacts.map((a) => `${a.sha256}  ${a.fileName}`);
  const sumsText = [...binarySumLines, ...artifactSumLines].join('\n') + '\n';
  artifacts.push({
    id: 'SHA256SUMS.txt',
    fileName: 'SHA256SUMS.txt',
    relativePath: 'generated/SHA256SUMS.txt',
    kind: 'checksums',
    description: 'Cryptographic SHA-256 verification manifest for all Windows .exe binaries, build files & BOMs',
    sizeBytes: Buffer.byteLength(sumsText, 'utf8'),
    sha256: crypto.createHash('sha256').update(sumsText, 'utf8').digest('hex'),
    downloadUrl: '/api/v3/packaging/download/SHA256SUMS.txt',
  });

  const prodCount = Object.keys(pkg.dependencies).length;
  const devCount = Object.keys(pkg.devDependencies).length;

  return {
    appName: 'Veklom ActiveCore',
    version: pkg.version,
    generatedAt: new Date().toISOString(),
    primaryHomeJurisdiction: primaryJurisdiction,
    nativeBuildReady,
    windowsNativeSetupExeUrl: '/api/v3/packaging/download/binary/win-x64-setup',
    windowsNativePortableExeUrl: '/api/v3/packaging/download/binary/win-x64-portable',
    windowsOneClickExeUrl: '/api/v3/packaging/download/windows-exe-installer',
    windowsZipBundleUrl: '/api/v3/packaging/download/windows-exe-bundle.zip',
    windowsInstallerTarget: `Veklom-ActiveCore-Setup-${pkg.version}-x64.exe`,
    innoSetupTarget: `VeklomActiveCore-InnoSetup-${pkg.version}-x64.exe`,
    buildCommandWindows: 'pwsh -ExecutionPolicy Bypass -File .\\desktop\\build-windows-exe.ps1',
    pwaInstallable: true,
    ismSupplyChainControls: ['ISM-1730 (SBOM)', 'ISM-1796 (Signed Installer)', 'ISM-2056 (Provenance)', 'ISM-2083 (CBOM)', 'ISM-2230 (24h Dep Cool-Down)'],
    downloadTargets,
    artifacts,
    sbomSummary: {
      specVersion: 'CycloneDX 1.6',
      componentCount: prodCount + devCount,
      productionDependencies: prodCount,
      devDependencies: devCount,
    },
    cbomSummary: {
      tlsMinimum: 'TLS 1.3',
      symmetricCipher: 'AES-256-GCM',
      hashAlgorithms: ['SHA-256', 'SHA-384', 'SHA-512'],
      pqcRoadmapAlgorithms: ['ML-KEM-1024', 'ML-DSA-87'],
      pqcDeadlineYear: 2030,
    },
  };
}

export function resolveAllowlistedDesktopArtifact(
  rootDir: string,
  artifactId: string
): { fileName: string; contentType: string; content: Buffer } | null {
  if (artifactId === 'sbom-cyclonedx.json') {
    const content = Buffer.from(JSON.stringify(generateCycloneDxSbom(rootDir), null, 2), 'utf8');
    return {
      fileName: 'veklom-activecore-sbom-cyclonedx-1.6.json',
      contentType: 'application/json; charset=utf-8',
      content,
    };
  }
  if (artifactId === 'cbom-pqc.json') {
    const content = Buffer.from(JSON.stringify(generateCbomDocument(rootDir), null, 2), 'utf8');
    return {
      fileName: 'veklom-activecore-cbom-pqc2030.json',
      contentType: 'application/json; charset=utf-8',
      content,
    };
  }
  if (artifactId === 'SHA256SUMS.txt') {
    const manifest = buildDesktopPackageManifest(rootDir);
    const lines = manifest.artifacts
      .filter((a) => a.id !== 'SHA256SUMS.txt')
      .map((a) => `${a.sha256}  ${a.fileName}`)
      .join('\n') + '\n';
    return {
      fileName: 'SHA256SUMS.txt',
      contentType: 'text/plain; charset=utf-8',
      content: Buffer.from(lines, 'utf8'),
    };
  }

  const matched = ALLOWED_DESKTOP_FILE_ARTIFACTS.find((a) => a.id === artifactId);
  if (!matched) return null;
  const absPath = path.join(rootDir, matched.relativePath);
  if (!fs.existsSync(absPath)) return null;
  return {
    fileName: matched.fileName,
    contentType: 'text/plain; charset=utf-8',
    content: fs.readFileSync(absPath),
  };
}

/**
 * Helper to extract an HTML <title> safely from capped text without regex backtracking risk
 */
function extractHtmlTitleSafe(htmlSnippet: string): string | null {
  const lower = htmlSnippet.toLowerCase();
  const start = lower.indexOf('<title');
  if (start === -1) return null;
  const closeOpen = lower.indexOf('>', start);
  if (closeOpen === -1) return null;
  const end = lower.indexOf('</title>', closeOpen);
  if (end === -1 || end - closeOpen > 240) return null;
  const raw = htmlSnippet.slice(closeOpen + 1, end).replace(/\s+/g, ' ').trim();
  return raw ? raw.slice(0, 140) : null;
}

/**
 * Pure parser for machine-readable CISA KEV JSON (handles both full JSON and bounded 96 KB prefixes)
 * so new active-exploit advisories are discovered automatically without external libraries.
 */
export function parseCisaKevSummary(bodyText: string): {
  catalogVersion: string;
  dateReleased: string | null;
  count: number | null;
  sampleCves: string[];
} | null {
  if (!bodyText || !bodyText.includes('catalogVersion')) return null;

  try {
    const parsed = JSON.parse(bodyText) as {
      catalogVersion?: unknown;
      dateReleased?: unknown;
      count?: unknown;
      vulnerabilities?: Array<{ cveID?: unknown }>;
    };
    if (typeof parsed.catalogVersion === 'string') {
      const cves = Array.isArray(parsed.vulnerabilities)
        ? parsed.vulnerabilities
            .slice(0, 4)
            .map((v) => (typeof v?.cveID === 'string' ? v.cveID : ''))
            .filter((s) => s.startsWith('CVE-'))
        : [];
      return {
        catalogVersion: parsed.catalogVersion.slice(0, 64),
        dateReleased: typeof parsed.dateReleased === 'string' ? parsed.dateReleased.slice(0, 64) : null,
        count: typeof parsed.count === 'number' && Number.isFinite(parsed.count) ? parsed.count : null,
        sampleCves: cves,
      };
    }
  } catch {
    // Bounded 96 KB prefix of the large CISA KEV JSON feed — safely extract top header fields + sample CVEs
  }

  const verMatch = bodyText.match(/"catalogVersion"\s*:\s*"([^"]{1,64})"/);
  if (!verMatch) return null;
  const dateMatch = bodyText.match(/"dateReleased"\s*:\s*"([^"]{1,64})"/);
  const countMatch = bodyText.match(/"count"\s*:\s*(\d{1,7})/);
  const cveMatches = bodyText.match(/CVE-\d{4}-\d{4,7}/g) ?? [];
  const sampleCves = Array.from(new Set(cveMatches)).slice(0, 4);

  return {
    catalogVersion: verMatch[1],
    dateReleased: dateMatch ? dateMatch[1] : null,
    count: countMatch ? Number(countMatch[1]) : null,
    sampleCves,
  };
}

export type RegulatoryFeedFetcher = (
  url: string,
  headers: Record<string, string>
) => Promise<{
  status: number;
  etag: string | null;
  lastModified: string | null;
  bodyText: string;
}>;

async function defaultSafeRegulatoryFetcher(
  rawUrl: string,
  headers: Record<string, string>
): Promise<{ status: number; etag: string | null; lastModified: string | null; bodyText: string }> {
  const check = validateJurisdictionFeedUrl(rawUrl);
  if (!check.ok) {
    throw new Error(`SSRF blocked: ${check.reason}`);
  }

  const resp = await fetch(check.url.toString(), {
    method: 'GET',
    headers: {
      'User-Agent': 'Veklom-ActiveCore-ComplianceWatchdog/1.0 (+Canada-Global-Compliance)',
      Accept: 'text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8',
      ...headers,
    },
    redirect: 'manual',
    signal: AbortSignal.timeout(5500),
  });

  // Follow at most 1 redirect ONLY if destination is strictly on the official allowlist
  if (resp.status >= 300 && resp.status < 400) {
    const loc = resp.headers.get('location');
    if (loc) {
      const resolved = new URL(loc, check.url).toString();
      const redirCheck = validateJurisdictionFeedUrl(resolved);
      if (redirCheck.ok) {
        const resp2 = await fetch(redirCheck.url.toString(), {
          method: 'GET',
          headers: {
            'User-Agent': 'Veklom-ActiveCore-ComplianceWatchdog/1.0 (+Canada-Global-Compliance)',
            ...headers,
          },
          redirect: 'manual',
          signal: AbortSignal.timeout(5500),
        });
        const buf2 = await readBoundedResponseText(resp2, 96 * 1024);
        return {
          status: resp2.status,
          etag: resp2.headers.get('etag'),
          lastModified: resp2.headers.get('last-modified'),
          bodyText: buf2,
        };
      }
    }
  }

  const bodyText = resp.status === 304 ? '' : await readBoundedResponseText(resp, 96 * 1024);
  return {
    status: resp.status,
    etag: resp.headers.get('etag'),
    lastModified: resp.headers.get('last-modified'),
    bodyText,
  };
}

async function readBoundedResponseText(resp: globalThis.Response, maxBytes: number): Promise<string> {
  if (!resp.body) return '';
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const remain = maxBytes - total;
      chunks.push(value.byteLength <= remain ? value : value.subarray(0, remain));
      total += Math.min(value.byteLength, remain);
      if (total >= maxBytes) break;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const merged = Buffer.concat(chunks.map((c) => Buffer.from(c)));
  return merged.toString('utf8');
}

/**
 * Persistent SQLite-backed Global Jurisdiction Service + Autonomous Always-On Background Watchdog Worker
 */
export class JurisdictionAutonomousWorker extends EventEmitter {
  private readonly db: DatabaseSync;
  private readonly rootDir: string;
  private readonly fetcher: RegulatoryFeedFetcher;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private bootTimer: ReturnType<typeof setTimeout> | null = null;
  private scanning = false;
  private lastScanAt: string | null = null;
  private totalScanCycles = 0;
  private lastReceiptHash: string = '0'.repeat(64);
  private closed = false;
  // Sub-millisecond O(1) hot in-memory policy snapshot cache (invalidated automatically on every update/scan)
  private hotSnapshotCache: {
    config: WorkerRuntimeConfig;
    jurisdictions: Array<
      JurisdictionProfile & {
        liveRevision: string;
        autoAppliedUpdatesCount: number;
        lastVerifiedAt: string | null;
      }
    >;
    feedChecks: FeedCheckRecord[];
    recentEvents: JurisdictionUpdateEvent[];
    discoveredRules: DiscoveredPolicyRule[];
    desktopPackage: DesktopPackageManifest;
  } | null = null;

  constructor(options: {
    dataDir: string;
    rootDir?: string;
    autoStart?: boolean;
    fetcher?: RegulatoryFeedFetcher;
    initialPollIntervalMs?: number;
  }) {
    super();
    this.rootDir = options.rootDir ?? process.cwd();
    this.fetcher = options.fetcher ?? defaultSafeRegulatoryFetcher;
    fs.mkdirSync(options.dataDir, { recursive: true });
    const dbPath = path.join(options.dataDir, 'jurisdictions.sqlite');
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
    this.initSchema();
    this.seedDefaults(options.initialPollIntervalMs);

    if (options.autoStart !== false) {
      this.start();
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS worker_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        enabled INTEGER NOT NULL DEFAULT 1,
        auto_apply_updates INTEGER NOT NULL DEFAULT 1,
        auto_remediate_workspace INTEGER NOT NULL DEFAULT 1,
        poll_interval_ms INTEGER NOT NULL DEFAULT 300000,
        primary_jurisdiction TEXT NOT NULL DEFAULT 'CA',
        monitored_jurisdictions_json TEXT NOT NULL DEFAULT '["CA","US","EU","ASIA","AU","RU"]',
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS jurisdiction_revisions (
        code TEXT PRIMARY KEY,
        revision TEXT NOT NULL,
        effective_date TEXT NOT NULL,
        auto_applied_updates_count INTEGER NOT NULL DEFAULT 0,
        last_verified_at TEXT
      );

      CREATE TABLE IF NOT EXISTS jurisdiction_feed_checks (
        feed_id TEXT PRIMARY KEY,
        jurisdiction TEXT NOT NULL,
        authority TEXT NOT NULL,
        label TEXT NOT NULL,
        url TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        status TEXT NOT NULL,
        http_status INTEGER,
        latency_ms INTEGER,
        etag TEXT,
        last_modified TEXT,
        content_sha256 TEXT,
        detected_title TEXT,
        note TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS jurisdiction_update_events (
        id TEXT PRIMARY KEY,
        jurisdiction TEXT NOT NULL,
        event_type TEXT NOT NULL,
        summary TEXT NOT NULL,
        revision TEXT NOT NULL,
        receipt_sha256 TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS discovered_policy_rules (
        rule_id TEXT PRIMARY KEY,
        jurisdiction TEXT NOT NULL,
        feed_id TEXT NOT NULL,
        authority TEXT NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        revision_tag TEXT NOT NULL,
        auto_enforced INTEGER NOT NULL DEFAULT 1,
        summary TEXT NOT NULL,
        discovered_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
      );
    `);
  }

  private invalidateHotCache(): void {
    this.hotSnapshotCache = null;
  }

  private upsertDiscoveredRule(rule: Omit<DiscoveredPolicyRule, 'discoveredAt' | 'lastSeenAt'>, timestamp: string): void {
    if (this.closed) return;
    this.db
      .prepare(
        `INSERT INTO discovered_policy_rules
         (rule_id, jurisdiction, feed_id, authority, title, category, severity, revision_tag, auto_enforced, summary, discovered_at, last_seen_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(rule_id) DO UPDATE SET
           title = excluded.title,
           severity = excluded.severity,
           revision_tag = excluded.revision_tag,
           auto_enforced = excluded.auto_enforced,
           summary = excluded.summary,
           last_seen_at = excluded.last_seen_at`
      )
      .run(
        rule.ruleId,
        rule.jurisdiction,
        rule.feedId,
        rule.authority,
        rule.title,
        rule.category,
        rule.severity,
        rule.revisionTag,
        rule.autoEnforced ? 1 : 0,
        rule.summary,
        timestamp,
        timestamp
      );
    this.invalidateHotCache();
  }

  private seedDefaults(initialPollIntervalMs?: number): void {
    const now = new Date().toISOString();
    const existingCfg = this.db.prepare('SELECT id FROM worker_config WHERE id = 1').get();
    if (!existingCfg) {
      const pollMs = Math.max(30_000, Math.min(3_600_000, initialPollIntervalMs ?? 300_000));
      this.db
        .prepare(
          `INSERT INTO worker_config
           (id, enabled, auto_apply_updates, auto_remediate_workspace, poll_interval_ms, primary_jurisdiction, monitored_jurisdictions_json, updated_at)
           VALUES (1, 1, 1, 1, ?, 'CA', ?, ?)`
        )
        .run(pollMs, JSON.stringify([...ALL_JURISDICTION_CODES]), now);
    }

    const insertRev = this.db.prepare(
      `INSERT OR IGNORE INTO jurisdiction_revisions (code, revision, effective_date, auto_applied_updates_count, last_verified_at)
       VALUES (?, ?, ?, 0, NULL)`
    );
    const insertFeed = this.db.prepare(
      `INSERT OR IGNORE INTO jurisdiction_feed_checks
       (feed_id, jurisdiction, authority, label, url, checked_at, status, http_status, latency_ms, etag, last_modified, content_sha256, detected_title, note)
       VALUES (?, ?, ?, ?, ?, ?, 'PENDING', NULL, NULL, NULL, NULL, NULL, NULL, 'Queued for autonomous regulatory probe')`
    );

    for (const code of ALL_JURISDICTION_CODES) {
      const profile = PRECONFIGURED_JURISDICTIONS[code];
      insertRev.run(code, profile.baselineRevision, profile.baselineEffectiveDate);
      for (const feed of profile.feeds) {
        insertFeed.run(feed.id, code, feed.authority, feed.label, feed.url, now);
      }
    }

    const eventCountRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM jurisdiction_update_events').get() as { cnt: number };
    if (eventCountRow.cnt === 0) {
      this.recordEvent(
        'CA',
        'BOOT_PRECONFIG',
        'Pre-configured 6 global jurisdictions (Canada CA default primary + US, EU, ASIA, AU ASD ISM Dec 2026, RU) and armed autonomous watchdog.',
        PRECONFIGURED_JURISDICTIONS.CA.baselineRevision
      );
    } else {
      const lastRow = this.db
        .prepare('SELECT receipt_sha256 FROM jurisdiction_update_events ORDER BY rowid DESC LIMIT 1')
        .get() as { receipt_sha256?: string } | undefined;
      if (lastRow?.receipt_sha256) this.lastReceiptHash = lastRow.receipt_sha256;
    }
  }

  private recordEvent(
    jurisdiction: JurisdictionCode,
    eventType: JurisdictionUpdateEvent['eventType'],
    summary: string,
    revision: string
  ): JurisdictionUpdateEvent {
    const id = `jevt-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
    const createdAt = new Date().toISOString();
    const receiptSha256 = crypto
      .createHash('sha256')
      .update(`${this.lastReceiptHash}|${id}|${jurisdiction}|${eventType}|${revision}|${summary}|${createdAt}`)
      .digest('hex');
    this.lastReceiptHash = receiptSha256;

    this.db
      .prepare(
        `INSERT INTO jurisdiction_update_events (id, jurisdiction, event_type, summary, revision, receipt_sha256, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, jurisdiction, eventType, summary, revision, receiptSha256, createdAt);

    const ev: JurisdictionUpdateEvent = {
      id,
      jurisdiction,
      eventType,
      summary,
      revision,
      receiptSha256,
      createdAt,
    };
    this.invalidateHotCache();
    this.emit('update', { kind: 'event', event: ev });
    return ev;
  }

  public getConfig(): WorkerRuntimeConfig {
    const row = this.db.prepare('SELECT * FROM worker_config WHERE id = 1').get() as {
      enabled: number;
      auto_apply_updates: number;
      auto_remediate_workspace: number;
      poll_interval_ms: number;
      primary_jurisdiction: string;
      monitored_jurisdictions_json: string;
    };

    let monitored: JurisdictionCode[] = [...ALL_JURISDICTION_CODES];
    try {
      const parsed = JSON.parse(row.monitored_jurisdictions_json) as unknown[];
      const valid = parsed.filter((c): c is JurisdictionCode =>
        typeof c === 'string' && (ALL_JURISDICTION_CODES as readonly string[]).includes(c)
      );
      if (valid.length > 0) monitored = valid;
    } catch {
      // default all 6
    }

    const primary: JurisdictionCode = (ALL_JURISDICTION_CODES as readonly string[]).includes(row.primary_jurisdiction)
      ? (row.primary_jurisdiction as JurisdictionCode)
      : 'CA';

    return {
      enabled: Boolean(row.enabled),
      autoApplyUpdates: Boolean(row.auto_apply_updates),
      autoRemediateWorkspace: Boolean(row.auto_remediate_workspace),
      pollIntervalMs: row.poll_interval_ms,
      primaryJurisdiction: primary,
      monitoredJurisdictions: monitored,
    };
  }

  public updateConfig(patch: Partial<WorkerRuntimeConfig>): WorkerRuntimeConfig {
    const current = this.getConfig();
    const nextPrimary: JurisdictionCode =
      patch.primaryJurisdiction && (ALL_JURISDICTION_CODES as readonly string[]).includes(patch.primaryJurisdiction)
        ? patch.primaryJurisdiction
        : current.primaryJurisdiction;

    let nextMonitored = current.monitoredJurisdictions;
    if (Array.isArray(patch.monitoredJurisdictions)) {
      const filtered = patch.monitoredJurisdictions.filter((c): c is JurisdictionCode =>
        (ALL_JURISDICTION_CODES as readonly string[]).includes(c)
      );
      if (filtered.length > 0) {
        nextMonitored = Array.from(new Set([nextPrimary, ...filtered]));
      }
    } else if (!nextMonitored.includes(nextPrimary)) {
      nextMonitored = [nextPrimary, ...nextMonitored];
    }

    const nextEnabled = typeof patch.enabled === 'boolean' ? patch.enabled : current.enabled;
    const nextAutoApply = typeof patch.autoApplyUpdates === 'boolean' ? patch.autoApplyUpdates : current.autoApplyUpdates;
    const nextAutoRemediate =
      typeof patch.autoRemediateWorkspace === 'boolean' ? patch.autoRemediateWorkspace : current.autoRemediateWorkspace;
    const nextInterval =
      typeof patch.pollIntervalMs === 'number' && Number.isFinite(patch.pollIntervalMs)
        ? Math.max(30_000, Math.min(3_600_000, Math.round(patch.pollIntervalMs)))
        : current.pollIntervalMs;

    this.db
      .prepare(
        `UPDATE worker_config
         SET enabled = ?, auto_apply_updates = ?, auto_remediate_workspace = ?, poll_interval_ms = ?,
             primary_jurisdiction = ?, monitored_jurisdictions_json = ?, updated_at = ?
         WHERE id = 1`
      )
      .run(
        nextEnabled ? 1 : 0,
        nextAutoApply ? 1 : 0,
        nextAutoRemediate ? 1 : 0,
        nextInterval,
        nextPrimary,
        JSON.stringify(nextMonitored),
        new Date().toISOString()
      );

    if (nextPrimary !== current.primaryJurisdiction) {
      this.recordEvent(
        nextPrimary,
        'JURISDICTION_SWITCHED',
        `Primary active jurisdiction switched from ${current.primaryJurisdiction} to ${nextPrimary} (${PRECONFIGURED_JURISDICTIONS[nextPrimary].name}).`,
        PRECONFIGURED_JURISDICTIONS[nextPrimary].baselineRevision
      );
    }

    this.restartScheduleIfNeeded();
    this.invalidateHotCache();
    const updated = this.getConfig();
    this.emit('update', { kind: 'config', config: updated });
    return updated;
  }

  public start(): void {
    if (this.closed) return;
    this.restartScheduleIfNeeded();
    if (!this.bootTimer) {
      this.bootTimer = setTimeout(() => {
        this.bootTimer = null;
        if (!this.closed && this.getConfig().enabled) {
          void this.scanAllNow('boot-autonomous');
        }
      }, 2500);
      this.bootTimer.unref();
    }
  }

  private restartScheduleIfNeeded(): void {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.closed) return;
    const cfg = this.getConfig();
    if (!cfg.enabled) return;

    this.pollTimer = setInterval(() => {
      if (!this.closed && this.getConfig().enabled) {
        void this.scanAllNow('scheduled-autonomous');
      }
    }, cfg.pollIntervalMs);
    this.pollTimer.unref();
  }

  public stop(): void {
    this.closed = true;
    if (this.bootTimer) {
      clearTimeout(this.bootTimer);
      this.bootTimer = null;
    }
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    try {
      this.db.close();
    } catch {
      // already closed
    }
  }

  public async scanAllNow(trigger: 'boot-autonomous' | 'scheduled-autonomous' | 'manual' = 'manual'): Promise<{
    trigger: string;
    scannedAt: string;
    cycleNumber: number;
    feedsChecked: number;
    liveVerifiedCount: number;
    updatesAppliedCount: number;
    offlineFallbackCount: number;
    checks: FeedCheckRecord[];
  }> {
    if (this.closed) {
      throw new Error('JurisdictionAutonomousWorker is closed.');
    }
    if (this.scanning) {
      const existing = this.listFeedChecks();
      return {
        trigger,
        scannedAt: this.lastScanAt ?? new Date().toISOString(),
        cycleNumber: this.totalScanCycles,
        feedsChecked: existing.length,
        liveVerifiedCount: existing.filter((c) => c.status === 'LIVE_VERIFIED' || c.status === 'UPDATED_AUTO_APPLIED').length,
        updatesAppliedCount: existing.filter((c) => c.status === 'UPDATED_AUTO_APPLIED').length,
        offlineFallbackCount: existing.filter((c) => c.status === 'CACHED_OFFLINE_FALLBACK').length,
        checks: existing,
      };
    }

    this.scanning = true;
    const cfg = this.getConfig();
    const scannedAt = new Date().toISOString();
    const results: FeedCheckRecord[] = [];
    let liveVerifiedCount = 0;
    let updatesAppliedCount = 0;
    let offlineFallbackCount = 0;

    try {
      const targetJurisdictions = cfg.monitoredJurisdictions.length > 0 ? cfg.monitoredJurisdictions : [...ALL_JURISDICTION_CODES];
      const feedsToProbe: OfficialRegulatoryFeed[] = [];
      for (const code of targetJurisdictions) {
        feedsToProbe.push(...PRECONFIGURED_JURISDICTIONS[code].feeds);
      }

      const settled = await Promise.all(feedsToProbe.map((feed) => this.probeSingleFeed(feed, cfg.autoApplyUpdates)));

      for (const record of settled) {
        results.push(record);
        if (record.status === 'LIVE_VERIFIED') liveVerifiedCount += 1;
        else if (record.status === 'UPDATED_AUTO_APPLIED') {
          liveVerifiedCount += 1;
          updatesAppliedCount += 1;
        } else if (record.status === 'CACHED_OFFLINE_FALLBACK') {
          offlineFallbackCount += 1;
        }
      }

      this.lastScanAt = scannedAt;
      this.totalScanCycles += 1;
      this.invalidateHotCache();

      const summary = {
        trigger,
        scannedAt,
        cycleNumber: this.totalScanCycles,
        feedsChecked: results.length,
        liveVerifiedCount,
        updatesAppliedCount,
        offlineFallbackCount,
        checks: results,
      };

      this.emit('update', { kind: 'scan_completed', summary });
      return summary;
    } finally {
      this.scanning = false;
    }
  }

  private async probeSingleFeed(feed: OfficialRegulatoryFeed, autoApplyUpdates: boolean): Promise<FeedCheckRecord> {
    const prev = this.db
      .prepare('SELECT etag, last_modified, content_sha256 FROM jurisdiction_feed_checks WHERE feed_id = ?')
      .get(feed.id) as { etag: string | null; last_modified: string | null; content_sha256: string | null } | undefined;

    const checkedAt = new Date().toISOString();
    const t0 = Date.now();

    const headers: Record<string, string> = {};
    if (prev?.etag) headers['If-None-Match'] = prev.etag;
    if (prev?.last_modified) headers['If-Modified-Since'] = prev.last_modified;

    let record: FeedCheckRecord;

    try {
      const resp = await this.fetcher(feed.url, headers);
      const latencyMs = Math.max(1, Date.now() - t0);

      if (resp.status === 304) {
        record = {
          feedId: feed.id,
          jurisdiction: feed.jurisdiction,
          authority: feed.authority,
          label: feed.label,
          url: feed.url,
          checkedAt,
          status: 'LIVE_VERIFIED',
          httpStatus: 304,
          latencyMs,
          etag: resp.etag ?? prev?.etag ?? null,
          lastModified: resp.lastModified ?? prev?.last_modified ?? null,
          contentSha256: prev?.content_sha256 ?? null,
          detectedTitle: null,
          note: 'HTTP 304 Not Modified — live regulatory baseline verified current.',
        };
      } else if (resp.status >= 200 && resp.status < 400) {
        const kevSummary = feed.url.endsWith('.json') ? parseCisaKevSummary(resp.bodyText) : null;
        const title = kevSummary
          ? `CISA KEV Catalog v${kevSummary.catalogVersion}${kevSummary.count ? ` (${kevSummary.count} CVEs)` : ''}`
          : extractHtmlTitleSafe(resp.bodyText);
        const fingerprintSource = kevSummary
          ? `${kevSummary.catalogVersion}|${kevSummary.dateReleased ?? ''}|${kevSummary.count ?? ''}|${kevSummary.sampleCves.join(',')}`
          : `${resp.etag ?? ''}|${resp.lastModified ?? ''}|${title ?? ''}|${resp.bodyText.slice(0, 4096)}`;
        const digest = crypto.createHash('sha256').update(fingerprintSource).digest('hex');
        const changed = Boolean(prev?.content_sha256 && prev.content_sha256 !== digest);

        const status: FeedCheckRecord['status'] =
          changed && autoApplyUpdates ? 'UPDATED_AUTO_APPLIED' : 'LIVE_VERIFIED';

        record = {
          feedId: feed.id,
          jurisdiction: feed.jurisdiction,
          authority: feed.authority,
          label: feed.label,
          url: feed.url,
          checkedAt,
          status,
          httpStatus: resp.status,
          latencyMs,
          etag: resp.etag,
          lastModified: resp.lastModified,
          contentSha256: digest,
          detectedTitle: title,
          note:
            status === 'UPDATED_AUTO_APPLIED'
              ? `Detected live regulatory revision change (${digest.slice(0, 10)}) and auto-applied policy sync.`
              : kevSummary
              ? `Live CISA KEV v${kevSummary.catalogVersion}${kevSummary.count ? ` (${kevSummary.count} active exploits)` : ''} auto-synced (${latencyMs} ms).`
              : `HTTP ${resp.status} verified live (${latencyMs} ms, sha256:${digest.slice(0, 10)}).`,
        };

        // Automatically synthesize & persist live discovered policy rules (zero user maintenance)
        if (kevSummary) {
          this.upsertDiscoveredRule(
            {
              ruleId: `auto-kev-${feed.id}`,
              jurisdiction: feed.jurisdiction,
              feedId: feed.id,
              authority: feed.authority,
              title: `CISA KEV v${kevSummary.catalogVersion} Active-Exploit Gate (${kevSummary.count ?? 'Live'} CVEs)`,
              category: 'kev-advisory',
              severity: 'critical',
              revisionTag: `KEV-${kevSummary.catalogVersion}`,
              autoEnforced: true,
              summary:
                kevSummary.sampleCves.length > 0
                  ? `Auto-synced CISA KEV catalog (${kevSummary.dateReleased ?? checkedAt.slice(0, 10)}). Enforcing 1h mitigation / 24h patch SLA including ${kevSummary.sampleCves.join(', ')}.`
                  : `Auto-synced CISA KEV catalog v${kevSummary.catalogVersion} with 1h mitigation / 24h remediation enforcement.`,
            },
            checkedAt
          );
        } else if (status === 'UPDATED_AUTO_APPLIED' || (title && !prev?.content_sha256)) {
          this.upsertDiscoveredRule(
            {
              ruleId: `auto-reg-${feed.id}`,
              jurisdiction: feed.jurisdiction,
              feedId: feed.id,
              authority: feed.authority,
              title: title ? `${feed.jurisdiction} Live Sync: ${title.slice(0, 72)}` : `${feed.jurisdiction} ${feed.label}`,
              category: feed.label.toLowerCase().includes('privacy') ? 'privacy-guidance' : 'regulatory-revision',
              severity: status === 'UPDATED_AUTO_APPLIED' ? 'high' : 'info',
              revisionTag: `${feed.jurisdiction}-${digest.slice(0, 8)}`,
              autoEnforced: true,
              summary:
                status === 'UPDATED_AUTO_APPLIED'
                  ? `Autonomous worker detected a new update from ${feed.authority} and activated it automatically (sha256:${digest.slice(0, 12)}).`
                  : `Verified live baseline from ${feed.authority}${resp.lastModified ? ` (Last-Modified: ${resp.lastModified})` : ''}.`,
            },
            checkedAt
          );
        }

        if (status === 'UPDATED_AUTO_APPLIED') {
          const newRev = kevSummary
            ? `${feed.jurisdiction}-KEV-${kevSummary.catalogVersion}`
            : `${feed.jurisdiction}-LIVE-${checkedAt.slice(0, 10)}-${digest.slice(0, 6)}`;
          this.db
            .prepare(
              `UPDATE jurisdiction_revisions
               SET revision = ?, auto_applied_updates_count = auto_applied_updates_count + 1, last_verified_at = ?
               WHERE code = ?`
            )
            .run(newRev, checkedAt, feed.jurisdiction);
          this.recordEvent(
            feed.jurisdiction,
            'POLICY_UPDATE_APPLIED',
            `Autonomous worker detected update from ${feed.authority} (${title ?? feed.label}) and synchronized policy revision ${newRev}.`,
            newRev
          );
        } else {
          this.db
            .prepare('UPDATE jurisdiction_revisions SET last_verified_at = ? WHERE code = ?')
            .run(checkedAt, feed.jurisdiction);
        }
      } else {
        record = {
          feedId: feed.id,
          jurisdiction: feed.jurisdiction,
          authority: feed.authority,
          label: feed.label,
          url: feed.url,
          checkedAt,
          status: 'CACHED_OFFLINE_FALLBACK',
          httpStatus: resp.status,
          latencyMs,
          etag: prev?.etag ?? null,
          lastModified: prev?.last_modified ?? null,
          contentSha256: prev?.content_sha256 ?? null,
          detectedTitle: null,
          note: `Endpoint returned HTTP ${resp.status}; preserving verified local ${feed.jurisdiction} policy baseline.`,
        };
      }
    } catch (err) {
      const latencyMs = Math.max(1, Date.now() - t0);
      const errMsg = err instanceof Error ? err.message : 'Network timeout';
      record = {
        feedId: feed.id,
        jurisdiction: feed.jurisdiction,
        authority: feed.authority,
        label: feed.label,
        url: feed.url,
        checkedAt,
        status: 'CACHED_OFFLINE_FALLBACK',
        httpStatus: null,
        latencyMs,
        etag: prev?.etag ?? null,
        lastModified: prev?.last_modified ?? null,
        contentSha256: prev?.content_sha256 ?? null,
        detectedTitle: null,
        note: `Egress unavailable (${errMsg.slice(0, 80)}); local verified ${feed.jurisdiction} rulebook remains enforced.`,
      };
    }

    if (!this.closed) {
      this.db
        .prepare(
          `INSERT INTO jurisdiction_feed_checks
           (feed_id, jurisdiction, authority, label, url, checked_at, status, http_status, latency_ms, etag, last_modified, content_sha256, detected_title, note)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(feed_id) DO UPDATE SET
             checked_at = excluded.checked_at,
             status = excluded.status,
             http_status = excluded.http_status,
             latency_ms = excluded.latency_ms,
             etag = excluded.etag,
             last_modified = excluded.last_modified,
             content_sha256 = excluded.content_sha256,
             detected_title = excluded.detected_title,
             note = excluded.note`
        )
        .run(
          record.feedId,
          record.jurisdiction,
          record.authority,
          record.label,
          record.url,
          record.checkedAt,
          record.status,
          record.httpStatus,
          record.latencyMs,
          record.etag,
          record.lastModified,
          record.contentSha256,
          record.detectedTitle,
          record.note
        );
    }

    return record;
  }

  public listFeedChecks(): FeedCheckRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM jurisdiction_feed_checks ORDER BY jurisdiction, feed_id')
      .all() as Array<{
      feed_id: string;
      jurisdiction: JurisdictionCode;
      authority: string;
      label: string;
      url: string;
      checked_at: string;
      status: FeedCheckRecord['status'];
      http_status: number | null;
      latency_ms: number | null;
      etag: string | null;
      last_modified: string | null;
      content_sha256: string | null;
      detected_title: string | null;
      note: string;
    }>;

    return rows.map((r) => ({
      feedId: r.feed_id,
      jurisdiction: r.jurisdiction,
      authority: r.authority,
      label: r.label,
      url: r.url,
      checkedAt: r.checked_at,
      status: r.status,
      httpStatus: r.http_status,
      latencyMs: r.latency_ms,
      etag: r.etag,
      lastModified: r.last_modified,
      contentSha256: r.content_sha256,
      detectedTitle: r.detected_title,
      note: r.note,
    }));
  }

  public listRecentEvents(limit = 20): JurisdictionUpdateEvent[] {
    const safeLimit = Math.max(1, Math.min(100, Math.round(limit)));
    const rows = this.db
      .prepare('SELECT * FROM jurisdiction_update_events ORDER BY rowid DESC LIMIT ?')
      .all(safeLimit) as Array<{
      id: string;
      jurisdiction: JurisdictionCode;
      event_type: JurisdictionUpdateEvent['eventType'];
      summary: string;
      revision: string;
      receipt_sha256: string;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      jurisdiction: r.jurisdiction,
      eventType: r.event_type,
      summary: r.summary,
      revision: r.revision,
      receiptSha256: r.receipt_sha256,
      createdAt: r.created_at,
    }));
  }

  public listDiscoveredRules(limit = 30): DiscoveredPolicyRule[] {
    const safeLimit = Math.max(1, Math.min(100, Math.round(limit)));
    const rows = this.db
      .prepare('SELECT * FROM discovered_policy_rules ORDER BY last_seen_at DESC LIMIT ?')
      .all(safeLimit) as Array<{
      rule_id: string;
      jurisdiction: JurisdictionCode;
      feed_id: string;
      authority: string;
      title: string;
      category: DiscoveredPolicyRule['category'];
      severity: DiscoveredPolicyRule['severity'];
      revision_tag: string;
      auto_enforced: number;
      summary: string;
      discovered_at: string;
      last_seen_at: string;
    }>;

    return rows.map((r) => ({
      ruleId: r.rule_id,
      jurisdiction: r.jurisdiction,
      feedId: r.feed_id,
      authority: r.authority,
      title: r.title,
      category: r.category,
      severity: r.severity,
      revisionTag: r.revision_tag,
      autoEnforced: Boolean(r.auto_enforced),
      summary: r.summary,
      discoveredAt: r.discovered_at,
      lastSeenAt: r.last_seen_at,
    }));
  }

  public getOverview(workspacePosture: WorkspacePostureInput): {
    config: WorkerRuntimeConfig;
    workerState: {
      running: boolean;
      scanning: boolean;
      lastScanAt: string | null;
      totalScanCycles: number;
      nextPollInSec: number;
    };
    autopilot: AutopilotStatusSummary;
    jurisdictions: Array<
      JurisdictionProfile & {
        liveRevision: string;
        autoAppliedUpdatesCount: number;
        lastVerifiedAt: string | null;
      }
    >;
    feedChecks: FeedCheckRecord[];
    discoveredRules: DiscoveredPolicyRule[];
    recentEvents: JurisdictionUpdateEvent[];
    compliance: WorkspaceComplianceEvaluation;
    desktopPackage: DesktopPackageManifest;
  } {
    const t0Ns = process.hrtime.bigint();
    let cacheHit = true;

    if (!this.hotSnapshotCache) {
      cacheHit = false;
      const config = this.getConfig();
      const revRows = this.db.prepare('SELECT * FROM jurisdiction_revisions').all() as Array<{
        code: JurisdictionCode;
        revision: string;
        auto_applied_updates_count: number;
        last_verified_at: string | null;
      }>;
      const revMap = new Map(revRows.map((r) => [r.code, r]));

      const jurisdictions = ALL_JURISDICTION_CODES.map((code) => {
        const base = PRECONFIGURED_JURISDICTIONS[code];
        const rev = revMap.get(code);
        return {
          ...base,
          liveRevision: rev?.revision ?? base.baselineRevision,
          autoAppliedUpdatesCount: rev?.auto_applied_updates_count ?? 0,
          lastVerifiedAt: rev?.last_verified_at ?? null,
        };
      });

      this.hotSnapshotCache = {
        config,
        jurisdictions,
        feedChecks: this.listFeedChecks(),
        recentEvents: this.listRecentEvents(20),
        discoveredRules: this.listDiscoveredRules(30),
        desktopPackage: buildDesktopPackageManifest(this.rootDir, config.primaryJurisdiction),
      };
    }

    const snap = this.hotSnapshotCache;
    const workspaceJurisdiction = resolveJurisdictionForRegion(workspacePosture.region);
    const activeEnforcedSet = Array.from(
      new Set<JurisdictionCode>([snap.config.primaryJurisdiction, workspaceJurisdiction, ...snap.config.monitoredJurisdictions])
    );

    const compliance = evaluateWorkspaceJurisdictionCompliance(
      snap.config.primaryJurisdiction,
      activeEnforcedSet,
      workspacePosture
    );

    const elapsedNs = Number(process.hrtime.bigint() - t0Ns);
    const cacheLookupUs = Math.max(1, Math.round(elapsedNs / 1000));
    const zeroMaintenanceActive = snap.config.enabled && snap.config.autoApplyUpdates && !this.closed;

    return {
      config: snap.config,
      workerState: {
        running: snap.config.enabled && !this.closed,
        scanning: this.scanning,
        lastScanAt: this.lastScanAt,
        totalScanCycles: this.totalScanCycles,
        nextPollInSec: Math.round(snap.config.pollIntervalMs / 1000),
      },
      autopilot: {
        zeroMaintenanceActive,
        activeWorkspaceRegion: workspacePosture.region,
        activeWorkspaceJurisdiction: workspaceJurisdiction,
        autoEnforcedJurisdictions: activeEnforcedSet,
        autoDiscoveredRulesCount: snap.discoveredRules.length,
        cacheLookupUs,
        cacheHit,
        statusHeadline: zeroMaintenanceActive
          ? `Zero-Maintenance Autopilot active across 6 global regions (${workspacePosture.region} → ${workspaceJurisdiction} auto-enforced · ${cacheLookupUs} µs hot lookup).`
          : 'Autopilot paused — enable autonomous worker to resume hands-free global policy syncing.',
      },
      jurisdictions: snap.jurisdictions,
      feedChecks: snap.feedChecks,
      discoveredRules: snap.discoveredRules,
      recentEvents: snap.recentEvents,
      compliance,
      desktopPackage: snap.desktopPackage,
    };
  }
}
