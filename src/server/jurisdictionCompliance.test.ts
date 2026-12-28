import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApiApp } from '../../server.ts';
import {
  ALL_JURISDICTION_CODES,
  JurisdictionAutonomousWorker,
  PRECONFIGURED_JURISDICTIONS,
  buildDesktopPackageManifest,
  evaluateCrossBorderDataTransfer,
  evaluateVulnerabilitySlaDeadline,
  evaluateWorkspaceJurisdictionCompliance,
  parseCisaKevSummary,
  resolveAllowlistedDesktopArtifact,
  resolveJurisdictionForRegion,
  validateJurisdictionFeedUrl,
} from './jurisdictionComplianceEngine.ts';
import {
  buildWindowsInstallerZipPackage,
  buildWindowsOneClickExeCmd,
  sanitizePublicOrigin,
} from './windowsExePackager.ts';
import { HTTP3_ALT_SVC_HEADER, QuicUdpDatagramServer } from './quicUdpTransport.ts';

test('All 6 global jurisdictions are pre-configured with Canada (CA) as default home & Australia ASD ISM Dec 2026', () => {
  assert.deepEqual([...ALL_JURISDICTION_CODES], ['CA', 'US', 'EU', 'ASIA', 'AU', 'RU']);
  assert.equal(PRECONFIGURED_JURISDICTIONS.CA.isDefaultHome, true);
  assert.equal(PRECONFIGURED_JURISDICTIONS.CA.primaryResidencyRegion, 'ca-central-1');
  assert.ok(PRECONFIGURED_JURISDICTIONS.CA.frameworks.some((f) => f.includes('PIPEDA')));
  assert.ok(PRECONFIGURED_JURISDICTIONS.CA.frameworks.some((f) => f.includes('Quebec Law 25')));

  assert.equal(PRECONFIGURED_JURISDICTIONS.AU.baselineRevision, 'AU-ASD-ISM-2026-12 (03 Dec 2026)');
  assert.ok(PRECONFIGURED_JURISDICTIONS.AU.controls.some((c) => c.id === 'AU-ISM-2113'));
  assert.ok(PRECONFIGURED_JURISDICTIONS.AU.controls.some((c) => c.id === 'AU-ISM-2134'));
  assert.ok(PRECONFIGURED_JURISDICTIONS.AU.controls.some((c) => c.id === 'AU-ISM-2183'));
  assert.ok(PRECONFIGURED_JURISDICTIONS.RU.frameworks.some((f) => f.includes('152-FZ')));
});

test('SSRF allowlist permits official regulatory HTTPS URLs and blocks private/loopback/metadata/unlisted URLs', () => {
  assert.equal(validateJurisdictionFeedUrl('https://www.cyber.gc.ca/en/alerts-advisories').ok, true);
  assert.equal(validateJurisdictionFeedUrl('https://www.cyber.gov.au/ism/2026-12').ok, true);
  assert.equal(validateJurisdictionFeedUrl('https://www.cisa.gov/known-exploited-vulnerabilities-catalog').ok, true);
  assert.equal(validateJurisdictionFeedUrl('https://fstec.ru/').ok, true);

  assert.equal(validateJurisdictionFeedUrl('http://www.cyber.gc.ca/').ok, false);
  assert.equal(validateJurisdictionFeedUrl('https://127.0.0.1/admin').ok, false);
  assert.equal(validateJurisdictionFeedUrl('https://169.254.169.254/latest/meta-data/').ok, false);
  assert.equal(validateJurisdictionFeedUrl('https://localhost:3000/api/v3/health').ok, false);
  assert.equal(validateJurisdictionFeedUrl('https://user:pass@www.cyber.gc.ca/').ok, false);
  assert.equal(validateJurisdictionFeedUrl('https://evil.example.com/feed').ok, false);
});

test('Cross-border data transfer gate enforces CA, EU, AU, and RU 152-FZ legal rules', () => {
  const caToEu = evaluateCrossBorderDataTransfer({
    source: 'CA',
    destination: 'EU',
    dataClassification: 'personal-pii',
    hasStandardContractualClauses: true,
    hasPrimaryLocalCopy: true,
  });
  assert.equal(caToEu.decision, 'ALLOWED');

  const caToRu = evaluateCrossBorderDataTransfer({
    source: 'CA',
    destination: 'RU',
    dataClassification: 'personal-pii',
    hasStandardContractualClauses: true,
    hasPrimaryLocalCopy: true,
  });
  assert.equal(caToRu.decision, 'BLOCKED');

  const ruNoLocal = evaluateCrossBorderDataTransfer({
    source: 'RU',
    destination: 'EU',
    dataClassification: 'personal-pii',
    hasStandardContractualClauses: true,
    hasPrimaryLocalCopy: false,
  });
  assert.equal(ruNoLocal.decision, 'BLOCKED');

  const ruWithLocal = evaluateCrossBorderDataTransfer({
    source: 'RU',
    destination: 'EU',
    dataClassification: 'personal-pii',
    hasStandardContractualClauses: true,
    hasPrimaryLocalCopy: true,
  });
  assert.equal(ruWithLocal.decision, 'CONDITIONAL');

  const auClassified = evaluateCrossBorderDataTransfer({
    source: 'AU',
    destination: 'US',
    dataClassification: 'sovereign-classified',
    hasStandardContractualClauses: true,
    hasPrimaryLocalCopy: true,
  });
  assert.equal(auClassified.decision, 'BLOCKED');
});

test('ASD ISM Dec 2026 vulnerability SLA deadlines match ISM-2183..2192', () => {
  const active = evaluateVulnerabilitySlaDeadline({
    jurisdiction: 'AU',
    severity: 'critical',
    activelyExploited: true,
    workingExploitAvailable: true,
    internetFacing: true,
  });
  assert.equal(active.temporaryMitigationHours, 1);
  assert.equal(active.permanentRemediationHours, 24);
  assert.equal(active.ismControlRef, 'ISM-2183 / ISM-2184');

  const criticalNoExploit = evaluateVulnerabilitySlaDeadline({
    jurisdiction: 'AU',
    severity: 'critical',
    activelyExploited: false,
    workingExploitAvailable: false,
    internetFacing: false,
  });
  assert.equal(criticalNoExploit.temporaryMitigationHours, 4);
  assert.equal(criticalNoExploit.permanentRemediationHours, 48);
});

test('Autonomous watchdog persists default CA config, auto-discovers CISA KEV rules, uses O(1) hot cache, and falls back honestly when offline', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'activecore-jur-'));
  let rev = 1;
  const worker = new JurisdictionAutonomousWorker({
    dataDir: tmpDir,
    rootDir: process.cwd(),
    autoStart: false,
    fetcher: async (url) => {
      if (url.includes('fstec.ru')) {
        throw new Error('simulated network timeout');
      }
      if (url.endsWith('.json')) {
        return {
          status: 200,
          etag: `"kev-v${rev}"`,
          lastModified: 'Thu, 03 Dec 2026 12:00:00 GMT',
          bodyText: JSON.stringify({
            catalogVersion: `2026.12.0${rev}`,
            dateReleased: '2026-12-03T12:00:00Z',
            count: 1200 + rev,
            vulnerabilities: [{ cveID: `CVE-2026-990${rev}` }, { cveID: 'CVE-2026-1001' }],
          }),
        };
      }
      return {
        status: 200,
        etag: `"etag-v${rev}"`,
        lastModified: 'Thu, 03 Dec 2026 12:00:00 GMT',
        bodyText: `<html><head><title>Official Advisory Revision ${rev}</title></head><body>ok v${rev}</body></html>`,
      };
    },
  });

  try {
    const initial = worker.getConfig();
    assert.equal(initial.primaryJurisdiction, 'CA');
    assert.equal(initial.enabled, true);
    assert.equal(initial.autoApplyUpdates, true);

    const emitted: string[] = [];
    worker.on('update', (payload: { kind: string }) => emitted.push(payload.kind));

    const firstScan = await worker.scanAllNow('manual');
    assert.equal(firstScan.feedsChecked, 13);
    assert.equal(firstScan.offlineFallbackCount, 1);
    assert.equal(firstScan.liveVerifiedCount, 12);

    // Simulate live upstream regulatory change on second cycle
    rev = 2;
    const secondScan = await worker.scanAllNow('manual');
    assert.equal(secondScan.updatesAppliedCount, 12);
    assert.ok(emitted.includes('scan_completed'));
    assert.ok(emitted.includes('event'));

    const posture = {
      region: 'ca-central-1',
      strictRegionResidency: true,
      byocEnabled: true,
      readOnlyMode: false,
      egressAllowlistCount: 3,
      cmkKeyRef: 'arn:aws:kms:ca-central-1:123456:key/veklom',
    };

    const overviewCold = worker.getOverview(posture);
    assert.equal(overviewCold.autopilot.cacheHit, false);
    assert.equal(overviewCold.autopilot.zeroMaintenanceActive, true);
    assert.equal(overviewCold.autopilot.activeWorkspaceJurisdiction, 'CA');
    assert.equal(overviewCold.compliance.scorePct, 100);
    assert.ok(overviewCold.recentEvents.some((e) => e.eventType === 'POLICY_UPDATE_APPLIED'));
    assert.ok(
      overviewCold.discoveredRules.some((r) => r.category === 'kev-advisory' && r.summary.includes('CVE-2026-9902')),
      'CISA KEV live rule should be automatically discovered and persisted'
    );

    // Second read hits O(1) hot RAM cache
    const overviewHot = worker.getOverview(posture);
    assert.equal(overviewHot.autopilot.cacheHit, true);
    assert.ok(overviewHot.autopilot.cacheLookupUs < 50_000);

    // Config change invalidates hot cache automatically
    worker.updateConfig({ primaryJurisdiction: 'AU' });
    const overviewAfterUpdate = worker.getOverview(posture);
    assert.equal(overviewAfterUpdate.autopilot.cacheHit, false);
    assert.equal(overviewAfterUpdate.config.primaryJurisdiction, 'AU');
  } finally {
    worker.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Region-to-jurisdiction mapping covers all 6 global zones with Canada default', () => {
  assert.equal(resolveJurisdictionForRegion('ca-central-1'), 'CA');
  assert.equal(resolveJurisdictionForRegion('us-east-1'), 'US');
  assert.equal(resolveJurisdictionForRegion('eu-central-1'), 'EU');
  assert.equal(resolveJurisdictionForRegion('ap-southeast-1'), 'ASIA');
  assert.equal(resolveJurisdictionForRegion('ap-south-1'), 'ASIA');
  assert.equal(resolveJurisdictionForRegion('ap-southeast-2'), 'AU');
  assert.equal(resolveJurisdictionForRegion('ru-central1'), 'RU');
  assert.equal(resolveJurisdictionForRegion('unknown-zone'), 'CA');
});

test('CISA KEV summary parser handles both valid JSON and bounded truncated prefixes', () => {
  const truncated = '{"catalogVersion":"2026.12.03","dateReleased":"2026-12-03T00:00:00Z","count":1250,"vulnerabilities":[{"cveID":"CVE-2026-4411","vendorProject":"Acme';
  const parsed = parseCisaKevSummary(truncated);
  assert.ok(parsed);
  assert.equal(parsed.catalogVersion, '2026.12.03');
  assert.equal(parsed.count, 1250);
  assert.deepEqual(parsed.sampleCves, ['CVE-2026-4411']);
});

test('Windows .exe one-click installer sanitizes origins against command injection and builds valid Win64 ZIP bundle', () => {
  assert.equal(sanitizePublicOrigin('https://app.veklom.ca/dashboard?x=1'), 'https://app.veklom.ca');
  assert.equal(sanitizePublicOrigin('http://localhost:3000'), 'http://localhost:3000');
  // Injection attempt falls back safely
  assert.equal(sanitizePublicOrigin('https://evil.com & calc.exe'), 'http://localhost:3000');
  assert.equal(sanitizePublicOrigin('javascript:alert(1)'), 'http://localhost:3000');

  const cmd = buildWindowsOneClickExeCmd('https://veklom.example.ca', '1.0.0');
  assert.ok(cmd.includes('csc.exe'));
  assert.ok(cmd.includes('VeklomActiveCore.exe'));
  assert.ok(cmd.includes('https://veklom.example.ca'));

  const zip = buildWindowsInstallerZipPackage({
    rootDir: process.cwd(),
    appOrigin: 'https://veklom.example.ca',
    version: '1.0.0',
    sbomJson: '{"bomFormat":"CycloneDX"}',
    cbomJson: '{"bomFormat":"CycloneDX-CBOM"}',
  });
  assert.equal(zip.fileName, 'Veklom-ActiveCore-Win64-EXE-Installer-1.0.0.zip');
  assert.match(zip.sha256, /^[a-f0-9]{64}$/);
  // Valid ZIP Local File Header magic bytes PK\x03\x04
  assert.equal(zip.buffer.readUInt32LE(0), 0x04034b50);
  // Contains EOCD signature PK\x05\x06
  assert.ok(zip.buffer.includes(Buffer.from([0x50, 0x4b, 0x05, 0x06])));
  assert.ok(zip.buffer.includes(Buffer.from('Install-Veklom-ActiveCore-EXE.cmd', 'utf8')));
  assert.ok(zip.buffer.includes(Buffer.from('VeklomActiveCoreLauncher.cs', 'utf8')));
  assert.ok(zip.buffer.includes(Buffer.from('https://veklom.example.ca', 'utf8')));
  assert.ok(zip.buffer.includes(Buffer.from('compliance/SHA256SUMS.txt', 'utf8')));
});

test('Desktop Windows .exe manifest computes real SHA-256 hashes & download resolver blocks path traversal', () => {
  const manifest = buildDesktopPackageManifest(process.cwd(), 'CA');
  assert.equal(manifest.primaryHomeJurisdiction, 'CA');
  assert.equal(manifest.pwaInstallable, true);
  assert.ok(manifest.artifacts.length >= 8);
  for (const a of manifest.artifacts) {
    assert.match(a.sha256, /^[a-f0-9]{64}$/);
    assert.ok(a.sizeBytes > 0);
  }

  const ps1 = resolveAllowlistedDesktopArtifact(process.cwd(), 'build-windows-exe.ps1');
  assert.ok(ps1);
  assert.ok(ps1.content.toString('utf8').includes('electron-builder'));

  const sbom = resolveAllowlistedDesktopArtifact(process.cwd(), 'sbom-cyclonedx.json');
  assert.ok(sbom);
  assert.equal(JSON.parse(sbom.content.toString('utf8')).bomFormat, 'CycloneDX');

  // Path traversal & unlisted artifacts strictly rejected
  assert.equal(resolveAllowlistedDesktopArtifact(process.cwd(), '../package.json'), null);
  assert.equal(resolveAllowlistedDesktopArtifact(process.cwd(), 'server.ts'), null);
});

test('Workspace compliance evaluator surfaces recommendations when strict residency is off', () => {
  const res = evaluateWorkspaceJurisdictionCompliance('CA', ['CA', 'AU'], {
    region: 'us-east-1',
    strictRegionResidency: false,
    byocEnabled: false,
    readOnlyMode: false,
    egressAllowlistCount: 1,
    cmkKeyRef: 'arn:aws:kms:ca-central-1:000:key/test',
  });
  assert.ok(res.results.some((r) => r.status === 'ACTION_RECOMMENDED'));
});

test('HTTP /api/v3/jurisdictions/* and /api/v3/packaging/* routes work end-to-end', async () => {
  const prevEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'test';
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'activecore-api-jur-'));
  const { app, store } = createApiApp({ dataDir: tmpDir });
  const server = await new Promise<import('node:http').Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}/api/v3`;

  try {
    const ovResp = await fetch(`${baseUrl}/jurisdictions/overview`);
    assert.equal(ovResp.status, 200);
    const ovJson = (await ovResp.json()) as { data: { config: { primaryJurisdiction: string }; jurisdictions: unknown[] } };
    assert.equal(ovJson.data.config.primaryJurisdiction, 'CA');
    assert.equal(ovJson.data.jurisdictions.length, 6);

    const switchResp = await fetch(`${baseUrl}/jurisdictions/active`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ primaryJurisdiction: 'AU' }),
    });
    assert.equal(switchResp.status, 200);
    const switchJson = (await switchResp.json()) as { data: { config: { primaryJurisdiction: string } } };
    assert.equal(switchJson.data.config.primaryJurisdiction, 'AU');

    const badJurResp = await fetch(`${baseUrl}/jurisdictions/active`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ primaryJurisdiction: 'MARS' }),
    });
    assert.equal(badJurResp.status, 400);

    const xferResp = await fetch(`${baseUrl}/jurisdictions/evaluate-transfer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source: 'CA',
        destination: 'EU',
        dataClassification: 'personal-pii',
        hasStandardContractualClauses: true,
        hasPrimaryLocalCopy: true,
      }),
    });
    assert.equal(xferResp.status, 200);
    const xferJson = (await xferResp.json()) as { data: { decision: string } };
    assert.equal(xferJson.data.decision, 'ALLOWED');

    const dlResp = await fetch(`${baseUrl}/packaging/download/veklom-activecore-setup.iss`);
    assert.equal(dlResp.status, 200);
    assert.ok((await dlResp.text()).includes('InnoSetup'));

    // One-click Windows .exe installer download
    const exeCmdResp = await fetch(`${baseUrl}/packaging/download/windows-exe-installer`);
    assert.equal(exeCmdResp.status, 200);
    assert.match(exeCmdResp.headers.get('content-disposition') ?? '', /Install-Veklom-ActiveCore-EXE\.cmd/);
    const exeCmdBody = await exeCmdResp.text();
    assert.ok(exeCmdBody.includes('VeklomActiveCore.exe'));
    assert.ok(exeCmdBody.includes('csc.exe'));

    // Full Win64 ZIP bundle download
    const zipResp = await fetch(`${baseUrl}/packaging/download/windows-exe-bundle.zip`);
    assert.equal(zipResp.status, 200);
    assert.equal(zipResp.headers.get('content-type'), 'application/zip');
    const zipBytes = Buffer.from(await zipResp.arrayBuffer());
    assert.equal(zipBytes.readUInt32LE(0), 0x04034b50);

    // Global workspace init defaults to Canada (ca-central-1) and accepts AU & RU regions
    const wsDefaultResp = await fetch(`${baseUrl}/workspaces/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Canada Primary' }),
    });
    assert.equal(wsDefaultResp.status, 201);
    const wsDefaultJson = (await wsDefaultResp.json()) as { data: { workspace: { region: string } } };
    assert.equal(wsDefaultJson.data.workspace.region, 'ca-central-1');

    const wsAuResp = await fetch(`${baseUrl}/workspaces/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Sydney Sovereign', region: 'ap-southeast-2' }),
    });
    assert.equal(wsAuResp.status, 201);
    const wsAuJson = (await wsAuResp.json()) as { data: { workspace: { region: string } } };
    assert.equal(wsAuJson.data.workspace.region, 'ap-southeast-2');

    const travResp = await fetch(`${baseUrl}/packaging/download/..%2Fpackage.json`);
    assert.equal(travResp.status, 404);

    // Multi-OS native binary catalog + real Windows .exe binary download endpoint
    const pkgManifestResp = await fetch(`${baseUrl}/packaging/desktop-manifest`);
    assert.equal(pkgManifestResp.status, 200);
    const pkgManifestJson = (await pkgManifestResp.json()) as {
      data: {
        nativeBuildReady: boolean;
        downloadTargets: Array<{ id: string; os: string; fileName: string; availableOnDisk: boolean }>;
      };
    };
    assert.ok(Array.isArray(pkgManifestJson.data.downloadTargets));
    assert.ok(pkgManifestJson.data.downloadTargets.some((t) => t.id === 'win-x64-setup'));
    assert.ok(pkgManifestJson.data.downloadTargets.some((t) => t.os === 'macos'));
    assert.ok(pkgManifestJson.data.downloadTargets.some((t) => t.os === 'linux'));

    const winExeResp = await fetch(`${baseUrl}/packaging/download/binary/win-x64-setup`, { method: 'HEAD' });
    if (pkgManifestJson.data.nativeBuildReady) {
      assert.equal(winExeResp.status, 200);
      assert.match(winExeResp.headers.get('content-disposition') ?? '', /\.exe/);
      assert.match(winExeResp.headers.get('x-artifact-sha256') ?? '', /^[a-f0-9]{64}$/);
    } else {
      assert.equal(winExeResp.status, 404);
    }

    const badBinResp = await fetch(`${baseUrl}/packaging/download/binary/..%2F..%2Fpackage.json`);
    assert.equal(badBinResp.status, 404);

    // Real Alt-Svc HTTP/3 header + real OS kernel UDP datagram probe
    assert.equal(ovResp.headers.get('alt-svc'), HTTP3_ALT_SVC_HEADER);
    const udpStatusResp = await fetch(`${baseUrl}/transport/quic-udp`);
    assert.equal(udpStatusResp.status, 200);
    const udpStatusJson = (await udpStatusResp.json()) as {
      data: { udpListening: boolean; udpPort: number | null; edgeAltSvcHeader: string };
    };
    assert.equal(udpStatusJson.data.udpListening, true);
    assert.ok((udpStatusJson.data.udpPort ?? 0) > 0);
    assert.equal(udpStatusJson.data.edgeAltSvcHeader, HTTP3_ALT_SVC_HEADER);

    const udpProbeResp = await fetch(`${baseUrl}/transport/quic-udp/probe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ packets: 20 }),
    });
    assert.equal(udpProbeResp.status, 200);
    const udpProbeJson = (await udpProbeResp.json()) as {
      data: { probe: { transport: string; packetsSent: number; packetsAcked: number; crcVerifiedCount: number } };
    };
    assert.equal(udpProbeJson.data.probe.transport, 'udp4-kernel-dgram');
    assert.equal(udpProbeJson.data.probe.packetsSent, 20);
    assert.equal(udpProbeJson.data.probe.packetsAcked, 20);
    assert.equal(udpProbeJson.data.probe.crcVerifiedCount, 20);
  } finally {
    process.env.NODE_ENV = prevEnv;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Real OS kernel udp4 datagram server exchanges CRC-32 verified 112B frames with zero TCP', async () => {
  const srv = new QuicUdpDatagramServer();
  try {
    const port = await srv.start(0);
    assert.ok(port > 0);
    const probe = await srv.runUdpDatagramProbe(24);
    assert.equal(probe.packetsSent, 24);
    assert.equal(probe.packetsAcked, 24);
    assert.equal(probe.crcVerifiedCount, 24);
    assert.equal(probe.packetLossPct, 0);
    assert.equal(probe.frameBytes, 112);
    assert.ok(probe.p99RttUs > 0);
  } finally {
    srv.close();
  }
});
