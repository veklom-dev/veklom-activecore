/**
 * Veklom ActiveCore — Opt-In Desktop Update Policy (Zero Silent Auto-Install)
 *
 * Aligns desktop updates with ASD/ACSC ISM user-consent & supply-chain integrity:
 * - Opt-in only: NEVER downloads or installs silently without explicit user confirmation.
 * - Verifies SHA-512 blockmap integrity via electron-updater against GitHub Releases.
 * - Fails closed when update feed is unreachable or offline (zero crash, zero telemetry leak).
 */

const UPDATE_POLICY = Object.freeze({
  provider: 'github',
  owner: 'veklom-dev',
  repo: 'veklom-activecore',
  autoDownload: false,
  autoInstallOnAppQuit: false,
  allowPrerelease: false,
  requireUserConsent: true,
  verifySignatureOrHash: true,
});

function getUpdateFeedUrl() {
  return `https://github.com/${UPDATE_POLICY.owner}/${UPDATE_POLICY.repo}/releases/latest`;
}

module.exports = {
  UPDATE_POLICY,
  getUpdateFeedUrl,
};
