import { spawn } from 'node:child_process';
import path from 'node:path';
import { chromium } from 'playwright-core';

const port = 3098;
const appDir = path.resolve(process.env.VERIFY_APP_DIR || 'release-desktop/win-unpacked/resources/app');
const srv = spawn(process.execPath, [path.join(appDir, 'dist-server/server.mjs')], {
  cwd: appDir,
  env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', NODE_ENV: 'production' },
  stdio: 'ignore',
});

const base = `http://127.0.0.1:${port}`;
try {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${base}/api/v3/health`);
      if (r.ok) break;
    } catch {
      // wait
    }
    await new Promise((r) => setTimeout(r, 200));
  }

  const aiRes = await fetch(`${base}/api/v3/ai/config`);
  const ptxRes = await fetch(`${base}/api/v3/ptx/status`);
  const cowRes = await fetch(`${base}/api/v3/memory/cow-status`);
  console.log(`API_STATUS: ai=${aiRes.status} ptx=${ptxRes.status} cow=${cowRes.status}`);

  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await context.addInitScript(() => {
    window.veklomDesktop = { isDesktopApp: true };
  });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(base, { waitUntil: 'networkidle' });

  const checks = {
    localSovereign: await page.locator('text=Local Sovereign').isVisible(),
    downloadExe: await page.locator('button', { hasText: 'Download .exe' }).isVisible(),
    claimBtn: await page.locator('button', { hasText: 'Claim (' }).isVisible(),
    dec25Btn: await page.locator('button', { hasText: 'Dec 25' }).isVisible(),
    giftBtn: await page.locator('button', { hasText: 'Gift' }).isVisible(),
    aiModelsBtn: await page.locator('button', { hasText: 'AI Models' }).isVisible(),
    pageErrors: errors.length,
  };

  console.log('DESKTOP_VERIFY:', JSON.stringify(checks));
  if (errors.length) console.log('PAGE_ERRORS_DETAIL:', errors);
  await browser.close();

  if (
    aiRes.status !== 200 ||
    ptxRes.status !== 200 ||
    cowRes.status !== 200 ||
    !checks.localSovereign ||
    checks.downloadExe ||
    checks.claimBtn ||
    checks.dec25Btn ||
    checks.giftBtn ||
    !checks.aiModelsBtn ||
    checks.pageErrors > 0
  ) {
    process.exit(1);
  }
} finally {
  srv.kill();
}
