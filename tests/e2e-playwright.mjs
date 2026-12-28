import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';

const PORT = 3899;
const BASE_URL = `http://127.0.0.1:${PORT}`;

async function waitForReady(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function main() {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'ac-pw-e2e-'));
  const serverProc = spawn(process.execPath, ['dist-server/server.mjs'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      NODE_ENV: 'production',
      HOST: '127.0.0.1',
      PORT: String(PORT),
      ACTIVECORE_DATA_DIR: tmpData,
    },
    stdio: 'pipe',
  });

  let browser = null;
  try {
    await waitForReady(`${BASE_URL}/api/v3/ready`);

    browser = await chromium.launch({
      channel: 'msedge',
      headless: true,
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });

    const pageErrors = [];
    const server5xx = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('response', (res) => {
      if (res.status() >= 500) server5xx.push(`${res.status()} ${res.url()}`);
    });

    // 1. Load live ActiveCore Spatial OS
    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    await page.getByText('Veklom ActiveCore').first().waitFor({ timeout: 10000 });
    console.log('PW_PASS 1/5: Live ActiveCore Spatial OS loaded');

    // 2. Open Antigravity-style Multi-OS Desktop Download Modal
    await page.getByRole('button', { name: /Download \.exe/i }).click();
    await page.getByText('Veklom ActiveCore Desktop Installer').waitFor({ timeout: 8000 });
    await page.getByText(/Veklom-ActiveCore-Setup-3\.0\.0-x64\.exe/i).first().waitFor({ timeout: 15000 });
    await page.getByRole('button', { name: /Close download modal/i }).click();
    console.log('PW_PASS 2/5: Multi-OS Download .exe modal verified');

    // 3. Open December Holiday Gift & VEKLOM Community Pledge Modal
    await page.getByRole('button', { name: /Gift/i }).click();
    await page.getByText('The VEKLOM Community Pledge').waitFor({ timeout: 5000 });
    await page.getByRole('button', { name: /Claim Gift On Us/i }).click();
    await page.getByText('Claimed On Us').waitFor({ timeout: 5000 });
    await page.getByRole('button', { name: /Close holiday gift modal/i }).click();
    console.log('PW_PASS 3/5: Christmas Day Community Pledge & Gift modal verified');

    // 4. Open Compliance Hub & Sovereign Hub -> OSCAL ISM & PKI / PQC -> Live ASD ISM Dec 2026 Audit
    await page.getByRole('button', { name: /^Compliance$/i }).first().click();
    await page.getByText(/Global Jurisdiction/i).first().waitFor({ timeout: 5000 });
    const sovBtn = page.getByRole('button', { name: /Sovereign Hub/i }).first();
    await sovBtn.scrollIntoViewIfNeeded();
    await sovBtn.click();
    await page.getByText(/Canadian Private Vault/i).first().waitFor({ timeout: 8000 });
    await page.getByText(/OSCAL ISM & PKI/i).first().click({ timeout: 8000 });
    await page.getByText(/Live ASD ISM Runtime Enforcement Audit/i).waitFor({ timeout: 8000 });
    await page.getByText(/CN=YE1/i).first().waitFor({ timeout: 5000 });
    console.log('PW_PASS 4/5: Compliance Hub + Sovereign Hub + Live ASD ISM Dec 2026 Audit + ye1.der verified');

    // 5. Assert zero uncaught JS page errors and zero 5xx responses
    assert.deepEqual(pageErrors, [], `Unexpected page errors: ${pageErrors.join('; ')}`);
    assert.deepEqual(server5xx, [], `Unexpected 5xx responses: ${server5xx.join('; ')}`);
    console.log('PW_PASS 5/5: Zero uncaught page errors and zero 5xx HTTP responses');
  } finally {
    if (browser) await browser.close();
    if (!serverProc.killed) serverProc.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 300));
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('PW_FAIL:', err);
  process.exit(1);
});
