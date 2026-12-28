import { spawn } from 'node:child_process';
import { chromium } from 'playwright-core';

const port = 3097;
const srv = spawn(process.execPath, ['dist-server/server.mjs'], {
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

  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));

  const t0 = Date.now();
  await page.goto(base, { waitUntil: 'networkidle' });
  console.log('LOAD_MS:', Date.now() - t0);

  // 1. Open AI Models modal
  await page.getByRole('button', { name: 'AI Models' }).click();
  await page.waitForSelector('text=AI Models & Bring Your Own Keys');
  const ollamaOnline = await page.locator('text=Ollama Online').isVisible();
  console.log('OLLAMA_ONLINE_VISIBLE:', ollamaOnline);

  const llamaPill = page.locator('button', { hasText: 'llama3.2:latest' }).first();
  const qwenPill = page.locator('button', { hasText: 'qwen3.5:4b' }).first();
  console.log('LLAMA3_2_PILL_VISIBLE:', await llamaPill.isVisible());
  console.log('QWEN3_5_PILL_VISIBLE:', await qwenPill.isVisible());

  // 2. Click llama3.2:latest and run a REAL live Ollama inference test through our UI!
  if (await llamaPill.isVisible()) {
    await llamaPill.click();
  }
  await page.getByRole('button', { name: 'Test Connection' }).click();
  await page.waitForSelector('text=Connected (', { timeout: 25000 });
  const testText = await page.locator('text=Connected (').innerText();
  console.log('LIVE_OLLAMA_TEST:', testText);

  await page.getByRole('button', { name: 'Close AI Models modal' }).click();
  console.log('PAGE_ERRORS:', errors.length);
  await browser.close();
} finally {
  srv.kill();
}
