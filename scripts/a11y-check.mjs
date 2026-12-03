// Accessibility and layout check of the pages a judge sees first, in a real Chrome:
// axe-core on each page at desktop (1366x768) and phone (390x844) widths, and no
// horizontal scroll at 390 px. Needs no network beyond the app itself.
//
//   pnpm --filter @exorcist-98/web build
//   pnpm --filter @exorcist-98/web exec next start -H 127.0.0.1 -p 3113 &
//   A11Y_BASE=http://127.0.0.1:3113 pnpm a11y
//
// Environment:
//   A11Y_BASE    app URL (default http://localhost:3000)
//   CHROME_PATH  Chrome executable (default: found in the usual install path)
//   A11Y_OUT     folder for results.json and screenshots (default a11y-output)
//
// Exit code 1 when any page has an axe violation or scrolls sideways at 390 px.
// The fuller browser run (scans, the Possession Lab, deep links) is scripts/e2e-chrome.mjs.
import { chromium } from 'playwright-core';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';

const BASE = process.env.A11Y_BASE ?? 'http://localhost:3000';
const CHROME_CANDIDATES = {
  darwin: ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Chromium.app/Contents/MacOS/Chromium'],
  linux: ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser'],
  win32: ['C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', 'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe'],
};
const CHROME = process.env.CHROME_PATH ?? (CHROME_CANDIDATES[process.platform] ?? []).find((p) => existsSync(p));
if (!CHROME) {
  console.error('No Chrome found. Install Chrome or set CHROME_PATH to its executable.');
  process.exit(2);
}
const OUT = process.env.A11Y_OUT ?? 'a11y-output';
mkdirSync(OUT, { recursive: true });
const axeSource = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8');

/** What to open and, for the desktop, which window must be showing before axe runs. */
const PAGES = [
  { label: 'home', path: '/', ready: 'section[role=dialog]' },
  { label: 'judge-path', path: '/', ready: '[data-testid="judge-path"]' },
  { label: 'tamper-demo', path: '/?open=tamper', ready: '[data-testid="tamper-demo"]' },
  { label: 'tamper-demo-broken', path: '/?open=tamper', ready: '[data-testid="tamper-demo"]', act: 'tamper' },
  { label: 'encyclopedia', path: '/encyclopedia', ready: 'h1' },
  { label: 'encyclopedia-entry', path: '/encyclopedia/EX-001', ready: 'h1' },
];
const SIZES = [
  { name: '1366', viewport: { width: 1366, height: 768 } },
  { name: '390', viewport: { width: 390, height: 844 } },
];

const browser = await chromium.launch({ executablePath: CHROME, headless: true });
const report = [];
let failed = 0;

for (const size of SIZES) {
  for (const pg of PAGES) {
    const ctx = await browser.newContext({ viewport: size.viewport, reducedMotion: 'reduce' });
    const page = await ctx.newPage();
    const errors = [];
    page.on('pageerror', (e) => errors.push(String(e.message).slice(0, 200)));
    const label = `${pg.label}@${size.name}`;
    try {
      await page.goto(BASE + pg.path, { waitUntil: 'networkidle' });
      await page.waitForSelector(pg.ready, { timeout: 10000 });
      if (await page.locator('main[data-ready]').count()) await page.waitForSelector('main[data-ready="true"]');
      if (pg.act === 'tamper') {
        const demo = page.getByTestId('tamper-demo');
        await demo.getByRole('button', { name: /^Rewrite an event/ }).click();
        await demo.getByRole('button', { name: /^Verify chain/ }).click();
        await demo.getByText(/BROKEN AT EVENT/).waitFor();
      }
      await page.addScriptTag({ content: axeSource });
      const violations = await page.evaluate(async () => {
        const res = await window.axe.run(document, { resultTypes: ['violations'] });
        return res.violations.map((v) => ({
          id: v.id, impact: v.impact, nodes: v.nodes.length,
          targets: v.nodes.slice(0, 4).map((n) => n.target.join(' ').slice(0, 140)),
          msg: (v.nodes[0]?.any?.[0]?.message ?? v.nodes[0]?.all?.[0]?.message ?? v.help).slice(0, 200),
        }));
      });
      const scroll = await page.evaluate(() => ({
        vw: window.innerWidth,
        doc: document.documentElement.scrollWidth,
        body: document.body.scrollWidth,
        main: (document.querySelector('main')?.scrollLeft ?? 0),
      }));
      const sideways = size.name === '390' && (scroll.doc > scroll.vw || scroll.body > scroll.vw || scroll.main !== 0);
      await page.screenshot({ path: join(OUT, `${label}.png`) });
      const ok = violations.length === 0 && !sideways && errors.length === 0;
      if (!ok) failed++;
      report.push({ label, ok, violations, scroll, sideways, errors });
      console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}: ${violations.length} axe violation types${sideways ? `, scrolls sideways ${JSON.stringify(scroll)}` : ''}${errors.length ? `, page errors: ${errors.join(' | ')}` : ''}`);
      for (const v of violations) console.log(`        ${v.id} (${v.impact}, ${v.nodes} nodes): ${v.msg}\n          ${v.targets.join('\n          ')}`);
    } catch (e) {
      failed++;
      report.push({ label, ok: false, error: String(e.message ?? e).split('\n')[0] });
      console.log(`FAIL  ${label}: ${String(e.message ?? e).split('\n')[0]}`);
    }
    await ctx.close();
  }
}

await browser.close();
writeFileSync(join(OUT, 'results.json'), JSON.stringify(report, null, 2));
console.log(failed ? `${failed} of ${report.length} checks failed` : `all ${report.length} checks passed`);
process.exit(failed ? 1 : 0);
