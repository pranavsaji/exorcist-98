// Screen-reader pass over the web app, scripted (W-015).
//
//   E2E_BASE=https://exorcist-98.vercel.app node scripts/sr-pass.mjs
//
// It reads the accessibility tree Chrome hands to a screen reader (VoiceOver, NVDA) and writes
// what a listener would hear, page by page: the reading order, the headings, the landmarks and
// the Tab order. It also runs a scan and records what is announced. It is not a person listening
// with VoiceOver: it checks names, roles, order and announcements, not how they sound.
//
// Output: <E2E_OUT>/sr-pass/<page>.md and summary.json. Exit code 1 if any check fails.
import { chromium } from 'playwright-core';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const BASE = process.env.E2E_BASE ?? 'http://localhost:3000';
const CHROME =
  process.env.CHROME_PATH ??
  ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium'].find((p) =>
    existsSync(p),
  );
if (!CHROME) {
  console.error('No Chrome found. Set CHROME_PATH.');
  process.exit(2);
}
const OUT = join(process.env.E2E_OUT ?? 'e2e-output', 'sr-pass');
mkdirSync(OUT, { recursive: true });

const INTERACTIVE = new Set(['button', 'link', 'textbox', 'searchbox', 'combobox', 'checkbox', 'radio', 'switch', 'menuitem', 'tab', 'slider', 'spinbutton', 'option', 'treeitem']);
const LANDMARK = new Set(['main', 'navigation', 'banner', 'contentinfo', 'complementary', 'region', 'search', 'form']);
const SKIP_ROLES = new Set(['none', 'generic', 'InlineTextBox', 'LineBreak', 'presentation', 'RootWebArea', 'paragraph', 'Section', 'LayoutTable', 'LayoutTableRow', 'LayoutTableCell']);
const VAGUE_LINK = /^(click here|here|more|read more|link|learn more|this|go)$/i;

const val = (v) => (v && v.value !== undefined ? String(v.value) : '');
const prop = (n, name) => val((n.properties ?? []).find((p) => p.name === name)?.value);

async function readTree(page) {
  const cdp = await page.context().newCDPSession(page);
  const { nodes } = await cdp.send('Accessibility.getFullAXTree');
  await cdp.detach();
  const byId = new Map(nodes.map((n) => [n.nodeId, n]));
  const root = nodes.find((n) => !n.parentId) ?? nodes[0];
  const lines = [];
  const issues = [];
  const headings = [];
  const landmarks = [];
  const live = [];
  const walk = (n, depth) => {
    if (!n) return;
    const role = val(n.role);
    const name = val(n.name).replace(/\s+/g, ' ').trim();
    if (!n.ignored) {
      if (role === 'heading') headings.push({ level: Number(prop(n, 'level')) || 0, name });
      if (LANDMARK.has(role)) landmarks.push(`${role}${name ? ` "${name}"` : ''}`);
      const liveAttr = prop(n, 'live');
      if (liveAttr && liveAttr !== 'off') live.push(`${role} (${liveAttr})${name ? ` "${name}"` : ''}`);
      if (INTERACTIVE.has(role) && !name) issues.push(`${role} with no name`);
      if (role === 'image' && !name) issues.push('image with no text alternative');
      if (role === 'link' && VAGUE_LINK.test(name)) issues.push(`link with a vague name: "${name}"`);
      if (role === 'StaticText') {
        if (name) lines.push(`${'  '.repeat(Math.min(depth, 8))}${name}`);
      } else if (!SKIP_ROLES.has(role)) {
        const states = ['expanded', 'checked', 'pressed', 'selected', 'disabled', 'required', 'invalid']
          .map((s) => (prop(n, s) && prop(n, s) !== 'false' ? `${s}${prop(n, s) === 'true' ? '' : '=' + prop(n, s)}` : ''))
          .filter(Boolean);
        const level = role === 'heading' ? ` level ${prop(n, 'level')}` : '';
        lines.push(`${'  '.repeat(Math.min(depth, 8))}[${role}${level}]${name ? ` ${name}` : ''}${states.length ? ` (${states.join(', ')})` : ''}`);
      }
    }
    // A named control's children are already spoken as its name.
    const spokenAsName = !n.ignored && (INTERACTIVE.has(role) || role === 'heading' || role === 'image') && val(n.name);
    if (spokenAsName) return;
    for (const id of n.childIds ?? []) walk(byId.get(id), n.ignored ? depth : depth + 1);
  };
  walk(root, 0);
  // Headings: one level-1 heading per page and no skipped levels going down.
  const h1 = headings.filter((h) => h.level === 1).length;
  if (h1 !== 1) issues.push(`${h1} level-1 headings (expected 1)`);
  for (let i = 1; i < headings.length; i++) {
    if (headings[i].level > headings[i - 1].level + 1) issues.push(`heading level skips from ${headings[i - 1].level} to ${headings[i].level} at "${headings[i].name}"`);
  }
  for (const h of headings) if (!h.name) issues.push('empty heading');
  if (!landmarks.some((l) => l.startsWith('main'))) issues.push('no main landmark');
  return { lines, issues, headings, landmarks, live };
}

async function tabOrder(page, max = 120) {
  // Start where the page puts focus on load, as a person arriving would.
  const stops = [];
  const issues = [];
  let first = null;
  for (let i = 0; i < max; i++) {
    await page.keyboard.press('Tab');
    const f = await page.evaluate(() => {
      const el = document.activeElement;
      if (!el || el === document.body) return null;
      const r = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      const outline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
      const shadow = style.boxShadow && style.boxShadow !== 'none';
      return {
        key: el.outerHTML.slice(0, 160),
        tag: el.tagName.toLowerCase(),
        visible: r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 && style.visibility !== 'hidden',
        ring: outline || shadow,
      };
    });
    if (!f) {
      stops.push('(end of the page: Tab goes on to the browser)');
      break;
    }
    if (first && f.key === first) break;
    if (!first) first = f.key;
    const snap = await page.locator(':focus').first().ariaSnapshot().catch(() => '');
    const said = snap.split('\n')[0].replace(/^- /, '').slice(0, 140);
    stops.push(said || `<${f.tag}>`);
    if (!f.visible) issues.push(`focus went to an element that cannot be seen: ${said || f.tag}`);
    if (!f.ring) issues.push(`no visible focus indicator on: ${said || f.tag}`);
  }
  return { stops, issues };
}

const PAGES = [
  ['home', '/'],
  ['product', '/product'],
  ['encyclopedia', '/encyclopedia'],
  ['encyclopedia-EX-005', '/encyclopedia/EX-005'],
  ['how-kiro', '/how-kiro'],
];

const browser = await chromium.launch({ executablePath: CHROME, headless: true });
const ctx = await browser.newContext({ viewport: { width: 1366, height: 768 }, reducedMotion: 'reduce' });
const page = await ctx.newPage();
const summary = [];
let failed = 0;

function write(slug, title, tree, tabs, extra = '') {
  const md = [
    `# Screen-reader pass: ${title}`,
    '',
    `Source: ${BASE}. Written by \`scripts/sr-pass.mjs\` from the accessibility tree Chrome gives a screen reader.`,
    '',
    '## Problems found',
    '',
    ...(tree.issues.length || tabs.issues.length ? [...tree.issues, ...tabs.issues].map((i) => `- ${i}`) : ['- None.']),
    '',
    '## Landmarks',
    '',
    ...tree.landmarks.map((l) => `- ${l}`),
    '',
    '## Headings',
    '',
    ...tree.headings.map((h) => `- ${'#'.repeat(h.level || 1)} ${h.name}`),
    '',
    '## Live regions (announced when they change)',
    '',
    ...(tree.live.length ? tree.live.map((l) => `- ${l}`) : ['- None.']),
    '',
    '## Tab order (what is announced at each stop)',
    '',
    ...tabs.stops.map((s, i) => `${i + 1}. ${s}`),
    '',
    extra,
    '## Reading order (screen-reader cursor, top to bottom)',
    '',
    '```text',
    ...tree.lines,
    '```',
    '',
  ].join('\n');
  writeFileSync(join(OUT, `${slug}.md`), md);
}

for (const [slug, path] of PAGES) {
  await page.goto(`${BASE}${path}`, { waitUntil: 'networkidle' });
  if (slug === 'home') await page.waitForSelector('main[data-ready="true"]');
  await page.waitForTimeout(500);
  const tree = await readTree(page);
  const tabs = await tabOrder(page);
  write(slug, path, tree, tabs);
  const problems = tree.issues.length + tabs.issues.length;
  failed += problems;
  summary.push({ page: path, problems: [...tree.issues, ...tabs.issues], tabStops: tabs.stops.length, headings: tree.headings.length, liveRegions: tree.live.length });
  console.log(`${problems ? 'FAIL' : 'ok  '} ${path}: ${problems} problems, ${tabs.stops.length} tab stops, ${tree.headings.length} headings`);
}

// A scan, as a screen-reader user would run it: what do the live regions announce?
{
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await page.waitForSelector('main[data-ready="true"]');
  const cdpTexts = [];
  await page.exposeFunction('__srLive', (t) => cdpTexts.push(t));
  await page.evaluate(() => {
    const seen = new WeakSet();
    const watch = () => {
      for (const el of document.querySelectorAll('[aria-live]:not([aria-live="off"]), [role=status]:not([aria-live="off"]), [role=alert]:not([aria-live="off"]), [role=log]:not([aria-live="off"])')) {
        if (seen.has(el)) continue;
        seen.add(el);
        new MutationObserver(() => {
          const t = el.innerText.replace(/\s+/g, ' ').trim();
          if (t) window.__srLive(`${el.getAttribute('role') ?? 'live'}: ${t.slice(0, 300)}`);
        }).observe(el, { childList: true, subtree: true, characterData: true });
      }
    };
    watch();
    new MutationObserver(watch).observe(document.body, { childList: true, subtree: true });
  });
  await page.locator('[data-guide="haunted"]').click();
  await page.waitForTimeout(9000);
  const tree = await readTree(page);
  const tabs = await tabOrder(page);
  const announced = [...new Set(cdpTexts)];
  const issues = [];
  if (!announced.some((t) => /HAUNTED|POSSESSED|CLEAN|finding|threat/i.test(t))) issues.push('the scan result was not announced through a live region');
  tree.issues.push(...issues);
  const extra = ['## Announced during the scan (live regions, in order)', '', ...(announced.length ? announced.map((t) => `- ${t}`) : ['- Nothing.']), '', ''].join('\n');
  write('home-after-scan', '/ after "Scan the Haunted Repo"', tree, tabs, extra);
  const problems = tree.issues.length + tabs.issues.length;
  failed += problems;
  summary.push({ page: '/ (after a scan)', problems: [...tree.issues, ...tabs.issues], announced });
  console.log(`${problems ? 'FAIL' : 'ok  '} / after a scan: ${problems} problems, ${announced.length} announcements`);
}

writeFileSync(join(OUT, 'summary.json'), JSON.stringify({ base: BASE, at: new Date().toISOString(), summary }, null, 2));
await browser.close();
process.exit(failed ? 1 : 0);
