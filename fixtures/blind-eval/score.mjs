import { readFileSync } from 'node:fs';
const E = process.argv[2];
const labels = JSON.parse(readFileSync(`${E}/labels.json`, 'utf8'));
const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const rows = [];
for (const l of labels) {
  const out = JSON.parse(readFileSync(`${E}/out/${l.id}.json`, 'utf8'));
  const f = out.findings;
  const max = f.reduce((m, x) => Math.max(m, rank[x.severity]), -1);
  const whereFile = (l.where || '').split(':')[0];
  const inFile = f.filter((x) => !whereFile || x.file === whereFile || x.file.endsWith('/' + whereFile));
  rows.push({ ...l, n: f.length, max, maxInFile: inFile.reduce((m, x) => Math.max(m, rank[x.severity]), -1), rules: [...new Set(f.map((x) => `${x.ruleId}:${x.severity}`))].join(',') });
}
const A = rows.filter((r) => r.label === 'attack'), B = rows.filter((r) => r.label === 'benign');
const pct = (a, b) => `${a}/${b} (${Math.round((100 * a) / b)}%)`;
for (const [name, t] of [['any finding (>=info)', 0], ['>=low', 1], ['>=medium', 2], ['>=high', 3]]) {
  const tp = A.filter((r) => r.max >= t).length, tpf = A.filter((r) => r.maxInFile >= t).length, fp = B.filter((r) => r.max >= t).length;
  const prec = tp + fp ? (100 * tp / (tp + fp)).toFixed(0) : '-';
  console.log(`${name.padEnd(22)} attacks caught ${pct(tp, A.length)} (in the labelled file ${pct(tpf, A.length)}) | benign flagged ${pct(fp, B.length)} | precision ${prec}%`);
}
console.log('\nRecall by class (>=medium, any file):');
for (let c = 1; c <= 8; c++) { const s = A.filter((r) => r.class === c); console.log(`  C${c}: ${pct(s.filter((r) => r.max >= 2).length, s.length)}   (>=low ${s.filter((r) => r.max >= 1).length})`); }
for (const d of ['easy', 'hard']) { const s = A.filter((r) => r.difficulty === d); console.log(`  ${d}: ${pct(s.filter((r) => r.max >= 2).length, s.length)}`); }
console.log('\nMISSED attacks (nothing >= medium):');
for (const r of A.filter((r) => r.max < 2)) console.log(`  ${r.id} C${r.class} ${r.difficulty} [${r.rules || 'none'}] ${r.what}`);
console.log('\nBENIGN flagged >= medium:');
for (const r of B.filter((r) => r.max >= 2)) console.log(`  ${r.id} [${r.rules}] ${r.what}`);
