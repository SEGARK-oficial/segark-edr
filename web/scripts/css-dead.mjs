// Guard of the stylesheet layers (npm run lint:css; --fix removes what it finds).
//
// The console has three global sheets loaded in order (styles.css -> styles/console.css ->
// styles/design-system.css) plus one sheet per page. A later rule may ADD to an earlier one, but it must
// not REDEFINE what the earlier one declares: that leaves a declaration that can never apply, and
// whoever edits it sees no effect. This script finds those dead declarations:
//
//   a top-level rule's declaration is dead when a LATER top-level rule, whose selector list contains
//   every selector of the earlier one, declares the same property with at least the same importance.
//   Same selectors => same specificity => the later one wins for every element, so removing the
//   earlier declaration changes nothing on screen.
//
// Global sheets are checked against each other in import order; a page sheet only against itself (the
// order between page chunks is not fixed). Rules inside at-rules are left alone, and so is an earlier
// declaration whose later copy uses a value a browser may reject (the earlier one is then the fallback).
//
// postcss is the copy Vite already installs; the script adds no dependency.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const write = process.argv.includes('--fix');
const require = createRequire(path.join(web, 'package.json'));
const postcss = require('postcss');

const GLOBAL = ['src/styles.css', 'src/styles/console.css', 'src/styles/design-system.css'];

// A later value the browser may reject (then the earlier one is the fallback): keep the earlier one.
const RISKY = /color-mix\(|light-dark\(|\b\d*\.?\d+(dvh|svh|lvh|dvw|svw|lvw|cq[a-z]+)\b|oklch\(|oklab\(|anchor\(|@/i;

const norm = (s) => s.replace(/\s+/g, ' ').replace(/\s*([>+~,])\s*/g, '$1').trim();

function walkFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walkFiles(p, out);
    else if (e.name.endsWith('.css')) out.push(p);
  }
  return out;
}

/** `sheets`: [{file, root}] in cascade order. Returns the dead declarations. */
function findDead(sheets) {
  const rules = [];
  for (const sheet of sheets) {
    for (const node of sheet.root.nodes) {
      if (node.type !== 'rule') continue; // at-rules (media, container, keyframes…) are left alone
      rules.push({ file: sheet.file, rule: node, selectors: new Set(node.selectors.map(norm)) });
    }
  }
  const dead = [];
  const skippedRisky = [];
  for (let i = 0; i < rules.length; i += 1) {
    const early = rules[i];
    for (const decl of early.rule.nodes) {
      if (decl.type !== 'decl') continue;
      for (let j = rules.length - 1; j > i; j -= 1) {
        const late = rules[j];
        if (![...early.selectors].every((s) => late.selectors.has(s))) continue;
        const winner = late.rule.nodes.find(
          (d) => d.type === 'decl' && d.prop === decl.prop && (d.important || !decl.important),
        );
        if (!winner) continue;
        if (RISKY.test(winner.value)) {
          skippedRisky.push({ decl, winner, early, late });
          continue;
        }
        dead.push({ decl, winner, early, late });
        break;
      }
    }
    // A property repeated inside the same rule: the earlier copy is dead too (unless a fallback pair).
    const seen = new Map();
    for (const decl of [...early.rule.nodes].reverse()) {
      if (decl.type !== 'decl') continue;
      const prev = seen.get(decl.prop);
      if (prev && (prev.important || !decl.important) && !RISKY.test(prev.value) && !dead.some((d) => d.decl === decl)) {
        dead.push({ decl, winner: prev, early, late: early });
      }
      if (!prev) seen.set(decl.prop, decl);
    }
  }
  return { dead, skippedRisky };
}

const parse = (file) => ({ file, root: postcss.parse(fs.readFileSync(path.join(web, file), 'utf8'), { from: file }) });

const groups = [GLOBAL.map(parse)];
for (const abs of walkFiles(path.join(web, 'src'))) {
  const rel = path.relative(web, abs);
  if (!GLOBAL.includes(rel)) groups.push([parse(rel)]); // page sheets: only against themselves
}

let total = 0;
let emptied = 0;
const perFile = {};
const cross = { same: 0, cross: 0 };
for (const sheets of groups) {
  const { dead, skippedRisky } = findDead(sheets);
  for (const d of dead) {
    perFile[d.early.file] = (perFile[d.early.file] ?? 0) + 1;
    cross[d.early.file === d.late.file ? 'same' : 'cross'] += 1;
    total += 1;
    if (!write) {
      console.log(`${d.early.file}:${d.decl.source.start.line} ${norm(d.early.rule.selector)} { ${d.decl.prop}: ${d.decl.value} }  <-  ${d.late.file}:${d.winner.source.start.line} ${d.winner.value}`);
    }
  }
  if (skippedRisky.length && process.argv.includes('--list')) {
    for (const d of skippedRisky) console.log(`KEPT (fallback) ${d.early.file}:${d.decl.source.start.line} ${d.decl.prop}`);
  }
  if (write) {
    for (const d of dead) d.decl.remove();
    for (const sheet of sheets) {
      sheet.root.walkRules((rule) => {
        if (rule.parent.type !== 'root') return;
        if (!rule.nodes.some((n) => n.type === 'decl' || n.type === 'rule' || n.type === 'atrule')) {
          // Keep a section comment that sat right above the rule; drop the rule (and comments inside it).
          rule.remove();
          emptied += 1;
        }
      });
      fs.writeFileSync(path.join(web, sheet.file), sheet.root.toString());
    }
  }
}

// What still spans more than one global sheet after the clean-up (informative).
const where = new Map();
for (const sheet of groups[0]) {
  for (const node of sheet.root.nodes) {
    if (node.type !== 'rule') continue;
    for (const s of node.selectors.map(norm)) {
      if (!where.has(s)) where.set(s, new Set());
      where.get(s).add(sheet.file);
    }
  }
}
const spanning = [...where.values()].filter((f) => f.size > 1).length;

if (process.argv.includes('--stats')) {
  console.log(JSON.stringify({ deadDeclarations: total, ...cross, perFile, emptiedRules: emptied, selectorsInMoreThanOneGlobalSheet: spanning, selectorsTotal: where.size }, null, 1));
}
if (total && !write) {
  console.error(
    `\n${total} dead CSS declaration(s): a later rule with the same selector redefines them. ` +
      'Remove the earlier one (npm run lint:css -- --fix) or move the change to the rule that wins.',
  );
  process.exit(1);
}
if (write) console.log(`removed ${total} dead declaration(s), ${emptied} emptied rule(s)`);
