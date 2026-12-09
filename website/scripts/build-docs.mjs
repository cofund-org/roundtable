// Builds the developer documentation pages from the repository's own docs/*.md, so the
// website and the repository cannot describe two different protocols. Run it after any
// edit under docs/:
//
//   node website/scripts/build-docs.mjs
//
// tests/docs-build.test.mjs fails when the committed pages no longer match the sources.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repository = new URL('../../', import.meta.url);
const output = new URL('../dist/protocol/', import.meta.url);

/** The documents the site publishes, in reading order. `slug` names both docs/<slug>.md and the page. */
export const DOCS = [
  { slug: 'protocol', label: 'Protocol' },
  { slug: 'tally', label: 'Tally' },
  { slug: 'architecture', label: 'Architecture' },
  { slug: 'preview-limits', label: 'Preview limits' },
];

/** Every page of the documentation, in reading order. The technical profile is the introduction. */
export const PAGES = [{ slug: 'technical', label: 'Technical profile' }, ...DOCS];

const THEME = `<script>try{const t=localStorage.getItem('roundtable-theme');if(t==='dark'||t==='light')document.documentElement.style.colorScheme=t;}catch{}</script>`;

/** Plausible's privacy-friendly analytics, as on the home page. */
const ANALYTICS =
  '<script async src="https://plausible.io/js/pa-CHkEMOLEBMPszpt791f7a.js"></script>' +
  '<script>window.plausible=window.plausible||function(){(plausible.q=plausible.q||[]).push(arguments)},plausible.init=plausible.init||function(i){plausible.o=i||{}};plausible.init()</script>';

/** The link preview image the home page uses, so a shared docs link shows the same card. */
const SHARE_IMAGE =
  '<meta property="og:image" content="https://roundtable.getcofund.com/og.png"><meta property="og:image:type" content="image/png">' +
  '<meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">' +
  '<meta property="og:image:alt" content="RoundTable, research preview: An open protocol for Bitcoin multisig wallets. By Cofund Research.">' +
  '<meta name="twitter:card" content="summary_large_image">';

/** The site's favicon: the logo's solid circle, ink on light tab bars and off-white on dark ones.
 * Safari doesn't show SVG favicons, so pages also link /favicon.ico and /apple-touch-icon.png. */
const FAVICON =
  'data:image/svg+xml,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><style>circle{fill:#171717}@media (prefers-color-scheme:dark){circle{fill:#f4f3ef}}</style>' +
      '<circle cx="16" cy="16" r="14"/></svg>',
  );

export const escapeHtml = (text) =>
  String(text ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/** A link from one document to another becomes a link between their pages. Anything else must be https. */
function href(target, from) {
  const local = target.match(/^([a-z-]+)\.md(#[\w-]+)?$/);
  if (local && DOCS.some((d) => d.slug === local[1])) return `./${local[1]}.html${local[2] ?? ''}`;
  if (/^https:\/\//.test(target)) return target;
  throw new Error(`docs/${from}.md links to "${target}", which the website cannot resolve`);
}

/** Code may wrap after a path separator, so a long path breaks between its parts and not inside one. */
const code = (text) => `<code>${escapeHtml(text).replace(/(\/|::)(?=[\w<*.])/g, '$1<wbr>')}</code>`;

function inline(text, from) {
  // Code spans first: nothing inside one is Markdown.
  return text
    .split('`')
    .map((part, i) => {
      if (i % 2) return code(part);
      return escapeHtml(part)
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
        .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, target) => `<a href="${escapeHtml(href(target, from))}">${label}</a>`);
    })
    .join('');
}

/** Splits a table row on the pipes that are not inside a code span. */
function cells(row) {
  const out = [];
  let cell = '';
  let inCode = false;
  for (const c of row.trim().replace(/^\|/, '').replace(/\|$/, '')) {
    if (c === '`') inCode = !inCode;
    if (c === '|' && !inCode) {
      out.push(cell.trim());
      cell = '';
    } else cell += c;
  }
  out.push(cell.trim());
  return out;
}

/** A table. A row given as a string is used as it is; a row given as cells is rendered. */
function table(head, rows, from, extra = '') {
  const size = head.length >= 4 ? ' doc-wide' : head.length === 3 ? ' doc-mid' : '';
  return (
    `<div class="doc-table${size}${extra}"><table><thead><tr>` +
    head.map((h) => `<th scope="col">${inline(h, from)}</th>`).join('') +
    '</tr></thead><tbody>' +
    rows.map((r) => (typeof r === 'string' ? r : '<tr>' + r.map((c) => `<td>${inline(c, from)}</td>`).join('') + '</tr>')).join('') +
    '</tbody></table></div>'
  );
}

/**
 * A Mermaid sequence diagram. Wide screens get a drawn diagram: one column per participant
 * and one arrow per message. Narrow screens and screen readers get the same steps as a table.
 */
function sequence(lines, from) {
  const ids = [];
  const names = new Map();
  const name = (id) => names.get(id) ?? id;
  const column = (id) => {
    if (!ids.includes(id)) ids.push(id);
    return ids.indexOf(id);
  };
  const steps = [];
  for (const raw of lines) {
    const line = raw.trim();
    let m;
    if (!line || line === 'sequenceDiagram') continue;
    if ((m = line.match(/^participant (\w+) as (.+)$/))) {
      names.set(m[1], m[2]);
      column(m[1]);
    } else if ((m = line.match(/^(\w+)(--?)>>(\w+): (.+)$/))) steps.push({ kind: 'message', a: m[1], b: m[3], dashed: m[2] === '--', text: m[4] });
    else if ((m = line.match(/^Note over ([\w,]+): (.+)$/))) steps.push({ kind: 'note', over: m[1].split(','), text: m[2] });
    else if ((m = line.match(/^loop (.+)$/))) steps.push({ kind: 'loop', text: m[1] });
    else if (line === 'end') steps.push({ kind: 'end' });
    else throw new Error(`docs/${from}.md: unsupported sequence diagram line "${line}"`);
  }
  for (const s of steps) [s.a, s.b, ...(s.over ?? [])].filter(Boolean).forEach(column);

  const n = ids.length;
  // Each participant owns two grid tracks, so its lifeline is the grid line between them.
  const lifeline = (id) => 2 * column(id) + 2;
  let number = 0;
  const drawn = [];
  const rows = [];
  for (const s of steps) {
    if (s.kind === 'message') {
      number++;
      const [lo, hi] = [lifeline(s.a), lifeline(s.b)].sort((x, y) => x - y);
      const direction = column(s.a) < column(s.b) ? 'right' : 'left';
      drawn.push(`<div class="doc-seq-msg" data-dir="${direction}"${s.dashed ? ' data-dashed' : ''} style="grid-row:${drawn.length + 1};grid-column:${lo}/${hi}"><span><b>${number}</b> ${inline(s.text, from)}</span></div>`);
      rows.push([String(number), name(s.a), name(s.b), s.text]);
    } else if (s.kind === 'note') {
      const columns = s.over.map(column).sort((x, y) => x - y);
      drawn.push(`<div class="doc-seq-note" style="grid-row:${drawn.length + 1};grid-column:${2 * columns[0] + 1}/${2 * columns.at(-1) + 3}">${inline(s.text, from)}</div>`);
      rows.push(`<tr class="doc-aside"><td></td><td colspan="3">${escapeHtml(s.over.map(name).join(' and '))}: ${inline(s.text, from)}</td></tr>`);
    } else if (s.kind === 'loop') {
      drawn.push(`<div class="doc-seq-loop" style="grid-row:${drawn.length + 1}">Repeated for: ${inline(s.text, from)}</div>`);
      rows.push(`<tr class="doc-aside"><td></td><td colspan="3">Repeated for: ${inline(s.text, from)}</td></tr>`);
    } else {
      drawn.push(`<div class="doc-seq-loop doc-seq-end" style="grid-row:${drawn.length + 1}">End of the repeated steps</div>`);
      rows.push('<tr class="doc-aside"><td></td><td colspan="3">End of the repeated steps</td></tr>');
    }
  }
  const lifelines = ids.map((_, i) => `<i style="left:${(((2 * i + 1) / (2 * n)) * 100).toFixed(3)}%"></i>`).join('');
  return (
    '<figure class="doc-figure">' +
    `<div class="doc-seq" aria-hidden="true"><div class="doc-seq-head" style="grid-template-columns:repeat(${n},1fr)">${ids.map((id) => `<span>${escapeHtml(name(id))}</span>`).join('')}</div>` +
    `<div class="doc-seq-body" style="grid-template-columns:repeat(${2 * n},1fr)">${lifelines}${drawn.join('')}</div></div>` +
    table(['Step', 'From', 'To', 'Message'], rows, from, ' doc-seq-table') +
    '</figure>'
  );
}

/** A Mermaid flowchart: its groups drawn as boxes of components, then every connection listed. */
function flowchart(lines, from) {
  const nodes = new Map();
  const groups = [];
  const edges = [];
  let group = null;
  for (const raw of lines) {
    const line = raw.trim();
    let m;
    if (!line || /^flowchart /.test(line)) continue;
    if ((m = line.match(/^subgraph \w+\["(.+)"\]$/))) groups.push((group = { label: m[1], nodes: [] }));
    else if (line === 'end') group = null;
    else if ((m = line.match(/^(\w+)\["(.+)"\]$/))) {
      if (!group) throw new Error(`docs/${from}.md: flowchart node "${m[2]}" is outside every subgraph`);
      nodes.set(m[1], m[2]);
      group.nodes.push(m[2]);
    } else if ((m = line.match(/^(\w+) (<-->|-->)(?:\|"(.+)"\|)? ?(\w+)$/))) edges.push(m.slice(1));
    else throw new Error(`docs/${from}.md: unsupported flowchart line "${line}"`);
  }
  const label = (id) => {
    if (!nodes.has(id)) throw new Error(`docs/${from}.md: flowchart connects "${id}", which is not a node`);
    return nodes.get(id);
  };
  const boxes = groups
    .map((g) => `<section><h4>${escapeHtml(g.label)}</h4><ul>${g.nodes.map((node) => `<li>${escapeHtml(node)}</li>`).join('')}</ul></section>`)
    .join('');
  const rows = edges.map(([a, arrow, carries, b]) => [`${label(a)} ${arrow === '<-->' ? '↔' : '→'} ${label(b)}`, carries ?? '']);
  return `<figure class="doc-figure"><div class="doc-flow">${boxes}</div>${table(['Connection', 'Carries'], rows, from)}</figure>`;
}

/** Renders the subset of Markdown the documents use. Returns the body, its title and its headings. */
export function renderMarkdown(source, from) {
  const lines = source.split('\n');
  const sections = [];
  const ids = new Set();
  let html = '';
  let title = '';

  const anchor = (text) => {
    const numbered = text.match(/^(\d+(?:\.\d+)*)\.? /);
    let id = numbered
      ? 'section-' + numbered[1].replace(/\./g, '-')
      : text.toLowerCase().replace(/`/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    for (let n = 2, base = id; ids.has(id); n++) id = `${base}-${n}`;
    ids.add(id);
    return id;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;

    const fence = line.match(/^```(\w*)$/);
    if (fence) {
      const block = [];
      while (++i < lines.length && lines[i] !== '```') block.push(lines[i]);
      if (fence[1] === 'mermaid') html += /^\s*sequenceDiagram/.test(block[0]) ? sequence(block, from) : flowchart(block, from);
      else html += `<pre><code>${escapeHtml(block.join('\n'))}</code></pre>`;
      continue;
    }

    const heading = line.match(/^(#{1,3}) (.+)$/);
    if (heading) {
      const level = heading[1].length;
      if (level === 1) {
        title = heading[2];
        html += `<h1>${inline(heading[2], from)}</h1>`;
      } else {
        const id = anchor(heading[2]);
        if (level === 2) sections.push({ id, text: heading[2], children: [] });
        else sections.at(-1)?.children.push({ id, text: heading[2] });
        html += `<h${level} id="${id}">${inline(heading[2], from)}<a class="doc-anchor" href="#${id}" data-cursor="fill" aria-label="Link to this section">#</a></h${level}>`;
      }
      continue;
    }

    if (line.startsWith('|')) {
      const rows = [];
      for (; i < lines.length && lines[i].startsWith('|'); i++) rows.push(cells(lines[i]));
      i--;
      html += table(rows[0], rows.slice(2), from);
      continue;
    }

    const bullet = /^- /.test(line);
    const ordered = line.match(/^(\d+)\. /);
    if (bullet || ordered) {
      const item = bullet ? /^- (.*)$/ : /^\d+\. (.*)$/;
      const items = [];
      for (; i < lines.length && item.test(lines[i]); i++) items.push(lines[i].match(item)[1]);
      i--;
      const open = bullet ? '<ul>' : ordered[1] === '1' ? '<ol>' : `<ol start="${ordered[1]}">`;
      html += open + items.map((t) => `<li>${inline(t, from)}</li>`).join('') + (bullet ? '</ul>' : '</ol>');
      continue;
    }

    html += `<p>${inline(line, from)}</p>`;
  }
  if (!title) throw new Error(`docs/${from}.md has no title`);
  return { html, title, sections };
}

/** Links to the pages before and after this one in reading order. */
function pager(current) {
  const at = PAGES.findIndex((p) => p.slug === current);
  const link = (p, rel, lead) => (p ? `<a rel="${rel}" href="./${p.slug}.html"><small>${lead}</small>${p.label}</a>` : '<span></span>');
  return `<nav class="doc-pager" aria-label="Previous and next page">${link(PAGES[at - 1], 'prev', 'Previous')}${link(PAGES[at + 1], 'next', 'Next')}</nav>`;
}

/** The site's header, as on the home page, with Docs as the current section. */
const SITE_HEADER =
  '<header class="rt-header"><div class="rt-nav"><div class="rt-brand">' +
  '<a class="rt-logo" href="../" data-cursor="outline">RoundTable</a>' +
  '<a class="rt-status-chip" href="./preview-limits.html" data-cursor="outline" title="The research preview limits"><span class="rt-status-long">Research&nbsp;</span>preview</a>' +
  '</div><nav class="rt-links" aria-label="Website navigation">' +
  '<a href="../#how-it-works" data-cursor="outline">How it works</a>' +
  '<a href="../#use-cases" data-cursor="outline">Use cases</a>' +
  '<a href="../#implementation" data-cursor="outline">Implementation</a>' +
  '<a href="./technical.html" data-cursor="outline" aria-current="page">Docs</a>' +
  '<button class="rt-theme" type="button" data-cursor="outline" data-appearance="light" aria-label="Light mode. Switch to dark mode" title="Light mode. Switch to dark mode">' +
  '<span class="rt-theme-icon rt-theme-moon" aria-hidden="true"></span><span class="rt-theme-icon rt-theme-sun" aria-hidden="true"></span></button>' +
  '</nav></div></header>';

/** The site's footer, as on the home page. */
const SITE_FOOTER =
  '<footer class="rt-site-footer rt-shell"><a class="rt-maker-credit" href="https://getcofund.com/" data-cursor="outline">Cofund Research</a>' +
  '<nav aria-label="Footer"><a href="https://github.com/cofund-org/roundtable" data-cursor="outline">GitHub</a>' +
  '<a href="./technical.html" data-cursor="outline">Docs</a>' +
  '<a href="https://github.com/cofund-org/roundtable/blob/main/SECURITY.md" data-cursor="outline">Security policy</a></nav></footer>';

/** The site's scripts for the header, its theme button and the cursor. */
const SITE_SCRIPTS =
  '<script src="../theme.js"></script><script type="module" src="../chrome.js"></script><script type="module" src="../cursor.js"></script>';

/**
 * The page frame shared by the documentation pages and the technical profile: the site's own
 * header and footer around the reading, which ends with where the page comes from.
 */
export function page({ title, current, body, note, stylesheets = [], mainClass = 'doc-reading' }) {
  const nav = PAGES.map((d) => `<a href="./${d.slug}.html"${d.slug === current ? ' aria-current="page"' : ''}>${d.label}</a>`).join('');
  const css = ['./docs.css', ...stylesheets].map((s) => `<link rel="stylesheet" href="${s}">`).join('');
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="robots" content="noindex,nofollow"><meta name="color-scheme" content="light dark"><title>${escapeHtml(title)} — RoundTable</title>` +
    `<meta property="og:type" content="article"><meta property="og:site_name" content="RoundTable"><meta property="og:title" content="${escapeHtml(title)} — RoundTable">${SHARE_IMAGE}` +
    `<link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" type="image/svg+xml" href="${FAVICON}"><link rel="apple-touch-icon" href="/apple-touch-icon.png">${css}${THEME}${ANALYTICS}</head><body class="pb-document">` +
    `<div id="rt-website-concept" class="rt-docs">${SITE_HEADER}` +
    `<main class="pb-reading ${mainClass}"><nav class="doc-nav" aria-label="Technical documentation">${nav}</nav>${body}${pager(current)}` +
    `<p class="doc-source">${escapeHtml(note)}</p></main>` +
    `${SITE_FOOTER}</div>${SITE_SCRIPTS}</body></html>\n`
  );
}

/** The "on this page" list: every second-level heading, with its subsections beneath it. */
function contents(sections, from) {
  const label = (text) => inline(text.replace(/^\d+\. /, ''), from);
  const item = (s) => {
    const children = s.children?.length ? `<ol>${s.children.map((c) => `<li><a href="#${c.id}">${label(c.text)}</a></li>`).join('')}</ol>` : '';
    return `<li><a href="#${s.id}">${label(s.text)}</a>${children}</li>`;
  };
  return `<nav class="doc-contents" aria-label="On this page"><ol>${sections.map(item).join('')}</ol></nav>`;
}

/** Every documentation page, as a map from file name to HTML. */
export function renderDocs() {
  const pages = new Map();
  for (const { slug } of DOCS) {
    const { html, title, sections } = renderMarkdown(readFileSync(new URL(`docs/${slug}.md`, repository), 'utf8'), slug);
    const body = html.replace('</h1>', '</h1>' + (sections.length ? contents(sections, slug) : ''));
    pages.set(`${slug}.html`, page({ title, current: slug, body, note: `Built from docs/${slug}.md in the RoundTable repository` }));
  }
  return pages;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const pages = renderDocs();
  for (const [name, html] of pages) writeFileSync(new URL(name, output), html);
  console.log(`Built ${pages.size} documentation pages in ${fileURLToPath(output)}`);
}
