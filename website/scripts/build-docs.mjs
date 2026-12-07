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

const THEME = `<script>try{const t=localStorage.getItem('roundtable-theme');if(t==='dark'||t==='light')document.documentElement.style.colorScheme=t;}catch{}</script>`;

export const escapeHtml = (text) =>
  String(text ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/** A link from one document to another becomes a link between their pages. Anything else must be https. */
function href(target, from) {
  const local = target.match(/^([a-z-]+)\.md(#[\w-]+)?$/);
  if (local && DOCS.some((d) => d.slug === local[1])) return `./${local[1]}.html${local[2] ?? ''}`;
  if (/^https:\/\//.test(target)) return target;
  throw new Error(`docs/${from}.md links to "${target}", which the website cannot resolve`);
}

function inline(text, from) {
  // Code spans first: nothing inside one is Markdown.
  return text
    .split('`')
    .map((part, i) => {
      if (i % 2) return `<code>${escapeHtml(part)}</code>`;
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
  let code = false;
  for (const c of row.trim().replace(/^\|/, '').replace(/\|$/, '')) {
    if (c === '`') code = !code;
    if (c === '|' && !code) {
      out.push(cell.trim());
      cell = '';
    } else cell += c;
  }
  out.push(cell.trim());
  return out;
}

function table(head, rows, from, extra = '') {
  const wide = head.length >= 4 ? ' doc-wide' : '';
  return (
    `<div class="doc-table${wide}${extra}"><table><thead><tr>` +
    head.map((h) => `<th scope="col">${inline(h, from)}</th>`).join('') +
    '</tr></thead><tbody>' +
    rows.map((r) => (typeof r === 'string' ? r : '<tr>' + r.map((c) => `<td>${inline(c, from)}</td>`).join('') + '</tr>')).join('') +
    '</tbody></table></div>'
  );
}

/** A Mermaid sequence diagram, as the ordered list of messages it draws. */
function sequence(lines, from) {
  const names = new Map();
  const name = (id) => names.get(id) ?? id;
  const rows = [];
  let step = 0;
  for (const raw of lines) {
    const line = raw.trim();
    let m;
    if (!line || line === 'sequenceDiagram') continue;
    if ((m = line.match(/^participant (\w+) as (.+)$/))) names.set(m[1], m[2]);
    else if ((m = line.match(/^(\w+)--?>>(\w+): (.+)$/))) rows.push([String(++step), name(m[1]), name(m[2]), m[3]]);
    else if ((m = line.match(/^Note over ([\w,]+): (.+)$/)))
      rows.push(`<tr class="doc-aside"><td></td><td colspan="3">${escapeHtml(m[1].split(',').map(name).join(' and '))}: ${inline(m[2], from)}</td></tr>`);
    else if ((m = line.match(/^loop (.+)$/))) rows.push(`<tr class="doc-aside"><td></td><td colspan="3">Repeated for: ${inline(m[1], from)}</td></tr>`);
    else if (line === 'end') rows.push('<tr class="doc-aside"><td></td><td colspan="3">End of the repeated steps</td></tr>');
    else throw new Error(`docs/${from}.md: unsupported sequence diagram line "${line}"`);
  }
  return table(['Step', 'From', 'To', 'Message'], rows, from, ' doc-diagram');
}

/** A Mermaid flowchart, as the list of connections it draws. */
function flowchart(lines, from) {
  const nodes = new Map();
  const edges = [];
  let group = '';
  for (const raw of lines) {
    const line = raw.trim();
    let m;
    if (!line || /^flowchart /.test(line)) continue;
    if ((m = line.match(/^subgraph \w+\["(.+)"\]$/))) group = m[1];
    else if (line === 'end') group = '';
    else if ((m = line.match(/^(\w+)\["(.+)"\]$/))) nodes.set(m[1], group ? `${m[2]} (${group})` : m[2]);
    else if ((m = line.match(/^(\w+) (<-->|-->)(?:\|"(.+)"\|)? ?(\w+)$/))) edges.push(m.slice(1));
    else throw new Error(`docs/${from}.md: unsupported flowchart line "${line}"`);
  }
  const label = (id) => nodes.get(id) ?? id;
  const rows = edges.map(([a, arrow, carries, b]) => [label(a), arrow === '<-->' ? 'both ways' : 'one way', label(b), carries ?? '']);
  return table(['From', 'Direction', 'To', 'Carries'], rows, from, ' doc-diagram');
}

/** Renders the subset of Markdown the documents use. Returns the body and its second-level headings. */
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
        if (level === 2) sections.push({ id, text: heading[2] });
        html += `<h${level} id="${id}">${inline(heading[2], from)}</h${level}>`;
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

/** The page frame shared by the documentation pages and the technical profile. */
export function page({ title, eyebrow, current, body, note, stylesheets = [], mainClass = 'doc-reading' }) {
  const nav = [{ slug: 'technical', label: 'Technical profile' }, ...DOCS]
    .map((d) => `<a href="./${d.slug}.html"${d.slug === current ? ' aria-current="page"' : ''}>${d.label}</a>`)
    .join('');
  const css = ['./book.css', './docs.css', ...stylesheets].map((s) => `<link rel="stylesheet" href="${s}">`).join('');
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="robots" content="noindex,nofollow"><meta name="color-scheme" content="light dark"><title>${escapeHtml(title)} — RoundTable</title>` +
    `<link rel="icon" href="../mark-fallback.svg" type="image/svg+xml">${css}${THEME}</head><body class="pb-document">` +
    `<header class="pb-site-header"><a class="pb-brand" href="../#rt-protocol">RoundTable<span>${escapeHtml(eyebrow)}</span></a>` +
    `<nav aria-label="Site"><a href="../#rt-protocol">Back to the protocol</a></nav></header>` +
    `<main class="pb-reading ${mainClass}"><nav class="doc-nav" aria-label="Developer documentation">${nav}</nav>${body}</main>` +
    `<footer class="pb-site-footer"><a href="../#rt-protocol">← Back to RoundTable</a><span>${escapeHtml(note)}</span></footer></body></html>\n`
  );
}

/** Every documentation page, as a map from file name to HTML. */
export function renderDocs() {
  const pages = new Map();
  for (const { slug } of DOCS) {
    const { html, title, sections } = renderMarkdown(readFileSync(new URL(`docs/${slug}.md`, repository), 'utf8'), slug);
    const contents = sections.length
      ? `<nav class="doc-contents" aria-label="On this page"><ol>${sections.map((s) => `<li><a href="#${s.id}">${inline(s.text.replace(/^\d+\. /, ''), slug)}</a></li>`).join('')}</ol></nav>`
      : '';
    const body = '<p class="pb-eyebrow">Developer documentation · Research preview</p>' + html.replace('</h1>', '</h1>' + contents);
    pages.set(`${slug}.html`, page({ title, eyebrow: 'Developer documentation', current: slug, body, note: `Built from docs/${slug}.md in the RoundTable repository` }));
  }
  return pages;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const pages = renderDocs();
  for (const [name, html] of pages) writeFileSync(new URL(name, output), html);
  console.log(`Built ${pages.size} documentation pages in ${fileURLToPath(output)}`);
}
