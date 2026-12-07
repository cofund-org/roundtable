import assert from 'node:assert/strict';
import test from 'node:test';
import { existsSync, readFileSync } from 'node:fs';
import { DOCS, renderDocs, renderMarkdown } from '../scripts/build-docs.mjs';
import { renderTechnicalProfile } from '../scripts/build-technical-profile.mjs';

const dist = new URL('../dist/protocol/', import.meta.url);
const committed = (name) => readFileSync(new URL(name, dist), 'utf8');
const built = new Map([...renderDocs(), ['technical.html', renderTechnicalProfile()]]);

test('the committed documentation pages match docs/ and the build scripts', () => {
  for (const [name, html] of built) {
    assert.equal(committed(name), html, `${name} is stale: run node website/scripts/build-docs.mjs and build-technical-profile.mjs`);
  }
});

test('every documentation link leads to a page and an anchor that exist', () => {
  const anchors = new Map();
  const idsOf = (name) => {
    if (!anchors.has(name)) anchors.set(name, new Set([...committed(name).matchAll(/ id="([^"]+)"/g)].map((m) => m[1])));
    return anchors.get(name);
  };
  for (const [name, html] of built) {
    for (const [, href] of html.matchAll(/<a [^>]*href="([^"]+)"/g)) {
      if (/^https:\/\//.test(href) || href.startsWith('../')) continue;
      const [path, fragment] = href.split('#');
      const target = path === '' ? name : path === './' ? 'index.html' : path.replace(/^\.\//, '');
      assert.ok(existsSync(new URL(target, dist)), `${name} links to ${href}, but ${target} does not exist`);
      if (fragment && target !== 'index.html') assert.ok(idsOf(target).has(fragment), `${name} links to ${href}, but ${target} has no such anchor`);
    }
  }
});

test('each document is published and reachable from the others', () => {
  assert.deepEqual([...renderDocs().keys()], DOCS.map((d) => `${d.slug}.html`));
  for (const [name, html] of built) {
    for (const { slug } of DOCS) assert.ok(html.includes(`href="./${slug}.html"`), `${name} does not link to ${slug}.html`);
    assert.ok(html.includes('href="./technical.html"'), `${name} does not link to the technical profile`);
  }
});

test('the Markdown subset renders as the documents rely on', () => {
  const { html, title, sections } = renderMarkdown(
    [
      '# Title',
      '## 7. Formation',
      '### 7.4 FROST',
      '## The problem',
      'See [Tally](tally.md#assumptions) and `a | b` with <angle> text.',
      '| Key | Use |',
      '| --- | --- |',
      '| `x|y` | [spec](https://example.org/) |',
      '5. fifth',
      '6. sixth',
      '```mermaid',
      'sequenceDiagram',
      '    participant A as Alice',
      '    A->>B: Hello',
      '    B-->>A: Reply',
      '    Note over A,B: Both agree',
      '```',
      'See `crates/roundtable/src/addressing.rs` and `ws://`.',
    ].join('\n'),
    'protocol',
  );
  assert.equal(title, 'Title');
  assert.deepEqual(sections.map((s) => s.id), ['section-7', 'the-problem']);
  assert.ok(html.includes('<h3 id="section-7-4">7.4 FROST<a class="doc-anchor" href="#section-7-4"'));
  assert.deepEqual(sections[0].children.map((c) => c.id), ['section-7-4']);
  assert.ok(html.includes('<a href="./tally.html#assumptions">Tally</a>'));
  assert.ok(html.includes('<code>a | b</code> with &lt;angle&gt; text.'));
  assert.ok(html.includes('<td><code>x|y</code></td><td><a href="https://example.org/">spec</a></td>'));
  assert.ok(html.includes('<ol start="5"><li>fifth</li><li>sixth</li></ol>'));
  // A sequence diagram is drawn, one row per step, and repeated as a table for narrow screens.
  assert.ok(html.includes('<div class="doc-seq-msg" data-dir="right" style="grid-row:1;grid-column:2/4"><span><b>1</b> Hello</span></div>'));
  assert.ok(html.includes('<div class="doc-seq-msg" data-dir="left" data-dashed style="grid-row:2;grid-column:2/4"><span><b>2</b> Reply</span></div>'));
  assert.ok(html.includes('<div class="doc-seq-note" style="grid-row:3;grid-column:1/5">Both agree</div>'));
  assert.ok(html.includes('<td>1</td><td>Alice</td><td>B</td><td>Hello</td>'));
  // A path may wrap after a separator, and a URL scheme is left whole.
  assert.ok(html.includes('<code>crates/<wbr>roundtable/<wbr>src/<wbr>addressing.rs</code>'));
  assert.ok(html.includes('<code>ws://</code>'));
  assert.throws(() => renderMarkdown('# T\n[gone](missing.md)', 'protocol'), /cannot resolve/);
  const flow = renderMarkdown('# T\n```mermaid\nflowchart LR\n  subgraph g["Group"]\n    a["First"]\n    b["Second"]\n  end\n  a <-->|"data"| b\n```', 'architecture').html;
  assert.ok(flow.includes('<section><h4>Group</h4><ul><li>First</li><li>Second</li></ul></section>'));
  assert.ok(flow.includes('<td>First ↔ Second</td><td>data</td>'));
  assert.throws(() => renderMarkdown('# T\n```mermaid\nflowchart LR\n  a["Loose"]\n```', 'architecture'), /outside every subgraph/);
});
