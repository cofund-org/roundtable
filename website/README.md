# RoundTable website

Edit the landing page in [dist/index.html](dist/index.html). The pages in [dist/protocol/](dist/protocol/) are built from sources, as described under Developer documentation. The packager builds one static site for the docs and wallet. The [wallet source](../web/) builds separately and the website serves a pinned release at `/wallet/`.

The Formation and Spending sequences are authored in [build-protocol-diagrams.mjs](scripts/build-protocol-diagrams.mjs). After editing the steps, run `node website/scripts/build-protocol-diagrams.mjs` from the repository root to update the home page.

## Developer documentation

The developer pages under `/protocol/` are built from the repository's own documentation, so edit the source and rebuild. Run the scripts from the repository root.

| Page | Source | Rebuild with |
| --- | --- | --- |
| `protocol.html`, `tally.html`, `architecture.html`, `preview-limits.html` | [docs/](../docs/) | `node website/scripts/build-docs.mjs` |
| `technical.html` | [build-technical-profile.mjs](scripts/build-technical-profile.mjs), a summary of `docs/` | `node website/scripts/build-technical-profile.mjs` |

The tests fail when a committed page no longer matches its source, or when a documentation link has no target. The builder supports the Markdown the documents use: headings, paragraphs, lists, tables, code blocks, links between the four documents, and two kinds of Mermaid diagram. A sequence diagram is drawn with one column per participant, and repeated as a table for narrow screens. A flowchart becomes boxes of grouped components and a list of their connections, so every node must sit inside a `subgraph`.

`/protocol/` itself redirects to the technical profile. The interactive protocol book that used to live there described the September 2026 implementation and was removed; it is in the Git history.

## Test and package

From the repository root, using Node.js and curl:

```sh
cd website
node --test tests/*.test.mjs
node scripts/package-site.mjs
```

From a fresh checkout the packager downloads the public wallet files and checks each one against [wallet-release.json](wallet-release.json). For an offline build or an older pin, pass the matching wallet release directory to the script, or place its files in `website/.wallet-release/`. When upgrading the wallet, use the new reviewed release directory and update the build ID, deployment URL and file hashes together.

The output is `website/release/public/`. The manifest’s `publicBaseUrl` is the download source for wallet assets. The Wallet links use the current site’s `/wallet/` path. Add new docs assets to Git before packaging. The packager copies tracked files from `website/dist/` and only the wallet files listed in the pin.

## Host the site

Publish the contents of `website/release/public/` at the root of an HTTPS origin. Serve directory indexes so that `/` opens the docs and `/wallet/` opens the app. Redirect `/wallet` to `/wallet/`, preserving its query string, so the wallet’s relative worker URLs resolve correctly.

Configure the host to serve JavaScript modules with a JavaScript MIME type and WebAssembly with `application/wasm`. Apply these response headers for the wallet:

| Path | Header | Value |
| --- | --- | --- |
| `/wallet/*` (including `/wallet/`) | `Cross-Origin-Opener-Policy` | `same-origin` |
| `/wallet/*` (including `/wallet/`) | `Cross-Origin-Embedder-Policy` | `require-corp` |
| `/wallet/programs/*.br` | `Content-Type` | `application/wasm` |
| `/wallet/programs/*.br` | `Content-Encoding` | `br` |

The program files are already Brotli-compressed. Serve their stored bytes with the headers above. After deployment, follow **Try the reference wallet** from the home page to verify startup.

### Current Vercel deployment

After packaging, run these commands from `website/`. Copy the [Vercel configuration](vercel.json) into the deployment directory for each release. Link that directory to the project on first use.

```sh
cd release
cp ../vercel.json .
vercel link --project roundtable-cofund --scope jarol-tests  # first deployment from this checkout
vercel deploy --prod --scope jarol-tests
```
