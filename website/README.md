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

From a fresh checkout the packager downloads the public wallet files and checks each one against [wallet-release.json](wallet-release.json). For an offline build or an older pin, pass the matching wallet release directory to the script, or place its files in `website/.wallet-release/`. To serve a newer wallet, see [Upgrade the wallet](#upgrade-the-wallet).

The output is `website/release/public/`. The manifest’s `publicBaseUrl` is the download source for wallet assets. The Wallet links use the current site’s `/wallet/` path. Add new docs assets to Git before packaging. The packager copies tracked files from `website/dist/` and only the wallet files listed in the pin.

## Upgrade the wallet

The site serves the wallet build pinned in [wallet-release.json](wallet-release.json), so a change to the wallet reaches the site only when the pin changes. CI changes it after a merge.

**What CI does.** The [Browser preview](../.github/workflows/browser.yml) workflow builds the wallet for every push and pull request and keeps the build for fourteen days as an artifact named `roundtable-wallet-<build>`. On `main`, its `publish` job then:

1. Does nothing if the wallet's sources are as they were at the commit the pin names ([`scripts/wallet-changed-since`](../scripts/wallet-changed-since)), or if `main` already pins a wallet built from a later commit.
2. Publishes the build, unchanged, as a Vercel project of its own named `roundtable-wallet-<build>`. Its address, `https://roundtable-wallet-<build>.vercel.app/`, is public and never changes.
3. Writes the pin with [`scripts/pin-wallet.mjs`](scripts/pin-wallet.mjs): the build, the commit it was built from, the two addresses and the hash of every file.
4. Runs the packager, which downloads every pinned file from the public address and checks its hash.
5. Commits the pin to `main` as "Serve wallet build `<build>`". Vercel deploys that commit like any other.

A pull request that changes the wallet does not carry a pin. Its Vercel preview serves the wallet `main` pins, not the pull request's. To try a pull request's wallet, download the artifact from its run and serve it with `./scripts/serve-web <folder>`.

**What CI needs.** Two settings on the GitHub repository, under Settings, Secrets and variables, Actions:

| Kind | Name | Value |
| --- | --- | --- |
| Secret | `VERCEL_TOKEN` | A Vercel access token for the team below, not for a whole account, that can create projects and deploy there. |
| Variable | `VERCEL_SCOPE` | The slug of the Vercel team that holds the wallet builds: `setteam`, the team the site is in. Earlier builds were published by hand from a personal team. |

Without them the `publish` job fails after a wallet change and says that the site still serves the old build. After adding them, start the workflow on `main` by hand (Actions, Browser preview, Run workflow) to publish and pin the wallet `main` has now. Tick "Publish and pin this build" there to publish even though the wallet's sources have not changed.

**If `main` is protected.** The job pushes the pin straight to `main`, which works because `main` has no branch protection. If a rule is added that requires pull requests or status checks, give GitHub Actions a bypass in that rule. Without one the build is published and the last step, the push, fails, so the site keeps the old wallet.

**By hand.** With a build from `./scripts/build-web` published at an address of its own:

```sh
node website/scripts/pin-wallet.mjs dist <deployment URL> [public base URL]
node website/scripts/package-site.mjs
```

The first command rewrites the pin. The second downloads the published files and checks them against it. Commit the pin once it passes. A pin made this way names no source commit, so the next wallet build on `main` is published whatever changed.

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

The Vercel project `roundtable` (team `setteam`, root directory `website`) builds from Git: `main` deploys to https://roundtable.getcofund.com and every other branch gets a preview. [vercel.json](vercel.json) runs the packager and serves `release/public/` with the headers above.
