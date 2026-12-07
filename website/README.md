# RoundTable website

Edit the landing page in [dist/index.html](dist/index.html) and the protocol pages in [dist/protocol/](dist/protocol/). This directory owns the docs and their Vercel deployment. The [wallet source](../web/) builds separately and the website serves a pinned release at `/wallet/`.

The Formation and Spending sequences are authored in [build-protocol-diagrams.mjs](scripts/build-protocol-diagrams.mjs). After editing the steps, run `node website/scripts/build-protocol-diagrams.mjs` from the repository root to update the home page.

## Test and package

From the repository root, using Node.js and curl:

```sh
cd website
node --test tests/*.test.mjs
node scripts/package-site.mjs
```

From a fresh checkout the packager downloads the public wallet files and checks each one against [wallet-release.json](wallet-release.json). For an offline build or an older pin, pass the matching wallet release directory to the script, or place its files in `website/.wallet-release/`. When upgrading the wallet, use the new reviewed release directory and update the build ID, deployment URL and file hashes together.

The output is `website/release/public/`. Add new docs assets to Git before packaging. The packager copies tracked files from `website/dist/` and only the wallet files listed in the pin.

## Deploy

From `website/release/`, link the directory to the existing project once and deploy the assembled files:

```sh
vercel link --project roundtable-cofund --scope jarol-tests
vercel deploy --prod --scope jarol-tests
```

The [Vercel configuration](vercel.json) sets the output directory, wallet isolation headers, and WebAssembly response headers. After deployment, open the home page and follow **Try the reference wallet** to check the app on the same origin.
