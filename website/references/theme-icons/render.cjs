// Build small UI masks from the original generated monochrome artwork.
// The source pixels remain unchanged. Render the SVG mask once at build time
// so the website needs no runtime filter or image processing.
const fs = require('node:fs');
const path = require('node:path');
const sharp = require(path.join(process.env.CODEX_PRIMARY_RUNTIME_NODE_MODULES, 'sharp'));
const frames = {
  sun: [34, 13, 1188, 1188],
  moon: [120, 108, 1040, 1040],
};
(async () => {
  for (const [name, frame] of Object.entries(frames)) {
    const source = fs.readFileSync(path.join(__dirname, `tarot-${name}-original.png`)).toString('base64');
    // Alpha = clamp((64 - luminance) / 32). This excludes the generated
    // checkerboard and preserves only the black linework as a themeable mask.
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1254" height="1254" viewBox="${frame.join(' ')}"><defs><filter id="ink" x="0" y="0" width="100%" height="100%" color-interpolation-filters="sRGB"><feColorMatrix type="matrix" values="0 0 0 0 1 0 0 0 0 1 0 0 0 0 1 -1.69415625 -5.69925 -0.57534375 0 2"/></filter></defs><image width="1254" height="1254" href="data:image/png;base64,${source}" filter="url(#ink)"/></svg>`;
    const rendered = await sharp(Buffer.from(svg)).png().toBuffer();
    await sharp(rendered).resize(136,136).png().toFile(path.join(__dirname, '../../dist/assets', `theme-${name}.png`));
  }
})();
