const fs = require('node:fs/promises');
const path = require('node:path');
const sharp = require(process.env.CODEX_PRIMARY_RUNTIME_NODE_MODULES ? path.join(process.env.CODEX_PRIMARY_RUNTIME_NODE_MODULES, 'sharp') : 'sharp');

const sourcePath = path.join(__dirname, 'mark-glyphs-source.svg');
const outputDir = path.join(__dirname, '..', 'dist');
const palettes = {
  purple: [140, 116, 238],
  light: [20, 20, 20],
  dark: [245, 244, 242],
};

async function main() {
  const source = await fs.readFile(sourcePath, 'utf8');
  const finalImage = [...source.matchAll(/<image\b[^>]*\/>/g)].at(-1)[0];
  const soft = '<svg xmlns="http://www.w3.org/2000/svg" width="448" height="1296" viewBox="0 0 224 648">'
    + '<defs><filter id="grain" x="-8%" y="-8%" width="116%" height="116%" color-interpolation-filters="sRGB">'
    + '<feGaussianBlur in="SourceGraphic" stdDeviation="2.4"/>'
    + '</filter></defs>' + finalImage + '</svg>';
  const mild = source
    .replace('stdDeviation="2.4"', 'stdDeviation="1.5"')
    .replace('scale="9"', 'scale="5.5"')
    .replace('0.66 0.66 0.66 0 0', '0.42 0.42 0.42 0 0');

  for (const [variant, svg] of Object.entries({ soft, mild })) {
    const { data: alpha, info } = await sharp(Buffer.from(svg))
      .ensureAlpha().extractChannel('alpha').raw().toBuffer({ resolveWithObject: true });
    if (info.width !== 448 || info.height !== 1296 || info.channels !== 1) {
      throw new Error('Unexpected alpha geometry: ' + JSON.stringify(info));
    }
    for (const [palette, color] of Object.entries(palettes)) {
      const rgba = Buffer.alloc(alpha.length * 4);
      for (let i = 0; i < alpha.length; i++) {
        rgba[i * 4] = color[0];
        rgba[i * 4 + 1] = color[1];
        rgba[i * 4 + 2] = color[2];
        rgba[i * 4 + 3] = alpha[i];
      }
      const filename = 'mark-glyphs-' + variant + '-' + palette + '.png';
      await sharp(rgba, { raw: { width: 448, height: 1296, channels: 4 } })
        .png({ compressionLevel: 9 }).toFile(path.join(outputDir, filename));
      console.log(filename, (await fs.stat(path.join(outputDir, filename))).size);
    }
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
