// Buzz's wordmark uses blur -> fractal displacement -> alpha grain -> merge.
// Scale the blur down for our fine glyphs. Cache the four-octave noise as a
// seamless image so it need not be regenerated for every animation frame.
export const MARK_TEXTURE = Object.freeze({ blur:2.4, displacement:9, grainAlpha:.66 });
export const MARK_NOISE_URL = new URL('./mark-grain.png', import.meta.url).href;
const NS = 'http://www.w3.org/2000/svg';

export function createMarkTexture(doc, id, noiseURL = MARK_NOISE_URL) {
  const node = (tag, attrs) => {
    const el = doc.createElementNS(NS, tag);
    for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, String(value));
    return el;
  };
  const filter = node('filter', {
    id, x:'-8%', y:'-8%', width:'116%', height:'116%',
    'color-interpolation-filters':'sRGB',
  });
  filter.append(
    node('feGaussianBlur', { in:'SourceGraphic', stdDeviation:MARK_TEXTURE.blur, result:'softMark' }),
    node('feImage', { href:noiseURL, x:0, y:0, width:128, height:128, preserveAspectRatio:'none', result:'noiseTile' }),
    node('feTile', { in:'noiseTile', result:'textureNoise' }),
    node('feDisplacementMap', {
      in:'softMark', in2:'textureNoise', scale:MARK_TEXTURE.displacement,
      xChannelSelector:'R', yChannelSelector:'G', result:'roughMark',
    }),
    node('feColorMatrix', {
      in:'textureNoise', type:'matrix',
      values:`0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  ${MARK_TEXTURE.grainAlpha} ${MARK_TEXTURE.grainAlpha} ${MARK_TEXTURE.grainAlpha} 0 0`,
      result:'grainMask',
    }),
    node('feComposite', { in:'roughMark', in2:'grainMask', operator:'in', result:'grainMark' }),
  );
  const merge = node('feMerge', {});
  merge.append(node('feMergeNode', { in:'roughMark' }), node('feMergeNode', { in:'grainMark' }));
  filter.append(merge);
  return filter;
}
