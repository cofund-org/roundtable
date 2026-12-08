// The reference wallet's cat, from the wallet itself (web/page/src/wasmJsMain/resources/occupied-tab-cat.js),
// unchanged: on hover, or a tap, it glances over, yawns and settles. Used by the home page's Wallet section.
const cat = document.querySelector('.elsewhere-cat');
const art = cat.querySelector('.elsewhere-cat-art');
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

// These paths use the original 512 × 512 artwork's coordinates. The mouth
// hinges just under the nose; the original face shows again after the yawn.
art.innerHTML = `<svg viewBox="0 0 512 512" focusable="false">
  <defs><clipPath id="cat-lids">
    <path d="M226.3 204.4 Q260 202 296.1 198.9 C295.5 212.7 281 223.4 258.1 223.6 C241.1 223.5 229.1 217.2 226.3 204.4Z"/>
    <path d="M351.4 199.3 Q382 190.1 420.3 185.4 C418.8 199.6 396.8 211.5 375 210.2 Q358.7 210.3 351.4 199.3Z"/>
  </clipPath></defs>
  <g clip-path="url(#cat-lids)">
    <rect x="224" y="183" width="199" height="42" fill="#fbeacd"/>
    <g class="cat-pupils" fill="#282321">
      <ellipse cx="284" cy="201.8" rx="9.2" ry="11.7"/>
      <ellipse cx="408.8" cy="187.6" rx="7.9" ry="11.6"/>
    </g>
    <g class="cat-lower-lids" fill="#2a2522" transform="translate(0 32)">
      <path d="M222 204 Q248 209 269 203 Q287 199 298 198 V228 H222Z"/>
      <path d="M349 198 Q370 199 390 193 Q409 187 423 185 V215 H349Z"/>
    </g>
  </g>
  <g class="cat-jaw" opacity="0" style="transform-origin: 330px 241px">
    <path fill="#412c30" stroke="#2b2323" stroke-width="1.7" stroke-linejoin="round"
      d="M303 247 Q318 249 330 238 Q342 244 355 236 C353 247 356 256 351 270
         C347 287 343 301 335 303 C324 305 316 289 310 274 C306 263 306 252 303 247Z"/>
    <path fill="#f7e5c8" d="M309 248 Q314 249 317 247 Q317 252 315 257 Q312 256 309 248Z
                             M345 242 Q350 241 352 239 Q353 246 350 252 Q347 250 345 242Z"/>
    <path fill="#bf8582" d="M318 284 C317 274 321 268 327 269 Q332 271 335 269
                            C342 265 348 269 348 280 C346 291 341 301 335 301 Q326 301 318 284Z"/>
    <path fill="none" stroke="#965f63" stroke-width="1.5" stroke-linecap="round" d="M333 273 Q335 277 335 283"/>
  </g>
</svg>`;

const face = art.querySelector('svg');
const pupils = face.querySelector('.cat-pupils');
const lids = face.querySelector('.cat-lower-lids');
const jaw = face.querySelector('.cat-jaw');
const timing = { duration: 2450, easing: 'ease-in-out' };

function react() {
  if (reducedMotion.matches || art.getAnimations().length) return;
  face.animate([
    { opacity: 0 }, { opacity: 1, offset: .08 },
    { opacity: 1, offset: .90 }, { opacity: 0 },
  ], timing);
  pupils.animate([
    { transform: 'translate(0, 0)' },
    { transform: 'translate(-12px, -6px)', offset: .16 },
    { transform: 'translate(-29px, -2px)', offset: .26 },
    { transform: 'translate(-28px, 3px)', offset: .39 },
    { transform: 'translate(0, 0)', offset: .72 },
    { transform: 'translate(0, 0)' },
  ], timing);
  lids.animate([
    { transform: 'translateY(32px)' },
    { transform: 'translateY(32px)', offset: .26 },
    { transform: 'translateY(0)', offset: .51 },
    { transform: 'translateY(-2px)', offset: .68 },
    { transform: 'translateY(32px)', offset: .90 },
    { transform: 'translateY(32px)' },
  ], timing);
  jaw.animate([
    { opacity: 0, transform: 'scale(.45, .02)' },
    { opacity: 0, transform: 'scale(.45, .02)', offset: .25 },
    { opacity: 1, transform: 'scale(.63, .24)', offset: .37 },
    { transform: 'scale(.96, .92)', offset: .52 },
    { transform: 'scale(1.03, 1.04)', offset: .60 },
    { transform: 'scale(1, 1)', offset: .68 },
    { opacity: 1, transform: 'scale(.68, .43)', offset: .80 },
    { opacity: 0, transform: 'scale(.45, .02)', offset: .90 },
    { opacity: 0, transform: 'scale(.45, .02)' },
  ], timing);
  art.animate([
    { transform: 'none' },
    { transform: 'none', offset: .20 },
    { transform: 'scale(.99, 1.035) rotate(-.55deg)', offset: .55 },
    { transform: 'scale(.99, 1.032) rotate(-.45deg)', offset: .67 },
    { transform: 'scale(1.012, .98) rotate(.25deg)', offset: .86 },
    { transform: 'none' },
  ], timing);
}

cat.addEventListener('pointerenter', event => {
  if (event.pointerType !== 'touch') react();
});
cat.addEventListener('pointerup', event => {
  if (event.pointerType === 'touch' && event.isPrimary) react();
});
reducedMotion.addEventListener('change', () => {
  if (reducedMotion.matches) art.getAnimations({ subtree: true }).forEach(animation => animation.cancel());
});
