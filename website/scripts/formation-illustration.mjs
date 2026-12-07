import {asciiLogo} from '../dist/mark-generator.js';

// The app's create-table controls and formation mark, composed as a static
// explanatory figure. The supplied design provides the character geometry;
// the protocol guide provides the approval semantics. No runtime clock.
export function formationIllustration(view,v) {
  const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
  const seat='#8C74EE',good='var(--rt-green)';
  const txt=(x,y,s,size=20,fill=v.ink,anchor='start',weight=400,mono=false)=>`<text x="${x}" y="${y}" font-size="${size}" fill="${fill}" text-anchor="${anchor}" font-weight="${weight}"${mono?' font-family="JetBrains Mono, DejaVu Sans Mono, monospace"':''}>${esc(s)}</text>`;
  const rule=(x1,y,x2)=>`<path d="M${x1} ${y}H${x2}" stroke="${v.rule}" stroke-width="1"/>`;
  const box=(x,y,w,h,fill,stroke=v.rule,r=12)=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${fill}" stroke="${stroke}" stroke-width="1"/>`;
  const check=(x,y)=>`<circle cx="${x}" cy="${y}" r="8" fill="${v.paper}" stroke="${good}" stroke-width="1.2"/><path d="M${x-4} ${y}l3 3 5-6" fill="none" stroke="${good}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>`;
  let body=box(8,8,464,452,v.paper,v.rule,22);
  body+=txt(28,36,'TABLE SETUP',14,v.muted,'start',500,true);
  body+=txt(28,72,'Household reserve',31,v.ink,'start',600)+rule(28,85,452);
  body+=txt(28,111,'SIGNATURES REQUIRED',13,v.muted,'start',500,true);
  for(const [i,label]of ['2 of 2','2 of 3','3 of 5'].entries()){
    const x=28+i*146,selected=i===1;
    body+=`<g data-formation-policy="${label}" data-selected="${selected}">${box(x,122,132,42,selected?v.ink:v.panel,selected?v.ink:v.panel,12)}${txt(x+66,149,label,20,selected?v.paper:v.ink,'middle',500,true)}</g>`;
  }
  body+=txt(240,188,'2 signatures to spend · 3 members',17,v.muted,'middle');

  // Padding the source's 33×23 formation grid keeps all edge glyphs visible.
  const opt={seatN:3,cols:39,rows:27,S:11,seating:[true,true,true]};
  const mark=asciiLogo(0,opt),cx=240,cy=324,cell=10;
  // Preserve the reference's exact glyph positions, but use the agreed context
  // as the texture instead of its obsolete prototype event-kind example.
  const texture='members:policy:relays:';
  let glyph=0;
  body+='<g data-formation-mark="" aria-hidden="true">';
  for(const [layer,rows]of [['ring',mark.ringRows],['seats',mark.dotRows],['hot',mark.hotRows]]){
    for(const [r,row]of rows.entries())for(const [c,ch]of [...row].entries()){
      if(ch===' ')continue;
      const px=(c-(opt.cols-1)/2)*.66,py=r-(opt.rows-1)/2;
      const relay=px*px+py*py<=Math.pow(opt.S*.40,2);
      const fill=layer==='ring'?v.muted:relay?v.muted:seat;
      const visible=layer==='ring'?ch:texture[glyph++%texture.length];
      body+=`<text data-mark-glyph="${layer}" x="${(cx+px*cell).toFixed(2)}" y="${(cy+py*cell+3.4).toFixed(2)}" font-family="JetBrains Mono, DejaVu Sans Mono, monospace" font-size="10" text-anchor="middle" fill="${fill}"${layer==='ring'?' opacity=".35"':''}>${esc(visible)}</text>`;
    }
  }
  body+='</g>';
  for(const member of [{id:'A',name:'Alice',x:240,y:207,checkX:277},{id:'B',name:'Bob',x:389,y:377,checkX:418},{id:'C',name:'Carol',x:85,y:377,checkX:122}]){
    body+=`<g data-formation-approval="${member.id}">${txt(member.x,member.y,member.name,18,v.ink,'middle',500)}${check(member.checkX,member.y-6)}</g>`;
  }
  body+=txt(240,394,'Nostr relays',16,v.muted,'middle');
  body+=rule(28,422,452);
  body+=txt(240,448,'3 of 3 approve the same setup',19,good,'middle',500);
  return `<svg class="rt-relationship-svg" data-formation-illustration="" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 480 468" role="img" aria-labelledby="rt-rel-posts-title" aria-describedby="rt-rel-posts-desc" font-family="Inter, Arial, sans-serif"><title id="rt-rel-posts-title">${esc(view.caption)}</title><desc id="rt-rel-posts-desc">${esc(view.desc)}</desc>${body}</svg>`;
}
