// Batch the complete animated mark into one draw, with no Canvas2D clip masks.
export const VERTEX_SHADER = `#version 300 es
precision highp float;
layout(location=0) in vec2 aPosition;
layout(location=1) in vec2 aUV;
layout(location=2) in vec2 aMaterial;
uniform vec4 uViewport;
out vec2 vPosition;
out vec2 vUV;
flat out vec2 vMaterial;
void main() {
  vPosition = aPosition;
  vUV = aUV;
  vMaterial = aMaterial;
  vec2 point = (aPosition - uViewport.xy) / uViewport.zw;
  gl_Position = vec4(point.x * 2.0 - 1.0, 1.0 - point.y * 2.0, 0.0, 1.0);
}`;

export const FRAGMENT_SHADER = `#version 300 es
precision highp float;
uniform sampler2D uStrong;
uniform sampler2D uSoft;
uniform sampler2D uMild;
uniform sampler2D uSharp;
uniform sampler2D uGlass;
uniform sampler2D uSelection;
uniform vec2 uTileOrigin;
uniform vec2 uSize;
uniform vec3 uGrid;
uniform vec3 uInk;
uniform bool uMosaic;
uniform bool uClearTiles;
in vec2 vPosition;
in vec2 vUV;
flat in vec2 vMaterial;
out vec4 outColor;
void main() {
  if (vMaterial.x > 1.5) {
    // DOM textures are uploaded premultiplied, matching the canvas compositor.
    outColor = texture(uGlass, vUV) * vMaterial.y;
    return;
  }
  float alpha;
  if (uMosaic) {
    float stepSize = uGrid.x, gap = uGrid.y, radius = uGrid.z;
    vec2 cell = floor((vPosition - uSize * 0.5) / stepSize);
    vec2 local = vPosition - uSize * 0.5 - cell * stepSize - gap * 0.5;
    vec2 q = min(min(local, vec2(stepSize - gap) - local), vec2(radius));
    // Exact implicit curve for the quadratic corners in the original paths.
    float edge = 2.0 * radius * (q.x + q.y) - (q.x - q.y) * (q.x - q.y) - radius * radius;
    float aa = max(fwidth(edge), 0.0001);
    float tile = smoothstep(-0.5 * aa, 0.5 * aa, edge);
    float grain = mod(cell.x + cell.y, 2.0) < 0.5
      ? texture(uMild, vUV).a : texture(uStrong, vUV).a;
    ivec2 selectedCell = ivec2(cell - uTileOrigin);
    bool insideSelection = all(greaterThanEqual(selectedCell, ivec2(0)))
      && all(lessThan(selectedCell, textureSize(uSelection, 0)));
    if (uClearTiles && insideSelection && texelFetch(uSelection, selectedCell, 0).r > 0.5) grain = texture(uSharp, vUV).a;
    alpha = mix(texture(uSoft, vUV).a, grain, tile);
  } else {
    alpha = texture(uStrong, vUV).a;
  }
  alpha *= vMaterial.y;
  vec3 tint = vMaterial.x > 0.5 ? vec3(140.0,116.0,238.0) / 255.0 : uInk;
  outColor = vec4(tint * alpha, alpha);
}`;

export function createMarkBatch({ mark, glyphs, glassTiles, glassPadding, mosaic }) {
  const indices = new Map([...glyphs.characters].map((char, i) => [char, i]));
  const stride = 6;
  const data = new Float32Array((mark.columns * mark.rows * 3 + glassTiles.length) * 6 * stride);
  const width = glyphs.columns * glyphs.cellWidth;
  const height = glyphs.bandRows * 3 * glyphs.cellHeight;
  let offset = 0;
  function vertex(x, y, u, v, kind, alpha) {
    data[offset++] = x; data[offset++] = y;
    data[offset++] = u; data[offset++] = v;
    data[offset++] = kind; data[offset++] = alpha;
  }
  function quad(x, y, w, h, u, v, uw, vh, kind, alpha) {
    vertex(x,y,u,v,kind,alpha); vertex(x+w,y,u+uw,v,kind,alpha); vertex(x,y+h,u,v+vh,kind,alpha);
    vertex(x,y+h,u,v+vh,kind,alpha); vertex(x+w,y,u+uw,v,kind,alpha); vertex(x+w,y+h,u+uw,v+vh,kind,alpha);
  }
  function build(art, includeGlass) {
    offset = 0;
    const layers = [[art.ringRows,0,0,.2], [art.dotRows,1,1,1], [art.hotRows,2,0,1]];
    for (const [rows, band, kind, alpha] of layers) {
      for (let row = 0; row < rows.length; row++) {
        for (let col = 0; col < rows[row].length; col++) {
          const index = indices.get(rows[row][col]);
          if (index === undefined) continue;
          const u = (index % glyphs.columns) * glyphs.cellWidth / width;
          const v = (band * glyphs.bandRows + Math.floor(index / glyphs.columns)) * glyphs.cellHeight / height;
          quad(col * 6.6 - glyphs.padding, row * 10 - glyphs.padding,
            glyphs.cellWidth, glyphs.cellHeight, u, v,
            glyphs.cellWidth / width, glyphs.cellHeight / height, kind, alpha);
        }
      }
    }
    if (includeGlass) {
      const size = mosaic.step - mosaic.gap + glassPadding * 2;
      for (const tile of glassTiles) {
        let occupied = 0;
        for (const [row,col] of tile.cells) {
          if (art.dotRows[row][col] !== ' ' || art.hotRows[row][col] !== ' ') occupied++;
        }
        if (!occupied) continue;
        quad(tile.x-glassPadding,tile.y-glassPadding,size,size,0,0,1,1,2,
          Math.min(.95,occupied/tile.cells.length*1.3));
      }
    }
    return offset;
  }
  return { data, build, stride };
}

export function createBatchedMark(canvas, config, lifecycle) {
  const gl = canvas.getContext('webgl2', {
    alpha:true, premultipliedAlpha:true, antialias:false, depth:false,
    stencil:false, preserveDrawingBuffer:false, powerPreference:'low-power',
  });
  if (!gl) return null;
  const batch = createMarkBatch(config);
  const textures = new Map();
  const minCol = Math.min(...config.glassTiles.map(tile => tile.col));
  const minRow = Math.min(...config.glassTiles.map(tile => tile.row));
  const selectionWidth = Math.max(...config.glassTiles.map(tile => tile.col)) - minCol + 1;
  const selectionHeight = Math.max(...config.glassTiles.map(tile => tile.row)) - minRow + 1;
  const selectionPixels = new Uint8Array(selectionWidth * selectionHeight);
  let selectionTexture, selectionRevision = -1;
  let program, buffer, vao, uniforms;
  let lost = false, disposed = false;

  function initialize() {
    const shaders = [];
    try {
      for (const [type, source] of [[gl.VERTEX_SHADER,VERTEX_SHADER], [gl.FRAGMENT_SHADER,FRAGMENT_SHADER]]) {
        const shader = gl.createShader(type);
        shaders.push(shader);
        gl.shaderSource(shader, source); gl.compileShader(shader);
      }
      program = gl.createProgram();
      for (const shader of shaders) gl.attachShader(program, shader);
      gl.linkProgram(program);
      if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw new Error('Mark shader unavailable');
    } finally {
      for (const shader of shaders) gl.deleteShader(shader);
    }
    gl.useProgram(program);
    uniforms = Object.fromEntries(['uSize','uViewport','uGrid','uInk','uMosaic','uClearTiles','uStrong','uSoft','uMild','uGlass','uSharp','uSelection','uTileOrigin']
      .map(name => [name,gl.getUniformLocation(program,name)]));
    gl.uniform2f(uniforms.uSize, config.mark.width, config.mark.height);
    gl.uniform4f(uniforms.uViewport, config.viewport.left, config.viewport.top, config.viewport.width, config.viewport.height);
    gl.uniform3f(uniforms.uGrid, config.mosaic.step, config.mosaic.gap, config.mosaic.radius);
    gl.uniform2f(uniforms.uTileOrigin, minCol, minRow);
    for (const [i,name] of ['uStrong','uSoft','uMild','uGlass','uSharp','uSelection'].entries()) gl.uniform1i(uniforms[name],i);
    buffer = gl.createBuffer(); vao = gl.createVertexArray();
    gl.bindVertexArray(vao); gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
    gl.bufferData(gl.ARRAY_BUFFER,batch.data.byteLength,gl.DYNAMIC_DRAW);
    for (let i=0;i<3;i++) {
      gl.enableVertexAttribArray(i);
      gl.vertexAttribPointer(i,2,gl.FLOAT,false,24,i*8);
    }
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
    gl.disable(gl.DEPTH_TEST); gl.disable(gl.CULL_FACE);
    gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,false);
    gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,true);
    gl.pixelStorei(gl.UNPACK_COLORSPACE_CONVERSION_WEBGL,gl.NONE);
    // A tiny, nearest-sampled selection map changes only on a tile toggle.
    selectionTexture = gl.createTexture(); selectionRevision = -1;
    gl.activeTexture(gl.TEXTURE0 + 5);
    gl.bindTexture(gl.TEXTURE_2D, selectionTexture);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.NEAREST);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.NEAREST);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);
    gl.pixelStorei(gl.UNPACK_ALIGNMENT,1);
    gl.texImage2D(gl.TEXTURE_2D,0,gl.R8,selectionWidth,selectionHeight,0,gl.RED,gl.UNSIGNED_BYTE,null);
    gl.clearColor(0,0,0,0);
    gl.viewport(0,0,canvas.width,canvas.height);
  }
  function texture(image) {
    if (textures.has(image)) return textures.get(image);
    const value = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D,value);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,image);
    textures.set(image,value);
    return value;
  }
  function draw(art, images, { dark, mosaic, glass, sharp }) {
    if (disposed || lost) return;
    const glassImage = mosaic && glass && images[dark ? 'glass-dark' : 'glass-light'];
    const sources = [images.purple, mosaic ? images['soft-purple'] : images.purple,
      mosaic ? images['mild-purple'] : images.purple, glassImage || images.purple,
      sharp ? images['sharp-purple'] : images.purple];
    gl.useProgram(program); gl.bindVertexArray(vao);
    for (let i=0;i<sources.length;i++) {
      gl.activeTexture(gl.TEXTURE0+i);
      gl.bindTexture(gl.TEXTURE_2D,texture(sources[i]));
    }
    gl.activeTexture(gl.TEXTURE0 + 5);
    gl.bindTexture(gl.TEXTURE_2D, selectionTexture);
    if (selectionRevision !== config.selection.revision) {
      selectionPixels.fill(0);
      for (const tile of config.glassTiles) {
        if (config.selection.revealed.has(`${tile.row},${tile.col}`)) selectionPixels[(tile.row - minRow) * selectionWidth + tile.col - minCol] = 255;
      }
      gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,selectionWidth,selectionHeight,gl.RED,gl.UNSIGNED_BYTE,selectionPixels);
      selectionRevision = config.selection.revision;
    }
    gl.uniform3f(uniforms.uInk, ...(dark ? [245/255,244/255,242/255] : [20/255,20/255,20/255]));
    gl.uniform1i(uniforms.uMosaic,mosaic ? 1 : 0);
    gl.uniform1i(uniforms.uClearTiles,sharp ? 1 : 0);
    const length = batch.build(art,Boolean(glassImage));
    gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
    gl.bufferSubData(gl.ARRAY_BUFFER,0,batch.data.subarray(0,length));
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.TRIANGLES,0,length/batch.stride);
    // The original 70ms clock is a timer, not a continuously running RAF loop.
    gl.flush();
  }
  function contextLost(event) {
    event.preventDefault(); lost = true;
    lifecycle.lost();
  }
  function contextRestored() {
    if (disposed) return;
    textures.clear();
    selectionTexture = null;
    try { initialize(); lost = false; lifecycle.restored(); }
    catch (_) { lifecycle.failed(); }
  }
  function dispose() {
    if (disposed) return;
    disposed = true;
    canvas.removeEventListener('webglcontextlost',contextLost);
    canvas.removeEventListener('webglcontextrestored',contextRestored);
    for (const value of textures.values()) gl.deleteTexture(value);
    textures.clear();
    if (selectionTexture) gl.deleteTexture(selectionTexture);
    if (buffer) gl.deleteBuffer(buffer);
    if (vao) gl.deleteVertexArray(vao);
    if (program) gl.deleteProgram(program);
  }
  try { initialize(); }
  catch (error) { dispose(); throw error; }
  canvas.addEventListener('webglcontextlost',contextLost);
  canvas.addEventListener('webglcontextrestored',contextRestored);
  return { draw, dispose };
}
