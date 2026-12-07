// The page's camera and QR reader, for scanning an invitation.
//
// The reader is qr-reader.wasm (built from qr-reader/ beside this page's sources): a module
// that imports nothing. It is handed each camera picture as brightness values and gives back
// the text of the codes in it. Starting it with no imports at all is what holds it to that: a
// build that reached for anything on the page would fail to start here. What it reads is
// untrusted text; the page's caller checks every frame and the finished invitation.
//
//   canScan() -> Promise<boolean>   whether this browser has a camera to ask for and the reader starts
//   startScan(onState, onPreview, onText, report) -> stop()
//     onState('scanning' | 'denied' | 'unavailable' | 'stopped')   'scanning' once the camera runs;
//                                     any other is the end of this scan
//     onPreview(jpegBase64)           what the camera sees, for the screen to draw
//     onText(text)                    the text of each code read, each time it is read
//     report                          if true, the console is told every two seconds how large the
//                                     camera's picture is and how many pictures were read and how
//                                     many held a code: numbers only, never what a code said
//
// Nothing of a picture is kept: the camera stops, and the canvases and the reader's memory are
// dropped, when the scan stops.
const READER = 'qr-reader.wasm';
const READER_SIDE = 1280;    // the longest side of a picture the reader takes
const PREVIEW_WIDTH = 640;
const BETWEEN_PICTURES = 100; // milliseconds from one picture's end to the next one's start
const utf8 = new TextDecoder('utf-8', { fatal: true });

let compiled = null;
function readerModule() {
  if (!compiled) {
    compiled = fetch(READER).then((response) => { if (!response.ok) throw new Error(READER + ': HTTP ' + response.status); return response.arrayBuffer(); })
      .then((bytes) => WebAssembly.compile(bytes));
    compiled.catch(() => { compiled = null; });
  }
  return compiled;
}

async function newReader() {
  // No imports: the module can touch its own memory and nothing else.
  const reader = (await WebAssembly.instantiate(await readerModule(), {})).exports;
  return {
    // The texts of the codes in a picture given as RGBA values.
    read(rgba, width, height) {
      const at = reader.qr_picture(width, height);
      if (!at) return [];
      const picture = new Uint8Array(reader.memory.buffer, at, width * height);
      for (let i = 0, j = 0; i < picture.length; i++, j += 4) picture[i] = (rgba[j] * 77 + rgba[j + 1] * 150 + rgba[j + 2] * 29) >> 8;
      const texts = [];
      for (let i = 0, count = reader.qr_read(); i < count; i++) {
        try { texts.push(utf8.decode(new Uint8Array(reader.memory.buffer, reader.qr_text(i), reader.qr_text_length(i)))); } catch { /* not text */ }
      }
      return texts;
    },
    forget() { try { reader.qr_forget(); } catch { /* a reader that failed is dropped anyway */ } },
  };
}

export async function canScan() {
  try {
    const media = navigator.mediaDevices;
    if (!globalThis.isSecureContext || !media || !media.getUserMedia || !media.enumerateDevices) return false;
    if (!(await media.enumerateDevices()).some((device) => device.kind === 'videoinput')) return false;
    await newReader();
    return true;
  } catch { return false; }
}

export function startScan(onState, onPreview, onText, report) {
  let stopped = false, stream = null, timer = 0, reader = null;
  const counted = { pictures: 0, withCode: 0, milliseconds: 0, since: performance.now() };
  const video = document.createElement('video');
  video.muted = true; video.playsInline = true;
  const reading = document.createElement('canvas'), preview = document.createElement('canvas');
  const stop = () => {
    if (stopped) return;
    stopped = true;
    clearTimeout(timer);
    if (stream) for (const track of stream.getTracks()) track.stop();
    video.srcObject = null;
    reading.width = reading.height = 0; preview.width = preview.height = 0;
    if (reader) reader.forget();
    reader = null;
  };
  const end = (state) => { if (!stopped) { stop(); onState(state); } };

  let mirrored = false;
  const look = async () => {
    if (stopped) return;
    const width = video.videoWidth, height = video.videoHeight;
    if (width && height) {
      // For the screen: a small picture, mirrored when the camera faces the person.
      const previewHeight = Math.max(1, Math.round(height * PREVIEW_WIDTH / width));
      if (preview.width !== PREVIEW_WIDTH || preview.height !== previewHeight) { preview.width = PREVIEW_WIDTH; preview.height = previewHeight; }
      const shown = preview.getContext('2d');
      shown.setTransform(mirrored ? -1 : 1, 0, 0, 1, mirrored ? PREVIEW_WIDTH : 0, 0);
      shown.drawImage(video, 0, 0, PREVIEW_WIDTH, previewHeight);
      onPreview(preview.toDataURL('image/jpeg', 0.7).split(',')[1]);
      // For the reader: the middle of the picture, where the screen's frame asks for the code,
      // at the camera's own size wherever it fits. An invitation's code is dense, and every
      // pixel the camera gives a square counts. A picture is reduced only if its shorter side
      // is more than the reader takes; what is then still too wide loses its two ends.
      const scale = Math.min(1, READER_SIDE / Math.min(width, height));
      const readWidth = Math.min(READER_SIDE, Math.round(width * scale)), readHeight = Math.min(READER_SIDE, Math.round(height * scale));
      const fromWidth = readWidth / scale, fromHeight = readHeight / scale;
      if (reading.width !== readWidth || reading.height !== readHeight) { reading.width = readWidth; reading.height = readHeight; }
      const seen = reading.getContext('2d', { willReadFrequently: true });
      seen.drawImage(video, (width - fromWidth) / 2, (height - fromHeight) / 2, fromWidth, fromHeight, 0, 0, readWidth, readHeight);
      let texts = [];
      const began = performance.now();
      try { texts = reader.read(seen.getImageData(0, 0, readWidth, readHeight).data, readWidth, readHeight); }
      catch {
        // The reader stopped on this picture. Its module is dropped and a fresh one started.
        try { reader = await newReader(); } catch { end('unavailable'); return; }
      }
      if (report) {
        counted.pictures++; counted.milliseconds += performance.now() - began; if (texts.length) counted.withCode++;
        if (performance.now() - counted.since >= 2000) {
          console.log(`RoundTable scan: the camera gives ${width} by ${height}; ${readWidth} by ${readHeight} of it is read; ${counted.pictures} pictures in the last two seconds, ${counted.withCode} with a code, ${Math.round(counted.milliseconds / counted.pictures)} ms a picture`);
          counted.pictures = counted.withCode = counted.milliseconds = 0; counted.since = performance.now();
        }
      }
      for (const text of texts) { if (stopped) return; onText(text); }
    }
    if (!stopped) timer = setTimeout(look, BETWEEN_PICTURES);
  };

  (async () => {
    try { reader = await newReader(); } catch { end('unavailable'); return; }
    if (stopped) return;
    let camera;
    try {
      // The camera facing away from the person where there is one, and as fine a picture as a
      // common camera gives: a dense code held up to it needs the pixels.
      camera = await navigator.mediaDevices.getUserMedia({ audio: false, video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } } });
    } catch (error) {
      end(error && (error.name === 'NotAllowedError' || error.name === 'SecurityError') ? 'denied' : 'unavailable');
      return;
    }
    if (stopped) { for (const track of camera.getTracks()) track.stop(); return; }
    stream = camera;
    for (const track of stream.getVideoTracks()) track.addEventListener('ended', () => end('stopped'));
    const settings = stream.getVideoTracks()[0]?.getSettings?.() || {};
    mirrored = settings.facingMode !== 'environment';
    video.srcObject = stream;
    try { await video.play(); } catch { end('unavailable'); return; }
    if (stopped) return;
    onState('scanning');
    look();
  })();
  return stop;
}
