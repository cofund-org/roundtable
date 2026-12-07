// Verify the resources the rendered application loads from its own origin.
import { readFile } from "node:fs/promises";

export async function verifyPreview(page) {
  const vector = await readFile(
    new URL(
      "../../web/page/qr-reader/tests/invitation-frame.txt",
      import.meta.url,
    ),
    "utf8",
  );
  const [expected, ...matrix] = vector.trim().split(/\r?\n/);
  const verify = async (text, rows) => {
    if (!crossOriginIsolated) throw Error("page lacks cross-origin isolation");
    const entry = await fetch(location.href, { method: "HEAD" });
    for (const [name, value] of [
      ["cross-origin-opener-policy", "same-origin"],
      ["cross-origin-embedder-policy", "require-corp"],
    ]) {
      if (entry.headers.get(name) !== value)
        throw Error("hosting header mismatch");
    }
    for (const name of [
      "inter_variable",
      "instrument_sans_variable",
      "jetbrains_mono_regular",
      "jetbrains_mono_medium",
      "jetbrains_mono_bold",
      "noto_color_emoji",
    ]) {
      const response = await fetch("/fonts/" + name + ".ttf");
      if (!response.ok) throw Error("missing font " + name);
      await new FontFace(name, await response.arrayBuffer()).load();
    }
    const { instance } = await WebAssembly.instantiateStreaming(
      fetch("/qr-reader.wasm"),
      {},
    );
    const qr = instance.exports;
    const scale = 5,
      quiet = 4,
      side = (rows.length + 2 * quiet) * scale;
    const start = qr.qr_picture(side, side);
    if (!start) throw Error("QR reader rejected fixture dimensions");
    const image = new Uint8Array(qr.memory.buffer, start, side * side);
    image.fill(255);
    for (let y = 0; y < rows.length; y++)
      for (let x = 0; x < rows[y].length; x++)
        if (rows[y][x] === "1") {
          const left = (x + quiet) * scale,
            top = (y + quiet) * scale;
          for (let dy = 0; dy < scale; dy++)
            image.fill(
              0,
              (top + dy) * side + left,
              (top + dy) * side + left + scale,
            );
        }
    if (qr.qr_read() !== 1)
      throw Error("QR reader did not recognize the invitation frame");
    const pointer = qr.qr_text(0),
      length = qr.qr_text_length(0);
    const actual = new TextDecoder().decode(
      new Uint8Array(qr.memory.buffer, pointer, length),
    );
    qr.qr_forget();
    if (actual !== text)
      throw Error("decoded invitation differs from the wallet encoder fixture");
    return true;
  };
  await page.eval(
    "(" +
      verify.toString() +
      ")(" +
      JSON.stringify(expected) +
      "," +
      JSON.stringify(matrix) +
      ")",
  );
}
