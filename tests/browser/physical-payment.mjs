// The Compose page draws its controls on a canvas. Locate the visible labels in a
// screenshot, then drive the same pointer, keyboard and scroll input as a user.
import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import { writeFile } from "node:fs/promises";
import path from "node:path";
const execFile = promisify(execFileCallback);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function words(page, directory) {
  const { data } = await page.cmd("Page.captureScreenshot", { format: "png" });
  const file = path.join(directory, "payment-screen.png");
  await writeFile(file, Buffer.from(data, "base64"), { mode: 0o600 });
  const { stdout } = await execFile("tesseract", [
    file,
    "stdout",
    "--psm",
    "6",
    "tsv",
  ]);
  return stdout
    .trim()
    .split("\n")
    .slice(1)
    .map((line) => line.split("\t"))
    .filter((row) => row[0] === "5" && row[11]?.trim())
    .map((row) => ({
      word: row[11].toLowerCase().replace(/[^a-z0-9]/g, ""),
      x: +row[6],
      y: +row[7],
      width: +row[8],
      height: +row[9],
    }));
}
async function click(page, x, y) {
  const at = { x, y, button: "left", clickCount: 1 };
  await page.cmd("Input.dispatchMouseEvent", { type: "mousePressed", ...at });
  await page.cmd("Input.dispatchMouseEvent", { type: "mouseReleased", ...at });
}
async function locate(
  page,
  directory,
  label,
  { scroll = false, offsetX = 0, offsetY = 0 } = {},
) {
  const tokens = label.toLowerCase().split(" ");
  const until = Date.now() + 25000;
  let pass = 0;
  do {
    const shown = await words(page, directory);
    const pos = shown.findIndex((_, i) =>
      tokens.every(
        (word, j) =>
          shown[i + j]?.word === word &&
          (!j || Math.abs(shown[i + j].y - shown[i].y) < 20),
      ),
    );
    if (pos >= 0) {
      const first = shown[pos],
        last = shown[pos + tokens.length - 1];
      return {
        x: (first.x + last.x + last.width) / 2 + offsetX,
        y: first.y + first.height / 2 + offsetY,
      };
    }
    if (scroll && ++pass % 3 === 0)
      await page.cmd("Input.dispatchMouseEvent", {
        type: "mouseWheel",
        x: 770,
        y: 660,
        deltaX: 0,
        deltaY: 550,
      });
    await sleep(250);
  } while (Date.now() < until);
  throw Error("rendered control missing: " + label);
}
async function press(page, dir, label, opts) {
  const { x, y } = await locate(page, dir, label, opts);
  await click(page, x, y);
}
export async function preparePayment(page, directory, recipient, amountSats, until) {
  // Locate the primary pill in the content column of the fixed desktop viewport: a solid run
  // of the theme's ink, dark in the light theme and light in the dark one. Its vertical
  // position changes when a last-sync label appears.
  const locateSend = async (png) => {
    const bitmap = await createImageBitmap(
      new Blob([Uint8Array.from(atob(png), (c) => c.charCodeAt(0))], {
        type: "image/png",
      }),
    );
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height),
      ctx = canvas.getContext("2d");
    ctx.drawImage(bitmap, 0, 0);
    bitmap.close();
    const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const solid = (ink) => {
      const rows = [];
      for (let y = 250; y < 450; y++) {
        let left = 0;
        for (let x = 430; x < 630; x++) {
          const i = (y * canvas.width + x) * 4;
          const on = ink(data[i]) && ink(data[i + 1]) && ink(data[i + 2]);
          if (on && !left) left = x;
          if (!on && left) {
            if (x - left >= 94 && x - left <= 150)
              rows.push({ x: (x + left) / 2, y });
            left = 0;
          }
        }
      }
      // A pill is a band of such rows. A stray row or two is a rule or a glyph.
      return rows.length >= 12 ? { x: rows[0].x, y: (rows[0].y + rows.at(-1).y) / 2 } : null;
    };
    return solid((v) => v < 50) ?? solid((v) => v > 225);
  };
  let button;
  for (let i = 0; i < 15 && !button; i++) {
    const { data } = await page.cmd("Page.captureScreenshot", {
      format: "png",
    });
    button = await page.eval(
      "(" + locateSend.toString() + ")(" + JSON.stringify(data) + ")",
    );
    if (!button) await sleep(250);
  }
  if (!button) throw Error("the funded wallet did not render its Send control");
  await click(page, button.x, button.y);
  await until(() => page.eval(
    "document.getElementById('root')?.dataset.screen?.startsWith('Wallet page=SEND')",
  ));
  // The fixture fixes a 1380 CSS-pixel desktop viewport. The amount field is
  // intentionally only as wide as its digits when empty.
  await click(page, 550, 286);
  await page.cmd("Input.insertText", { text: String(amountSats) });
  await until(() => page.eval(
    "window.ui?.sendDraft?.amount===" + JSON.stringify(String(amountSats)),
  ));
  // The editable address is left of the visible Paste action. The pale
  // placeholder can be unreadable to OCR even when the field is present.
  const address = await locate(page, directory, "paste", { offsetX: -150 });
  await click(page, address.x, address.y);
  await page.cmd("Input.insertText", { text: recipient });
  await until(() => page.eval(
    "window.ui?.sendDraft?.recipient===" + JSON.stringify(recipient),
  ));
  await press(page, directory, "review payment", { scroll: true });
}
export async function approvePayment(page, directory, last = false) {
  await press(page, directory, last ? "approve and send" : "approve", {
    scroll: true,
  });
}
export async function openPeerReview(page, directory) {
  // The right-hand Review button is distinct from the read-only Review required label.
  await click(page, 1131, 553);
}

// Select the actual downloaded backup through the page's verification dialog.
export async function verifySavedFile(page, directory, file) {
  await page.cmd("Page.setInterceptFileChooserDialog", { enabled: true });
  try {
    await press(page, directory, "choose saved file");
    const end = Date.now() + 10000;
    do {
      const { root } = await page.cmd("DOM.getDocument");
      const { nodeId } = await page.cmd("DOM.querySelector", {
        nodeId: root.nodeId,
        selector: 'input[type="file"]',
      });
      if (nodeId) {
        await page.cmd("DOM.setFileInputFiles", { nodeId, files: [file] });
        return;
      }
      await sleep(100);
    } while (Date.now() < end);
    throw Error("recovery file chooser did not open");
  } finally {
    await page.cmd("Page.setInterceptFileChooserDialog", { enabled: false });
  }
}
