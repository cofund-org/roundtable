// The use-cases page: the five use cases as linkable sections, each with its own scene.
// Every scene module finds its figure on the page and plays it only while it is on screen.
// Each is imported on its own, so a scene that fails to start leaves the others running.
// The header is the shared one: chrome.css draws it and chrome.js marks it once scrolled.
const SCENES = ['./fund-wallet.js', './signing-day.js', './policy-scene.js', './custody-scene.js', './pq-signing.js'];

for (const scene of SCENES) {
  import(scene).catch(error => console.error(`The scene in ${scene} did not start.`, error));
}
