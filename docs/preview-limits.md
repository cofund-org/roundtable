# Research preview limits

- The reference application runs in a browser with WebAssembly, workers, persistent origin storage and cross-origin isolation. Use a separate browser profile for each participant when testing on one computer.
- Test on regtest or a supported test Signet. The browser stores software signing material. The web preview provides no hardware-backed protection for those secrets.
- Relay history is shared storage subject to the retention and availability of the chosen relays. Electrum supplies the wallet's chain observations. The static origin supplies the code that executes in the browser.
- Save the recovery words and the table recovery file according to the wallet's instructions. FROST verifies a readback of the exported file. Browser storage deletion can remove keys and local progress.
- The nonce-use marker persists across ordinary reloads. Restoring an entire browser profile to an older snapshot can roll back the marker along with the wallet. Recovery and nonce-safety results must be interpreted for the particular interruption or restore tested.
- Create, join and restore support the P2WSH HD, MuSig2 Tally and FROST Tally profiles. A table invitation or recovery archive that requests either retired threshold profile is rejected.
