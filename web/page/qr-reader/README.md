# QR reader

The browser passes image luminance values to this Wasm module and receives decoded QR text. The page checks the invitation frames before handing the completed file to the host. Build it with `scripts/build-web` or run its Rust tests with Cargo from this directory.
