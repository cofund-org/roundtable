# Tarot appearance icons

Original sun and moon artwork generated with the built-in image tool from the two user-supplied tarot references, 14 September 2026. Exact generation prompts are in `prompt-records.json`; original generated RGB images are preserved alongside it.

The site uses 136px alpha masks at 20 CSS pixels in an invisible 44px button. A mix of 80% foreground and 20% muted foreground keeps the utility slightly quieter than the navigation links; hover changes the artwork to purple without a filled disc. Keyboard focus retains the site's visible outline. The sun represents the current light appearance; the moon represents the current dark appearance. Clicking switches to the other appearance. A dynamic accessible label and native tooltip announce both the current and target appearance. The control preserves stored preferences and the wallet's appearance synchronization.

`render.cjs` renders a static SVG luminance mask around each original generated image to exclude its simulated transparency checkerboard, then exports a compact PNG. Each image has a normalized square viewport for similar optical scale. No filtering, canvas processing, or animation loop runs for these icons in the browser.
