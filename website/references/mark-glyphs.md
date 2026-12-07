# Mark texture source

`mark-glyphs-source.svg` is the self-contained source of the runtime glyph atlases. It embeds the JetBrains Mono glyphs and grain; it has no external font or image dependencies. Keep its blur/displacement filter out of the live animation.

Rasterize it at its intrinsic 448 × 1296 pixel size, then color its alpha mask with `#8C74EE`, `#141414`, and `#F5F4F2` to regenerate `dist/mark-glyphs-purple.png`, `dist/mark-glyphs-light.png`, and `dist/mark-glyphs-dark.png`. The current assets were rendered with Sharp/librsvg and colorized with Canvas2D `source-in` compositing.

The layout matches `GLYPHS` in `dist/mark-flat.js`: seven columns, six rows per weight band, and three bands (400, 500, 700). Cells measure 32 × 36 logical pixels at 2× resolution, with 12 logical pixels of padding around each glyph. The runtime uses immutable images to avoid both live filter work and mutable canvas-source snapshots.

The `mark-glyphs-sharp-{purple,light,dark}.png` assets use the same alpha-coloring process on the final embedded PNG in `mark-glyphs-source.svg`, bypassing the filter entirely. Both selected panes and the cursor lens use these assets, keeping sharp and textured letters exactly registered. The lens only draws intersecting glyphs and glass onto a fixed 352 × 352 pixel canvas beneath the hero copy; moving it does not redraw the main mark or run a filter.

## Rounded mosaic

`build-mosaic-atlases.cjs` reproduces the soft and mild PNG variants using Sharp. The soft variant applies only a Gaussian blur of 2.4 logical pixels to the embedded raw glyphs. The mild variant uses blur 1.5, displacement 5.5, and grain alpha coefficients 0.42; the existing strong atlases remain unchanged.

WebGL selects soft, mild, strong, or sharp glyphs in one GPU pass. A smooth base covers the entire mark; mild and strong textures alternate across a fixed grid with 44-pixel spacing, 3-pixel gaps, and 6-pixel corner radii. Every pane is blurred by default. Clicking or tapping a pane toggles its entire contents between its original blur and sharp text. Only explicitly selected panes stay clear. The Canvas2D fallback uses cached rounded paths to draw the same treatments. Each clipped pass clears its tile interiors before drawing, so the strongest blur keeps its original opacity. Gaps and rounded corners expose the smooth base. The main canvas remains 924 × 1040, without runtime filters or extra frame buffers.

Inside the cursor circle, every pane shows sharp glyphs: blurred content becomes clear and already-clear content stays sharp. A single cached union of all rounded panes selects the revealed area. The lens refills clipped interiors with the exact theme background before drawing their replacement content, avoiding bleed from the original treatment below. Gutters retain the smooth base. Glass sprites are drawn last at the same positions and opacity as the main mark, so edges and reflections remain visible inside the cursor. Saved selections and reveal interactions become available when the sharp and mosaic textures have loaded; failed optional assets leave the base animation working.

## Glass finish

`build-glass-sprites.cjs` reproduces the two theme-specific glass PNGs using `@napi-rs/canvas`. Each 270 × 270 source image contains a refined directional rim, a broad smooth reflection, a restrained top-edge glint, and a faint transmission tint. A single shallow contact edge replaces stacked shadows and thick bevels. The runtime draws the image at 45 × 45 logical pixels: a 41-pixel pane with two pixels of transparent padding on each side. The refined material is scaled to one third of its source dimensions; the source rim scales from 0.7 to approximately 0.23 logical pixels. The grid spacing is 44 pixels, with 3-pixel gaps and a 6-pixel corner radius. All highlights are baked into the image.

The finish draws after the texture passes, with opacity based on the number of visible mark glyphs beneath each pane. Empty parts of the canvas stay clear. These immutable image sprites add no live blur or shadows. The cursor lens redraws all intersecting sprites, including their padding, to preserve the finish while revealing the underlying content. Sprite loading is optional and cannot block the mosaic animation or lens.

## Persistent tile selection

`mark-tiles.js` owns the selected row/column keys independently of animation and hover. Valid keys are restored from the browser’s local storage under a grid-versioned key; no saved selection means every tile starts blurred. A short, primary pointer press and release within the same rounded tile toggles it. Drags, scrolls, canceled pointers, text selection, headline/body text, and interactive page controls are excluded. Touch scrolling retains its native behavior. Storage failures leave session toggling available.

The GPU uses a 12 × 12 R8 texture to identify selected tiles. It uploads the 144-byte map only when selection changes or the graphics context is restored. The software fallback rebuilds its cached selection path on a toggle. Both renderers reuse the current animation frame; glass, the mark’s placement, and the temporary hover lens retain their existing behavior.
