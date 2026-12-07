# Cursor behavior

The custom ring follows the mouse in open space and retains the existing mark lens. Selected website controls explicitly opt in through `data-cursor`; wallet descendants are excluded even if they accidentally receive the attribute.

- `outline`: the wordmark, top navigation links, appearance button, secondary wallet call to action, and right-side section controls. The cursor interpolates its center, width, height and corner radius to the control's border. Text-only controls add measured breathing room through custom CSS properties. The appearance button stays circular and pill controls retain their shape.
- `fill`: the primary Explore the protocol button. Its existing purple hover supplies feedback while the custom ring and mark lens are hidden.

Geometry is read only when entering a different target. Moving between a target's descendants does not trigger another read. Pressing and releasing preserve the anchored shape. The animation requests no more frames after settling, including while the pointer continues moving inside that target. Scroll, resize, section changes, keyboard activity, window blur, visibility changes and pointer cancellation reset the ring. Touch, coarse pointers and reduced-motion settings retain their existing fallback. The native cursor, focus outlines and wallet controls are preserved.

Validation: instrumented DOM checks cover target dimensions, percentage/pill corners, stationary anchoring, nested descendants, press/release, immediate retargeting, return to free movement, mark lens handoff, primary fill, wallet/input/disabled exclusions, reset recovery and teardown. Idle anchoring produces no extra layout reads or animation requests. All 27 repository tests and the section navigation/pagination checks pass. These are logic and structural checks; native Safari rendering was not exercised here.
