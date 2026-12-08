// Plays a looping use-case scene. A timeline of [milliseconds, action] steps
// runs on a clock that only advances while the scene is on screen and not
// paused; a step with no action ends the loop. The scene restarts each time it
// comes back into view. With reduced motion it waits on the static HTML frame
// until the reader presses play. The root carries data-scene-paused while the
// clock is stopped, so ambient CSS animation can stop with it.
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
const easeOut = progress => 1 - (1 - progress) ** 3;

export function loopScene(root, toggle) {
  let timeline = [];
  let reset = () => {};
  let clock = 0;
  let step = 0;
  let frame = 0;
  let last = 0;
  let visible = false;
  let paused = reducedMotion.matches;
  let started = false;
  const tweens = new Set();

  function restart() {
    tweens.clear();
    clock = 0;
    step = 0;
    reset();
  }

  // Run every step up to the given time, each at its own moment, so tweens a
  // step starts are timed from that step.
  function advance(to) {
    while (step < timeline.length && timeline[step][0] <= to) {
      const [at, action] = timeline[step++];
      clock = at;
      if (!action) {
        restart();
        return;
      }
      action();
    }
    clock = to;
    for (const tween of tweens) {
      const progress = Math.min((clock - tween.start) / tween.duration, 1);
      tween.apply(tween.ease(progress));
      if (progress === 1) tweens.delete(tween);
    }
  }

  function tick(now) {
    advance(clock + (last ? Math.min(now - last, 64) : 16));
    last = now;
    frame = requestAnimationFrame(tick);
  }

  function update() {
    const running = visible && !paused && !document.hidden;
    if (running && !frame) {
      started = true;
      last = 0;
      frame = requestAnimationFrame(tick);
    } else if (!running && frame) {
      cancelAnimationFrame(frame);
      frame = 0;
    }
    root.toggleAttribute('data-scene-paused', !running);
    toggle.toggleAttribute('data-paused', paused);
    toggle.setAttribute('aria-label', paused ? 'Play animation' : 'Pause animation');
  }

  return {
    get paused() {
      return paused;
    },
    // Eases apply(progress) from 0 to 1 over the duration, on the scene's clock.
    tween(duration, apply, ease = easeOut) {
      tweens.add({ start: clock, duration, apply, ease });
    },
    // Rebuilds the scene as it stands at the given time.
    seek(to) {
      restart();
      advance(to);
      started = true;
    },
    play(steps, onReset) {
      timeline = steps;
      reset = onReset;
      toggle.addEventListener('click', () => {
        paused = !paused;
        if (!paused && !started) restart();
        update();
      });
      new IntersectionObserver(([entry]) => {
        const wasVisible = visible;
        visible = entry.isIntersecting;
        if (visible && !wasVisible && started && !paused) restart();
        update();
      }).observe(root);
      document.addEventListener('visibilitychange', update);
      if (!paused) restart();
      toggle.hidden = false;
      update();
    },
  };
}
