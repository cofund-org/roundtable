// Wheel bursts and animation duration are independent. A new flick may arrive
// before the previous section transition finishes, and must still be accepted.
export function createWheelIntent() {
  let lastTime = -Infinity, direction = 0, travel = 0, fired = false;
  let peak = 0, reverseTravel = 0, firedAt = -Infinity;
  let tailSince = null, tailCount = 0, recent = [], candidate = null;
  function reset(nextDirection) {
    direction = nextDirection; travel = 0; fired = false; peak = 0;
    reverseTravel = 0; tailSince = null; tailCount = 0; recent = []; candidate = null;
  }
  return function push(delta, time) {
    const magnitude = Math.abs(delta), nextDirection = Math.sign(delta);
    if (!Number.isFinite(delta) || !Number.isFinite(time)) return 0;
    const quiet = time - lastTime > 180;
    lastTime = time;
    if (magnitude < .25) return 0;
    if (quiet || (!fired && nextDirection !== direction)) reset(nextDirection);
    if (fired) {
      if (nextDirection !== direction) {
        candidate = null; reverseTravel += magnitude;
        if (reverseTravel < 32) return 0;
        reset(nextDirection); fired = true; firedAt = time; peak = magnitude;
        return direction;
      }
      reverseTravel = 0;
      if (candidate) {
        if (time - candidate.time <= 80 && magnitude >= Math.max(8, candidate.baseline * 1.5)) {
          candidate.travel += magnitude;
          if (candidate.travel >= 32) {
            const newPeak = Math.max(candidate.peak, magnitude);
            reset(direction); fired = true; firedAt = time; peak = newPeak;
            return direction;
          }
          return 0;
        }
        candidate = null;
      }
      recent = recent.filter(sample => time - sample.time <= 80);
      const baseline = Math.max(1, recent.reduce((sum, sample) => sum + sample.magnitude, 0) / Math.max(1, recent.length));
      if (time - firedAt >= 180 && tailSince !== null && time - tailSince >= 60 && tailCount >= 3
        && magnitude >= Math.max(12, baseline * 2.5)) {
        candidate = {time, baseline, travel:magnitude, peak:magnitude};
        return 0;
      }
      if (magnitude <= Math.max(6, peak * .25)) { tailSince ??= time; tailCount++; }
      else { tailSince = null; tailCount = 0; }
      recent.push({time, magnitude});
      return 0;
    }
    peak = Math.max(peak, magnitude);
    travel += magnitude;
    if (travel < 32) return 0;
    fired = true; firedAt = time;
    return direction;
  };
}
