// Only opaque tokens enter browser history. The bounded, tab-local index contains
// read-only destinations; confirmations, form contents and commands are never serialized.
export function walletViewHistory(history, token = () => crypto.randomUUID(), storage, scope = '') {
  const key = 'roundtableWalletView', storeKey = 'roundtable.navigation.v2.' + scope;
  const entries = new Map();
  let current, target, awaiting, rewind, selection, guard, cursor, deferredLeave, shortcut;
  let dispatching = false, blocked = false, suspended = false, backInFlight = false, attempt = 0;
  // A legacy/preview proposal has a hash but no incarnation. Enrich it after a
  // fresh read. Two different known incarnations are different destinations.
  const matches = (a, b) => a === b ||
      (a.startsWith('review:') && b.startsWith('review:') && a.split(':')[1] === b.split(':')[1] &&
       (a.split(':').length === 2 || b.split(':').length === 2));
  const same = (a, b) => a.length === b.length && a.every((s, i) => matches(s, b[i]));
  const at = () => entries.get(history.state?.[key]);
  function parentOf(record) {
    const parent = entries.get(record.parent);
    return parent?.pos === record.pos - 1 ? parent : undefined;
  }
  const equal = (a, b) => a && b && a.owner === b.owner && same(a.steps, b.steps);
  const prefix = (a, b) => a.length <= b.length && a.every((s, i) => matches(s, b[i]));
  const valid = r => r && typeof r.id === 'string' && r.id.length <= 100 &&
      (r.owner === null || typeof r.owner === 'string' && r.owner.length <= 180) &&
      (r.parent === null || typeof r.parent === 'string') && Number.isSafeInteger(r.pos) && r.pos >= 0 &&
      Array.isArray(r.steps) && r.steps.length <= 16 &&
      r.steps.every(s => typeof s === 'string' && s.length <= 220);
  try {
    const raw = storage?.getItem(storeKey);
    if (raw && raw.length < 200000) {
      const saved = JSON.parse(raw);
      if (Array.isArray(saved) && saved.length <= 128)
        for (const record of saved)
          if (valid(record))
            entries.set(record.id, record);
    }
  } catch { /* The in-memory index also works when storage is unavailable. */
  }
  function save(record) {
    entries.set(record.id, record);
    while (entries.size > 128) entries.delete(entries.keys().next().value);
    try {
      storage?.setItem(storeKey, JSON.stringify([...entries.values()]));
    } catch {
    }
  }
  // Safari can refuse a history write while the outgoing document is no longer
  // fully active. Treat it as unavailable navigation, never as a fatal wallet error.
  function historyCall(fn) {
    if (suspended)
      return false;
    try {
      fn();
      return true;
    } catch (error) {
      if (error?.name !== 'SecurityError' && error?.name !== 'QuotaExceededError')
        throw error;
      target = awaiting = guard = rewind = undefined;
      return false;
    }
  }
  function move(delta) {
    return delta !== 0 && historyCall(() => history.go(delta));
  }
  function write(owner, steps, replace) {
    const previous = at();
    const record = {
      id: replace && previous ? previous.id : token(),
      owner,
      steps,
      pos: replace ? previous?.pos ?? 0 : (previous?.pos ?? -1) + 1,
      parent: replace ? previous?.parent ?? null : previous?.id ?? null
    };
    const state = {...history.state, [key]: record.id};
    // Old builds used this separate marker. Only remove it once converted by the renderer.
    if (steps.some(s => s.startsWith('review:')))
      delete state.roundtableProposal;
    if (!historyCall(() => history[replace ? 'replaceState' : 'pushState'](state, '')))
      return;
    cursor = record;
    save(record);
    return record;
  }
  function ancestor(from, wanted) {
    let p = from;
    while (p && p.pos >= wanted.pos) {
      if (p.id === wanted.id)
        return true;
      p = parentOf(p);
    }
    return false;
  }
  function reconcile(old, next) {
    const stored = at();
    if (!stored || !equal(stored, old)) {
      write(next.owner, next.steps, true);
      return;
    }
    // A direct attention link may publish several intermediate frames: closing
    // the source menu, selecting the new owner, then opening its exact payment.
    // They all occupy one child entry of the original list.
    if (shortcut && (stored.id === shortcut.origin || stored.id === shortcut.entry)) {
      const destination = write(next.owner, next.steps, stored.id === shortcut.entry);
      if (destination) shortcut.entry = destination.id;
      if (next.owner?.split(':')[0] === shortcut.table &&
          next.steps.some(step => step.startsWith('review:') || step.startsWith('activity:'))) shortcut = undefined;
      return;
    }
    if (next.owner !== old.owner) {
      const userSwitch = selection && selection === next.owner?.split(':')[0];
      selection = undefined;
      // The chooser/form consumes the visit that opened it. Back from a new
      // wallet must not return to a submitted creation or a stale table picker.
      let base = stored;
      while (base.steps.length) {
        const parent = parentOf(base);
        if (!parent || parent.owner !== old.owner)
          break;
        base = parent;
      }
      if (base.id !== stored.id) {
        rewind = {id: base.id, owner: next.owner, steps: next.steps, switchOwner: !!userSwitch};
        move(base.pos - stored.pos);
      } else
        write(next.owner, next.steps, !userSwitch);
      return;
    }
    let base = stored;
    while (base && !prefix(base.steps, next.steps)) base = parentOf(base);
    if (base && base.owner === next.owner && base.id !== stored.id &&
        (prefix(next.steps, old.steps) || old.steps.includes('space') && next.steps.at(-1) === 'add')) {
      rewind = {id: base.id, owner: next.owner, steps: next.steps};
      move(base.pos - stored.pos);
      return;
    }
    if (!base && prefix(next.steps, old.steps)) {
      // A legacy or evicted parent cannot tell us which previous website to traverse.
      write(next.owner, next.steps, true);
      return;
    }
    // Two presentations of a payment (draft -> published -> confirmed) are one visit.
    if (old.steps.at(-1)?.startsWith('review:') &&
        next.steps.at(-1) === 'activity:' + old.steps.at(-1).split(':')[1]) {
      write(next.owner, next.steps, true);
      return;
    }
    // Build parents for a deep menu opened directly from a shortcut.
    if (prefix(old.steps, next.steps)) {
      for (let n = old.steps.length + 1; n <= next.steps.length; n++)
        write(next.owner, next.steps.slice(0, n), false);
    } else
      write(next.owner, next.steps, false);
  }
  function fallback() {
    target = awaiting = undefined;
    if (current)
      write(current.owner, current.steps, true);
  }
  function drive() {
    if (!current || !target || guard)
      return;
    if (current.owner === target.owner && target.steps.at(-1)?.startsWith('review:') &&
        (current.steps.at(-1) === 'activity:' + target.steps.at(-1).split(':')[1] ||
         target.steps.at(-1).split(':').length === 2 &&
             current.steps.at(-1)?.startsWith(target.steps.at(-1) + ':'))) {
      fallback();
      return;
    }
    if (equal(current, target)) {
      cursor = target;
      target = awaiting = selection = undefined;
      return;
    }
    if (awaiting && equal(awaiting, current))
      return;
    awaiting = current;
    attempt++;
    let accepted;
    dispatching = true;
    try {
      if (current.owner !== target.owner) {
        accepted = target.owner && current.dispatch('select', target.owner);
      } else {
        let n = 0;
        while (n < current.steps.length && n < target.steps.length && matches(current.steps[n], target.steps[n])) n++;
        accepted = n < current.steps.length ? current.dispatch('back', current.steps.at(-1)) :
                                              current.dispatch('open', target.steps[n]);
      }
    } finally {
      dispatching = false;
    }
    if (accepted === false || accepted === null)
      fallback();
  }
  return {
    observe(owner, route, dispatch) {
      const steps = route ? route.split('/') : [];
      const old = current;
      current = {owner, steps, dispatch};
      if (!old) {
        const saved = at();
        if (saved) {
          cursor = target = saved;
          drive();
        } else {
          const legacy = history.state?.roundtableProposal;
          if (owner && !steps.length && typeof legacy === 'string' && /^[0-9a-f]{64}$/.test(legacy)) {
            target = write(owner, ['review:' + legacy], true);
            drive();
            return;
          }
          write(owner, [], true);
          for (let n = 1; n <= steps.length; n++) write(owner, steps.slice(0, n), false);
        }
        return;
      }
      if (deferredLeave && !equal(deferredLeave.from, current)) {
        const {from, wanted} = deferredLeave;
        deferredLeave = undefined;
        if (at()?.id === from.id && move(wanted.pos - from.pos)) return;
      }
      if (suspended || guard || rewind)
        return;
      if (target) {
        drive();
        return;
      }
      if (!equal(old, current))
        reconcile(old, current);
      else if (old.steps.join('/') !== route && current.steps.length)
        write(owner, steps, true);
    },
    update(owner, route, blocked, dispatch) {
      if (guard)
        current = {owner, steps: route ? route.split('/') : [], dispatch};
      this.guarded(blocked);
      this.observe(owner, route, dispatch);
    },
    // An acknowledgement can precede an asynchronous view update. Only normalize
    // the exact outstanding attempt when both the host and renderer have settled.
    get attempt() {
      return target && awaiting ? attempt : 0;
    },
    expire(n) {
      if (n && attempt === n && target && awaiting && !blocked)
        fallback();
    },
    get readyToPaint() {
      return !!current && !target && !rewind;
    },
    entryFor(owner, route) {
      const entry = at();
      return !target && !rewind && !guard && entry?.owner === owner && entry.steps.join('/') === route ?
          entry.id :
          null;
    },
    readScroll(id) {
      const value = entries.get(id)?.scroll;
      return typeof value === 'string' ? value : null;
    },
    saveScroll(id, value) {
      const entry = entries.get(id);
      if (entry && entry.scroll !== value && /^\d{1,7}:\d{1,7}:\d{1,7}:(?:[a-f0-9]{64})?$/.test(value)) {
        entry.scroll = value;
        save(entry);
      }
    },
    wants(owner, step, n) {
      return n === attempt && target?.owner === owner && target.steps.includes(step);
    },
    get restoringView() {
      return !!at()?.steps.length;
    },
    suspend() {
      suspended = true;
      backInFlight = false;
    },
    resume() {
      if (suspended) {
        suspended = false;
        if (current && !guard && !rewind)
          this.traverse();
      }
    },
    followPayment(table) {
      if (!dispatching && !target && at()) shortcut = {table, origin: at().id};
    },
    selecting(id) {
      selection = id;
    },
    resolveLeave(leave) {
      if (guard)
        guard.leave = leave;
    },
    unavailable() {
      if (target)
        fallback();
    },
    interaction() {
      if (!blocked) shortcut = undefined;
      deferredLeave = undefined;
      if (!guard && !rewind && target)
        fallback();
    },
    backFrom(step) {
      if (backInFlight && !dispatching)
        return true;
      const here = at();
      if (dispatching || blocked || target || rewind || !here || !parentOf(here) || !equal(here, current) ||
          (step && !here.steps.at(-1)?.startsWith(step)))
        return false;
      backInFlight = move(-1);
      return backInFlight;
    },
    guarded(value) {
      blocked = value;
      if (blocked && !guard && target && cursor && at() &&
          (ancestor(cursor, at()) || ancestor(at(), cursor))) {
        guard = {from: cursor, wanted: target, leave: false};
        target = awaiting = undefined;
        move(cursor.pos - at().pos);
      } else if (!blocked && guard && at()?.id === guard.from.id) {
        const {from, wanted, leave} = guard;
        guard = undefined;
        if (current && !equal(from, current)) {
          if (leave && wanted && wanted.pos !== from.pos)
            move(wanted.pos - from.pos);
          else
            reconcile(from, current);
        } else if (leave && wanted) {
          // Native removal may finish after the leave prompt has already closed.
          // Wait for its accepted destination. A fresh gesture supersedes it.
          deferredLeave = {from, wanted};
        }
      }
    },
    traverse() {
      shortcut = undefined;
      deferredLeave = undefined;
      backInFlight = false;
      const saved = at();
      if (!current || suspended)
        return false;
      if (blocked && !guard && saved && cursor && saved.id !== cursor.id &&
          (ancestor(cursor, saved) || ancestor(saved, cursor))) {
        guard = {from: cursor, wanted: saved, leave: false};
        move(cursor.pos - saved.pos);
        current.dispatch('cancelguard', '');
        return true;
      }
      if (guard) {
        if (saved?.id === guard.from.id) {
          cursor = saved;
          if (!blocked)
            this.guarded(false);
          return true;
        }
        if (saved && (ancestor(guard.from, saved) || ancestor(saved, guard.from))) {
          move(guard.from.pos - saved.pos);
          if (blocked)
            current.dispatch('cancelguard', '');
        }
        return true;
      }
      if (rewind) {
        const desired = rewind;
        rewind = undefined;
        if (saved?.id === desired.id) {
          cursor = saved;
          if (!equal(desired, current)) {
            reconcile(saved, current);
            return true;
          }
          if (Object.hasOwn(desired, 'switchOwner')) {
            write(desired.owner, desired.steps, !desired.switchOwner);
            return true;
          }
          for (let n = saved.steps.length + 1; n <= desired.steps.length; n++)
            write(desired.owner, desired.steps.slice(0, n), false);
          return true;
        }
      }
      if (!saved) {
        if (history.state?.[key])
          fallback();
        return false;
      }
      if (!target && !awaiting && !cursor)
        cursor = saved;
      target = saved;
      awaiting = undefined;
      drive();
      return true;
    },
    get active() {
      return !!at();
    },
    get pending() {
      return !!target;
    },
  };
}
