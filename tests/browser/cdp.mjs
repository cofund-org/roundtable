// Minimal Chrome DevTools Protocol client for the local regtest flows.
// `onEvent`, if given, receives each protocol event (a message without an id).
export async function connect(target, onEvent) {
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });
  let next = 1;
  const pending = new Map();
  socket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.id === undefined) return void onEvent?.(message);
    const call = pending.get(message.id);
    if (!call) return;
    pending.delete(message.id);
    if (message.error) call.reject(Error(message.error.message));
    else call.resolve(message.result);
  });
  socket.addEventListener("close", () => {
    for (const call of pending.values())
      call.reject(Error("Chrome connection closed"));
    pending.clear();
  });
  function cmd(method, params = {}) {
    if (socket.readyState !== WebSocket.OPEN)
      return Promise.reject(Error("Chrome connection closed"));
    return new Promise((resolve, reject) => {
      const id = next++;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    });
  }
  async function evaluate(expression) {
    const result = await cmd("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (result.exceptionDetails) {
      const detail = result.exceptionDetails.exception;
      const reason =
        detail?.description?.split("\n")[0] || result.exceptionDetails.text;
      throw Error(reason.slice(0, 160));
    }
    return result.result.value;
  }
  return { cmd, eval: evaluate, close: () => socket.close() };
}
