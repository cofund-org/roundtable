// Keep downloading and compiling in parallel. An HTTP Response can attach a
// persistent native-code cache to the stream. Chrome rewrites that cache as
// more wallet functions are optimized, even hours after the page opened.
export async function instantiateWalletWasm(source, ...compileArgs) {
  const response = await source;
  if (!response.ok || response.headers.get('Content-Type') !== 'application/wasm') {
    return WebAssembly.instantiateStreaming(response, ...compileArgs);
  }
  const stream = new Response(response.body, {
    headers: response.headers,
    status: response.status,
    statusText: response.statusText,
  });
  return WebAssembly.instantiateStreaming(stream, ...compileArgs);
}
