// Loads the CloakDB engine (crates/cloak-wasm) and exposes one async call.
// The module has no imports: it cannot reach the network, storage or the DOM.

const CANDIDATES = [
  "./pkg/cloak_wasm.wasm",
  "../target/wasm32-unknown-unknown/wasm/cloak_wasm.wasm",
];

export async function loadEngine(source) {
  const instance = await instantiate(source);
  const { memory, cloak_alloc, cloak_call, cloak_free } = instance.exports;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function call(request) {
    const bytes = encoder.encode(JSON.stringify(request));
    const input = cloak_alloc(bytes.length);
    new Uint8Array(memory.buffer, input, bytes.length).set(bytes);
    const packed = cloak_call(input, bytes.length);
    cloak_free(input, bytes.length);
    const ptr = Number(packed >> 32n);
    const len = Number(packed & 0xffffffffn);
    const text = decoder.decode(new Uint8Array(memory.buffer, ptr, len));
    cloak_free(ptr, len);
    const response = JSON.parse(text);
    if (!response.ok) throw new Error(response.error);
    return response.result;
  }

  return { call };
}

async function instantiate(source) {
  if (source instanceof Uint8Array || source instanceof ArrayBuffer) {
    return (await WebAssembly.instantiate(source, {})).instance;
  }
  let lastError;
  for (const url of source ? [source] : CANDIDATES) {
    try {
      const response = await fetch(url);
      if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
      return (await WebAssembly.instantiate(await response.arrayBuffer(), {})).instance;
    } catch (error) {
      lastError = error;
    }
  }
  throw new Error(`Could not load the CloakDB engine. Build it with "cargo studio" and serve the repository over HTTP. (${lastError?.message})`);
}

/** Fresh 256-bit entropy for an ephemeral run key, as hex. */
export function entropy() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

/** Splits COPY text blocks out of a COPY-only or pg_dump stream. */
export function copyBlocks(text, limit = 200) {
  const blocks = [];
  let current = null;
  for (const line of text.split("\n")) {
    if (current) {
      if (line === "\\.") { current = null; continue; }
      current.total += 1;
      if (current.rows.length < limit) current.rows.push(line.replace(/\r$/, "").split("\t").map(unescapeCopy));
      continue;
    }
    const header = /^COPY (.+?) \((.+)\) FROM stdin;\r?$/.exec(line);
    if (header) {
      current = {
        table: header[1].replaceAll('"', ""),
        columns: header[2].split(", ").map(c => c.replaceAll('"', "")),
        rows: [],
        total: 0,
      };
      blocks.push(current);
    }
  }
  return blocks;
}

function unescapeCopy(field) {
  if (field === "\\N") return null;
  return field.replace(/\\(.)/g, (_, c) => ({ t: "\t", n: "\n", r: "\r", b: "\b", f: "\f", v: "\v", "\\": "\\" })[c] ?? c);
}
