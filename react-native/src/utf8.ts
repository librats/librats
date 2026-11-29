// UTF-8 for channel payloads, which are raw bytes.
//
// Hermes ships TextEncoder but not TextDecoder, so the symmetric pair one would
// reach for does not exist on React Native -- and fails only at runtime, inside a
// message handler. These work everywhere.

// Looked up on globalThis rather than declared: a global declaration here would
// collide with the app's own DOM or React Native typings.
const Encoder = (globalThis as { TextEncoder?: new () => { encode(text: string): Uint8Array } })
  .TextEncoder

/** Encode text as UTF-8, ready for `send()`, `broadcast()` or `publish()`. */
export function encodeUtf8(text: string): ArrayBuffer {
  if (Encoder !== undefined) {
    const bytes = new Encoder().encode(text)
    return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer
  }
  const out: number[] = []
  for (let i = 0; i < text.length; i++) {
    let c = text.charCodeAt(i)
    // A surrogate pair is one code point; a lone surrogate becomes U+FFFD.
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const low = text.charCodeAt(i + 1)
      if (low >= 0xdc00 && low <= 0xdfff) {
        c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00)
        i++
      }
    }
    if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd
    if (c < 0x80) out.push(c)
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f))
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f))
    else {
      out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f))
    }
  }
  return new Uint8Array(out).buffer
}

/**
 * Decode UTF-8 bytes into text. Malformed input -- a truncated sequence, an
 * overlong encoding, a surrogate -- becomes U+FFFD rather than throwing: the
 * bytes came from a peer.
 */
export function decodeUtf8(data: ArrayBuffer | Uint8Array): string {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data)
  const units: number[] = []
  let out = ''
  const flush = () => {
    out += String.fromCharCode.apply(null, units)
    units.length = 0
  }
  let i = 0
  while (i < bytes.length) {
    const b0 = bytes[i]!
    let cp = 0xfffd
    let need = 0
    let min = 0
    if (b0 < 0x80) {
      cp = b0
    } else if (b0 >= 0xc2 && b0 < 0xe0) {
      need = 1; min = 0x80; cp = b0 & 0x1f
    } else if (b0 >= 0xe0 && b0 < 0xf0) {
      need = 2; min = 0x800; cp = b0 & 0x0f
    } else if (b0 >= 0xf0 && b0 < 0xf5) {
      need = 3; min = 0x10000; cp = b0 & 0x07
    }
    i++
    if (need > 0) {
      let ok = i + need <= bytes.length
      for (let k = 0; ok && k < need; k++) {
        const b = bytes[i + k]!
        if ((b & 0xc0) !== 0x80) ok = false
        else cp = (cp << 6) | (b & 0x3f)
      }
      if (ok && cp >= min && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
        i += need
      } else {
        cp = 0xfffd  // resynchronise on the next byte
      }
    }
    if (cp >= 0x10000) {
      cp -= 0x10000
      units.push(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff))
    } else {
      units.push(cp)
    }
    if (units.length >= 8192) flush()  // keep apply() under argument limits
  }
  flush()
  return out
}
