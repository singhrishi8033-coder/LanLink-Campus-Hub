/**
 * Minimal 100% offline ISO/IEC 18004 QR Code Generator (Byte Mode, Level L, Version 4 — up to 78 bytes).
 * Zero external dependencies. Renders crisp scannable QR codes onto any HTML5 <canvas>.
 */
(function (global) {
  // GF(256) tables with primitive polynomial 0x11D
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return EXP[LOG[a] + LOG[b]];
  }

  function rsGenerator(ecCount) {
    let poly = [1];
    for (let i = 0; i < ecCount; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsEncode(data, ecCount) {
    const gen = rsGenerator(ecCount);
    const rem = new Uint8Array(ecCount);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      for (let j = 0; j < ecCount - 1; j++) rem[j] = rem[j + 1];
      rem[ecCount - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < ecCount; j++) {
          rem[j] ^= gfMul(gen[j + 1], factor);
        }
      }
    }
    return rem;
  }

  // Version 4-L: size 33x33, 80 data codewords, 20 EC codewords (1 block), max 78 UTF-8 bytes
  function makeQrMatrix(text) {
    const SIZE = 33;
    const DATA_CW = 80;
    const EC_CW = 20;
    const bytes = new TextEncoder().encode(text.slice(0, 78));

    // Bit buffer
    const bits = [];
    function pushBits(val, len) {
      for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
    }
    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, 8);
    for (let b of bytes) pushBits(b, 8);
    // Terminator
    const maxBits = DATA_CW * 8;
    for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    const data = new Uint8Array(DATA_CW);
    for (let i = 0; i < bits.length / 8; i++) {
      let v = 0;
      for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
      data[i] = v;
    }
    const padBytes = [0xec, 0x11];
    for (let i = bits.length / 8, p = 0; i < DATA_CW; i++, p ^= 1) {
      data[i] = padBytes[p];
    }

    const ec = rsEncode(data, EC_CW);
    const codewords = new Uint8Array(DATA_CW + EC_CW);
    codewords.set(data, 0);
    codewords.set(ec, DATA_CW);

    const mat = Array.from({ length: SIZE }, () => new Int8Array(SIZE)); // 0=empty, 1=dark, -1=light
    const isFunc = Array.from({ length: SIZE }, () => new Uint8Array(SIZE));

    function setMod(r, c, dark, func) {
      if (r < 0 || r >= SIZE || c < 0 || c >= SIZE) return;
      mat[r][c] = dark ? 1 : -1;
      if (func) isFunc[r][c] = 1;
    }

    // Finder patterns + separators
    function drawFinder(tr, tc) {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const rr = tr + r, cc = tc + c;
          if (rr < 0 || rr >= SIZE || cc < 0 || cc >= SIZE) continue;
          const on = (r >= 0 && r <= 6 && c >= 0 && c <= 6) &&
            (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
          setMod(rr, cc, on, true);
        }
      }
    }
    drawFinder(0, 0);
    drawFinder(0, SIZE - 7);
    drawFinder(SIZE - 7, 0);

    // Alignment pattern for Version 4 at (26, 26)
    for (let r = -2; r <= 2; r++) {
      for (let c = -2; c <= 2; c++) {
        const on = Math.max(Math.abs(r), Math.abs(c)) !== 1;
        setMod(26 + r, 26 + c, on, true);
      }
    }

    // Timing patterns
    for (let i = 8; i < SIZE - 8; i++) {
      setMod(6, i, i % 2 === 0, true);
      setMod(i, 6, i % 2 === 0, true);
    }

    // Dark module & reserve format info areas
    setMod(SIZE - 8, 8, true, true);
    for (let i = 0; i < 9; i++) {
      if (i !== 6) { isFunc[8][i] = 1; isFunc[i][8] = 1; }
    }
    for (let i = 0; i < 8; i++) {
      isFunc[8][SIZE - 1 - i] = 1;
      isFunc[SIZE - 1 - i][8] = 1;
    }

    // Place data bits (mask 0: (r + c) % 2 === 0)
    const allBits = [];
    for (let cw of codewords) {
      for (let b = 7; b >= 0; b--) allBits.push((cw >> b) & 1);
    }
    // 7 remainder bits for Version 4
    for (let i = 0; i < 7; i++) allBits.push(0);

    let bitIdx = 0;
    let upward = true;
    for (let col = SIZE - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      for (let step = 0; step < SIZE; step++) {
        const row = upward ? (SIZE - 1 - step) : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = col - dx;
          if (!isFunc[row][c]) {
            const bit = bitIdx < allBits.length ? allBits[bitIdx++] : 0;
            const masked = bit ^ (((row + c) % 2 === 0) ? 1 : 0);
            setMod(row, c, masked === 1, false);
          }
        }
      }
      upward = !upward;
    }

    // Format info for Level L (01) + Mask 0 (000) -> 15-bit BCH + XOR 0x5412 = 0x77C4
    const fmt = 0x77c4;
    const fbits = [];
    for (let i = 14; i >= 0; i--) fbits.push((fmt >> i) & 1);

    // Top-left format placement
    const rowCoords = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8];
    const colCoords = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0];
    for (let i = 0; i < 15; i++) {
      setMod(rowCoords[i], colCoords[i], fbits[14 - i] === 1, true);
    }
    // Top-right & bottom-left format placement
    for (let i = 0; i < 8; i++) {
      setMod(8, SIZE - 1 - i, fbits[i] === 1, true);
    }
    for (let i = 0; i < 7; i++) {
      setMod(SIZE - 7 + i, 8, fbits[8 + i] === 1, true);
    }

    return mat;
  }

  global.LanLinkQR = {
    renderToCanvas: function (canvas, text) {
      const mat = makeQrMatrix(text);
      const n = mat.length;
      const quiet = 4;
      const scale = Math.max(4, Math.floor(canvas.width / (n + quiet * 2)));
      const dim = (n + quiet * 2) * scale;
      canvas.width = dim;
      canvas.height = dim;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, dim, dim);
      ctx.fillStyle = "#0f172a";
      for (let r = 0; r < n; r++) {
        for (let c = 0; c < n; c++) {
          if (mat[r][c] === 1) {
            ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
          }
        }
      }
    }
  };
})(window);
