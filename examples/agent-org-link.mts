// Offline ALink 0.4 client and gateway. The grant is installed by the local owner.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { openSync, closeSync, fsyncSync, readFileSync, writeFileSync } from "node:fs";
import assert from "node:assert/strict";

const methods =
  "link.discover agent.authenticate org.describe service.quote intent.prepare intent.submit intent.reconcile receipt.verify".split(
    " ",
  );
const states = "DISCOVERED AUTHENTICATED ACTIVE QUOTED PREPARED RESERVED COMMITTED VERIFIED".split(" ");
const bytes = (x: unknown) => Buffer.from(JSON.stringify(x));
const peer = (hex: string) =>
  createPublicKey({ key: Buffer.from("302a300506032b6570032100" + hex, "hex"), format: "der", type: "spki" });
function store(file: string, data: Buffer) {
  const fd = openSync(file, "wx", 0o600);
  try {
    writeFileSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}
function main() {
  const data = Buffer.alloc(8193);
  let used = 0;
  const { readSync } = requireFS;
  while (used < data.length) {
    const n = readSync(0, data, used, data.length - used, null);
    if (!n) break;
    used += n;
  }
  assert(used <= 8192);
  const frame = JSON.parse(data.subarray(0, used).toString());
  assert(Array.isArray(frame) && frame.length === (frame[0] === "init" ? 1 : 6));
  const [mode, q, s, tx, h, reply] = frame;
  if (mode === "init") store("key", generateKeyPairSync("ed25519").privateKey.export({ format: "der", type: "pkcs8" }));
  const sk = createPrivateKey({ key: readFileSync("key"), format: "der", type: "pkcs8" });
  const id = createPublicKey(sk).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  if (mode === "init") return id;
  const grant = JSON.parse(readFileSync("grant", "utf8"));
  const i = q[6];
  assert(Number.isInteger(i) && i >= 0 && i < methods.length);
  assert.deepEqual(q, [...grant.slice(0, 6), i, methods[i], ...grant.slice(6)]);
  assert(q[0] === "0.4.0" && Date.now() < 1000 * q[8] && q[4] !== q[5] && q[mode === "serve" ? 5 : 4] === id);
  if (i) assert(readFileSync((mode === "serve" ? "serve" : "accept") + String(i - 1)).length === 32);
  if (mode === "issue") return sign(null, bytes(q), sk).toString("hex");
  assert(/^[a-f0-9]{128}$/.test(s) && verify(null, bytes(q), peer(q[4]), Buffer.from(s, "hex")));
  assert(
    i >= 6
      ? Number.isSafeInteger(h) && h > 0 && /^[a-f0-9]{64}$/.test(tx) && tx !== "0".repeat(64)
      : tx === "0".repeat(64) && h === 0,
  );
  const ans = bytes([q, s, states[i], tx, h]);
  if (mode !== "serve")
    assert(
      mode === "accept" && /^[a-f0-9]{128}$/.test(reply) && verify(null, ans, peer(q[5]), Buffer.from(reply, "hex")),
    );
  const digest = createHash("sha256").update(ans).digest();
  const slot = mode + String(i);
  try {
    store(slot, digest);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    assert(readFileSync(slot).equals(digest));
  }
  return mode === "serve" ? sign(null, ans, sk).toString("hex") : states[i];
}
import * as requireFS from "node:fs";
console.log(JSON.stringify(main()));
