// SPDX-License-Identifier: Apache-2.0
// ALink 0.5, 0.6 and 0.7 AgentExchange profile. Node 22, no dependency on the Python or Rust codecs.
import { createServer, connect, type TLSSocket } from "node:tls";
import { X509Certificate, createHash, createPublicKey, createPrivateKey, sign, verify, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const [, , path, port, peer] = process.argv;
const read = (file: string) => readFileSync(path + "/" + file);
const { actor, domain, peers, alink: version = "0.5.0" } = JSON.parse(read("config.json").toString());
assert(version === "0.5.0" || version === "0.6.0" || version === "0.7.0", "unsupported ALink profile");
const now = () => Math.floor(Date.now() / 1000);
const hash = (data: Buffer | string) => createHash("sha256").update(data).digest("hex");
function canonical(v: any, d = 0): string {
  assert(d <= 32);
  if (Array.isArray(v)) return "[" + v.map((x) => canonical(x, d + 1)).join(",") + "]";
  if (v && typeof v === "object")
    return (
      "{" +
      Object.keys(v)
        .sort()
        .map((k) => canonical(k, d + 1) + ":" + canonical(v[k], d + 1))
        .join(",") +
      "}"
    );
  assert(typeof v === "string" ? /^[ -~]*$/.test(v) : Number.isSafeInteger(v) && v >= 0);
  return JSON.stringify(v);
}
const key = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), read("signer")]),
  type: "pkcs8",
  format: "der",
});
function packet(body: any) {
  return { body, signature: sign(null, Buffer.from(canonical(body)), key).toString("hex") };
}
const opts = {
  cert: read("certificate.pem"),
  key: read("tls.pem"),
  ca: new X509Certificate(read("ca.der")).toString(),
  minVersion: "TLSv1.3" as const,
  rejectUnauthorized: true,
};
async function receive(s: TLSSocket) {
  s.setTimeout(48000, () => s.destroy());
  let raw = Buffer.alloc(0);
  for await (const chunk of s.iterator({ destroyOnReturn: false })) {
    assert(raw.length + chunk.length <= 65536);
    raw = Buffer.concat([raw, chunk]);
    if (!raw.includes(10)) continue;
    const msg = JSON.parse(raw.toString());
    assert(raw.equals(Buffer.from(canonical(msg) + "\n")));
    const { body: b, signature } = msg;
    assert(Object.keys(msg).length === 2 && typeof signature === "string" && /^[a-f0-9]{128}$/.test(signature));
    assert(typeof b.actor === "string" && Object.hasOwn(peers, b.actor));
    const p = peers[b.actor];
    assert(s.authorized && p.cert === hash(s.getPeerCertificate().raw));
    const pk = createPublicKey({
      key: Buffer.from("302a300506032b6570032100" + p.key, "hex"),
      type: "spki",
      format: "der",
    });
    assert(verify(null, Buffer.from(canonical(b)), pk, Buffer.from(signature, "hex")));
    assert(
      b.domain === domain &&
        b.version === version &&
        Number.isSafeInteger(b.expires) &&
        b.expires > now() &&
        b.expires <= now() + 120,
    );
    return msg;
  }
  throw Error("incomplete");
}

import { createInterface } from "node:readline";
const input = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
async function next() {
  const line = (await input.next()).value;
  assert(line && line.length < 65536);
  const value = JSON.parse(line);
  assert(canonical(value) === line);
  return value;
}
if (peer) {
  const [method, params] = await next();
  const req = packet({
    actor,
    domain,
    method,
    params,
    to: peer,
    id: randomBytes(16).toString("hex"),
    expires: now() + 120,
    version,
  });
  const s = connect({ ...opts, host: "127.0.0.1", servername: "localhost", port: Number(port) }, () => {
    assert(hash(s.getPeerCertificate().raw) === peers[peer].cert);
    const frame = canonical(req);
    assert(frame.length < 65536);
    s.write(frame + "\n");
  });
  try {
    const reply = await receive(s);
    const b = reply.body;
    assert(
      Object.keys(b).length === 6 &&
        b.actor === peer &&
        b.expires === req.body.expires &&
        b.request === hash(canonical(req)),
    );
    console.log(canonical([req, reply]));
  } finally {
    s.destroy();
  }
} else {
  const server = createServer({ ...opts, requestCert: true, handshakeTimeout: 5000 }, async (s) => {
    s.on("error", () => s.destroy());
    try {
      const req = await receive(s);
      const b = req.body;
      assert(Object.keys(b).length === 8 && b.to === actor && typeof b.id === "string" && /^[0-9a-f]{32}$/.test(b.id));
      console.log(canonical(req));
      const result = await next();
      const frame = canonical(
        packet({ actor, domain, version, expires: b.expires, request: hash(canonical(req)), result }),
      );
      assert(frame.length < 65536);
      s.end(frame + "\n");
    } catch {
      s.destroy();
    }
  });
  server.maxConnections = 1;
  server.listen(Number(port), "127.0.0.1", () => console.log("READY"));
}
