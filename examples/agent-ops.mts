// Genesis XVI chain-4 native submitter. Its parent must independently certify the returned hash.
import { readFileSync as read, writeFileSync, existsSync, renameSync } from "node:fs";
import { createPrivateKey, createPublicKey, createHash, sign } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import assert from "node:assert/strict";
const c = JSON.parse(read("mandate.json", "utf8")),
  q = JSON.parse(read(0, "utf8"));
assert(c.pin === q.pin && c.ops.includes(q.op) && q.args.length <= 8);
const port = Number(c.port),
  address = c.address;
assert(Number.isInteger(port) && port > 0 && port <= 65535);
const base = "http://127.0.0.1:" + port + "/v1";
async function rpc(path: string) {
  const res = await fetch(base + path, { redirect: "error", signal: AbortSignal.timeout(5000) });
  assert(res.ok);
  return (await res.json()) as any;
}
const bytes = (...a: Uint8Array[]) => Buffer.concat(a);
function u(n: number) {
  assert(Number.isSafeInteger(n) && n >= 0);
  let b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
}
const hash = (b: Buffer) => createHash("sha3-256").update(b).digest();
function vec(b: Buffer) {
  assert(b.length < 128);
  return bytes(Buffer.from([b.length]), b);
}
function word(s: string) {
  assert(/^[a-f0-9]{64}$/.test(s));
  return Buffer.from(s, "hex");
}
async function make() {
  const account = "/accounts/" + address;
  const head = c.fixture ? { chain_id: 4, ledger_timestamp: 1999999820000000 } : await rpc("");
  assert(head.chain_id === 4 && c.units <= 200000);
  const seq = c.fixture ? 1 : Number((await rpc(account)).sequence_number);
  if (!c.fixture)
    assert(Number(await rpc(account + "/balance/0x1::libra2_coin::Libra2Coin")) >= 100 * c.units + c.floor);
  const key = createPrivateKey({
    key: bytes(Buffer.from("302e020100300506032b657004220420", "hex"), read("secret")),
    format: "der",
    type: "pkcs8",
  });
  const pk = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
  assert("0x" + hash(bytes(pk, Buffer.of(0))).toString("hex") === address && c.target.endsWith("::lot"));
  const args = q.args.map((v: string | number) => vec(typeof v === "number" ? u(v) : vec(word(v))));
  const raw = bytes(
    word(address.slice(2)),
    u(seq),
    Buffer.of(2),
    word(c.target.slice(2, -5)),
    vec(Buffer.from("lot")),
    vec(Buffer.from(q.op)),
    Buffer.of(0, args.length),
    ...args,
    u(c.units),
    u(100),
    u(Math.floor(Number(head.ledger_timestamp) / 1e6) + 180),
    Buffer.of(4),
  );
  const sig = sign(null, bytes(hash(Buffer.from("LIBRA::RawTransaction")), raw), key);
  return bytes(raw, Buffer.of(0), vec(pk), vec(sig));
}
const cached = existsSync("pending.json") ? JSON.parse(read("pending.json", "utf8")) : null;
if (cached) assert.deepEqual(cached.q, q);
const data = cached ? Buffer.from(cached.raw, "hex") : await make();
if (c.fixture) {
  console.log(data.toString("hex"));
  process.exit(0);
}
const id = "0x" + hash(bytes(hash(Buffer.from("LIBRA::Transaction")), Buffer.of(0), data)).toString("hex");
if (!cached) {
  writeFileSync("intent.tmp", JSON.stringify({ q, raw: data.toString("hex") }), { flush: true });
  renameSync("intent.tmp", "pending.json");
}
const res = await fetch(base + "/transactions", {
  method: "POST",
  body: new Uint8Array(data),
  redirect: "error",
  headers: { "Content-Type": "application/x.libra2.signed_transaction+bcs" },
  signal: AbortSignal.timeout(6000),
}).catch(() => null);
if (res?.ok && !q.lost) assert(((await res.json()) as any).hash === id);
if (res && !res.ok) console.error((await res.text()).slice(0, 300));
for (let i = 0; i < 300; i++) {
  const x = await rpc("/transactions/by_hash/" + id).catch(() => null);
  if (typeof x?.success === "boolean") {
    assert(
      x.hash === id &&
        BigInt(x.sender) === BigInt(address) &&
        BigInt(x.sequence_number) === data.readBigUInt64LE(32) &&
        Number(x.gas_used) <= c.units,
    );
    console.log(id);
    process.exit(0);
  }
  await sleep(160);
}
throw Error("unresolved " + id);
