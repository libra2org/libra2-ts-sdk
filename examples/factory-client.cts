/** Private chain 4 only. This process constructs, signs and submits its own packet. */
import { readFileSync, writeFileSync, closeSync, openSync, fsyncSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519";
const sdk = require("../dist/common/index.js");
const root = process.argv[2];
const exe = join(process.env.BIN!, "factory");
const get = (name: string) => JSON.parse(readFileSync(join(root, name), "utf8"));
const encode = (data: unknown) => Buffer.from(JSON.stringify(data));
function hash(tag: string, data: unknown) {
  return createHash("sha256")
    .update("LIBRA2/030/" + tag)
    .update(Buffer.from([0]))
    .update(encode(data))
    .digest();
}
const bytes = (value: string) => Buffer.from(value, "hex");
function watch() {
  return JSON.parse(execFileSync(exe, ["watch", root], { encoding: "utf8" }).trim().split("\n").pop()!);
}
async function run() {
  const conf = get("deployment.json"),
    pin = get("pin.json"),
    role = get("role.json");
  assert.equal(pin, hash("deployment", conf.anchor).toString("hex"));
  assert.equal(conf.anchor.chain, 4);
  assert(/^127\.0\.0\.1:\d+$/.test(conf.api));
  const [b, now] = watch();
  assert.equal(b.deployment, pin);
  const { actor, payer, until, action, endorsements } = get("proposal.json");
  assert(
    Number.isInteger(actor) &&
      actor >= 0 &&
      actor < b.members.length &&
      Number.isInteger(payer) &&
      payer >= 0 &&
      payer < 3,
  );
  const member = b.members[actor],
    rev = b.rev + 1,
    seq = b.sequence[payer];
  const family = b.members.filter((m: { root: number }) => m.root === member.root);
  const total = (field: string) => family.reduce((sum: number, m: Record<string, number>) => sum + m[field], 0);
  assert(rev <= 512 && member.calls < 500 && total("calls") < 700);
  assert(payer === role.id && member.status === "active" && rev <= member.until);
  assert(until > now && until <= now + 30000000 && Object.keys(action).length === 1);
  const command = [pin, rev, actor, member.generation, payer, until, action];
  const secret = readFileSync(join(root, "keys"));
  let keyName: string;
  if (action.Open) {
    const [q, auth, task] = action.Open,
      provider = b.members[q[4]];
    assert(
      q.length === 12 &&
        Number.isInteger(q[4]) &&
        provider.root !== member.root &&
        provider.status === "active" &&
        provider.until >= rev &&
        provider.sales < 150,
    );
    assert([0, 1, 2].includes(q[11]) && q[8] > 0 && q[8] < q[7] && !b.paid.includes(q[6]) && b.consumed.length < 32);
    assert(Number(execFileSync(exe, ["check", root], { input: encode([task, action.Open[3]]) })) === q[7]);
    assert(q[9] + member.spent <= 1350 && q[9] + total("spent") <= 1800);
    assert(!b.active && q[0] === pin && q[1] === "sheet.layout.v1" && q[3] === actor);
    assert(provider.generation === q[5] && q[6] === hash("task", task).toString("hex") && q[10] === until);
    assert(ed25519.verify(bytes(auth), hash("quote", q), bytes(provider.work)));
    const price = q[9];
    assert(price > 0 && price <= Math.min(12, b.cash[actor], 8 * (q[7] - q[8])) && !b.consumed.includes(q[2]));
    b.income = Math.min(price, b.retained[actor]);
    b.escrow = price;
    b.cash[actor] -= price;
    b.retained[actor] -= b.income;
    b.active = q;
    b.consumed.push(q[2]);
    member.spent += price;
    member.buys++;
    keyName = "buy";
  } else {
    const q = b.active,
      [op, t, plan] = action.Deliver;
    assert(q[4] === actor && q[10] === until && hash("quote", q).toString("hex") === op);
    assert(q[6] === hash("task", t).toString("hex") && plan.length === t[2].length && plan.length <= 48);
    const n = Number(execFileSync(exe, ["check", root], { input: encode([t, plan]) }));
    assert(n > 0 && n <= q[8]);
    b.cash[actor] += b.escrow;
    b.retained[actor] += b.escrow;
    member.sales++;
    b.escrow = 0;
    b.income = 0;
    b.paid.push(q[6]);
    b.active = null;
    keyName = "work";
  }
  const msg = hash("intent", command);
  const start = keyName === "work" ? 64 : 0;
  assert(actor === payer || (keyName === "buy" && endorsements.length === 1));
  const signature =
    actor === payer ? Buffer.from(ed25519.sign(msg, secret.subarray(start, start + 32))) : bytes(endorsements[0]);
  assert(ed25519.verify(signature, msg, bytes(member[keyName])));
  b.rev = rev;
  member.calls++;
  b.sequence[payer]++;
  const v = sdk.MoveVector;
  const args = [
    new sdk.U64(BigInt(rev)),
    v.U8(encode([command, [signature.toString("hex")]])),
    v.U8(Buffer.concat([Buffer.from("L2-FACTORY-030"), encode(b)])),
    v.U64(b.cash),
    v.U64(b.retained),
    new sdk.U64(BigInt(b.escrow)),
  ];
  const payload = new sdk.TransactionPayloadEntryFunction(sdk.EntryFunction.build("0x1::genesis_v2", "step", [], args));
  const gas = secret.subarray(128),
    pub = ed25519.getPublicKey(gas);
  assert.equal(
    createHash("sha3-256")
      .update(pub)
      .update(Buffer.from([0]))
      .digest("hex"),
    b.gas[payer],
  );
  const tx = new sdk.RawTransaction(
    sdk.AccountAddress.fromString("0x" + b.gas[payer]),
    BigInt(seq),
    payload,
    200000n,
    100n,
    BigInt(Math.floor(now / 1e6) + 120),
    new sdk.ChainId(4),
  );
  const a = new sdk.TransactionAuthenticatorEd25519(
    new sdk.Ed25519PublicKey(pub),
    new sdk.Ed25519Signature(ed25519.sign(sdk.genesisNativeMessage(tx), gas)),
  );
  const data = Buffer.from(new sdk.SignedTransaction(tx, a).bcsToBytes());
  const domain = createHash("sha3-256").update("LIBRA::Transaction").digest();
  const id =
    "0x" +
    createHash("sha3-256")
      .update(domain)
      .update(Buffer.from([0]))
      .update(data)
      .digest("hex");
  const file = openSync(join(root, "signed-" + rev + ".bcs"), "wx", 0o600);
  writeFileSync(file, data);
  fsyncSync(file);
  closeSync(file);
  writeFileSync(join(root, "../public/tx-" + rev + ".json"), encode([payer, id]));
  const res = await fetch("http://" + conf.api + "/v1/transactions", {
    method: "POST",
    body: data,
    headers: { "Content-Type": "application/x.libra2.signed_transaction+bcs" },
    redirect: "error",
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) throw Error((await res.text()).slice(0, 220));
  await res.body?.cancel();
  for (let k = 0; k < 80; k++) {
    await new Promise((resolve) => setTimeout(resolve, 120));
    const [observed, , version] = watch();
    if (observed.rev === rev) {
      assert.deepEqual(observed, b);
      console.log(id, version);
      return;
    }
  }
  throw Error("indeterminate submission");
}
run().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
