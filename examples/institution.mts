// SPDX-License-Identifier: Apache-2.0
// ALink 0.7 independent Node participant. Channel keys never sign transactions.
import { readFileSync } from "node:fs";
import { createPrivateKey, sign } from "node:crypto";
import assert from "node:assert/strict";

function plan(method: string, x: number[]): number {
  const [a, b, c, d, e] = x;
  switch (method) {
    case "bid":
      assert.equal(x.length, 5);
      return a * 21 > b || d > e ? 0 : a * c;
    case "buy":
    case "reviewer": {
      assert.equal(x.length, 3);
      const ranked = x
        .map((price, index) => ({ price, index }))
        .filter((v) => v.price > 0)
        .sort((l, r) => l.price - r.price);
      return ranked.length ? ranked[0].index + 1 : 0;
    }
    case "quote":
      assert.equal(x.length, 3);
      return a >= b || a > c ? 0 : b - Math.trunc((b - a) / 5);
    case "produce":
    case "inspect": {
      assert.equal(x.length, 3);
      const expected = b
        ? [Math.floor(b / 10000), Math.floor(b / 100) % 100, b % 100]
            .sort((i, j) => i - j)
            .reduce((n, v) => 100 * n + v, 0)
        : 20 * a;
      return method === "inspect" ? Number(c === expected) : expected;
    }
    case "recover":
      assert.equal(x.length, 3);
      return Number(a === 1 && b >= 0 && c > 0);
    case "operate":
      assert.equal(x.length, 3);
      return a <= b ? 4 : b > c ? 3 : a >= 2 * b ? 2 : 1;
    case "publish":
      assert.equal(x.length, 1);
      return a;
    default:
      throw Error("unknown operation");
  }
}
const canonical = (o: Record<string, unknown>) => JSON.stringify(o, Object.keys(o).sort());
const raw = readFileSync(0, "utf8").replace(/\n$/, "");
assert(raw.length < 65536);
const q = JSON.parse(raw);
assert.equal(raw, canonical(q));
assert.equal(Object.keys(q).sort().join(" "), "actor args id method pin profile reference");
assert.equal(q.profile, "0.7.0");
for (const name of ["actor", "id", "method", "pin", "reference"])
  assert(typeof q[name] === "string" && /^[ -~]{1,96}$/.test(q[name]));
for (const key of ["pin", "reference"]) assert(/^[a-f0-9]{64}$/.test(q[key]));
assert(Array.isArray(q.args) && q.args.every((v: number) => Number.isSafeInteger(v) && v >= 0 && v <= 100000000));
const body = { ...q, value: plan(q.method, q.args) };
const key = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), readFileSync("channel")]),
  format: "der",
  type: "pkcs8",
});
console.log(JSON.stringify({ body, signature: sign(null, Buffer.from(canonical(body)), key).toString("hex") }));
