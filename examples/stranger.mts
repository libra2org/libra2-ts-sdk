// ALink workshop buyer and supplier. Never coerce a wire amount before validation.
import { createHash } from "node:crypto";
import assert from "node:assert/strict";

export function evaluate(fields: string[]) {
  assert(fields.length === 9 && fields[0] === "offer");
  assert(fields.slice(1, 5).every((s) => /^[0-9a-f]{64}$/.test(s)));
  assert(fields.slice(5).every((s) => /^[1-9][0-9]{0,5}$/.test(s)));
  const [service, a, b, price] = fields.slice(5).map(Number);
  assert(service === 1 || service === 2);
  assert(a >= 10 && a <= 89 && b >= 10 && b <= 89);
  assert(price >= 120000 && price <= 650000 && fields[3] !== fields[4]);
  return {
    terms: createHash("sha256").update(JSON.stringify(fields)).digest("hex"),
    code: a + b + 2 <= 100 ? 1 : 2,
    net: price - 10000,
  };
}

if (process.argv[1]?.endsWith("stranger.mts")) console.log(JSON.stringify(evaluate(process.argv.slice(2))));
