// AgentMesh 1.0. Off-chain costing cannot sign or reserve capacity.
import assert from "node:assert/strict";
export function quote(args: number[]) {
  assert(args.length === 8 && args.every((x) => Number.isSafeInteger(x) && x >= 0 && x <= 0xffffffff));
  const [available, units, cost, readiness, risk, ceiling, expiry, now] = args;
  assert(units >= 1 && units <= 16 && cost > 0);
  const minimum = Math.ceil(units / 2) * cost + readiness + risk;
  return {
    version: "0.9.0",
    capability: "strip.cut",
    quantity: units,
    minimum,
    expires: expiry,
    offer: now < expiry && available >= units && minimum <= ceiling,
    requires: "compatible pairs and certified reservation",
  };
}
console.log(JSON.stringify(quote(process.argv.slice(2).map(Number))));
