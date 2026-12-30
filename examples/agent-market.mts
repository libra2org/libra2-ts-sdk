// ALink 1.0 RC. Pure budget and quotation reference. No keys or network.
import assert from "node:assert/strict";
export function decide(profile: string, role: string, args: string[]): number {
  assert(profile === "1.0.0-rc.1" && args.every((x) => /^(0|[1-9][0-9]*)$/.test(x) && Number(x) <= 100000000));
  const [kind, ...a] = args.map(Number);
  assert(kind <= 2);
  const validFee = (fee: number) => fee <= 50000 && (kind === 2 || fee === 0);
  if (role === "sell") {
    const [floor, margin, fee] = a;
    assert(a.length === 3 && validFee(fee));
    const quote = floor + margin;
    return quote >= 220000 && quote <= 650000 ? quote : 0;
  }
  const [cap, chance, value, ...book] = a;
  assert(role === "buy" && a.length >= 3 && a.length <= 15 && a.length % 3 === 0 && chance <= 100);
  let winner = 0;
  let best = Infinity;
  const seen = new Set<number>();
  for (let i = 0; i < book.length; i += 3) {
    const [seller, price, fee] = book.slice(i, i + 3);
    assert(seller >= 4 && seller <= 7 && !seen.has(seller) && price >= 220000 && price <= 650000 && validFee(fee));
    seen.add(seller);
    const total = price + fee;
    if (total > cap || (kind === 0 && chance < 20) || (kind === 2 && chance * (value - price) <= fee * 100)) continue;
    if (total < best || (total === best && seller < winner)) {
      winner = seller;
      best = total;
    }
  }
  return winner;
}
console.log(decide(process.argv[2], process.argv[3], process.argv.slice(4)));
