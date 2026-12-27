/** Explicit Genesis 0.2.1 domain. Provision the deployment pin out of band. */
import { sha3_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha256";
import { RawTransaction, MultiAgentRawTransaction, FeePayerRawTransaction } from "./transactions/instances/rawTransaction";
import { Serializer } from "./bcs/serializer";

type GenesisRaw = RawTransaction | MultiAgentRawTransaction | FeePayerRawTransaction;

export function genesisNativeMessage(tx: GenesisRaw): Uint8Array {
  const raw = tx instanceof RawTransaction ? tx : tx.raw_txn;
  if (raw.chain_id.chainId !== 4) throw new Error("CHAIN");
  if (!(tx instanceof RawTransaction)) {
    const roles = [raw.sender, ...tx.secondary_signer_addresses];
    if (tx instanceof FeePayerRawTransaction) roles.push(tx.fee_payer_address);
    if (new Set(roles.map((r) => r.toString())).size !== roles.length) throw new Error("ROLES");
  }
  const name = tx instanceof RawTransaction ? "RawTransaction" : "RawTransactionWithData";
  const prefix = sha3_256(new TextEncoder().encode("LIBRA::" + name));
  return Uint8Array.from([...prefix, ...tx.bcsToBytes()]);
}

export interface GenesisAnchor {
  chain: number;
  genesis: number[];
  waypoint: string;
  charter: number[];
  unique: number[];
  policy: number[];
}

/** Hash the same BCS anchor as the native verifier. */
export function genesisDeploymentId(anchor: GenesisAnchor): Uint8Array {
  if (anchor.chain !== 4) throw new Error("CHAIN");
  if (!/^0:[0-9a-f]{64}$/i.test(anchor.waypoint)) throw new Error("WAYPOINT");
  const s = new Serializer();
  s.serializeStr("LIBRA2::GENESIS::0.2.1::DEPLOY");
  s.serializeU8(anchor.chain);
  const field = (v: number[]) => {
    if (v.length !== 32 || !v.some(Boolean) || !v.every((n) => Number.isInteger(n) && n >= 0 && n <= 255))
      throw new Error("ANCHOR");
    s.serializeFixedBytes(Uint8Array.from(v));
  };
  field(anchor.genesis);
  s.serializeStr(anchor.waypoint);
  field(anchor.charter);
  field(anchor.unique);
  field(anchor.policy);
  return sha256(s.toUint8Array());
}

/** Check the domain and deployment. The signer must separately check all terms. */
export function genesisIntentMessage(canonical: Uint8Array, pin: Uint8Array): Uint8Array {
  const domain = new TextEncoder().encode("LIBRA2::GENESIS::0.2.1::INTENT");
  const header = [domain.length, ...domain, ...pin];
  if (pin.length !== 32 || !pin.some(Boolean) || !header.every((v, i) => canonical[i] === v))
    throw new Error("DEPLOYMENT");
  if (canonical.length < domain.length + 92 || canonical.length > 4096) throw new Error("SIZE");
  return sha256(canonical);
}
