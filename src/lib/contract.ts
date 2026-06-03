import * as StellarSdk from "@stellar/stellar-sdk";
import { rpc, stellarConfig } from "./stellar";

const CONTRACT_ID = process.env.NEXT_PUBLIC_FOLDED_LETTER_CONTRACT_ID || "";

/** SHA-256 of an arbitrary string (e.g. an image data-URL) as a Buffer. */
export async function sha256OfString(value: string): Promise<Buffer> {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return Buffer.from(digest);
}

/** Fresh 32-byte salt — keep secret (with the drawing) until reveal. */
export function randomSalt(): Buffer {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Buffer.from(bytes);
}

/** The commitment exactly as the contract computes it: sha256(contentHash || salt). */
export async function computeCommitment(contentHash: Buffer, salt: Buffer): Promise<Buffer> {
  const preimage = new Uint8Array(contentHash.length + salt.length);
  preimage.set(contentHash, 0);
  preimage.set(salt, contentHash.length);
  const digest = await crypto.subtle.digest("SHA-256", preimage);
  return Buffer.from(digest);
}

async function buildContractTx(
  source: string,
  method: string,
  args: StellarSdk.xdr.ScVal[]
): Promise<string> {
  if (!CONTRACT_ID) throw new Error("Contract ID not configured");
  const account = await rpc.getAccount(source);
  const contract = new StellarSdk.Contract(CONTRACT_ID);

  const tx = new StellarSdk.TransactionBuilder(account, {
    fee: StellarSdk.BASE_FEE,
    networkPassphrase: stellarConfig.networkPassphrase,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(180)
    .build();

  const sim = await rpc.simulateTransaction(tx);
  if (StellarSdk.rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed: ${sim.error}`);
  }
  return StellarSdk.rpc.assembleTransaction(tx, sim).build().toXDR();
}

/** Open a folded letter on-chain. revealAt = unix seconds (0 = unfold once shut). */
export function buildStartGameTx(
  creator: string,
  gameId: string,
  segmentCount: number,
  revealAt: number
): Promise<string> {
  return buildContractTx(creator, "start_game", [
    StellarSdk.Address.fromString(creator).toScVal(),
    StellarSdk.nativeToScVal(gameId, { type: "string" }),
    StellarSdk.nativeToScVal(segmentCount, { type: "u32" }),
    StellarSdk.nativeToScVal(BigInt(revealAt), { type: "u64" }),
  ]);
}

/** Seal the next segment blind. */
export function buildCommitSegmentTx(
  player: string,
  gameId: string,
  commitment: Buffer,
  seamHash: Buffer
): Promise<string> {
  return buildContractTx(player, "commit_segment", [
    StellarSdk.Address.fromString(player).toScVal(),
    StellarSdk.nativeToScVal(gameId, { type: "string" }),
    StellarSdk.nativeToScVal(commitment, { type: "bytes" }),
    StellarSdk.nativeToScVal(seamHash, { type: "bytes" }),
  ]);
}

/** Unfold a segment — prove the drawing against the seal. */
export function buildRevealSegmentTx(
  player: string,
  gameId: string,
  index: number,
  contentHash: Buffer,
  salt: Buffer
): Promise<string> {
  return buildContractTx(player, "reveal_segment", [
    StellarSdk.Address.fromString(player).toScVal(),
    StellarSdk.nativeToScVal(gameId, { type: "string" }),
    StellarSdk.nativeToScVal(index, { type: "u32" }),
    StellarSdk.nativeToScVal(contentHash, { type: "bytes" }),
    StellarSdk.nativeToScVal(salt, { type: "bytes" }),
  ]);
}

/** Submit a signed Soroban transaction and wait for confirmation. */
export async function submitTransaction(signedXdr: string) {
  const tx = StellarSdk.TransactionBuilder.fromXDR(
    signedXdr,
    stellarConfig.networkPassphrase
  ) as StellarSdk.Transaction;

  const response = await rpc.sendTransaction(tx);
  if (response.status === "ERROR") {
    throw new Error(`Transaction failed: ${JSON.stringify(response.errorResult)}`);
  }

  let got = await rpc.getTransaction(response.hash);
  while (got.status === "NOT_FOUND") {
    await new Promise((r) => setTimeout(r, 1000));
    got = await rpc.getTransaction(response.hash);
  }
  if (got.status === "SUCCESS") return { hash: response.hash };
  throw new Error(`Transaction failed: ${got.status}`);
}
