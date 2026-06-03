import * as StellarSdk from "@stellar/stellar-sdk";

const NETWORK = process.env.NEXT_PUBLIC_STELLAR_NETWORK || "testnet";

export const stellarConfig = {
  testnet: {
    horizonUrl: "https://horizon-testnet.stellar.org",
    rpcUrl: "https://soroban-testnet.stellar.org",
    networkPassphrase: StellarSdk.Networks.TESTNET,
    friendbotUrl: "https://friendbot.stellar.org",
  },
  mainnet: {
    horizonUrl: "https://horizon.stellar.org",
    rpcUrl: process.env.NEXT_PUBLIC_STELLAR_MAINNET_RPC_URL || "",
    networkPassphrase: StellarSdk.Networks.PUBLIC,
    friendbotUrl: null,
  },
}[NETWORK]!;

export const rpc = new StellarSdk.rpc.Server(stellarConfig.rpcUrl);
export const isTestnet = NETWORK === "testnet";

/** A keypair held in a wallet isn't an on-chain account until it's funded. */
export async function accountExists(address: string): Promise<boolean> {
  try {
    await rpc.getAccount(address);
    return true;
  } catch {
    return false;
  }
}

export function isAccountNotFound(message: string): boolean {
  return /account not found|not.*found.*account/i.test(message);
}

/** Fund a wallet via Friendbot (testnet only). */
export async function fundTestnetAccount(address: string): Promise<void> {
  if (!stellarConfig.friendbotUrl) {
    throw new Error("No faucet on mainnet — fund this wallet from another account.");
  }
  const res = await fetch(`${stellarConfig.friendbotUrl}/?addr=${encodeURIComponent(address)}`);
  if (res.ok) return;
  const body = await res.text().catch(() => "");
  if (res.status === 400 && /op_already_exists|already.*funded/i.test(body)) return;
  throw new Error("Friendbot could not fund this wallet. Try again in a moment.");
}

export { StellarSdk };
