import { useCallback, useEffect, useMemo, useState } from "react";
import { BrowserProvider, JsonRpcSigner } from "ethers";

export interface ChainInfo {
  chainId: number;
  name: string;
}

export type DeployChain = "localhost" | "sepolia" | "goerli" | "holesky";

const CHAIN_CONFIG: Record<DeployChain, ChainInfo> = {
  localhost: { chainId: 31337, name: "Anvil / Hardhat (localhost:8545)" },
  sepolia:   { chainId: 11155111, name: "Sepolia Testnet" },
  goerli:    { chainId: 5, name: "Goerli Testnet (deprecated)" },
  holesky:   { chainId: 17000, name: "Holesky Testnet" },
};

const LOCALHOST_RPC = "http://127.0.0.1:8545";

export function useWallet() {
  const [account, setAccount] = useState<string | null>(null);
  const [chainId, setChainId] = useState<number | null>(null);
  const [provider, setProvider] = useState<BrowserProvider | null>(null);
  const [signer, setSigner] = useState<JsonRpcSigner | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedChain, setSelectedChain] = useState<DeployChain>("sepolia");

  const ethereum = useMemo(() => {
    if (typeof window !== "undefined" && (window as any).ethereum) {
      return (window as any).ethereum;
    }
    return null;
  }, []);

  const isMetaMask = useMemo(() => !!ethereum?.isMetaMask, [ethereum]);
  const chainConfig = CHAIN_CONFIG[selectedChain];

  // ---- derive provider / signer when account or provider changes ----
  useEffect(() => {
    if (!ethereum || !account) {
      setProvider(null);
      setSigner(null);
      return;
    }
    const bp = new BrowserProvider(ethereum, "any");
    setProvider(bp);
    bp.getSigner().then(setSigner).catch(() => setSigner(null));
  }, [ethereum, account, chainId]);

  // ---- listen to MetaMask account/chain changes ----
  useEffect(() => {
    if (!ethereum) return;
    const handleAccountsChanged = (...args: unknown[]) => {
      const accounts = args[0] as string[];
      if (accounts.length === 0) {
        setAccount(null);
        setChainId(null);
      } else {
        setAccount(accounts[0]);
      }
    };
    const handleChainChanged = (cid: string) => {
      setChainId(parseInt(cid, 16));
    };
    ethereum.on("accountsChanged", handleAccountsChanged);
    ethereum.on("chainChanged", handleChainChanged);
    return () => {
      ethereum.removeListener("accountsChanged", handleAccountsChanged);
      ethereum.removeListener("chainChanged", handleChainChanged);
    };
  }, [ethereum]);

  // ---- connect ----
  const connect = useCallback(
    async (chain?: DeployChain) => {
      if (!ethereum) {
        setError("MetaMask not detected. Please install MetaMask.");
        return;
      }
      setError(null);
      setConnecting(true);
      try {
        const accounts: string[] = await ethereum.request({
          method: "eth_requestAccounts",
        });
        if (accounts.length > 0) {
          setAccount(accounts[0]);
          const cid = await ethereum.request({ method: "eth_chainId" });
          setChainId(parseInt(cid, 16));
        }

        const target = chain ?? selectedChain;
        const config = CHAIN_CONFIG[target];
        if (target !== "localhost") {
          await switchOrAddChain(ethereum, config.chainId);
        }
      } catch (e: any) {
        setError(e?.message ?? "Failed to connect wallet");
      } finally {
        setConnecting(false);
      }
    },
    [ethereum, selectedChain]
  );

  // ---- switch chain ----
  const switchChain = useCallback(
    async (chain: DeployChain) => {
      setSelectedChain(chain);
      if (!ethereum) return;
      const config = CHAIN_CONFIG[chain];
      if (chain === "localhost") {
        setError(null);
        return;
      }
      try {
        await switchOrAddChain(ethereum, config.chainId);
      } catch (e: any) {
        setError(e?.message ?? "Failed to switch chain");
      }
    },
    [ethereum]
  );

  const disconnect = useCallback(() => {
    setAccount(null);
    setChainId(null);
    setProvider(null);
    setSigner(null);
    setError(null);
  }, []);

  return {
    account,
    chainId,
    provider,
    signer,
    connecting,
    error,
    selectedChain,
    chainConfig,
    isMetaMask,
    ethereum,
    connect,
    switchChain,
    disconnect,
    CHAIN_CONFIG,
    LOCALHOST_RPC,
  } as const;
}

// --- helpers ---

async function switchOrAddChain(ethereum: any, targetChainId: number) {
  try {
    await ethereum.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: "0x" + targetChainId.toString(16) }],
    });
  } catch (switchError: any) {
    if (switchError?.code === 4902) {
      const config = Object.values(CHAIN_CONFIG).find(
        (c) => c.chainId === targetChainId
      );
      if (config) {
        await ethereum.request({
          method: "wallet_addEthereumChain",
          params: [
            {
              chainId: "0x" + targetChainId.toString(16),
              chainName: config.name,
              rpcUrls: [getRpcUrl(targetChainId)],
              nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 },
            },
          ],
        });
      }
    } else {
      throw switchError;
    }
  }
}

function getRpcUrl(chainId: number): string {
  const map: Record<number, string> = {
    11155111: "https://rpc.sepolia.org",
    5: "https://rpc.ankr.com/eth_goerli",
    17000: "https://rpc.holesky.ethpandaops.io",
  };
  return map[chainId] ?? "";
}