import { BrowserProvider, ContractFactory, JsonRpcSigner, parseEther } from "ethers";

export interface DeployResult {
  txHash: string;
  contractAddress: string;
  blockNumber: number;
  abi: any[];
  bytecode: string;
}

export interface CompileResult {
  success: boolean;
  abi: any[];
  bytecode: string;
  error?: string;
}

export interface DeployParams {
  source: string;
  contractName: string;
  compilerVersion: string;
  constructorArgs: string[];
  value?: string;
}

/**
 * Compile Solidity using the backend endpoint.
 * The backend is expected to provide a POST /audits/compile/ endpoint
 * that accepts { source, contract_name, compiler_version } and returns
 * { success, abi, bytecode, error }.
 */
export async function compileContract(params: DeployParams): Promise<CompileResult> {
  const { http } = await import("@/services/http");
  const res = await http.post("/audits/compile/", {
    source: params.source,
    contract_name: params.contractName,
    compiler_version: params.compilerVersion || "0.8.20",
  });
  return res.data as CompileResult;
}

/**
 * Deploy compiled contract using ethers + MetaMask signer.
 */
export async function deployContract(
  signer: JsonRpcSigner,
  abi: any[],
  bytecode: string,
  constructorArgs: string[] = [],
  valueEth?: string
): Promise<DeployResult> {
  const factory = new ContractFactory(abi, bytecode, signer);

  const overrides: Record<string, any> = {};
  if (valueEth) {
    overrides.value = parseEther(valueEth);
  }

  const contract = await factory.deploy(...constructorArgs, overrides);
  const deployTx = contract.deploymentTransaction();
  if (!deployTx) throw new Error("Deployment transaction not available");

  const receipt = await deployTx.wait();
  if (!receipt) throw new Error("No transaction receipt");

  return {
    txHash: deployTx.hash,
    contractAddress: receipt.contractAddress ?? "",
    blockNumber: receipt.blockNumber,
    abi,
    bytecode,
  };
}

/**
 * Helper: get the currently active provider from window.ethereum.
 */
export function getBrowserProvider(): BrowserProvider | null {
  if (typeof window !== "undefined" && (window as any).ethereum) {
    return new BrowserProvider((window as any).ethereum, "any");
  }
  return null;
}