import { useState, useCallback } from "react";
import {
  Wallet, Rocket, ExternalLink, AlertTriangle,
  CheckCircle, Loader2, ChevronDown, Copy, X,
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { Badge } from "@/components/ui/Badge";
import { useWallet, DeployChain } from "@/hooks/useWallet";
import { compileContract, deployContract, DeployResult } from "@/services/deployService";
import { useAuditStore } from "@/stores/auditStore";

function shortAddr(addr: string): string {
  if (!addr || addr.length < 10) return addr;
  return `${addr.slice(0, 6)}...${addr.slice(-4)}`;
}

function explorerUrl(chain: DeployChain, address: string): string | null {
  const map: Partial<Record<DeployChain, string>> = {
    sepolia: `https://sepolia.etherscan.io/address/${address}`,
    goerli: `https://goerli.etherscan.io/address/${address}`,
    holesky: `https://holesky.etherscan.io/address/${address}`,
  };
  return map[chain] ?? null;
}

interface Props {
  onDeployed?: (result: DeployResult) => void;
}

export function DeployContract({ onDeployed }: Props) {
  const wallet = useWallet();
  const { contractSource, running } = useAuditStore();

  const [compilerVersion, setCompilerVersion] = useState("0.8.20");
  const [constructorArgs, setConstructorArgs] = useState("");
  const [valueEth, setValueEth] = useState("");
  const [deploying, setDeploying] = useState(false);
  const [deployStep, setDeployStep] = useState<"idle" | "compiling" | "confirming" | "deploying" | "done" | "failed">("idle");
  const [deployResult, setDeployResult] = useState<DeployResult | null>(null);
  const [deployError, setDeployError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const contractNameMatch = contractSource.match(/contract\s+(\w+)/);
  const contractName = contractNameMatch ? contractNameMatch[1] : "";
  const canDeploy = !!wallet.account && !!wallet.signer && !!contractSource.trim() && !!contractName && !running;

  // ---- handle deploy ----
  const handleDeploy = useCallback(async () => {
    if (!wallet.signer || !contractName) return;

    setDeployError(null);
    setDeployResult(null);
    setDeploying(true);
    setDeployStep("compiling");

    try {
      // 1) compile via backend
      const compileResult = await compileContract({
        source: contractSource,
        contractName,
        compilerVersion,
        constructorArgs: constructorArgs
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        value: valueEth || undefined,
      });

      if (!compileResult.success || !compileResult.bytecode) {
        throw new Error(compileResult.error || "Compilation failed — no bytecode returned");
      }

      setDeployStep("confirming");

      // 2) deploy via MetaMask signer
      const args = constructorArgs
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

      setDeployStep("deploying");
      const result = await deployContract(
        wallet.signer,
        compileResult.abi,
        compileResult.bytecode,
        args,
        valueEth || undefined
      );

      setDeployResult(result);
      setDeployStep("done");
      onDeployed?.(result);
    } catch (e: any) {
      setDeployError(e?.message ?? "Unknown deployment error");
      setDeployStep("failed");
    } finally {
      setDeploying(false);
    }
  }, [
    wallet.signer, contractName, contractSource,
    compilerVersion, constructorArgs, valueEth, onDeployed,
  ]);

  const copyAddress = () => {
    if (!deployResult?.contractAddress) return;
    navigator.clipboard.writeText(deployResult.contractAddress);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const url = deployResult?.contractAddress
    ? explorerUrl(wallet.selectedChain, deployResult.contractAddress)
    : null;

  return (
    <Card className="col-span-12">
      {/* ---------- Header ---------- */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Rocket size={18} className="text-brand-dark" />
          <h3 className="text-base font-semibold">Deploy Contract</h3>
          {deployResult && (
            <Badge variant="success">
              <CheckCircle size={12} className="mr-1" />
              Deployed
            </Badge>
          )}
        </div>
      </div>

      {/* ---------- Wallet Connection ---------- */}
      <div className="mb-4 rounded-app-md border border-surface-dark bg-surface-dark/20 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <Wallet size={20} className="text-text-muted-light dark:text-text-muted-dark" />
            {wallet.account ? (
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-success" />
                <span className="text-sm font-mono">{shortAddr(wallet.account)}</span>
                {wallet.chainId && (
                  <Badge variant="secondary" size="sm">
                    Chain {wallet.chainId}
                  </Badge>
                )}
              </div>
            ) : (
              <span className="text-sm text-text-muted-light dark:text-text-muted-dark">
                {wallet.isMetaMask
                  ? "Not connected"
                  : "MetaMask not detected"}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            {/* chain selector */}
            {(wallet.account || wallet.isMetaMask) && (
              <select
                className="h-9 rounded-app-sm border border-slate-500 bg-transparent px-2 text-xs disabled:opacity-50"
                value={wallet.selectedChain}
                onChange={(e) => wallet.switchChain(e.target.value as DeployChain)}
                disabled={deploying}
              >
                {Object.entries(wallet.CHAIN_CONFIG).map(([key, cfg]) => (
                  <option key={key} value={key}>{cfg.name}</option>
                ))}
              </select>
            )}
            {wallet.account ? (
              <Button
                size="sm"
                variant="secondary"
                onClick={wallet.disconnect}
                disabled={deploying}
              >
                Disconnect
              </Button>
            ) : (
              <Button
                size="sm"
                variant="primary"
                onClick={() => wallet.connect()}
                disabled={!wallet.isMetaMask || wallet.connecting}
              >
                {wallet.connecting ? (
                  <><Loader2 size={14} className="animate-spin mr-1" /> Connecting</>
                ) : (
                  <><Wallet size={14} className="mr-1" /> Connect MetaMask</>
                )}
              </Button>
            )}
          </div>
        </div>
        {wallet.error && (
          <p className="mt-2 flex items-center gap-1.5 text-xs text-warning">
            <AlertTriangle size={12} />
            {wallet.error}
          </p>
        )}
      </div>

      {/* ---------- Compiler Config ---------- */}
      <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div>
          <label className="mb-1 block text-xs font-medium text-text-muted-light dark:text-text-muted-dark">
            Compiler Version
          </label>
          <Input
            value={compilerVersion}
            onChange={(e) => setCompilerVersion(e.target.value)}
            placeholder="0.8.20"
            disabled={deploying || running}
          />
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-text-muted-light dark:text-text-muted-dark">
            Constructor Args (comma-separated)
          </label>
          <Input
            value={constructorArgs}
            onChange={(e) => setConstructorArgs(e.target.value)}
            placeholder='e.g. "MyToken","MTK"'
            disabled={deploying || running}
          />
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-text-muted-light dark:text-text-muted-dark">
            Value (ETH)
          </label>
          <Input
            value={valueEth}
            onChange={(e) => setValueEth(e.target.value)}
            placeholder="0"
            disabled={deploying || running}
          />
        </div>
      </div>

      {/* ---------- Deploy Button ---------- */}
      <div className="mb-3 flex items-center gap-3">
        <Button
          variant="primary"
          disabled={!canDeploy || deploying}
          onClick={handleDeploy}
        >
          {deploying ? (
            <><Loader2 size={16} className="animate-spin mr-1.5" />
              {deployStep === "compiling" && "Compiling..."}
              {deployStep === "confirming" && "Confirm in MetaMask..."}
              {deployStep === "deploying" && "Deploying..."}
            </>
          ) : (
            <><Rocket size={16} className="mr-1.5" /> Deploy</>
          )}
        </Button>

        {/* progress steps */}
        <div className="flex items-center gap-2 text-xs">
          <StepBadge label="Compile" active={deployStep === "compiling"} done={deployStep !== "idle" && deployStep !== "compiling"} />
          <ChevronDown size={12} className="-rotate-90 text-text-muted-light dark:text-text-muted-dark" />
          <StepBadge label="Confirm" active={deployStep === "confirming"} done={deployStep === "deploying" || deployStep === "done"} />
          <ChevronDown size={12} className="-rotate-90 text-text-muted-light dark:text-text-muted-dark" />
          <StepBadge label="Deploy" active={deployStep === "deploying"} done={deployStep === "done"} />
        </div>
      </div>

      {/* ---------- Not ready hints ---------- */}
      {!canDeploy && !deploying && (
        <div className="mb-3 rounded-app-sm bg-warning/10 px-3 py-2 text-xs text-warning space-y-0.5">
          {!contractSource.trim() && <p>• Paste or load a Solidity contract source first.</p>}
          {!contractName && contractSource.trim() && (
            <p>• Could not detect a contract name. Ensure the source contains <code>contract YourName {"{...}"}</code>.</p>
          )}
          {!wallet.account && <p>• Connect MetaMask to deploy.</p>}
        </div>
      )}

      {/* ---------- Error ---------- */}
      {deployError && (
        <div className="mb-3 rounded-app-sm border border-warning/40 bg-warning/10 p-3 text-sm text-warning flex items-start gap-2">
          <AlertTriangle size={16} className="shrink-0 mt-0.5" />
          <div>
            <p className="font-medium">Deployment Failed</p>
            <p className="text-xs mt-0.5">{deployError}</p>
          </div>
          <button
            className="ml-auto shrink-0"
            onClick={() => setDeployError(null)}
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* ---------- Success Result ---------- */}
      {deployStep === "done" && deployResult && (
        <div className="rounded-app-md border border-success/30 bg-success/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
            <h4 className="text-sm font-semibold text-success flex items-center gap-1.5">
              <CheckCircle size={16} /> Contract Deployed
            </h4>
            {url && (
              <a
                href={url}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-brand-dark hover:underline flex items-center gap-1"
              >
                <ExternalLink size={12} /> View on Explorer
              </a>
            )}
          </div>
          <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
            <div>
              <span className="text-text-muted-light dark:text-text-muted-dark">Address:</span>
              <div className="flex items-center gap-1 mt-0.5">
                <code className="font-mono text-text-light dark:text-white">{shortAddr(deployResult.contractAddress)}</code>
                <button onClick={copyAddress} className="text-text-muted-light dark:text-text-muted-dark hover:text-brand-dark">
                  {copied ? <CheckCircle size={12} /> : <Copy size={12} />}
                </button>
              </div>
            </div>
            <div>
              <span className="text-text-muted-light dark:text-text-muted-dark">Tx Hash:</span>
              <code className="block font-mono mt-0.5">{shortAddr(deployResult.txHash)}</code>
            </div>
            <div>
              <span className="text-text-muted-light dark:text-text-muted-dark">Block:</span>
              <span className="block font-mono mt-0.5">{deployResult.blockNumber}</span>
            </div>
          </div>
        </div>
      )}
    </Card>
  );
}

// ---- tiny step badge ----
function StepBadge({ label, active, done }: { label: string; active: boolean; done: boolean }) {
  let cls = "rounded-app-full px-2 py-0.5 border text-[11px] font-medium ";
  if (done) cls += "border-success/50 text-success bg-success/10";
  else if (active) cls += "border-brand-dark/50 text-brand-dark bg-brand-dark/10";
  else cls += "border-slate-500 text-text-muted-light";
  return <span className={cls}>{label}</span>;
}