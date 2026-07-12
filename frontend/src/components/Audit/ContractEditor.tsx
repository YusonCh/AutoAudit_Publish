import { useCallback, useMemo, useRef, useState } from "react";
import Editor from "@monaco-editor/react";
import {
  FileUp, Upload, Trash2, AlertTriangle, Info,
  GitBranch, FileSearch, Loader2
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { useAuditStore } from "@/stores/auditStore";
import { http } from "@/services/http";

const MULTIMODAL_ACCEPT = ".sol,.txt,.pdf,.png,.jpg,.jpeg,.md,.docx,.rst,.adoc";

const DEMOS: Record<string, { name: string; code: string }> = {
  vault: {
    name: "Vault (Reentrancy)",
    code: `pragma solidity ^0.8.20;\n\ncontract Vault {\n  mapping(address => uint256) public balances;\n  function deposit() external payable { balances[msg.sender] += msg.value; }\n  function withdraw() external {\n    uint256 amount = balances[msg.sender];\n    (bool ok,) = msg.sender.call{value: amount}("");\n    require(ok, "transfer failed");\n    balances[msg.sender] = 0;\n  }\n}`,
  },
  erc20: {
    name: "Simple ERC20",
    code: `pragma solidity ^0.8.20;\n\ncontract SimpleToken {\n  mapping(address => uint256) public balanceOf;\n  mapping(address => mapping(address => uint256)) public allowance;\n  string public name = "Simple";\n  string public symbol = "SIM";\n  uint8 public decimals = 18;\n  uint256 public totalSupply = 1_000_000 * 1e18;\n\n  constructor() { balanceOf[msg.sender] = totalSupply; }\n\n  function transfer(address to, uint256 amount) external returns (bool) {\n    require(balanceOf[msg.sender] >= amount, "insufficient balance");\n    balanceOf[msg.sender] -= amount;\n    balanceOf[to] += amount;\n    return true;\n  }\n\n  function approve(address spender, uint256 amount) external returns (bool) {\n    allowance[msg.sender][spender] = amount;\n    return true;\n  }\n\n  function transferFrom(address from, address to, uint256 amount) external returns (bool) {\n    require(allowance[from][msg.sender] >= amount, "insufficient allowance");\n    require(balanceOf[from] >= amount, "insufficient balance");\n    allowance[from][msg.sender] -= amount;\n    balanceOf[from] -= amount;\n    balanceOf[to] += amount;\n    return true;\n  }\n}`,
  },
  lottery: {
    name: "Lottery (Randomness)",
    code: `pragma solidity ^0.8.20;\n\ncontract Lottery {\n  address public manager;\n  address[] public players;\n\n  constructor() { manager = msg.sender; }\n\n  function enter() external payable {\n    require(msg.value >= 0.01 ether, "minimum 0.01 ETH");\n    players.push(msg.sender);\n  }\n\n  function pickWinner() external {\n    require(msg.sender == manager, "only manager");\n    require(players.length > 0, "no players");\n    uint256 idx = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length))) % players.length;\n    address winner = players[idx];\n    payable(winner).transfer(address(this).balance);\n    players = new address[](0);\n  }\n\n  function getPlayers() external view returns (address[] memory) { return players; }\n}`,
  },
};

function extractContractName(source: string): string {
  const m = source.match(/contract\s+(\w+)/);
  return m ? m[1] : "";
}

const DIRECT_READ_EXTS = new Set([".sol", ".txt"]);

export function ContractEditor() {
  const { contractSource, setContractSource, running } = useAuditStore();
  const [contractName, setContractName] = useState(() => extractContractName(contractSource));
  const [dragOver, setDragOver] = useState(false);

  // ---- multimodal state ----
  const [repoUrl, setRepoUrl] = useState("");
  const [repoBranch, setRepoBranch] = useState("");
  const [repoPath, setRepoPath] = useState("");
  const [extracting, setExtracting] = useState(false);
  const [extractMsg, setExtractMsg] = useState("");

  const fileInputRef = useRef<HTMLInputElement>(null);
  const multiInputRef = useRef<HTMLInputElement>(null);

  const stats = useMemo(() => {
    const lines = contractSource.split("\n").length;
    const chars = contractSource.length;
    const hasContract = /contract\s+\w+/.test(contractSource);
    const pragma = contractSource.match(/pragma\s+solidity\s+[\^~]?\d+\.\d+\.\d+/)?.[0] ?? null;
    return { lines, chars, hasContract, pragma };
  }, [contractSource]);

  const warnings = useMemo(() => {
    const w: string[] = [];
    if (contractSource.trim().length === 0) w.push("Contract source is empty");
    else if (contractSource.trim().length < 20) w.push("Contract source seems too short");
    else if (!stats.hasContract) w.push("No 'contract' keyword detected — is this Solidity?");
    if (contractSource.includes("tx.origin")) w.push("⚠ Uses tx.origin (phishing risk)");
    if (contractSource.includes("block.timestamp") && contractSource.includes("random"))
      w.push("⚠ Block timestamp used for randomness");
    return w;
  }, [contractSource, stats.hasContract]);

  // ---- file handler (supports direct .sol/.txt + multimodal) ----
  const handleFile = useCallback((file: File) => {
    const ext = "." + (file.name.split(".").pop()?.toLowerCase() ?? "");
    if (DIRECT_READ_EXTS.has(ext)) {
      const reader = new FileReader();
      reader.onload = (e) => {
        const text = e.target?.result as string;
        setContractSource(text);
        setContractName(extractContractName(text));
      };
      reader.readAsText(file);
      return;
    }

    // multimodal extraction via backend API
    setExtracting(true);
    setExtractMsg(`Extracting from ${file.name} ...`);
    const form = new FormData();
    form.append("file", file);

    http
      .post("/audits/upload-multimodal/", form, {
        headers: { "Content-Type": "multipart/form-data" },
      })
      .then((res) => {
        const d = res.data;
        if (d?.success && d?.contract_source) {
          setContractSource(d.contract_source);
          setContractName(extractContractName(d.contract_source));
          setExtractMsg(
            `✔ Extracted ${String(d.contract_source).length} chars via ${d.extraction_method ?? "multimodal"} (${d.file_type ?? ext})`
          );
        } else {
          setExtractMsg(`✘ Extraction failed: ${d?.error || "unknown"}`);
        }
      })
      .catch((err) => {
        setExtractMsg(`✘ Error: ${err?.response?.data?.error || err.message}`);
      })
      .finally(() => setExtracting(false));
  }, [setContractSource]);

  // ---- drag-and-drop (also supports multimodal) ----
  const handleDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragOver(false);
      const file = e.dataTransfer.files[0];
      if (file) handleFile(file);
    },
    [handleFile]
  );

  const handleSourceChange = (value: string | undefined) => {
    const text = value ?? "";
    setContractSource(text);
    setContractName(extractContractName(text));
  };

  // ---- Git repo extraction via backend API ----
  const handleRepoExtract = () => {
    if (!repoUrl.trim()) return;
    setExtracting(true);
    setExtractMsg(`Cloning from ${repoUrl} ...`);

    http
      .post("/audits/extract-from-repo/", {
        repo_url: repoUrl.trim(),
        branch: repoBranch.trim(),
        contract_path: repoPath.trim(),
        max_files: 5,
      })
      .then((res) => {
        const d = res.data;
        if (d?.success && d?.contracts?.length) {
          const contracts = d.contracts;
          if (contracts.length === 1) {
            setContractSource(contracts[0].content);
            setContractName(extractContractName(contracts[0].content));
          } else {
            const parts = contracts.slice(0, 5).map(
              (c: { path: string; content: string }) => `// ${c.path}\n${c.content}`
            );
            const combined = parts.join("\n\n");
            setContractSource(combined);
            setContractName(extractContractName(contracts[0].content));
          }
          setExtractMsg(`✔ Extracted ${contracts.length} contract(s) from ${repoUrl}`);
        } else {
          setExtractMsg(`✘ Repo: ${d?.error || "no contracts found"}`);
        }
      })
      .catch((err) => {
        setExtractMsg(`✘ Repo error: ${err?.response?.data?.error || err.message}`);
      })
      .finally(() => setExtracting(false));
  };

  // ---- status colour helper ----
  const isErrorMsg = extractMsg.includes("✘");

  return (
    <Card className="col-span-12">
      {/* ----- Header: name + controls ----- */}
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div className="flex-1 min-w-[200px]">
          <label className="mb-1 block text-xs font-medium text-text-muted-light dark:text-text-muted-dark">
            Contract Name
          </label>
          <Input
            value={contractName}
            onChange={(e) => setContractName(e.target.value)}
            placeholder="e.g. MyToken"
            disabled={running}
            className="max-w-sm"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* demo selector */}
          <select
            className="h-10 rounded-app-sm border border-slate-500 bg-transparent px-3 text-sm disabled:opacity-50"
            disabled={running}
            onChange={(e) => {
              const demo = DEMOS[e.target.value];
              if (demo) {
                setContractSource(demo.code);
                setContractName(extractContractName(demo.code));
              }
            }}
            defaultValue=""
          >
            <option value="" disabled>Load demo...</option>
            {Object.entries(DEMOS).map(([key, demo]) => (
              <option key={key} value={key}>{demo.name}</option>
            ))}
          </select>

          {/* hidden: sol/txt upload */}
          <input
            ref={fileInputRef}
            type="file"
            accept=".sol,.txt"
            className="hidden"
            disabled={running}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) handleFile(file);
              if (fileInputRef.current) fileInputRef.current.value = "";
            }}
          />
          <Button
            size="sm"
            variant="secondary"
            disabled={running}
            onClick={() => fileInputRef.current?.click()}
          >
            <Upload size={14} /> Upload .sol
          </Button>

          {/* hidden: multimodal upload */}
          <input
            ref={multiInputRef}
            type="file"
            accept={MULTIMODAL_ACCEPT}
            className="hidden"
            disabled={running || extracting}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) handleFile(file);
              if (multiInputRef.current) multiInputRef.current.value = "";
            }}
          />
          <Button
            size="sm"
            variant="secondary"
            disabled={running || extracting}
            onClick={() => multiInputRef.current?.click()}
          >
            {extracting ? <Loader2 size={14} className="animate-spin" /> : <FileSearch size={14} />}
            {" "}Multi-Upload
          </Button>

          {/* clear */}
          <Button
            size="sm"
            variant="secondary"
            disabled={running}
            onClick={() => {
              setContractSource("");
              setContractName("");
              setExtractMsg("");
            }}
          >
            <Trash2 size={14} /> Clear
          </Button>
        </div>
      </div>

      {/* ----- Upload/extract status message ----- */}
      {extractMsg && (
        <div
          className={`mb-3 rounded-app-sm border px-3 py-2 text-sm ${
            isErrorMsg
              ? "border-warning/40 bg-warning/10 text-warning"
              : "border-success/40 bg-success/10 text-success"
          }`}
        >
          {extractMsg}
        </div>
      )}

      {/* ----- Editor + drag overlay ----- */}
      <div
        className={`relative overflow-hidden rounded-app-md border border-slate-400 bg-white shadow-sm ${
          dragOver ? "ring-2 ring-brand-dark" : ""
        }`}
        onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
        onDragLeave={(e) => { e.preventDefault(); setDragOver(false); }}
        onDrop={handleDrop}
      >
        {dragOver && (
          <div className="absolute inset-0 z-10 flex items-center justify-center rounded-app-md bg-brand-dark/20 backdrop-blur-sm">
            <div className="flex flex-col items-center gap-2 rounded-app-lg bg-surface-dark px-6 py-4 text-white shadow-[0_10px_25px_rgba(0,0,0,0.3)]">
              <FileUp size={32} />
              <p className="text-sm font-semibold">Drop file to load (.sol / .pdf / .png / .md …)</p>
            </div>
          </div>
        )}
        <Editor
          height="480px"
          defaultLanguage="sol"
          value={contractSource}
          onChange={handleSourceChange}
          theme="vs"
          options={{
            readOnly: running,
            fontFamily: "Fira Code, monospace",
            fontSize: 13,
            lineHeight: 26,
            minimap: { enabled: false },
            folding: true,
            wordWrap: "on",
            wrappingIndent: "indent",
            tabSize: 4,
            guides: { indentation: true },
            scrollBeyondLastLine: false,
            bracketPairColorization: { enabled: true },
          }}
        />
      </div>

      {/* ----- Git repo extraction row ----- */}
      <div className="mt-3 rounded-app-md border border-surface-dark bg-surface-dark/30 p-3">
        <div className="flex flex-wrap items-end gap-2">
          <div className="flex-1 min-w-[220px]">
            <label className="mb-1 block text-xs font-medium text-text-muted-light dark:text-text-muted-dark">
              <GitBranch size={12} className="inline mr-1" />
              Git Repo URL
            </label>
            <Input
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/user/repo.git"
              disabled={running || extracting}
              className="w-full"
            />
          </div>
          <div className="w-24">
            <label className="mb-1 block text-xs font-medium text-text-muted-light dark:text-text-muted-dark">
              Branch
            </label>
            <Input
              value={repoBranch}
              onChange={(e) => setRepoBranch(e.target.value)}
              placeholder="main"
              disabled={running || extracting}
            />
          </div>
          <div className="flex-1 min-w-[140px]">
            <label className="mb-1 block text-xs font-medium text-text-muted-light dark:text-text-muted-dark">
              Subdir (opt)
            </label>
            <Input
              value={repoPath}
              onChange={(e) => setRepoPath(e.target.value)}
              placeholder="contracts/src/"
              disabled={running || extracting}
            />
          </div>
          <Button
            size="sm"
            variant="secondary"
            disabled={running || extracting || !repoUrl.trim()}
            onClick={handleRepoExtract}
          >
            {extracting ? <Loader2 size={14} className="animate-spin" /> : <GitBranch size={14} />}
            {" "}Extract
          </Button>
        </div>
      </div>

      {/* ----- Info bar ----- */}
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-text-muted-light dark:text-text-muted-dark">
        <span>{stats.lines} lines</span>
        <span>{stats.chars} chars</span>
        {stats.pragma && <span className="text-brand-dark">{stats.pragma}</span>}
        {stats.hasContract && <span className="text-success">✓ contract detected</span>}
        {!stats.hasContract && contractSource.trim().length > 0 && (
          <span className="text-warning">⚠ No contract keyword</span>
        )}
        {running && (
          <span className="ml-auto flex items-center gap-1 text-brand-dark">
            <Info size={12} /> Read-only during audit
          </span>
        )}
      </div>

      {/* ----- Warnings ----- */}
      {warnings.length > 0 && !running && (
        <div className="mt-2 rounded-app-sm border border-warning/30 bg-warning/10 p-2.5 text-xs space-y-1">
          {warnings.map((w, i) => (
            <p key={i} className="flex items-start gap-1.5 text-warning">
              <AlertTriangle size={12} className="mt-0.5 shrink-0" />
              {w}
            </p>
          ))}
        </div>
      )}
    </Card>
  );
}
