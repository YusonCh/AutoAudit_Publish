"""
Foundry sandbox execution module.

Goals:
- Wrap forge test execution in a deterministic, reproducible environment.
- Use docker-py to run untrusted PoCs in one-shot isolated containers.
- Expose a repair-loop interface so callers can retry with PoCs repaired from compile/runtime logs.

Notes:
- This module only handles safe execution, log collection, and error parsing.
- PoC repair from error logs is implemented by the upper-layer PoC agent or LangGraph node.
- max_retries plus repair_callback creates a bounded self-repair loop.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, Optional, Tuple

from sandbox.console_print import sandbox_console_print

try:
    import docker
    from docker.models.containers import Container
except Exception:  # pragma: no cover
    docker = None
    Container = object  # type: ignore

# Default to offline execution when no RPC is configured, avoiding public-node failures during local audits.
DEFAULT_PUBLIC_MAINNET_RPC = ""

logger = logging.getLogger(__name__)


def _solidity_declared_names(source: str) -> list[str]:
    """Return top-level Solidity type names that can be imported by filename."""
    seen: set[str] = set()
    names: list[str] = []
    for match in re.finditer(r"\b(?:contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)", source or ""):
        name = match.group(1)
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names


def _solidity_src_import_filenames(source: str) -> list[str]:
    """Return Solidity filenames imported from src/ by a Foundry test."""
    seen: set[str] = set()
    names: list[str] = []
    for match in re.finditer(r"""import\s+(?:\{[^}]*\}\s+from\s+)?["'](?:\.\./)?src/([^"']+\.sol)["']""", source or ""):
        filename = Path(match.group(1)).name
        if filename and filename not in seen:
            seen.add(filename)
            names.append(filename)
    return names


def _solidity_src_named_imports(source: str) -> list[tuple[str, str]]:
    """Return (imported symbol, Solidity filename) pairs for src/ named imports."""
    seen: set[tuple[str, str]] = set()
    imports: list[tuple[str, str]] = []
    pattern = r"""import\s+\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:as\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\}\s+from\s+["'](?:\.\./)?src/([^"']+\.sol)["']"""
    for match in re.finditer(pattern, source or ""):
        item = (match.group(1), Path(match.group(2)).name)
        if item not in seen:
            seen.add(item)
            imports.append(item)
    return imports


# ---------------------------------------------------------------------------
# Common Solidity interface stubs auto-injected when LLM PoCs reference them
# without an import.  These are minimal interface definitions — they only declare
# the functions most PoCs actually call, not the full EIP specification.
# ---------------------------------------------------------------------------
_COMMON_INTERFACE_STUBS: dict[str, str] = {
    "IERC20": """\
interface IERC20 {
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function allowance(address owner, address spender) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
}""",
    "IERC721": """\
interface IERC721 {
    function balanceOf(address owner) external view returns (uint256);
    function ownerOf(uint256 tokenId) external view returns (address);
    function safeTransferFrom(address from, address to, uint256 tokenId) external;
    function transferFrom(address from, address to, uint256 tokenId) external;
    function approve(address to, uint256 tokenId) external;
    function getApproved(uint256 tokenId) external view returns (address);
    function setApprovalForAll(address operator, bool approved) external;
    function isApprovedForAll(address owner, address operator) external view returns (bool);
}""",
    "IERC721Receiver": """\
interface IERC721Receiver {
    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
        external returns (bytes4);
}""",
    "IERC1155": """\
interface IERC1155 {
    function balanceOf(address account, uint256 id) external view returns (uint256);
    function balanceOfBatch(address[] calldata accounts, uint256[] calldata ids)
        external view returns (uint256[] memory);
    function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes calldata data) external;
    function safeBatchTransferFrom(address from, address to, uint256[] calldata ids, uint256[] calldata amounts, bytes calldata data) external;
    function setApprovalForAll(address operator, bool approved) external;
    function isApprovedForAll(address account, address operator) external view returns (bool);
}""",
    "IERC1155Receiver": """\
interface IERC1155Receiver {
    function onERC1155Received(address operator, address from, uint256 id, uint256 value, bytes calldata data)
        external returns (bytes4);
    function onERC1155BatchReceived(address operator, address from, uint256[] calldata ids, uint256[] calldata values, bytes calldata data)
        external returns (bytes4);
}""",
}

# Well-known type names that are common in Solidity and should NOT trigger
# stub injection (they come from forge-std or are built-in).
_WELL_KNOWN_TYPES: set[str] = {
    "Test", "Script", "Vm", "console", "StdAssertions", "StdCheats",
    "CommonBase", "StdConstants",
}


def _detect_missing_interface_references(
    poc_source: str, target_source: str
) -> list[str]:
    """Return interface names referenced in the PoC but never imported or declared.

    Scans ``contract X is Y`` inheritance and explicit type references, subtracts
    types declared in the PoC itself, in the target contract, and known forge-std
    types.  Returns only names that match entries in _COMMON_INTERFACE_STUBS.
    """
    if not poc_source:
        return []

    # 1. Types declared inside the PoC itself
    declared_in_poc: set[str] = set()
    for m in re.finditer(
        r"\b(?:contract|interface|library|abstract\s+contract)\s+([A-Za-z_][A-Za-z0-9_]*)",
        poc_source,
    ):
        declared_in_poc.add(m.group(1))

    # 2. Types declared in target source
    declared_in_target: set[str] = set()
    if target_source:
        for m in re.finditer(
            r"\b(?:contract|interface|library|abstract\s+contract)\s+([A-Za-z_][A-Za-z0-9_]*)",
            target_source,
        ):
            declared_in_target.add(m.group(1))

    # 3. Imported paths — extract the last path segment for bare-name matching
    #    e.g. "forge-std/Test.sol" → {"Test"}
    imported_files: set[str] = set()
    for m in re.finditer(
        r"""import\s+(?:\{[^}]*\}\s+from\s+)?["']([^"']+)["']""",
        poc_source,
    ):
        imported_files.add(Path(m.group(1)).stem)

    # 4. Types referenced via `contract X is Y` or `is Y, Z, ...`
    referenced_types: set[str] = set()
    for m in re.finditer(
        r"\b(?:contract|abstract\s+contract)\s+[A-Za-z_][A-Za-z0-9_]*\s+is\s+([^{]+)\{",
        poc_source,
    ):
        bases = m.group(1)
        for base in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)", bases):
            referenced_types.add(base)

    # 5. Also catch type usage in variable declarations and casts, e.g.
    #    "IERC20 public token;" or "IERC20(token).transfer(...)"
    for m in re.finditer(
        r"\b([A-Z][A-Za-z0-9_]{2,})\s+(?:public|private|internal|immutable|constant)\s+\w+",
        poc_source,
    ):
        referenced_types.add(m.group(1))

    # Determine which are truly missing
    defined_or_imported = (
        declared_in_poc | declared_in_target | imported_files | _WELL_KNOWN_TYPES
    )
    missing = referenced_types - defined_or_imported

    # Only return names for which we have a stub
    return sorted(m for m in missing if m in _COMMON_INTERFACE_STUBS)


def _extract_target_enums(target_source: str) -> dict[str, str]:
    """Extract enum declarations from target contract source.

    Returns a dict mapping enum name → full enum definition block
    (including the ``enum Name { ... }`` body), suitable for writing
    as standalone .sol files that the PoC can import.
    """
    if not target_source:
        return {}
    enums: dict[str, str] = {}
    for match in re.finditer(
        r'\benum\s+([A-Za-z_]\w*)\s*\{([^}]*)\}',
        target_source,
    ):
        name = match.group(1)
        body = match.group(2).strip()
        # skip empty enums (shouldn't happen but be safe)
        if not name or not body:
            continue
        enums[name] = f"enum {name} {{\n        {body}\n    }}"
    return enums


def _auto_inject_target_enums(tmpdir: Path, target_source: str) -> None:
    """Write each target-contract enum to its own .sol file under src/.

    PoC code that references bare enum names (e.g. ``State.COMPLETE``)
    can then import them via ``import "../src/State.sol"``.
    """
    enums = _extract_target_enums(target_source)
    resolved_solc = _detect_solc_version(target_source)
    for enum_name, enum_def in enums.items():
        enum_path = tmpdir / "src" / f"{enum_name}.sol"
        if not enum_path.exists():
            enum_path.write_text(
                f"// SPDX-License-Identifier: MIT\n"
                f"pragma solidity ^{resolved_solc};\n\n"
                f"{enum_def}\n",
                encoding="utf-8",
            )


def _detect_enum_references(poc_source: str, target_source: str) -> list[str]:
    """Return enum names the PoC references that are declared in the target.

    Scans the PoC for bare type references like ``State.COMPLETE`` or
    ``State(0)`` and returns the ones whose enum definition lives inside
    the target contract (not the PoC itself).
    """
    target_enums = set(_extract_target_enums(target_source).keys())
    if not target_enums:
        return []
    # Types declared in the PoC itself (shouldn't need an import)
    declared_in_poc: set[str] = set()
    for m in re.finditer(
        r'\benum\s+([A-Za-z_]\w*)\s*\{',
        poc_source,
    ):
        declared_in_poc.add(m.group(1))
    missing = target_enums - declared_in_poc
    # Only return enums that the PoC actually uses
    used: list[str] = []
    for name in sorted(missing):
        if re.search(rf'\b{re.escape(name)}\.\w+', poc_source):
            used.append(name)
    return used


def _inject_enum_imports(poc_source: str, target_source: str) -> str:
    """Insert ``import "../src/<Enum>.sol"`` for any target enum the PoC uses."""
    needed = _detect_enum_references(poc_source, target_source)
    if not needed:
        return poc_source
    # Find the right insertion point (after existing imports)
    insert_at = 0
    for match in re.finditer(
        r'^\s*(// SPDX-License-Identifier:.*|pragma\s+solidity\s+[^;]+;|import\s+[^;]+;)\s*\n',
        poc_source,
        flags=re.MULTILINE,
    ):
        insert_at = max(insert_at, match.end())
    imports_block = "\n".join(
        f'import "../src/{name}.sol";' for name in needed
    )
    return poc_source[:insert_at] + imports_block + "\n" + poc_source[insert_at:]


def _detect_solc_version(*sources: str) -> str:
    """Extract the best Solidity version to use from pragma statements.

    Scans all provided source strings for ``pragma solidity ...`` and returns
    the highest major.minor version found.  Falls back to ``0.8.23`` when no
    pragma is present.
    """
    best = (0, 0, 0)
    for src in sources:
        for m in re.finditer(
            r"pragma\s+solidity\s+([\^~>=]?\s*(\d+)\.(\d+)\.(\d+))", src or ""
        ):
            try:
                major = int(m.group(2))
                minor = int(m.group(3))
                patch = int(m.group(4))
                if (major, minor, patch) > best:
                    best = (major, minor, patch)
            except (ValueError, IndexError):
                continue
    if best > (0, 0, 0):
        return f"{best[0]}.{best[1]}.{best[2]}"
    return "0.8.23"


def _needs_network_for_solc(solc_version: str) -> bool:
    """Return True if the requested solc version is unlikely to be pre-installed.

    The Docker image ships with 0.8.23 pre-warmed.  Any other version probably
    requires Foundry to download it at runtime, which needs network access.
    """
    return solc_version != "0.8.23"


def _chmod_workspace(root: Path) -> None:
    """Recursively set workspace permissions so the container uid 2000 can read/write.

    On Docker Desktop for Windows, bind-mounted host directories may appear owned
    by root inside the Linux container regardless of the host ACLs.  A pre-emptive
    ``chmod -R 777`` in the container command covers the remaining cases where the
    host-side ``os.chmod`` does not translate through the Docker file-sharing layer.
    """
    try:
        os.chmod(root, 0o777)
    except OSError:
        pass
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            try:
                os.chmod(os.path.join(dirpath, d), 0o777)
            except OSError:
                pass
        for f in filenames:
            try:
                os.chmod(os.path.join(dirpath, f), 0o666)
            except OSError:
                pass


def _sanitize_contract_source(source: str) -> str:
    """Fix common formatting artifacts in Solidity source code.

    Handles double curly braces (``{{`` / ``}}``) that leak from Python
    ``.format()`` escape syntax when templates are rendered with ``str.replace()``
    instead of ``str.format()``.
    """
    if not source:
        return source
    if "{{" in source or "}}" in source:
        source = source.replace("{{", "{").replace("}}", "}")
    return source


def _rename_single_solidity_type(source: str, new_name: str) -> str:
    """Best-effort alias source by renaming the first declared Solidity type."""
    if not new_name or new_name in _solidity_declared_names(source):
        return source
    return re.sub(
        r"\b(contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)",
        lambda match: f"{match.group(1)} {new_name}",
        source or "",
        count=1,
    )


@dataclass
class SandboxConfig:
    image: str = "autoaudit-foundry-sandbox:latest"
    # Script passed to `bash -lc` inside the container.
    forge_command: str | Tuple[str, ...] = "cd /work && forge test -vv"
    timeout_seconds: int = 30
    mem_limit: str = "1g"
    nano_cpus: int = int(1e9)
    network_disabled: bool = True
    poc_filename: str = "Attack.t.sol"
    # Mainnet fork mode: when set, the container gets network access and `forge test`
    # receives `--fork-url "$ETH_RPC_URL"`.
    # Tests may also call vm.createSelectFork(vm.envString("ETH_RPC_URL")), which uses
    # the same environment variable.
    # If unset, AUTOAUDIT_ETH_RPC_URL may provide the value, avoiding accidental use of
    # a host ETH_RPC_URL meant for another purpose.
    # If still unset, DEFAULT_PUBLIC_MAINNET_RPC is used for convenient local testing.
    # Pass eth_rpc_url="" or set AUTOAUDIT_STRICT_OFFLINE_SANDBOX=1 to disable forking.
    eth_rpc_url: Optional[str] = None
    fork_block_number: Optional[int] = None


@dataclass
class ExecutionResult:
    success: bool
    exit_code: Optional[int]
    stdout: str
    stderr: str
    error_type: Optional[str] = None  # compile_error | test_fail | infra_error
    compiler_errors: Optional[str] = None
    test_summary: Optional[str] = None
    timed_out: bool = False

    def to_dict(self) -> Dict:
        return asdict(self)


class FoundrySandbox:
    def __init__(self, config: Optional[SandboxConfig] = None):
        self.config = config or SandboxConfig()
        self._resolved_solc: str = "0.8.23"  # set by _prepare_workspace
        if docker is None:
            raise RuntimeError(
                "docker SDK not installed. Run: pip install docker"
            )
        self._client = docker.from_env()
        try:
            self._client.ping()
        except Exception as e:  # pragma: no cover
            raise RuntimeError(
                "Cannot connect to Docker daemon. Start Docker Desktop (or dockerd)."
            ) from e

    def run_once(
        self, poc_source: str, target_contract_source: Optional[str] = None
    ) -> ExecutionResult:
        with self._prepare_workspace(
            poc_source, target_contract_source=target_contract_source
        ) as workdir:
            return self._run_in_container(workdir)

    def run_gas_report(
        self, poc_source: str, target_contract_source: Optional[str] = None
    ) -> ExecutionResult:
        """Run forge test --gas-report and return gas profile results."""
        saved = self.config.forge_command
        try:
            self.config.forge_command = "cd /work && forge test --gas-report -vv"
            with self._prepare_workspace(
                poc_source, target_contract_source=target_contract_source
            ) as workdir:
                return self._run_in_container(workdir)
        finally:
            self.config.forge_command = saved

    @staticmethod
    def check_health(timeout: int = 10) -> dict:
        """
        Check sandbox health: Docker availability, image existence, Foundry version.

        Returns:
            dict with keys: docker_ok, image_exists, foundry_version, error (if any).
        """
        result: dict = {
            "docker_ok": False,
            "image_ok": False,
            "foundry_version": None,
            "error": None,
        }
        try:
            import docker as _docker
            client = _docker.from_env()
            client.ping()
            result["docker_ok"] = True
        except Exception as e:
            result["error"] = f"Docker not available: {e}"
            return result

        try:
            client.images.get("autoaudit-foundry-sandbox:latest")
            result["image_ok"] = True
        except Exception:
            result["image_ok"] = False
            result["error"] = "Docker image 'autoaudit-foundry-sandbox:latest' not found. Build it: docker compose -f sandbox/docker-compose.yml build foundry-sandbox"
            return result

        try:
            container = client.containers.run(
                image="autoaudit-foundry-sandbox:latest",
                entrypoint=["forge"],
                command=["--version"],
                network_disabled=True,
                detach=True,
                mem_limit="256m",
                nano_cpus=int(5e8),
                security_opt=["no-new-privileges"],
                pids_limit=64,
                user="2000:2000",
            )
            try:
                container.wait(timeout=timeout)
                logs = container.logs(stdout=True, stderr=True)
                result["foundry_version"] = (logs or b"").decode("utf-8", errors="replace").strip()
            finally:
                container.remove(force=True)
        except Exception as e:
            result["error"] = f"Foundry unavailable: {e}"

        return result

    def run_with_repair(
        self,
        initial_poc: str,
        target_contract_source: Optional[str] = None,
        max_retries: int = 5,
        repair_callback: Optional[Callable[[str, str, int], str]] = None,
    ) -> Tuple[ExecutionResult, Iterable[Dict]]:
        history = []
        current_poc = initial_poc
        result: Optional[ExecutionResult] = None

        for attempt in range(1, max_retries + 1):
            with self._prepare_workspace(
                current_poc, target_contract_source=target_contract_source
            ) as workdir:
                result = self._run_in_container(workdir)

            history.append(
                {
                    "attempt": attempt,
                    "poc": current_poc,
                    "result": result.to_dict(),
                }
            )

            if result.success:
                return result, history
            if repair_callback is None:
                break
            if attempt >= max_retries:
                break
            if result.timed_out or result.error_type == "infra_error":
                break

            logs = (result.stdout or "") + "\n" + (result.stderr or "")
            try:
                repaired_poc = repair_callback(current_poc, logs, attempt)
                history[-1]["repair_applied"] = True
                history[-1]["repaired_poc"] = repaired_poc
                current_poc = repaired_poc
            except Exception as e:
                history[-1]["repair_applied"] = False
                history[-1]["repair_error"] = str(e)
                break

        if result is None:  # pragma: no cover
            result = ExecutionResult(
                success=False,
                exit_code=None,
                stdout="",
                stderr="No execution attempts were made.",
                error_type="infra_error",
                compiler_errors=None,
                test_summary=None,
                timed_out=False,
            )
        return result, history

    class _TempWorkspace:
        def __init__(self, path: Path):
            self.path = path

        def __enter__(self) -> Path:
            return self.path

        def __exit__(self, exc_type, exc, tb) -> None:
            try:
                shutil.rmtree(self.path, ignore_errors=True)
            except Exception:
                pass

    def _prepare_workspace(
        self, poc_source: str, target_contract_source: Optional[str]
    ) -> "_TempWorkspace":
        tmpdir = Path(tempfile.mkdtemp(prefix="autoaudit_foundry_"))
        (tmpdir / "src").mkdir(parents=True, exist_ok=True)
        (tmpdir / "test").mkdir(parents=True, exist_ok=True)

        if target_contract_source:
            target_contract_source = _sanitize_contract_source(target_contract_source)
            (tmpdir / "src" / "Target.sol").write_text(
                target_contract_source, encoding="utf-8"
            )
            for name in _solidity_declared_names(target_contract_source):
                target_path = tmpdir / "src" / f"{name}.sol"
                if target_path.name != "Target.sol":
                    target_path.write_text(target_contract_source, encoding="utf-8")
            for filename in _solidity_src_import_filenames(poc_source):
                target_path = tmpdir / "src" / filename
                if target_path.name != "Target.sol":
                    target_path.write_text(target_contract_source, encoding="utf-8")
            for symbol, filename in _solidity_src_named_imports(poc_source):
                if symbol not in _solidity_declared_names(target_contract_source):
                    target_path = tmpdir / "src" / filename
                    if target_path.name != "Target.sol":
                        target_path.write_text(
                            _rename_single_solidity_type(target_contract_source, symbol),
                            encoding="utf-8",
                        )

        # Auto-inject common interface stubs when the PoC references them
        # without an import (e.g. "contract TestERC20 is IERC20").
        # This eliminates ~50% of compile errors caused by LLMs assuming
        # OpenZeppelin interfaces are "always available".
        missing = _detect_missing_interface_references(
            poc_source, target_contract_source or ""
        )
        for name in missing:
            stub_path = tmpdir / "src" / f"{name}.sol"
            if not stub_path.exists():
                stub_path.write_text(
                    "// SPDX-License-Identifier: MIT\n"
                    f"pragma solidity ^0.8.0;\n\n"
                    f"{_COMMON_INTERFACE_STUBS[name]}\n",
                    encoding="utf-8",
                )
            logger.debug("sandbox: auto-injected stub for %s", name)

        # Auto-inject enum definitions from the target contract so PoC files
        # can reference them directly (e.g., "State.COMPLETE" instead of
        # "Target.State.COMPLETE").  LLMs frequently reference contract-internal
        # enums in PoC code, causing "Undeclared identifier" errors.
        _auto_inject_target_enums(tmpdir, target_contract_source or "")

        # Inject imports for any target-contract enums the PoC uses.
        poc_source = _inject_enum_imports(poc_source, target_contract_source or "")

        (tmpdir / "test" / self.config.poc_filename).write_text(
            poc_source, encoding="utf-8"
        )

        # Detect Solidity version from the target contract's pragma so Foundry
        # can select (or auto-download) the correct compiler.  Falls back to
        # 0.8.23 when no pragma is found.
        resolved_solc = _detect_solc_version(
            target_contract_source or "", poc_source
        )
        self._resolved_solc = resolved_solc

        foundry_toml = tmpdir / "foundry.toml"
        foundry_toml.write_text(
            "[profile.default]\n"
            "src = 'src'\n"
            "test = 'test'\n"
            "libs = ['lib', '/opt/lib']\n"
            "remappings = [\n"
            "    '@openzeppelin/=/opt/lib/openzeppelin-contracts/',\n"
            "    '@solmate/=/opt/lib/solmate/src/',\n"
            "]\n"
            f"solc_version = '{resolved_solc}'\n"
            "optimizer = true\n"
            "optimizer_runs = 200\n"
            "via_ir = true\n"
            "auto_detect_solc = true\n",
            encoding="utf-8",
        )

        # Ensure the workspace is world-readable/writable so the container's
        # non-root user (uid 2000) can access it through Docker Desktop bind
        # mounts, where Windows-hosted files may map to root ownership inside
        # the Linux container.
        _chmod_workspace(tmpdir)

        return self._TempWorkspace(tmpdir)

    @staticmethod
    def _resolved_fork_rpc_url(cfg: "SandboxConfig") -> Optional[str]:
        if cfg.eth_rpc_url is not None:
            u = str(cfg.eth_rpc_url).strip()
            return u or None
        url = os.environ.get("AUTOAUDIT_ETH_RPC_URL", "").strip()
        if url:
            return url
        strict = os.environ.get("AUTOAUDIT_STRICT_OFFLINE_SANDBOX", "").strip().lower()
        if strict in ("1", "true", "yes", "on"):
            return None
        return DEFAULT_PUBLIC_MAINNET_RPC

    @staticmethod
    def _inject_forge_fork_flags(
        shell_cmd: str, fork_block_number: Optional[int]
    ) -> str:
        if "--fork-url" in shell_cmd:
            return shell_cmd
        marker = "forge test"
        i = shell_cmd.find(marker)
        if i == -1:
            return shell_cmd
        j = i + len(marker)
        extra = ' --fork-url "$ETH_RPC_URL"'
        if fork_block_number is not None:
            extra += f" --fork-block-number {int(fork_block_number)}"
        return shell_cmd[:j] + extra + shell_cmd[j:]

    def _run_in_container(self, workdir: Path) -> ExecutionResult:
        cfg = self.config
        stdout = ""
        stderr = ""
        exit_code: Optional[int] = None
        timed_out = False

        forge_command = cfg.forge_command
        if isinstance(forge_command, (tuple, list)):
            if (
                len(forge_command) >= 3
                and forge_command[0] == "bash"
                and forge_command[1] == "-lc"
            ):
                forge_command = str(forge_command[2])
            else:
                forge_command = " ".join(str(p) for p in forge_command)

        fork_rpc = self._resolved_fork_rpc_url(cfg)
        env = {"FOUNDRY_PROFILE": "default"}
        # If the target contract needs a solc version that isn't pre-installed
        # (anything other than 0.8.23), let Foundry download it at runtime.
        resolved_solc = getattr(self, "_resolved_solc", "0.8.23")
        network_disabled = cfg.network_disabled and not _needs_network_for_solc(
            resolved_solc
        )
        if fork_rpc:
            env["ETH_RPC_URL"] = fork_rpc
            network_disabled = False
            forge_command = self._inject_forge_fork_flags(
                forge_command, cfg.fork_block_number
            )

        # Inside the container the bind-mounted /work may appear owned by root
        # even though the host-side _chmod_workspace already set 777.  This
        # container-side chmod is a defence-in-depth fallback that silently
        # succeeds when the filesystem supports it and is a no-op otherwise.
        _chmod_preamble = "chmod -R 777 /work 2>/dev/null || true; "
        if "/work" in forge_command and not forge_command.startswith(_chmod_preamble):
            forge_command = _chmod_preamble + forge_command

        container: Optional[Container] = None
        try:
            logger.info(
                "sandbox docker: starting container image=%s network_disabled=%s timeout=%ss",
                cfg.image,
                network_disabled,
                cfg.timeout_seconds,
            )
            sandbox_console_print(
                f"[AutoAudit] sandbox docker: run image={cfg.image} "
                f"network_disabled={network_disabled}"
            )
            container = self._client.containers.run(
                image=cfg.image,
                entrypoint=["bash"],
                command=["-lc", forge_command],
                volumes={str(workdir): {"bind": "/work", "mode": "rw"}},
                network_disabled=network_disabled,
                detach=True,
                mem_limit=cfg.mem_limit,
                nano_cpus=cfg.nano_cpus,
                security_opt=["no-new-privileges"],
                pids_limit=256,
                user="2000:2000",
                working_dir="/work",
                environment=env,
            )
            cid = getattr(container, "id", None) or ""
            short_id = (cid[:12] + "…") if len(cid) > 12 else cid
            logger.info("sandbox docker: container created id=%s, waiting for forge test", short_id)
            sandbox_console_print(
                f"[AutoAudit] sandbox docker: container id={short_id} waiting for forge"
            )
            wait_result = container.wait(timeout=cfg.timeout_seconds)
            if isinstance(wait_result, dict):
                exit_code = wait_result.get("StatusCode")
            else:
                exit_code = int(wait_result)
            logs = container.logs(stdout=True, stderr=True)
            stdout = (logs or b"").decode("utf-8", errors="replace")
            stderr = ""
            logger.info(
                "sandbox docker: forge finished id=%s exit_code=%s stdout_bytes~%s",
                short_id,
                exit_code,
                len(stdout.encode("utf-8", errors="replace")),
            )
            sandbox_console_print(
                f"[AutoAudit] sandbox docker: forge done id={short_id} exit_code={exit_code}"
            )
        except Exception as e:
            timed_out = "timed out" in str(e).lower()
            stderr = f"Sandbox infra error: {e}"
            logger.warning(
                "sandbox docker: container run failed timed_out=%s: %s",
                timed_out,
                e,
                exc_info=True,
            )
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                    logger.debug("sandbox docker: container removed")
                except Exception:
                    pass

        if timed_out:
            return ExecutionResult(
                success=False,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr or "forge test execution timed out.",
                error_type="infra_error",
                compiler_errors=None,
                test_summary=None,
                timed_out=True,
            )
        return self._post_process(stdout=stdout, stderr=stderr, exit_code=exit_code)

    def _post_process(
        self, stdout: str, stderr: str, exit_code: Optional[int]
    ) -> ExecutionResult:
        text = (stdout or "") + "\n" + (stderr or "")
        compile_patterns = [
            r"CompilerError:",
            r"Compiler run failed",
            r"Compilation failed",
            r"ParserError:",
            r"TypeError:",
            r"Error: Expected",
            r"invalid solc version",
            r"No solc version exists",
            r"solc version.*not found",
            r"Unsupported solc version",
        ]
        is_compile_error = any(re.search(p, text) for p in compile_patterns)

        test_summary = None
        for pattern in (r"Tests:.*", r"Suite result:.*"):
            m = re.search(pattern, text)
            if m:
                test_summary = m.group(0).strip()
                break

        success = exit_code == 0 and not is_compile_error
        if is_compile_error:
            err_type = "compile_error"
            compiler_err = self._extract_compiler_errors(text)
        elif exit_code and exit_code != 0:
            err_type = "test_fail"
            compiler_err = None
        elif exit_code is None:
            err_type = "infra_error"
            compiler_err = None
        else:
            err_type = None
            compiler_err = None

        if test_summary is None and exit_code is not None:
            if exit_code == 0:
                test_summary = "forge test exited successfully (exit code 0)."
            else:
                test_summary = f"forge test failed (exit code {exit_code})."

        return ExecutionResult(
            success=success,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            error_type=err_type,
            compiler_errors=compiler_err,
            test_summary=test_summary,
            timed_out=False,
        )

    @staticmethod
    def _extract_compiler_errors(text: str) -> str:
        lines = text.splitlines()
        important: list[str] = []
        for i, line in enumerate(lines):
            if "Error" in line or "CompilerError" in line or "ParserError" in line:
                start = max(0, i - 2)
                end = min(len(lines), i + 3)
                important.extend(lines[start:end])
                important.append("----")
        return "\n".join(important).strip()


def main() -> None:
    import sys

    data_raw = sys.stdin.read()
    if not data_raw.strip():
        print(json.dumps({"error": "empty stdin"}))
        return

    try:
        req = json.loads(data_raw)
    except Exception as e:
        print(json.dumps({"error": f"invalid json: {e}"}))
        return

    action = req.get("action")
    if action != "run_forge_test":
        print(json.dumps({"error": f"unsupported action: {action}"}))
        return

    poc_source = req.get("poc_source") or ""
    max_retries = int(req.get("max_retries") or 1)
    fb = req.get("fork_block_number")
    fork_block: Optional[int] = None
    if fb is not None and fb != "":
        try:
            fork_block = int(fb)
        except (TypeError, ValueError):
            print(json.dumps({"error": f"invalid fork_block_number: {fb!r}"}))
            return

    try:
        sc_kwargs: Dict[str, object] = {"fork_block_number": fork_block}
        if "eth_rpc_url" in req:
            er = req.get("eth_rpc_url")
            sc_kwargs["eth_rpc_url"] = er.strip() if isinstance(er, str) else None
        sandbox = FoundrySandbox(SandboxConfig(**sc_kwargs))
    except Exception as e:
        print(json.dumps({"error": f"init sandbox failed: {e}"}))
        return

    result, history = sandbox.run_with_repair(
        initial_poc=poc_source,
        max_retries=max_retries,
        repair_callback=None,
    )
    print(
        json.dumps(
            {"final_result": result.to_dict(), "history": list(history)},
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
