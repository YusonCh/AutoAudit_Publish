"""
eval/pipeline/step_evaluator.py — Per-stage execution logic.

Runs each stage of the vulnerability detection pipeline for a single test case:
    Stage 0: Load input
    Stage 1: KG evidence retrieval
    Stage 2: RAG hybrid search
    Stage 3: LLM classification
    Stage 4: LLM Judge
    Stage 5: Sandbox PoC (optional)
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Path setup
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from .schemas import (
    StageOutput,
    PerCaseResult,
    LLMJudgeResult,
    GroundTruthInfo,
    PIPELINE_STAGES,
)
from .llm_judge import LLMJudge


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _make_stage(stage: str, status: str = "success", **data: Any) -> StageOutput:
    return StageOutput(stage=stage, status=status, timestamp=_now_iso(), data=data)


def _make_error_stage(stage: str, error: str, error_type: str = "unknown") -> StageOutput:
    return StageOutput(
        stage=stage, status="error", timestamp=_now_iso(),
        error=error, error_type=error_type,
    )


# ---------------------------------------------------------------------------
# StepEvaluator
# ---------------------------------------------------------------------------


class StepEvaluator:
    """Runs the step-by-step evaluation pipeline for test cases.

    Parameters
    ----------
    model : str
        Model ID for LLM classification (e.g. "deepseek-v4-pro").
    api_key : str | None
        API key for the LLM provider.
    base_url : str | None
        Base URL for the OpenAI-compatible API.
    mode : str
        "quick" = skip sandbox; "deep" = full pipeline with Docker sandbox.
    skip_stages : set[str]
        Stage names to skip.
    top_k : int
        Number of RAG retrieval results.
    """

    def __init__(
        self,
        model: str = "deepseek-v4-pro",
        api_key: str | None = None,
        base_url: str | None = None,
        mode: str = "quick",
        skip_stages: set[str] | None = None,
        top_k: int = 5,
    ) -> None:
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.mode = mode  # "quick" or "deep"
        self.skip_stages = skip_stages or set()
        self.top_k = top_k

        # Lazy-initialized components
        self._judge: LLMJudge | None = None
        self._kg_db_path: Path | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def evaluate_case(self, case: dict, case_index: int = 0) -> PerCaseResult:
        """Run full pipeline on one test case.

        Args:
            case: dict with keys: case_id, name, code, ground_truth,
                  ground_truth_protocol, top_k
            case_index: sequential index for progress display

        Returns:
            PerCaseResult with all stage outputs and LLM judge verdict.
        """
        case_id = case.get("case_id", case_index)
        name = case.get("name", f"case_{case_id}")
        code = case.get("code", "")
        gt_type = case.get("ground_truth", "")
        gt_protocol = case.get("ground_truth_protocol", "Unknown")
        gt_is_safe = (gt_type.lower() in ("none", "unknown", "") or not gt_type)

        gt_info = GroundTruthInfo(
            vuln_type=gt_type,
            protocol=gt_protocol,
            is_safe=gt_is_safe,
            severity="high",
        )

        result = PerCaseResult(
            case_id=case_id,
            name=name,
            ground_truth=gt_info,
            source_code=code,
            audit_model=self.model,
            judge_model=self.model,
        )

        t_case_start = time.perf_counter()
        completed_stages: list[str] = []

        # ── Stage 0: Input ──────────────────────────────────────────
        print(f"\n  [{case_index}] {name} (GT={gt_type})")
        if "stage0" not in self.skip_stages:
            result.stages["stage0_input"] = self._run_stage0(case, gt_info)
            completed_stages.append("input")

        # ── Stage 1: KG Mapping ─────────────────────────────────────
        if "stage1" not in self.skip_stages:
            t0 = time.perf_counter()
            try:
                result.stages["stage1_kg"] = self._run_stage1_kg(code)
            except Exception as e:
                result.stages["stage1_kg"] = _make_error_stage("stage1_kg", str(e))
                result.errors.append(f"stage1_kg: {e}")
            result.stages["stage1_kg"].duration_s = time.perf_counter() - t0
            completed_stages.append("kg")
            self._print_stage("KG", result.stages["stage1_kg"])

        # ── Stage 2: RAG Retrieval ──────────────────────────────────
        if "stage2" not in self.skip_stages:
            t0 = time.perf_counter()
            try:
                result.stages["stage2_rag"] = self._run_stage2_rag(code)
            except Exception as e:
                result.stages["stage2_rag"] = _make_error_stage("stage2_rag", str(e))
                result.errors.append(f"stage2_rag: {e}")
            result.stages["stage2_rag"].duration_s = time.perf_counter() - t0
            completed_stages.append("rag")
            self._print_stage("RAG", result.stages["stage2_rag"])

        # Collect detected type + analysis from RAG for later stages
        rag_detected_type = self._extract_detected_type(result.stages.get("stage2_rag"))
        rag_analysis = self._extract_analysis(result.stages.get("stage2_rag"))

        # ── Stage 3: LLM Classification ─────────────────────────────
        if "stage3" not in self.skip_stages:
            t0 = time.perf_counter()
            try:
                result.stages["stage3_llm_classifier"] = self._run_stage3_llm(code)
            except Exception as e:
                result.stages["stage3_llm_classifier"] = _make_error_stage("stage3_llm_classifier", str(e))
                result.errors.append(f"stage3_llm: {e}")
            result.stages["stage3_llm_classifier"].duration_s = time.perf_counter() - t0
            completed_stages.append("llm")
            # Propagate stage3 errors to result.errors
            stage3 = result.stages["stage3_llm_classifier"]
            if stage3.status == "error" and stage3.error:
                result.errors.append(f"stage3_llm_classifier: {stage3.error}")
            self._print_stage("LLM", result.stages["stage3_llm_classifier"])

        llm_detected_type = self._extract_detected_type(result.stages.get("stage3_llm_classifier"))
        llm_analysis = self._extract_analysis(result.stages.get("stage3_llm_classifier"))

        # Use the best available detection
        best_detected = llm_detected_type or rag_detected_type
        best_analysis = llm_analysis or rag_analysis

        # ── Stage 4: LLM Judge ──────────────────────────────────────
        if "stage4" not in self.skip_stages:
            t0 = time.perf_counter()
            try:
                judge = self._get_judge()
                r = judge.judge(
                    detected_type=best_detected,
                    detection_analysis=best_analysis,
                    ground_truth_type=gt_type,
                    contract_code=code,
                    case_id=case_id,
                )
                r.latency_s = time.perf_counter() - t0
                result.llm_judge = r
                result.overall_match = r.match
                result.stages["stage4_llm_judge"] = StageOutput(
                    stage="stage4_llm_judge",
                    status="success",
                    timestamp=_now_iso(),
                    duration_s=r.latency_s,
                    data=r.to_dict(),
                )
                # Propagate LLM judge errors (e.g. API unavailable, fallback used)
                if r.error:
                    result.stages["stage4_llm_judge"].status = "error"
                    result.stages["stage4_llm_judge"].error = r.error
                    result.stages["stage4_llm_judge"].error_type = "llm_unavailable"
                    result.errors.append(f"stage4_judge: {r.error}")
            except Exception as e:
                result.stages["stage4_llm_judge"] = _make_error_stage("stage4_llm_judge", str(e))
                result.errors.append(f"stage4_judge: {e}")
            completed_stages.append("judge")
            self._print_judge(result.llm_judge)

        # ── Stage 5: Sandbox (deep mode only) ───────────────────────
        if self.mode == "deep" and "stage5" not in self.skip_stages:
            t0 = time.perf_counter()
            try:
                result.stages["stage5_sandbox"] = self._run_stage5_sandbox(code, best_detected)
            except Exception as e:
                result.stages["stage5_sandbox"] = _make_error_stage("stage5_sandbox", str(e))
                result.errors.append(f"stage5_sandbox: {e}")
            result.stages["stage5_sandbox"].duration_s = time.perf_counter() - t0
            completed_stages.append("sandbox")
            self._print_stage("Sandbox", result.stages["stage5_sandbox"])
        elif self.mode == "quick":
            result.stages["stage5_sandbox"] = StageOutput(
                stage="stage5_sandbox",
                status="skipped",
                timestamp=_now_iso(),
                data={"reason": "quick_mode", "message": "Sandbox skipped in quick mode"},
            )

        # ── Finalize ────────────────────────────────────────────────
        result.total_duration_s = time.perf_counter() - t_case_start
        result.pipeline_path = "->".join(completed_stages)

        verdict_text = "MATCH" if result.overall_match else "MISMATCH"
        print(f"    [{verdict_text}] Total: {result.total_duration_s:.1f}s | "
              f"path: {result.pipeline_path}")

        return result

    def evaluate_all(self, cases: list[dict]) -> list[PerCaseResult]:
        """Run pipeline on all test cases sequentially."""
        results: list[PerCaseResult] = []
        total = len(cases)
        for i, case in enumerate(cases):
            result = self.evaluate_case(case, case_index=i + 1)
            results.append(result)
        return results

    # ------------------------------------------------------------------
    # Stage implementations
    # ------------------------------------------------------------------

    def _run_stage0(self, case: dict, gt_info: GroundTruthInfo) -> StageOutput:
        """Load and validate input."""
        return _make_stage("stage0_input",
            code=case.get("code", ""),
            ground_truth=gt_info.to_dict(),
            source=case.get("ground_truth_protocol", "Unknown"),
        )

    def _run_stage1_kg(self, code: str) -> StageOutput:
        """Query knowdit KG for relevant DeFi semantics and finding patterns."""
        db_path = self._get_kg_db_path()
        if db_path is None or not db_path.exists():
            return StageOutput(
                stage="stage1_kg", status="skipped",
                timestamp=_now_iso(),
                data={"reason": "no_kg_db", "message": "knowdit_kg.db not found"},
            )

        try:
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row

            # Infer DeFi categories from code keywords
            categories = self._infer_defi_categories(code)

            # Query semantic nodes by category
            semantics = []
            findings = []
            for cat, score in categories[:3]:
                rows = conn.execute(
                    """SELECT s.name, s.description, s.category
                       FROM semantic_node s
                       JOIN project_semantic ps ON s.id = ps.semantic_node_id
                       WHERE s.category LIKE ?
                       LIMIT 10""",
                    (f"%{cat}%",)
                ).fetchall()
                for row in rows:
                    semantics.append({
                        "name": row["name"],
                        "description": row["description"],
                        "category": row["category"],
                        "matched_defi_category": cat,
                    })

                # Get linked findings
                frows = conn.execute(
                    """SELECT DISTINCT af.title, af.description, af.severity
                       FROM audit_finding af
                       JOIN semantic_finding_link sfl ON af.id = sfl.audit_finding_id
                       JOIN semantic_node s ON sfl.semantic_node_id = s.id
                       WHERE s.category LIKE ?
                       LIMIT 10""",
                    (f"%{cat}%",)
                ).fetchall()
                for row in frows:
                    findings.append({
                        "title": row["title"],
                        "description": row["description"],
                        "severity": row["severity"],
                        "vuln_category": row["severity"],  # fallback — audit_finding has no vuln_category column
                        "matched_defi_category": cat,
                    })

            conn.close()

            return _make_stage("stage1_kg",
                defi_categories=[{"category": c, "score": s} for c, s in categories],
                matched_semantics=semantics,
                matched_findings=findings,
                semantic_count=len(semantics),
                finding_count=len(findings),
            )
        except Exception as e:
            return _make_error_stage("stage1_kg", str(e), "kg_query_error")

    def _run_stage2_rag(self, code: str) -> StageOutput:
        """Run RAG hybrid search for similar POC records."""
        try:
            from rag.code_parser import extract_patterns
            from rag.hybrid_search import search

            code_analysis = extract_patterns(code)
            results = search(code, code_patterns=code_analysis, top_k=self.top_k)

            vulnerabilities = []
            for r in results:
                vulnerabilities.append({
                    "vuln_type": r.get("vuln_type", ""),
                    "similarity_score": r.get("similarity_score", 0.0),
                    "description": (r.get("description", "") or "")[:300],
                    "source_protocol": r.get("source_protocol", ""),
                    "matched_signatures": r.get("matched_signatures", []),
                })

            top_type = vulnerabilities[0]["vuln_type"] if vulnerabilities else ""
            top_score = vulnerabilities[0]["similarity_score"] if vulnerabilities else 0.0

            return _make_stage("stage2_rag",
                status="success",
                code_analysis={
                    "categories": code_analysis.get("categories", []),
                    "risk_sigs": code_analysis.get("risk_sigs", []),
                    "protective_sigs": code_analysis.get("protective_sigs", []),
                    "risk_score": code_analysis.get("risk_score", 0),
                },
                detected_vulnerabilities=vulnerabilities,
                top_detected_type=top_type,
                top_confidence=top_score,
                similar_cases_count=len(vulnerabilities),
            )
        except ImportError as e:
            return _make_error_stage("stage2_rag", f"RAG import error: {e}", "import_error")
        except Exception as e:
            return _make_error_stage("stage2_rag", str(e), "rag_error")

    def _run_stage3_llm(self, code: str) -> StageOutput:
        """Run LLM vulnerability classification."""
        data: dict[str, Any] = {}
        llm_had_error = False
        llm_error_msg = ""

        # Try two-stage classifier first
        try:
            from rag.auditor import Auditor
            auditor = Auditor(
                api_key=self.api_key,
                base_url=self.base_url or None,  # let Auditor resolve its own default
                model=self.model,
            )
            # One-shot (faster)
            r_simple = auditor.classify_simple(code)
            data["classify_simple"] = {
                "type": r_simple.get("type", ""),
                "analysis": (r_simple.get("analysis", "") or "")[:1000],
                "error": r_simple.get("error"),
            }
            if r_simple.get("error"):
                llm_had_error = True
                llm_error_msg = r_simple["error"]
        except Exception as e:
            data["classify_simple"] = {"type": "", "analysis": "", "error": str(e)}
            llm_had_error = True
            llm_error_msg = str(e)

        # Also run vuln_detector for comparison
        try:
            from rag.vuln_detector import detect
            rag_result = detect(code, top_k=self.top_k, use_llm=False)
            summary = rag_result.get("summary", {})
            # Deduplicate detected types (fix duplicate entries)
            raw_types = [v.get("vuln_type", "") for v in rag_result.get("detected_vulnerabilities", [])[:5]]
            seen: set[str] = set()
            detected_types: list[str] = []
            for t in raw_types:
                if t and t not in seen:
                    seen.add(t)
                    detected_types.append(t)
            unique_vulns = len(seen)
            data["rag_detection"] = {
                "top_type": summary.get("top_vuln_type", ""),
                "top_confidence": summary.get("top_confidence", 0.0),
                "risk_level": summary.get("risk_level", ""),
                "total_vulns": unique_vulns or summary.get("total_vulnerabilities", 0),
                "detected_types": detected_types,
            }
        except Exception as e:
            data["rag_detection"] = {"error": str(e)}

        # Determine primary detected type with garbled-output guard.
        # The LLM sometimes returns a truncated sentence fragment instead of a
        # vulnerability type label (e.g. "The `deposit` function").  When that
        # happens, fall back to the RAG result.
        llm_type = (data.get("classify_simple", {}).get("type") or "").strip()
        rag_type = (data.get("rag_detection", {}).get("top_type") or "").strip()
        primary_type = llm_type or rag_type

        # Heuristic: a valid vulnerability type label is short, doesn't start
        # with "The", and doesn't contain backticks or common sentence patterns.
        def _looks_garbled(t: str) -> bool:
            if not t:
                return True
            if len(t) > 80:                      # too long to be a type name
                return True
            if "`" in t:                         # markdown backticks
                return True
            low = t.lower()
            if low.startswith("the "):            # sentence fragment
                return True
            if any(kw in low for kw in ("function", "contract", "pragma",
                                         "solidity", "```", "analysis")):
                return True
            return False

        if _looks_garbled(llm_type):
            # LLM output is not a valid vulnerability type — fall back to RAG
            primary_type = rag_type
            if llm_type and not llm_had_error:
                data["classify_simple"]["error"] = (
                    f"LLM returned garbled type '{llm_type}' — falling back to RAG"
                )

        data["primary_detected_type"] = primary_type

        # If LLM classifier failed and RAG also has no results, mark as error
        rag_error = data.get("rag_detection", {}).get("error")
        if llm_had_error and rag_error:
            # Both LLM and RAG failed
            return _make_error_stage("stage3_llm_classifier",
                f"LLM classifier: {llm_error_msg}; RAG: {rag_error}", "llm_api_error")
        elif llm_had_error and not data.get("rag_detection", {}).get("top_type"):
            # LLM failed and RAG found nothing — stage has no usable result
            return _make_error_stage("stage3_llm_classifier",
                f"LLM classifier failed with no RAG fallback: {llm_error_msg}", "llm_api_error")

        return _make_stage("stage3_llm_classifier", **data)

    def _run_stage5_sandbox(self, code: str, vuln_type: str) -> StageOutput:
        """Generate and execute PoC in Docker Foundry sandbox."""
        import tempfile

        # ── Step 5a: Generate PoC via LLM ───────────────────────────
        poc_code = self._generate_poc(code, vuln_type)
        if not poc_code:
            return StageOutput(
                stage="stage5_sandbox", status="poc_unavailable",
                timestamp=_now_iso(),
                data={"poc_generated": False, "reason": "LLM PoC generation failed"},
                error="LLM failed to generate PoC code",
                error_type="poc_unavailable",
            )

        # ── Step 5b: Execute in sandbox ─────────────────────────────
        try:
            with tempfile.TemporaryDirectory(prefix="autoaudit_step_eval_") as tmp:
                tmpdir = Path(tmp)
                src_dir = tmpdir / "src"
                test_dir = tmpdir / "test"
                src_dir.mkdir()
                test_dir.mkdir(exist_ok=True)

                (src_dir / "Target.sol").write_text(code, encoding="utf-8")
                (test_dir / "Exploit.t.sol").write_text(poc_code, encoding="utf-8")
                (tmpdir / "foundry.toml").write_text(
                    '[profile.default]\nsolc = "0.8.20"\nffi = false\n'
                )

                # Try using the sandbox runner
                try:
                    sandbox_path = _PROJECT_ROOT / "sandbox"
                    if sandbox_path.exists():
                        sys.path.insert(0, str(_PROJECT_ROOT))
                        from sandbox.runner import FoundrySandbox

                        sandbox = FoundrySandbox(rpc_url="")
                        exec_result = sandbox.run_forge_test(str(tmpdir))

                        return _make_stage("stage5_sandbox",
                            poc_generated=True,
                            poc_code=poc_code[:2000],
                            compile_success=(exec_result.exit_code != 1),
                            test_passed=exec_result.success,
                            stdout=(exec_result.stdout or "")[:2000],
                            stderr=(exec_result.stderr or "")[:2000],
                            exit_code=exec_result.exit_code,
                            exploit_verified=exec_result.success,
                        )
                except ImportError:
                    pass
                except Exception as e:
                    pass

                # Fallback: forge CLI
                import subprocess
                try:
                    cp = subprocess.run(
                        ["forge", "test", "-vv"],
                        cwd=str(tmpdir),
                        capture_output=True, text=True, timeout=120,
                    )
                    compile_ok = "compiler" not in cp.stderr.lower() or "error" not in cp.stderr.lower()
                    return _make_stage("stage5_sandbox",
                        poc_generated=True,
                        poc_code=poc_code[:2000],
                        compile_success=compile_ok,
                        test_passed=(cp.returncode == 0),
                        stdout=cp.stdout[:2000],
                        stderr=cp.stderr[:2000],
                        exit_code=cp.returncode,
                        exploit_verified=(cp.returncode == 0),
                    )
                except FileNotFoundError:
                    return _make_error_stage("stage5_sandbox",
                        "forge not found in PATH", "infra_error")
                except subprocess.TimeoutExpired:
                    return _make_error_stage("stage5_sandbox",
                        "forge test timed out after 120s", "timeout")
        except Exception as e:
            return _make_error_stage("stage5_sandbox", str(e), "sandbox_error")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _get_judge(self) -> LLMJudge:
        if self._judge is None:
            self._judge = LLMJudge(
                api_key=self.api_key,
                base_url=self.base_url,
                model=self.model,
            )
        return self._judge

    def _get_kg_db_path(self) -> Path | None:
        if self._kg_db_path is None:
            candidate = _PROJECT_ROOT / "knowdit_kg.db"
            self._kg_db_path = candidate if candidate.exists() else None
        return self._kg_db_path

    def _extract_detected_type(self, stage: StageOutput | None) -> str:
        if stage is None or stage.status != "success":
            return ""
        d = stage.data
        # Try RAG stage
        if "top_detected_type" in d:
            return str(d["top_detected_type"])
        # Try LLM stage
        if "primary_detected_type" in d:
            return str(d["primary_detected_type"])
        return ""

    def _extract_analysis(self, stage: StageOutput | None) -> str:
        if stage is None or stage.status != "success":
            return ""
        d = stage.data
        # Try LLM stage
        cs = d.get("classify_simple", {})
        if cs.get("analysis"):
            return str(cs["analysis"])
        # Try RAG stage
        vulns = d.get("detected_vulnerabilities", [])
        if vulns:
            parts = []
            for v in vulns[:3]:
                parts.append(f"{v.get('vuln_type','')}: {v.get('description','')}")
            return " | ".join(parts)
        return ""

    @staticmethod
    def _infer_defi_categories(code: str) -> list[tuple[str, int]]:
        """Infer DeFi categories from code keywords."""
        keywords = {
            "Lending": ("borrow", "lend", "loan", "collateral", "liquidat", "debt",
                        "deposit", "withdraw", "balance", "vault"),
            "Dexes": ("swap", "amm", "pool", "liquidity", "reserve", "uniswap", "curve",
                      "slippage", "getReserves", "getAmounts"),
            "Yield": ("yield", "strategy", "harvest", "reward", "staking", "stake", "farm",
                      "deposit", "withdraw", "vault"),
            "Cross Chain": ("bridge", "crosschain", "cross-chain", "gateway", "layerzero"),
            "Stablecoins": ("stablecoin", "mint", "burn", "peg", "redeem"),
            "NFT Marketplace": ("erc721", "erc1155", "nft", "marketplace", "auction", "tokenid"),
            "Services": ("governance", "vote", "delegate", "airdrop", "merkle", "proxy", "factory",
                         "owner", "onlyowner", "admin", "accesscontrol", "ownable", "initialize"),
            "Derivatives": ("perp", "future", "option", "margin", "position"),
            "Insurance": ("insurance", "coverage", "claim", "premium"),
            # Oracle/price keywords route to Dexes & Services (no standalone
            # "Oracles" category in the KG — those nodes live under other cats).
        }
        oracle_kws = ("oracle", "price", "twap", "chainlink", "pricefeed", "getprice",
                      "latestRoundData", "latestanswer")
        source_lower = code.lower()
        scored = []
        for cat, kws in keywords.items():
            hits = [kw for kw in kws if kw in source_lower]
            if hits:
                scored.append((cat, len(hits)))
        # Route oracle/price keywords to Dexes + Services
        oracle_hits = [kw for kw in oracle_kws if kw in source_lower]
        if oracle_hits:
            for cat in ("Dexes", "Services"):
                score = len(oracle_hits)
                for i, (c, s) in enumerate(scored):
                    if c == cat:
                        scored[i] = (c, s + score)
                        break
                else:
                    scored.append((cat, score))
        scored.sort(key=lambda x: -x[1])
        return scored

    def _generate_poc(self, code: str, vuln_type: str) -> str:
        """Generate a Foundry PoC test via LLM."""
        if not vuln_type:
            return ""

        try:
            from openai import OpenAI

            cfg = self._resolve_llm_config()
            if not cfg["api_key"]:
                return ""

            client = OpenAI(api_key=cfg["api_key"], base_url=cfg["base_url"])
            prompt = f"""Generate a Foundry forge test (Solidity .t.sol) that proves the {vuln_type}
vulnerability in this contract:

```solidity
{code[:2000]}
```

The test should:
1. Import the target contract
2. Deploy it in setUp()
3. Demonstrate the exploit in a test_Exploit() function
4. Use assertions to prove the vulnerability (e.g., assertEq, assertGt)

Output ONLY the Solidity test code in a code block. Include proper SPDX and pragma."""

            resp = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a Solidity security expert. Write Foundry PoC test code."},
                    {"role": "user", "content": prompt},
                ],
                temperature=0.1,
                max_tokens=2048,
                timeout=60,
            )
            raw = resp.choices[0].message.content or ""

            # Extract code block
            import re
            m = re.search(r"```(?:solidity)?\s*([\s\S]*?)```", raw)
            if m:
                return m.group(1).strip()
            # If no code block, return raw response
            if raw.strip().startswith("//") or raw.strip().startswith("pragma"):
                return raw.strip()
            return ""
        except Exception:
            return ""

    def _resolve_llm_config(self) -> dict[str, str]:
        api_key = self.api_key or ""
        if not api_key:
            for k in ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "AUTOAUDIT_LLM_API_KEY"):
                v = os.environ.get(k, "").strip()
                if v:
                    api_key = v
                    break
        base_url = self.base_url or os.environ.get("OPENAI_BASE_URL", "").strip() or \
                   "https://api.deepseek.com/v1"
        return {"api_key": api_key, "base_url": base_url}

    @staticmethod
    def _print_stage(label: str, stage: StageOutput) -> None:
        icon = {"success": "[OK]", "error": "[ERR]", "skipped": "[SKIP]", "not_applicable": "[N/A]"}
        ic = icon.get(stage.status, "[??]")
        extra = ""
        if stage.status == "success":
            top_type = stage.data.get("top_detected_type", "")
            if top_type:
                extra = f" -> {top_type}"
            elif stage.data.get("defi_categories"):
                cats = stage.data["defi_categories"]
                extra = f" -> {cats[0]['category']}" if cats else ""
        elif stage.status == "error":
            extra = f" ({str(stage.error)[:60]})" if stage.error else ""
        print(f"    {ic} {label}: {stage.status}{extra}")

    @staticmethod
    def _print_judge(judge: LLMJudgeResult | None) -> None:
        if judge is None:
            print(f"    [??] Judge: no result")
            return
        icon = {"exact_match": "[EXACT]", "semantic_match": "[SEMANTIC]", "partial_match": "[PARTIAL]", "no_match": "[NOMATCH]"}
        ic = icon.get(judge.verdict, "[??]")
        model_note = ""
        if judge.error:
            model_note = f" (fallback: {str(judge.error)[:50]})"
        print(f"    {ic} Judge: {judge.verdict} conf={judge.confidence:.2f} "
              f"match={judge.match}{model_note}")
