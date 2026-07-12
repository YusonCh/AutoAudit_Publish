"""
AutoAudit Agent Evaluation Framework — Global Configuration.

All paths, thresholds, and tuning knobs live here so downstream modules
can import them from a single source of truth.
"""

from __future__ import annotations

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
ROOT_DIR = Path(__file__).resolve().parent.parent  # AutoAudit repo root
EVAL_DIR = Path(__file__).resolve().parent
DATASET_DIR = EVAL_DIR / "dataset"
TEST_DATA_DIR = ROOT_DIR / "test"
CONTRACTS_DIR = TEST_DATA_DIR / "contracts"
METADATA_DIR = TEST_DATA_DIR / "metadata"
REPORT_DIR = EVAL_DIR / "report"
OUTPUT_DIR = REPORT_DIR / "output"
TEMPLATES_DIR = REPORT_DIR / "templates"

# ---------------------------------------------------------------------------
# Step-by-Step Evaluation Paths
# ---------------------------------------------------------------------------
STEP_EVAL_DIR = EVAL_DIR / "pipeline"
STEP_OUTPUT_DIR = EVAL_DIR / "output" / "step_results"
STEP_TEST_CASES = ROOT_DIR / "rag" / "test_cases.json"
KG_DB_PATH = ROOT_DIR / "knowdit_kg.db"

# ---------------------------------------------------------------------------
# Random sampling
# ---------------------------------------------------------------------------
DEFAULT_SAMPLE_SIZE = int(os.environ.get("EVAL_SAMPLE_SIZE", "100"))
RANDOM_SEED = int(os.environ.get("EVAL_RANDOM_SEED", "42"))

# ---------------------------------------------------------------------------
# AutoAudit API
# ---------------------------------------------------------------------------
API_BASE_URL = os.environ.get("AUTOAUDIT_API_URL", "http://127.0.0.1:8000/api")
API_USERNAME = os.environ.get("AUTOAUDIT_USER", "test")
API_PASSWORD = os.environ.get("AUTOAUDIT_PASS", "test123456")
API_POLL_INTERVAL_S = float(os.environ.get("AUTOAUDIT_POLL_INTERVAL", "2.0"))
API_TIMEOUT_S = float(os.environ.get("AUTOAUDIT_TIMEOUT", "600.0"))  # per-job max wait

# ---------------------------------------------------------------------------
# Evaluation modes
# ---------------------------------------------------------------------------
# "quick"  — 跳过 Docker 沙箱执行，仅靠 LLM + RAG 做检测（速度快，适合大规模）
# "deep"   — 完整流程，含 Docker Foundry 沙箱执行 + 自愈循环（精准评估）
DEFAULT_AUDIT_MODE = os.environ.get("AUTOAUDIT_EVAL_MODE", "quick")

# ---------------------------------------------------------------------------
# Target thresholds (used for PASS / FAIL verdicts)
# ---------------------------------------------------------------------------
THRESHOLDS: dict[str, float] = {
    # Detection (contract-level)
    "detection_recall": 0.85,
    "detection_precision": 0.75,
    "detection_f1": 0.80,
    # Sandbox / PoC
    "sandbox_success_rate": 0.60,
    "poc_compile_rate": 0.70,
    "poc_runtime_rate": 0.50,
    # Performance
    "audit_latency_p95_s": 120.0,
}

# ---------------------------------------------------------------------------
# Composite score weights
# ---------------------------------------------------------------------------
COMPOSITE_WEIGHTS: dict[str, float] = {
    "detection": 0.40,
    "sandbox": 0.30,
    "performance": 0.30,
}

# ---------------------------------------------------------------------------
# Dataset sources — each is a dict so sources.py can consume them directly
# ---------------------------------------------------------------------------
DATASET_SOURCES: list[dict] = [
    {
        "name": "verified",
        "label": "Verified Contracts (Etherscan + Slither + Manual Review)",
        "url": None,
        "is_git_repo": False,
        "contracts_dir": str(DATASET_DIR / "contracts"),
        "metadata_dir": str(DATASET_DIR / "metadata"),
        "has_ground_truth": True,
        "ground_truth_quality": "precise",
        "estimated_count": 100,
        "is_default": True,
    },
]

# ---------------------------------------------------------------------------
# Vulnerability injection templates
# ---------------------------------------------------------------------------
VULN_INJECTION_TEMPLATES: dict[str, dict] = {
    "reentrancy_simple": {
        "vuln_type": "reentrancy",
        "severity": "high",
        "cwe_id": "CWE-841",
        "description": "Classic CEI-violation reentrancy: external call before state update in withdraw()",
        "injection_rule": "remove_checks_effects_interactions",
    },
    "reentrancy_cross_function": {
        "vuln_type": "reentrancy",
        "severity": "high",
        "cwe_id": "CWE-841",
        "description": "Cross-function reentrancy: shared state read in one function, written in another after external call",
        "injection_rule": "cross_function_shared_state",
    },
    "flashloan_price_manipulation": {
        "vuln_type": "flashloan",
        "severity": "high",
        "cwe_id": "CWE-841",
        "description": "Spot price oracle read from AMM pair manipulable via flashloan",
        "injection_rule": "use_spot_price_oracle",
    },
    "access_control_missing": {
        "vuln_type": "access_control",
        "severity": "high",
        "cwe_id": "CWE-284",
        "description": "Critical function lacks onlyOwner / access control modifier",
        "injection_rule": "remove_access_control",
    },
    "oracle_staleness": {
        "vuln_type": "oracle_manipulation",
        "severity": "medium",
        "cwe_id": "CWE-841",
        "description": "Chainlink price feed read without staleness check",
        "injection_rule": "skip_staleness_check",
    },
    "delegatecall_unchecked": {
        "vuln_type": "delegatecall",
        "severity": "high",
        "cwe_id": "CWE-829",
        "description": "delegatecall to user-supplied address without validation",
        "injection_rule": "unchecked_delegatecall_target",
    },
    "tx_origin_auth": {
        "vuln_type": "access_control",
        "severity": "high",
        "cwe_id": "CWE-284",
        "description": "Authentication uses tx.origin instead of msg.sender",
        "injection_rule": "use_tx_origin",
    },
    "arithmetic_overflow": {
        "vuln_type": "arithmetic",
        "severity": "medium",
        "cwe_id": "CWE-682",
        "description": "Unchecked arithmetic in Solidity <0.8.0 without SafeMath",
        "injection_rule": "unchecked_arithmetic",
    },
    "selfdestruct_dos": {
        "vuln_type": "selfdestruct",
        "severity": "critical",
        "cwe_id": "CWE-670",
        "description": "selfdestruct can be called by unauthorized user to brick contract",
        "injection_rule": "unprotected_selfdestruct",
    },
    "weak_randomness": {
        "vuln_type": "weak_randomness",
        "severity": "medium",
        "cwe_id": "CWE-330",
        "description": "block.timestamp or blockhash used as randomness source",
        "injection_rule": "block_based_randomness",
    },
}

# ---------------------------------------------------------------------------
# Step-by-Step Evaluation Configuration
# ---------------------------------------------------------------------------

# Default model for step evaluation
STEP_EVAL_DEFAULT_MODEL = os.environ.get("STEP_EVAL_MODEL", "deepseek-v4-pro")

# Pipeline stage names and their execution order
STEP_EVAL_STAGES: list[str] = [
    "stage0_input",
    "stage1_kg",
    "stage2_rag",
    "stage3_llm_classifier",
    "stage4_llm_judge",
    "stage5_sandbox",
]

# Agent feedback loop settings
AGENT_LOOP_MAX_RETRIES = int(os.environ.get("AGENT_LOOP_MAX_RETRIES", "3"))
AGENT_LOOP_TIMEOUT_S = float(os.environ.get("AGENT_LOOP_TIMEOUT", "120.0"))

# LLM Judge configuration
LLM_JUDGE_MODEL = os.environ.get("LLM_JUDGE_MODEL", "deepseek-v4-pro")
LLM_JUDGE_HIGH_CONFIDENCE = 0.80   # Confidence threshold for "high confidence" verdicts
LLM_JUDGE_LOW_CONFIDENCE = 0.50    # Below this = needs manual review

# Sandbox thresholds
SANDBOX_TIMEOUT_S = float(os.environ.get("SANDBOX_TIMEOUT", "120.0"))
SANDBOX_POC_MAX_LENGTH = 4096      # Max PoC code length in chars

# Output settings
STEP_EVAL_SAVE_PER_CASE = True     # Save individual JSON per test case
STEP_EVAL_COMPRESS_OUTPUT = False  # Truncate long stdout/stderr in saved JSON
