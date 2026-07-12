from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List, Optional

import streamlit as st

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from backend.apps.agents import AuditState, run_audit, run_audit_stream


PROJECT_ROOT = _PROJECT_ROOT
DEMO_DIR = PROJECT_ROOT / "resources" / "demo_contracts"

VULN_DEMO = DEMO_DIR / "VulnerableReentrancy.sol"
SAFE_DEMO = DEMO_DIR / "SafeReentrancy.sol"


def _load_demo_contract(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""


def _init_session_state() -> None:
    """Initialize frontend session state."""
    if "contract_source" not in st.session_state:
        # Load the vulnerable demo contract by default, or show placeholder content if it is missing.
        default_src = _load_demo_contract(VULN_DEMO) or "// Paste Solidity contract source here, or load a demo contract above."
        st.session_state["contract_source"] = default_src

    if "contract_input" not in st.session_state:
        st.session_state["contract_input"] = st.session_state.get("contract_source", "")


def main() -> None:
    st.set_page_config(
        page_title="AutoAudit MVP Demo",
        layout="wide",
    )
    st.title("AutoAudit MVP - Smart Contract PoC Audit Demo")

    _init_session_state()

    col_left, col_right = st.columns([3, 2])

    # ---------------- Left: contract input ----------------
    with col_left:
        st.subheader("📝 Contract Input")
        st.caption(
            "Fixed full pipeline: Chroma RAG -> LLM-generated PoC -> Docker Foundry sandbox. "
            "Requires a built rag index, DEEPSEEK_API_KEY/OPENAI_API_KEY, Docker, and the autoaudit-foundry-sandbox image."
        )

        demo_cols = st.columns(2)
        with demo_cols[0]:
            if st.button("Load vulnerable demo contract"):
                src = _load_demo_contract(VULN_DEMO)
                if src:
                    st.session_state["contract_source"] = src
                    st.session_state["contract_input"] = src
        with demo_cols[1]:
            if st.button("Load safe demo contract"):
                src = _load_demo_contract(SAFE_DEMO)
                if src:
                    st.session_state["contract_source"] = src
                    st.session_state["contract_input"] = src

        contract_source = st.text_area(
            "Solidity contract source",
            key="contract_input",
            height=380,
        )

        # Mirror to the shared field for downstream use.
        st.session_state["contract_source"] = contract_source

        run_clicked = st.button("▶ Start audit", type="primary")

    # ---------------- Right: live status board ----------------
    with col_right:
        st.subheader("📡 Live Status")
        status_placeholder = st.empty()

    report_container = st.container()

    if run_clicked:
        import os
        import time

        contract_src = (st.session_state.get("contract_input") or "").strip()
        if not contract_src:
            st.warning("Enter or load a Solidity contract first.")
            return

        status_log: List[Dict] = []
        final_state: Optional[AuditState] = None
        total_elapsed: float = 0.0

        for _k in ("USE_MOCK_RAG", "USE_MOCK_LLM_FAST", "AUTOAUDIT_HEURISTIC_ONLY"):
            os.environ.pop(_k, None)

        with st.spinner("Audit in progress. Please wait. Target time: under 60 seconds..."):
            start_ts = time.perf_counter()
            try:
                # Use the streaming interface to refresh the status board and timer while running.
                for state in run_audit_stream(contract_src):
                    status_log = state.get("status_log") or status_log
                    total_elapsed = time.perf_counter() - start_ts
                    final_state = state  # Keep the latest state; the last one is final.

                    with status_placeholder.container():
                        st.write(f"Current audit time: {total_elapsed:.1f} seconds")
                        if not status_log:
                            st.info("Waiting for the audit workflow to start...")
                        else:
                            for entry in status_log:
                                node = entry.get("node", "?")
                                msg = entry.get("message", "")
                                st.write(f"[{node}] {msg}")
                # Fallback: treat an empty stream as an error.
                if final_state is None:
                    st.error("The audit workflow returned no state. Check backend logs.")
                    return
            except Exception as e:
                st.error(f"Audit workflow failed: {e}")
                return

        with report_container:
            st.subheader("📊 Final Audit Report")

            if final_state is None:
                st.error("The audit workflow returned no result. Check terminal logs.")
                return

            final_report = final_state.get("final_report")
            if not final_report:
                st.info("No final report was generated. Check the status log above; the sandbox infrastructure may not be ready.")
                return

            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("RAG template count", final_report.get("rag_context_count", 0))
            with col2:
                st.metric(
                    "Sandbox execution",
                    "✅ Success" if final_report.get("sandbox_success") else "⚠️ Failed",
                )
            with col3:
                st.write(f"Error type: {final_report.get('sandbox_error_type') or '-'}")
            with col4:
                st.metric("Total time (seconds)", f"{total_elapsed:.1f}")

            meta_cols = st.columns(2)
            with meta_cols[0]:
                st.metric("PoC repair count", final_report.get("retry_count", 0))
            with meta_cols[1]:
                st.metric("Sandbox attempts", final_report.get("sandbox_attempts", 0))

            with st.expander("Vulnerability Analysis and Attack Path", expanded=True):
                st.write(final_report.get("vuln_hypothesis") or "(No vulnerability analysis yet)")

            with st.expander("Generated PoC Code", expanded=False):
                poc_code = final_report.get("generated_poc") or ""
                if poc_code:
                    st.code(poc_code, language="solidity")
                else:
                    st.write("No PoC code yet.")

            with st.expander("Foundry Execution Summary", expanded=False):
                summary = final_report.get("sandbox_test_summary")
                st.write(summary or "No execution summary yet. Check the sandbox status log.")
                stderr = final_report.get("sandbox_stderr") or ""
                if stderr:
                    st.caption("stderr / infra detail")
                    st.code(stderr, language="text")

            with st.expander("Sandbox Attempt History", expanded=False):
                history = final_report.get("sandbox_history") or []
                if not history:
                    st.write("No attempt history yet.")
                else:
                    for item in history:
                        attempt = item.get("attempt", "?")
                        result = item.get("result") or {}
                        st.write(
                            f"Attempt {attempt}: success={result.get('success')} "
                            f"error_type={result.get('error_type')} "
                            f"summary={result.get('test_summary') or '-'}"
                        )
    else:
        # Show a placeholder report area before the first run to keep the layout stable.
        with report_container:
            st.subheader("📊 Final Audit Report")
            st.info("Click Start audit on the left to show the final report summary and PoC details here.")


if __name__ == "__main__":
    main()
