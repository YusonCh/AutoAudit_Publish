"""
KG Builder — populates a SQLite knowdit-style KG from the dry-run extraction results.

This script is the Python equivalent of knowdit's learn.rs pipeline:
  Stage I → extract DeFi Semantics from source code
  Stage II → extract Vulnerability Patterns from audit reports
  Stage III → create may_introduce links (semantic ↔ finding)

The data below is the result of LLM-simulated extraction for the first 3
chronological Code4rena contests. In production, each block would be produced
by an LLM tool-calling loop; here it is materialised as Python objects.

Usage:
  python kg_build.py              # build DB and print stats
  python kg_build.py --validate  # run all query validations
  python kg_build.py --query     # interactive query REPL
"""

import argparse
import json
import os
import sys
import sqlite3
from pathlib import Path

# Add package root (parent of knowdit_kg/) to path so 'from knowdit_kg import ...' resolves
sys.path.insert(0, str(Path(__file__).parent.parent))

from knowdit_kg import (
    init_db,
    save_project,
    save_extracted_semantic,
    save_extracted_finding,
    save_link,
    ensure_category,
    ensure_finding_category,
    assign_project_category,
    DeFiCategory,
    VulnerabilityCategory,
    FindingSeverity,
    LinkStrength,
    ExtractedSemantic,
    ExtractedFinding,
    ExtractedFunction,
    SemanticFindingLink,
)


# ──────────────────────────────────────────────────────────────────────────────
# Stage I data — DeFi Semantics (extracted from source code)
# ──────────────────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────────────────
# Stage I/II/III data — loaded from per-project JSON files in knowdit_kg/data/
#
# Adding a NEW project: drop a JSON file at knowdit_kg/data/<project>.json
# (see existing files for schema). No Python edits required.
# ──────────────────────────────────────────────────────────────────────────────

DATA_DIR = Path(__file__).parent / "data"


def _load_all_project_data() -> tuple[dict, dict, dict]:
    """Load SEMANTICS_BY_PROJECT / FINDINGS_BY_PROJECT / LINKS_BY_PROJECT from JSON."""
    sem: dict[str, list] = {}
    find: dict[str, list] = {}
    link: dict[str, list] = {}

    if not DATA_DIR.exists():
        print(f"WARNING: data dir {DATA_DIR} not found")
        return sem, find, link

    for jf in sorted(DATA_DIR.glob("*.json")):
        with open(jf, encoding="utf-8") as f:
            data = json.loads(f.read())

        # Project name = JSON filename (without extension).
        proj_name = jf.stem
        sem[proj_name]  = data.get("semantics", [])
        find[proj_name] = data.get("findings", [])
        link[proj_name] = data.get("links", [])

    return sem, find, link


# Module-level vars consumed by build_kg() and other code.
SEMANTICS_BY_PROJECT, FINDINGS_BY_PROJECT, LINKS_BY_PROJECT = _load_all_project_data()

# Build functions
# ──────────────────────────────────────────────────────────────────────────────

def _obj_name(obj):
    """Get name from dict or dataclass."""
    return obj.get("name") if isinstance(obj, dict) else getattr(obj, "name")


def _cat_value(obj) -> str:
    """Return DeFiCategory string from dict or dataclass."""
    cat = obj.get("category") if isinstance(obj, dict) else getattr(obj, "category", "Dexes")
    if isinstance(cat, str):
        return cat
    return cat.value


def _get_finding_title(finding) -> str:
    """Get title from finding dict or dataclass."""
    if isinstance(finding, dict):
        return finding.get("title", "")
    return getattr(finding, "title", "")


def build_kg(db_path: str = "knowdit_kg.db") -> sqlite3.Connection:
    """Populate the SQLite KG. Projects with semantics get all 3 stages;
    projects with findings-only (no source) get Stage II only."""
    conn = init_db(db_path)

    # Pre-populate taxonomy categories
    from knowdit_kg.taxonomy import FINDING_TAXONOMY
    for entry in FINDING_TAXONOMY:
        cat = entry["category"]
        sub = entry["subcategory"]
        desc = entry["description"]
        conn.execute(
            "INSERT OR IGNORE INTO finding_category (category, name, description) "
            "VALUES (?, ?, ?)",
            (cat, sub, desc),
        )
    conn.commit()

    # Track ID maps: (project, semantic_name) → semantic_node_id
    # and: (project, finding_title) → audit_finding_id
    semantic_ids: dict[tuple[str, str], int] = {}
    finding_ids: dict[tuple[str, str], int] = {}

    for project_name, semantics in SEMANTICS_BY_PROJECT.items():
        print(f"\n{'='*60}")
        print(f"Processing project: {project_name}")
        print(f"{'='*60}")

        # ── Insert project ──────────────────────────────────────────
        pid = save_project(conn, project_name, platform_id=None)
        print(f"  Project id: {pid}")

        # ── Assign DeFi category ────────────────────────────────────
        primary_cat = "Dexes"
        for sem in semantics:
            primary_cat = _cat_value(sem)
            break
        if primary_cat in DeFiCategory._value2member_map_:
            assign_project_category(conn, pid, DeFiCategory(primary_cat))
            print(f"  Category: {primary_cat}")

        # ── Stage I: Semantic nodes ─────────────────────────────────
        print(f"  Semantics: {len(semantics)}")
        for sem in semantics:
            sid = save_extracted_semantic(conn, sem, pid)
            sname = _obj_name(sem)
            semantic_ids[(project_name, sname)] = sid
            print(f"    + Semantic {sid}: {sname}")

        # ── Stage II: Finding nodes ─────────────────────────────────
        findings = FINDINGS_BY_PROJECT.get(project_name, [])
        print(f"  Findings: {len(findings)}")
        for finding in findings:
            # Resolve taxonomy category
            f_cat   = finding.get("category") if isinstance(finding, dict) else getattr(finding, "category", VulnerabilityCategory.ARITHMETIC)
            f_cat_v = f_cat.value if isinstance(f_cat, VulnerabilityCategory) else str(f_cat)
            f_sub   = finding.get("subcategory", "General") if isinstance(finding, dict) else getattr(finding, "subcategory", "General")

            cat_id = conn.execute(
                "SELECT id FROM finding_category WHERE category = ? AND name = ?",
                (f_cat_v, f_sub),
            ).fetchone()
            if cat_id is None:
                conn.execute(
                    "INSERT INTO finding_category (category, name, description) "
                    "VALUES (?, ?, '')",
                    (f_cat_v, f_sub),
                )
                conn.commit()
                cat_id = conn.execute(
                    "SELECT id FROM finding_category WHERE category = ? AND name = ?",
                    (f_cat_v, f_sub),
                ).fetchone()
            cat_id = cat_id[0]

            fid = save_extracted_finding(conn, finding, pid, cat_id)
            f_title = finding.get("title") if isinstance(finding, dict) else getattr(finding, "title", "unknown")
            f_sev   = finding.get("severity") if isinstance(finding, dict) else getattr(finding, "severity", FindingSeverity.MEDIUM)
            f_sev_v = f_sev.value if isinstance(f_sev, FindingSeverity) else str(f_sev)
            finding_ids[(project_name, f_title)] = fid
            print(f"    + Finding {fid}: [{f_sev_v}] {f_title}")

        # ── Stage III: In-project links ─────────────────────────────
        # knowdit's KG schema (semantic_finding_link) only supports
        # semantic_node ↔ audit_finding edges. Skip other shapes.
        links = LINKS_BY_PROJECT.get(project_name, [])
        print(f"  Links: {len(links)}")

        # Build id → name/title maps so links can reference either format
        id_to_sem_name: dict[str, str] = {}
        id_to_finding_title: dict[str, str] = {}
        for sem in semantics:
            sid_str = sem.get("id") if isinstance(sem, dict) else getattr(sem, "id", None)
            sname   = _obj_name(sem)
            if sid_str:
                id_to_sem_name[sid_str] = sname
        for finding in findings:
            fid_str    = finding.get("id") if isinstance(finding, dict) else getattr(finding, "id", None)
            f_title    = finding.get("title") if isinstance(finding, dict) else getattr(finding, "title", "unknown")
            if fid_str:
                id_to_finding_title[fid_str] = f_title

        for link_item in links:
            # Support both old tuple form and new dict form
            if isinstance(link_item, dict):
                src_ref  = link_item["src"]
                dst_ref  = link_item["dst"]
                kind     = link_item.get("kind", "in-project")
                note     = link_item.get("note", "")
                strength = LinkStrength.MEDIUM
            else:
                src_ref, dst_ref, strength, note = link_item
                kind = "in-project"

            # Detect edge shape — knowdit KG only stores S→F links
            is_sem_src  = src_ref in id_to_sem_name
            is_find_src = src_ref in id_to_finding_title
            is_sem_dst  = dst_ref in id_to_sem_name
            is_find_dst = dst_ref in id_to_finding_title

            if not (is_sem_src and is_find_dst):
                # S→S, F→F, F→S, or unknown — schema doesn't support
                if is_sem_src and is_sem_dst:        shape = "S→S"
                elif is_find_src and is_find_dst:    shape = "F→F"
                elif is_find_src and is_sem_dst:     shape = "F→S"
                else:                                 shape = "?"
                print(f"    ⏭  Skipping {shape} link {src_ref} → {dst_ref} "
                      f"(KG schema only supports semantic→finding)")
                continue

            sem_name      = id_to_sem_name[src_ref]
            finding_title = id_to_finding_title[dst_ref]

            sid = semantic_ids.get((project_name, sem_name))
            fid = finding_ids.get((project_name, finding_title))
            if sid is None or fid is None:
                print(f"    ! Skipping link {src_ref} → {dst_ref}: "
                      f"sem={sid}, finding={fid}")
                continue
            strength_val = strength.value if isinstance(strength, LinkStrength) else str(strength)
            save_link(conn, SemanticFindingLink(
                semantic_id=sid,
                finding_id=fid,
                strength=LinkStrength(strength_val) if strength_val in ("High", "Medium", "Low") else strength,
                evidence=note,
            ))
            strength_disp = strength.value if isinstance(strength, LinkStrength) else strength_val
            print(f"    + Link: {sem_name} → [{strength_disp}] {finding_title}")

        # Mark all findings as linked
        for finding in findings:
            f_title = finding.get("title") if isinstance(finding, dict) else getattr(finding, "title", None)
            fid = finding_ids.get((project_name, f_title))
            if fid:
                conn.execute(
                    "INSERT OR IGNORE INTO finding_link_status (audit_finding_id) VALUES (?)",
                    (fid,),
                )
        conn.commit()

    # ── Projects with findings-only (no source code → Stage I skipped) ──
    for project_name in FINDINGS_BY_PROJECT:
        if project_name in SEMANTICS_BY_PROJECT:
            continue  # already processed above

        print(f"\n{'='*60}")
        print(f"Processing findings-only project: {project_name}")
        print(f"{'='*60}")

        pid = save_project(conn, project_name, platform_id=None)
        print(f"  Project id: {pid}")

        findings = FINDINGS_BY_PROJECT[project_name]
        print(f"  Findings: {len(findings)}")
        for finding in findings:
            f_cat   = finding.get("category") if isinstance(finding, dict) else getattr(finding, "category", VulnerabilityCategory.ARITHMETIC)
            f_cat_v = f_cat.value if isinstance(f_cat, VulnerabilityCategory) else str(f_cat)
            f_sub   = finding.get("subcategory", "General") if isinstance(finding, dict) else getattr(finding, "subcategory", "General")
            f_title = finding.get("title") if isinstance(finding, dict) else getattr(finding, "title", "unknown")
            f_sev   = finding.get("severity") if isinstance(finding, dict) else getattr(finding, "severity", FindingSeverity.MEDIUM)
            f_sev_v = f_sev.value if isinstance(f_sev, FindingSeverity) else str(f_sev)

            cat_id = conn.execute(
                "SELECT id FROM finding_category WHERE category = ? AND name = ?",
                (f_cat_v, f_sub),
            ).fetchone()
            if cat_id is None:
                conn.execute(
                    "INSERT INTO finding_category (category, name, description) "
                    "VALUES (?, ?, '')",
                    (f_cat_v, f_sub),
                )
                conn.commit()
                cat_id = conn.execute(
                    "SELECT id FROM finding_category WHERE category = ? AND name = ?",
                    (f_cat_v, f_sub),
                ).fetchone()
            cat_id = cat_id[0]

            fid = save_extracted_finding(conn, finding, pid, cat_id)
            finding_ids[(project_name, f_title)] = fid
            print(f"    + Finding {fid}: [{f_sev_v}] {f_title}")

            # Mark as linked
            conn.execute(
                "INSERT OR IGNORE INTO finding_link_status (audit_finding_id) VALUES (?)",
                (fid,),
            )
        conn.commit()

    # ── Cross-project links: link each new finding to existing canonical semantics ──
    print(f"\n{'='*60}")
    print("Cross-project linking (new findings → existing semantics)")
    print(f"{'='*60}")

    # Get all existing canonical semantic IDs (from first 3 projects)
    existing_sems = conn.execute(
        "SELECT id, name FROM semantic_node"
    ).fetchall()

    # For each new finding (maple/vader), try to link to relevant existing semantics
    cross_links = []

    # Cross-project linking: link all findings-only projects (maple, vader) AND
    # also link meebits findings (which may not all have in-project links)
    # to existing canonical semantics from all prior projects.
    # Cross-project linking: link all findings-only projects AND also link
    # semantics-with-findings projects' remaining unlinked findings
    # to existing canonical semantics from all prior projects.
    for project_name in [
        "2021-04-meebits",
        "2021-04-maple",
        "2021-04-vader",
        "2021-05-88mph",
        "2021-05-fairside",
        "2021-05-nftx",
        "2021-05-visorfinance",
        "2021-05-yield",
        "2021-06-gro",
    ]:
        for finding in FINDINGS_BY_PROJECT.get(project_name, []):
            fid = finding_ids.get((project_name, finding["title"]))
            if fid is None:
                continue

            for (sem_id, sem_name) in existing_sems:
                strength, evidence = _find_cross_project_link(sem_name, finding)
                if strength and evidence:
                    # Check if link already exists
                    existing = conn.execute(
                        "SELECT 1 FROM semantic_finding_link "
                        "WHERE semantic_node_id = ? AND audit_finding_id = ?",
                        (sem_id, fid),
                    ).fetchone()
                    if not existing:
                        cross_links.append((sem_id, fid, strength, evidence))
                        save_link(conn, SemanticFindingLink(
                            semantic_id=sem_id,
                            finding_id=fid,
                            strength=strength,
                            evidence=evidence,
                        ))
                        print(f"  [Cross] {sem_name} → [{strength.value}] "
                              f"{_get_finding_title(finding)[:60]}")

    print(f"  Cross-project links added: {len(cross_links)}")

    return conn


def _find_cross_project_link(sem_name: str, finding) -> tuple:
    """Determine if an existing semantic semantically links to a new finding.
    Returns (strength, evidence) or (None, None) if no link.
    This is the simulated cross-project linker logic."""
    title_lower = finding["title"].lower() if isinstance(finding, dict) else finding.title.lower()
    root_lower = finding.get("summary", "").lower() if isinstance(finding, dict) else getattr(finding, "root_cause", finding.title).lower()
    combined = title_lower + " " + root_lower

    # Initialization frontrunning links
    if "init" in combined and ("frontrun" in combined or "front run" in combined or "initialization" in combined):
        if "Proxy" in sem_name or "Initializable" in sem_name or "proxy" in sem_name.lower():
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} uses initialization pattern; "
                    f"this finding also involves init() frontrunning — related pattern.")
        if "Factory" in sem_name or "factory" in sem_name.lower():
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} factory pattern also affected by "
                    f"initialization frontrunning vulnerability.")

    # Uniswap oracle manipulation links
    if ("oracle" in combined or "price" in combined or "twap" in combined or "chainlink" in combined) and \
       ("manipulat" in combined or "stale" in combined or "flash loan" in combined or "spot price" in combined):
        if "Uniswap" in sem_name or "oracle" in sem_name.lower() or "TWAP" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} provides oracle mechanism; "
                    f"this finding involves oracle manipulation — direct semantic link.")
        if "DEX" in sem_name or "AMM" in sem_name or "Aggregator" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} interacts with DEX/AMM pricing; "
                    f"oracle manipulation findings are relevant to this semantic.")

    # Slippage / sandwich / front-running
    if "sandwich" in combined or ("slippage" in combined and "attack" in combined) or \
       ("front run" in combined and "oracle" not in combined):
        if "DEX" in sem_name or "AMM" in sem_name or "Aggregator" in sem_name or "swap" in sem_name.lower():
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} involves DEX swap/aggregation; "
                    f"sandwich attack findings directly relate to this semantic.")

    # Access control / missing validation
    if "access control" in combined or ("missing" in combined and "validation" in combined) or \
       "unprotected" in combined or "arbitrary" in combined:
        if "Registry" in sem_name or "Role" in sem_name or "Access" in sem_name or \
           "Permission" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} is an access/permission mechanism; "
                    f"access control findings relate to this semantic.")

    # Token with >18 decimals / arithmetic
    if "decimal" in combined or "overflow" in combined or "underflow" in combined or "arithmetic" in combined:
        if "Token" in sem_name or "ERC20" in sem_name or "cToken" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} handles token accounting; "
                    f"decimal/arithmetic findings relate to this semantic.")

    # ERC20 transfer return value unchecked
    if "transfer" in combined and ("return" in combined or "false" in combined or "unchecked" in combined):
        if "Token" in sem_name or "ERC20" in sem_name or "Vault" in sem_name or \
           "Deposit" in sem_name or "Join" in sem_name or "Adapter" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} handles ERC20 token transfers; "
                    f"unchecked transfer return value findings are relevant to this semantic.")
        if "Lending" in sem_name or "Yield" in sem_name or "Collateral" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} manages ERC20 tokens; "
                    f"transfer return value issues can corrupt accounting.")

    # Reentrancy
    if "reentran" in combined or ("re-entran" in combined) or "callback" in combined:
        if "Deposit" in sem_name or "Vault" in sem_name or "Swap" in sem_name or \
           "Lending" in sem_name or "Transfer" in sem_name or "Market" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} involves state-changing external calls; "
                    f"reentrancy findings are a direct threat to this semantic.")

    # Governance / conviction voting (fairside-related)
    if "governance" in combined or "conviction" in combined or "voting" in combined or \
       "total_" in combined or "stake" in combined:
        if "Governance" in sem_name or "Token" in sem_name or "Stake" in sem_name or \
           "Vote" in sem_name or "DAO" in sem_name or "Yield" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} involves governance/staking mechanisms; "
                    f"conviction/voting findings are relevant to this semantic.")

    # NFT-related findings
    if "nft" in combined or "721" in combined or "tokenid" in combined or "enumerable" in combined or \
       "metadata" in combined or "mint" in combined:
        if "NFT" in sem_name or "Marketplace" in sem_name or "721" in sem_name or \
           "Mint" in sem_name or "Collection" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} is an NFT-related semantic; "
                    f"NFT findings directly apply to this semantic.")
        if "Token" in sem_name or "Vault" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} handles token operations; "
                    f"NFT findings may apply.")

    # Transfer() with 2300 gas limit
    if "2300" in combined or ("gas" in combined and "stipend" in combined) or \
       ("transfer(" in combined and ("wallet" in combined or "contract" in combined)):
        if "Vault" in sem_name or "Market" in sem_name or "Withdraw" in sem_name or \
           "Deposit" in sem_name or "Escrow" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} sends ETH via transfer(); "
                    f"2300 gas limit findings are relevant.")

    # Flash mint / flash loan
    if "flash" in combined and ("loan" in combined or "mint" in combined):
        if "Token" in sem_name or "Vault" in sem_name or "AMM" in sem_name or \
           "DEX" in sem_name or "Aggregator" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} involves token/AMM mechanics; "
                    f"flash loan findings directly threaten this semantic.")

    # Double-counting / double-spend
    if "double" in combined or "twice" in combined or "duplicate" in combined:
        if "Token" in sem_name or "Vault" in sem_name or "Account" in sem_name or \
           "Collateral" in sem_name or "Lending" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} tracks token/accounting state; "
                    f"double-counting findings directly corrupt this semantic's core mechanism.")

    # Signature / ecrecover / EIP-712
    if "signature" in combined or "ecrecover" in combined or "eip-712" in combined or \
       "eip712" in combined or "verify" in combined:
        if "Market" in sem_name or "Meta" in sem_name or "Trade" in sem_name or \
           "Access" in sem_name or "NFT" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} uses signature verification; "
                    f"signature-related findings are a direct threat.")

    # Chainlink / price feed staleness
    if "chainlink" in combined or ("stale" in combined and "price" in combined):
        if "Oracle" in sem_name or "Price" in sem_name or "Chainlink" in sem_name or \
           "Multi" in sem_name or "Feed" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} uses price oracles; "
                    f"stale Chainlink findings are a direct semantic vulnerability.")
        if "Collateral" in sem_name or "Lending" in sem_name or "Vault" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} relies on price data for LTV; "
                    f"stale oracle findings affect this semantic's safety.")

    # Insurance / coverage / payout
    if "insurance" in combined or "payout" in combined or "coverage" in combined or \
       "claim" in combined:
        if "Insurance" in sem_name or "Vault" in sem_name or "Strategy" in sem_name or \
           "Yield" in sem_name:
            return (LinkStrength.MEDIUM,
                    f"Cross-project: {sem_name} has insurance or loss-coverage mechanisms; "
                    f"insurance findings are directly relevant.")

    # Staking rewards / reward distribution
    if "reward" in combined and ("stake" in combined or "vault" in combined or "LP" in combined) or \
       "inflation" in combined:
        if "Staking" in sem_name or "Vault" in sem_name or "LP" in sem_name or \
           "Yield" in sem_name or "Reward" in sem_name:
            return (LinkStrength.HIGH,
                    f"Cross-project: {sem_name} distributes staking rewards; "
                    f"reward manipulation findings are a direct semantic vulnerability.")

    return (None, None)


def validate_kg(conn: sqlite3.Connection) -> None:
    """Run all KG query validations and print results."""
    print("\n" + "=" * 70)
    print("KG VALIDATION REPORT")
    print("=" * 70)

    # 1. Row counts
    stats = conn.execute("""
        SELECT
          (SELECT COUNT(*) FROM semantic_node)                                  AS semantic_nodes,
          (SELECT COUNT(*) FROM audit_finding)                                 AS findings,
          (SELECT COUNT(*) FROM semantic_finding_link)                         AS links,
          (SELECT COUNT(*) FROM semantic_function)                              AS functions,
          (SELECT COUNT(*) FROM project)                                        AS projects,
          (SELECT COUNT(*) FROM finding_category)                              AS finding_categories,
          (SELECT COUNT(*) FROM category WHERE name NOT IN
              (SELECT name FROM category LIMIT 1))                             AS defi_categories
    """).fetchone()

    print(f"\n1. ROW COUNTS")
    print(f"   semantic_node       : {stats[0]}")
    print(f"   audit_finding       : {stats[1]}")
    print(f"   semantic_finding_link: {stats[2]}")
    print(f"   semantic_function   : {stats[3]}")
    print(f"   project             : {stats[4]}")
    print(f"   finding_category    : {stats[5]}")

    # 2. Semantics by project
    print(f"\n2. SEMANTICS PER PROJECT")
    rows = conn.execute("""
        SELECT p.name, COUNT(ps.semantic_node_id)
        FROM project p
        JOIN project_semantic ps ON p.id = ps.project_id
        GROUP BY p.id, p.name
    """).fetchall()
    for name, cnt in rows:
        print(f"   {name}: {cnt}")

    # 3. Findings by project + severity
    print(f"\n3. FINDINGS PER PROJECT BY SEVERITY")
    rows = conn.execute("""
        SELECT p.name, af.severity, COUNT(*)
        FROM project p
        JOIN project_finding pf ON p.id = pf.project_id
        JOIN audit_finding af ON pf.audit_finding_id = af.id
        GROUP BY p.id, p.name, af.severity
        ORDER BY p.id, af.severity
    """).fetchall()
    for name, sev, cnt in rows:
        print(f"   {name} / {sev}: {cnt}")

    # 4. Links by strength
    print(f"\n4. LINKS BY STRENGTH")
    rows = conn.execute("""
        SELECT strength, COUNT(*)
        FROM semantic_finding_link
        GROUP BY strength
    """).fetchall()
    for strength, cnt in rows:
        print(f"   {strength}: {cnt}")

    # 5. All links with names
    print(f"\n5. ALL LINKS (semantic → finding [strength])")
    rows = conn.execute("""
        SELECT
            sn.name,
            af.title,
            sfl.strength,
            af.severity
        FROM semantic_finding_link sfl
        JOIN semantic_node sn ON sn.id = sfl.semantic_node_id
        JOIN audit_finding af ON af.id = sfl.audit_finding_id
        ORDER BY sn.id, af.severity
    """).fetchall()
    for sem, finding, strength, sev in rows:
        print(f"   [{strength}] {sem} → {finding} ({sev})")

    # 6. Findings with categories
    print(f"\n6. FINDING TAXONOMY BREAKDOWN")
    rows = conn.execute("""
        SELECT fc.category, fc.name, COUNT(*)
        FROM audit_finding_category afc
        JOIN finding_category fc ON fc.id = afc.finding_category_id
        GROUP BY fc.category, fc.name
        ORDER BY fc.category, fc.name
    """).fetchall()
    current_cat = None
    for cat, sub, cnt in rows:
        if cat != current_cat:
            print(f"   --- {cat} ---")
            current_cat = cat
        print(f"     [{cnt}x] {sub}")

    # 7. Semantic functions
    print(f"\n7. SEMANTIC FUNCTIONS (sample)")
    rows = conn.execute("""
        SELECT sn.name, sf.function_name, sf.contract_path
        FROM semantic_function sf
        JOIN semantic_node sn ON sn.id = sf.semantic_node_id
        LIMIT 20
    """).fetchall()
    for sem, fn, path in rows:
        print(f"   {sem} :: {fn} ({path})")

    # 8. Vulnerability categories across all findings
    print(f"\n8. FINDINGS BY VULNERABILITY CATEGORY")
    rows = conn.execute("""
        SELECT fc.category, COUNT(*)
        FROM audit_finding_category afc
        JOIN finding_category fc ON fc.id = afc.finding_category_id
        GROUP BY fc.category
        ORDER BY COUNT(*) DESC
    """).fetchall()
    for cat, cnt in rows:
        print(f"   {cat}: {cnt}")

    print("\n" + "=" * 70)
    print("VALIDATION COMPLETE")
    print("=" * 70)


def interactive_query(conn: sqlite3.Connection) -> None:
    """Simple interactive REPL for KG queries."""
    print("\nInteractive KG Query REPL")
    print("Commands: .sem <name> | .find <title> | .links | .stats | .quit")

    while True:
        try:
            line = input("\nkg> ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if not line:
            continue

        if line == ".quit":
            break
        elif line == ".stats":
            rows = conn.execute("""
                SELECT 'semantic_node', COUNT(*) FROM semantic_node
                UNION ALL SELECT 'audit_finding', COUNT(*) FROM audit_finding
                UNION ALL SELECT 'links', COUNT(*) FROM semantic_finding_link
            """).fetchall()
            for name, cnt in rows:
                print(f"  {name}: {cnt}")
        elif line == ".links":
            rows = conn.execute("""
                SELECT sn.name, af.title, sfl.strength
                FROM semantic_finding_link sfl
                JOIN semantic_node sn ON sn.id = sfl.semantic_node_id
                JOIN audit_finding af ON af.id = sfl.audit_finding_id
            """).fetchall()
            for s, f, st in rows:
                print(f"  [{st}] {s} → {f}")
        elif line.startswith(".sem "):
            name = line[5:]
            rows = conn.execute("""
                SELECT sn.id, sn.name, sn.category, sn.definition
                FROM semantic_node sn WHERE sn.name LIKE ?
            """, (f"%{name}%",)).fetchall()
            for rid, rname, cat, defn in rows:
                print(f"  [{rid}] {rname} ({cat})")
                print(f"    {defn}")
        elif line.startswith(".find "):
            title = line[6:]
            rows = conn.execute("""
                SELECT af.id, af.title, af.severity, af.root_cause
                FROM audit_finding af WHERE af.title LIKE ?
            """, (f"%{title}%",)).fetchall()
            for rid, rtitle, sev, rc in rows:
                print(f"  [{rid}] [{sev}] {rtitle}")
                print(f"    {rc}")
        else:
            print("Unknown command. Try .sem <name>, .find <title>, .links, .stats, .quit")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build and query the knowdit-style KG")
    parser.add_argument("--db", default="knowdit_kg.db", help="Path to SQLite DB")
    parser.add_argument("--validate", action="store_true", help="Run validation report")
    parser.add_argument("--query", action="store_true", help="Interactive query REPL")
    parser.add_argument("--reset", action="store_true", help="Delete existing DB first")
    args = parser.parse_args()

    if args.reset and os.path.exists(args.db):
        os.remove(args.db)
        print(f"Removed existing DB: {args.db}")

    if os.path.exists(args.db):
        conn = init_db(args.db)
        print(f"Opened existing DB: {args.db}")
    else:
        print(f"Building KG into: {args.db}")
        conn = build_kg(args.db)

    if args.validate:
        validate_kg(conn)
    elif args.query:
        interactive_query(conn)
    else:
        # Default: build + quick stats
        validate_kg(conn)


if __name__ == "__main__":
    main()
