"""SQLite schema and Python domain types mirroring knowdit's SeaORM models.

This module defines every table (mirroring SeaORM entities in knowdit-kg-model)
and Python dataclasses (mirroring ExtractedSemantic / ExtractedFinding structs)
so the KG can be built and queried entirely from Python without requiring
Rust, SeaORM, or a separate LLM API call.

The 16 tables and their relationships:
  project ─┬─ project_category ── category
            ├─ project_semantic ── semantic_node ─┬─ semantic_function
            │                                     ├─ semantic_node_category ── category
            │                                     ├─ semantic_merge ── semantic_node
            │                                     └─ semantic_finding_link ── audit_finding
            ├─ project_finding ── audit_finding ─┬─ audit_finding_category ── finding_category
            │                                     └─ semantic_finding_link ── semantic_node
            ├─ project_platform ── (platform_id, e.g. "c4-1")
            └─ finding_link_status ── (processed link marker)
"""

from __future__ import annotations

import sqlite3
import os
from dataclasses import dataclass, field, asdict
from typing import Optional
from enum import Enum


# ──────────────────────────────────────────────────────────────────────────────
# Enums
# ──────────────────────────────────────────────────────────────────────────────

class DeFiCategory(str, Enum):
    LENDING           = "Lending"
    DEXES             = "Dexes"
    YIELD             = "Yield"
    SERVICES          = "Services"
    DERIVATIVES       = "Derivatives"
    YIELD_AGGREGATOR  = "Yield Aggregator"
    REAL_WORLD_ASSETS = "Real World Assets"
    STABLECOINS       = "Stablecoins"
    INDEXES            = "Indexes"
    INSURANCE          = "Insurance"
    NFT_MARKETPLACE    = "NFT Marketplace"
    NFT_LENDING        = "NFT Lending"
    CROSS_CHAIN        = "Cross Chain"
    OTHERS             = "Others"

    @classmethod
    def all(cls) -> list["DeFiCategory"]:
        return [c for c in cls]


class VulnerabilityCategory(str, Enum):
    ACCESS_CONTROL     = "Access Control"
    ARITHMETIC         = "Arithmetic"
    BLOCK_MANIPULATION = "Block Manipulation"
    CRYPTOGRAPHIC      = "Cryptographic"
    DENIAL_OF_SERVICES = "Denial of Services"
    REENTRANCY         = "Reentrancy"
    STORAGE_AND_MEMORY = "Storage & Memory"


class FindingSeverity(str, Enum):
    HIGH   = "High"
    MEDIUM = "Medium"
    LOW    = "Low"

    def rank(self) -> int:
        return {"High": 3, "Medium": 2, "Low": 1}[self.value]


class LinkStrength(str, Enum):
    HIGH   = "High"
    MEDIUM = "Medium"
    LOW    = "Low"

    def rank(self) -> int:
        return {"High": 3, "Medium": 2, "Low": 1}[self.value]


# ──────────────────────────────────────────────────────────────────────────────
# Domain types (mirroring knowdit-kg-model ExtractedSemantic / ExtractedFinding)
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class ExtractedFunction:
    """One function implementing a DeFi semantic (ExtractedFunction in Rust)."""
    name: str           # e.g. "swap"
    contract: str       # e.g. "src/DEX.sol"
    signature: Optional[str] = None   # e.g. "swap(address,uint256)" — optional

    def to_dict(self) -> dict:
        return {"name": self.name, "contract": self.contract, "signature": self.signature}


@dataclass
class ExtractedSemantic:
    """One DeFi semantic interaction extracted from project source code."""
    name: str
    category: DeFiCategory
    definition: str           # project-agnostic one-liner
    description: str          # abstract prose about value flow / interaction
    functions: list[ExtractedFunction] = field(default_factory=list)
    # runtime-only fields (not persisted to the DB directly)
    id: Optional[int] = None
    canonical_id: Optional[int] = None   # id of the merged canonical node (if merged)
    project_id: Optional[int] = None      # originating project id

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category.value,
            "definition": self.definition,
            "description": self.description,
            "functions": [f.to_dict() for f in self.functions],
        }


@dataclass
class ExtractedFinding:
    """One vulnerability finding extracted from an audit report."""
    title: str                    # original report wording — NOT generalized
    severity: FindingSeverity
    category: VulnerabilityCategory
    subcategory: str              # must match taxonomy entry under category
    root_cause: str               # project-agnostic prose
    description: str              # abstract description of pattern + impact
    patterns: str                 # code patterns / state assumptions that trigger bug
    exploits: str                 # how attackers exploit this in practice
    # runtime-only fields
    id: Optional[int] = None
    canonical_id: Optional[int] = None
    project_id: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category.value,
            "subcategory": self.subcategory,
            "root_cause": self.root_cause,
            "description": self.description,
            "patterns": self.patterns,
            "exploits": self.exploits,
        }


@dataclass
class SemanticFindingLink:
    """One may_introduce edge: semantic_node ──→ audit_finding."""
    semantic_id: int
    finding_id: int
    strength: LinkStrength       # High / Medium / Low
    evidence: str                # free-form rationale (min 40 chars for High/Medium, 15 for Low)
    # runtime-only
    id: Optional[int] = None


# ──────────────────────────────────────────────────────────────────────────────
# SQL schema (mirrors every SeaORM entity in knowdit-kg-model)
# ──────────────────────────────────────────────────────────────────────────────

SQL_SCHEMA = """
-- ── Core KG nodes ──────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS semantic_node (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    definition  TEXT    NOT NULL,
    description TEXT    NOT NULL,
    category    TEXT    NOT NULL  -- DeFiCategory enum value
);

CREATE TABLE IF NOT EXISTS audit_finding (
    id          INTEGER PRIMARY KEY,
    title       TEXT    NOT NULL UNIQUE,
    severity    TEXT    NOT NULL,  -- High / Medium / Low
    root_cause  TEXT    NOT NULL,
    description TEXT    NOT NULL,
    patterns    TEXT    NOT NULL,
    exploits    TEXT    NOT NULL
);

-- ── Junction: semantic ↔ finding (may_introduce edge) ───────────────────────

CREATE TABLE IF NOT EXISTS semantic_finding_link (
    semantic_node_id  INTEGER NOT NULL,
    audit_finding_id  INTEGER NOT NULL,
    strength          TEXT    NOT NULL,  -- High / Medium / Low
    evidence          TEXT    NOT NULL,
    PRIMARY KEY (semantic_node_id, audit_finding_id),
    FOREIGN KEY (semantic_node_id) REFERENCES semantic_node(id),
    FOREIGN KEY (audit_finding_id) REFERENCES audit_finding(id)
);

-- ── Many-to-many: project ↔ semantic_node ─────────────────────────────────

CREATE TABLE IF NOT EXISTS project_semantic (
    project_id       INTEGER NOT NULL,
    semantic_node_id INTEGER NOT NULL,
    PRIMARY KEY (project_id, semantic_node_id),
    FOREIGN KEY (project_id)       REFERENCES project(id),
    FOREIGN KEY (semantic_node_id) REFERENCES semantic_node(id)
);

-- ── Many-to-many: project ↔ audit_finding ────────────────────────────────

CREATE TABLE IF NOT EXISTS project_finding (
    project_id      INTEGER NOT NULL,
    audit_finding_id INTEGER NOT NULL,
    PRIMARY KEY (project_id, audit_finding_id),
    FOREIGN KEY (project_id)       REFERENCES project(id),
    FOREIGN KEY (audit_finding_id) REFERENCES audit_finding(id)
);

-- ── Project ────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS project (
    id     INTEGER PRIMARY KEY,
    name   TEXT    NOT NULL UNIQUE,
    status TEXT    NOT NULL   -- "pending" | "completed"
);

CREATE TABLE IF NOT EXISTS project_platform (
    id          INTEGER PRIMARY KEY,
    project_id  INTEGER NOT NULL UNIQUE,
    platform_id TEXT    NOT NULL,  -- e.g. "c4-1", "c4-2"
    FOREIGN KEY (project_id) REFERENCES project(id)
);

-- ── Category tables ────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS category (
    id   INTEGER PRIMARY KEY,
    name TEXT    NOT NULL UNIQUE   -- DeFiCategory enum value
);

CREATE TABLE IF NOT EXISTS project_category (
    project_id   INTEGER NOT NULL,
    category_id  INTEGER NOT NULL,
    PRIMARY KEY (project_id, category_id),
    FOREIGN KEY (project_id)  REFERENCES project(id),
    FOREIGN KEY (category_id) REFERENCES category(id)
);

CREATE TABLE IF NOT EXISTS semantic_node_category (
    semantic_node_id INTEGER NOT NULL,
    category_id      INTEGER NOT NULL,
    PRIMARY KEY (semantic_node_id, category_id),
    FOREIGN KEY (semantic_node_id) REFERENCES semantic_node(id),
    FOREIGN KEY (category_id)      REFERENCES category(id)
);

CREATE TABLE IF NOT EXISTS finding_category (
    id          INTEGER PRIMARY KEY,
    category    TEXT    NOT NULL,   -- VulnerabilityCategory enum value
    name        TEXT    NOT NULL,
    description TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_finding_category (
    audit_finding_id    INTEGER NOT NULL,
    finding_category_id INTEGER NOT NULL,
    PRIMARY KEY (audit_finding_id, finding_category_id),
    FOREIGN KEY (audit_finding_id)    REFERENCES audit_finding(id),
    FOREIGN KEY (finding_category_id) REFERENCES finding_category(id)
);

-- ── Semantic function references (provenance on source code) ───────────────

CREATE TABLE IF NOT EXISTS semantic_function (
    id              INTEGER PRIMARY KEY,
    semantic_node_id INTEGER NOT NULL,
    function_name   TEXT    NOT NULL,
    contract_path   TEXT    NOT NULL,
    FOREIGN KEY (semantic_node_id) REFERENCES semantic_node(id)
);

-- ── Merge chains (raw → canonical) ─────────────────────────────────────────

CREATE TABLE IF NOT EXISTS semantic_merge (
    from_semantic_id INTEGER NOT NULL,
    to_semantic_id   INTEGER NOT NULL,
    PRIMARY KEY (from_semantic_id, to_semantic_id),
    FOREIGN KEY (from_semantic_id) REFERENCES semantic_node(id),
    FOREIGN KEY (to_semantic_id)   REFERENCES semantic_node(id)
);

CREATE TABLE IF NOT EXISTS finding_merge (
    from_finding_id INTEGER NOT NULL,
    to_finding_id   INTEGER NOT NULL,
    PRIMARY KEY (from_finding_id, to_finding_id),
    FOREIGN KEY (from_finding_id) REFERENCES audit_finding(id),
    FOREIGN KEY (to_finding_id)   REFERENCES audit_finding(id)
);

-- ── Retro-link queue ───────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS pending_semantic (
    semantic_node_id INTEGER PRIMARY KEY,
    FOREIGN KEY (semantic_node_id) REFERENCES semantic_node(id)
);

CREATE TABLE IF NOT EXISTS finding_link_status (
    audit_finding_id INTEGER PRIMARY KEY,
    FOREIGN KEY (audit_finding_id) REFERENCES audit_finding(id)
);

-- ── Indexes for common read paths ─────────────────────────────────────────

CREATE INDEX IF NOT EXISTS idx_sfl_strength   ON semantic_finding_link(strength);
CREATE INDEX IF NOT EXISTS idx_sn_category    ON semantic_node(category);
CREATE INDEX IF NOT EXISTS idx_af_severity   ON audit_finding(severity);
CREATE INDEX IF NOT EXISTS idx_afc_category   ON audit_finding_category(finding_category_id);
"""


def init_db(db_path: str = "knowdit_kg.db") -> sqlite3.Connection:
    """Create or open a SQLite DB with the full knowdit schema."""
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(SQL_SCHEMA)
    conn.commit()
    return conn


def _get_attr(obj, key, default=None):
    """Access dict[key] or dataclass.key, with fallback to default."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _cat_value(obj) -> str:
    """Return the DeFiCategory enum value as a string, from either a dict or dataclass."""
    cat = _get_attr(obj, "category")
    if isinstance(cat, str):
        return cat
    if isinstance(cat, DeFiCategory):
        return cat.value
    return str(cat)


def _def_val(obj, key: str) -> str:
    """Get definition or description, defaulting to empty string."""
    return str(_get_attr(obj, key, "") or "")


def _list_val(obj, key: str) -> list:
    """Return a list field from dict/dataclass input."""
    value = _get_attr(obj, key, [])
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def _clean_function_label(value) -> str:
    """Normalize a key_functions/external_calls entry into a compact label."""
    text = str(value or "").strip()
    if not text:
        return ""
    if ":" in text:
        return text.split(":", 1)[0].strip()
    paren_index = text.find("(")
    if paren_index > 0:
        head = text[:paren_index].strip()
        if head:
            return head
    return text[:160]


def _path_for_function(raw_value, files: list[str]) -> str:
    """Best-effort match a key function description to one of its source files."""
    raw = str(raw_value or "")
    normalized_files = [str(path) for path in files if str(path).strip()]
    for path in normalized_files:
        basename = os.path.basename(path.split(" ", 1)[0])
        if basename and (basename in raw or path in raw):
            return path
    if len(normalized_files) == 1:
        return normalized_files[0]
    return "; ".join(normalized_files[:4])


def _semantic_function_rows(sem) -> list[tuple[str, str]]:
    """Extract function/file provenance from old and current semantic JSON shapes."""
    rows: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(function_name: str, contract_path: str) -> None:
        function_name = str(function_name or "").strip()
        contract_path = str(contract_path or "").strip()
        if not function_name:
            return
        key = (function_name, contract_path)
        if key in seen:
            return
        seen.add(key)
        rows.append(key)

    files = [str(path).strip() for path in _list_val(sem, "files") if str(path).strip()]

    # Original schema: functions=[{"name": ..., "contract": ...}]
    for fn in _list_val(sem, "functions"):
        if not fn:
            continue
        fname = _get_attr(fn, "name", "")
        fpath = _get_attr(fn, "contract", "") or _path_for_function(fname, files)
        add(fname, fpath)

    # Current curated JSON schema: key_functions=["deposit(): ... (Vault.sol:1-2)", ...]
    for fn in _list_val(sem, "key_functions"):
        label = _clean_function_label(fn)
        add(label, _path_for_function(fn, files))

    # External calls are provenance too: they explain the semantic's trust boundary.
    for call in _list_val(sem, "external_calls"):
        label = _clean_function_label(call)
        if not label or label.lower() in {"none", "n/a", "na", "no external calls"}:
            continue
        add(f"external_call: {label}", _path_for_function(call, files) or "external")

    return rows


def save_extracted_semantic(conn: sqlite3.Connection, sem,
                            project_id: int) -> int:
    """Insert one semantic node, its functions, and project provenance. Return node id.

    Dedupe by semantic_node.name (UNIQUE): if a node with this name already exists,
    reuse its id and link it to the new project. Supports both ExtractedSemantic
    dataclass and dict input.
    """
    name     = _get_attr(sem, "name", "unknown")
    category = _cat_value(sem)
    definition = _def_val(sem, "definition")
    description = _def_val(sem, "description")

    # Upsert by name
    conn.execute(
        "INSERT OR IGNORE INTO semantic_node (name, definition, description, category) "
        "VALUES (?, ?, ?, ?)",
        (name, definition, description, category),
    )
    row = conn.execute("SELECT id FROM semantic_node WHERE name = ?", (name,)).fetchone()
    node_id = row[0] if row else None
    if node_id is None:
        # Should never happen after INSERT OR IGNORE + SELECT, but guard anyway
        cur = conn.execute(
            "INSERT INTO semantic_node (name, definition, description, category) "
            "VALUES (?, ?, ?, ?)",
            (name, definition, description, category),
        )
        node_id = cur.lastrowid

    conn.execute(
        "INSERT OR IGNORE INTO project_semantic (project_id, semantic_node_id) VALUES (?, ?)",
        (project_id, node_id),
    )

    project_row = conn.execute("SELECT name FROM project WHERE id = ?", (project_id,)).fetchone()
    project_prefix = f"{project_row[0]}:" if project_row else ""
    for fname, fpath in _semantic_function_rows(sem):
        provenance_path = f"{project_prefix}{fpath}" if fpath else project_prefix.rstrip(":")
        conn.execute(
            "INSERT INTO semantic_function (semantic_node_id, function_name, contract_path) VALUES (?, ?, ?)",
            (node_id, fname, provenance_path),
        )

    conn.commit()
    return node_id


def save_extracted_finding(conn: sqlite3.Connection, finding,
                           project_id: int, category_id: int) -> int:
    """Insert one finding, its taxonomy link, and project provenance. Return finding id.

    Dedupe by audit_finding.title (UNIQUE): if a finding with this title exists,
    reuse its id. Supports dict or ExtractedFinding dataclass.
    """
    title     = _get_attr(finding, "title", "unknown")
    severity  = _get_attr(finding, "severity", FindingSeverity.MEDIUM)
    sev_val   = severity.value if isinstance(severity, FindingSeverity) else str(severity)
    root_cause   = _def_val(finding, "root_cause")
    description  = _def_val(finding, "description")
    patterns     = _def_val(finding, "patterns")
    exploits     = _def_val(finding, "exploits")

    # Upsert by title
    conn.execute(
        """INSERT OR IGNORE INTO audit_finding
           (title, severity, root_cause, description, patterns, exploits)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (title, sev_val, root_cause, description, patterns, exploits),
    )
    row = conn.execute("SELECT id FROM audit_finding WHERE title = ?", (title,)).fetchone()
    finding_id = row[0] if row else None
    if finding_id is None:
        cur = conn.execute(
            """INSERT INTO audit_finding
               (title, severity, root_cause, description, patterns, exploits)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (title, sev_val, root_cause, description, patterns, exploits),
        )
        finding_id = cur.lastrowid

    conn.execute(
        "INSERT OR IGNORE INTO audit_finding_category (audit_finding_id, finding_category_id) VALUES (?, ?)",
        (finding_id, category_id),
    )

    conn.execute(
        "INSERT OR IGNORE INTO project_finding (project_id, audit_finding_id) VALUES (?, ?)",
        (project_id, finding_id),
    )

    conn.commit()
    return finding_id


def save_link(conn: sqlite3.Connection, link: SemanticFindingLink) -> None:
    """Insert one may_introduce edge."""
    conn.execute(
        """INSERT OR IGNORE INTO semantic_finding_link
           (semantic_node_id, audit_finding_id, strength, evidence)
           VALUES (?, ?, ?, ?)""",
        (link.semantic_id, link.finding_id, link.strength.value, link.evidence),
    )
    conn.commit()


def save_project(conn: sqlite3.Connection, name: str,
                 platform_id: Optional[str] = None) -> int:
    """Insert a project row, or return existing id if name already exists.
    Return project id."""
    conn.execute(
        "INSERT OR IGNORE INTO project (name, status) VALUES (?, ?)",
        (name, "completed"),
    )
    row = conn.execute("SELECT id FROM project WHERE name = ?", (name,)).fetchone()
    pid = row[0] if row else None
    if pid is None:
        cur = conn.execute(
            "INSERT INTO project (name, status) VALUES (?, ?)",
            (name, "completed"),
        )
        pid = cur.lastrowid
    if platform_id:
        conn.execute(
            "INSERT OR IGNORE INTO project_platform (project_id, platform_id) VALUES (?, ?)",
            (pid, platform_id),
        )
    conn.commit()
    return pid


def ensure_category(conn: sqlite3.Connection, name: str) -> int:
    """Return category id, creating it if needed."""
    cur = conn.execute("SELECT id FROM category WHERE name = ?", (name,))
    row = cur.fetchone()
    if row:
        return row[0]
    cur = conn.execute("INSERT INTO category (name) VALUES (?)", (name,))
    conn.commit()
    return cur.lastrowid


def ensure_finding_category(conn: sqlite3.Connection,
                            category: VulnerabilityCategory,
                            subcategory: str) -> int:
    """Return finding_category id, creating it if needed."""
    cur = conn.execute(
        "SELECT id FROM finding_category WHERE category = ? AND name = ?",
        (category.value, subcategory),
    )
    row = cur.fetchone()
    if row:
        return row[0]
    desc = ""
    from .taxonomy import FINDING_TAXONOMY
    for entry in FINDING_TAXONOMY:
        if entry["category"] == category.value and entry["subcategory"] == subcategory:
            desc = entry["description"]
            break
    cur = conn.execute(
        "INSERT INTO finding_category (category, name, description) VALUES (?, ?, ?)",
        (category.value, subcategory, desc),
    )
    conn.commit()
    return cur.lastrowid


def assign_project_category(conn: sqlite3.Connection, project_id: int,
                            category: DeFiCategory) -> None:
    """Assign a DeFi category to a project."""
    cat_id = ensure_category(conn, category.value)
    conn.execute(
        "INSERT OR IGNORE INTO project_category (project_id, category_id) VALUES (?, ?)",
        (project_id, cat_id),
    )
    conn.commit()
