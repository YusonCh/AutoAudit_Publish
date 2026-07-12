# AutoAudit RAG — Solidity Vulnerability Detection
Retrieval-Augmented Generation (RAG) based smart contract vulnerability detection system. Users provide Solidity code, and the system automatically retrieves similar vulnerability cases from the knowledge base and returns detection results.

---

## Architecture

```
User Solidity Code
│
▼
code_parser.py ← Extract vulnerability semantic features from code
│
▼
hybrid_search.py ← Hybrid retrieval: vector + keyword + code signature matching
│
▼
ChromaDB Knowledge Base ← 944 vulnerability records (PoCs, descriptions, remediation suggestions)
│
▼
vuln_detector.py ← Generate structured vulnerability reports
│
▼
detector_cli.py ← Interactive / single-scan detection CLI
```

---

## File Descriptions
| File | Description |
|------|------|
| `code_parser.py` | Extract semantic vulnerability patterns from Solidity code (Regex + heuristic rules) |
| `hybrid_search.py` | Hybrid retrieval engine (vector similarity + keyword matching + code signature) |
| `vuln_detector.py` | End-to-end detection pipeline, generates structured audit reports |
| `detector_cli.py` | Interactive CLI tool supporting single detection and demo mode |
| `indexer.py` | Build ChromaDB vector index with automated incremental update |
| `retriever.py` | Basic retriever (function `retrieve_similar_poc`) |
| `build_index.py` | Vector index construction script |
| `eval_retrieval.py` | Retrieval quality evaluation script |

---

## Quick Start
### 1. Install Dependencies
```bash
pip install -r requirements_rag.txt
```

### 2. Build Vector Index

```bash
python rag/build_index.py
```

>If there are updates to the data, add '-- rebuild' to force reconstruction.
### 3. Run detection
####Interactive mode (recommended to experience first)
```bash
python rag/detector_cli.py
```
####Single detection (file)
```bash
python rag/detector_cli.py --file src/MyContract.sol
```
####Single detection (inline code)
```bash
python rag/detector_cli.py --code "pragma solidity ^0.8.0; contract Vault { ... }"
```
####JSON output (for program calls)
```bash
python rag/detector_cli.py --file src/MyContract.sol --json
```

---

## Detection Pipeline
1. **Code Parsing** (`code_parser.py`)
   - Regex matching for over 50 vulnerability features (Reentrancy, Flashloan, Oracle Manipulation, Access Control, etc.)
   - Calculate risk score ranging from 0.0 to 1.0
   - Output: list of code signatures, vulnerability categories, risk flags

2. **Hybrid Retrieval** (`hybrid_search.py`)
   - **Vector Retrieval (40%)**: Encode queries via `BAAI/bge-small-en-v1.5` embedding model, retrieve similar vulnerability descriptions from ChromaDB
   - **Sparse Keyword Matching (15%)**: TF-IDF matching on fields `vuln_type`, `attack_primitives` and `tags`
   - **Code Signature Matching (25%)**: Weighted mapping from extracted code features to vulnerability types
   - **Priority Weighting (10%)**: Prioritize high-risk vulnerability types including Reentrancy and selfdestruct
   - **High-Confidence Signal Bonus (10%)**: Add ranking weight when definite risky syntax such as `call{value:}` is detected

3. **Report Generation** (`vuln_detector.py`)
   - Merge and deduplicate repeated results grouped by vulnerability category
   - Output contents: Severity level (CRITICAL/HIGH/MEDIUM/LOW), confidence score, vulnerability description, PoC code, remediation suggestions

---

## Supported Vulnerability Types
| Category | Explanation | Example Scenario |
|------|------|------|
| **Reentrancy** | Reentrancy attack vulnerability | `call{value:}` executed before state variable updates |
| **Flashloan** | Flash loan price manipulation exploit | DEX interfaces combined with single-block price reading logic |
| **Oracle Manipulation** | Price oracle manipulation flaw | Missing stale data validation when calling `latestRoundData` |
| **Access Control** | Missing or broken access restriction logic | Authentication implemented via `tx.origin` |
| **Arithmetic** | Integer overflow and underflow defects | Unsafe `+` / `-` operations without SafeMath protection |
| **Initialization** | Proxy contract initialization bypass vulnerability | Unprotected `initializer` modifier |
| **NFT** | NFT callback vulnerability | Unvalidated `onERC721Received` hook function |
| **Encoding** | ABI encoding hash collision risk | Concatenating multiple variables with `abi.encodePacked` |
| **Randomness** | Cryptographically insecure randomness source | Utilizing `blockhash` to generate random values |

---

## Evaluation Metrics:
- **Canonical Recall@1/2**: Retrieval accuracy for identical samples within the knowledge base
- **Paraphrase Recall@1/2**: Retrieval accuracy for semantically paraphrased queries
- **Irrelevant avg score**: Suppression rate for irrelevant input queries
- **Latency**: Query latency for cold and warm index states

---

## Data Format
Knowledge base files are stored under `rag/data/*.json` with the following schema:
```json
{
  "id": "defivuln_reentrancy",
  "vuln_type": "SWC-107-Reentrancy",
  "protocol_name": "Reentrancy",
  "attack_date": "2026-04-13",
  "description": "The EtherStore Reentrancy Vulnerability...",
  "poc_template": "// SPDX-License-Identifier: MIT\npragma solidity...",
  "tags": ["DeFiVulnLabs", "vulnerability-example", "solidity"],
  "attack_primitives": ["reentrancy"],
  "metadata": {
    "mitigation": "Follow check-effect-interaction...",
    "references": ["https://..."]
  }
}
```

---

## Data Crawling

Data source: [DeFiHackLabs](https://github.com/SunWeb3Sec/DeFiHackLabs), ~670 real-world attack incident reproduction code.

### Full Crawl

Clear the existing data and crawl all cases from scratch:

```bash
python -m rag.crawler.cli fetch --token github_pat_xxx
```

> Output directory: `rag/data/` (745 JSON files)
> Built-in `seen_sol_paths` deduplication ensures the same `.sol` file is not written twice.

### Incremental Update

Automatically skip already-crawled records and only crawl new cases:

```bash
# Method 1: command line arguments
python -m rag.crawler.cli fetch --token github_pat_xxx --max 0

# Method 2: environment variable
set GITHUB_TOKEN=github_pat_xxx
python -m rag.crawler.cli fetch
```

> `IncrementalManager` tracks already-crawled records by ID; rerunning only fetches new cases.
> The vector index is automatically rebuilt after crawling completes.


---

## Extending the Knowledge Base

Place new vulnerability JSON files into `rag/data/`, then run:

```bash
python rag/build_index.py
```

The index will automatically be incrementally updated (only changed files are processed).


---

## Usage

### 1. Vector Database Query (Two Independent Paths)

#### Path A: `retriever_bge.py` — Query `chroma_db_improve` (C4/Sherlock Audit Report Library, 39,122 entries)

Use case: Given a known Solidity code snippet, query the C4 audit knowledge base for similar vulnerability findings.

```python
import sys
sys.path.insert(0, "f:/AutoAudit-rag-improvement")
from rag.retriever_bge import retrieve_vulns, warmup

# Warm up before first call (load models and index)
warmup()

# Input: vulnerability description text; returns top_k similar records
results = retrieve_vulns(
    "Describe the vulnerability pattern: CEIViolationReentrancy — code snippet: pragma solidity ^0.8.0; contract ...",
    top_k=3
)

for r in results:
    print(r["title"])             # Vulnerability finding title
    print(r["source"])            # Source, e.g. "sherlock-audit/2023-02-openq-judging"
    print(r["chunk_idx"])         # Document chunk index
    print(r["n_chunks"])          # Total number of chunks
    print(r["similarity_score"])  # Cosine similarity 0~1
    print(r["document"])          # Full document content (vulnerability description body in the audit report)
```

> Database paths (auto-detected):
> 1. `rag/chroma_db_improve/` (preferred)
> 2. `v2_improved/embeddings/chroma_v2_full_B_bgesm_trunc_title/` (fallback)

##### A2. `retrieve_vulns_enhanced` — Auditor-assisted Retrieval (Recommended for zero-hit cases)

First use the LLM to identify the vulnerability type, then map the type to natural-language phrases in the KB and re-retrieve. This can typically boost the hit rate for canonical type names such as Reentrancy and Not-Slippage-Protection from 0% to 1~3 hits.

> Note: Only use this when `auditor.classify_simple()` returns a valid type; if it returns None, fall back to the regular `retrieve_vulns`.

```python
import sys, os
sys.path.insert(0, "f:/AutoAudit-rag-improvement")
from rag.auditor import audit
from rag.retriever_bge import retrieve_vulns_enhanced, warmup

warmup()

# Step 1: LLM one-shot vulnerability type identification
ar = audit(
    code="pragma solidity ^0.8.0; contract Vault { ... }",
    api_key=os.environ.get("AUDITOR_API_KEY", "sk-..."),
    base_url=os.environ.get("AUDITOR_BASE_URL", "https://jmpb-szb.com/v1"),
    model="deepseek-v4-pro",
)
# ar["type"]      -> canonical type name such as "Reentrancy", "Not-Slippage-Protection"
# ar["analysis"]  -> full LLM analysis text

# Step 2: Use auditor type + code to query the vector DB (type already mapped to KB natural-language phrases)
results = retrieve_vulns_enhanced(
    code="pragma solidity ^0.8.0; contract Vault { ... }",
    auditor_type=ar["type"],
    auditor_analysis=ar.get("analysis"),   # Optional; if provided, retrieval is more accurate
    top_k=3,
)

for r in results:
    print(r["title"])             # Vulnerability finding title
    print(r["source"])            # Source
    print(r["similarity_score"])  # Cosine similarity 0~1
```

**Mapping table** (auditor type → natural-language phrases in KB):

| Auditor Type | Keywords in KB |
|---|---|
| `Reentrancy` | reentrancy, re-entrancy |
| `Access-Control` | access control, missing access control |
| `Oracle-Manipulation` | oracle manipulation, price manipulation, chainlink stale |
| `Flash-Loan-Attack` | flash loan attack, price manipulation |
| `Arithmetic` | arithmetic overflow, integer overflow, unsafe downcast |
| `Weak-Randomness` | weak randomness, blockhash randomness |
| `Front-Running` | front-running, sandwich attack, MEV |
| `DOS-Attack` | denial of service, unbounded loop, gas DOS |
| `Signature-Vulnerability` | signature vulnerability, signature replay |
| `Permit-Vulnerability` | permit function, EIP-2612, signature replay |
| `Encoding` | abi.encodePacked collision, hash collision |
| `Rug-Pull` | rug pull, owner drain funds |
| `Not-Slippage-Protection` | no slippage protection, missing slippage |
| ... | ... |

See the `_AUDITOR_TYPE_TO_KB_PHRASES` dictionary in `retriever_bge.py` for details.

#### Path B: `retriever.py` — Query `chroma_db` (DeFiHackLabs Attack Case Library, ~665 entries)

Use case: Query reproduction code from real DeFi attack incidents.

```python
import sys
sys.path.insert(0, "f:/AutoAudit-rag-improvement")
from rag.retriever import retrieve_similar_poc, warmup_retriever

warmup_retriever()

results = retrieve_similar_poc(
    "Describe the vulnerability pattern: CEIViolationReentrancy — code snippet: pragma solidity ^0.8.0; contract ...",
    top_k=3
)

for r in results:
    print(r["source_protocol"])    # Source protocol, e.g. "EtherStore"
    print(r["vuln_type"])        # Vulnerability type
    print(r["description"])       # Case description
    print(r["poc_template"])      # PoC code
    print(r["similarity_score"])  # Hybrid similarity score
```

### 2. Full Vulnerability Audit (LLM + Knowledge Base)

`auditor.py` provides three calling granularities:

#### A. One-line Call (one-shot, most commonly used)

```python
import sys, os
sys.path.insert(0, "f:/AutoAudit-rag-improvement")
from rag.auditor import audit

result = audit(
    code="pragma solidity ^0.8.0; contract Vault { ... }",
    api_key=os.environ.get("AUDITOR_API_KEY", "sk-..."),
    base_url=os.environ.get("AUDITOR_BASE_URL", "https://jmpb-szb.com/v1"),
    model="deepseek-v4-pro",
)
# result["type"]     -> vulnerability type name, e.g. "Reentrancy"
# result["analysis"] -> full LLM analysis text
# result["error"]   -> error message; None means success
```

#### B. Auditor Class (more control options)

```python
from rag.auditor import Auditor

auditor = Auditor(
    api_key="sk-...",
    base_url="https://jmpb-szb.com/v1",
    model="deepseek-v4-pro",
    max_code_len=4000,          # code truncation length (default 4000)
)

# one-shot (single call, fast)
result = auditor.classify_simple(code)

# two-stage (stage1 batch prescreening → stage2 per-type confirmation, more accurate but multiple calls)
result = auditor.classify(code)
# result["type"]       -> main vulnerability type
# result["method"]     -> "two_stage" | "two_stage_multiple" | "stage1_only" | "unknown"
# result["candidates"] -> all types hit by stage1
# result["verified"]   -> types confirmed by both stages
# result["stage1_raw"]-> raw response from stage1
# result["stage2_raw"]-> per-type reasoning process from stage2
```

#### C. Module-level Functions (use environment variable default configuration)

```python
from rag.auditor import classify_simple, classify

# Environment variables AUDITOR_API_KEY / AUDITOR_BASE_URL / AUDITOR_MODEL
result = classify_simple(code)   # one-shot
result = classify(code)          # two-stage
```

> 26 built-in vulnerability type definitions (Reentrancy, Oracle-Manipulation, Flash-Loan-Attack, etc.) are defined in `DEFAULT_BUG_DEFINITIONS`. Custom vulnerability type lists can be supplied via the `bug_defs` parameter.

### 3. Debug Script (Query vector DB for each test case)

```bash
# Query chroma_db_improve (BGE + C4 audit reports)
python _query_retriever_for_cases.py
```

The script outputs the top-3 results for each case, which can be used for manual inspection of retrieval quality.

---

## How to Use the Knowledge Graph (knowdit_kg)

**Important premise**: This section is based on a careful re-reading of paper arXiv:2603.26270v1 — **Knowdit in the paper is not a RAG system and has no vector database**. The KG in the paper is also not the "retrieval backend of RAG"; instead, it is a **"semantic supplementation layer" injected into the prompt for LLM agents**. Earlier descriptions of this were wrong; the section below is rewritten according to the paper's actual design.

### ⚠️ Distinguish Positions from ChromaDB (do not confuse)

| Resource | Physical Location | Contents | Who Uses |
|------|---------|------|------|
| `knowdit_kg.db` | **`./knowdit_kg.db`** (repository root) | DeFi Semantic + Auditing Finding + may_introduce links | Currently **not directly called by any code under `rag/`**; serves as an offline reference and the future source of prompt injection |
| `knowdit_kg/` | `./knowdit_kg/` (subdirectory) | kg_build.py / kg_schema.py / taxonomy.py / data/*.json | Used only to build the db above |
| `rag/chroma_db_improve/` | **`./rag/chroma_db_improve/`** | ChromaDB (chroma_v2_B_bgesm_trunc_title, 39k chunks) | `rag/retriever_bge.py` |
| `rag/chroma_db/` | **`./rag/chroma_db/`** | ChromaDB (multiple collections, older version) | `rag/retriever.py` |

**These two things are completely independent, and neither is native to Knowdit in the paper**:
- `knowdit_kg.db` is populated strictly by hand according to the §3.2 schema of the paper.
- `rag/chroma_db_*` are **added later by you** for vector retrieval of similar source code/reports, unrelated to the paper — Knowdit in the paper has no ChromaDB, only the KG.

### 1. Current Shape of the KG (as of 2026-06-27)

- **30 Solidity projects** (chronologically, from 2021-04-meebits to 2021-10-union)
- **117 DeFi Semantic nodes** (e.g., "Constant Product AMM", "YieldSpace PT/YT Split", "Diamond Proxy")
- **240 Audit Finding nodes** (extracted from real c4rena reports, including High/Medium/Low severity)
- **1210 may_introduce links** (produced by in-project + cross-project deduplication)
- **Schema**: fully maps the DeFi Space (Solidity Project / Business Type / DeFi Semantic) and Vulnerability Space (Auditing Finding / Attack Type / Vulnerability Pattern) in §3.2.1 of the paper; cross-space `may_introduce` edges are stored in the `semantic_finding_link` table

Each JSON data source is visible at `knowdit_kg/data/<project-id>.json`; every finding is annotated with the **actual c4rena report passage** as evidence (generation from memory is not allowed; see `docs/kg-rebuild-log.md` §4.1).

### 2. The KG's Real Usage in the Paper — A "Semantic Supplementation Layer" for Prompts, Not a RAG Retrieval Backend

Actual workflow of the Knowledge Mapper in §3.3.2 of the paper (summarized after re-reading):

```
Target Project source code
        │
        ▼
┌──────────────────────────────────────────┐
│ LLM (Classification Prompt, Fig 5)        │   ← No vector DB; only LLM + source code
│  → Identify business_type(s)              │
└──────────────────────────────────────────┘
        │
        ▼
┌──────────────────────────────────────────┐
│ KG graph query (SQL/graph traversal,      │   ← knowdit_kg.db
│  not vector retrieval)                    │
│  semantic_node WHERE category = business_type
│  → Get semantics list of historical      │
│    projects in the same category          │
│  → Walk may_introduce edges to find       │
│    linked patterns                        │
└──────────────────────────────────────────┘
        │
        ▼
┌──────────────────────────────────────────┐
│ LLM receives KG-injected prompt           │
│  (similar to Fig 7)                       │
│  "Project X is Cross Chain                │
│   Historical semantics: [Unified cross-chain swap-and-bridge, ...]
│   Historical vulnerabilities: [Epoch bond accounting exceeds mintable inflation, ...]
│   Please generate auditing specification..."│
└──────────────────────────────────────────┘
```

Actual workflow for case ID-494 in the paper (§4.2.3):
1. The project has cross-chain bridging behavior → classified as **Cross Chain** (LLM)
2. The KG retrieves the `Unified cross-chain swap-and-bridge` semantic and the `Epoch bond accounting exceeds mintable inflation` pattern as prompt context
3. The LLM generates a spec accordingly: "When transfer exceeds TGT_TO_EXCHANGE, funds are silently lost"
4. A Foundry harness is written to trigger the vulnerability

**The KG's role here = supplementing the LLM prompt with "high-level causal knowledge"**. It is **not** matching similar code snippets in c4_data by vector similarity, nor is it the retriever for RAG.

### 3. Real Positioning Differences Between KG and ChromaDB (Not in the Paper, Added by This Repository)

| Dimension | knowdit_kg.db (SQLite) | rag/chroma_db_improve (ChromaDB, added by this repo) |
|------|------------------------|----------------------------------------------|
| Native to paper | ✅ Core component of Knowdit | ❌ Knowdit in the paper has no vector DB |
| Data unit | semantic + finding + link triples (high-level abstraction) | c4_data vulnerability chunks (description + PoC + code snippet, low-level detail) |
| Query method | SQL graph query: by category/name/severity | BGE vector similarity + keywords |
| Position in prompt | "Semantics + causal-chain reasoning historically hit by this kind of business" | "Similar PoC templates + similar code snippets" |
| Role | High-level causal knowledge (what & why) | Low-level detail reference (how) |
| Paper counterpart | §3.2 knowledge graph + §3.3.2 Knowledge Mapper | ❌ No corresponding component in the paper |

**Key distinctions**:
- **KG = abstract semantic supplement**: tells the LLM "Cross Chain projects usually introduce vulnerability Y via semantic X"
- **ChromaDB = similar detail reference**: tells the LLM "there is a similar PoC in history that was written like this"
- The two are **completely complementary**; **neither replaces the other**, and the notion of "plugging into the RAG pipeline" does not exist — Knowdit in the paper never used ChromaDB, and the KG was never a RAG backend.

### 4. The KG's Actual Current Uses (verified via `rg`)

Grepping the entire `rag/` directory for `knowdit_kg|kg_build|semantic_node|may_introduce` yields no code matches — the KG **is not wired into any code at present**. Its actual current uses are limited to:

1. **Offline browsing / forensics**: auditors manually inspect historically similar projects — e.g., "Did the Oracle Helper from 2021-09-wildcredit also appear in Union?" — via direct SQL queries such as `semantic_node WHERE name LIKE '%Oracle%'`.
2. **Reference for cross-project deduplication**: each time a new JSON is ingested, `kg_build.py` uses `_find_cross_project_link` to keyword-match the new finding against the canonical semantics already in the DB and automatically generate `may_introduce` edges (this part is already in use, but happens at the **ingestion stage**).
3. **Future source of KG-aware prompts**: in the future, a `kg_retriever.py` module can be added before the LLM call in `rag/auditor.py`, fetching semantic + pattern + reasoning from the KG by business_type and splicing it into the system prompt — but **not via a vector DB**, through direct SQL queries.

### 5. After the User Pastes Contract Code, How Is the KG Queried? (Query Chain Designed per §3.3.2 of the Paper)

Here we answer a specific question: when the user pastes a Solidity snippet, how does the system find "which historical vulnerabilities to focus on" in the KG? Per the Knowledge Mapper design in the paper, **the complete path has 4 steps**:

#### Step 1 — LLM Reads the Source + Classification Prompt (Paper Fig 5)

Without depending on any retrieval, the LLM directly reads the user code and, combined with the Classification Prompt from the paper (Fig 5), outputs 1–N `business_type` labels:

```python
# Pseudocode
business_types = llm.classify_prompt(
    code=USER_CODE,
    prompt_template=FIG5_TEMPLATE,
    valid_labels=["Lending","Dexes","Yield","Services","Derivatives",
                  "Yield Aggregator","Real World Assets","Stablecoins",
                  "Indexes","Insurance","NFT Marketplace","NFT Lending","Cross Chain"]
)
# Example: business_types = ["Dexes", "Cross Chain"]
```

**There is no vector retrieval here** — it is pure LLM reading of the code to produce labels.

#### Step 2 — SQL Graph Query: Pull Historical Semantics by business_type

After obtaining the labels, **directly run SQL against `knowdit_kg.db`** (in the paper, this section is called the Stage I output, persisted in Neo4j/SQLite):

```sql
-- Get all semantics that historically belong to Dexes
SELECT s.id, s.name, s.definition, s.category, s.purpose, s.key_functions
FROM semantic_node s
WHERE s.category = 'Dexes'        -- or s.category IN ('Dexes', 'Cross Chain')
ORDER BY s.id;
-- Example return: ("Constant Product Pool", "Liquidity mining distribution",
--                  "Multi-Hop Router", "Synthetic Vault", ...)
```

Note that `semantic_node` stores already-deduplicated canonical nodes (semantics with the same name across projects were merged at ingestion time) — after deduplication across 30 projects there are 117 nodes, not 30 × 4 = 120.

#### Step 3 — Walk the may_introduce Edges to Find Linked Findings

For each semantic node, walk the cross-space `semantic_finding_link` edges to find historical vulnerabilities:

```sql
-- For each semantic_id, retrieve historically associated findings + causal-chain reasoning
SELECT s.name AS semantic_name,
       f.id, f.title, f.severity, f.category AS attack_type,
       f.summary, f.files, f.cwe, f.status,
       l.strength, l.evidence AS reasoning
FROM semantic_finding_link l
JOIN semantic_node s ON s.id = l.semantic_node_id
JOIN audit_finding  f ON f.id = l.audit_finding_id
WHERE s.category IN ('Dexes', 'Cross Chain')
  AND f.severity IN ('H', 'M')    -- Only High/Medium
ORDER BY l.strength DESC, f.severity ASC;
-- Example return: ("Constant Product Pool") → ["LP inflation attack" (H),
--                                                "Single Asset Entry fund loss" (H),
--                                                "Sandwich attack on addLiquidity" (M)]
```

The `l.evidence` field is exactly the reasoning produced by the paper's Stage III Linking Prompt, e.g., "Cross-project: Constant Product Pool uses x*y=k invariant; this finding also involves k-inflation — related pattern." — this is the "causal-chain context" presented to the LLM.

#### Step 4 — Splice the semantic + finding List into the LLM Prompt

**Format the results of Step 2/3 and inject them into the system prompt**, then feed it to the subsequent Spec Generator / Harness Synthesizer:

```python
system_prompt = f"""
You are auditing a smart contract project classified as: {business_types}.

Historical DeFi semantics in this category (from Knowledge Graph):
{format_semantics(semantics_from_step2)}

Historical vulnerability patterns linked to those semantics:
{format_findings(findings_from_step3)}

For each pattern, the reasoning chain from KG is:
{format_reasonings(reasonings_from_step3)}

Now generate an auditing specification for the user's contract:
{USER_CODE}
"""
spec = llm.generate(system_prompt)
```

**This is where the KG's role ends**: it provides the LLM with a checklist of "which pitfalls this kind of business has historically hit, and why". Subsequent spec and harness generation both rely on this checklist — §4.2.3 of the paper demonstrates that this chain raises coverage from PropertyGPT's 45% to 88%.

#### Step 5 (Optional) — Write New Findings Back to the KG at Ingestion Time

If the audit confirms a true finding, manually generate a JSON following the `knowdit_kg/data/<new-project-id>.json` format, then ingest it with `python knowdit_kg/kg_build.py --reset`, which triggers cross-project deduplication and merge, growing the KG.

#### Why Not Query the KG by Vector Similarity?

The paper explicitly states in §4.3.1: "Knowdit establishes links between DeFi semantics and vulnerability patterns **based on semantic relationships, rather than relying solely on text similarity**" — the KG is organized by **explicit semantic–vulnerability causal chains** (where `may_introduce` is a first-class edge in the schema), not by text similarity. So the lookup path is **LLM classification labels → SQL filter by category → SQL join findings via edge table**, not going through BGE/ChromaDB.

The vector DBs in `rag/chroma_db_improve/` and `rag/chroma_db/` of this repository are for **detail-level** retrieval such as "similar source code / similar PoC" — complementary to the KG, not in conflict:

- User code → **KG** provides "which semantics and vulnerability categories to focus on"
- User code → **ChromaDB** provides "which specific PoCs in history wrote similar code"

### 6. Current Status of the KG and Future Extensions

- **Current status**: 30 projects cover ~8 of the 13 Business Types (Lending / Dexes / Yield / NFT Marketplace / Services / Insurance / Cross Chain / Staking), ~11% of the paper's 270 projects.
- **Next step A — KG volume completion**: extend the same per-project ingestion flow to the remaining 188 projects with complete c4_data (see "TODO" in section 5 of `docs/kg-rebuild-log.md`). The goal is to push semantics nodes to 1000+ and findings to 4000+, reaching the 475/579/2096 scale reported in §4.1.1 of the paper.
- **Next step B — KG-aware prompt injection**: before the LLM call in `rag/auditor.py`, add `kg_retriever.py` that **uses SQL (not vectors)** to fetch KG nodes by business_type, injecting them into the system prompt as high-level causal knowledge. ChromaDB continues to separately handle similar-source-code/report retrieval — **the two are not mixed**.
- **Operating rule**: when ingesting each new project, strictly follow the 10-step procedure in §4.1 of `docs/kg-rebuild-log.md` — read source code → read reports → generate semantics/findings/links → write JSON → run `kg_build.py --reset` → append progress log.
