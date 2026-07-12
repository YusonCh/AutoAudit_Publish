"""
Unified dataset loader — discovers, loads, and filters contracts across all sources.

Usage:
    from eval.dataset.loader import DatasetLoader

    loader = DatasetLoader()
    contracts = loader.load_all()                    # every contract
    vuln_contracts = loader.load_vulnerable_only()    # known-vulnerable subset
    safe_contracts = loader.load_safe_only()          # known-safe subset
    subset = loader.load_by_source("swc")             # single source
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

_EVAL_DIR = Path(__file__).resolve().parent.parent
if str(_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(_EVAL_DIR))

from eval.config import METADATA_DIR
from eval.dataset.ground_truth import ContractGroundTruth
from eval.dataset.sources import DataSource, get_all_sources, get_source


class DatasetLoader:
    """Loads contracts from all configured data sources into ground-truth objects."""

    def __init__(self, sources: list[DataSource] | None = None) -> None:
        self._sources = sources or get_all_sources()
        self._cache: dict[str, list[ContractGroundTruth]] = {}

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------

    def discover_all(self) -> dict[str, list[Path]]:
        """Discover all .sol files grouped by source name. Does NOT load code."""
        result: dict[str, list[Path]] = {}
        for src in self._sources:
            paths = src.discover()
            if paths:
                result[src.name] = paths
        return result

    def count_all(self) -> int:
        """Return total number of discoverable contracts."""
        return sum(len(paths) for paths in self.discover_all().values())

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def load_by_source(
        self, name: str, max_count: int = 0, shuffle: bool = False
    ) -> list[ContractGroundTruth]:
        """Load all ground-truth objects for a single source."""
        cache_key = f"source:{name}"
        if cache_key in self._cache:
            return list(self._cache[cache_key])

        src = get_source(name)
        paths = src.discover()
        if shuffle:
            random.shuffle(paths)
        if max_count > 0:
            paths = paths[:max_count]

        results: list[ContractGroundTruth] = []
        for p in paths:
            gt = src.load_ground_truth(p)
            if gt is not None:
                results.append(gt)

        self._cache[cache_key] = results
        return results

    def load_all(
        self, max_per_source: int = 0, shuffle: bool = False
    ) -> list[ContractGroundTruth]:
        """Load all contracts from all sources. Default source is loaded first."""
        cache_key = "all"
        if cache_key in self._cache:
            return list(self._cache[cache_key])

        # Sort sources: default source first, then others
        ordered = sorted(
            self._sources,
            key=lambda s: (0 if getattr(s, 'is_default_source', False) else 1, s.name),
        )

        all_contracts: list[ContractGroundTruth] = []
        for src in ordered:
            contracts = self.load_by_source(
                src.name, max_count=max_per_source, shuffle=shuffle
            )
            all_contracts.extend(contracts)

        self._cache[cache_key] = all_contracts
        return all_contracts

    def load_default(
        self, max_count: int = 0, shuffle: bool = False
    ) -> list[ContractGroundTruth]:
        """Load only the default data source (Data Contracts)."""
        for src in self._sources:
            if getattr(src, 'is_default_source', False):
                return self.load_by_source(src.name, max_count=max_count, shuffle=shuffle)
        # Fallback: return all if no default is configured
        return self.load_all()

    def sample_default(
        self, sample_size: int | None = None, seed: int | None = None
    ) -> list[ContractGroundTruth]:
        """Random sample from the default data source.

        ``sample_size`` and ``seed`` default to the ``EVAL_SAMPLE_SIZE`` and
        ``EVAL_RANDOM_SEED`` environment variables (100 / 42).  Set
        ``sample_size`` to 0 to load all contracts.
        """
        from eval.config import DEFAULT_SAMPLE_SIZE, RANDOM_SEED

        n = sample_size if sample_size is not None else DEFAULT_SAMPLE_SIZE
        s = seed if seed is not None else RANDOM_SEED
        contracts = self.load_default(shuffle=True)
        if n <= 0 or len(contracts) <= n:
            return contracts
        rng = random.Random(s)
        rng.shuffle(contracts)
        return contracts[:n]

    # ------------------------------------------------------------------
    # Filtered loading
    # ------------------------------------------------------------------

    def load_vulnerable_only(
        self, max_per_source: int = 0, shuffle: bool = False
    ) -> list[ContractGroundTruth]:
        """Only contracts with known vulnerabilities."""
        all_contracts = self.load_all(max_per_source=max_per_source, shuffle=shuffle)
        return [c for c in all_contracts if c.vulnerabilities and not c.is_safe]

    def load_safe_only(
        self, max_per_source: int = 0, shuffle: bool = False
    ) -> list[ContractGroundTruth]:
        """Only known-safe contracts."""
        all_contracts = self.load_all(max_per_source=max_per_source, shuffle=shuffle)
        return [c for c in all_contracts if c.is_safe]

    def load_by_vuln_type(
        self, vuln_type: str, max_per_source: int = 0
    ) -> list[ContractGroundTruth]:
        """Contracts containing a specific vulnerability type."""
        vuln_contracts = self.load_vulnerable_only(max_per_source=max_per_source)
        return [c for c in vuln_contracts if vuln_type in c.vulnerability_types()]

    def load_by_severity(
        self, severity: str, max_per_source: int = 0
    ) -> list[ContractGroundTruth]:
        """Contracts with at least one vulnerability of the given severity."""
        vuln_contracts = self.load_vulnerable_only(max_per_source=max_per_source)
        return [
            c
            for c in vuln_contracts
            if any(v.severity == severity for v in c.vulnerabilities)
        ]

    def load_by_ground_truth_quality(
        self, quality: str
    ) -> list[ContractGroundTruth]:
        """Only contracts from sources with a specific GT quality ('precise' | 'auto')."""
        from eval.dataset.sources import get_sources_by_quality

        sources = get_sources_by_quality(quality)
        results: list[ContractGroundTruth] = []
        for src in sources:
            results.extend(self.load_by_source(src.name))
        return results

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def stats(self) -> dict:
        """Return summary statistics about the loaded dataset."""
        all_c = self.load_all()
        vuln_c = [c for c in all_c if c.vulnerabilities]
        safe_c = [c for c in all_c if c.is_safe]

        vuln_type_counts: dict[str, int] = {}
        severity_counts: dict[str, int] = {}
        for c in vuln_c:
            for v in c.vulnerabilities:
                vuln_type_counts[v.vuln_type] = (
                    vuln_type_counts.get(v.vuln_type, 0) + 1
                )
                severity_counts[v.severity] = (
                    severity_counts.get(v.severity, 0) + 1
                )

        per_source: dict[str, int] = {}
        for c in all_c:
            per_source[c.source] = per_source.get(c.source, 0) + 1

        return {
            "total_contracts": len(all_c),
            "vulnerable_contracts": len(vuln_c),
            "safe_contracts": len(safe_c),
            "total_vulnerabilities": sum(len(c.vulnerabilities) for c in vuln_c),
            "by_source": per_source,
            "by_vuln_type": vuln_type_counts,
            "by_severity": severity_counts,
        }

    # ------------------------------------------------------------------
    # Cache
    # ------------------------------------------------------------------

    def clear_cache(self) -> None:
        self._cache.clear()
