"""
数据获取器 - DeFiHackLabs 专用
"""

import base64 as _b64
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Generator, Optional

import requests


@dataclass
class VulnerabilityRecord:
    """漏洞记录数据结构"""
    id: str
    slug: str
    vuln_type: str
    protocol_name: str
    attack_date: str
    tags: list[str] = field(default_factory=list)
    attack_primitives: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    description: str = ""
    poc_template: str = ""
    source: str = ""
    metadata: dict = field(default_factory=dict)


class BaseFetcher(ABC):
    """数据获取器基类"""

    def __init__(self, rate_limit_delay: float = 0.5):
        self.rate_limit_delay = rate_limit_delay
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "AutoAudit-RAG-Crawler/1.0",
            "Accept": "application/json",
        })

    @abstractmethod
    def fetch(self, max_items: int = 50) -> Generator[VulnerabilityRecord, None, None]:
        """获取漏洞数据"""
        pass

    def _rate_limit(self):
        """简单的速率限制"""
        time.sleep(self.rate_limit_delay)


class DeFiHackLabsFetcher(BaseFetcher):
    """DeFiHackLabs 仓库获取器 - 按 CRAWLER_SPEC.md 规范实现"""

    HACKLABS_DATE_RE = re.compile(r'^###\s+(\d{8})\s+(.+?)\s+-\s+(.+)$', re.M)
    HACKLABS_SOL_RE = re.compile(
        r'\[([^\]]+\.sol)\]\([^)]*(?:\.\./\.\./src/test/|src/test/)([^)]+)\)'
    )
    HACKLABS_LOST    = re.compile(r'###\s+Lost\s*:\s*(.+)')
    HACKLABS_KEYINFO = re.compile(r'//@KeyInfo\s*-\s*Total\s*Lost\s*:\s*(.+)')

    def __init__(self, token: Optional[str] = None, rate_limit_delay: float = 1.0):
        super().__init__(rate_limit_delay)
        if token:
            self.session.headers["Authorization"] = f"token {token}"
        self.owner = "SunWeb3Sec"
        self.repo = "DeFiHackLabs"

    def _api(self, path: str) -> Any:
        """GitHub API 请求"""
        url = f"https://api.github.com/repos/{self.owner}/{self.repo}/contents/{path}"
        resp = self.session.get(url, timeout=30)
        resp.raise_for_status()
        return resp.json()

    def _download_file(self, path: str) -> str:
        """下载文件内容（base64 解码）"""
        data = self._api(path)
        if isinstance(data, list):
            return ""
        content = data.get("content", "")
        if not content:
            return ""
        return _b64.b64decode(content).decode("utf-8", errors="replace")

    def fetch(
        self,
        max_items: int = 0,
        skip_set: set[str] | None = None,
    ) -> Generator[VulnerabilityRecord, None, None]:
        """
        获取所有 DeFiHackLabs 攻击案例。

        采集策略（按 CRAWLER_SPEC.md）：
        1. 解析 past/YYYY/README.md 提取年份目录中的案例
        2. 扫描 src/test/YYYY-MM/ 找未在 README 中记录的新案例
        3. 下载每个 .sol 文件的完整源码作为 poc_template

        Args:
            max_items: 0=扫描全部；>0=在 yield 够该数量后停止
            skip_set: 已知 ID 集合，命中则跳过不 yield
        """
        seen_ids: set[str] = set(skip_set) if skip_set else set()
        seen_sol_paths: set[str] = set()
        yielded = 0

        try:
            past_items = self._api("past")
            year_dirs = [d for d in past_items if isinstance(d, dict) and d.get("type") == "dir"]
        except Exception as e:
            print(f"获取 past/ 目录失败: {e}")
            return

        for year_dir in sorted(year_dirs, key=lambda d: d.get("name", "")):
            year_name = year_dir["name"]
            readme_path = f"past/{year_name}/README.md"

            try:
                readme_content = self._download_file(readme_path)
            except Exception as e:
                print(f"下载 {readme_path} 失败: {e}")
                self._rate_limit()
                continue

            date_matches = list(self.HACKLABS_DATE_RE.finditer(readme_content))
            for i, match in enumerate(date_matches):
                date_str = match.group(1)
                project_raw = match.group(2).strip()
                vuln_type_raw = match.group(3).strip()
                start = match.start()
                end = date_matches[i + 1].start() if i + 1 < len(date_matches) else len(readme_content)
                block = readme_content[start:end]

                sol_match = self.HACKLABS_SOL_RE.search(block)
                sol_path = ""
                if sol_match:
                    sol_path = f"src/test/{sol_match.group(2)}"

                lost_match = self.HACKLABS_LOST.search(block)
                lost_amount = lost_match.group(1).strip() if lost_match else ""

                project_slug = re.sub(r'[^a-zA-Z0-9]+', '_', project_raw.lower()).strip('_')
                record_id = f"defihack_{date_str}_{project_slug}"

                if record_id in (skip_set or set()):
                    if sol_path:
                        seen_sol_paths.add(sol_path)
                    seen_ids.add(record_id)
                    if max_items > 0 and yielded >= max_items:
                        return
                    continue

                base_id = record_id
                suffix = 0
                while record_id in seen_ids:
                    suffix += 1
                    record_id = f"{base_id}_{suffix}"

                if sol_path:
                    seen_sol_paths.add(sol_path)
                seen_ids.add(record_id)

                attack_date = f"{date_str[:4]}-{date_str[4:6]}-{date_str[6:8]}"

                poc_code = ""
                if sol_path:
                    try:
                        poc_code = self._download_file(sol_path)
                    except Exception:
                        pass

                description = f"{project_raw} - {vuln_type_raw}"
                if lost_amount:
                    description += f" - Lost: {lost_amount}"

                record = VulnerabilityRecord(
                    id=record_id,
                    slug=re.sub(r'[^a-z0-9]+', '_', project_raw.lower())[:50],
                    vuln_type=vuln_type_raw.strip(),
                    protocol_name=project_raw.strip(),
                    attack_date=attack_date,
                    tags=["DeFiHackLabs", "defihacklabs", "real-attack", "solidity"],
                    attack_primitives=[],
                    aliases=[],
                    description=description[:500],
                    poc_template=poc_code,
                    source="DeFiHackLabs",
                    metadata={
                        "lost_amount": lost_amount,
                        "source_repo": "DeFiHackLabs",
                        "sol_path": sol_path,
                        "is_unlisted": False,
                        "year": year_name,
                    },
                )
                yield record
                yielded += 1

                if max_items > 0 and yielded >= max_items:
                    return

            self._rate_limit()

        try:
            src_items = self._api("src/test")
            month_dirs = sorted(
                [d for d in src_items if isinstance(d, dict) and d.get("type") == "dir"],
                key=lambda d: d.get("name", ""),
            )
        except Exception as e:
            print(f"获取 src/test/ 目录失败: {e}")
            return

        for month_dir in month_dirs:
            month_name = month_dir["name"]
            try:
                files = self._api(f"src/test/{month_name}")
            except Exception:
                continue

            for f in files:
                if not isinstance(f, dict):
                    continue
                fname = f.get("name", "")
                if not (fname.endswith(".sol") or fname.endswith(".t.sol")):
                    continue

                if "_exp" not in fname and "_EXP" not in fname:
                    continue

                sol_path = f"src/test/{month_name}/{fname}"

                if sol_path in seen_sol_paths:
                    continue

                project_raw = re.sub(r'(_exp|_EXP|\.sol|\.t\.sol)$', '', fname)
                date_match = re.search(r'(\d{4})(\d{2})(\d{2})', fname)
                if date_match:
                    year, month, day = date_match.group(1), date_match.group(2), date_match.group(3)
                else:
                    year, month, day = month_name[:4], month_name[5:7], "01"
                date_str = f"{year}{month}{day}"

                project_slug = re.sub(r'[^a-zA-Z0-9]+', '_', project_raw.lower()).strip('_')
                record_id = f"defihack_{date_str}_{project_slug}"

                if record_id in (skip_set or set()):
                    seen_sol_paths.add(sol_path)
                    seen_ids.add(record_id)
                    if max_items > 0 and yielded >= max_items:
                        return
                    continue

                base_id = record_id
                suffix = 0
                while record_id in seen_ids:
                    suffix += 1
                    record_id = f"{base_id}_{suffix}"

                seen_sol_paths.add(sol_path)
                seen_ids.add(record_id)

                if record_id in (skip_set or set()):
                    if max_items > 0 and yielded >= max_items:
                        return
                    continue

                poc_code = ""
                try:
                    poc_code = self._download_file(sol_path)
                except Exception:
                    pass

                vuln_type = self._extract_vuln_type(poc_code)
                attack_date = f"{year}-{month}-{day}"
                lost_amount = ""
                ki_match = self.HACKLABS_KEYINFO.search(poc_code)
                if ki_match:
                    lost_amount = ki_match.group(1).strip()

                record = VulnerabilityRecord(
                    id=record_id,
                    slug=re.sub(r'[^a-z0-9]+', '_', project_raw.lower())[:50],
                    vuln_type=vuln_type,
                    protocol_name=project_raw.replace('_', ' ').strip(),
                    attack_date=attack_date,
                    tags=["DeFiHackLabs", "defihacklabs", "real-attack", "solidity"],
                    attack_primitives=[],
                    aliases=[],
                    description=f"{project_raw} - {vuln_type}" + (f" - Lost: {lost_amount}" if lost_amount else ""),
                    poc_template=poc_code,
                    source="DeFiHackLabs",
                    metadata={
                        "lost_amount": lost_amount,
                        "source_repo": "DeFiHackLabs",
                        "sol_path": sol_path,
                        "is_unlisted": True,
                        "year": year,
                    },
                )
                yield record
                yielded += 1

                if max_items > 0 and yielded >= max_items:
                    return

            self._rate_limit()

    def _extract_vuln_type(self, text: str) -> str:
        """从文本提取漏洞类型"""
        text_lower = text.lower()
        if "reentrancy" in text_lower or "re-entrancy" in text_lower:
            return "Reentrancy"
        elif "flash loan" in text_lower:
            return "Flash Loan Attack"
        elif "oracle manipulation" in text_lower or "price manipulation" in text_lower:
            return "Oracle Manipulation"
        elif "access control" in text_lower:
            return "Access Control"
        elif "rug pull" in text_lower or "exit scam" in text_lower:
            return "Rug Pull"
        elif "bridge" in text_lower:
            return "Bridge Exploit"
        elif "logic flaw" in text_lower or "business logic" in text_lower:
            return "Logic Flaw"
        elif "signature replay" in text_lower:
            return "Signature Replay"
        elif "uninitialized" in text_lower:
            return "Uninitialized Proxy"
        elif "overflow" in text_lower or "underflow" in text_lower:
            return "Integer Overflow"
        elif "sandwich" in text_lower:
            return "Sandwich Attack"
        else:
            return "Smart Contract Vulnerability"
