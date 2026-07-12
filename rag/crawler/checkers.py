"""
增量检查器模块 - 独立的检查逻辑，用于判断是否需要更新
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Optional
import requests


# =============================================================================
# 数据结构
# =============================================================================

@dataclass
class FileInfo:
    """文件元信息"""
    path: str
    sha: str
    size: int
    download_url: str
    type: str = "file"  # "file" 或 "dir"
    updated_at: str | None = None


@dataclass
class RepoInfo:
    """仓库元信息"""
    name: str
    owner: str
    updated_at: str
    pushed_at: str
    default_branch: str = "main"


@dataclass
class RepoState:
    """仓库爬取状态"""
    last_checked_at: str = ""
    last_modified: str = ""
    last_crawl_count: int = 0
    crawled_ids: list[str] = field(default_factory=list)
    readme_checksums: dict[str, str] = field(default_factory=dict)
    files: dict[str, dict[str, Any]] = field(default_factory=dict)


class GitHubAPIError(Exception):
    """GitHub API 相关错误"""
    pass


# =============================================================================
# 请求辅助函数
# =============================================================================

def _build_headers(token: str | None = None) -> dict[str, str]:
    """构建请求头"""
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "AutoAudit-RAG-Crawler/1.0",
    }
    if token:
        headers["Authorization"] = f"token {token}"
    return headers


def _check_rate_limit(resp: requests.Response) -> None:
    """检查限流，必要时等待"""
    remaining = int(resp.headers.get("X-RateLimit-Remaining", 60))
    reset = int(resp.headers.get("X-RateLimit-Reset", 0))

    if remaining < 5:
        wait_seconds = max(reset - time.time(), 0) + 5
        print(f"  [限流预警] 剩余 {remaining} 次，等待 {int(wait_seconds)} 秒...")
        time.sleep(min(wait_seconds, 60))


def _get_session(token: str | None = None) -> requests.Session:
    """获取 HTTP 会话"""
    session = requests.Session()
    session.headers.update(_build_headers(token))
    return session


# =============================================================================
# GitHub API 函数
# =============================================================================

def fetch_repo_info(
    owner: str,
    repo: str,
    token: str | None = None,
) -> RepoInfo | None:
    """获取仓库元信息"""
    try:
        url = f"https://api.github.com/repos/{owner}/{repo}"
        headers = _build_headers(token)
        resp = requests.get(url, headers=headers, timeout=30)
        _check_rate_limit(resp)
        if resp.status_code != 200:
            return None
        data = resp.json()
        return RepoInfo(
            name=data["name"],
            owner=data["owner"]["login"],
            updated_at=data["updated_at"],
            pushed_at=data["pushed_at"],
            default_branch=data.get("default_branch", "main"),
        )
    except Exception:
        return None


def fetch_file_info(
    owner: str,
    repo: str,
    path: str,
    token: str | None = None,
) -> FileInfo | None:
    """获取单个文件的元信息"""
    try:
        url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}"
        headers = _build_headers(token)
        resp = requests.get(url, headers=headers, timeout=30)
        _check_rate_limit(resp)
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            return None
        data = resp.json()
        if data.get("type") != "file":
            return None
        return FileInfo(
            path=data["path"],
            sha=data["sha"],
            size=data["size"],
            download_url=data.get("download_url", data["url"]),
            updated_at=data.get("updated_at"),
        )
    except Exception:
        return None


def fetch_directory_listing(
    owner: str,
    repo: str,
    path: str,
    token: str | None = None,
) -> list[FileInfo]:
    """获取目录列表"""
    try:
        url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}"
        headers = _build_headers(token)
        resp = requests.get(url, headers=headers, timeout=30)
        _check_rate_limit(resp)
        if resp.status_code != 200:
            return []
        data = resp.json()
        if not isinstance(data, list):
            return []
        result = []
        for item in data:
            result.append(FileInfo(
                path=item["path"],
                sha=item["sha"],
                size=item.get("size", 0),
                download_url=item.get("download_url", item.get("url", "")),
                type=item.get("type", "file"),
                updated_at=item.get("updated_at"),
            ))
        return result
    except Exception:
        return []


def fetch_file_sha(
    owner: str,
    repo: str,
    path: str,
    token: str | None = None,
) -> str | None:
    """获取文件的 SHA（用于检查变化）"""
    file_info = fetch_file_info(owner, repo, path, token)
    return file_info.sha if file_info else None


# =============================================================================
# 增量检查函数
# =============================================================================

def check_repo_needs_update(
    last_modified: str | None,
    new_modified: str,
) -> tuple[bool, str]:
    """
    检查仓库是否需要更新

    Args:
        last_modified: 上次记录的 updated_at
        new_modified: 当前获取的 updated_at

    Returns:
        (needs_update, current_modified)
    """
    if last_modified is None:
        return True, new_modified
    if last_modified != new_modified:
        return True, new_modified
    return False, last_modified


def check_readme_needs_update(
    owner: str,
    repo: str,
    readme_path: str,
    known_shas: dict[str, str],
    token: str | None = None,
) -> dict[str, str]:
    """
    检查 README 文件是否需要重新解析

    Args:
        owner: 仓库所有者
        repo: 仓库名称
        readme_path: README 文件路径（如 "past/2025/README.md"）
        known_shas: 已知的 SHA 字典 {path: sha}
        token: GitHub Token

    Returns:
        {path: new_sha} 表示需要更新的 README，{} 表示无需更新
    """
    current_sha = fetch_file_sha(owner, repo, readme_path, token)
    if current_sha is None:
        return {}

    known_sha = known_shas.get(readme_path)
    if known_sha is None or known_sha != current_sha:
        return {readme_path: current_sha}

    return {}


def check_multiple_readmes_needs_update(
    owner: str,
    repo: str,
    readme_paths: list[str],
    known_shas: dict[str, str],
    token: str | None = None,
) -> dict[str, str]:
    """
    批量检查多个 README 是否需要更新

    Args:
        owner: 仓库所有者
        repo: 仓库名称
        readme_paths: README 文件路径列表
        known_shas: 已知的 SHA 字典
        token: GitHub Token

    Returns:
        {path: new_sha} 表示需要更新的 README
    """
    result = {}

    for path in readme_paths:
        update = check_readme_needs_update(owner, repo, path, known_shas, token)
        result.update(update)

    return result


def check_files_needs_update(
    known_files: dict[str, dict[str, Any]],
    current_files: list[FileInfo],
) -> tuple[list[FileInfo], dict[str, dict[str, Any]]]:
    """
    检查文件是否需要更新

    Args:
        known_files: 已知文件 {path: {"sha": "...", "size": ...}}
        current_files: 当前文件列表

    Returns:
        (需要更新的文件列表, 新的 known_files 字典)
    """
    new_known = dict(known_files)
    to_update = []

    for file in current_files:
        path = file.path
        old_info = known_files.get(path)

        if old_info is None:
            to_update.append(file)
            new_known[path] = {"sha": file.sha, "size": file.size}
        elif old_info.get("sha") != file.sha:
            to_update.append(file)
            new_known[path] = {"sha": file.sha, "size": file.size}

    return to_update, new_known


def filter_files_by_suffix(files: list[FileInfo], suffix: str = ".sol") -> list[FileInfo]:
    """按后缀过滤文件"""
    return [f for f in files if f.path.endswith(suffix)]


def filter_files_by_prefix(files: list[FileInfo], prefix: str) -> list[FileInfo]:
    """按前缀过滤文件"""
    return [f for f in files if f.path.startswith(prefix)]


# =============================================================================
# 状态管理
# =============================================================================

class CrawlerStateManager:
    """
    爬虫状态管理器

    负责持久化爬取状态到 crawler_state.json
    """

    def __init__(self, state_file: Path | None = None):
        if state_file is None:
            state_file = Path(__file__).parent.parent / "crawler_state.json"
        self.state_file = Path(state_file)
        self._state: dict[str, Any] | None = None

    @property
    def state(self) -> dict[str, Any]:
        """懒加载状态"""
        if self._state is None:
            self._state = self._load_state()
        return self._state

    def _load_state(self) -> dict[str, Any]:
        """加载状态文件"""
        if self.state_file.exists():
            try:
                return json.loads(self.state_file.read_text(encoding="utf-8"))
            except Exception:
                pass

        legacy = Path(__file__).parent.parent.parent / "crawler_state.json"
        if legacy.exists() and legacy != self.state_file:
            try:
                legacy_data = json.loads(legacy.read_text(encoding="utf-8"))
                legacy_data.setdefault("incremental", {})
                return legacy_data
            except Exception:
                pass

        return {
            "schema_version": 1,
            "updated_at": datetime.now().isoformat(),
            "repos": {},
        }

    def save_state(self) -> None:
        """保存状态到文件"""
        self.state["updated_at"] = datetime.now().isoformat()
        self.state_file.write_text(
            json.dumps(self.state, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )

    def get_repo_state(self, repo: str) -> dict[str, Any]:
        """获取仓库状态"""
        if repo not in self.state.get("repos", {}):
            self.state["repos"][repo] = {
                "last_checked_at": "",
                "last_modified": "",
                "last_crawl_count": 0,
                "crawled_ids": [],
                "readme_checksums": {},
                "files": {},
            }
        return self.state["repos"][repo]

    def update_repo_info(
        self,
        repo: str,
        last_modified: str,
        crawled_ids: list[str] | None = None,
    ) -> None:
        """更新仓库信息"""
        repo_state = self.get_repo_state(repo)
        repo_state["last_checked_at"] = datetime.now().isoformat()
        repo_state["last_modified"] = last_modified

        if crawled_ids is not None:
            repo_state["crawled_ids"] = crawled_ids

        self.save_state()

    def update_readme_sha(self, repo: str, readme_path: str, sha: str) -> None:
        """更新 README SHA"""
        repo_state = self.get_repo_state(repo)
        repo_state["readme_checksums"][readme_path] = sha
        self.save_state()

    def update_file_sha(
        self,
        repo: str,
        file_path: str,
        sha: str,
        size: int = 0,
    ) -> None:
        """更新文件 SHA"""
        repo_state = self.get_repo_state(repo)
        if "files" not in repo_state:
            repo_state["files"] = {}
        repo_state["files"][file_path] = {
            "sha": sha,
            "size": size,
            "crawled_at": datetime.now().isoformat(),
        }
        self.save_state()

    def get_crawled_ids(self, repo: str) -> set[str]:
        """获取已爬取的 ID 集合"""
        repo_state = self.get_repo_state(repo)
        return set(repo_state.get("crawled_ids", []))

    def add_crawled_ids(self, repo: str, ids: list[str]) -> None:
        """添加已爬取的 ID"""
        repo_state = self.get_repo_state(repo)
        existing = set(repo_state.get("crawled_ids", []))
        for id_val in ids:
            existing.add(id_val)
        repo_state["crawled_ids"] = list(existing)
        self.save_state()

    def get_readme_shas(self, repo: str) -> dict[str, str]:
        """获取 README SHA 字典"""
        repo_state = self.get_repo_state(repo)
        return repo_state.get("readme_checksums", {})

    def get_file_shas(self, repo: str) -> dict[str, dict[str, Any]]:
        """获取文件 SHA 字典"""
        repo_state = self.get_repo_state(repo)
        return repo_state.get("files", {})

    def get_summary(self) -> dict[str, Any]:
        """获取状态摘要"""
        repos = {}
        for repo, state in self.state.get("repos", {}).items():
            repos[repo] = {
                "last_checked_at": state.get("last_checked_at", ""),
                "last_modified": state.get("last_modified", ""),
                "last_crawl_count": state.get("last_crawl_count", 0),
                "crawled_ids_count": len(state.get("crawled_ids", [])),
                "readme_files_count": len(state.get("readme_checksums", {})),
                "tracked_files_count": len(state.get("files", {})),
            }
        return {
            "schema_version": self.state.get("schema_version", 1),
            "updated_at": self.state.get("updated_at", ""),
            "repos": repos,
        }


# 导入 json（需要延迟避免循环导入）
import json


# 导出
__all__ = [
    "FileInfo",
    "RepoInfo",
    "RepoState",
    "GitHubAPIError",
    "CrawlerStateManager",
    "fetch_repo_info",
    "fetch_file_info",
    "fetch_directory_listing",
    "fetch_file_sha",
    "check_repo_needs_update",
    "check_readme_needs_update",
    "check_multiple_readmes_needs_update",
    "check_files_needs_update",
    "filter_files_by_suffix",
    "filter_files_by_prefix",
]
