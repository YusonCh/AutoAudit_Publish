"""HTTP helper with token-aware rate limiting.

Mirrors the request style of ``rag/crawler/fetchers.py`` so behaviour stays
predictable across both pipelines."""

from __future__ import annotations

import time
from typing import Any, Optional

import requests

DEFAULT_USER_AGENT = "AutoAudit-C4-Ingester/1.0"
DEFAULT_TIMEOUT = 30


class GithubClient:
    """Thin wrapper around ``requests.Session`` for GitHub APIs."""

    def __init__(self, token: Optional[str] = None, rate_limit_delay: float = 0.4):
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "application/vnd.github+json",
            }
        )
        if token:
            self.session.headers["Authorization"] = f"token {token}"
        self.rate_limit_delay = rate_limit_delay

    # --- raw HTTP ---------------------------------------------------- #
    def get(self, url: str, *, raw: bool = False) -> Any:
        """GET a URL, honouring the configured rate-limit delay."""
        time.sleep(self.rate_limit_delay)
        resp = self.session.get(url, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        if raw:
            return resp.text
        if not resp.content:
            return None
        return resp.json()

    # --- GitHub convenience helpers --------------------------------- #
    def list_tree(self, owner: str, repo: str, path: str = "", ref: str = "main"):
        url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}?ref={ref}"
        return self.get(url)

    def download_raw(self, owner: str, repo: str, path: str, ref: str = "main") -> str:
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}"
        return self.get(url, raw=True)

    def list_issues(self, owner: str, repo: str, state: str = "closed", per_page: int = 100):
        url = (
            f"https://api.github.com/repos/{owner}/{repo}/issues"
            f"?state={state}&per_page={per_page}"
        )
        page = 1
        all_issues = []
        while True:
            page_data = self.get(f"{url}&page={page}")
            if not page_data:
                break
            all_issues.extend(page_data)
            if len(page_data) < per_page:
                break
            page += 1
        return all_issues

    def issue_body(self, owner: str, repo: str, issue_number: int) -> str:
        """Fetch the rendered markdown body of an issue/PR.

        We use the ``/repos/{owner}/{repo}/issues/{n}`` endpoint and pull the
        ``body`` field directly - it is markdown for GitHub issues.
        """
        url = f"https://api.github.com/repos/{owner}/{repo}/issues/{issue_number}"
        data = self.get(url)
        return data.get("body") or ""