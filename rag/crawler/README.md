# DeFiHackLabs 爬虫使用说明

## 功能概述

本模块从 [DeFiHackLabs](https://github.com/SunWeb3Sec/DeFiHackLabs) 仓库自动爬取智能合约攻击案例数据。

### 数据来源

| 来源 | 数量 | 说明 |
|------|------|------|
| past/2021-2025/README.md | 671个 | 已记录的案例 |
| src/test/ (缺失年份) | 27个 | 自动检测未记录年份 (2017, 2018, 2020, 2026) |

### 输出格式

每个案例保存为 `rag/data/defihack_YYYYMMDD_project.json`：

```json
{
  "id": "defihack_20211221_visor_finance",
  "slug": "visorfinance_swc107reentrancy",
  "vuln_type": "SWC-107-Reentrancy",
  "protocol_name": "Visor Finance",
  "attack_date": "2021-12-21",
  "tags": ["DeFiHackLabs", "defihacklabs", "real-attack", "solidity"],
  "attack_primitives": [],
  "aliases": [],
  "description": "Visor Finance - Reentrancy - Lost: $8.2 million",
  "poc_template": "// SPDX-License-Identifier...\npragma solidity...",
  "metadata": {
    "sol_path": "src/test/2021-12/Visor_exp.sol",
    "source_repo": "DeFiHackLabs",
    "is_unlisted": false,
    "lost_amount": "$8.2 million"
  }
}
```

## 使用方法

### 全量爬取

重新从 GitHub 拉取所有案例，清空现有数据：

```bash
python -m rag.crawler.cli fetch --token github_pat_xxx
```

> 约 670 个案例，预计耗时 10 分钟。

### 增量更新

自动跳过已爬取记录，只爬新增案例：

```bash
python -m rag.crawler.cli fetch --token github_pat_xxx --max 0
```

> 重复运行只获取新案例，已爬取的不重复爬。

## API 参考

### DeFiHackLabsFetcher

```python
from rag.crawler.fetchers import DeFiHackLabsFetcher

fetcher = DeFiHackLabsFetcher(token=None, rate_limit_delay=0.5)
```

**参数：**
- `token`: GitHub Token（可选，用于提高 API 限制）
- `rate_limit_delay`: 请求间隔（秒），默认 1.0

**方法：**
- `fetch(max_items=0)`: 返回 `Generator[VulnerabilityRecord, None, None]`
  - `max_items=0`: 获取全部案例
  - `max_items=100`: 只获取前 100 个

### VulnerabilityRecord

```python
@dataclass
class VulnerabilityRecord:
    id: str              # 唯一标识符，如 "defihack_20211221_visor_finance"
    slug: str            # URL 友好的标识
    vuln_type: str       # 漏洞类型，如 "SWC-107-Reentrancy"
    protocol_name: str   # 协议名称
    attack_date: str     # 攻击日期，如 "2021-12-21"
    tags: list[str]      # 标签
    attack_primitives: list[str]  # 攻击原语
    aliases: list[str]   # 别名
    description: str     # 描述
    poc_template: str    # PoC 代码（完整 .sol 源码）
    source: str          # 数据来源
    metadata: dict       # 额外元数据
```

## 增量管理

爬虫自动管理增量更新：

1. **首次运行**：爬取所有 670+ 个案例
2. **后续运行**：
   - 自动跳过已爬取的案例（通过 `crawler_state.json`）
   - 自动检测 `src/test/` 中的新增月份文件夹
   - 只爬取新的案例

### 状态文件

`crawler_state.json` 记录：
- 已爬取的案例 ID
- README 文件的 SHA（检测变化）
- 每个数据源的爬取时间

## 注意事项

1. **GitHub API 限制**：
   - 未认证：60 请求/小时
   - 已认证：5000 请求/小时
   - 建议提供 Token

2. **网络问题**：
   - 部分 .sol 文件可能下载失败（文件名格式问题）
   - 脚本会自动跳过并继续

3. **爬取时间**：
   - 约 670 个案例
   - 预计耗时 10-15 分钟
   - 每秒处理约 1 个案例

## 相关文件

| 文件 | 说明 |
|------|------|
| `rag/crawler/cli.py` | CLI 入口 |
| `rag/crawler/fetchers.py` | DeFiHackLabsFetcher 实现 |
| `rag/crawler/checkers.py` | CrawlerStateManager 状态管理 |
| `rag/crawler/normalizer.py` | 数据标准化 |
| `rag/crawler/validator.py` | 数据验证 |
| `rag/data/` | 输出目录 |
| `crawler_state.json` | 状态文件 |
