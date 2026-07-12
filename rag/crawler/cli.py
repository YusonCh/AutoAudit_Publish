"""
命令行接口 - 仅支持 DeFiHackLabs 爬取
"""

import argparse
import json
import sys
from pathlib import Path

project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from rag.crawler.fetchers import DeFiHackLabsFetcher
from rag.crawler.normalizer import DataNormalizer
from rag.crawler.incremental_manager import IncrementalManager
from rag import indexer


DATA_DIR = Path(__file__).parent.parent / "data"


def run_crawl(
    max_defihack: int = 0,
    github_token: str = None,
    rebuild_index: bool = True,
) -> dict:
    """
    执行 DeFiHackLabs 爬取任务

    Args:
        max_defihack: 最大爬取数量（0=全部）
        github_token: GitHub Token（可选）
        rebuild_index: 是否重建索引

    Returns:
        执行结果摘要
    """
    print("=" * 50)
    print("开始爬取 DeFiHackLabs 漏洞数据...")
    print("=" * 50)

    normalizer = DataNormalizer()
    inc_manager = IncrementalManager(DATA_DIR)
    existing_ids = inc_manager.get_existing_ids("defihacklabs")

    print(f"现有记录数: {len(existing_ids)}")

    total_fetched = 0
    total_saved = 0

    print("\n正在从 DeFiHackLabs 获取数据...")
    try:
        defihack_crawled_ids = inc_manager.get_crawled_ids_for_source("defihacklabs")
        print(f"  已爬取ID数: {len(defihack_crawled_ids)}")

        defihack_fetcher = DeFiHackLabsFetcher(token=github_token)
        defihack_records: list = []
        defihack_new_ids: list[str] = []
        skip_set = defihack_crawled_ids | existing_ids

        for record in defihack_fetcher.fetch(max_items=0, skip_set=skip_set):
            defihack_records.append(record)
            defihack_new_ids.append(record.id)
            if max_defihack > 0 and len(defihack_records) >= max_defihack:
                break

        total_fetched = len(defihack_records)
        print(f"  获取到 {len(defihack_records)} 条新记录（已跳过 {len(defihack_crawled_ids) + len(existing_ids)} 条已爬取）")

        for normalized in normalizer.normalize_batch(defihack_records, existing_ids):
            file_path = DATA_DIR / f"{normalized['id']}.json"
            file_path.write_text(
                json.dumps(normalized, ensure_ascii=False, indent=2),
                encoding="utf-8"
            )
            existing_ids.add(normalized["id"])
            total_saved += 1
            print(f"  保存: {normalized['id']}")

        if defihack_new_ids:
            inc_manager.add_crawled_ids("defihacklabs", defihack_new_ids)
        inc_manager.update_state("defihacklabs", len(defihack_records))

    except Exception as e:
        print(f"  DeFiHackLabs 爬取失败: {e}")
        inc_manager.update_state("defihacklabs", 0, str(e))

    index_stats = None
    if rebuild_index and total_saved > 0:
        print("\n重建向量索引...")
        try:
            index_stats = indexer.build_index()
            print(f"  索引完成: {index_stats}")
        except Exception as e:
            print(f"  索引构建失败: {e}")

    result = {
        "total_fetched": total_fetched,
        "total_saved": total_saved,
        "sources": {"defihacklabs": total_fetched},
        "existing_records": len(existing_ids),
        "index_stats": index_stats,
    }

    print("\n" + "=" * 50)
    print("爬取完成!")
    print(f"  获取总数: {total_fetched}")
    print(f"  新增保存: {total_saved}")
    print(f"  现有总数: {len(existing_ids)}")
    print("=" * 50)

    return result


def run_status() -> dict:
    """显示爬虫状态"""
    inc_manager = IncrementalManager(DATA_DIR)
    summary = inc_manager.get_summary()

    print("=" * 50)
    print("爬虫状态")
    print("=" * 50)
    print(f"现有记录总数: {summary['total_existing_records']}")
    print(f"最后更新时间: {summary['last_update']}")
    print("\n数据来源统计:")

    for source, state in summary["sources"].items():
        print(f"  [{source}]")
        print(f"    上次爬取: {state.get('last_crawl_time', 'N/A')}")
        print(f"    上次数量: {state.get('last_crawl_count', 0)}")
        print(f"    累计数量: {state.get('total_crawled', 0)}")
        print(f"    失败次数: {state.get('failed_attempts', 0)}")

    return summary


def main():
    """主入口"""
    parser = argparse.ArgumentParser(
        description="DeFiHackLabs 漏洞数据爬虫",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest="command", help="子命令")

    fetch_parser = subparsers.add_parser("fetch", help="爬取 DeFiHackLabs 数据")
    fetch_parser.add_argument(
        "--max", type=int, default=0, help="最大爬取数量（0=全部，默认0）"
    )
    fetch_parser.add_argument(
        "--token", type=str, default=None, help="GitHub Token"
    )
    fetch_parser.add_argument(
        "--no-index", action="store_true", help="不重建索引"
    )

    subparsers.add_parser("status", help="查看爬虫状态")

    args = parser.parse_args()

    if args.command == "fetch":
        run_crawl(
            max_defihack=args.max,
            github_token=args.token,
            rebuild_index=not args.no_index,
        )
    elif args.command == "status":
        run_status()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
