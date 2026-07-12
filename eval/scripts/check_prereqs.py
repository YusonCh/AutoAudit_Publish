#!/usr/bin/env python3
"""
AutoAudit 评估前置条件验证脚本 —— 在运行评估前检查所有必要条件。

Usage:
    cd eval
    python scripts/check_prereqs.py            # 检查所有前置条件
    python scripts/check_prereqs.py --task1     # 仅检查任务一的条件
    python scripts/check_prereqs.py --task2     # 仅检查任务二的条件
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

# Force UTF-8 on Windows to avoid emoji encoding issues
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

_EVAL_DIR = Path(__file__).resolve().parent.parent
_PROJECT_ROOT = _EVAL_DIR.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from eval.config import API_BASE_URL


# ── Load .env ──
_env_path = _EVAL_DIR / ".env"
if _env_path.exists():
    for line in _env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def check(label: str, ok: bool, detail: str = "", fix: str = "") -> dict:
    return {"label": label, "ok": ok, "detail": detail, "fix": fix}


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description="AutoAudit 评估前置条件检查")
    parser.add_argument("--task1", action="store_true", help="仅检查任务一条件")
    parser.add_argument("--task2", action="store_true", help="仅检查任务二条件")
    args = parser.parse_args()

    check_all = not args.task1 and not args.task2
    do_task1 = check_all or args.task1
    do_task2 = check_all or args.task2

    checks: list[dict] = []
    all_ok = True

    # ============================================
    # Common checks
    # ============================================
    print("=" * 64)
    print("  AutoAudit 评估前置条件检查")
    print("=" * 64)

    # Python version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    checks.append(check(
        f"Python 版本 ({py_ver})",
        sys.version_info >= (3, 10),
        f"当前: {py_ver}",
        "需要 Python 3.10+"
    ))

    # eval/ directory
    checks.append(check(
        "eval/ 目录存在",
        _EVAL_DIR.exists() and (_EVAL_DIR / "config.py").exists(),
        str(_EVAL_DIR),
    ))

    # Dataset
    try:
        from eval.dataset.loader import DatasetLoader
        loader = DatasetLoader()
        stats = loader.stats()
        total = stats["total_contracts"]
        checks.append(check(
            f"测试数据集 ({total} 合约)",
            total >= 5,
            f"来源: {stats['by_source']}",
            "运行: python scripts/fetch_datasets.py"
        ))
    except Exception as e:
        checks.append(check("测试数据集", False, str(e)))

    # ============================================
    # Task 1 checks (Deep mode)
    # ============================================
    if do_task1:
        print("\n── 任务一前置条件 (Deep 模式) ──")

        # Backend reachable
        health_url = f"{API_BASE_URL.rstrip('/')}/ops/health/"
        try:
            req = urllib.request.Request(health_url, method="GET")
            with urllib.request.urlopen(req, timeout=5) as r:
                backend_ok = r.status == 200
        except Exception:
            backend_ok = False
        checks.append(check(
            "后端 API 可访问",
            backend_ok,
            health_url,
            "启动: cd backend && python manage.py runserver 0.0.0.0:8000"
        ))

        # Celery worker hint
        checks.append(check(
            "Celery Worker (建议检查)",
            True,  # Can't easily check, just warn
            "无法自动检测 Celery Worker 状态",
            "启动: cd backend && celery -A core worker -l info -P gevent"
        ))

        # Docker available
        try:
            result = subprocess.run(
                ["docker", "--version"], capture_output=True, text=True, timeout=5
            )
            docker_ok = result.returncode == 0
        except Exception:
            docker_ok = False
        checks.append(check(
            "Docker 可用",
            docker_ok,
            "",
            "安装 Docker Desktop: https://www.docker.com/products/docker-desktop"
        ))

        # Docker sandbox image
        image_name = "autoaudit-foundry-sandbox:latest"
        try:
            result = subprocess.run(
                ["docker", "image", "inspect", image_name],
                capture_output=True, text=True, timeout=10,
            )
            img_ok = result.returncode == 0
            checks.append(check(
                f"Docker 沙箱镜像 ({image_name})",
                img_ok,
                "镜像可用" if img_ok else "未找到镜像",
                "构建: docker compose -f sandbox/docker-compose.yml build foundry-sandbox"
            ))
        except Exception as e:
            checks.append(check("Docker 沙箱镜像", False, str(e)))

    # ============================================
    # Task 2 checks (Quick mode, cross-model)
    # ============================================
    if do_task2:
        print("\n── 任务二前置条件 (Quick 模式, 跨模型对比) ──")

        # DeepSeek API key
        dsk = os.environ.get("DEEPSEEK_API_KEY", "").strip()
        checks.append(check(
            "DeepSeek API Key",
            bool(dsk),
            f"{'已配置' if dsk else '未配置'} (长度: {len(dsk)})",
            "在 eval/.env 中设置 DEEPSEEK_API_KEY=sk-xxx"
        ))

        # SiliconFlow API key (for GLM + KIMI)
        sfk = os.environ.get("SILICONFLOW_API_KEY", "").strip()
        checks.append(check(
            "SiliconFlow API Key (KIMI + GLM)",
            bool(sfk),
            f"{'已配置' if sfk else '未配置'} (长度: {len(sfk)})",
            "在 eval/.env 中设置 SILICONFLOW_API_KEY=sk-xxx"
        ))

        # Verify API connectivity (quick test — don't spend tokens)
        if dsk:
            try:
                req = urllib.request.Request(
                    "https://api.deepseek.com/v1/models",
                    headers={"Authorization": f"Bearer {dsk}"},
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    models_data = json.loads(r.read())
                    dsk_ok = "data" in models_data
                checks.append(check(
                    "DeepSeek API 连通性",
                    dsk_ok,
                    "API 响应正常" if dsk_ok else "响应异常",
                ))
            except Exception as e:
                checks.append(check("DeepSeek API 连通性", False, str(e)[:120]))

        if sfk:
            try:
                req = urllib.request.Request(
                    "https://api.siliconflow.cn/v1/models",
                    headers={"Authorization": f"Bearer {sfk}"},
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    sfk_ok = r.status == 200
                checks.append(check(
                    "SiliconFlow API 连通性",
                    sfk_ok,
                    "API 响应正常" if sfk_ok else "响应异常",
                ))
            except Exception as e:
                checks.append(check("SiliconFlow API 连通性", False, str(e)[:120]))

    # ============================================
    # Print results
    # ============================================
    print("\n" + "=" * 64)
    print("  检查结果")
    print("=" * 64)

    for c in checks:
        icon = "✅" if c["ok"] else "❌"
        status = f"{icon} {c['label']}"
        print(f"  {status}")
        if c["detail"]:
            print(f"     {c['detail']}")
        if not c["ok"] and c["fix"]:
            print(f"     💡 {c['fix']}")
        if not c["ok"]:
            all_ok = False

    print("=" * 64)

    if all_ok:
        print("\n  ✅ 所有前置条件已满足，可以运行评估")
        print("\n  运行方式:")
        if do_task1 and do_task2:
            print("    python scripts/run_evaluation.py --mode deep --safe-count 5 --vuln-count 25 --llm-judge")
        elif do_task1:
            print("    python scripts/run_evaluation.py --mode deep --safe-count 5 --vuln-count 25 --llm-judge")
        elif do_task2:
            print("    python scripts/run_evaluation.py --cross-model --models deepseek-v4-pro,Pro/zai-org/GLM-5.1,Pro/moonshotai/Kimi-K2.6 --mode quick --vuln-count 10 --llm-judge")
    else:
        print("\n  ⚠️  部分条件未满足，请根据上方提示修复后重试")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
