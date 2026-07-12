from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class SupportedLLMModel:
    id: str
    label: str
    provider: str
    base_url: str
    description: str
    default: bool = False

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


SUPPORTED_LLM_MODELS: tuple[SupportedLLMModel, ...] = (
    SupportedLLMModel(
        id="deepseek-v4-flash",
        label="DeepSeek V4 Flash",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        description="Default fast model for audit, generation, fix, and chat workflows.",
        default=True,
    ),
    SupportedLLMModel(
        id="deepseek-chat",
        label="DeepSeek Chat",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        description="DeepSeek chat model. Users provide a DeepSeek API key.",
    ),
    SupportedLLMModel(
        id="deepseek-v4-pro",
        label="DeepSeek V4 Pro",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        description="DeepSeek stronger V4 model. Users provide a DeepSeek API key.",
    ),
    SupportedLLMModel(
        id="kimi-k2.5",
        label="Kimi K2.5",
        provider="kimi",
        base_url="https://api.siliconflow.cn/v1",
        description="Moonshot Kimi 2.5 model via SiliconFlow. Set SILICONFLOW_API_KEY or KIMI_API_KEY.",
    ),
    SupportedLLMModel(
        id="Pro/moonshotai/Kimi-K2.6",
        label="Kimi K2.6",
        provider="kimi",
        base_url="https://api.siliconflow.cn/v1",
        description="Moonshot Kimi 2.6 model via SiliconFlow. Set SILICONFLOW_API_KEY or KIMI_API_KEY.",
    ),
    SupportedLLMModel(
        id="Pro/zai-org/GLM-5.1",
        label="GLM 5.1",
        provider="glm",
        base_url="https://api.siliconflow.cn/v1",
        description="Zhipu GLM 5.1 model via SiliconFlow. Set SILICONFLOW_API_KEY or GLM_API_KEY.",
    ),
    SupportedLLMModel(
        id="qwen-plus",
        label="Qwen Plus",
        provider="qwen",
        base_url="https://api.siliconflow.cn/v1",
        description="Alibaba Qwen Plus model via SiliconFlow. Set SILICONFLOW_API_KEY or QWEN_API_KEY.",
    ),
    SupportedLLMModel(
        id="qwen-turbo",
        label="Qwen Turbo",
        provider="qwen",
        base_url="https://api.siliconflow.cn/v1",
        description="Alibaba Qwen Turbo model via SiliconFlow. Set SILICONFLOW_API_KEY or QWEN_API_KEY.",
    ),
    SupportedLLMModel(
        id="qwen-max",
        label="Qwen Max",
        provider="qwen",
        base_url="https://api.siliconflow.cn/v1",
        description="Alibaba Qwen Max model via SiliconFlow. Set SILICONFLOW_API_KEY or QWEN_API_KEY.",
    ),
)

MODEL_ID_ALIASES: dict[str, str] = {
    "v4-flash": "deepseek-v4-flash",
    "v4-pro": "deepseek-v4-pro",
}


def supported_llm_models_payload() -> list[dict[str, object]]:
    return [model.to_dict() for model in SUPPORTED_LLM_MODELS]


def default_supported_llm_model() -> SupportedLLMModel:
    return next((model for model in SUPPORTED_LLM_MODELS if model.default), SUPPORTED_LLM_MODELS[0])


def normalize_supported_model_id(model_id: str) -> str:
    normalized = (model_id or "").strip()
    return MODEL_ID_ALIASES.get(normalized, normalized)


def find_supported_llm_model(model_id: str) -> SupportedLLMModel | None:
    normalized = normalize_supported_model_id(model_id)
    return next((model for model in SUPPORTED_LLM_MODELS if model.id == normalized), None)
