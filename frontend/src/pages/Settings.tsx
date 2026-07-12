import { KeyRound, RotateCcw, Server, ShieldCheck, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { API_ROOT } from "@/config";
import {
  clearLLMConfig,
  getLLMConfig,
  getUsageRecords,
  updateLLMConfig,
  type LLMConfigResponse,
  type SupportedLLMModelDto,
  type UsageRecordDto
} from "@/services/iamApi";
import { getApiErrorMessage } from "@/utils/apiError";

type Provider = "deepseek" | "kimi" | "glm" | "qwen" | "openai" | "compatible";

const APP_LABEL: Record<UsageRecordDto["app"], string> = {
  audit: "Audit",
  generation: "Gen",
  fix: "Fix",
  chat: "Chat"
};

const FALLBACK_MODELS: SupportedLLMModelDto[] = [
  {
    id: "deepseek-v4-flash",
    label: "DeepSeek V4 Flash",
    provider: "deepseek",
    base_url: "https://api.deepseek.com/v1",
    description: "Default fast model for audit, generation, fix, and chat workflows.",
    default: true,
  },
  {
    id: "deepseek-chat",
    label: "DeepSeek Chat",
    provider: "deepseek",
    base_url: "https://api.deepseek.com/v1",
    description: "DeepSeek chat model. Users provide a DeepSeek API key.",
    default: false,
  },
  {
    id: "deepseek-v4-pro",
    label: "DeepSeek V4 Pro",
    provider: "deepseek",
    base_url: "https://api.deepseek.com/v1",
    description: "DeepSeek stronger V4 model. Users provide a DeepSeek API key.",
    default: false,
  },
  {
    id: "kimi-k2.5",
    label: "Kimi K2.5",
    provider: "kimi",
    base_url: "https://api.moonshot.ai/v1",
    description: "Moonshot Kimi 2.5 model. Users provide a Moonshot/Kimi API key.",
    default: false,
  },
  {
    id: "kimi-k2.6",
    label: "Kimi K2.6",
    provider: "kimi",
    base_url: "https://api.moonshot.ai/v1",
    description: "Moonshot Kimi 2.6 model. Users provide a Moonshot/Kimi API key.",
    default: false,
  },
  {
    id: "glm-5.1",
    label: "GLM 5.1",
    provider: "glm",
    base_url: "https://open.bigmodel.cn/api/paas/v4",
    description: "Zhipu GLM 5.1 model. Users provide a Zhipu/BigModel API key.",
    default: false,
  },
  {
    id: "qwen-plus",
    label: "Qwen Plus",
    provider: "qwen",
    base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    description: "Alibaba Cloud Model Studio Qwen model. Users provide a DashScope API key.",
    default: false,
  },
  {
    id: "qwen-turbo",
    label: "Qwen Turbo",
    provider: "qwen",
    base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    description: "Alibaba Cloud Model Studio fast Qwen model. Users provide a DashScope API key.",
    default: false,
  },
  {
    id: "qwen-max",
    label: "Qwen Max",
    provider: "qwen",
    base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    description: "Alibaba Cloud Model Studio stronger Qwen model. Users provide a DashScope API key.",
    default: false,
  },
];

function providerLabel(value: Provider) {
  if (value === "deepseek") return "DeepSeek";
  if (value === "kimi") return "Kimi";
  if (value === "glm") return "GLM";
  if (value === "qwen") return "Qwen";
  if (value === "openai") return "OpenAI";
  return "OpenAI Compatible";
}

function formatTime(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

export default function Settings() {
  const [data, setData] = useState<LLMConfigResponse | null>(null);
  const [usage, setUsage] = useState<UsageRecordDto[]>([]);
  const [supportedModels, setSupportedModels] = useState<SupportedLLMModelDto[]>(FALLBACK_MODELS);
  const [provider, setProvider] = useState<Provider>("deepseek");
  const [baseUrl, setBaseUrl] = useState("https://api.deepseek.com/v1");
  const [modelName, setModelName] = useState("deepseek-v4-flash");
  const [apiKey, setApiKey] = useState("");
  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    const [config, usageRows] = await Promise.all([getLLMConfig(), getUsageRecords()]);
    const models = config.supported_models.length > 0 ? config.supported_models : FALLBACK_MODELS;
    setData(config);
    setUsage(usageRows);
    setSupportedModels(models);
    const currentModel = models.find((item) => item.id === config.config.model_name) ?? models.find((item) => item.default) ?? models[0];
    setProvider(currentModel.provider as Provider);
    setBaseUrl(currentModel.base_url);
    setModelName(currentModel.id);
    setLoading(false);
  }

  useEffect(() => {
    load().catch((e) => {
      setLoading(false);
      setError(getApiErrorMessage(e, "Settings load failed"));
    });
  }, []);

  const providerOptions = useMemo(() => {
    const seen = new Set<string>();
    return supportedModels
      .map((item) => item.provider as Provider)
      .filter((item) => {
        if (seen.has(item)) return false;
        seen.add(item);
        return true;
      });
  }, [supportedModels]);

  const providerModels = useMemo(
    () => supportedModels.filter((item) => item.provider === provider),
    [provider, supportedModels]
  );

  const selectedModel = useMemo(
    () => supportedModels.find((item) => item.id === modelName) ?? providerModels[0],
    [modelName, providerModels, supportedModels]
  );

  function applyModel(model: SupportedLLMModelDto) {
    setModelName(model.id);
    setProvider(model.provider as Provider);
    setBaseUrl(model.base_url);
  }

  function selectProvider(nextProvider: Provider) {
    setProvider(nextProvider);
    const nextModels = supportedModels.filter((item) => item.provider === nextProvider);
    const nextModel = nextModels.find((item) => item.default) ?? nextModels[0];
    if (nextModel) {
      setModelName(nextModel.id);
      setBaseUrl(nextModel.base_url);
    }
  }

  function selectModel(modelId: string) {
    const nextModel = supportedModels.find((item) => item.id === modelId);
    if (nextModel) applyModel(nextModel);
  }

  async function save() {
    setSaving(true);
    setMessage(null);
    setError(null);
    try {
      await updateLLMConfig({
        provider,
        base_url: baseUrl,
        model_name: modelName,
        api_key: apiKey.trim()
      });
      setApiKey("");
      await load();
      setMessage("LLM config saved.");
    } catch (e) {
      setError(getApiErrorMessage(e, "Save failed"));
    } finally {
      setSaving(false);
    }
  }

  async function clear() {
    setSaving(true);
    setMessage(null);
    setError(null);
    try {
      await clearLLMConfig();
      setApiKey("");
      await load();
      setMessage("Cleared user API key. Future requests will use the system default quota.");
    } catch (e) {
      setError(getApiErrorMessage(e, "Clear failed"));
    } finally {
      setSaving(false);
    }
  }

  const quota = data?.default_quota;
  const quotaPercent = useMemo(() => {
    if (!quota || quota.daily_limit <= 0) return 0;
    return Math.min(100, Math.round((quota.used_today / quota.daily_limit) * 100));
  }, [quota]);
  const hasUserKey = Boolean(data?.config.has_key);
  const recentUsage = usage.slice(0, 6);

  if (loading) {
    return (
      <Card>
        <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
      </Card>
    );
  }

  return (
    <section className="space-y-4">
      {(message || error) && (
        <Card className="py-4">
          {message && <p className="text-sm text-success">{message}</p>}
          {error && <p className="text-sm text-danger">{error}</p>}
        </Card>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Source</h3>
            <KeyRound size={18} className="text-brand-dark" />
          </div>
          <p className="mt-2 text-2xl font-bold">{hasUserKey ? "User Key" : "System Default"}</p>
          <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">
            {hasUserKey ? data?.config.key_prefix : "Daily quota tracked"}
          </p>
        </Card>

        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">System Default Remaining</h3>
            <Server size={18} className="text-brand-dark" />
          </div>
          <p className="mt-2 text-2xl font-bold">{quota ? quota.remaining_today : "-"}</p>
          <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">
            Used today {quota?.used_today ?? "-"} / {quota?.daily_limit ?? "-"}
          </p>
        </Card>

        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Provider</h3>
            <ShieldCheck size={18} className="text-brand-dark" />
          </div>
          <p className="mt-2 text-2xl font-bold">{providerLabel(provider)}</p>
          <p className="mt-1 truncate text-sm text-text-muted-light dark:text-text-muted-dark">{modelName}</p>
        </Card>
      </div>

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 xl:col-span-7">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">LLM API Key</h2>
              <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">
                After saving, Audit, Generation, Fix, and Chat will use your key first.
              </p>
            </div>
            <Badge severity={hasUserKey ? "success" : "info"} text={hasUserKey ? "Configured" : "Default quota"} />
          </div>

          <div className="mb-4 grid gap-3 md:grid-cols-2">
            <label className="block text-sm">
              <span className="mb-1 block text-text-muted-light dark:text-text-muted-dark">Provider</span>
              <select
                value={provider}
                onChange={(e) => selectProvider(e.target.value as Provider)}
                className="h-10 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 text-sm transition-all duration-300 ease-smooth focus:border-brand-dark focus:shadow-[0_0_0_3px_rgba(102,126,234,0.2)]"
              >
                {providerOptions.map((item) => (
                  <option key={item} value={item}>
                    {providerLabel(item)}
                  </option>
                ))}
              </select>
            </label>

            <label className="block text-sm">
              <span className="mb-1 block text-text-muted-light dark:text-text-muted-dark">Model Title</span>
              <select
                value={selectedModel?.id ?? ""}
                onChange={(e) => selectModel(e.target.value)}
                className="h-10 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 text-sm transition-all duration-300 ease-smooth focus:border-brand-dark focus:shadow-[0_0_0_3px_rgba(102,126,234,0.2)]"
              >
                {providerModels.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.label}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="space-y-4">
            {selectedModel && (
              <div className="rounded-app-sm border border-slate-300 px-3 py-2 text-sm dark:border-slate-700">
                <span className="block text-xs text-text-muted-light dark:text-text-muted-dark">Selected Model</span>
                <span className="mt-1 block font-medium">{selectedModel.label}</span>
                <span className="mt-1 block text-xs text-text-muted-light dark:text-text-muted-dark">
                  {selectedModel.id} · {selectedModel.description}
                </span>
              </div>
            )}

            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-app-sm border border-slate-300 px-3 py-2 text-sm dark:border-slate-700">
                <span className="block text-xs text-text-muted-light dark:text-text-muted-dark">Provider</span>
                <span className="mt-1 block font-medium">{providerLabel(provider)}</span>
              </div>
              <div className="rounded-app-sm border border-slate-300 px-3 py-2 text-sm dark:border-slate-700">
                <span className="block text-xs text-text-muted-light dark:text-text-muted-dark">Base URL</span>
                <code className="mt-1 block truncate text-xs">{baseUrl}</code>
              </div>
            </div>

            <label className="block text-sm">
              <span className="mb-1 block text-text-muted-light dark:text-text-muted-dark">API Key</span>
              <Input
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder={hasUserKey ? `Saved: ${data?.config.key_prefix}` : "sk-..."}
                autoComplete="off"
              />
            </label>

            <div className="flex flex-wrap gap-2">
              <Button onClick={save} disabled={saving}>
                {saving ? "Saving..." : "Save Config"}
              </Button>
              <Button variant="secondary" onClick={() => load()} disabled={saving}>
                <span className="inline-flex items-center gap-2">
                  <RotateCcw size={16} />
                  Reload
                </span>
              </Button>
              <Button variant="danger" onClick={clear} disabled={saving || !hasUserKey}>
                <span className="inline-flex items-center gap-2">
                  <Trash2 size={16} />
                  Clear Key
                </span>
              </Button>
            </div>
          </div>
        </Card>

        <div className="col-span-12 space-y-4 xl:col-span-5">
          <Card>
            <h2 className="mb-4 text-lg font-semibold">System Default Quota</h2>
            <div className="mb-4 h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700">
              <div
                className="h-full rounded-full bg-gradient-to-r from-brand-light to-brand-dark transition-all duration-300"
                style={{ width: `${quotaPercent}%` }}
              />
            </div>
            <div className="space-y-3 text-sm">
              <div className="flex justify-between border-b border-slate-300 pb-2 dark:border-slate-700">
                <span className="text-text-muted-light dark:text-text-muted-dark">Daily Limit</span>
                <span>{quota?.daily_limit ?? "-"}</span>
              </div>
              <div className="flex justify-between border-b border-slate-300 pb-2 dark:border-slate-700">
                <span className="text-text-muted-light dark:text-text-muted-dark">Used</span>
                <span>{quota?.used_today ?? "-"}</span>
              </div>
              <div className="flex justify-between border-b border-slate-300 pb-2 dark:border-slate-700">
                <span className="text-text-muted-light dark:text-text-muted-dark">Remaining</span>
                <span>{quota?.remaining_today ?? "-"}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-muted-light dark:text-text-muted-dark">Backend URL</span>
                <code className="max-w-[220px] truncate text-xs">{API_ROOT}</code>
              </div>
            </div>
          </Card>

          <Card>
            <h2 className="mb-4 text-lg font-semibold">Recent LLM Usage</h2>
            <div className="space-y-3">
              {recentUsage.map((row) => (
                <div key={row.id} className="rounded-app-sm border border-slate-300 p-3 text-sm dark:border-slate-700">
                  <div className="flex items-center justify-between gap-3">
                    <span className="font-medium">{APP_LABEL[row.app] ?? row.app}</span>
                    <span className="text-xs text-text-muted-light dark:text-text-muted-dark">{formatTime(row.created_at)}</span>
                  </div>
                  <div className="mt-2 flex justify-between text-xs text-text-muted-light dark:text-text-muted-dark">
                    <span className="truncate">{row.model}</span>
                    <span>
                      in {row.tokens_in} / out {row.tokens_out}
                    </span>
                  </div>
                </div>
              ))}
              {recentUsage.length === 0 && (
                <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No usage records.</p>
              )}
            </div>
          </Card>
        </div>
      </div>
    </section>
  );
}
