import { Bot, Bug, Hammer, MessageSquarePlus, Send, Sparkles, Trash2 } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { ComboBox, type ComboOption } from "@/components/ui/ComboBox";
import { Input } from "@/components/ui/Input";
import type { AgentDispatchPayload, AgentDispatchResponse, AgentJobType } from "@/services/agentApi";
import {
  createChatSession,
  deleteChatSession,
  getChatMessages,
  listChatSessions,
  runChatAction,
  sendChatMessage,
  type ChatContextType,
  type ChatMessageDto,
  type ChatSessionDto
} from "@/services/chatApi";
import { listAuditJobs } from "@/services/auditsApi";
import { listGenerationJobs } from "@/services/generationApi";
import { listFixJobs } from "@/services/fixApi";
import { getApiErrorMessage } from "@/utils/apiError";
import { formatDateTime, truncateText } from "@/utils/format";

type ChatAction = "audit" | "fix" | "generation";

interface WorkflowMetadata {
  kind: "workflow_dispatch";
  action: ChatAction;
  dispatch: AgentDispatchResponse;
}

const ACTION_LABEL: Record<ChatAction, string> = {
  audit: "Audit",
  fix: "Fix",
  generation: "Generate"
};

const ACTION_ICON: Record<ChatAction, typeof Bug> = {
  audit: Bug,
  fix: Hammer,
  generation: Sparkles
};

const SLASH_COMMANDS = [
  {
    value: "/audit quick",
    label: "/audit quick",
    description: "Run a fast LLM-only audit from the prompt body.",
  },
  {
    value: "/audit deep",
    label: "/audit deep",
    description: "Run a deeper audit with sandbox verification when possible.",
  },
  {
    value: "/fix",
    label: "/fix",
    description: "Create a fix workflow from vulnerability notes or pasted Solidity.",
  },
  {
    value: "/generate",
    label: "/generate",
    description: "Generate a contract from requirements in the prompt body.",
  },
] as const;

function looksLikeSolidity(value: string) {
  return /\b(pragma\s+solidity|contract\s+\w+|interface\s+\w+|library\s+\w+|function\s+\w+)\b/i.test(value);
}

function extractSoliditySource(value: string) {
  const fenced = value.match(/```([^\n`]*)\n?([\s\S]*?)```/i);
  const lang = fenced?.[1]?.trim().toLowerCase() ?? "";
  const body = fenced?.[2]?.trim() ?? "";
  const candidate = fenced && (lang === "solidity" || lang === "sol" || looksLikeSolidity(body))
    ? body
    : value.trim();
  return looksLikeSolidity(candidate) ? candidate : "";
}

function inferPreferredMode(value: string): "quick" | "deep" {
  const text = value.toLowerCase();
  if (/\b(quick|simple|preliminary)\b/i.test(text)) return "quick";
  return "deep";
}

function detectExplicitWorkflowKeyword(value: string): ChatAction | null {
  const lowered = value.toLowerCase();
  const matches = [
    { action: "audit" as const, index: lowered.indexOf("audit") },
    { action: "generation" as const, index: lowered.indexOf("generate") },
    { action: "generation" as const, index: lowered.indexOf("generation") },
    { action: "fix" as const, index: lowered.indexOf("fix") },
  ].filter((item) => item.index >= 0);
  if (matches.length === 0) return null;
  matches.sort((a, b) => a.index - b.index);
  return matches[0].action;
}

function jobLink(jobType: AgentJobType, jobId: number | null) {
  if (!jobId) return "";
  if (jobType === "audit") return `/report?id=${jobId}`;
  if (jobType === "generation") return "/generation";
  if (jobType === "fix") return "/fix";
  return "";
}

function parseSlashCommand(value: string): { action: ChatAction; preferredMode: "quick" | "deep"; instruction: string; body: string } | null {
  const text = value.trim();
  const match = text.match(/^\/(audit|fix|generate|generation)\b\s*(.*)$/i);
  if (!match) return null;
  const rawAction = match[1].toLowerCase();
  const rest = (match[2] || "").trim();
  const body = rest.replace(/^(quick|deep)\b\s*/i, "").trim();
  const preferredMode = /\bquick\b/.test(rest.toLowerCase()) ? "quick" : "deep";
  const action: ChatAction = rawAction === "generate" || rawAction === "generation" ? "generation" : rawAction as ChatAction;
  return {
    action,
    preferredMode,
    instruction: rest || ACTION_LABEL[action],
    body
  };
}

function detectNaturalWorkflow(value: string): { action: ChatAction; preferredMode: "quick" | "deep"; instruction: string; body: string } | null {
  const text = value.trim();
  if (!text || text.startsWith("/")) return null;
  const action = detectExplicitWorkflowKeyword(text);
  if (!action) return null;
  return {
    action,
    preferredMode: inferPreferredMode(text),
    instruction: text,
    body: text
  };
}

function MarkdownMessage({ content }: { content: string }) {
  return (
    <div className="space-y-2 text-sm leading-relaxed [&_ol]:ml-5 [&_ol]:list-decimal [&_p]:m-0 [&_ul]:ml-5 [&_ul]:list-disc">
      <ReactMarkdown
        components={{
          code({ className, children, ...props }) {
            const isBlock = className?.startsWith("language-");
            if (!isBlock) {
              return (
                <code className="rounded border border-slate-300 bg-white px-1 py-0.5 text-[0.9em] text-slate-900" {...props}>
                  {children}
                </code>
              );
            }
            return (
              <code className={`block overflow-x-auto whitespace-pre p-3 font-mono text-xs text-slate-900 ${className ?? ""}`} {...props}>
                {children}
              </code>
            );
          },
          pre({ children }) {
            return (
              <pre className="my-2 max-w-full overflow-x-auto rounded-app-sm border border-slate-300 bg-white text-slate-900 shadow-sm">
                {children}
              </pre>
            );
          }
        }}
      >
        {content}
      </ReactMarkdown>
    </div>
  );
}

export default function ChatAssistant() {
  const [sessions, setSessions] = useState<ChatSessionDto[]>([]);
  const [messages, setMessages] = useState<ChatMessageDto[]>([]);
  const [current, setCurrent] = useState<ChatSessionDto | null>(null);
  const [title, setTitle] = useState("New Chat");
  const [contextType, setContextType] = useState<ChatContextType>("none");
  const [contextId, setContextId] = useState("");
  const [content, setContent] = useState("");
  const [loading, setLoading] = useState(true);
  const [sending, setSending] = useState(false);
  const [dispatching, setDispatching] = useState<ChatAction | null>(null);
  const [error, setError] = useState<string | null>(null);
  const workflowInFlightRef = useRef(false);

  const slashQuery = content.startsWith("/") && !content.includes("\n") ? content.toLowerCase() : "";
  const slashMatches = slashQuery
    ? SLASH_COMMANDS.filter((command) => command.value.startsWith(slashQuery.trim()))
    : [];
  const showSlashCommands = Boolean(current && slashQuery && slashMatches.length > 0);

  // ComboBox options
  const [taskOptions, setTaskOptions] = useState<ComboOption[]>([]);
  const [optionsLoading, setOptionsLoading] = useState(false);

  const loadTaskOptions = useCallback(async (type: ChatContextType) => {
    setOptionsLoading(true);
    try {
      let options: ComboOption[] = [];
      if (type === "audit" || type === "none") {
        const data = await listAuditJobs({ limit: 10 });
        options = data.results.map((job) => ({
          value: String(job.id),
          label: job.contract_summary
            ? `${job.contract_summary} - ${formatDateTime(job.created_at)} - ${job.mode}`
            : `#${job.id} - ${job.mode} - ${formatDateTime(job.created_at)}`
        }));
      }
      if (type === "generation") {
        const data = await listGenerationJobs({ limit: 10 });
        options = data.results.map((job) => ({
          value: String(job.id),
          label: job.contract_summary
            ? `${job.contract_summary} - ${formatDateTime(job.created_at)}`
            : `#${job.id} - ${truncateText(job.input_description, 30)} - ${formatDateTime(job.created_at)}`
        }));
      }
      if (type === "fix") {
        const data = await listFixJobs({ limit: 10 });
        options = data.results.map((job) => ({
          value: String(job.id),
          label: job.contract_summary
            ? `${job.contract_summary} - ${formatDateTime(job.created_at)}`
            : `#${job.id} - ${truncateText(job.original_contract, 30)} - ${formatDateTime(job.created_at)}`
        }));
      }
      setTaskOptions(options);
    } catch {
      // Silently fail - user can still type ID manually
    } finally {
      setOptionsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTaskOptions(contextType);
  }, [contextType, loadTaskOptions]);

  async function loadSessions() {
    const rows = await listChatSessions();
    setSessions(rows);
    if (!current && rows[0]) await selectSession(rows[0]);
  }

  async function selectSession(session: ChatSessionDto) {
    setCurrent(session);
    setMessages(await getChatMessages(session.id));
  }

  useEffect(() => {
    void (async () => {
      try {
        await loadSessions();
      } catch (e) {
        setError(getApiErrorMessage(e, "Chat session load failed"));
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  async function createSession() {
    try {
      const session = await createChatSession({
        title: title.trim() || "New Chat",
        context_type: contextType,
        context_id: contextId.trim() ? Number(contextId) : null
      });
      await loadSessions();
      await selectSession(session);
      setTitle("New Chat");
      setContextId("");
    } catch (e) {
      setError(getApiErrorMessage(e, "Create session failed"));
    }
  }

  async function removeSession(sessionId: number) {
    try {
      await deleteChatSession(sessionId);
      setCurrent(null);
      setMessages([]);
      await loadSessions();
    } catch (e) {
      setError(getApiErrorMessage(e, "Delete session failed"));
    }
  }

  async function send() {
    if (!current || !content.trim() || sending || workflowInFlightRef.current) return;
    const command = parseSlashCommand(content);
    if (command) {
      await triggerWorkflow(command.action, {
        instruction: command.instruction,
        preferredMode: command.preferredMode,
        body: command.body,
        consumeInput: true
      });
      return;
    }
    const workflow = detectNaturalWorkflow(content);
    if (workflow) {
      await triggerWorkflow(workflow.action, {
        instruction: workflow.instruction,
        preferredMode: workflow.preferredMode,
        body: workflow.body,
        consumeInput: true
      });
      return;
    }
    setSending(true);
    setError(null);
    try {
      await sendChatMessage(current.id, content.trim());
      setContent("");
      setMessages(await getChatMessages(current.id));
      await loadSessions();
    } catch (e) {
      setError(getApiErrorMessage(e, "Send failed"));
    } finally {
      setSending(false);
    }
  }

  function applySlashCommand(command: (typeof SLASH_COMMANDS)[number]) {
    setContent(`${command.value} `);
  }

  function buildDispatchPayload(
    action: ChatAction,
    options?: { instruction?: string; preferredMode?: "quick" | "deep"; body?: string }
  ): AgentDispatchPayload {
    const raw = (options?.body ?? content).trim();
    const instruction = options?.instruction?.trim() || raw || ACTION_LABEL[action];
    const preferredMode = options?.preferredMode ?? "deep";
    const auditContextId = current?.context_type === "audit" && current.context_id ? current.context_id : null;

    if (action === "audit") {
      const contractSource = extractSoliditySource(raw);
      return {
        instruction,
        contract_source: contractSource,
        preferred_mode: preferredMode,
        allow_auto_correction: true
      };
    }

    if (action === "fix") {
      const contractSource = extractSoliditySource(raw);
      return {
        instruction,
        contract_source: contractSource,
        audit_job_id: auditContextId,
        vuln_report: raw && !contractSource ? { source: "chat", description: raw } : null,
        preferred_mode: preferredMode,
        allow_auto_correction: true
      };
    }

    return {
      instruction,
      requirements_text: raw || instruction,
      preferred_mode: preferredMode,
      allow_auto_correction: true
    };
  }

  async function triggerWorkflow(
    action: ChatAction,
    options?: { instruction?: string; preferredMode?: "quick" | "deep"; body?: string; consumeInput?: boolean }
  ) {
    if (!current) return;
    if (workflowInFlightRef.current) return;
    workflowInFlightRef.current = true;
    setDispatching(action);
    setError(null);
    try {
      const payload = buildDispatchPayload(action, options);
      await runChatAction(current.id, { ...payload, action });
      if (options?.consumeInput || content.trim()) {
        setContent("");
      }
      setMessages(await getChatMessages(current.id));
      await loadSessions();
    } catch (e) {
      setError(getApiErrorMessage(e, `${ACTION_LABEL[action]} dispatch failed`));
    } finally {
      workflowInFlightRef.current = false;
      setDispatching(null);
    }
  }

  function getWorkflowMetadata(msg: ChatMessageDto): WorkflowMetadata | null {
    const metadata = msg.metadata_json as Record<string, unknown>;
    if (
      metadata.kind === "workflow_dispatch" &&
      (metadata.action === "audit" || metadata.action === "fix" || metadata.action === "generation") &&
      typeof metadata.dispatch === "object" &&
      metadata.dispatch !== null
    ) {
      return metadata as unknown as WorkflowMetadata;
    }
    return null;
  }

  return (
    <section className="space-y-4">
      {error && <Card className="py-4 text-sm text-danger">{error}</Card>}

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 xl:col-span-3">
          <h2 className="mb-4 text-lg font-semibold">New Session</h2>
          <div className="space-y-3">
            <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Title" />
            <select
              className="h-10 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 text-sm"
              value={contextType}
              onChange={(e) => {
                setContextType(e.target.value as ChatContextType);
                setContextId("");
              }}
            >
              <option value="none">No Context</option>
              <option value="audit">Audit Context</option>
              <option value="generation">Generation Context</option>
              <option value="fix">Fix Context</option>
            </select>
            <ComboBox
              value={contextId}
              onChange={setContextId}
              placeholder="Task ID (optional, type or select)"
              options={taskOptions}
              loading={optionsLoading}
            />
            <Button className="w-full" onClick={createSession}>
              <MessageSquarePlus size={16} /> Create Session
            </Button>
          </div>

          <h2 className="mb-3 mt-6 text-lg font-semibold">Sessions</h2>
          {loading ? (
            <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
          ) : (
            <div className="space-y-2">
              {sessions.map((session) => (
                <div key={session.id}
                  className={`rounded-app-md border p-3 text-left text-sm ${
                    current?.id === session.id
                      ? "border-brand-dark bg-brand-dark text-white"
                      : "border-slate-300 dark:border-slate-700"
                  }`}
                >
                  <button type="button" onClick={() => selectSession(session)}
                    className="w-full text-left">
                    <div className="flex items-center justify-between">
                      <span className="truncate font-medium">{session.title}</span>
                      <span className="text-xs opacity-80">{session.message_count}</span>
                    </div>
                    <p className="mt-2 text-xs opacity-80">{truncateText(session.last_message || session.context_type, 70)}</p>
                  </button>
                  <div className="mt-2 flex justify-end">
                    <button type="button" onClick={(e) => { e.stopPropagation(); removeSession(session.id); }}
                      className="text-xs text-danger hover:underline" title="Delete session">Delete</button>
                  </div>
                </div>
              ))}
              {sessions.length === 0 && <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No sessions.</p>}
            </div>
          )}
        </Card>

        <Card className="col-span-12 xl:col-span-9">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">{current?.title ?? "Chat"}</h2>
              <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">
                {current ? `${current.context_type} ${current.context_id ?? ""}` : "Select or create a session"}
              </p>
            </div>
            {current && (
              <Button variant="danger" size="sm" onClick={() => removeSession(current.id)}>
                <Trash2 size={14} /> Delete
              </Button>
            )}
          </div>

          <div className="mb-3 flex flex-wrap items-center gap-2 rounded-app-md bg-slate-100 px-3 py-2 dark:bg-slate-800">
            <span className="mr-1 inline-flex items-center gap-1 text-xs font-medium text-text-muted-light dark:text-text-muted-dark">
              <Bot size={14} /> Chat to model
            </span>
            <Link
              to="/workbench"
              className="inline-flex h-8 shrink-0 items-center justify-center gap-1 whitespace-nowrap rounded-app-md bg-slate-200 px-3 text-sm font-medium text-slate-900 transition-all duration-300 ease-smooth hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-100 dark:hover:bg-slate-600"
            >
              <Bug size={14} /> Audit
            </Link>
            <Link
              to="/fix"
              className="inline-flex h-8 shrink-0 items-center justify-center gap-1 whitespace-nowrap rounded-app-md bg-slate-200 px-3 text-sm font-medium text-slate-900 transition-all duration-300 ease-smooth hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-100 dark:hover:bg-slate-600"
            >
              <Hammer size={14} /> Fix
            </Link>
            <Link
              to="/generation"
              className="inline-flex h-8 shrink-0 items-center justify-center gap-1 whitespace-nowrap rounded-app-md bg-slate-200 px-3 text-sm font-medium text-slate-900 transition-all duration-300 ease-smooth hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-100 dark:hover:bg-slate-600"
            >
              <Sparkles size={14} /> Generate
            </Link>
            <span className="text-xs text-text-muted-light dark:text-text-muted-dark">
              Slash commands: /audit deep, /audit quick, /fix, /generate
            </span>
          </div>

          <div className="mb-4 max-h-[520px] min-h-80 overflow-auto rounded-app-md border border-slate-300 p-3 dark:border-slate-700">
            {messages.map((msg) => {
              const workflow = getWorkflowMetadata(msg);
              if (workflow) {
                const action = workflow.action ?? "audit";
                const result = workflow.dispatch;
                const Icon = ACTION_ICON[action];
                const link = jobLink(result.job_type, result.job_id);
                return (
                  <div key={msg.id} className="mb-3 flex justify-start">
                    <div className="w-full max-w-[86%] rounded-app-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 font-medium">
                            <Icon size={15} />
                            <span>{ACTION_LABEL[action]} workflow {result.status}</span>
                            {result.job_id && <span className="text-xs opacity-70">#{result.job_id}</span>}
                          </div>
                          <p className="mt-1 truncate text-xs text-text-muted-light dark:text-text-muted-dark">
                            {msg.content}
                          </p>
                        </div>
                        <div className="flex items-center gap-2">
                          {result.run_id && (
                            <span className="rounded-app-sm bg-slate-100 px-2 py-1 text-xs dark:bg-slate-800">
                              Run #{result.run_id}
                            </span>
                          )}
                          {link && (
                            <Link
                              to={link}
                              className="rounded-app-sm bg-brand-dark px-3 py-1.5 text-xs font-medium text-white transition hover:brightness-110"
                            >
                              Open
                            </Link>
                          )}
                        </div>
                      </div>
                      <p className="mt-2 text-[11px] opacity-70">{formatDateTime(msg.created_at)}</p>
                    </div>
                  </div>
                );
              }
              return (
                <div key={msg.id} className={`mb-3 flex ${msg.role === "user" ? "justify-end" : "justify-start"}`}>
                  <div
                    className={`max-w-[80%] rounded-app-md px-3 py-2 text-sm ${
                      msg.role === "user"
                        ? "bg-brand-dark text-white"
                        : msg.role === "system"
                          ? "bg-danger text-white"
                          : "bg-slate-100 dark:bg-slate-800"
                    }`}
                  >
                    {msg.role === "assistant" ? (
                      <MarkdownMessage content={msg.content} />
                    ) : (
                      <p className="whitespace-pre-wrap">{msg.content}</p>
                    )}
                    <p className="mt-2 text-[11px] opacity-70">{formatDateTime(msg.created_at)}</p>
                  </div>
                </div>
              );
            })}
            {messages.length === 0 && <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No messages.</p>}
          </div>

          <div className="relative">
            {showSlashCommands && (
              <div className="absolute bottom-full left-0 z-20 mb-2 w-full max-w-xl overflow-hidden rounded-app-md border border-slate-300 bg-white shadow-lg">
                {slashMatches.map((command) => (
                  <button
                    key={command.value}
                    type="button"
                    className="flex w-full flex-col gap-0.5 px-3 py-2 text-left text-sm transition hover:bg-slate-100"
                    onMouseDown={(e) => {
                      e.preventDefault();
                      applySlashCommand(command);
                    }}
                  >
                    <span className="font-mono font-semibold text-slate-900">{command.label}</span>
                    <span className="text-xs text-text-muted-light">{command.description}</span>
                  </button>
                ))}
              </div>
            )}
            <div className="flex gap-2">
              <Input
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="Ask a smart contract security question, or type / for commands"
                disabled={!current || sending || Boolean(dispatching)}
                onKeyDown={(e) => {
                  if (showSlashCommands && (e.key === "Tab" || e.key === "ArrowDown")) {
                    e.preventDefault();
                    applySlashCommand(slashMatches[0]);
                    return;
                  }
                  if (showSlashCommands && e.key === "Enter" && content.trim() !== slashMatches[0]?.value) {
                    e.preventDefault();
                    applySlashCommand(slashMatches[0]);
                    return;
                  }
                  if (e.key === "Enter") void send();
                }}
              />
              <Button onClick={send} disabled={!current || sending || Boolean(dispatching) || !content.trim()}>
                <Send size={16} /> {dispatching ? "Starting..." : sending ? "Sending..." : "Send"}
              </Button>
            </div>
          </div>
        </Card>
      </div>
    </section>
  );
}
