import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  assistantContextPreview,
  parseAssistantContext,
  type AssistantInspectionContext,
} from "@kernaid/assistant-context";

type Adapter = {
  name: string;
  type: "wifi" | "ethernet";
  state: string;
  connection: string;
};
type Wifi = { ssid: string; signal: string; security: string };
type Surface = { label: string; baseUrl: string; model: string };
type Provider = { surface: string; baseUrl: string; model: string };
type AssistantStatus = {
  defaults: { surfaces: Record<string, Surface> };
  config: Surface & Provider;
  credentialPresent: boolean;
  verified: boolean;
  modelDiscovery?: { state: string; models: string[] };
};
type Message = { role: "Tu" | "KernAid"; text: string };
type Inspection = {
  context?: AssistantInspectionContext;
  contextKey: string;
};

// Bind the one-shot consent to precisely what the user previewed. Target
// identifiers stay in the local UI and never enter the outgoing question.
export function assistantConsentBinding(
  { context, contextKey }: Inspection,
  { surface, baseUrl, model }: Provider,
) {
  if (!context || !contextKey) return undefined;
  return JSON.stringify([
    contextKey,
    assistantContextPreview(context),
    surface,
    baseUrl,
    model,
  ]);
}

export function assistantQuestion(
  inspection: Inspection,
  provider: Provider,
  consent: string | undefined,
  symptom: string,
) {
  const { surface, baseUrl, model } = provider;
  const message = symptom.trim();
  const share =
    consent !== undefined &&
    consent === assistantConsentBinding(inspection, provider);
  if (!share && !message) return undefined;
  return {
    message:
      message ||
      "Analizza il riepilogo di avvio in italiano. Indica le cause più probabili, le prove a favore, cosa resta da verificare e il prossimo controllo sicuro.",
    expectedProvider: { surface, baseUrl, model },
    ...(share ? { context: parseAssistantContext(inspection.context) } : {}),
  };
}

const errors = {
  status:
    "Assistente locale non disponibile. Riprova o continua con i controlli locali.",
  networks:
    "Elenco delle schede non disponibile. La diagnosi locale resta attiva.",
  wifi: "Ricerca Wi-Fi non riuscita. Controlla la scheda e riprova.",
  connect: "Connessione non riuscita. Controlla il cavo o la password Wi-Fi.",
  configure: "Controlla il modello e l’indirizzo HTTPS del servizio AI.",
  models:
    "Elenco non disponibile. Verifica rete e chiave API o scrivi il nome del modello.",
  chat: "Nessuna risposta dal modello. Controlla rete, chiave API e modello prima di riprovare.",
};

async function call<T>(
  action: keyof typeof errors,
  fields: Record<string, unknown> = {},
  signal = AbortSignal.timeout(140_000),
): Promise<T> {
  const response = await fetch("/api/rescue/assistant", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, ...fields }),
    cache: "no-store",
    signal,
  });
  const data = await response.json();
  if (!response.ok || !data.ok) throw new Error(errors[action]);
  if ((action === "status" || action === "configure") && !validStatus(data))
    throw new Error(errors[action]);
  if (
    (action === "networks" || action === "connect") &&
    (!Array.isArray(data.adapters) ||
      data.adapters.some(
        (item: Adapter) =>
          typeof item?.name !== "string" ||
          !["wifi", "ethernet"].includes(item.type) ||
          typeof item.state !== "string",
      ))
  )
    throw new Error(errors[action]);
  return data as T;
}

// A malformed local reply must not take down the independent disk UI.
function validStatus(status: AssistantStatus) {
  const surfaces = status.defaults?.surfaces;
  const models = status.modelDiscovery?.models ?? [];
  return (
    typeof status.config?.surface === "string" &&
    typeof status.config.baseUrl === "string" &&
    typeof status.config.model === "string" &&
    typeof status.credentialPresent === "boolean" &&
    typeof status.verified === "boolean" &&
    surfaces &&
    Object.hasOwn(surfaces, status.config.surface) &&
    Object.values(surfaces).every(
      (item) =>
        typeof item?.label === "string" &&
        typeof item.baseUrl === "string" &&
        typeof item.model === "string",
    ) &&
    Array.isArray(models) &&
    models.every((model) => typeof model === "string")
  );
}

// Restore the provider first so AI remains usable during a slow adapter scan.
// Both local calls share one deadline, including stalled response bodies.
export function startConnectionProbe({
  restore,
  ready,
  failed,
}: {
  restore?: (status: AssistantStatus) => void;
  ready: (adapters: Adapter[]) => void;
  failed: (message: string) => void;
}) {
  const controller = new AbortController();
  const { signal } = controller;
  let stage: "status" | "networks" = restore ? "status" : "networks";
  const timer = setTimeout(() => {
    controller.abort();
    failed(errors[stage]);
  }, 8_000);
  async function run() {
    try {
      if (restore) {
        const status = await call<AssistantStatus>("status", {}, signal);
        if (signal.aborted) return;
        restore(status);
        stage = "networks";
      }
      const { adapters } = await call<{ adapters: Adapter[] }>(
        "networks",
        {},
        signal,
      );
      if (signal.aborted) return;
      ready(adapters);
    } catch {
      if (!signal.aborted) failed(errors[stage]);
    } finally {
      clearTimeout(timer);
    }
  }
  void run();
  return () => {
    clearTimeout(timer);
    controller.abort();
  };
}

export function RescueConnectionWizard({ context, contextKey }: Inspection) {
  const [expanded, setExpanded] = useState(true);
  const [status, setStatus] = useState<AssistantStatus>();
  const [adapters, setAdapters] = useState<Adapter[]>([]);
  const [adapter, setAdapter] = useState("");
  const [networks, setNetworks] = useState<Wifi[]>([]);
  const [ssid, setSsid] = useState("");
  const [wifiPassword, setWifiPassword] = useState("");
  const [surface, setSurface] = useState("gemrouter");
  const [baseUrl, setBaseUrl] = useState("https://gemr.airewardrop.xyz/v1");
  const [model, setModel] = useState("gemini-3.8-flash");
  const [apiKey, setApiKey] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [verified, setVerified] = useState(false);
  const [message, setMessage] = useState("");
  const [messages, setMessages] = useState<Message[]>([]);
  const [sending, setSending] = useState(false);
  const [busy, setBusy] = useState("");
  const inFlight = useRef(false);
  const cancelProbe = useRef<() => void>(undefined);
  const [probing, setProbing] = useState(true);
  const [probeError, setProbeError] = useState("");
  const [error, setError] = useState("");
  const [contextConsent, setContextConsent] = useState<string>();
  const inspection = { context, contextKey };
  const provider = { surface, baseUrl, model };
  const contextBinding = assistantConsentBinding(inspection, provider);
  const shareContext = !!contextBinding && contextConsent === contextBinding;
  const preview = context && contextKey ? assistantContextPreview(context) : "";
  const conversationId = useRef("");
  const epoch = useRef(0);
  const transcript = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    epoch.current++;
    conversationId.current = "";
    setContextConsent(undefined);
    setMessages([]);
    setMessage("");
    return () => {
      epoch.current++;
    };
  }, [contextKey, preview]);
  useEffect(() => {
    const log = transcript.current;
    if (log) log.scrollTop = log.scrollHeight;
  }, [messages]);

  async function work(label: string, fn: () => Promise<void>) {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(label);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(
        e instanceof Error && Object.values(errors).includes(e.message)
          ? e.message
          : "Operazione non riuscita. Riprova o continua con i controlli locali.",
      );
    } finally {
      setBusy("");
      inFlight.current = false;
    }
  }

  function restore(next: AssistantStatus) {
    setStatus(next);
    setSurface(next.config.surface);
    setBaseUrl(next.config.baseUrl);
    setModel(next.config.model);
    setVerified(next.verified);
    setModels(next.modelDiscovery?.models || []);
    setApiKey("");
  }
  function selectAdapter(name: string) {
    setAdapter(name);
    setNetworks([]);
    setSsid("");
    setWifiPassword("");
  }
  function refresh() {
    if (inFlight.current) return;
    cancelProbe.current?.();
    setProbing(true);
    setProbeError("");
    setError("");
    setAdapters([]);
    selectAdapter("");
    cancelProbe.current = startConnectionProbe({
      restore: status ? undefined : restore,
      ready: (items) => {
        setAdapters(items);
        selectAdapter(
          items.find((item) => item.name === adapter)?.name ||
            items.find((item) => item.state === "connected")?.name ||
            items[0]?.name ||
            "",
        );
        setProbing(false);
      },
      failed: (reason) => {
        setProbeError(reason);
        setProbing(false);
      },
    });
  }
  function stopProbe() {
    cancelProbe.current?.();
    setProbing(false);
    setProbeError("Ricerca interrotta. La diagnosi locale resta attiva.");
  }
  useEffect(() => {
    refresh();
    return () => cancelProbe.current?.();
  }, []);

  function invalidate(keepModels = false) {
    setVerified(false);
    if (!keepModels) setModels([]);
    setContextConsent(undefined);
    conversationId.current = "";
    setMessages([]);
  }
  const keyPresent =
    !!status?.credentialPresent &&
    status.config.surface === surface &&
    status.config.baseUrl === baseUrl;
  const canConfigure =
    !!status && !!baseUrl.trim() && (keyPresent || !!apiKey.trim());
  async function configure() {
    if (keyPresent && !apiKey && status?.config.model === model) return;
    const next = await call<AssistantStatus>("configure", {
      ...provider,
      ...(apiKey ? { apiKey } : {}),
    });
    restore(next);
    invalidate();
    if (
      !next.credentialPresent ||
      next.config.surface !== surface ||
      next.config.baseUrl !== baseUrl ||
      next.config.model !== model
    )
      throw new Error(errors.configure);
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    if (inFlight.current || !canConfigure || !model.trim()) return;
    const question = assistantQuestion(
      inspection,
      provider,
      contextConsent,
      message,
    );
    if (!question) return;
    const turn = epoch.current;
    setContextConsent(undefined);
    setSending(true);
    void work("KernAid sta analizzando la richiesta…", async () => {
      await configure();
      if (turn !== epoch.current) return;
      const result = await call<{ answer: string }>("chat", {
        ...question,
        conversationId: (conversationId.current ||= crypto.randomUUID()),
      });
      if (turn !== epoch.current) return;
      setMessage("");
      setVerified(true);
      setMessages((items) => [
        ...items,
        {
          role: "Tu",
          text:
            question.message +
            (question.context
              ? "\n[Riepilogo autorizzato per questa domanda]"
              : ""),
        },
        { role: "KernAid", text: result.answer },
      ]);
    }).finally(() => setSending(false));
  }

  function togglePanel() {
    if (expanded) {
      epoch.current++;
      setApiKey("");
      setWifiPassword("");
      setContextConsent(undefined);
    }
    setExpanded(!expanded);
  }
  const selectedAdapter = adapters.find((item) => item.name === adapter);
  const connected = adapters.find((item) => item.state === "connected");
  const providerName = status?.defaults.surfaces[surface]?.label || "Gemrouter";
  return (
    <section
      className="connection-wizard"
      aria-label="Diagnosi con l’AI"
      id="kernaid-ai"
      tabIndex={-1}
      onFocus={(event) => {
        if (event.target === event.currentTarget) setExpanded(true);
      }}
    >
      <div className="connection-heading">
        <h2>Diagnosi con l’AI</h2>
        <a href="#kernaid-inspect">Vai alla diagnosi locale</a>
        <button aria-expanded={expanded} onClick={togglePanel}>
          {expanded ? "Riduci pannello" : "Apri assistente AI"}
        </button>
      </div>
      {expanded && (
        <>
          <div className="connection-columns">
            <div className="connection-chat">
              <div
                className="connection-log"
                role="log"
                aria-label="Conversazione"
                ref={transcript}
              >
                {messages.map((item, index) => (
                  <div
                    className={`connection-message ${item.role === "Tu" ? "user" : "assistant"}`}
                    key={index}
                  >
                    <strong>{item.role}</strong>
                    <p>{item.text}</p>
                  </div>
                ))}
              </div>
              <form onSubmit={submit}>
                <label>
                  {shareContext
                    ? "Sintomo o domanda (facoltativo)"
                    : "Cosa succede all’avvio?"}
                  <textarea
                    maxLength={4000}
                    value={message}
                    readOnly={sending}
                    onChange={(e) => setMessage(e.target.value)}
                    placeholder="Es. Dopo l’ultimo aggiornamento Windows si riavvia in continuazione."
                  />
                </label>
                {context && contextBinding ? (
                  <div className="connection-context">
                    <details>
                      <summary>
                        Riepilogo{" "}
                        {context.osFamily === "windows" ? "Windows" : "Linux"} ·{" "}
                        {context.installationConfirmed
                          ? "installazione rilevata"
                          : "installazione da confermare"}{" "}
                        · Mostra dati
                      </summary>
                      <pre>{preview}</pre>
                    </details>
                    <label className="connection-consent">
                      <input
                        type="checkbox"
                        checked={shareContext}
                        disabled={!status || Boolean(busy)}
                        onChange={(e) =>
                          setContextConsent(
                            e.target.checked ? contextBinding : undefined,
                          )
                        }
                      />
                      <span>
                        Invia anche il riepilogo a {providerName} (
                        {model || "scegli il modello"}) solo per questa domanda,
                        in una sessione separata.
                      </span>
                    </label>
                  </div>
                ) : (
                  <p>
                    Puoi chiedere aiuto subito. Per includere gli indicatori di
                    avvio,{" "}
                    <a href="#kernaid-inspect">
                      ispeziona il sistema in sola lettura
                    </a>
                    .
                  </p>
                )}
                <div className="connection-actions">
                  <button
                    className="connection-primary"
                    disabled={
                      Boolean(busy) ||
                      !canConfigure ||
                      !model.trim() ||
                      (!message.trim() && !shareContext)
                    }
                  >
                    {shareContext
                      ? "Analizza il riepilogo con l’AI"
                      : "Chiedi all’AI"}
                  </button>
                  <span>
                    {verified ? "Connesso" : "Modello"} ·{" "}
                    {model || "da scegliere"}
                  </span>
                </div>
                <p>
                  Il servizio riceve il tuo testo e solo i dati che approvi.
                  Evita password e dati personali. L’AI può cercare sul web e
                  suggerire controlli, senza modificare i dischi.
                </p>
              </form>
            </div>
            <div className="connection-settings">
              <fieldset disabled={Boolean(busy)}>
                <legend>
                  Rete {connected && <span>· {connected.name} connessa</span>}
                </legend>
                <div className="connection-row">
                  <select
                    aria-label="Scheda di rete"
                    disabled={!adapters.length}
                    value={adapter}
                    onChange={(e) => selectAdapter(e.target.value)}
                  >
                    {!adapters.length && (
                      <option value="">
                        {probing
                          ? "Verifica in corso…"
                          : probeError
                            ? "Elenco non disponibile"
                            : "Nessuna scheda rilevata"}
                      </option>
                    )}
                    {adapters.map((item) => (
                      <option key={item.name} value={item.name}>
                        {item.type === "wifi" ? "Wi-Fi" : "Ethernet"} ·{" "}
                        {item.name}
                      </option>
                    ))}
                  </select>
                  <button onClick={probing ? stopProbe : refresh}>
                    {probing
                      ? "Interrompi"
                      : probeError
                        ? "Riprova"
                        : "Aggiorna"}
                  </button>
                </div>
                {probing && (
                  <p role="status" className="connection-progress">
                    Ricerca delle schede in corso, massimo 8 secondi.
                  </p>
                )}
                {probeError && (
                  <p role="alert" className="connection-error">
                    {probeError}
                  </p>
                )}
                {selectedAdapter?.type === "wifi" && (
                  <>
                    <div className="connection-row">
                      <select
                        aria-label="Rete Wi-Fi"
                        value={ssid}
                        onChange={(e) => {
                          setSsid(e.target.value);
                          setWifiPassword("");
                        }}
                      >
                        <option value="">Scegli una rete</option>
                        {networks.map((item) => (
                          <option key={item.ssid} value={item.ssid}>
                            {item.ssid} · {item.signal}% ·{" "}
                            {item.security || "Aperta"}
                          </option>
                        ))}
                      </select>
                      <button
                        onClick={() =>
                          void work("Ricerca delle reti Wi-Fi…", async () => {
                            const result = await call<{ networks: Wifi[] }>(
                              "wifi",
                              { adapter },
                            );
                            setNetworks(result.networks);
                            setSsid("");
                            setWifiPassword("");
                          })
                        }
                      >
                        Cerca Wi-Fi
                      </button>
                    </div>
                    {ssid && (
                      <label>
                        Password Wi-Fi
                        <input
                          type="password"
                          autoComplete="off"
                          value={wifiPassword}
                          onChange={(e) => setWifiPassword(e.target.value)}
                        />
                      </label>
                    )}
                  </>
                )}
                {selectedAdapter &&
                  (selectedAdapter.state !== "connected" ||
                    selectedAdapter.type === "wifi") && (
                    <button
                      disabled={selectedAdapter.type === "wifi" && !ssid}
                      onClick={() =>
                        void work("Connessione alla rete…", async () => {
                          try {
                            const result = await call<{ adapters: Adapter[] }>(
                              "connect",
                              { adapter, ssid, password: wifiPassword },
                            );
                            setAdapters(result.adapters);
                          } finally {
                            setWifiPassword("");
                          }
                        })
                      }
                    >
                      Connetti
                    </button>
                  )}
              </fieldset>
              <fieldset disabled={Boolean(busy) || !status}>
                <legend>Servizio AI</legend>
                <div className="connection-row">
                  <select
                    aria-label="Fornitore AI"
                    value={surface}
                    onChange={(e) => {
                      const id = e.target.value;
                      const next = status?.defaults.surfaces[id];
                      setSurface(id);
                      setBaseUrl(next?.baseUrl || "");
                      setModel(next?.model || "");
                      setApiKey("");
                      invalidate();
                    }}
                  >
                    {status ? (
                      Object.entries(status.defaults.surfaces).map(
                        ([id, item]) => (
                          <option key={id} value={id}>
                            {item.label}
                          </option>
                        ),
                      )
                    ) : (
                      <option value="gemrouter">Gemrouter</option>
                    )}
                  </select>
                  <button
                    disabled={!canConfigure}
                    onClick={() =>
                      void work("Caricamento modelli…", async () => {
                        await configure();
                        const result = await call<{ models: string[] }>(
                          "models",
                        );
                        setModels(result.models);
                      })
                    }
                  >
                    Carica modelli
                  </button>
                </div>
                <input
                  aria-label="Modello"
                  placeholder="Nome del modello"
                  list="kernaid-models"
                  value={model}
                  onChange={(e) => {
                    setModel(e.target.value);
                    invalidate(true);
                  }}
                />
                <datalist id="kernaid-models">
                  {models.map((id) => (
                    <option key={id} value={id} />
                  ))}
                </datalist>
                <details key={surface} open={!keyPresent && !!status}>
                  <summary>
                    {keyPresent
                      ? "Chiave configurata · Modifica"
                      : "Indirizzo e chiave API"}
                  </summary>
                  <label>
                    Indirizzo HTTPS
                    <input
                      type="url"
                      value={baseUrl}
                      onChange={(e) => {
                        setBaseUrl(e.target.value);
                        setApiKey("");
                        invalidate();
                      }}
                    />
                  </label>
                  <label>
                    Chiave API per questa sessione
                    <input
                      type="password"
                      autoComplete="off"
                      value={apiKey}
                      placeholder={
                        keyPresent
                          ? "Inserisci una nuova chiave per sostituirla"
                          : "Inserisci la chiave del servizio"
                      }
                      onChange={(e) => {
                        setApiKey(e.target.value);
                        invalidate();
                      }}
                    />
                  </label>
                </details>
              </fieldset>
            </div>
          </div>
          {busy && (
            <p role="status" className="connection-progress">
              {busy}
            </p>
          )}
          {error && (
            <p role="alert" className="connection-error">
              {error}
            </p>
          )}
        </>
      )}
    </section>
  );
}
