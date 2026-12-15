import React, { useEffect, useRef, useState } from "react";
import type { ArtifactRef } from "@kernaid/session-driver";
import type { DiagnosisProposal, Evidence } from "@kernaid/schemas";
import {
  getRescueNativePromptStatus,
  openRescueNativeVaultPrompt,
  type RescueOfflineInspection,
  type RescueOfflineInspectionError,
  type RescueNativePromptStatus,
  type RescueTargetCandidate,
  type RescueTargetScan,
  type RescueTargetSelection,
} from "./native";
import type {
  RescueOpenAiContextPreview,
  RescueProviderMode,
} from "./rescue-openai";
import {
  jsonReportDownloadLabel,
  jsonReportDownloadName,
  UNSIGNED_MARKDOWN_DOWNLOAD_LABEL,
  type MarkdownReportExport,
} from "./report-export";
import {
  RESCUE_DIAGNOSIS_WIZARD_STEPS,
  canPreviewRescueEvidence,
  isRescueNativePromptShortcut,
  rescueCandidatePresentation,
  rescueDiagnosisWizardProgress,
  rescueInspectionErrorPresentation,
  rescueInspectionPresentation,
  targetFamilyLabel,
} from "./rescue-ui";

const NATIVE_PROMPT_STATUS_ATTEMPTS = 20;
const NATIVE_PROMPT_STATUS_RETRY_MS = 250;

const STEP_LABELS = {
  target: "Sistema",
  provider: "Ispezione",
  diagnosis: "Diagnosi",
  report: "Report",
} as const;

export interface RescueDiagnosisWizardProps {
  readonly runtimeReady: boolean;
  readonly runtimeBlocked: boolean;
  readonly inventoryReady: boolean;
  readonly vaultStatusReady: boolean;
  readonly vaultUnlockEligible: boolean;
  readonly vaultLabel: string;
  readonly vaultGuidance: string;
  readonly persistentAuditReady: boolean;
  readonly targetScan?: RescueTargetScan;
  readonly selectedTarget?: RescueTargetSelection;
  readonly targetReady: boolean;
  readonly targetBusy: boolean;
  readonly targetError?: string;
  readonly inspection?: RescueOfflineInspection;
  readonly inspectionError?: RescueOfflineInspectionError;
  readonly inspectionCurrent: boolean;
  readonly inspectionBusy: boolean;
  readonly inspectionBlocked: boolean;
  readonly providerMode: RescueProviderMode;
  readonly openAiReady: boolean;
  readonly providerSelectionDisabled: boolean;
  readonly inspectDisabled: boolean;
  readonly objective: string;
  readonly evidence: readonly Evidence[];
  readonly openAiContextPreview?: RescueOpenAiContextPreview;
  readonly openAiAcceptedContextSha256?: string;
  readonly openAiPreviewBusy: boolean;
  readonly openAiPreviewError?: string;
  readonly proposal?: DiagnosisProposal;
  readonly status: string;
  readonly busy: boolean;
  readonly diagnosisDisabled: boolean;
  readonly diagnosisButtonLabel: string;
  readonly report?: ArtifactRef;
  readonly sessionId?: string;
  readonly markdownReport?: MarkdownReportExport;
  readonly markdownReportError: boolean;
  readonly onRefreshTargets: () => void | Promise<void>;
  readonly onSelectTarget: (
    candidate: RescueTargetCandidate,
  ) => void | Promise<void>;
  readonly onChooseProvider: (mode: RescueProviderMode) => void;
  readonly onInspectTarget: () => void | Promise<void>;
  readonly onObjectiveChange: (value: string) => void;
  readonly onPreviewOpenAiContext: () => void | Promise<void>;
  readonly onAcceptOpenAiContext: (contextSha256: string) => void;
  readonly onDiagnose: () => void | Promise<void>;
}

export function RescueDiagnosisWizard({
  runtimeReady,
  runtimeBlocked,
  inventoryReady,
  vaultStatusReady,
  vaultUnlockEligible,
  vaultLabel,
  vaultGuidance,
  persistentAuditReady,
  targetScan,
  selectedTarget,
  targetReady,
  targetBusy,
  targetError,
  inspection,
  inspectionError,
  inspectionCurrent,
  inspectionBusy,
  inspectionBlocked,
  providerMode,
  openAiReady,
  providerSelectionDisabled,
  inspectDisabled,
  objective,
  evidence,
  openAiContextPreview,
  openAiAcceptedContextSha256,
  openAiPreviewBusy,
  openAiPreviewError,
  proposal,
  status,
  busy,
  diagnosisDisabled,
  diagnosisButtonLabel,
  report,
  sessionId,
  markdownReport,
  markdownReportError,
  onRefreshTargets,
  onSelectTarget,
  onChooseProvider,
  onInspectTarget,
  onObjectiveChange,
  onPreviewOpenAiContext,
  onAcceptOpenAiContext,
  onDiagnose,
}: RescueDiagnosisWizardProps) {
  const [nativePromptStatus, setNativePromptStatus] =
    useState<RescueNativePromptStatus>();
  const [nativePromptBusy, setNativePromptBusy] = useState(false);
  const [nativePromptMessage, setNativePromptMessage] = useState<string>();
  const nativePromptEpoch = useRef(0);
  const nativePromptInFlight = useRef(false);
  const nativePromptShortcutPending = useRef(false);
  const activeStep = useRef<HTMLDivElement>(null);
  const reportReady = report !== undefined && sessionId !== undefined;
  const progress = rescueDiagnosisWizardProgress({
    targetSelected: selectedTarget !== undefined,
    inspectionReady: inspectionCurrent,
    reportReady,
  });
  const currentStep = RESCUE_DIAGNOSIS_WIZARD_STEPS.find(
    (step) => progress[step] === "current",
  );
  const previousStep = useRef(currentStep);
  useEffect(() => {
    if (previousStep.current === currentStep) return;
    previousStep.current = currentStep;
    activeStep.current?.scrollIntoView({ block: "nearest" });
    activeStep.current?.focus({ preventScroll: true });
  }, [currentStep]);
  const promptAllowed =
    !persistentAuditReady &&
    !runtimeBlocked &&
    !inspectionBlocked &&
    !inspectionBusy &&
    !busy &&
    !sessionId;
  const previewAccepted =
    providerMode !== "openai" ||
    (openAiContextPreview !== undefined &&
      openAiAcceptedContextSha256 === openAiContextPreview.contextSha256);
  const inspectionView =
    inspectionCurrent && inspection !== undefined
      ? rescueInspectionPresentation(inspection)
      : undefined;
  const inspectionErrorView =
    inspectionError === undefined
      ? undefined
      : rescueInspectionErrorPresentation(inspectionError);

  useEffect(() => {
    const epoch = nativePromptEpoch.current + 1;
    nativePromptEpoch.current = epoch;
    async function readStatus() {
      let lastStatus: RescueNativePromptStatus | undefined;
      for (
        let attempt = 0;
        attempt < NATIVE_PROMPT_STATUS_ATTEMPTS;
        attempt += 1
      ) {
        try {
          lastStatus = await getRescueNativePromptStatus();
          if (lastStatus.availability === "available") break;
        } catch {
          lastStatus = undefined;
        }
        if (attempt + 1 < NATIVE_PROMPT_STATUS_ATTEMPTS)
          await new Promise((resolve) =>
            globalThis.setTimeout(resolve, NATIVE_PROMPT_STATUS_RETRY_MS),
          );
      }
      if (nativePromptEpoch.current === epoch)
        setNativePromptStatus(lastStatus);
    }
    void readStatus();
    return () => {
      nativePromptEpoch.current += 1;
    };
  }, []);

  async function openNativeVaultPrompt() {
    if (
      nativePromptInFlight.current ||
      nativePromptStatus?.availability !== "available"
    )
      return;
    nativePromptInFlight.current = true;
    const epoch = nativePromptEpoch.current + 1;
    nativePromptEpoch.current = epoch;
    setNativePromptBusy(true);
    setNativePromptMessage(undefined);
    try {
      const result = await openRescueNativeVaultPrompt();
      if (nativePromptEpoch.current !== epoch) return;
      if (result.outcome !== "opened" && result.outcome !== "focused") {
        setNativePromptMessage(
          result.outcome === "busy"
            ? "Un altro prompt sicuro è già attivo."
            : "Prompt sicuro non disponibile.",
        );
        const next = await getRescueNativePromptStatus();
        if (nativePromptEpoch.current === epoch) setNativePromptStatus(next);
        return;
      }
      setNativePromptMessage(
        "Prompt sicuro aperto sul terminale dedicato. Desk tornerà aggiornato alla chiusura.",
      );
      const deadline = Date.now() + 620_000;
      while (nativePromptEpoch.current === epoch && Date.now() < deadline) {
        await new Promise((resolve) => globalThis.setTimeout(resolve, 500));
        const next = await getRescueNativePromptStatus();
        if (nativePromptEpoch.current !== epoch) return;
        setNativePromptStatus(next);
        if (next.availability !== "available" || next.promptState === "idle") {
          globalThis.location.reload();
          return;
        }
      }
      if (nativePromptEpoch.current === epoch)
        setNativePromptMessage(
          "Tempo del prompt terminato. Ricarica Desk per verificare il Vault.",
        );
    } catch {
      if (nativePromptEpoch.current === epoch) {
        setNativePromptStatus(undefined);
        setNativePromptMessage("Prompt sicuro non disponibile.");
      }
    } finally {
      nativePromptInFlight.current = false;
      if (nativePromptEpoch.current === epoch) setNativePromptBusy(false);
    }
  }

  useEffect(() => {
    const handleShortcut = (event: KeyboardEvent) => {
      if (!isRescueNativePromptShortcut(event)) return;
      event.preventDefault();
      if (!promptAllowed) return;
      nativePromptShortcutPending.current = true;
      if (
        vaultUnlockEligible &&
        nativePromptStatus?.availability === "available"
      ) {
        nativePromptShortcutPending.current = false;
        void openNativeVaultPrompt();
      }
    };
    globalThis.addEventListener("keydown", handleShortcut, true);
    return () =>
      globalThis.removeEventListener("keydown", handleShortcut, true);
  }, [promptAllowed, vaultUnlockEligible, nativePromptStatus]);

  useEffect(() => {
    if (!nativePromptShortcutPending.current) return;
    if (!promptAllowed || (vaultStatusReady && !vaultUnlockEligible)) {
      nativePromptShortcutPending.current = false;
      return;
    }
    if (
      vaultUnlockEligible &&
      nativePromptStatus?.availability === "available"
    ) {
      nativePromptShortcutPending.current = false;
      void openNativeVaultPrompt();
    }
  }, [
    promptAllowed,
    vaultStatusReady,
    vaultUnlockEligible,
    nativePromptStatus,
  ]);

  return (
    <div
      id="kernaid-inspect"
      tabIndex={-1}
      className="rescue-wizard"
      aria-label="Diagnosi guidata Rescue"
    >
      <div className="rescue-wizard-heading">
        <div>
          <h1>Diagnosi del sistema installato</h1>
          <p>
            Ispeziona il sistema in sola lettura. Poi scegli quali risultati
            condividere con l'assistente per individuare la causa del guasto.
          </p>
        </div>
        <span className="rescue-wizard-safety">SOLA LETTURA</span>
      </div>

      <ol className="rescue-wizard-progress" aria-label="Avanzamento">
        {RESCUE_DIAGNOSIS_WIZARD_STEPS.map((step, index) => (
          <li
            className={progress[step]}
            aria-current={progress[step] === "current" ? "step" : undefined}
            key={step}
          >
            <span>{index + 1}</span>
            <b>{STEP_LABELS[step]}</b>
          </li>
        ))}
      </ol>

      {runtimeBlocked ? (
        <p className="rescue-wizard-alert blocked" role="alert">
          Avvio sicuro non riuscito. Riavvia Rescue da un supporto verificato.
        </p>
      ) : (
        <div className="rescue-wizard-summary rescue-vault">
          <small role="status">
            {!runtimeReady
              ? "Verifica dell’archivio locale in corso…"
              : persistentAuditReady
                ? "Report firmato e salvato nel Vault al termine della diagnosi."
                : "Report temporaneo. Per conservarlo nel Vault, sbloccalo prima dell’ispezione."}
          </small>
          {vaultUnlockEligible &&
            promptAllowed &&
            nativePromptStatus?.availability === "available" && (
              <button
                accessKey="u"
                aria-keyshortcuts="Alt+U"
                className="rescue-wizard-secondary"
                disabled={nativePromptBusy}
                onClick={() => void openNativeVaultPrompt()}
              >
                {nativePromptBusy
                  ? "Prompt sicuro attivo…"
                  : nativePromptStatus.promptState === "active"
                    ? "Torna al prompt sicuro"
                    : "Sblocca il Vault in modalità sicura"}
              </button>
            )}
          {nativePromptMessage && (
            <small role="status">{nativePromptMessage}</small>
          )}
          {!persistentAuditReady && vaultStatusReady && (
            <details>
              <summary>{vaultLabel} · Opzioni di salvataggio</summary>
              <p>{vaultGuidance}</p>
              <small>
                Usa solo il prompt nativo per la passphrase del Vault.
              </small>
            </details>
          )}
        </div>
      )}

      <div
        className={`rescue-wizard-card ${progress.target}`}
        ref={currentStep === "target" ? activeStep : undefined}
        tabIndex={-1}
        aria-current={progress.target === "current" ? "step" : undefined}
      >
        <WizardCardTitle
          number="01"
          title="Scegli il sistema da controllare"
          state={progress.target}
        />
        {progress.target === "current" && (
          <div className="rescue-wizard-targets">
            <p>
              KernAid mostra solo candidati identificati dai metadati. Il
              contenuto non viene aperto durante questa scelta.
            </p>
            <button
              className="rescue-wizard-secondary"
              disabled={
                targetBusy || inspectionBusy || inspectionBlocked || busy
              }
              onClick={() => void onRefreshTargets()}
            >
              {targetBusy ? "Scansione…" : "Ripeti scansione"}
            </button>
            <div className="rescue-wizard-target-grid">
              {targetScan?.candidates.map((candidate, index) => {
                const item = rescueCandidatePresentation(
                  targetScan,
                  candidate,
                  index,
                );
                return (
                  <button
                    className={
                      selectedTarget?.target.targetId === candidate.targetId
                        ? "selected"
                        : ""
                    }
                    disabled={
                      targetBusy || inspectionBusy || inspectionBlocked || busy
                    }
                    key={candidate.targetId}
                    onClick={() => void onSelectTarget(candidate)}
                  >
                    <b>{item.title}</b>
                    <small>{item.detail}</small>
                  </button>
                );
              })}
            </div>
            {targetReady && targetScan?.candidates.length === 0 && (
              <p className="rescue-wizard-alert" role="status">
                Nessun sistema selezionabile in modo sicuro. Attendi che il
                disco venga rilevato e ripeti la scansione. KernAid esclude il
                supporto di avvio e i dischi già montati.
              </p>
            )}
            {targetScan?.disks
              .filter((disk) => !disk.selectionEligible)
              .map((disk) => (
                <small key={disk.id}>
                  Escluso {disk.ref}: {disk.exclusionReasons.join(", ")}
                </small>
              ))}
            {targetError && (
              <p className="rescue-wizard-alert" role="alert">
                {targetError}
              </p>
            )}
            {inspectionErrorView && (
              <p
                className={`rescue-wizard-alert ${inspectionErrorView.severity}`}
                role="alert"
              >
                {inspectionErrorView.title}. {inspectionErrorView.action}
              </p>
            )}
          </div>
        )}
        {progress.target === "complete" && selectedTarget && (
          <div className="rescue-wizard-summary">
            <b>
              {targetFamilyLabel(selectedTarget.target.osFamilyHint)} ·{" "}
              {selectedTarget.target.sourceRef}
            </b>
            <small>Identità confermata dai metadati.</small>
            {!inspectionCurrent && !inspectionBlocked && (
              <button
                className="rescue-wizard-secondary"
                disabled={targetBusy || inspectionBusy || busy}
                onClick={() => void onRefreshTargets()}
              >
                Cambia sistema
              </button>
            )}
          </div>
        )}
      </div>

      <div
        className={`rescue-wizard-card ${progress.provider}`}
        ref={currentStep === "provider" ? activeStep : undefined}
        tabIndex={-1}
        aria-current={progress.provider === "current" ? "step" : undefined}
      >
        <WizardCardTitle
          number="02"
          title="Raccogli le prove"
          state={progress.provider}
        />
        {progress.provider === "pending" && (
          <p>Prima seleziona il sistema installato.</p>
        )}
        {progress.provider === "current" && (
          <div className="rescue-wizard-provider">
            <div className="rescue-wizard-choice-grid">
              <button
                aria-pressed={providerMode === "offline"}
                disabled={providerSelectionDisabled}
                onClick={() => onChooseProvider("offline")}
              >
                <b>Ispezione locale</b>
                <small>
                  Consigliata per preparare il riepilogo da inviare
                  all'assistente AI
                </small>
              </button>
              <button
                aria-pressed={providerMode === "openai"}
                disabled={providerSelectionDisabled || !openAiReady}
                onClick={() => onChooseProvider("openai")}
              >
                <b>OpenAI</b>
                <small>
                  Facoltativo · richiede Vault pronto e conferma anteprima
                </small>
              </button>
            </div>
            {!openAiReady && vaultStatusReady && (
              <details>
                <summary>Perché OpenAI non è disponibile?</summary>
                <p>{vaultGuidance}</p>
              </details>
            )}
            {inspectionErrorView && (
              <div
                className={`rescue-wizard-alert ${inspectionErrorView.severity}`}
                role="alert"
              >
                <b>{inspectionErrorView.title}</b>
                <small>{inspectionErrorView.detail}</small>
                <small>{inspectionErrorView.action}</small>
              </div>
            )}
            <button
              className="rescue-wizard-primary"
              disabled={inspectDisabled || nativePromptBusy}
              onClick={() => void onInspectTarget()}
            >
              {inspectionBlocked
                ? "Riavvio Rescue richiesto"
                : !runtimeReady || !inventoryReady
                  ? "Verifica dell’ambiente Rescue…"
                  : inspectionBusy
                    ? "Ispezione in corso…"
                    : `Ispeziona in sola lettura · ${providerMode === "openai" ? "OpenAI" : "Locale"}`}
            </button>
            <small>
              KernAid apre il volume in sola lettura e verifica che sia stato
              smontato prima di mostrare i risultati.
            </small>
          </div>
        )}
        {progress.provider === "complete" && (
          <div className="rescue-wizard-summary">
            <b>{providerMode === "openai" ? "OpenAI" : "Ispezione locale"}</b>
            <small>
              Provider vincolato alla sessione e al target corrente.
            </small>
          </div>
        )}
      </div>

      <div
        className={`rescue-wizard-card ${progress.diagnosis}`}
        ref={currentStep === "diagnosis" ? activeStep : undefined}
        tabIndex={-1}
        aria-current={progress.diagnosis === "current" ? "step" : undefined}
      >
        <WizardCardTitle
          number="03"
          title="Descrivi il problema"
          state={progress.diagnosis}
        />
        {progress.diagnosis === "pending" && (
          <p>Completa prima l’ispezione del sistema.</p>
        )}
        {(progress.diagnosis === "current" || reportReady) && (
          <div className="rescue-wizard-diagnosis">
            {inspectionCurrent && (
              <a className="rescue-wizard-primary" href="#kernaid-ai">
                Analizza il guasto con l'assistente AI
              </a>
            )}
            {inspectionView && (
              <div className="rescue-wizard-inspection" role="status">
                <b>{inspectionView.title}</b>
                <small>{inspectionView.detail}</small>
                {inspectionView.facts.map((fact) => (
                  <small key={fact}>{fact}</small>
                ))}
              </div>
            )}
            {!reportReady && (
              <>
                <label htmlFor="rescue-objective">
                  Cosa non funziona?
                  <small>
                    Non inserire password, token, email o altri dati personali.
                  </small>
                </label>
                <textarea
                  id="rescue-objective"
                  disabled={busy}
                  value={objective}
                  onChange={(event) => onObjectiveChange(event.target.value)}
                  placeholder="Esempio: Windows non si avvia dopo un aggiornamento…"
                />
              </>
            )}

            {providerMode === "openai" && !reportReady && (
              <div
                className="rescue-wizard-preview"
                role="region"
                aria-label="Anteprima OpenAI"
              >
                <div>
                  <small>ANTEPRIMA PRIMA DELL’INVIO</small>
                  <b>Contesto redatto prodotto da KernAid</b>
                </div>
                <button
                  className="rescue-wizard-secondary"
                  disabled={
                    busy ||
                    openAiPreviewBusy ||
                    !objective.trim() ||
                    !canPreviewRescueEvidence(evidence.length)
                  }
                  onClick={() => void onPreviewOpenAiContext()}
                >
                  {openAiPreviewBusy
                    ? "Preparazione anteprima…"
                    : openAiContextPreview
                      ? "Rigenera anteprima"
                      : "Prepara anteprima sicura"}
                </button>
                {openAiPreviewError && (
                  <p className="rescue-wizard-alert" role="alert">
                    {openAiPreviewError}
                  </p>
                )}
                {openAiContextPreview && (
                  <>
                    <dl>
                      <dt>Obiettivo redatto</dt>
                      <dd>{openAiContextPreview.context.objective}</dd>
                      <dt>Valutazione deterministica locale</dt>
                      <dd>
                        {
                          openAiContextPreview.context.deterministicProposal
                            .diagnosis
                        }
                      </dd>
                      <dt>Osservazioni inviate</dt>
                      <dd>
                        {openAiContextPreview.context.observations.map(
                          (item) => (
                            <code key={item.id}>
                              {item.id} · {item.collector} · {item.trust}
                            </code>
                          ),
                        )}
                      </dd>
                      <dt>Corpus grezzo</dt>
                      <dd>Non viene inviato a OpenAI</dd>
                      <dt>Binding</dt>
                      <dd>
                        <code>{openAiContextPreview.contextSha256}</code>
                      </dd>
                      <dt>Contesto completo</dt>
                      <dd>
                        <pre>
                          {JSON.stringify(
                            openAiContextPreview.context,
                            undefined,
                            2,
                          )}
                        </pre>
                      </dd>
                    </dl>
                    <button
                      className="rescue-wizard-secondary"
                      disabled={busy || openAiPreviewBusy}
                      onClick={() =>
                        onAcceptOpenAiContext(
                          openAiContextPreview.contextSha256,
                        )
                      }
                    >
                      {previewAccepted
                        ? "Anteprima confermata"
                        : "Conferma questo contesto"}
                    </button>
                  </>
                )}
                <small>
                  La diagnosi reinvia questo digest e Rust ricalcola la stessa
                  proiezione prima di usare la credenziale o aprire la rete. Una
                  modifica annulla automaticamente la conferma.
                </small>
              </div>
            )}

            {!reportReady && (
              <button
                className="rescue-wizard-primary"
                disabled={
                  diagnosisDisabled || openAiPreviewBusy || !previewAccepted
                }
                onClick={() => void onDiagnose()}
              >
                {busy ? "Analisi…" : diagnosisButtonLabel}
              </button>
            )}
            <p className="rescue-wizard-live-status" role="status">
              {status}
            </p>
            {proposal && (
              <div className="rescue-wizard-result">
                <small>RISULTATO DIAGNOSTICO</small>
                <h2>{proposal.diagnosis}</h2>
                <p>
                  Confidenza {Math.round(proposal.confidence * 100)}% ·{" "}
                  {proposal.evidenceIds.length} evidenze collegate
                </p>
              </div>
            )}
          </div>
        )}
      </div>

      <div
        className={`rescue-wizard-card ${progress.report}`}
        ref={currentStep === "report" ? activeStep : undefined}
        tabIndex={-1}
        aria-current={progress.report === "current" ? "step" : undefined}
      >
        <WizardCardTitle
          number="04"
          title="Salva il report"
          state={progress.report}
        />
        {!reportReady ? (
          <p>Il report sarà disponibile al termine della diagnosi.</p>
        ) : (
          <div className="rescue-wizard-report">
            <p>
              {report.auditStatus.signed
                ? "Il JSON firmato è persistito anche nel Vault Rescue."
                : "Report temporaneo: JSON e Markdown non sono firmati."}
            </p>
            <div className="report-actions">
              <a
                href={report.uri}
                download={jsonReportDownloadName(report, sessionId)}
              >
                {jsonReportDownloadLabel(report)}
              </a>
              {markdownReport && (
                <a
                  href={markdownReport.uri}
                  download={markdownReport.downloadName}
                >
                  {UNSIGNED_MARKDOWN_DOWNLOAD_LABEL}
                </a>
              )}
            </div>
            <small>
              JSON SHA-256 <code>{report.sha256.slice(0, 12)}…</code>
              {markdownReport && (
                <>
                  {" "}
                  · Markdown SHA-256{" "}
                  <code>{markdownReport.sha256.slice(0, 12)}…</code>
                </>
              )}
            </small>
            {!markdownReport && !markdownReportError && (
              <small>Preparazione della copia Markdown non firmata…</small>
            )}
            {markdownReportError && (
              <small>
                Markdown non disponibile: il JSON non ha superato la validazione
                locale.
              </small>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function WizardCardTitle({
  number,
  title,
  state,
}: {
  readonly number: string;
  readonly title: string;
  readonly state: "complete" | "current" | "pending";
}) {
  return (
    <div className="rescue-wizard-card-title">
      <span>{number}</span>
      <b>{title}</b>
      <small>
        {state === "complete"
          ? "VERIFICATO"
          : state === "current"
            ? "ORA"
            : "DOPO"}
      </small>
    </div>
  );
}
