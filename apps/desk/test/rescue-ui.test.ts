import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  assistantConsentBinding,
  assistantQuestion,
  RescueConnectionWizard,
} from "../src/rescue-connection-wizard.js";
import {
  RescueDiagnosisWizard,
  type RescueDiagnosisWizardProps,
} from "../src/rescue-diagnosis-wizard.js";
import { RescueOfflineInspectionError } from "../src/native.js";
import { assistantInspectionContext } from "../src/assistant-context.js";
import {
  canPreviewRescueEvidence,
  finishRescueInspection,
  formatBytes,
  isRescueNativePromptShortcut,
  observationStatus,
  rescueCandidatePresentation,
  rescueDiagnosisWizardProgress,
  rescueInspectionErrorPresentation,
  rescueInspectionFailureDisposition,
  rescueInspectionNeedsRescan,
  rescueInspectionPresentation,
  rescueInspectionRequiresRestart,
  rescueInspectionResponseCurrent,
  sameRescueInspection,
  sameRescueSelection,
  tryStartRescueInspection,
} from "../src/rescue-ui.js";

test("the Rescue native prompt shortcut is exact and non-repeating", () => {
  const event = {
    altKey: true,
    code: "KeyU",
    ctrlKey: false,
    isComposing: false,
    metaKey: false,
    repeat: false,
    shiftKey: false,
  };
  assert.equal(isRescueNativePromptShortcut(event), true);
  for (const override of [
    { altKey: false },
    { code: "KeyV" },
    { ctrlKey: true },
    { isComposing: true },
    { metaKey: true },
    { repeat: true },
    { shiftKey: true },
  ])
    assert.equal(
      isRescueNativePromptShortcut({ ...event, ...override }),
      false,
    );
});

test("Rescue diagnosis starts at target selection and advances through established state", () => {
  assert.deepEqual(
    rescueDiagnosisWizardProgress({
      targetSelected: false,
      inspectionReady: false,
      reportReady: false,
    }),
    {
      target: "current",
      provider: "pending",
      diagnosis: "pending",
      report: "pending",
    },
  );
  assert.deepEqual(
    rescueDiagnosisWizardProgress({
      targetSelected: true,
      inspectionReady: true,
      reportReady: false,
    }),
    {
      target: "complete",
      provider: "complete",
      diagnosis: "current",
      report: "pending",
    },
  );
  assert.equal(
    rescueDiagnosisWizardProgress({
      targetSelected: true,
      inspectionReady: true,
      reportReady: true,
    }).report,
    "current",
  );
});

function renderWizard(overrides: Partial<RescueDiagnosisWizardProps> = {}) {
  const unexpected = () => assert.fail("render must have no side effects");
  return renderToStaticMarkup(
    createElement(RescueDiagnosisWizard, {
      runtimeReady: true,
      runtimeBlocked: false,
      inventoryReady: true,
      vaultStatusReady: false,
      vaultUnlockEligible: false,
      vaultLabel: "Vault",
      vaultGuidance: "Vault guidance",
      persistentAuditReady: false,
      targetScan: targetScanFixture(),
      targetReady: true,
      targetBusy: false,
      inspectionCurrent: false,
      inspectionBusy: false,
      inspectionBlocked: false,
      providerMode: "offline",
      openAiReady: false,
      providerSelectionDisabled: false,
      inspectDisabled: false,
      objective: "Boot",
      evidence: [],
      openAiPreviewBusy: false,
      status: "",
      busy: false,
      diagnosisDisabled: false,
      diagnosisButtonLabel: "Avvia diagnosi",
      markdownReportError: false,
      onRefreshTargets: unexpected,
      onSelectTarget: unexpected,
      onChooseProvider: unexpected,
      onInspectTarget: unexpected,
      onObjectiveChange: unexpected,
      onPreviewOpenAiContext: unexpected,
      onAcceptOpenAiContext: unexpected,
      onDiagnose: unexpected,
      ...overrides,
    }),
  );
}

test("AI, network and model controls appear at boot alongside independent local inspection", () => {
  const panel = renderToStaticMarkup(
    createElement(RescueConnectionWizard, { contextKey: "" }),
  );
  assert.match(panel, /aria-expanded="true"/);
  assert.match(panel, /id="kernaid-ai"/);
  assert.match(panel, /<textarea/);
  assert.match(panel, /Scheda di rete/);
  assert.match(panel, /Interrompi/);
  assert.match(panel, /massimo 8 secondi/);
  assert.match(panel, /href="#kernaid-inspect">Vai alla diagnosi locale/);
  assert.doesNotMatch(panel, /Nessuna scheda rilevata/);
  assert.match(panel, /Fornitore AI/);
  assert.match(panel, /Chiedi all’AI/);
  assert.match(panel, /href="#kernaid-inspect"/);
  assert.doesNotMatch(panel, /type="checkbox"/);
  const target = renderWizard({ runtimeReady: false, inventoryReady: false });
  assert.match(target, /Candidato 1/);
  assert.match(target, /Candidato 2/);
  const scan = targetScanFixture();
  const provider = renderWizard({
    selectedTarget: {
      apiVersion: scan.apiVersion,
      status: "observe-target-validated",
      scanFingerprint: scan.scanFingerprint,
      target: scan.candidates[0]!,
      claims: selectionClaims(),
    },
  });
  assert.match(
    provider,
    /<button class="rescue-wizard-primary">Ispeziona in sola lettura · Locale/,
  );
  assert.match(provider, /disabled=""><b>OpenAI/);
  assert.match(provider, /Cambia sistema/);
  assert.match(provider, /Report temporaneo/);
});

test("target invalidation remains actionable while cleanup failures block retries", () => {
  const invalid = renderWizard({
    targetScan: undefined,
    inspectionError: new RescueOfflineInspectionError(
      "target-identity-changed",
      false,
      errorClaims(),
      422,
    ),
  });
  assert.match(invalid, /Target cambiato/);
  assert.match(
    invalid,
    /<button class="rescue-wizard-secondary">Ripeti scansione/,
  );
  const blocked = renderWizard({
    inspectionBlocked: true,
    targetScan: undefined,
    inspectionError: new RescueOfflineInspectionError(
      "mount-cleanup-failed",
      false,
      errorClaims(),
      422,
    ),
  });
  assert.match(blocked, /Riavvia KernAid/);
  assert.match(blocked, /disabled="">Ripeti scansione/);
});

test("AI preview accepts the OS corpus plus local health findings and still requires explicit approval", () => {
  for (const count of [0, 1, 2, 3, 4]) {
    const enabled = count >= 1 && count <= 3;
    assert.equal(canPreviewRescueEvidence(count), enabled);
    const scan = targetScanFixture();
    const html = renderWizard({
      selectedTarget: {
        apiVersion: scan.apiVersion,
        status: "observe-target-validated",
        scanFingerprint: scan.scanFingerprint,
        target: scan.candidates[0]!,
        claims: selectionClaims(),
      },
      inspectionCurrent: true,
      providerMode: "openai",
      openAiReady: true,
      evidence: Array(count),
    });
    assert.equal(
      /<button class="rescue-wizard-secondary">Prepara anteprima sicura/.test(
        html,
      ),
      enabled,
    );
    assert.match(html, /disabled="">Avvia diagnosi/);
  }
});

test("same-family Rescue candidates remain visibly distinguishable", () => {
  const scan = targetScanFixture();
  const first = rescueCandidatePresentation(scan, scan.candidates[0]!, 0);
  const second = rescueCandidatePresentation(scan, scan.candidates[1]!, 1);
  assert.match(first.detail, /disk-1\/volume-1/);
  assert.match(first.detail, /NTFS/i);
  assert.match(first.detail, /465 GiB/);
  assert.match(second.detail, /disk-2\/volume-1/);
  assert.match(second.detail, /930 GiB/);
  assert.notEqual(first.detail, second.detail);
});

test("Rescue environment status uses collector identity and success", () => {
  const base = {
    trust: "observed-untrusted" as const,
    output: "fixture",
    success: true,
    truncated: false,
  };
  assert.equal(
    observationStatus("Network", [
      { ...base, collector: "system.hostname" },
      { ...base, collector: "linux.network.links", success: false },
    ]),
    "unavailable",
  );
  assert.equal(
    observationStatus("Storage", [
      { ...base, collector: "linux.block.inventory" },
    ]),
    "observed",
  );
  assert.equal(
    observationStatus("Hardware", [
      { ...base, collector: "linux.hardware.inventory" },
    ]),
    "observed",
  );
  assert.equal(
    observationStatus("Boot", [{ ...base, collector: "linux.network.links" }]),
    "pending",
  );
});

test("a session selection cannot survive a Rescue retarget", () => {
  const scan = targetScanFixture();
  const first = {
    apiVersion: scan.apiVersion,
    status: "observe-target-validated" as const,
    scanFingerprint: scan.scanFingerprint,
    target: scan.candidates[0]!,
    claims: selectionClaims(),
  };
  const second = { ...first, target: scan.candidates[1]! };
  assert.equal(sameRescueSelection(first, first), true);
  assert.equal(sameRescueSelection(first, second), false);
  assert.equal(sameRescueSelection(first, undefined), false);
});

test("inspection presentation exposes only normalized read-only facts", () => {
  const inspection = windowsInspectionFixture();
  const view = rescueInspectionPresentation(inspection);
  assert.equal(view.title, "Windows");
  assert.match(view.detail, /NTFS/u);
  assert.match(view.detail, /installazione confermata/u);
  assert.ok(
    view.facts.some((fact) => /Marker installazione: 6\/6/u.test(fact)),
  );
  assert.ok(
    view.facts.some((fact) => /Marker boot volume Windows: 2\/2/u.test(fact)),
  );
  assert.ok(
    view.facts.some((fact) =>
      /ESP associata: 2\/3 marker osservati/u.test(fact),
    ),
  );
  assert.ok(view.facts.some((fact) => /dirty\/ibernazione/u.test(fact)));
  assert.doesNotMatch(JSON.stringify(view), /scan:|target:|disk-1/u);
});

test("assistant sharing excludes identifiers and requires a completed current inspection", () => {
  const scan = targetScanFixture();
  const selection = {
    apiVersion: scan.apiVersion,
    status: "observe-target-validated" as const,
    scanFingerprint: scan.scanFingerprint,
    target: scan.candidates[0]!,
    claims: selectionClaims(),
  };
  const inspection = windowsInspectionFixture();
  const context = assistantInspectionContext(selection, inspection);
  assert.equal(context?.osFamily, "windows");
  assert.equal(context?.observations.efiBcdPresent, true);
  const current = { context, contextKey: "target:local-only" };
  const provider = {
    surface: "custom",
    baseUrl: "https://example.invalid",
    model: "test",
  };
  const panel = renderToStaticMarkup(
    createElement(RescueConnectionWizard, current),
  );
  assert.match(panel, /Riepilogo Windows/);
  assert.match(panel, /type="checkbox"/);
  assert.doesNotMatch(panel, /checked=""|target:local-only/);
  const consent = assistantConsentBinding(current, provider);
  assert.ok(consent);
  assert.equal(assistantQuestion(current, provider, undefined, ""), undefined);
  const withData = assistantQuestion(current, provider, consent, "");
  assert.deepEqual(withData?.context, context);
  assert.deepEqual(withData?.expectedProvider, provider);
  assert.match(withData!.message, /Analizza/);
  assert.doesNotMatch(JSON.stringify(withData), /target:local-only/);
  assert.deepEqual(
    assistantQuestion(current, provider, undefined, "  Errore  "),
    {
      message: "Errore",
      expectedProvider: provider,
    },
  );
  for (const change of [
    { surface: "other" },
    { baseUrl: "https://other.invalid" },
    { model: "new" },
  ]) {
    assert.equal(
      assistantQuestion(current, { ...provider, ...change }, consent, ""),
      undefined,
    );
  }
  assert.equal(
    assistantQuestion(
      { ...current, contextKey: "changed" },
      provider,
      consent,
      "",
    ),
    undefined,
  );
  assert.equal(
    assistantQuestion(
      {
        ...current,
        context: {
          ...context!,
          installationConfirmed: !context!.installationConfirmed,
        },
      },
      provider,
      consent,
      "",
    ),
    undefined,
  );
  assert.doesNotMatch(
    JSON.stringify(context),
    /scan:|target:|disk-1|limitations|sourceRef/,
  );
  assert.equal(
    assistantInspectionContext(
      { ...selection, target: scan.candidates[1]! },
      inspection,
    ),
    undefined,
  );
  assert.equal(
    assistantInspectionContext(selection, {
      ...inspection,
      claims: { ...inspection.claims, mountCleanupVerified: false },
    }),
    undefined,
  );
  assert.equal(assistantInspectionContext(undefined, inspection), undefined);
});

test("stale inspection responses cannot survive an epoch change or retarget", () => {
  const scan = targetScanFixture();
  const selection = {
    apiVersion: scan.apiVersion,
    status: "observe-target-validated" as const,
    scanFingerprint: scan.scanFingerprint,
    target: scan.candidates[0]!,
    claims: selectionClaims(),
  };
  const inspection = windowsInspectionFixture();
  assert.equal(sameRescueInspection(selection, inspection), true);
  assert.equal(
    rescueInspectionResponseCurrent(4, 4, selection, inspection),
    true,
  );
  assert.equal(
    rescueInspectionResponseCurrent(4, 5, selection, inspection),
    false,
  );
  assert.equal(
    rescueInspectionResponseCurrent(
      4,
      4,
      { ...selection, target: scan.candidates[1]! },
      inspection,
    ),
    false,
  );
});

test("the inspection latch rejects a second synchronous privileged operation", () => {
  const latch = { current: false };
  assert.equal(tryStartRescueInspection(latch), true);
  assert.equal(tryStartRescueInspection(latch), false);
  finishRescueInspection(latch);
  assert.equal(tryStartRescueInspection(latch), true);
  finishRescueInspection(latch);
});

test("typed unsupported and cleanup failures have fixed local guidance", () => {
  const encrypted = new RescueOfflineInspectionError(
    "unsupported-encrypted-storage",
    false,
    errorClaims(),
    422,
  );
  const encryptedView = rescueInspectionErrorPresentation(encrypted);
  assert.equal(encryptedView.severity, "unsupported");
  assert.match(encryptedView.title, /cifrato/u);
  assert.match(encryptedView.action, /credenziali del proprietario/u);

  for (const code of [
    "unsupported-apple-filesystem",
    "unsupported-complex-storage",
  ] as const)
    assert.equal(
      rescueInspectionErrorPresentation(
        new RescueOfflineInspectionError(code, false, errorClaims(), 422),
      ).severity,
      "unsupported",
    );

  const stale = new RescueOfflineInspectionError(
    "target-identity-changed",
    true,
    errorClaims(),
    409,
  );
  assert.equal(rescueInspectionNeedsRescan(stale), true);
  assert.equal(
    rescueInspectionNeedsRescan(
      new RescueOfflineInspectionError(
        "target-already-mounted",
        true,
        errorClaims(),
        409,
      ),
    ),
    true,
  );
  assert.equal(
    rescueInspectionNeedsRescan(
      new RescueOfflineInspectionError(
        "associated-efi-already-mounted",
        true,
        errorClaims(),
        409,
      ),
    ),
    true,
  );

  const cleanup = new RescueOfflineInspectionError(
    "inspection-failed",
    false,
    errorClaims({
      mountOperationAttempted: true,
      mountOperationPerformed: true,
    }),
    503,
  );
  assert.equal(rescueInspectionRequiresRestart(cleanup), true);
  assert.equal(rescueInspectionErrorPresentation(cleanup).severity, "blocked");
  assert.match(rescueInspectionErrorPresentation(cleanup).action, /Riavvia/u);
});

test("a stale cleanup failure still requires a Rescue restart", () => {
  const cleanup = new RescueOfflineInspectionError(
    "inspection-failed",
    false,
    errorClaims({
      mountOperationAttempted: true,
      mountOperationPerformed: true,
    }),
    503,
  );
  assert.deepEqual(rescueInspectionFailureDisposition(7, 8, cleanup), {
    current: false,
    requiresRestart: true,
  });
});

test("byte formatting is bounded and human-readable", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(1024 ** 3), "1.0 GiB");
  assert.equal(formatBytes(-1), "dimensione non valida");
});

function targetScanFixture() {
  const firstDiskId = `disk:${"a".repeat(64)}`;
  const secondDiskId = `disk:${"b".repeat(64)}`;
  const volume = (disk: number, sizeBytes: number) => ({
    ref: `disk-${disk}/volume-1`,
    parentRef: `disk-${disk}`,
    kind: "partition" as const,
    sizeBytes,
    filesystem: "ntfs",
    mediaReadOnly: false,
    mounted: false,
    encrypted: false,
  });
  const disks = [
    {
      id: firstDiskId,
      ref: "disk-1",
      sizeBytes: 500_000_000_000,
      transport: "nvme",
      partitionTable: "gpt",
      mediaReadOnly: false,
      removable: false,
      mounted: false,
      selectionEligible: true,
      exclusionReasons: [],
      volumes: [volume(1, 499_000_000_000)],
    },
    {
      id: secondDiskId,
      ref: "disk-2",
      sizeBytes: 1_000_000_000_000,
      transport: "sata",
      partitionTable: "gpt",
      mediaReadOnly: false,
      removable: false,
      mounted: false,
      selectionEligible: true,
      exclusionReasons: [],
      volumes: [volume(2, 999_000_000_000)],
    },
  ];
  const candidate = (disk: number, diskId: string, digest: string) => ({
    targetId: `target:${digest.repeat(64)}`,
    sourceRef: `disk-${disk}/volume-1`,
    diskId,
    osFamilyHint: "windows" as const,
    confidence: "low" as const,
    status: "unverified-installation-candidate" as const,
    detectionBasis: ["ntfs-filesystem-signature"],
    requiresUnlock: false,
    inspectionMode: "metadata-only-no-mount" as const,
    selectionEligible: true as const,
  });
  return {
    apiVersion: "kernaid.dev/rescue-targets/v1alpha1" as const,
    mode: "observe-r0" as const,
    trust: "observed-untrusted" as const,
    scanFingerprint: `scan:${"c".repeat(64)}`,
    identifierScope: "ephemeral-rescue-boot" as const,
    disks,
    candidates: [
      candidate(1, firstDiskId, "d"),
      candidate(2, secondDiskId, "e"),
    ],
    claims: {
      ...selectionClaims(),
      rawDeviceIdentifiersReturned: false as const,
    },
    limitations: ["os-family-is-only-a-low-confidence-metadata-hint"],
  };
}

function selectionClaims() {
  return {
    installedOsConfirmed: false as const,
    filesystemContentInspected: false as const,
    mountOperationPerformed: false as const,
    mutationPerformed: false as const,
  };
}

function errorClaims(overrides: Record<string, boolean> = {}) {
  return {
    installedOsConfirmed: false,
    filesystemContentInspected: false,
    mountOperationAttempted: false,
    mountOperationPerformed: false,
    mountCleanupVerified: false,
    autoUnlockAttempted: false as const,
    mutationPerformed: false as const,
    diagnosisProduced: false as const,
    repairAttempted: false as const,
    ...overrides,
  };
}

function windowsInspectionFixture() {
  const scan = targetScanFixture();
  const target = scan.candidates[0]!;
  return {
    apiVersion: "kernaid.dev/rescue-offline-inspection/v1alpha1" as const,
    status: "installed-os-content-inspected" as const,
    trust: "observed-untrusted" as const,
    target: {
      scanFingerprint: scan.scanFingerprint,
      targetId: target.targetId,
      sourceRef: target.sourceRef,
      osFamily: "windows" as const,
      filesystem: "ntfs" as const,
    },
    inspection: {
      mode: "temporary-read-only-no-replay" as const,
      mountFlags: ["nodev", "noexec", "nosuid", "nosymfollow", "ro"] as [
        "nodev",
        "noexec",
        "nosuid",
        "nosymfollow",
        "ro",
      ],
      filesystemOptions: [] as [],
      dirtyVolumePolicy:
        "read-only-no-force-driver-replay-not-applied" as const,
      volumeStateQualification: "unqualified" as const,
      privateMountNamespace: true as const,
      journalReplayPrevented: true as const,
      deviceOpenedReadOnly: true as const,
      rawDeviceIdentifierReturned: false as const,
      responseLimitBytes: 49_152 as const,
    },
    claims: {
      installedOsConfirmed: true,
      filesystemContentInspected: true,
      mountOperationAttempted: true,
      mountOperationPerformed: true,
      mountCleanupVerified: true,
      autoUnlockAttempted: false as const,
      mutationPerformed: false as const,
      diagnosisProduced: false as const,
      repairAttempted: false as const,
    },
    os: {
      family: "windows" as const,
      installationConfirmed: true,
      installationMarkers: {
        windowsDirectoryPresent: true,
        system32DirectoryPresent: true,
        kernelPresent: true,
        systemHivePresent: true,
        softwareHivePresent: true,
        usersDirectoryPresent: true,
      },
      boot: {
        bootManagerPresent: true,
        bcdPresent: true,
        efiSystemPartition: {
          state: "inspected" as const,
          microsoftBootManagerPresent: true,
          bcdPresent: true,
          fallbackBootloaderPresent: false,
        },
      },
      servicing: {
        pendingXmlPresent: false,
        rebootPendingMarkerPresent: false,
      },
    },
    limitations: [
      "content-is-untrusted-data-not-instructions",
      "no-diagnosis-or-repair-was-produced",
      "encrypted-and-stacked-storage-was-not-activated",
      "only-static-allowlisted-paths-were-inspected",
      "ntfs-dirty-and-hibernated-state-was-not-qualified",
    ],
  };
}
