// These summaries are for the local technician. Keep them out of provider
// prompts, immutable P0 evidence and signed reports.
function invalid(): never {
  throw new Error("Esito dei controlli macOS non valido.");
}

function count(value: unknown, maximum: number): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > maximum
  )
    invalid();
  return value;
}

function network(value: unknown): string {
  switch (value) {
    case "no-interface":
      return "nessuna interfaccia attiva";
    case "no-route":
      return "percorso predefinito assente";
    case "no-dns":
      return "nessun server DNS";
    case "configured":
      return "configurazione presente, accesso a Internet non verificato";
    default:
      return invalid();
  }
}

function supply(value: unknown): string {
  switch (value) {
    case "ac":
      return "Alimentazione da rete elettrica";
    case "battery":
      return "Alimentazione a batteria";
    case "ups":
      return "Alimentazione da gruppo di continuità";
    default:
      return invalid();
  }
}

const available = new Set([
  "power",
  "memory",
  "network",
  "user-services",
  "snapshots",
]);

export function macosSelection(tools: readonly string[]): Set<string> {
  const selected = new Set(tools);
  if (
    !Array.isArray(tools) ||
    tools.length < 1 ||
    tools.length > 3 ||
    selected.size !== tools.length ||
    tools.some((tool) => !available.has(tool))
  )
    invalid();
  return selected;
}

export function parseMacosChecks(
  input: unknown,
  selected?: ReadonlySet<string>,
): string[] {
  if (!Array.isArray(input) || input.length === 0 || input.length > 5)
    invalid();
  const seen = new Set<string>();
  const messages = input.map((value: unknown) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
    const item = value as Record<string, unknown>;
    if (typeof item.tool !== "string" || seen.has(item.tool)) invalid();
    seen.add(item.tool);
    function fields(...names: string[]) {
      if (
        Object.keys(item).length !== names.length + 1 ||
        !Object.hasOwn(item, "tool") ||
        names.some((name) => !Object.hasOwn(item, name))
      )
        invalid();
    }
    const unavailable = "seconda misura non disponibile";
    switch (item.tool) {
      case "smart-failure":
      case "storage-unavailable":
        fields();
        if (input.length !== 1) invalid();
        return item.tool === "smart-failure"
          ? "SMART segnala un guasto. Controlli aggiuntivi sospesi per proteggere i dati."
          : "Stato dei dischi non disponibile. Controlli aggiuntivi sospesi.";
      case "power":
        fields("source", "percent");
        if (item.source === null) {
          if (item.percent !== null) invalid();
          return "Alimentazione non rilevata.";
        }
        return (
          supply(item.source) +
          (item.percent === null
            ? "."
            : `, batteria al ${count(item.percent, 100)}%.`)
        );
      case "memory":
        fields("swapOutPages");
        return item.swapOutPages === null
          ? "Variazione dello swap non misurabile."
          : `Pagine trasferite in swap tra le due letture della memoria — ${count(item.swapOutPages, 4294967295)}.`;
      case "network":
        fields("before", "after");
        if (!selected && item.before === "configured") invalid();
        return `Rete — ${network(item.before)} → ${item.after === null ? unavailable : network(item.after)}.`;
      case "user-services":
        fields("before", "after");
        if (!selected && item.before === 0) invalid();
        return `Servizi utente con ultimo codice di uscita diverso da zero — ${count(item.before, 4096)} → ${item.after === null ? unavailable : count(item.after, 4096)}.`;
      case "snapshots":
        fields("before", "after");
        return `${selected ? "" : "Spazio APFS ridotto. "}Istantanee locali — ${count(item.before, 100000)} → ${item.after === null ? unavailable : count(item.after, 100000)}.`;
      default:
        return invalid();
    }
  });
  if (!seen.has("smart-failure") && !seen.has("storage-unavailable")) {
    if (selected) {
      if (
        seen.size !== selected.size ||
        [...seen].some((tool) => !selected.has(tool))
      )
        invalid();
    } else if (!seen.has("power") || !seen.has("memory")) invalid();
  }
  return messages;
}
