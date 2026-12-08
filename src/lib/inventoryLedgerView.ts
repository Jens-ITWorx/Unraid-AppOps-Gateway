export type InventoryLedgerState = "aligned" | "stale_snapshot" | "partial";
export type InventoryLedgerTone = "success" | "warning" | "info";

export interface InventoryLedgerPosture {
  state: InventoryLedgerState;
  tone: InventoryLedgerTone;
  title: string;
  message: string;
  liveContainerCountLabel: string;
  reviewRecordCountLabel: string;
  latestRunCountLabel: string;
}

export interface InventoryLedgerInput {
  liveContainerCount: number | null;
  reviewRecordCount: number;
  latestRunContainersFound?: number | null;
  liveError?: string | null;
}

const formatCount = (value: number | null | undefined, fallback: string): string => (
  typeof value === "number" ? String(value) : fallback
);

export const buildInventoryLedgerPosture = (input: InventoryLedgerInput): InventoryLedgerPosture => {
  const latestRunContainersFound = input.latestRunContainersFound ?? null;
  const liveCountKnown = typeof input.liveContainerCount === "number";
  const title = "Inventory reviewledger";
  const liveContainerCountLabel = liveCountKnown ? `${input.liveContainerCount} live` : "live onbekend";
  const reviewRecordCountLabel = `${input.reviewRecordCount} review records`;
  const latestRunCountLabel = `${formatCount(latestRunContainersFound, "-")} laatste run`;

  if (!liveCountKnown) {
    return {
      state: "partial",
      tone: "info",
      title,
      liveContainerCountLabel,
      reviewRecordCountLabel,
      latestRunCountLabel,
      message: input.liveError
        ? "Live runtime vergelijking kon niet laden. Inventory blijft bruikbaar als reviewledger; open Containers voor de actuele runtime zodra de read hersteld is."
        : "Live runtime vergelijking wordt nog geladen. Inventory blijft bruikbaar als reviewledger; Containers is de actuele runtimebron.",
    };
  }

  if (input.liveContainerCount !== input.reviewRecordCount) {
    return {
      state: "stale_snapshot",
      tone: "warning",
      title,
      liveContainerCountLabel,
      reviewRecordCountLabel,
      latestRunCountLabel,
      message: "Inventory is een reviewledger met discoveryhistoriek, geen live containerlijst. Run Discovery om de snapshot te verversen; gebruik Containers voor actuele runtime, CPU/RAM en state.",
    };
  }

  return {
    state: "aligned",
    tone: "success",
    title,
    liveContainerCountLabel,
    reviewRecordCountLabel,
    latestRunCountLabel,
    message: "Inventory en live Containers zijn aligned op aantallen. Gebruik Inventory voor review/import/drift en Containers voor actuele runtime-operaties.",
  };
};
