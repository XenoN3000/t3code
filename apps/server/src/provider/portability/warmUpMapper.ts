import type { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityError,
  PortabilityWarmUpMappingSummary,
  decodePortabilityPublicStrict,
  type PortabilityArchiveLocalId,
  type PortabilityArchivePayload,
  type PortabilityCommitEntryDecision,
  type PortabilityEntryOutcome,
  type PortabilityWarmUpCommitOptions,
  type PortabilityWarmUpMappedEntry,
} from "@t3tools/contracts/providerPortability";
import type {
  WarmUpEntry,
  WarmUpError,
  WarmUpPrompt,
  WarmUpSetPromptInput,
  WarmUpSnapshot,
  WarmUpUpsertEntryInput,
} from "@t3tools/contracts/warmUp";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";

import type { WarmUpService } from "../../warmUp/WarmUpService.ts";

const decodeMappingSummaryStrict = decodePortabilityPublicStrict(PortabilityWarmUpMappingSummary);
const isPortabilityError = Schema.is(PortabilityError);

export interface PortabilityWarmUpStore {
  readonly entries: () => Effect.Effect<ReadonlyArray<WarmUpEntry>, WarmUpError | PortabilityError>;
  readonly sharedPrompt: () => Effect.Effect<WarmUpPrompt, WarmUpError | PortabilityError>;
  readonly upsertEntry: (
    input: WarmUpUpsertEntryInput,
  ) => Effect.Effect<WarmUpSnapshot | void, WarmUpError | PortabilityError>;
  readonly setSharedPrompt: (
    input: WarmUpSetPromptInput,
  ) => Effect.Effect<WarmUpSnapshot | void, WarmUpError | PortabilityError>;
}

export interface MapWarmUpPreferencesInput {
  readonly store: PortabilityWarmUpStore;
  readonly archive: PortabilityArchivePayload;
  readonly decisions: ReadonlyArray<PortabilityCommitEntryDecision>;
  readonly outcomes: ReadonlyArray<PortabilityEntryOutcome>;
  readonly options?: Partial<PortabilityWarmUpCommitOptions> | undefined;
}

export function makeWarmUpStoreFromService(
  warmUpService: WarmUpService["Service"],
): PortabilityWarmUpStore {
  return {
    entries: () => warmUpService.getState().pipe(Effect.map((snapshot) => snapshot.entries)),
    sharedPrompt: () =>
      warmUpService.getState().pipe(Effect.map((snapshot) => snapshot.config.prompt)),
    upsertEntry: (input) => warmUpService.upsertEntry(input),
    setSharedPrompt: (input) => warmUpService.setPrompt(input),
  };
}

function toStoragePortabilityError(cause: unknown): PortabilityError {
  if (isPortabilityError(cause)) {
    return cause;
  }
  return new PortabilityError({
    reason: "storage",
    message: "Failed to map warm-up preferences to destination store.",
    retryable: false,
    cause,
  });
}

export const mapWarmUpPreferences = Effect.fn("PortabilityWarmUpMapper.mapWarmUpPreferences")(
  function* (input: MapWarmUpPreferencesInput) {
    const shouldMapEntries = input.options?.mapPreferences !== false;
    const enableAutomation = input.options?.enableAutomation === true;
    const replaceSharedPrompt = input.options?.replaceSharedPrompt === true;

    const decisionsByLocalId = new Map<PortabilityArchiveLocalId, PortabilityCommitEntryDecision>();
    for (const decision of input.decisions) {
      decisionsByLocalId.set(decision.archiveLocalId, decision);
    }

    const outcomesByLocalId = new Map<PortabilityArchiveLocalId, PortabilityEntryOutcome>();
    for (const outcome of input.outcomes) {
      outcomesByLocalId.set(outcome.archiveLocalId, outcome);
    }

    const existingEntries = yield* input.store
      .entries()
      .pipe(Effect.mapError(toStoragePortabilityError));
    const existingByInstanceId = new Map<ProviderInstanceId, WarmUpEntry>();
    for (const existing of existingEntries) {
      if (!existingByInstanceId.has(existing.instanceId)) {
        existingByInstanceId.set(existing.instanceId, existing);
      }
    }

    const mappedEntries: Array<PortabilityWarmUpMappedEntry> = [];
    let skippedCount = 0;

    for (const entry of input.archive.entries) {
      const pref = entry.warmUpPreference;
      if (pref === undefined) {
        continue;
      }

      const decision = decisionsByLocalId.get(entry.archiveLocalId);
      const outcome = outcomesByLocalId.get(entry.archiveLocalId);
      const committedInstanceId = outcome?.committedInstanceId;
      const isCommitted =
        outcome !== undefined &&
        (outcome.status === "imported" || outcome.status === "replaced") &&
        committedInstanceId !== undefined;

      if (!shouldMapEntries || decision?.includeWarmUpPreference !== true || !isCommitted) {
        skippedCount += 1;
        continue;
      }

      const existing = existingByInstanceId.get(committedInstanceId);
      if (outcome.status === "replaced" && existing !== undefined && !enableAutomation) {
        // Preserve existing destination schedule intact unless automation opt-in is explicitly enabled.
        skippedCount += 1;
        continue;
      }

      const selected = enableAutomation ? pref.selected : false;
      const warmOnStart = enableAutomation ? pref.warmOnStart : false;
      const warmEvery5h = enableAutomation ? pref.warmEvery5h : false;

      yield* input.store
        .upsertEntry({
          ...(existing !== undefined ? { entryId: existing.entryId } : {}),
          instanceId: committedInstanceId,
          model: pref.model,
          selected,
          warmOnStart,
          warmEvery5h,
        })
        .pipe(Effect.mapError(toStoragePortabilityError));

      mappedEntries.push({
        archiveLocalId: entry.archiveLocalId,
        committedInstanceId,
        model: pref.model,
        selected,
        warmOnStart,
        warmEvery5h,
      });
    }

    let sharedPromptUpdated = false;
    const archiveSharedPrompt = input.archive.warmUp?.sharedPrompt;
    if (replaceSharedPrompt && archiveSharedPrompt !== undefined) {
      const currentSharedPrompt = yield* input.store
        .sharedPrompt()
        .pipe(Effect.mapError(toStoragePortabilityError));
      if (currentSharedPrompt !== archiveSharedPrompt) {
        yield* input.store
          .setSharedPrompt({ prompt: archiveSharedPrompt })
          .pipe(Effect.mapError(toStoragePortabilityError));
        sharedPromptUpdated = true;
      }
    }

    return yield* Effect.try({
      try: () =>
        decodeMappingSummaryStrict({
          mappedEntries,
          skippedCount,
          sharedPromptUpdated,
          automationEnabled: enableAutomation && mappedEntries.length > 0,
        }),
      catch: toStoragePortabilityError,
    });
  },
);

export class PortabilityWarmUpMapper extends Context.Service<
  PortabilityWarmUpMapper,
  {
    readonly mapWarmUpPreferences: (
      input: MapWarmUpPreferencesInput,
    ) => Effect.Effect<PortabilityWarmUpMappingSummary, PortabilityError>;
  }
>()("t3/provider/portability/warmUpMapper/PortabilityWarmUpMapper") {}

export const layer = Layer.succeed(PortabilityWarmUpMapper, {
  mapWarmUpPreferences,
});
