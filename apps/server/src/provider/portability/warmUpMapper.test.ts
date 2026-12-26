import { assert, describe, it } from "@effect/vitest";
import * as Effect from "effect/Effect";

import { EnvironmentId, IsoDateTime, NonNegativeInt } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityWarmUpMappingSummary,
  T3_ACCOUNTS_FORMAT_VERSION,
  decodePortabilityPublicStrict,
  type PortabilityCommitEntryDecision,
  type PortabilityEntryOutcome,
} from "@t3tools/contracts/providerPortability";
import {
  WarmUpEntryId,
  WarmUpPrompt,
  type WarmUpEntry,
  type WarmUpSnapshot,
} from "@t3tools/contracts/warmUp";

import {
  PortabilityWarmUpMapper,
  layer as warmUpMapperLayer,
  mapWarmUpPreferences,
  type PortabilityWarmUpStore,
} from "./warmUpMapper.ts";

const decodeSummaryStrict = decodePortabilityPublicStrict(PortabilityWarmUpMappingSummary);

const DRIVER_CLAUDE = ProviderDriverKind.make("claudeCode");
const DRIVER_CODEX = ProviderDriverKind.make("codex");
const DRIVER_GEMINI = ProviderDriverKind.make("gemini");

const LOCAL_IMPORTED = PortabilityArchiveLocalId.make("local-imported-1");
const LOCAL_REPLACED = PortabilityArchiveLocalId.make("local-replaced-1");
const LOCAL_SKIPPED = PortabilityArchiveLocalId.make("local-skipped-1");
const LOCAL_FAILED = PortabilityArchiveLocalId.make("local-failed-1");
const LOCAL_HANDOFF = PortabilityArchiveLocalId.make("local-handoff-1");
const LOCAL_DISABLED = PortabilityArchiveLocalId.make("local-disabled-1");
const LOCAL_EXPIRED = PortabilityArchiveLocalId.make("local-expired-1");
const LOCAL_OPTED_OUT = PortabilityArchiveLocalId.make("local-opted-out-1");

const DEST_IMPORTED_ID = ProviderInstanceId.make("dest-imported-instance-1");
const DEST_REPLACED_ID = ProviderInstanceId.make("dest-replaced-instance-1");
const DEST_UNRELATED_ID = ProviderInstanceId.make("dest-unrelated-instance-1");
const HOST_INSTANCE_ID = ProviderInstanceId.make("host-linked-instance-1");
const HOST_ENV_ID = EnvironmentId.make("env-host-1");

const NOW_ISO = IsoDateTime.make("2026-12-26T10:00:00.000Z");
const PRIOR_RUN_ISO = IsoDateTime.make("2026-12-25T08:00:00.000Z");
const PRIOR_NEXT_ISO = IsoDateTime.make("2026-12-26T13:00:00.000Z");

interface PersistedWarmUpState {
  sharedPrompt: WarmUpPrompt;
  entries: Array<WarmUpEntry>;
  nextId: number;
}

function createPersistedWarmUpStore(state: PersistedWarmUpState): PortabilityWarmUpStore {
  const snapshot = (): WarmUpSnapshot => ({
    config: {
      prompt: state.sharedPrompt,
      updatedAt: NOW_ISO,
    },
    entries: state.entries.map((entry) => ({ ...entry })),
  });

  return {
    entries: () => Effect.sync(() => state.entries.map((entry) => ({ ...entry }))),
    sharedPrompt: () => Effect.sync(() => state.sharedPrompt),
    upsertEntry: (input) =>
      Effect.sync(() => {
        const existingIndex =
          input.entryId === undefined
            ? -1
            : state.entries.findIndex((entry) => entry.entryId === input.entryId);

        if (existingIndex >= 0) {
          const existing = state.entries[existingIndex]!;
          const updated: WarmUpEntry = {
            ...existing,
            instanceId: input.instanceId,
            model: input.model ?? existing.model,
            selected: input.selected ?? existing.selected,
            warmOnStart: input.warmOnStart ?? existing.warmOnStart,
            warmEvery5h: input.warmEvery5h ?? existing.warmEvery5h,
            updatedAt: NOW_ISO,
          };
          state.entries[existingIndex] = updated;
          return snapshot();
        }

        const entryId = WarmUpEntryId.make(`warmup:persisted-${state.nextId}`);
        state.nextId += 1;
        const sortOrder = NonNegativeInt.make(
          state.entries.reduce((max, entry) => Math.max(max, entry.sortOrder), -1) + 1,
        );
        const created: WarmUpEntry = {
          entryId,
          instanceId: input.instanceId,
          model: input.model ?? "claude-sonnet-4-5",
          selected: input.selected ?? false,
          warmOnStart: input.warmOnStart ?? false,
          warmEvery5h: input.warmEvery5h ?? false,
          sortOrder,
          lastRunAt: null,
          lastSuccessAt: null,
          lastStatus: "idle",
          lastError: null,
          nextRunAt: null,
          consecutiveFailures: NonNegativeInt.make(0),
          createdAt: NOW_ISO,
          updatedAt: NOW_ISO,
        };
        state.entries.push(created);
        return snapshot();
      }),
    setSharedPrompt: (input) =>
      Effect.sync(() => {
        state.sharedPrompt = input.prompt;
        return snapshot();
      }),
  };
}

function makeInitialPersistedState(): PersistedWarmUpState {
  return {
    sharedPrompt: WarmUpPrompt.make("destination existing prompt"),
    nextId: 10,
    entries: [
      {
        entryId: WarmUpEntryId.make("warmup:existing-replaced"),
        instanceId: DEST_REPLACED_ID,
        model: "claude-3-7-sonnet",
        selected: true,
        warmOnStart: true,
        warmEvery5h: true,
        sortOrder: NonNegativeInt.make(0),
        lastRunAt: PRIOR_RUN_ISO,
        lastSuccessAt: PRIOR_RUN_ISO,
        lastStatus: "succeeded",
        lastError: null,
        nextRunAt: PRIOR_NEXT_ISO,
        consecutiveFailures: NonNegativeInt.make(0),
        createdAt: PRIOR_RUN_ISO,
        updatedAt: PRIOR_RUN_ISO,
      },
      {
        entryId: WarmUpEntryId.make("warmup:existing-unrelated"),
        instanceId: DEST_UNRELATED_ID,
        model: "gpt-4.1",
        selected: true,
        warmOnStart: false,
        warmEvery5h: true,
        sortOrder: NonNegativeInt.make(1),
        lastRunAt: PRIOR_RUN_ISO,
        lastSuccessAt: PRIOR_RUN_ISO,
        lastStatus: "succeeded",
        lastError: null,
        nextRunAt: PRIOR_NEXT_ISO,
        consecutiveFailures: NonNegativeInt.make(0),
        createdAt: PRIOR_RUN_ISO,
        updatedAt: PRIOR_RUN_ISO,
      },
      {
        entryId: WarmUpEntryId.make("warmup:host-linked"),
        instanceId: HOST_INSTANCE_ID,
        model: "gemini-2.5-pro",
        selected: true,
        warmOnStart: true,
        warmEvery5h: true,
        sortOrder: NonNegativeInt.make(2),
        lastRunAt: PRIOR_RUN_ISO,
        lastSuccessAt: PRIOR_RUN_ISO,
        lastStatus: "succeeded",
        lastError: null,
        nextRunAt: PRIOR_NEXT_ISO,
        consecutiveFailures: NonNegativeInt.make(0),
        createdAt: PRIOR_RUN_ISO,
        updatedAt: PRIOR_RUN_ISO,
      },
    ],
  };
}

function makeTestArchive(): PortabilityArchivePayload {
  return {
    version: T3_ACCOUNTS_FORMAT_VERSION,
    exportedAt: NOW_ISO,
    warmUp: {
      sharedPrompt: WarmUpPrompt.make("imported archive shared prompt"),
    },
    entries: [
      {
        archiveLocalId: LOCAL_IMPORTED,
        driver: DRIVER_CLAUDE,
        credentialOwner: "t3",
        settings: { displayName: "Imported Claude", enabled: true },
        warmUpPreference: {
          model: "claude-sonnet-4-5",
          selected: true,
          warmOnStart: true,
          warmEvery5h: true,
          sortOrder: NonNegativeInt.make(0),
        },
      },
      {
        archiveLocalId: LOCAL_REPLACED,
        driver: DRIVER_CLAUDE,
        credentialOwner: "t3",
        settings: { displayName: "Replaced Claude", enabled: true },
        warmUpPreference: {
          model: "claude-opus-4-1",
          selected: false,
          warmOnStart: false,
          warmEvery5h: true,
          sortOrder: NonNegativeInt.make(1),
        },
      },
      {
        archiveLocalId: LOCAL_SKIPPED,
        driver: DRIVER_CODEX,
        credentialOwner: "t3",
        settings: { displayName: "Skipped Codex", enabled: true },
        warmUpPreference: {
          model: "gpt-5",
          selected: true,
          warmOnStart: true,
          warmEvery5h: true,
        },
      },
      {
        archiveLocalId: LOCAL_FAILED,
        driver: DRIVER_GEMINI,
        credentialOwner: "t3",
        settings: { displayName: "Failed Gemini", enabled: true },
        warmUpPreference: {
          model: "gemini-2.5-pro",
          selected: true,
          warmOnStart: false,
          warmEvery5h: true,
        },
      },
      {
        archiveLocalId: LOCAL_HANDOFF,
        driver: DRIVER_GEMINI,
        credentialOwner: "none",
        settings: { displayName: "Linked Host Gemini", enabled: true },
        linkedAccountHint: {
          hostEnvironmentId: HOST_ENV_ID,
          accountHint: "host@example.com",
          sourceInstanceId: HOST_INSTANCE_ID,
          suggestedModes: ["host"],
        },
        warmUpPreference: {
          model: "gemini-2.5-flash",
          selected: true,
          warmOnStart: true,
          warmEvery5h: true,
        },
      },
      {
        archiveLocalId: LOCAL_DISABLED,
        driver: DRIVER_CODEX,
        credentialOwner: "none",
        settings: { displayName: "Disabled Config Only", enabled: false },
        warmUpPreference: {
          model: "gpt-5-mini",
          selected: true,
          warmOnStart: true,
          warmEvery5h: false,
        },
      },
      {
        archiveLocalId: LOCAL_EXPIRED,
        driver: DRIVER_CLAUDE,
        credentialOwner: "t3",
        settings: { displayName: "Expired Account", enabled: true },
        warmUpPreference: {
          model: "claude-haiku-4-5",
          selected: true,
          warmOnStart: true,
          warmEvery5h: true,
        },
      },
      {
        archiveLocalId: LOCAL_OPTED_OUT,
        driver: DRIVER_CODEX,
        credentialOwner: "t3",
        settings: { displayName: "Opted Out Entry", enabled: true },
        warmUpPreference: {
          model: "gpt-5",
          selected: true,
          warmOnStart: true,
          warmEvery5h: true,
        },
      },
    ],
  };
}

function makeDecisions(): ReadonlyArray<PortabilityCommitEntryDecision> {
  return [
    {
      archiveLocalId: LOCAL_IMPORTED,
      resolution: "import_as_new",
      allowDisabledConfigOnly: false,
      approvedEndpointOrigins: [],
      approvedVaultReferences: [],
      includeWarmUpPreference: true,
    },
    {
      archiveLocalId: LOCAL_REPLACED,
      resolution: "replace",
      targetInstanceId: DEST_REPLACED_ID,
      allowDisabledConfigOnly: false,
      approvedEndpointOrigins: [],
      approvedVaultReferences: [],
      includeWarmUpPreference: true,
    },
    {
      archiveLocalId: LOCAL_SKIPPED,
      resolution: "skip",
      allowDisabledConfigOnly: false,
      approvedEndpointOrigins: [],
      approvedVaultReferences: [],
      includeWarmUpPreference: true,
    },
    {
      archiveLocalId: LOCAL_FAILED,
      resolution: "import_as_new",
      allowDisabledConfigOnly: false,
      approvedEndpointOrigins: [],
      approvedVaultReferences: [],
      includeWarmUpPreference: true,
    },
    {
      archiveLocalId: LOCAL_HANDOFF,
      resolution: "skip",
      allowDisabledConfigOnly: false,
      approvedEndpointOrigins: [],
      approvedVaultReferences: [],
      includeWarmUpPreference: true,
    },
    {
      archiveLocalId: LOCAL_DISABLED,
      resolution: "import_as_new",
      allowDisabledConfigOnly: true,
      approvedEndpointOrigins: [],
      approvedVaultReferences: [],
      includeWarmUpPreference: true,
    },
    {
      archiveLocalId: LOCAL_EXPIRED,
      resolution: "import_as_new",
      allowDisabledConfigOnly: false,
      approvedEndpointOrigins: [],
      approvedVaultReferences: [],
      includeWarmUpPreference: true,
    },
    {
      archiveLocalId: LOCAL_OPTED_OUT,
      resolution: "import_as_new",
      allowDisabledConfigOnly: false,
      approvedEndpointOrigins: [],
      approvedVaultReferences: [],
      includeWarmUpPreference: false,
    },
  ];
}

function makeOutcomes(): ReadonlyArray<PortabilityEntryOutcome> {
  return [
    {
      archiveLocalId: LOCAL_IMPORTED,
      driver: DRIVER_CLAUDE,
      status: "imported",
      resolution: "import_as_new",
      committedInstanceId: DEST_IMPORTED_ID,
      verificationStatus: "verified",
      recoveryState: "complete",
      reasons: [],
      fallbackAlternatives: [],
    },
    {
      archiveLocalId: LOCAL_REPLACED,
      driver: DRIVER_CLAUDE,
      status: "replaced",
      resolution: "replace",
      committedInstanceId: DEST_REPLACED_ID,
      verificationStatus: "verified",
      recoveryState: "complete",
      reasons: [],
      fallbackAlternatives: [],
    },
    {
      archiveLocalId: LOCAL_SKIPPED,
      driver: DRIVER_CODEX,
      status: "skipped",
      resolution: "skip",
      verificationStatus: "not_applicable",
      recoveryState: "complete",
      reasons: [],
      fallbackAlternatives: [],
    },
    {
      archiveLocalId: LOCAL_FAILED,
      driver: DRIVER_GEMINI,
      status: "failed",
      resolution: "import_as_new",
      verificationStatus: "unverified",
      recoveryState: "complete",
      reasons: [],
      fallbackAlternatives: [],
    },
    {
      archiveLocalId: LOCAL_HANDOFF,
      driver: DRIVER_GEMINI,
      status: "handoff_required",
      resolution: "skip",
      verificationStatus: "not_applicable",
      recoveryState: "requires_user_action",
      reasons: [],
      fallbackAlternatives: [],
    },
    {
      archiveLocalId: LOCAL_DISABLED,
      driver: DRIVER_CODEX,
      status: "disabled_config_only",
      resolution: "import_as_new",
      committedInstanceId: ProviderInstanceId.make("dest-disabled-only"),
      verificationStatus: "not_applicable",
      recoveryState: "complete",
      reasons: [],
      fallbackAlternatives: [],
    },
    {
      archiveLocalId: LOCAL_EXPIRED,
      driver: DRIVER_CLAUDE,
      status: "expired",
      resolution: "import_as_new",
      verificationStatus: "expired",
      recoveryState: "complete",
      reasons: [],
      fallbackAlternatives: [],
    },
    {
      archiveLocalId: LOCAL_OPTED_OUT,
      driver: DRIVER_CODEX,
      status: "imported",
      resolution: "import_as_new",
      committedInstanceId: ProviderInstanceId.make("dest-opted-out"),
      verificationStatus: "verified",
      recoveryState: "complete",
      reasons: [],
      fallbackAlternatives: [],
    },
  ];
}

describe("PortabilityWarmUpMapper", () => {
  it.effect(
    "defaults to unchecked/disabled automation on new imports and preserves existing schedules and shared prompt",
    () =>
      Effect.gen(function* () {
        const state = makeInitialPersistedState();
        const store = createPersistedWarmUpStore(state);
        const mapper = yield* PortabilityWarmUpMapper;

        const summary = yield* mapper.mapWarmUpPreferences({
          store,
          archive: makeTestArchive(),
          decisions: makeDecisions(),
          outcomes: makeOutcomes(),
        });

        assert.deepStrictEqual(summary, {
          mappedEntries: [
            {
              archiveLocalId: LOCAL_IMPORTED,
              committedInstanceId: DEST_IMPORTED_ID,
              model: "claude-sonnet-4-5",
              selected: false,
              warmOnStart: false,
              warmEvery5h: false,
            },
          ],
          skippedCount: 7,
          sharedPromptUpdated: false,
          automationEnabled: false,
        });

        // Strict public schema check succeeds
        assert.deepStrictEqual(decodeSummaryStrict(summary), summary);

        // Shared prompt remains untouched
        assert.strictEqual(state.sharedPrompt, "destination existing prompt");

        // Only 1 new entry was added (total 4: 3 pre-existing + 1 imported)
        assert.strictEqual(state.entries.length, 4);

        const importedEntry = state.entries.find((entry) => entry.instanceId === DEST_IMPORTED_ID);
        assert.isDefined(importedEntry);
        assert.strictEqual(importedEntry?.model, "claude-sonnet-4-5");
        assert.strictEqual(importedEntry?.selected, false);
        assert.strictEqual(importedEntry?.warmOnStart, false);
        assert.strictEqual(importedEntry?.warmEvery5h, false);
        assert.isNull(importedEntry?.lastRunAt);
        assert.isNull(importedEntry?.nextRunAt);
        assert.strictEqual(importedEntry?.lastStatus, "idle");

        // Existing replaced target schedule is preserved intact
        const replacedEntry = state.entries.find((entry) => entry.instanceId === DEST_REPLACED_ID);
        assert.strictEqual(replacedEntry?.model, "claude-3-7-sonnet");
        assert.strictEqual(replacedEntry?.selected, true);
        assert.strictEqual(replacedEntry?.warmOnStart, true);
        assert.strictEqual(replacedEntry?.warmEvery5h, true);
        assert.strictEqual(replacedEntry?.nextRunAt, PRIOR_NEXT_ISO);

        // Unrelated destination & host-linked entries remain untouched
        const unrelatedEntry = state.entries.find(
          (entry) => entry.instanceId === DEST_UNRELATED_ID,
        );
        assert.strictEqual(unrelatedEntry?.model, "gpt-4.1");
        assert.strictEqual(unrelatedEntry?.warmEvery5h, true);

        const hostEntry = state.entries.find((entry) => entry.instanceId === HOST_INSTANCE_ID);
        assert.strictEqual(hostEntry?.model, "gemini-2.5-pro");
        assert.strictEqual(hostEntry?.warmOnStart, true);
      }).pipe(Effect.provide(warmUpMapperLayer)),
  );

  it.effect(
    "applies automation flags and updates shared prompt when enableAutomation and replaceSharedPrompt are true",
    () =>
      Effect.gen(function* () {
        const state = makeInitialPersistedState();
        const store = createPersistedWarmUpStore(state);

        const summary = yield* mapWarmUpPreferences({
          store,
          archive: makeTestArchive(),
          decisions: makeDecisions(),
          outcomes: makeOutcomes(),
          options: {
            mapPreferences: true,
            enableAutomation: true,
            replaceSharedPrompt: true,
          },
        });

        assert.deepStrictEqual(summary, {
          mappedEntries: [
            {
              archiveLocalId: LOCAL_IMPORTED,
              committedInstanceId: DEST_IMPORTED_ID,
              model: "claude-sonnet-4-5",
              selected: true,
              warmOnStart: true,
              warmEvery5h: true,
            },
            {
              archiveLocalId: LOCAL_REPLACED,
              committedInstanceId: DEST_REPLACED_ID,
              model: "claude-opus-4-1",
              selected: false,
              warmOnStart: false,
              warmEvery5h: true,
            },
          ],
          skippedCount: 6,
          sharedPromptUpdated: true,
          automationEnabled: true,
        });

        assert.strictEqual(state.sharedPrompt, "imported archive shared prompt");
        assert.strictEqual(state.entries.length, 4);

        const replacedEntry = state.entries.find((entry) => entry.instanceId === DEST_REPLACED_ID);
        assert.strictEqual(replacedEntry?.entryId, "warmup:existing-replaced");
        assert.strictEqual(replacedEntry?.model, "claude-opus-4-1");
        assert.strictEqual(replacedEntry?.selected, false);
        assert.strictEqual(replacedEntry?.warmOnStart, false);
        assert.strictEqual(replacedEntry?.warmEvery5h, true);

        const unrelatedEntry = state.entries.find(
          (entry) => entry.instanceId === DEST_UNRELATED_ID,
        );
        assert.strictEqual(unrelatedEntry?.model, "gpt-4.1");
        assert.strictEqual(unrelatedEntry?.selected, true);
      }),
  );

  it.effect(
    "preserves mapped entries and existing schedules across restart with zero duplicate rows or timers",
    () =>
      Effect.gen(function* () {
        const persistedState = makeInitialPersistedState();

        // First boot: map preferences into persisted store
        const firstStore = createPersistedWarmUpStore(persistedState);
        yield* mapWarmUpPreferences({
          store: firstStore,
          archive: makeTestArchive(),
          decisions: makeDecisions(),
          outcomes: makeOutcomes(),
        });

        // Simulate restart by instantiating a fresh store view and mapper against persisted state
        const restartedStore = createPersistedWarmUpStore(persistedState);
        const restartedEntries = yield* restartedStore.entries();
        const restartedPrompt = yield* restartedStore.sharedPrompt();

        assert.strictEqual(restartedPrompt, "destination existing prompt");
        assert.strictEqual(restartedEntries.length, 4);

        const importedAfterRestart = restartedEntries.filter(
          (entry) => entry.instanceId === DEST_IMPORTED_ID,
        );
        assert.strictEqual(importedAfterRestart.length, 1);
        assert.strictEqual(importedAfterRestart[0]?.selected, false);
        assert.strictEqual(importedAfterRestart[0]?.warmOnStart, false);
        assert.strictEqual(importedAfterRestart[0]?.warmEvery5h, false);
        assert.isNull(importedAfterRestart[0]?.nextRunAt);
        assert.strictEqual(importedAfterRestart[0]?.lastStatus, "idle");

        const replacedAfterRestart = restartedEntries.filter(
          (entry) => entry.instanceId === DEST_REPLACED_ID,
        );
        assert.strictEqual(replacedAfterRestart.length, 1);
        assert.strictEqual(replacedAfterRestart[0]?.nextRunAt, PRIOR_NEXT_ISO);
      }),
  );

  it("rejects excess properties or forbidden secret keys via decodePortabilityPublicStrict", () => {
    assert.throws(() =>
      decodeSummaryStrict({
        mappedEntries: [],
        skippedCount: 0,
        sharedPromptUpdated: false,
        automationEnabled: false,
        unexpectedField: true,
      }),
    );

    assert.throws(() =>
      decodeSummaryStrict({
        mappedEntries: [
          {
            archiveLocalId: LOCAL_IMPORTED,
            committedInstanceId: DEST_IMPORTED_ID,
            model: "claude-sonnet-4-5",
            selected: false,
            warmOnStart: false,
            warmEvery5h: false,
            apiKey: "sk-secret",
          },
        ],
        skippedCount: 0,
        sharedPromptUpdated: false,
        automationEnabled: false,
      }),
    );
  });
});
