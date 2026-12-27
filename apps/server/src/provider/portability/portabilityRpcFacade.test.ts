import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import {
  AuthAccessWriteScope,
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
  type AuthEnvironmentScope,
} from "@t3tools/contracts/auth";
import {
  AuthSessionId,
  EnvironmentId,
  IsoDateTime,
  NonNegativeInt,
  PositiveInt,
  ThreadId,
} from "@t3tools/contracts/baseSchemas";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
  type ProviderInstanceConfig,
  type ProviderInstanceConfigMap,
} from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountUnlinkResult,
  LinkedAccountsListResult,
  LinkedExecutionLocationDisclosure,
  LinkedLocalModelRunAuthorization,
  LinkedProviderAccountGrant,
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityCommitResult,
  PortabilityEligibilityListResult,
  PortabilityError,
  PortabilityExportStatusResult,
  PortabilityHandoffOutcome,
  PortabilityHandoffReview,
  PortabilityInspectionReview,
  PortabilityOperationId,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MIN_N,
  decodePortabilityPublicStrict,
  type PortabilityExportedCredential,
  type PortabilitySafeSettings,
} from "@t3tools/contracts/providerPortability";
import { WarmUpEntryId, WarmUpPrompt, type WarmUpEntry } from "@t3tools/contracts/warmUp";
import type { PortabilityDriverDescriptor } from "@t3tools/provider-core/server/portability";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";

import { type PortabilityCallerContext } from "../../auth/PortabilityAuthorization.ts";
import * as ServerSecretStore from "../../auth/ServerSecretStore.ts";
import * as ServerConfig from "../../config.ts";
import { CodexDriver } from "../Drivers/CodexDriver.ts";
import {
  PortabilityArchiveCodec,
  layer as archiveCodecLayer,
  type PortabilityKdfProfile,
} from "./archiveCodec.ts";
import { layer as credentialPortabilityLayer } from "./credentialPortability.ts";
import {
  layer as exportServiceLayer,
  type PortabilityAccountInstanceRecord,
} from "./exportService.ts";
import {
  PortabilityImportCommitPorts,
  layer as importCommitServiceLayer,
  type PortabilityCommitEntryJournalRecord,
  type PortabilityCommitOperationRecord,
} from "./importCommitService.ts";
import { layer as importPlannerLayer } from "./importPlanner.ts";
import {
  LinkedAccountGrantService,
  LinkedAccountGrantStorePort,
  makeInMemoryLinkedAccountGrantStore,
  layer as linkedAccountGrantServiceLayer,
} from "./linkedAccountGrantService.ts";
import {
  LinkedHostExecutionPorts,
  layer as linkedHostExecutionRouterLayer,
} from "./linkedHostExecutionRouter.ts";
import {
  LocalHostAuthPorts,
  LocalHostAuthService,
  layer as localHostAuthServiceLayer,
} from "./localHostAuthService.ts";
import { layer as passiveVerifierLayer } from "./passiveVerifier.ts";
import {
  PortabilityRpcFacade,
  PortabilityRpcFacadePorts,
  filterRunnableLocalProviderInstances,
  isInertLinkedReferenceRecord,
  layer as portabilityRpcFacadeLayer,
  supportsPortabilityProtocol,
  type PortabilityRpcTransportContext,
} from "./portabilityRpcFacade.ts";
import { PortabilityReviewService, layer as reviewServiceLayer } from "./reviewService.ts";
import { SingleOwnerTransfer, layer as singleOwnerTransferLayer } from "./singleOwnerTransfer.ts";
import { assertNoSecretMarkers, layer as transportGuardLayer } from "./transportSecurity.ts";
import { layer as warmUpMapperLayer, type PortabilityWarmUpStore } from "./warmUpMapper.ts";

const FAST_KDF: PortabilityKdfProfile = {
  algorithm: "scrypt",
  costN: T3_ACCOUNTS_KDF_MIN_N,
  blockSizeR: 8,
  parallelizationP: 1,
  keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
};

const ENV_HOST = EnvironmentId.make("env-facade-host-1");
const ENV_DEST = EnvironmentId.make("env-facade-dest-1");
const SESSION_USER = AuthSessionId.make("session-facade-user-1");
const DRIVER_CODEX = ProviderDriverKind.make("codex");
const DRIVER_CLAUDE = ProviderDriverKind.make("claudeAgent");

const INSTANCE_CODEX_API = ProviderInstanceId.make("codex-api-primary");
const INSTANCE_CODEX_CHATGPT = ProviderInstanceId.make("codex-chatgpt-primary");
const INSTANCE_LOCAL_CLAUDE = ProviderInstanceId.make("claude-local-ordinary");
const INSTANCE_HOST_CLAUDE = ProviderInstanceId.make("claude-host-shared");
const THREAD_LOCAL = ThreadId.make("thread-local-run-1");

const SYNTHETIC_SECRETS = {
  password: "SYNTHETIC_FACADE_PASSWORD_9911",
  codexApiKey: "sk-codex-synthetic-facade-key-2233",
  claudeApiKey: "sk-ant-synthetic-facade-key-4455",
  handoffToken: "rt-synthetic-handoff-secret-6677",
  hostPath: "/Users/alice/.codex-shadow/auth.json",
} as const;

const ALL_SYNTHETIC_MARKERS = Object.values(SYNTHETIC_SECRETS);

const ALL_SCOPES: ReadonlyArray<AuthEnvironmentScope> = [
  AuthProvidersManageScope,
  AuthAccessWriteScope,
  AuthOrchestrationReadScope,
  AuthOrchestrationOperateScope,
];

const LOOPBACK_TRANSPORT: PortabilityRpcTransportContext = {
  isLoopback: true,
  isTls: false,
  relayVerified: false,
  peerVerified: false,
  scheme: "http",
  remoteAddress: "127.0.0.1",
};

const INSECURE_REMOTE_HTTP_TRANSPORT: PortabilityRpcTransportContext = {
  isLoopback: false,
  isTls: false,
  relayVerified: false,
  peerVerified: false,
  scheme: "http",
  remoteAddress: "203.0.113.42",
};

const INTERACTIVE_CALLER: PortabilityCallerContext = {
  sessionId: SESSION_USER,
  subject: "user-facade-1",
  callerKind: "interactive_user",
  scopes: ALL_SCOPES,
  interactiveConfirmed: true,
  environmentId: ENV_HOST,
};

const decodeEligibilityStrict = decodePortabilityPublicStrict(PortabilityEligibilityListResult);
const decodeExportStatusStrict = decodePortabilityPublicStrict(PortabilityExportStatusResult);
const decodeReviewStrict = decodePortabilityPublicStrict(PortabilityInspectionReview);
const decodeCommitResultStrict = decodePortabilityPublicStrict(PortabilityCommitResult);
const decodeHandoffReviewStrict = decodePortabilityPublicStrict(PortabilityHandoffReview);
const decodeHandoffOutcomeStrict = decodePortabilityPublicStrict(PortabilityHandoffOutcome);
const decodeLinkedListStrict = decodePortabilityPublicStrict(LinkedAccountsListResult);
const decodeGrantStrict = decodePortabilityPublicStrict(LinkedProviderAccountGrant);
const decodeGrantListStrict = decodePortabilityPublicStrict(
  Schema.Array(LinkedProviderAccountGrant),
);
const decodeUnlinkStrict = decodePortabilityPublicStrict(LinkedAccountUnlinkResult);
const decodeDisclosureStrict = decodePortabilityPublicStrict(LinkedExecutionLocationDisclosure);
const decodeLocalAuthStrict = decodePortabilityPublicStrict(LinkedLocalModelRunAuthorization);
const decodeArchivePayload = Schema.decodeEffect(PortabilityArchivePayload);

const isPortabilityError = Schema.is(PortabilityError);

function assertExitPortabilityReason(
  exit: Exit.Exit<unknown, unknown>,
  expectedReason: PortabilityError["reason"],
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (Exit.isSuccess(exit)) {
    throw new Error(`Expected PortabilityError(${expectedReason}) but succeeded`);
  }
  const error = Cause.squash(exit.cause);
  assert.isTrue(isPortabilityError(error));
  if (!isPortabilityError(error)) {
    throw new Error(`Expected PortabilityError cause, got ${String(error)}`);
  }
  assert.strictEqual(error.reason, expectedReason);
  assertNoSecretMarkers(error, ALL_SYNTHETIC_MARKERS, "error");
  return error;
}

function makeFakeClaudeDriver(): PortabilityDriverDescriptor<unknown, never> {
  return {
    driverKind: DRIVER_CLAUDE,
    metadata: { displayName: "Claude Agent" },
    portability: {
      disposition: "independent_reusable",
      methods: [
        {
          methodId: "apiKey",
          label: "Anthropic API Key",
          credentialOwner: "t3",
          credentialExportable: true,
          executionModes: ["host", "local_host_auth"],
          disposition: "independent_reusable",
          validatePassive: () => Effect.succeed({ status: "valid" as const }),
          executeLocalHostAuth: () =>
            Effect.succeed({
              accepted: true,
              stream: Stream.fromIterable(["ok"]),
            }),
        },
      ],
    },
  };
}

function makeFacadeHarness(options?: {
  readonly environmentId?: EnvironmentId;
  readonly initialEnabled?: boolean;
}) {
  const envId = options?.environmentId ?? ENV_HOST;
  const grantStore = makeInMemoryLinkedAccountGrantStore();

  const localInstances: ProviderInstanceConfigMap = {
    [INSTANCE_CODEX_API]: {
      driver: DRIVER_CODEX,
      displayName: "Codex API Primary",
      enabled: true,
      environment: [
        {
          name: ProviderInstanceEnvironmentVariableName.make("OPENAI_API_KEY"),
          value: SYNTHETIC_SECRETS.codexApiKey,
          sensitive: true,
        },
      ],
      config: {
        setupMode: "manual",
        model: "gpt-5.3-codex",
      },
    },
    [INSTANCE_LOCAL_CLAUDE]: {
      driver: DRIVER_CLAUDE,
      displayName: "Claude Local Ordinary",
      enabled: true,
      environment: [
        {
          name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_API_KEY"),
          value: SYNTHETIC_SECRETS.claudeApiKey,
          sensitive: true,
        },
      ],
      config: {
        model: "claude-sonnet-4-6",
      },
    },
  };

  let currentLocalInstances: ProviderInstanceConfigMap = { ...localInstances };
  let settingsRevision = 1;
  const instanceRevisions: Record<string, number> = {
    [INSTANCE_CODEX_API]: 1,
    [INSTANCE_LOCAL_CLAUDE]: 1,
  };

  const operations = new Map<string, PortabilityCommitOperationRecord>();
  const entryJournal = new Map<string, PortabilityCommitEntryJournalRecord>();
  const activeBindings = new Map<string, PortabilityExportedCredential>();
  const stagedBindings = new Map<string, PortabilityExportedCredential>();
  const backupBindings = new Map<string, PortabilityExportedCredential>();
  const publishedSettings = new Map<
    string,
    { readonly settings: PortabilitySafeSettings; readonly lastOperationId: PortabilityOperationId }
  >();

  let warmUpPrompt = WarmUpPrompt.make("Destination default prompt");
  const warmUpEntries: Array<WarmUpEntry> = [];
  let rollbackHookCalls = 0;

  const warmUpStore: PortabilityWarmUpStore = {
    entries: () => Effect.sync(() => warmUpEntries.map((entry) => ({ ...entry }))),
    sharedPrompt: () => Effect.sync(() => warmUpPrompt),
    upsertEntry: (input) =>
      Effect.sync(() => {
        const idx =
          input.entryId !== undefined
            ? warmUpEntries.findIndex((entry) => entry.entryId === input.entryId)
            : warmUpEntries.findIndex((entry) => entry.instanceId === input.instanceId);
        const now = IsoDateTime.make("2026-12-26T10:00:00.000Z");
        if (idx >= 0) {
          const existing = warmUpEntries[idx]!;
          warmUpEntries[idx] = {
            ...existing,
            model: input.model ?? existing.model,
            selected: input.selected ?? existing.selected,
            warmOnStart: input.warmOnStart ?? existing.warmOnStart,
            warmEvery5h: input.warmEvery5h ?? existing.warmEvery5h,
            updatedAt: now,
          };
        } else {
          warmUpEntries.push({
            entryId: WarmUpEntryId.make(`warmup:${warmUpEntries.length + 1}`),
            instanceId: input.instanceId,
            model: input.model ?? "gpt-5.3-codex",
            selected: input.selected ?? false,
            warmOnStart: input.warmOnStart ?? false,
            warmEvery5h: input.warmEvery5h ?? false,
            sortOrder: NonNegativeInt.make(warmUpEntries.length),
            lastRunAt: null,
            lastSuccessAt: null,
            lastStatus: "idle",
            lastError: null,
            nextRunAt: null,
            consecutiveFailures: NonNegativeInt.make(0),
            createdAt: now,
            updatedAt: now,
          });
        }
      }),
    setSharedPrompt: (input) =>
      Effect.sync(() => {
        warmUpPrompt = input.prompt;
      }),
  };

  const claudeDriver = makeFakeClaudeDriver();
  const codexDriver = CodexDriver as unknown as PortabilityDriverDescriptor<unknown, never>;
  const drivers = [codexDriver, claudeDriver] as const;

  const baseInfraLayer = ServerSecretStore.layer.pipe(
    Layer.provideMerge(ServerConfig.layerTest(process.cwd(), { prefix: "t3-facade-test-" })),
    Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
  );

  const codecAndCredLayer = Layer.mergeAll(
    archiveCodecLayer,
    credentialPortabilityLayer.pipe(Layer.provideMerge(baseInfraLayer)),
    transportGuardLayer.pipe(Layer.provideMerge(NodeCrypto.layer)),
  );

  const grantStoreLayer = Layer.succeed(LinkedAccountGrantStorePort, grantStore);
  const grantServiceLayer = linkedAccountGrantServiceLayer.pipe(
    Layer.provideMerge(grantStoreLayer),
    Layer.provideMerge(NodeCrypto.layer),
  );

  const localHostAuthDepsLayer = Layer.succeed(LocalHostAuthPorts, {
    checkGrant: ({ grantId, consumerEnvironmentId }) =>
      grantStore.getHostedGrant(grantId).pipe(
        Effect.map((maybeRecord) => {
          if (Option.isNone(maybeRecord)) return null;
          const grant = maybeRecord.value.grant;
          return grant.consumer.environmentId === consumerEnvironmentId ? grant : null;
        }),
      ),
    executeLocalHostAuth: () =>
      Effect.succeed({
        accepted: true,
        stream: Stream.fromIterable(["chunk-1"]),
      }),
    redactValues: ALL_SYNTHETIC_MARKERS,
  });

  const routerPortsLayer = Layer.succeed(LinkedHostExecutionPorts, {
    grants: {
      verifyGrant: ({ grantId, consumerEnvironmentId }) =>
        grantStore.getHostedGrant(grantId).pipe(
          Effect.map((maybeRecord) => {
            if (Option.isNone(maybeRecord)) return Option.none();
            const grant = maybeRecord.value.grant;
            if (grant.consumer.environmentId !== consumerEnvironmentId) return Option.none();
            return Option.some({
              grant,
              hostOnline: true,
              localHostAuthSupported: true,
            });
          }),
        ),
    },
    hostProjects: {
      inspectProject: () => Effect.succeed({ status: "not_found" as const }),
      listPermittedProjects: () => Effect.succeed([]),
    },
    remoteLaunch: {
      launchHostThread: () => Effect.succeed({ threadId: THREAD_LOCAL }),
    },
  });

  const commitPortsLayer = Layer.succeed(PortabilityImportCommitPorts, {
    journal: {
      loadOperation: (operationId) =>
        Effect.sync(() => Option.fromUndefinedOr(operations.get(operationId))),
      saveOperation: (record) =>
        Effect.sync(() => {
          operations.set(record.operationId, record);
        }),
      saveEntryJournal: (record) =>
        Effect.sync(() => {
          entryJournal.set(`${record.operationId}:${record.archiveLocalId}`, record);
        }),
      listPendingEntries: () => Effect.succeed([]),
    },
    bindings: {
      stageCredential: (input) =>
        Effect.sync(() => {
          stagedBindings.set(input.stagingId, input.credential);
        }),
      promoteStagedBinding: (input) =>
        Effect.sync(() => {
          const staged = stagedBindings.get(input.stagingId);
          const key = `${input.driver}:${input.targetInstanceId}`;
          const prev = activeBindings.get(key);
          if (prev !== undefined) {
            backupBindings.set(input.backupId, prev);
          }
          if (staged !== undefined) {
            activeBindings.set(key, staged);
          }
          return {
            backupId: input.backupId,
            hadPreviousBinding: prev !== undefined,
          };
        }),
      rollbackBinding: (input) =>
        Effect.sync(() => {
          if (input.backupId !== undefined && input.hadPreviousBinding) {
            const prev = backupBindings.get(input.backupId);
            if (prev !== undefined) {
              activeBindings.set(`${input.driver}:${input.targetInstanceId}`, prev);
            }
          }
          if (input.stagingId !== undefined) {
            stagedBindings.delete(input.stagingId);
          }
        }),
      cleanupStagedBinding: (input) =>
        Effect.sync(() => {
          stagedBindings.delete(input.stagingId);
        }),
      discardBackup: (input) =>
        Effect.sync(() => {
          backupBindings.delete(input.backupId);
        }),
    },
    settings: {
      publishEntry: (input) =>
        Effect.sync(() => {
          publishedSettings.set(`${input.driver}:${input.targetInstanceId}`, {
            settings: input.settings,
            lastOperationId: input.operationId,
          });
        }),
      readEntryState: ({ driver, targetInstanceId }) =>
        Effect.sync(() => {
          const found = publishedSettings.get(`${driver}:${targetInstanceId}`);
          return found
            ? {
                exists: true,
                lastOperationId: found.lastOperationId,
                enabled: found.settings.enabled,
              }
            : { exists: false };
        }),
    },
  });

  const exportAccounts = (): ReadonlyArray<PortabilityAccountInstanceRecord> => [
    ...Object.entries(currentLocalInstances).map(([id, cfg]) => ({
      instanceId: ProviderInstanceId.make(id),
      driver: cfg.driver,
      displayName: cfg.displayName,
      enabled: cfg.enabled,
      environment: cfg.environment,
      config: cfg.config,
      authMethodId: "apiKey",
      defaultModel: cfg.driver === DRIVER_CODEX ? "gpt-5.3-codex" : "claude-sonnet-4-6",
      supportsWarmUp: true,
      installed: true,
    })),
    {
      instanceId: INSTANCE_CODEX_CHATGPT,
      driver: DRIVER_CODEX,
      displayName: "Codex ChatGPT Single-Owner",
      enabled: true,
      config: { setupMode: "managed", token: SYNTHETIC_SECRETS.handoffToken },
      authMethodId: "chatgpt",
      supportsWarmUp: true,
      installed: true,
      identityHint: { accountEmail: "owner@example.invalid" },
    },
  ];

  const facadePortsLayer = Layer.succeed(PortabilityRpcFacadePorts, {
    environmentId: envId,
    initialEnabled: options?.initialEnabled,
    listExportAccounts: () => Effect.succeed(exportAccounts()),
    getDrivers: () => Effect.succeed(drivers),
    getWarmUpReader: () =>
      Effect.succeed({
        sharedPrompt: "Exported warm-up prompt",
        entries: [
          {
            instanceId: INSTANCE_CODEX_API,
            model: "gpt-5.3-codex",
            selected: true,
            warmOnStart: true,
            warmEvery5h: true,
          },
        ],
      }),
    getSourceEnvironmentHint: () =>
      Effect.succeed({
        environmentId: envId,
        label: "Source Workstation",
        os: "linux",
      }),
    getKdfProfile: () => FAST_KDF,
    getReviewDestinationSnapshot: (destEnvId) =>
      Effect.succeed({
        destinationEnvironmentId: destEnvId,
        destinationOs: "linux",
        instanceRevisions: { ...instanceRevisions },
        destinationSettingsRevision: settingsRevision,
        drivers: [
          { driver: codexDriver, installed: true, supportsMultipleInstances: true },
          { driver: claudeDriver, installed: true, supportsMultipleInstances: true },
        ],
        instances: Object.entries(currentLocalInstances).map(([id, cfg]) => ({
          instanceId: ProviderInstanceId.make(id),
          driver: cfg.driver,
          displayName: cfg.displayName,
          revision: instanceRevisions[id] ?? 1,
        })),
        destinationWarmUpPrompt: warmUpPrompt,
      }),
    getImportDestinationState: (destEnvId) =>
      Effect.succeed({
        freshness: {
          destinationEnvironmentId: destEnvId,
          instanceRevisions: { ...instanceRevisions },
          destinationSettingsRevision: settingsRevision,
        },
        plannerDestination: {
          instances: currentLocalInstances,
          drivers: [
            { driver: codexDriver, installed: true, supportsMultipleInstances: true },
            { driver: claudeDriver, installed: true, supportsMultipleInstances: true },
          ],
        },
      }),
    applyCommittedInstances: (_destEnvId, nextInstances) =>
      Effect.sync(() => {
        currentLocalInstances = nextInstances;
        settingsRevision += 1;
      }),
    getWarmUpStore: () => Effect.succeed(warmUpStore),
    getHandoffSource: (_sourceEnvId, _sourceInstanceId) =>
      Effect.succeed({
        driver: codexDriver,
        config: {
          setupMode: "managed",
          accessToken: SYNTHETIC_SECRETS.handoffToken,
          shadowHomePath: SYNTHETIC_SECRETS.hostPath,
        },
        identityHint: { accountEmail: "owner@example.invalid" },
        redactValues: ALL_SYNTHETIC_MARKERS,
      }),
    executeSingleOwnerTransfer: ({ review }) =>
      Effect.succeed({
        status: "transferred" as const,
        destinationInstanceId: review.destinationInstanceId ?? INSTANCE_CODEX_CHATGPT,
        destinationVerified: true,
        sourceImpactApplied: true,
      }),
    getRequestGrantOptions: () =>
      Effect.succeed({
        hostLabel: "Primary Host",
        driver: DRIVER_CLAUDE,
        bindingGenerationByInstanceId: { [INSTANCE_HOST_CLAUDE]: 1 },
        accountHintByInstanceId: { [INSTANCE_HOST_CLAUDE]: "team@example.invalid" },
      }),
    getHostAccountGrantInfo: (grantId, callerEnvId) =>
      grantStore.getHostedGrant(grantId).pipe(
        Effect.flatMap((maybe) =>
          Option.isSome(maybe)
            ? Effect.succeed({
                hostEnvironmentId: maybe.value.grant.hostEnvironmentId,
                hostLabel: "Primary Host",
                hostInstanceId: maybe.value.grant.hostInstanceId,
                driver: DRIVER_CLAUDE,
                bindingGeneration: PositiveInt.make(1),
                accountHint: "team@example.invalid",
                supportedExecutionModes: ["host", "local_host_auth"] as const,
                hostPolicyScopes: ALL_SCOPES,
                peerScopes: ALL_SCOPES,
              })
            : Effect.fail(
                new PortabilityError({
                  reason: "unauthorized",
                  message: `Grant not found for ${callerEnvId}.`,
                  retryable: false,
                }),
              ),
        ),
      ),
    onDisableRollback: () =>
      Effect.sync(() => {
        rollbackHookCalls += 1;
      }),
  });

  const waveServicesLayer = Layer.mergeAll(
    codecAndCredLayer,
    exportServiceLayer.pipe(Layer.provideMerge(codecAndCredLayer)),
    reviewServiceLayer.pipe(
      Layer.provideMerge(codecAndCredLayer),
      Layer.provideMerge(NodeServices.layer),
    ),
    importPlannerLayer,
    importCommitServiceLayer.pipe(Layer.provideMerge(commitPortsLayer)),
    passiveVerifierLayer,
    warmUpMapperLayer,
    singleOwnerTransferLayer.pipe(Layer.provideMerge(NodeCrypto.layer)),
    grantServiceLayer,
    linkedHostExecutionRouterLayer.pipe(Layer.provideMerge(routerPortsLayer)),
    localHostAuthServiceLayer.pipe(
      Layer.provideMerge(localHostAuthDepsLayer),
      Layer.provideMerge(NodeCrypto.layer),
    ),
  );

  const fullLayer = portabilityRpcFacadeLayer.pipe(
    Layer.provideMerge(waveServicesLayer),
    Layer.provideMerge(facadePortsLayer),
  );

  return {
    layer: fullLayer,
    grantStore,
    state: {
      getLocalInstances: () => currentLocalInstances,
      getActiveBindings: () => activeBindings,
      getWarmUpEntries: () => warmUpEntries,
      getWarmUpPrompt: () => warmUpPrompt,
      getRollbackHookCalls: () => rollbackHookCalls,
    },
  };
}

describe("PortabilityRpcFacade", () => {
  it.effect(
    "dispatches all 14 PROVIDER_PORTABILITY_WS_METHODS with strict public schemas, enforces missing-scope denial, and blocks insecure HTTP on secret-bearing methods",
    () =>
      Effect.gen(function* () {
        const harness = makeFacadeHarness();

        yield* Effect.gen(function* () {
          const facade = yield* PortabilityRpcFacade;
          const codec = yield* PortabilityArchiveCodec;

          // 1. listEligibility
          const eligibility = decodeEligibilityStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
              input: {},
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.isTrue(eligibility.accounts.length >= 2);
          assertNoSecretMarkers(eligibility, ALL_SYNTHETIC_MARKERS, "listEligibility");

          // 2. exportArchive
          const exportInput = {
            operationId: PortabilityOperationId.make("op-dispatch-export-1"),
            selections: [
              {
                instanceId: INSTANCE_CODEX_API,
                includeSettings: true,
                includeCredential: true,
                includeWarmUpPreference: true,
              },
            ],
            includeWarmUpPrompt: true,
            acknowledgePasswordLossWarning: true,
            password: Redacted.make(SYNTHETIC_SECRETS.password),
          };
          const exportStatus = decodeExportStatusStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: exportInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(exportStatus.entryCount, 1);
          assert.isTrue(exportStatus.containsCredentials);
          assertNoSecretMarkers(exportStatus, ALL_SYNTHETIC_MARKERS, "exportStatus");

          const downloaded = yield* facade.consumeExportDownload({
            operationId: exportStatus.operationId,
            sessionId: SESSION_USER,
            transport: LOOPBACK_TRANSPORT,
          });
          const archiveBase64 = Buffer.from(downloaded.archiveBytes).toString("base64");

          // 3. inspectArchive
          const reviewToCancel = decodeReviewStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
              input: {
                archiveBytesBase64: archiveBase64,
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(reviewToCancel.status, "active");
          assertNoSecretMarkers(reviewToCancel, ALL_SYNTHETIC_MARKERS, "inspectArchive");

          // 4. cancelReview
          const cancelled = decodeReviewStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.cancelReview,
              input: { reviewId: reviewToCancel.reviewId },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(cancelled.status, "cancelled");

          // 5. inspectArchive -> commitImport
          const reviewToCommit = decodeReviewStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
              input: {
                archiveBytesBase64: archiveBase64,
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          const commitResult = decodeCommitResultStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
              input: {
                operationId: PortabilityOperationId.make("op-dispatch-commit-1"),
                reviewId: reviewToCommit.reviewId,
                expectedBinding: reviewToCommit.binding,
                decisions: [
                  {
                    archiveLocalId: reviewToCommit.entries[0]!.archiveLocalId,
                    resolution: "import_as_new",
                    includeWarmUpPreference: true,
                  },
                ],
                warmUp: { mapPreferences: true, enableAutomation: false },
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(commitResult.outcomes[0]?.status, "imported");
          assertNoSecretMarkers(commitResult, ALL_SYNTHETIC_MARKERS, "commitImport");

          // 6. prepareHandoff
          const handoffPrepareInput = {
            sourceEnvironmentId: ENV_HOST,
            destinationEnvironmentId: ENV_DEST,
            sourceInstanceId: INSTANCE_CODEX_CHATGPT,
            authMethodId: "chatgpt",
          };
          const handoffReview = decodeHandoffReviewStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
              input: handoffPrepareInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assertNoSecretMarkers(handoffReview, ALL_SYNTHETIC_MARKERS, "prepareHandoff");

          // 7. confirmHandoff
          const handoffOutcome = decodeHandoffOutcomeStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
              input: {
                transferId: handoffReview.transferId,
                confirmationDigest: handoffReview.confirmationDigest,
                acceptedSourceImpact: true,
                decision: "confirm",
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(handoffOutcome.status, "transferred");
          assertNoSecretMarkers(handoffOutcome, ALL_SYNTHETIC_MARKERS, "confirmHandoff");

          // 8. requestLinkedGrant
          const grantRequestInput = {
            hostEnvironmentId: ENV_HOST,
            hostInstanceIds: [INSTANCE_HOST_CLAUDE],
            requestedExecutionModes: ["host", "local_host_auth"],
            requestedScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
          };
          const requestedGrants = decodeGrantListStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
              input: grantRequestInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(requestedGrants.length, 1);
          const grantId = requestedGrants[0]!.grantId;

          // 9. decideLinkedGrant
          const decideInput = {
            grantId,
            approved: true,
            approvedExecutionModes: ["host", "local_host_auth"],
            approvedScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
          };
          const approvedGrant = decodeGrantStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
              input: decideInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(approvedGrant.status, "active");

          // 10. listLinkedAccounts
          const listed = decodeLinkedListStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts,
              input: {},
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.isTrue(listed.hostedGrants.some((g) => g.grantId === grantId));

          // 11. discloseExecutionLocation
          const discloseInput = {
            grantId,
            selectedMode: "local_host_auth",
            consumerLabel: "Workstation",
          };
          const disclosure = decodeDisclosureStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
              input: discloseInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(disclosure.selectedMode, "local_host_auth");
          assert.isTrue(disclosure.credentialsRemainOnHost);

          // 12. authorizeLocalModelRun
          const authorizeRunInput = {
            grantId,
            hostEnvironmentId: ENV_HOST,
            hostInstanceId: INSTANCE_HOST_CLAUDE,
            bindingGeneration: 1,
            threadId: THREAD_LOCAL,
            driver: DRIVER_CLAUDE,
            approvedModel: "claude-sonnet-4-6",
          };
          const runAuth = decodeLocalAuthStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
              input: authorizeRunInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(runAuth.grantId, grantId);

          // 13. revokeLinkedGrant
          const revokeInput = { grantId, reason: "Operator revoked grant." };
          const revoked = decodeGrantStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant,
              input: revokeInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(revoked.status, "revoked");

          // 14. unlinkLinkedAccount
          const unlinkInput = { grantId, offline: false };
          const unlinked = decodeUnlinkStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
              input: unlinkInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.isTrue(unlinked.unlinked);
          assert.strictEqual(unlinked.status, "revoked");

          // Missing-scope rejection across all 14 methods
          const noScopeCaller: PortabilityCallerContext = {
            ...INTERACTIVE_CALLER,
            scopes: [],
          };
          const methodPayloads: ReadonlyArray<{
            readonly method: string;
            readonly input: unknown;
          }> = [
            { method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility, input: {} },
            { method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive, input: exportInput },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
              input: {
                archiveBytesBase64: archiveBase64,
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.cancelReview,
              input: { reviewId: reviewToCancel.reviewId },
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
              input: {
                operationId: PortabilityOperationId.make("op-unauth-commit"),
                reviewId: reviewToCommit.reviewId,
                expectedBinding: reviewToCommit.binding,
                decisions: [
                  {
                    archiveLocalId: reviewToCommit.entries[0]!.archiveLocalId,
                    resolution: "skip",
                  },
                ],
              },
            },
            { method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff, input: handoffPrepareInput },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
              input: {
                transferId: handoffReview.transferId,
                confirmationDigest: handoffReview.confirmationDigest,
                acceptedSourceImpact: true,
                decision: "confirm",
              },
            },
            { method: PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts, input: {} },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
              input: grantRequestInput,
            },
            { method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant, input: decideInput },
            { method: PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant, input: revokeInput },
            { method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount, input: unlinkInput },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
              input: discloseInput,
            },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
              input: authorizeRunInput,
            },
          ];
          assert.strictEqual(methodPayloads.length, 14);

          for (const item of methodPayloads) {
            const exit = yield* Effect.exit(
              facade.dispatch({
                method: item.method,
                input: item.input,
                caller: noScopeCaller,
                transport: LOOPBACK_TRANSPORT,
              }),
            );
            assertExitPortabilityReason(exit, "unauthorized");
          }

          // Insecure non-loopback HTTP rejected on secret-bearing methods
          const secretBearingPayloads: ReadonlyArray<{
            readonly method: string;
            readonly input: unknown;
          }> = [
            { method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive, input: exportInput },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
              input: {
                archiveBytesBase64: archiveBase64,
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
            },
            { method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff, input: handoffPrepareInput },
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
              input: {
                transferId: handoffReview.transferId,
                confirmationDigest: handoffReview.confirmationDigest,
                acceptedSourceImpact: true,
                decision: "confirm",
              },
            },
          ];

          for (const item of secretBearingPayloads) {
            const exit = yield* Effect.exit(
              facade.dispatch({
                method: item.method,
                input: item.input,
                caller: INTERACTIVE_CALLER,
                transport: INSECURE_REMOTE_HTTP_TRANSPORT,
              }),
            );
            assertExitPortabilityReason(exit, "insecure_transport");
          }

          // Spoofed forwarding headers on loopback also rejected by PortabilityTransportGuard
          const spoofedExit = yield* Effect.exit(
            facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: exportInput,
              caller: INTERACTIVE_CALLER,
              transport: {
                ...LOOPBACK_TRANSPORT,
                headers: { "x-forwarded-for": "203.0.113.99" },
              },
            }),
          );
          assertExitPortabilityReason(spoofedExit, "insecure_transport");

          // Automated and unconfirmed callers are denied on privileged interactive methods
          const automatedExportExit = yield* Effect.exit(
            facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: exportInput,
              caller: {
                ...INTERACTIVE_CALLER,
                callerKind: "mcp_client",
                isAutomated: true,
                interactiveConfirmed: false,
              },
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assertExitPortabilityReason(automatedExportExit, "unauthorized");

          const unconfirmedCommitExit = yield* Effect.exit(
            facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
              input: {
                operationId: PortabilityOperationId.make("op-unconfirmed-commit"),
                reviewId: reviewToCommit.reviewId,
                expectedBinding: reviewToCommit.binding,
                decisions: [
                  {
                    archiveLocalId: reviewToCommit.entries[0]!.archiveLocalId,
                    resolution: "skip",
                  },
                ],
              },
              caller: {
                ...INTERACTIVE_CALLER,
                interactiveConfirmed: false,
              },
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assertExitPortabilityReason(unconfirmedCommitExit, "unauthorized");

          // Unknown method rejected cleanly with redacted PortabilityError
          const unknownExit = yield* Effect.exit(
            facade.dispatch({
              method: "providerPortability.nonExistentMethod",
              input: { password: SYNTHETIC_SECRETS.password },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assertExitPortabilityReason(unknownExit, "unauthorized");

          // Sanity check codec isn't left unused
          assert.isDefined(codec);
        }).pipe(Effect.provide(harness.layer));
      }),
  );

  it.effect(
    "runs end-to-end export -> inspect -> plan -> commit -> passive verify -> warm-up map flow through the facade",
    () =>
      Effect.gen(function* () {
        const harness = makeFacadeHarness();

        yield* Effect.gen(function* () {
          const facade = yield* PortabilityRpcFacade;

          const exportStatus = decodeExportStatusStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: {
                operationId: PortabilityOperationId.make("op-e2e-export"),
                selections: [
                  {
                    instanceId: INSTANCE_CODEX_API,
                    includeSettings: true,
                    includeCredential: true,
                    includeWarmUpPreference: true,
                  },
                ],
                includeWarmUpPrompt: true,
                acknowledgePasswordLossWarning: true,
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assertNoSecretMarkers(exportStatus, ALL_SYNTHETIC_MARKERS, "e2e exportStatus");

          const download = yield* facade.consumeExportDownload({
            operationId: exportStatus.operationId,
            sessionId: SESSION_USER,
            transport: LOOPBACK_TRANSPORT,
          });
          const base64Archive = Buffer.from(download.archiveBytes).toString("base64");

          const review = decodeReviewStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
              input: {
                archiveBytesBase64: base64Archive,
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(review.entries.length, 1);
          assert.strictEqual(review.entries[0]?.disposition, "independent_reusable");
          assert.isTrue(review.entries[0]?.hasWarmUpPreference);
          assert.isTrue(review.warmUp?.hasSharedPrompt);
          assert.isFalse(review.warmUp?.enableAutomationDefault);
          assertNoSecretMarkers(review, ALL_SYNTHETIC_MARKERS, "e2e review");

          const commitInput = {
            operationId: PortabilityOperationId.make("op-e2e-commit"),
            reviewId: review.reviewId,
            expectedBinding: review.binding,
            decisions: [
              {
                archiveLocalId: review.entries[0]!.archiveLocalId,
                resolution: "import_as_new",
                displayName: "Codex Restored E2E",
                includeWarmUpPreference: true,
              },
            ],
            warmUp: {
              mapPreferences: true,
              enableAutomation: false,
              replaceSharedPrompt: false,
            },
          };

          const commitResult = decodeCommitResultStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
              input: commitInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assertNoSecretMarkers(commitResult, ALL_SYNTHETIC_MARKERS, "e2e commitResult");
          assert.strictEqual(commitResult.outcomes.length, 1);
          const outcome = commitResult.outcomes[0]!;
          assert.strictEqual(outcome.status, "imported");
          assert.strictEqual(outcome.verificationStatus, "verified");
          assert.isDefined(outcome.committedInstanceId);

          // Credential staged & promoted to active bindings, never leaked into ProviderInstanceConfigMap
          const committedId = outcome.committedInstanceId!;
          assert.isTrue(harness.state.getActiveBindings().has(`${DRIVER_CODEX}:${committedId}`));
          const storedConfig = harness.state.getLocalInstances()[committedId];
          assert.isDefined(storedConfig);
          assertNoSecretMarkers(storedConfig, ALL_SYNTHETIC_MARKERS, "committed local config");

          // Warm-up mapped with automation off & existing shared prompt preserved
          assert.strictEqual(commitResult.warmUpSummary?.mappedEntries.length, 1);
          assert.isFalse(commitResult.warmUpSummary?.automationEnabled);
          assert.isFalse(commitResult.warmUpSummary?.sharedPromptUpdated);
          assert.strictEqual(harness.state.getWarmUpPrompt(), "Destination default prompt");
          const mappedWarmUp = harness.state
            .getWarmUpEntries()
            .find((entry) => entry.instanceId === committedId);
          assert.isDefined(mappedWarmUp);
          assert.isFalse(mappedWarmUp?.selected);
          assert.isFalse(mappedWarmUp?.warmOnStart);
          assert.isFalse(mappedWarmUp?.warmEvery5h);

          // Idempotent replay with same operationId succeeds cleanly
          const replayed = decodeCommitResultStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
              input: commitInput,
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.isTrue(replayed.replayedFromIdempotency);
        }).pipe(Effect.provide(harness.layer));
      }),
  );

  it.effect(
    "rollback disableAndInvalidate rejects new portability operations, invalidates active reviews/handoffs/grants, and leaves ordinary local accounts usable",
    () =>
      Effect.gen(function* () {
        const harness = makeFacadeHarness();

        yield* Effect.gen(function* () {
          const facade = yield* PortabilityRpcFacade;
          const reviewService = yield* PortabilityReviewService;
          const transferService = yield* SingleOwnerTransfer;
          const grantService = yield* LinkedAccountGrantService;
          const localHostAuth = yield* LocalHostAuthService;

          const localBefore = structuredClone(harness.state.getLocalInstances());

          // Create an active review
          const exported = decodeExportStatusStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
              input: {
                operationId: PortabilityOperationId.make("op-rollback-export"),
                selections: [{ instanceId: INSTANCE_CODEX_API, includeSettings: true }],
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          const downloaded = yield* facade.consumeExportDownload({
            operationId: exported.operationId,
            sessionId: SESSION_USER,
            transport: LOOPBACK_TRANSPORT,
          });
          const review = decodeReviewStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
              input: {
                archiveBytesBase64: Buffer.from(downloaded.archiveBytes).toString("base64"),
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );

          // Create an active pending single-owner handoff
          const handoff = decodeHandoffReviewStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff,
              input: {
                sourceEnvironmentId: ENV_HOST,
                destinationEnvironmentId: ENV_DEST,
                sourceInstanceId: INSTANCE_CODEX_CHATGPT,
                authMethodId: "chatgpt",
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );

          // Create and approve an active linked grant + authorize a local-host-auth run
          const grants = decodeGrantListStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
              input: {
                hostEnvironmentId: ENV_HOST,
                hostInstanceIds: [INSTANCE_HOST_CLAUDE],
                requestedExecutionModes: ["host", "local_host_auth"],
                requestedScopes: [AuthOrchestrationOperateScope],
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          const grantId = grants[0]!.grantId;
          yield* facade.dispatch({
            method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant,
            input: {
              grantId,
              approved: true,
              approvedExecutionModes: ["host", "local_host_auth"],
              approvedScopes: [AuthOrchestrationOperateScope],
            },
            caller: INTERACTIVE_CALLER,
            transport: LOOPBACK_TRANSPORT,
          });

          const preDisableRun = decodeLocalAuthStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
              input: {
                grantId,
                hostEnvironmentId: ENV_HOST,
                hostInstanceId: INSTANCE_HOST_CLAUDE,
                bindingGeneration: 1,
                threadId: THREAD_LOCAL,
                driver: DRIVER_CLAUDE,
                approvedModel: "claude-sonnet-4-6",
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(preDisableRun.grantId, grantId);

          // Trigger rollback disable
          const rollback = yield* facade.disableAndInvalidate("Emergency portability rollback.");
          assert.isFalse(rollback.enabled);
          assert.isFalse(yield* facade.isEnabled);
          assert.isTrue(rollback.invalidatedReviewIds.includes(review.reviewId));
          assert.isTrue(rollback.invalidatedTransferIds.includes(handoff.transferId));
          assert.isTrue(rollback.revokedGrantIds.includes(grantId));
          assert.strictEqual(harness.state.getRollbackHookCalls(), 1);

          // Active reviews, handoffs, and grants are invalidated at the underlying service layer
          const cancelledReview = yield* reviewService.getReview(review.reviewId, SESSION_USER);
          assert.strictEqual(cancelledReview.status, "cancelled");
          assert.strictEqual(yield* reviewService.activeCount, 0);
          assert.strictEqual(yield* transferService.pendingCount, 0);

          const verifyGrantExit = yield* Effect.exit(
            grantService.verifyGrantForUse({
              grantId,
              hostEnvironmentId: ENV_HOST,
              hostInstanceId: INSTANCE_HOST_CLAUDE,
              consumer: { environmentId: ENV_HOST, peerLinkSubject: "user-facade-1" },
              executionMode: "local_host_auth",
            }),
          );
          assertExitPortabilityReason(verifyGrantExit, "grant_revoked");

          const localRunPostRevokeExit = yield* Effect.exit(
            localHostAuth.authorizeRun({
              grantId,
              consumerEnvironmentId: ENV_HOST,
              hostEnvironmentId: ENV_HOST,
              hostInstanceId: INSTANCE_HOST_CLAUDE,
              bindingGeneration: 1,
              threadId: THREAD_LOCAL,
              driver: DRIVER_CLAUDE,
              approvedModel: "claude-sonnet-4-6",
            }),
          );
          assertExitPortabilityReason(localRunPostRevokeExit, "grant_revoked");

          // All 14 RPCs and staged export downloads are rejected with unsupported_mode after disableAndInvalidate
          for (const method of Object.values(PROVIDER_PORTABILITY_WS_METHODS)) {
            const exit = yield* Effect.exit(
              facade.dispatch({
                method,
                input:
                  method === PROVIDER_PORTABILITY_WS_METHODS.exportArchive
                    ? {
                        selections: [{ instanceId: INSTANCE_CODEX_API, includeSettings: true }],
                        password: Redacted.make(SYNTHETIC_SECRETS.password),
                      }
                    : method === PROVIDER_PORTABILITY_WS_METHODS.inspectArchive
                      ? {
                          archiveBytesBase64: Buffer.from(downloaded.archiveBytes).toString(
                            "base64",
                          ),
                          password: Redacted.make(SYNTHETIC_SECRETS.password),
                        }
                      : method === PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant
                        ? {
                            hostEnvironmentId: ENV_HOST,
                            hostInstanceIds: [INSTANCE_HOST_CLAUDE],
                            requestedExecutionModes: ["host"],
                            requestedScopes: [AuthOrchestrationOperateScope],
                          }
                        : method === PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun
                          ? {
                              grantId,
                              hostEnvironmentId: ENV_HOST,
                              hostInstanceId: INSTANCE_HOST_CLAUDE,
                              bindingGeneration: 1,
                              threadId: THREAD_LOCAL,
                              driver: DRIVER_CLAUDE,
                              approvedModel: "claude-sonnet-4-6",
                            }
                          : {},
                caller: INTERACTIVE_CALLER,
                transport: LOOPBACK_TRANSPORT,
              }),
            );
            assertExitPortabilityReason(exit, "unsupported_mode");
          }

          const downloadPostDisableExit = yield* Effect.exit(
            facade.consumeExportDownload({
              operationId: exported.operationId,
              sessionId: SESSION_USER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assertExitPortabilityReason(downloadPostDisableExit, "unsupported_mode");

          // Ordinary local provider accounts remain completely intact and runnable
          assert.deepStrictEqual(harness.state.getLocalInstances(), localBefore);
          const runnableLocal = filterRunnableLocalProviderInstances(
            harness.state.getLocalInstances(),
          );
          assert.isTrue(Object.hasOwn(runnableLocal, INSTANCE_CODEX_API));
          assert.isTrue(Object.hasOwn(runnableLocal, INSTANCE_LOCAL_CLAUDE));
          assert.strictEqual(runnableLocal[INSTANCE_LOCAL_CLAUDE]?.enabled, true);

          // Supported v1 archive reader remains intact after rollback; unknown versions are rejected explicitly
          const codec = yield* PortabilityArchiveCodec;
          const decodedAfterRollback = yield* codec.decrypt({
            archiveBytes: downloaded.archiveBytes,
            password: Redacted.make(SYNTHETIC_SECRETS.password),
          });
          assert.strictEqual(decodedAfterRollback.payload.version, T3_ACCOUNTS_FORMAT_VERSION);

          const unknownVersionBytes = new Uint8Array(downloaded.archiveBytes);
          new DataView(
            unknownVersionBytes.buffer,
            unknownVersionBytes.byteOffset,
            unknownVersionBytes.byteLength,
          ).setUint32(10, 99, false);
          const unknownVersionExit = yield* Effect.exit(
            codec.decrypt({
              archiveBytes: unknownVersionBytes,
              password: Redacted.make(SYNTHETIC_SECRETS.password),
            }),
          );
          assertExitPortabilityReason(unknownVersionExit, "unsupported_version");
        }).pipe(Effect.provide(harness.layer));
      }),
  );

  it.effect(
    "mixed-version guard refuses older peers without portability protocol and keeps inert linked references isolated from runnable local identities",
    () =>
      Effect.gen(function* () {
        const harness = makeFacadeHarness();

        yield* Effect.gen(function* () {
          const facade = yield* PortabilityRpcFacade;
          const codec = yield* PortabilityArchiveCodec;
          const reviewService = yield* PortabilityReviewService;

          // Protocol negotiation checks
          assert.isFalse(supportsPortabilityProtocol(undefined));
          assert.isFalse(supportsPortabilityProtocol(null));
          assert.isFalse(supportsPortabilityProtocol(0));
          assert.isFalse(supportsPortabilityProtocol("0.9.0"));
          assert.isFalse(supportsPortabilityProtocol({ orchestrationProtocolVersion: 2 }));
          assert.isTrue(supportsPortabilityProtocol(1));
          assert.isTrue(supportsPortabilityProtocol("1.0.0"));
          assert.isTrue(supportsPortabilityProtocol({ portabilityProtocolVersion: 1 }));
          assert.isTrue(supportsPortabilityProtocol({ capabilities: ["providerPortability"] }));
          assert.isTrue(facade.supportsPortabilityProtocol(1));

          const localBeforeOldPeer = { ...harness.state.getLocalInstances() };

          // Older peer without portability protocol is refused gracefully with zero state mutation
          for (const oldPeer of [0, "0.5.0", { orchestrationProtocolVersion: 2 }] as const) {
            const exit = yield* Effect.exit(
              facade.dispatch({
                method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility,
                input: {},
                caller: INTERACTIVE_CALLER,
                transport: LOOPBACK_TRANSPORT,
                peerProtocolVersion: oldPeer,
              }),
            );
            assertExitPortabilityReason(exit, "unsupported_version");
          }
          assert.deepStrictEqual(harness.state.getLocalInstances(), localBeforeOldPeer);

          // Encrypt an archive containing an inert linked account hint (no credential)
          const payload = yield* decodeArchivePayload({
            version: T3_ACCOUNTS_FORMAT_VERSION,
            exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
            entries: [
              {
                archiveLocalId: PortabilityArchiveLocalId.make("inert-hint-entry-1"),
                driver: DRIVER_CLAUDE,
                authMethodId: "apiKey",
                credentialOwner: "none",
                settings: {
                  displayName: "Linked Host Claude Hint",
                  enabled: true,
                },
                linkedAccountHint: {
                  hostEnvironmentId: ENV_DEST,
                  hostLabel: "Remote Host",
                  accountHint: "remote-user@example.invalid",
                  sourceInstanceId: INSTANCE_HOST_CLAUDE,
                  suggestedModes: ["host", "local_host_auth"],
                },
              },
            ],
          });
          const encrypted = yield* codec.encrypt({
            payload,
            password: Redacted.make(SYNTHETIC_SECRETS.password),
            options: { kdfProfile: FAST_KDF },
          });

          // Unknown archive format version rejected via inspectArchive with zero active reviews or state mutation
          const unknownArchiveVersion = new Uint8Array(encrypted.archiveBytes);
          new DataView(
            unknownArchiveVersion.buffer,
            unknownArchiveVersion.byteOffset,
            unknownArchiveVersion.byteLength,
          ).setUint32(10, 99, false);
          const unknownInspectExit = yield* Effect.exit(
            facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
              input: {
                archiveBytesBase64: Buffer.from(unknownArchiveVersion).toString("base64"),
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
              peerProtocolVersion: 1,
            }),
          );
          assertExitPortabilityReason(unknownInspectExit, "unsupported_version");
          assert.strictEqual(yield* reviewService.activeCount, 0);
          assert.deepStrictEqual(harness.state.getLocalInstances(), localBeforeOldPeer);

          const review = decodeReviewStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
              input: {
                archiveBytesBase64: Buffer.from(encrypted.archiveBytes).toString("base64"),
                password: Redacted.make(SYNTHETIC_SECRETS.password),
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
              peerProtocolVersion: 1,
            }),
          );
          assert.strictEqual(review.entries[0]?.compatibility, "linked_hint_only");

          const localBeforeCommit = { ...harness.state.getLocalInstances() };

          // Unsupported peer protocol on commitImport fails before consuming the active review
          const oldPeerCommitExit = yield* Effect.exit(
            facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
              input: {
                operationId: PortabilityOperationId.make("op-old-peer-commit"),
                reviewId: review.reviewId,
                expectedBinding: review.binding,
                decisions: [
                  {
                    archiveLocalId: review.entries[0]!.archiveLocalId,
                    resolution: "import_as_new",
                  },
                ],
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
              peerProtocolVersion: "0.9.0",
            }),
          );
          assertExitPortabilityReason(oldPeerCommitExit, "unsupported_version");
          assert.strictEqual(yield* reviewService.activeCount, 1);
          assert.deepStrictEqual(harness.state.getLocalInstances(), localBeforeCommit);

          const commitResult = decodeCommitResultStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.commitImport,
              input: {
                operationId: PortabilityOperationId.make("op-commit-inert-hint"),
                reviewId: review.reviewId,
                expectedBinding: review.binding,
                decisions: [
                  {
                    archiveLocalId: review.entries[0]!.archiveLocalId,
                    resolution: "import_as_new",
                  },
                ],
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
              peerProtocolVersion: 1,
            }),
          );
          assert.strictEqual(commitResult.outcomes[0]?.status, "unverified");
          assert.strictEqual(commitResult.outcomes[0]?.recoveryState, "requires_user_action");

          // Inert linked reference MUST NOT be added to runnable local ProviderInstanceConfigMap
          assert.deepStrictEqual(harness.state.getLocalInstances(), localBeforeCommit);

          // It IS stored separately as an inert linked reference
          const linkedList = decodeLinkedListStrict(
            yield* facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts,
              input: {},
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assert.strictEqual(linkedList.linkedReferences.length, 1);
          const inertRef = linkedList.linkedReferences[0]!;
          assert.strictEqual(inertRef.status, "pending");
          assert.strictEqual(inertRef.allowedExecutionModes.length, 0);
          assert.isTrue(isInertLinkedReferenceRecord(inertRef));
          assert.isFalse(
            isInertLinkedReferenceRecord(harness.state.getLocalInstances()[INSTANCE_LOCAL_CLAUDE]),
          );

          // Even if someone mixes an inert record into a map, filterRunnableLocalProviderInstances strips it
          const contaminated = {
            ...harness.state.getLocalInstances(),
            ["inert-corrupted" as ProviderInstanceId]:
              inertRef as unknown as ProviderInstanceConfig,
          };
          const cleaned = filterRunnableLocalProviderInstances(contaminated);
          assert.isFalse(Object.hasOwn(cleaned, "inert-corrupted"));
          assert.isTrue(Object.hasOwn(cleaned, INSTANCE_LOCAL_CLAUDE));

          // Attempting to run local-host-auth against the inert linked reference is denied
          const localRunExit = yield* Effect.exit(
            facade.dispatch({
              method: PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
              input: {
                grantId: inertRef.grantId,
                hostEnvironmentId: ENV_DEST,
                hostInstanceId: INSTANCE_HOST_CLAUDE,
                bindingGeneration: 1,
                threadId: THREAD_LOCAL,
                driver: DRIVER_CLAUDE,
                approvedModel: "claude-sonnet-4-6",
              },
              caller: INTERACTIVE_CALLER,
              transport: LOOPBACK_TRANSPORT,
            }),
          );
          assertExitPortabilityReason(localRunExit, "unauthorized");
        }).pipe(Effect.provide(harness.layer));
      }),
  );
});
