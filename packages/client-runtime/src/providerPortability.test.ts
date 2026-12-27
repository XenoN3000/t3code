import {
  AuthAccessWriteScope,
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
  type AuthSessionState,
} from "@t3tools/contracts/auth";
import { AuthSessionId, EnvironmentId, ProjectId } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  LinkedAccountGrantId,
  PROVIDER_PORTABILITY_WS_METHODS,
  PortabilityArchiveLocalId,
  PortabilityOperationId,
  PortabilityReviewId,
  PortabilityTransferId,
  type LinkedAccountsListResult,
  type LinkedExecutionLocationDisclosure,
  type LinkedProviderAccountGrant,
  type LinkedProviderAccountReference,
  type PortabilityAccountEligibility,
  type PortabilityCommitEntryDecision,
  type PortabilityCommitResult,
  type PortabilityEligibilityListResult,
  type PortabilityHandoffOutcome,
  type PortabilityHandoffReview,
  type PortabilityInspectionReview,
  type PortabilityReviewEntry,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import { describe, expect, it } from "@effect/vitest";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as Atom from "effect/reactivity/Atom";
import * as AtomRegistry from "effect/reactivity/AtomRegistry";

import {
  AVAILABLE_CONNECTION_STATE,
  PrimaryConnectionTarget,
  type PreparedConnection,
} from "./connection/model.ts";
import * as EnvironmentRegistry from "./connection/registry.ts";
import * as EnvironmentSupervisor from "./connection/supervisor.ts";
import * as RpcHttp from "./rpc/http.ts";
import type { RpcSession } from "./rpc/session.ts";
import { createEnvironmentSessionAtoms } from "./state/session.ts";
import {
  CORE_LINKED_ACCOUNT_METHODS,
  CORE_PROVIDER_PORTABILITY_METHODS,
  PORTABILITY_COMMAND_DESCRIPTORS,
  SINGLE_OWNER_HANDOFF_METHODS,
  applyOfflineLinkedAccountUnlink,
  assessLinkedAccountsCompatibility,
  assessPeerPortabilitySupport,
  assessProviderPortabilityCompatibility,
  assertWorkflowSnapshotHasNoSecrets,
  buildHandoffConfirmInput,
  buildMixedRetryCommitInput,
  buildPortabilityCommitInput,
  buildPortabilityExportRequest,
  buildSafePortabilityNavigationParams,
  canConfirmHandoff,
  createLinkedAccountsLocalState,
  createPortabilityEnvironmentCommands,
  createPortabilityWorkflowState,
  deriveExportSelectionSummary,
  evaluatePortabilityCommandGuard,
  extractUnresolvedEntries,
  filterDecisionsForUnresolvedEntries,
  formatIndependentAccountForPicker,
  formatLinkedAccountForPicker,
  formatLinkedAccountStatus,
  formatLinkedUnlinkOutcome,
  handoffReducer,
  hasPortabilityScopes,
  importReviewReducer,
  portabilityCommandRequiredScopes,
  portabilityWorkflowReducer,
  reconcileLinkedAccountsOnReconnect,
  recoverInterruptedWorkflow,
  sanitizeWorkflowSnapshot,
  summarizeExecutionLocation,
  supportsLinkedAccounts,
  supportsLocalHostAuth,
  supportsProviderPortability,
  supportsSingleOwnerHandoff,
  validateReviewForCommit,
  type PortabilityEnvironmentCommandsTransport,
} from "./providerPortability.ts";

const ENV_A = EnvironmentId.make("env-a");
const ENV_B = EnvironmentId.make("env-b");
const HOST_ENV = EnvironmentId.make("env-host");
const SESSION_1 = AuthSessionId.make("session-1");
const SESSION_2 = AuthSessionId.make("session-2");
const INSTANCE_CODEX_KEY = ProviderInstanceId.make("codex-key");
const INSTANCE_CODEX_CHATGPT = ProviderInstanceId.make("codex-chatgpt");
const INSTANCE_CLAUDE = ProviderInstanceId.make("claude-work");
const DRIVER_CODEX = ProviderDriverKind.make("codex");
const DRIVER_CLAUDE = ProviderDriverKind.make("claudeAgent");
const DIGEST_A = ArchiveDigest.make("a".repeat(64));
const DIGEST_B = ArchiveDigest.make("b".repeat(64));
const REVIEW_ID_1 = PortabilityReviewId.make("review-1");
const OP_ID_1 = PortabilityOperationId.make("op-1");
const OP_ID_2 = PortabilityOperationId.make("op-2");
const TRANSFER_ID_1 = PortabilityTransferId.make("transfer-1");
const GRANT_1 = LinkedAccountGrantId.make("grant-1");
const GRANT_2 = LinkedAccountGrantId.make("grant-2");
const LOCAL_A = PortabilityArchiveLocalId.make("entry-a");
const LOCAL_B = PortabilityArchiveLocalId.make("entry-b");
const LOCAL_C = PortabilityArchiveLocalId.make("entry-c");
const PROJECT_1 = ProjectId.make("project-1");

const BASE_TIME = "2026-12-26T12:00:00.000Z";
const EXPIRES_LATER = "2026-12-26T12:15:00.000Z";
const BASE_TIME_MS = Date.parse(BASE_TIME);
const EXPIRES_LATER_MS = Date.parse(EXPIRES_LATER);

function makeEligibilityList(environmentId: EnvironmentId): PortabilityEligibilityListResult {
  const keyAccount: PortabilityAccountEligibility = {
    instanceId: INSTANCE_CODEX_KEY,
    driver: DRIVER_CODEX,
    displayName: "Codex API Key",
    authMethodId: "apiKey",
    disposition: "independent_reusable",
    canExportConfig: true,
    canExportCredential: true,
    canExportSecretReference: true,
    canIncludeWarmUp: true,
    supportedExecutionModes: ["host"],
    reasons: [
      {
        code: "reusable_credential_supported",
        message: "Instance API key can be restored independently.",
        severity: "info",
      },
    ],
    fallbackAlternatives: [],
    methods: [],
    hasEndpointReviewItem: false,
    hasVaultReference: true,
  };
  const chatGptAccount: PortabilityAccountEligibility = {
    instanceId: INSTANCE_CODEX_CHATGPT,
    driver: DRIVER_CODEX,
    displayName: "ChatGPT Work",
    authMethodId: "chatgpt",
    disposition: "single_owner_handoff",
    canExportConfig: true,
    canExportCredential: false,
    canExportSecretReference: false,
    canIncludeWarmUp: false,
    supportedExecutionModes: ["host"],
    reasons: [
      {
        code: "concurrent_oauth_prohibited",
        message: "Exclusive ChatGPT sessions require single-owner handoff.",
        severity: "warning",
      },
    ],
    fallbackAlternatives: [
      {
        kind: "single_owner_handoff",
        label: "Transfer via handoff",
      },
    ],
    methods: [],
    hasEndpointReviewItem: false,
    hasVaultReference: false,
  };
  return {
    environmentId,
    accounts: [keyAccount, chatGptAccount],
  };
}

function makeReviewEntry(
  overrides: Partial<PortabilityReviewEntry> & {
    readonly archiveLocalId: PortabilityReviewEntry["archiveLocalId"];
  },
): PortabilityReviewEntry {
  return {
    driver: DRIVER_CODEX,
    displayName: "Account",
    disposition: "independent_reusable",
    compatibility: "compatible",
    conflictStatus: "none",
    defaultResolution: "import_as_new",
    allowedResolutions: ["skip", "import_as_new", "replace"],
    hasCredential: true,
    hasWarmUpPreference: false,
    unavailableModels: [],
    endpointReviewItems: [],
    vaultReviewItems: [],
    reasons: [],
    fallbackAlternatives: [],
    ...overrides,
  };
}

function makeReview(
  environmentId: EnvironmentId,
  entries: ReadonlyArray<PortabilityReviewEntry>,
  overrides: Partial<PortabilityInspectionReview> = {},
): PortabilityInspectionReview {
  return {
    reviewId: REVIEW_ID_1,
    formatVersion: 1,
    binding: {
      sessionId: SESSION_1,
      destinationEnvironmentId: environmentId,
      archiveDigest: DIGEST_A,
      instanceRevisions: {
        [INSTANCE_CODEX_KEY]: 3,
      },
      destinationSettingsRevision: 7,
    },
    inspectedAt: BASE_TIME,
    expiresAt: EXPIRES_LATER,
    entries: [...entries],
    status: "active",
    ...overrides,
  };
}

function makeLinkedReference(
  overrides: Partial<LinkedProviderAccountReference> = {},
): LinkedProviderAccountReference {
  return {
    grantId: GRANT_1,
    hostEnvironmentId: HOST_ENV,
    hostLabel: "Workstation",
    hostInstanceId: INSTANCE_CLAUDE,
    consumerInstanceId: ProviderInstanceId.make("linked-claude-1"),
    driver: DRIVER_CLAUDE,
    displayName: "Claude (Workstation)",
    accountHint: "alice@example.com",
    bindingGeneration: 1,
    allowedExecutionModes: ["host"],
    preferredExecutionMode: "host",
    status: "active",
    ...overrides,
  };
}

function makeSessionState(scopes: NonNullable<AuthSessionState["scopes"]>): AuthSessionState {
  return {
    authenticated: true,
    auth: {
      policy: "remote-reachable",
      bootstrapMethods: [],
      sessionMethods: [],
      sessionCookieName: "t3_session",
    },
    scopes,
  };
}

function makeCommandHarness(
  scopes: NonNullable<AuthSessionState["scopes"]>,
  overrides: Partial<PortabilityEnvironmentCommandsTransport<Error>> = {},
) {
  const calls: Array<{ readonly method: string; readonly environmentId: EnvironmentId }> = [];
  const target = new PrimaryConnectionTarget({
    environmentId: ENV_A,
    label: "Environment A",
    httpBaseUrl: "https://env-a.example.test",
    wsBaseUrl: "wss://env-a.example.test",
  });
  const prepared: PreparedConnection = {
    environmentId: target.environmentId,
    label: target.label,
    httpBaseUrl: "https://env-a.example.test",
    socketUrl: "wss://env-a.example.test/ws",
    httpAuthorization: { _tag: "Bearer", token: "test-token" },
    target,
  };
  const session = makeSessionState(scopes);

  const transport: PortabilityEnvironmentCommandsTransport<Error> = {
    listEligibility: (_input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.listEligibility, environmentId });
        return makeEligibilityList(environmentId);
      }),
    exportArchive: (_input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive, environmentId });
        return { exported: true };
      }),
    inspectArchive: (_input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.inspectArchive, environmentId });
        return makeReview(environmentId, [makeReviewEntry({ archiveLocalId: LOCAL_A })]);
      }),
    cancelReview: (_input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.cancelReview, environmentId });
        return { cancelled: true };
      }),
    commitImport: (input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.commitImport, environmentId });
        return {
          operationId: input.operationId,
          reviewId: input.reviewId,
          environmentId,
          replayedFromIdempotency: false,
          committedAt: BASE_TIME,
          outcomes: [],
          errors: [],
        };
      }),
    prepareHandoff: (_input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.prepareHandoff, environmentId });
        return {
          transferId: TRANSFER_ID_1,
          sourceEnvironmentId: ENV_A,
          destinationEnvironmentId: ENV_B,
          sourceInstanceId: INSTANCE_CODEX_CHATGPT,
          driver: DRIVER_CODEX,
          authMethodId: "chatgpt",
          sourceImpact: {
            impactKind: "source_unchanged_fresh_signin",
            summary: "Source session remains active.",
            sourceInstanceId: INSTANCE_CODEX_CHATGPT,
            sourceEnvironmentId: ENV_A,
            requiresSourceReauthAfterTransfer: false,
          },
          confirmationDigest: DIGEST_A,
          expiresAt: EXPIRES_LATER,
          alternatives: [],
        };
      }),
    confirmHandoff: (_input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff, environmentId });
        return {
          transferId: TRANSFER_ID_1,
          status: "transferred",
          sourceInstanceId: INSTANCE_CODEX_CHATGPT,
          sourceImpactApplied: false,
          destinationVerified: true,
          completedAt: BASE_TIME,
          fallbackAlternatives: [],
        };
      }),
    listLinkedAccounts: (_input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts, environmentId });
        return {
          environmentId,
          hostedGrants: [],
          linkedReferences: [],
        };
      }),
    requestLinkedGrant: (input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant, environmentId });
        return [
          {
            grantId: GRANT_1,
            hostEnvironmentId: input.hostEnvironmentId,
            hostInstanceId: input.hostInstanceIds[0],
            driver: DRIVER_CLAUDE,
            consumer: { environmentId },
            bindingGeneration: 1,
            allowedExecutionModes: input.requestedExecutionModes,
            scopes: [...input.requestedScopes],
            status: "pending",
            allowOnwardDelegation: false,
            grantedAt: BASE_TIME,
            expiresAt: null,
          } satisfies LinkedProviderAccountGrant,
        ];
      }),
    decideLinkedGrant: (input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.decideLinkedGrant, environmentId });
        return {
          grantId: input.grantId,
          hostEnvironmentId: environmentId,
          hostInstanceId: INSTANCE_CLAUDE,
          driver: DRIVER_CLAUDE,
          consumer: { environmentId: ENV_B },
          bindingGeneration: 1,
          allowedExecutionModes: ["host"],
          scopes: [...input.approvedScopes],
          status: input.approved ? "active" : "revoked",
          allowOnwardDelegation: false,
          grantedAt: BASE_TIME,
          expiresAt: null,
        };
      }),
    revokeLinkedGrant: (input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.revokeLinkedGrant, environmentId });
        return {
          grantId: input.grantId,
          hostEnvironmentId: environmentId,
          hostInstanceId: INSTANCE_CLAUDE,
          driver: DRIVER_CLAUDE,
          consumer: { environmentId: ENV_B },
          bindingGeneration: 1,
          allowedExecutionModes: ["host"],
          scopes: [],
          status: "revoked",
          allowOnwardDelegation: false,
          grantedAt: BASE_TIME,
          expiresAt: null,
        };
      }),
    unlinkLinkedAccount: (input, environmentId) =>
      Effect.sync(() => {
        calls.push({ method: PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount, environmentId });
        return {
          grantId: input.grantId,
          unlinked: true,
          status: input.offline ? "pending_host_revocation" : "revoked",
        };
      }),
    discloseExecutionLocation: (input, environmentId) =>
      Effect.sync(() => {
        calls.push({
          method: PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
          environmentId,
        });
        return {
          grantId: input.grantId,
          selectedMode: input.selectedMode,
          availableModes: ["host"],
          hostEnvironmentId: HOST_ENV,
          executionEnvironmentId: HOST_ENV,
          checkoutLocation: "host_workspace",
          modelExchangeFlowDescription: "Runs on host.",
          credentialsRemainOnHost: true,
          alternatives: [],
        } satisfies LinkedExecutionLocationDisclosure;
      }),
    ...overrides,
  };

  const makeLayer = Effect.gen(function* () {
    const rpcSession = { closed: Effect.never } as unknown as RpcSession;
    const supervisor = EnvironmentSupervisor.EnvironmentSupervisor.of({
      target,
      state: yield* SubscriptionRef.make(AVAILABLE_CONNECTION_STATE),
      session: yield* SubscriptionRef.make(Option.some(rpcSession)),
      prepared: yield* SubscriptionRef.make(Option.some(prepared)),
      connect: Effect.void,
      disconnect: Effect.void,
      retryNow: Effect.void,
      checkHttpOrigin: Effect.void,
    } satisfies EnvironmentSupervisor.EnvironmentSupervisor["Service"]);
    const followStream: EnvironmentRegistry.EnvironmentRegistry["Service"]["followStream"] = (
      _environmentId,
      stream,
    ) => Stream.provideService(stream, EnvironmentSupervisor.EnvironmentSupervisor, supervisor);
    const run: EnvironmentRegistry.EnvironmentRegistry["Service"]["run"] = (
      _environmentId,
      effect,
    ) => Effect.provideService(effect, EnvironmentSupervisor.EnvironmentSupervisor, supervisor);
    const runtime = Atom.runtime(
      Layer.mergeAll(
        Layer.succeed(
          EnvironmentRegistry.EnvironmentRegistry,
          EnvironmentRegistry.EnvironmentRegistry.of({
            followStream,
            run,
          } as unknown as EnvironmentRegistry.EnvironmentRegistry["Service"]),
        ),
        RpcHttp.layerRemoteHttpClient(
          async () => new Response(JSON.stringify(session), { status: 200 }),
        ),
        Layer.succeed(Clock.Clock, yield* Clock.Clock),
      ),
    );
    const registry = yield* Effect.acquireRelease(Effect.sync(AtomRegistry.make), (reg) =>
      Effect.sync(() => reg.dispose()),
    );
    const commands = createPortabilityEnvironmentCommands(runtime, transport);
    const sessionAtom = createEnvironmentSessionAtoms(runtime).sessionStateAtom(ENV_A);
    return { registry, commands, calls, target, sessionAtom };
  });

  return makeLayer;
}

describe("providerPortability", () => {
  describe("multi-environment isolation and interrupted workflow recovery", () => {
    it("isolates export, import, and handoff state by environment and wipes secrets on disconnect", () => {
      let workflow = createPortabilityWorkflowState();
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "hydrate_eligibility",
          environmentId: ENV_A,
          result: makeEligibilityList(ENV_A),
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "hydrate_eligibility",
          environmentId: ENV_B,
          result: makeEligibilityList(ENV_B),
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "toggle_account",
          environmentId: ENV_A,
          instanceId: INSTANCE_CODEX_KEY,
          selected: true,
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "set_account_option",
          environmentId: ENV_A,
          instanceId: INSTANCE_CODEX_KEY,
          option: "includeCredential",
          value: true,
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "set_password_loss_acknowledged",
          environmentId: ENV_A,
          acknowledged: true,
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "set_password_draft",
          environmentId: ENV_A,
          password: "correct-horse-battery",
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "toggle_account",
          environmentId: ENV_B,
          instanceId: INSTANCE_CODEX_KEY,
          selected: true,
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "set_password_draft",
          environmentId: ENV_B,
          password: "env-b-secret-pass",
        },
      });

      const reviewA = makeReview(ENV_A, [makeReviewEntry({ archiveLocalId: LOCAL_A })]);
      const reviewB = makeReview(ENV_B, [makeReviewEntry({ archiveLocalId: LOCAL_B })]);
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "import",
        action: {
          type: "set_archive_draft",
          environmentId: ENV_A,
          fileName: "a.t3accounts",
          archiveDigest: DIGEST_A,
          archiveBytesBase64: "AQID",
          password: "import-password-a",
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "import",
        action: { type: "hydrate_review", environmentId: ENV_A, review: reviewA },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "import",
        action: {
          type: "set_archive_draft",
          environmentId: ENV_B,
          fileName: "b.t3accounts",
          archiveDigest: DIGEST_A,
          archiveBytesBase64: "BAUG",
          password: "import-password-b",
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "import",
        action: { type: "hydrate_review", environmentId: ENV_B, review: reviewB },
      });

      const handoffReviewA: PortabilityHandoffReview = {
        transferId: TRANSFER_ID_1,
        sourceEnvironmentId: ENV_A,
        destinationEnvironmentId: ENV_B,
        sourceInstanceId: INSTANCE_CODEX_CHATGPT,
        driver: DRIVER_CODEX,
        authMethodId: "chatgpt",
        sourceImpact: {
          impactKind: "source_unchanged_fresh_signin",
          summary: "Source stays active.",
          sourceInstanceId: INSTANCE_CODEX_CHATGPT,
          sourceEnvironmentId: ENV_A,
          requiresSourceReauthAfterTransfer: false,
        },
        confirmationDigest: DIGEST_A,
        expiresAt: EXPIRES_LATER,
        alternatives: [],
      };
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "handoff",
        action: { type: "hydrate_handoff_review", environmentId: ENV_A, review: handoffReviewA },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "handoff",
        action: { type: "set_accepted_source_impact", environmentId: ENV_A, accepted: true },
      });

      // Disconnecting ENV_A wipes ENV_A secrets and invalidates its pending review/handoff without touching ENV_B.
      const recovered = recoverInterruptedWorkflow(workflow, {
        environmentId: ENV_A,
        reason: "disconnected",
      });

      expect(recovered.exportsByEnvironment[ENV_A]!.passwordDraft).toBeNull();
      expect(recovered.exportsByEnvironment[ENV_A]!.acknowledgePasswordLossWarning).toBe(false);
      expect(recovered.exportsByEnvironment[ENV_A]!.lastInterruptionReason).toBe("disconnected");
      expect(recovered.exportsByEnvironment[ENV_A]!.accounts[INSTANCE_CODEX_KEY]!.selected).toBe(
        true,
      );
      expect(recovered.importsByEnvironment[ENV_A]!.secretDraft).toBeNull();
      expect(recovered.importsByEnvironment[ENV_A]!.review?.status).toBe("stale");
      expect(recovered.handoffsByEnvironment[ENV_A]!.phase).toBe("idle");
      expect(recovered.handoffsByEnvironment[ENV_A]!.acceptedSourceImpact).toBe(false);

      expect(Redacted.value(recovered.exportsByEnvironment[ENV_B]!.passwordDraft!)).toBe(
        "env-b-secret-pass",
      );
      expect(recovered.importsByEnvironment[ENV_B]!.secretDraft).not.toBeNull();
      expect(recovered.importsByEnvironment[ENV_B]!.review?.status).toBe("active");

      // Backgrounding without environmentId clears secrets and invalidates reviews across all environments.
      const backgrounded = portabilityWorkflowReducer(recovered, {
        scope: "interrupt",
        reason: "backgrounded",
      });
      expect(backgrounded.exportsByEnvironment[ENV_B]!.passwordDraft).toBeNull();
      expect(backgrounded.importsByEnvironment[ENV_B]!.secretDraft).toBeNull();
      expect(backgrounded.importsByEnvironment[ENV_B]!.review?.status).toBe("stale");

      // Removing ENV_A removes only ENV_A state.
      const removed = recoverInterruptedWorkflow(backgrounded, {
        environmentId: ENV_A,
        reason: "environment_removed",
      });
      expect(removed.exportsByEnvironment[ENV_A]).toBeUndefined();
      expect(removed.importsByEnvironment[ENV_A]).toBeUndefined();
      expect(removed.handoffsByEnvironment[ENV_A]).toBeUndefined();
      expect(removed.exportsByEnvironment[ENV_B]).toBeDefined();

      // Persistence snapshot strips all passwords, archive bytes, and redacted drafts.
      const snapshot = sanitizeWorkflowSnapshot(workflow);
      expect(snapshot.exportsByEnvironment[ENV_A]!.hasPasswordDraft).toBe(false);
      expect(snapshot.importsByEnvironment[ENV_A]!.hasSecretDraft).toBe(false);
      assertWorkflowSnapshotHasNoSecrets(snapshot);
      expect(() =>
        assertWorkflowSnapshotHasNoSecrets({ ...snapshot, leaked: { apiKey: "sk-secret" } }),
      ).toThrow();
      expect(
        buildSafePortabilityNavigationParams({
          environmentId: ENV_A,
          tab: "import",
          reviewId: REVIEW_ID_1,
        }),
      ).toEqual({
        environmentId: ENV_A,
        tab: "import",
        reviewId: REVIEW_ID_1,
      });
    });

    it("enforces export selection summary and clamps disallowed credential export flags", () => {
      let workflow = createPortabilityWorkflowState();
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "hydrate_eligibility",
          environmentId: ENV_A,
          result: makeEligibilityList(ENV_A),
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "toggle_account",
          environmentId: ENV_A,
          instanceId: INSTANCE_CODEX_CHATGPT,
          selected: true,
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "set_account_option",
          environmentId: ENV_A,
          instanceId: INSTANCE_CODEX_CHATGPT,
          option: "includeCredential",
          value: true,
        },
      });

      const envState = workflow.exportsByEnvironment[ENV_A]!;
      expect(envState.accounts[INSTANCE_CODEX_CHATGPT]!.includeCredential).toBe(false);

      const summaryNoPassword = deriveExportSelectionSummary(envState);
      expect(summaryNoPassword.canSubmit).toBe(false);
      expect(summaryNoPassword.warnings).toHaveLength(1);
      expect(summaryNoPassword.warnings[0]!.singleOwnerHandoffAvailable).toBe(true);
      expect(buildPortabilityExportRequest(envState).ok).toBe(false);

      // Selecting the key account with credential requires password-loss acknowledgement.
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "toggle_account",
          environmentId: ENV_A,
          instanceId: INSTANCE_CODEX_KEY,
          selected: true,
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "set_account_option",
          environmentId: ENV_A,
          instanceId: INSTANCE_CODEX_KEY,
          option: "includeCredential",
          value: true,
        },
      });
      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "set_password_draft",
          environmentId: ENV_A,
          password: "valid-password-123",
        },
      });
      expect(deriveExportSelectionSummary(workflow.exportsByEnvironment[ENV_A]!).canSubmit).toBe(
        false,
      );

      workflow = portabilityWorkflowReducer(workflow, {
        scope: "export",
        action: {
          type: "set_password_loss_acknowledged",
          environmentId: ENV_A,
          acknowledged: true,
        },
      });
      const built = buildPortabilityExportRequest(workflow.exportsByEnvironment[ENV_A]!, {
        operationId: OP_ID_1,
      });
      expect(built.ok).toBe(true);
      if (built.ok) {
        expect(built.request.operationId).toBe(OP_ID_1);
        expect(built.request.selections).toHaveLength(2);
        expect(Redacted.value(built.secretRequest.password)).toBe("valid-password-123");
      }
    });
  });

  describe("unsupported peers and protocol compatibility", () => {
    it("detects older or partial peers and surfaces fallback alternatives", () => {
      expect(supportsProviderPortability(undefined)).toBe(false);
      expect(supportsLinkedAccounts(null)).toBe(false);
      expect(supportsSingleOwnerHandoff([])).toBe(false);
      expect(supportsLocalHostAuth({})).toBe(false);

      const partialPeer = [PROVIDER_PORTABILITY_WS_METHODS.listEligibility];
      const partialAssessment = assessProviderPortabilityCompatibility(partialPeer);
      expect(partialAssessment.supported).toBe(false);
      expect(partialAssessment.missingMethods).toContain(
        PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
      );
      expect(partialAssessment.unavailableReason).toContain("part of provider account portability");
      expect(partialAssessment.fallbackAlternatives.map((alt) => alt.kind)).toContain("sign_in");

      const legacyAssessment = assessLinkedAccountsCompatibility([]);
      expect(legacyAssessment.supported).toBe(false);
      expect(legacyAssessment.fallbackAlternatives.map((alt) => alt.kind)).toEqual([
        "sign_in",
        "config_only_import",
      ]);

      const fullMethods = [
        ...CORE_PROVIDER_PORTABILITY_METHODS,
        ...SINGLE_OWNER_HANDOFF_METHODS,
        ...CORE_LINKED_ACCOUNT_METHODS,
        PROVIDER_PORTABILITY_WS_METHODS.authorizeLocalModelRun,
      ];
      const fullSupport = assessPeerPortabilitySupport(fullMethods);
      expect(fullSupport.portability.supported).toBe(true);
      expect(fullSupport.linkedAccounts.supported).toBe(true);
      expect(fullSupport.singleOwnerHandoffSupported).toBe(true);
      expect(fullSupport.localHostAuthSupported).toBe(true);

      const guardUnsupported = evaluatePortabilityCommandGuard({
        method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
        session: makeSessionState([AuthProvidersManageScope, AuthAccessWriteScope]),
        peerMethods: [],
        isInteractiveUser: true,
      });
      expect(guardUnsupported.allowed).toBe(false);
      if (!guardUnsupported.allowed) {
        expect(guardUnsupported.reason).toBe("unsupported_peer");
      }

      const guardNonInteractive = evaluatePortabilityCommandGuard({
        method: PROVIDER_PORTABILITY_WS_METHODS.confirmHandoff,
        session: makeSessionState([AuthProvidersManageScope, AuthAccessWriteScope]),
        peerMethods: fullMethods,
        isInteractiveUser: false,
      });
      expect(guardNonInteractive.allowed).toBe(false);
      if (!guardNonInteractive.allowed) {
        expect(guardNonInteractive.reason).toBe("interactive_required");
      }
    });
  });

  describe("stale reviews, conflict defaults, and endpoint/vault approvals", () => {
    it("rejects stale, cancelled, expired, mismatched, and unapproved reviews", () => {
      const entryWithApprovals = makeReviewEntry({
        archiveLocalId: LOCAL_A,
        conflictStatus: "display_name_collision",
        defaultResolution: "replace",
        allowedResolutions: ["skip", "import_as_new"],
        suggestedDisplayName: "Codex Imported (2)",
        endpointReviewItems: [
          {
            endpointOrigin: "https://router.example.test",
            kind: "external_server",
            requiresExplicitApproval: true,
            approved: false,
          },
        ],
        vaultReviewItems: [
          {
            secretProvider: SecretProviderId.make("onepassword"),
            referencePath: SecretReferencePath.make("op://Vault/Item/key"),
            targetField: "apiKey",
            availableOnDestination: true,
            requiresExplicitBinding: true,
            approved: false,
          },
        ],
      });

      const review = makeReview(ENV_A, [entryWithApprovals]);
      let state = importReviewReducer(
        {
          environmentId: ENV_A,
          fileName: "backup.t3accounts",
          archiveDigest: DIGEST_A,
          secretDraft: null,
          review: null,
          decisionsByLocalId: {},
          warmUpOptions: {
            mapPreferences: false,
            enableAutomation: false,
            replaceSharedPrompt: false,
          },
          invalidatedReason: null,
          lastCommitResult: null,
        },
        { type: "hydrate_review", environmentId: ENV_A, review },
      );

      // Conflicts default to skip, and disallowed resolutions (replace) are blocked.
      expect(state.decisionsByLocalId[LOCAL_A]!.resolution).toBe("skip");
      state = importReviewReducer(state, {
        type: "set_entry_resolution",
        environmentId: ENV_A,
        archiveLocalId: LOCAL_A,
        resolution: "replace",
      });
      expect(state.decisionsByLocalId[LOCAL_A]!.resolution).toBe("skip");

      // Selecting import_as_new triggers approval_required until endpoint and vault items are approved.
      state = importReviewReducer(state, {
        type: "set_entry_resolution",
        environmentId: ENV_A,
        archiveLocalId: LOCAL_A,
        resolution: "import_as_new",
      });
      const missingApprovals = validateReviewForCommit(state, { nowMs: BASE_TIME_MS });
      expect(missingApprovals.valid).toBe(false);
      if (!missingApprovals.valid) {
        expect(missingApprovals.reason).toBe("approval_required");
        expect(missingApprovals.blockedEntryIds).toEqual([LOCAL_A]);
      }

      state = importReviewReducer(state, {
        type: "set_endpoint_approval",
        environmentId: ENV_A,
        archiveLocalId: LOCAL_A,
        endpointOrigin: "https://router.example.test/",
        approved: true,
      });
      state = importReviewReducer(state, {
        type: "set_vault_approval",
        environmentId: ENV_A,
        archiveLocalId: LOCAL_A,
        reference: {
          provider: SecretProviderId.make("onepassword"),
          reference: SecretReferencePath.make("op://Vault/Item/key"),
        },
        approved: true,
      });
      expect(validateReviewForCommit(state, { nowMs: BASE_TIME_MS })).toEqual({ valid: true });

      // Stale checks: expiry, digest mismatch, session change, instance revision drift, settings revision drift, file clear.
      const expired = validateReviewForCommit(state, { nowMs: EXPIRES_LATER_MS });
      expect(expired.valid).toBe(false);
      if (!expired.valid) expect(expired.reason).toBe("review_expired");

      const wrongDigest = validateReviewForCommit(state, {
        nowMs: BASE_TIME_MS,
        currentArchiveDigest: DIGEST_B,
      });
      expect(wrongDigest.valid).toBe(false);
      if (!wrongDigest.valid) expect(wrongDigest.reason).toBe("stale_review");

      const wrongSession = validateReviewForCommit(state, {
        nowMs: BASE_TIME_MS,
        currentSessionId: SESSION_2,
      });
      expect(wrongSession.valid).toBe(false);
      if (!wrongSession.valid) expect(wrongSession.reason).toBe("stale_review");

      const driftedInstance = validateReviewForCommit(state, {
        nowMs: BASE_TIME_MS,
        currentInstanceRevisions: { [INSTANCE_CODEX_KEY]: 4 },
      });
      expect(driftedInstance.valid).toBe(false);
      if (!driftedInstance.valid) expect(driftedInstance.reason).toBe("stale_review");

      const driftedSettings = validateReviewForCommit(state, {
        nowMs: BASE_TIME_MS,
        currentDestinationSettingsRevision: 8,
      });
      expect(driftedSettings.valid).toBe(false);
      if (!driftedSettings.valid) expect(driftedSettings.reason).toBe("stale_review");

      const cancelled = importReviewReducer(state, {
        type: "mark_review_status",
        environmentId: ENV_A,
        status: "cancelled",
      });
      const cancelledValidation = validateReviewForCommit(cancelled, { nowMs: BASE_TIME_MS });
      expect(cancelledValidation.valid).toBe(false);
      if (!cancelledValidation.valid) expect(cancelledValidation.reason).toBe("review_cancelled");

      // Changing or clearing the file draft invalidates the active review.
      const clearedFile = importReviewReducer(state, {
        type: "set_archive_draft",
        environmentId: ENV_A,
        fileName: null,
      });
      expect(clearedFile.secretDraft).toBeNull();
      expect(clearedFile.review?.status).toBe("stale");

      const commitBuilt = buildPortabilityCommitInput(state, {
        operationId: OP_ID_1,
        context: { nowMs: BASE_TIME_MS },
      });
      expect(commitBuilt.ok).toBe(true);
      if (commitBuilt.ok) {
        expect(commitBuilt.commitInput.decisions[0]!.approvedEndpointOrigins).toEqual([
          "https://router.example.test/",
        ]);
      }
    });
  });

  describe("permission guards and guarded commands", () => {
    it("derives dynamic CLIENT_GUARDED_RPC_SCOPES and redacts telemetry metadata", () => {
      const configExportInput = {
        selections: [
          {
            instanceId: INSTANCE_CODEX_KEY,
            includeSettings: true,
            includeCredential: false,
            includeSecretReferences: false,
            includeWarmUpPreference: false,
            includeLinkedHint: false,
          },
        ],
        includeWarmUpPrompt: false,
        acknowledgePasswordLossWarning: false,
      };
      const secretExportInput = {
        ...configExportInput,
        selections: [
          {
            ...configExportInput.selections[0]!,
            includeCredential: true,
          },
        ],
        password: Redacted.make("super-secret-password"),
      };

      expect(
        portabilityCommandRequiredScopes(
          PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
          configExportInput,
        ),
      ).toEqual([AuthProvidersManageScope]);
      expect(
        portabilityCommandRequiredScopes(
          PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
          secretExportInput,
        ),
      ).toEqual([AuthProvidersManageScope, AuthAccessWriteScope]);

      const manageOnly = makeSessionState([AuthProvidersManageScope]);
      expect(
        hasPortabilityScopes(
          manageOnly,
          PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
          configExportInput,
        ),
      ).toBe(true);
      expect(
        hasPortabilityScopes(
          manageOnly,
          PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
          secretExportInput,
        ),
      ).toBe(false);

      const telemetry =
        PORTABILITY_COMMAND_DESCRIPTORS[
          PROVIDER_PORTABILITY_WS_METHODS.exportArchive
        ].redactTelemetry(secretExportInput);
      expect(telemetry).toEqual({
        method: PROVIDER_PORTABILITY_WS_METHODS.exportArchive,
        selectionCount: 1,
        includesCredentials: true,
        includesSecretReferences: false,
        hasPassword: true,
      });
      expect(JSON.stringify(telemetry)).not.toContain("super-secret-password");
    });

    it.effect("gates guarded commands with permissionAtom and blocks unauthorized execution", () =>
      Effect.scoped(
        Effect.gen(function* () {
          const readOnlyHarness = yield* makeCommandHarness([AuthOrchestrationReadScope]);
          const { registry, commands, calls, sessionAtom } = readOnlyHarness;

          yield* AtomRegistry.mount(registry, sessionAtom);
          yield* AtomRegistry.getResult(registry, sessionAtom, { suspendOnWaiting: false });

          expect(registry.get(commands.listLinkedAccounts.permissionAtom(ENV_A))).toBe(true);
          expect(registry.get(commands.listEligibility.permissionAtom(ENV_A))).toBe(false);
          expect(
            registry.get(
              commands.exportArchive.permissionAtom(ENV_A, {
                selections: [
                  {
                    instanceId: INSTANCE_CODEX_KEY,
                    includeSettings: true,
                    includeCredential: true,
                    includeSecretReferences: false,
                    includeWarmUpPreference: false,
                    includeLinkedHint: false,
                  },
                ],
                includeWarmUpPrompt: false,
                acknowledgePasswordLossWarning: true,
              }),
            ),
          ).toBe(false);

          const deniedExit = yield* Effect.exit(
            commands.exportArchive.run(registry, {
              environmentId: ENV_A,
              input: {
                selections: [
                  {
                    instanceId: INSTANCE_CODEX_KEY,
                    includeSettings: true,
                    includeCredential: true,
                    includeSecretReferences: false,
                    includeWarmUpPreference: false,
                    includeLinkedHint: false,
                  },
                ],
                includeWarmUpPrompt: false,
                acknowledgePasswordLossWarning: true,
                password: Redacted.make("secret-pass-1"),
              },
            }),
          );
          expect(Exit.isFailure(deniedExit)).toBe(true);
          expect(calls).toHaveLength(0);

          const listed = yield* commands.listLinkedAccounts.run(registry, {
            environmentId: ENV_A,
            input: {},
          });
          expect(listed.environmentId).toBe(ENV_A);
          expect(calls).toEqual([
            {
              method: PROVIDER_PORTABILITY_WS_METHODS.listLinkedAccounts,
              environmentId: ENV_A,
            },
          ]);
        }),
      ),
    );

    it.effect("allows authorized commands across export, review, commit, handoff, and grants", () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fullHarness = yield* makeCommandHarness([
            AuthProvidersManageScope,
            AuthAccessWriteScope,
            AuthOrchestrationReadScope,
            AuthOrchestrationOperateScope,
          ]);
          const { registry, commands, calls } = fullHarness;

          const review = yield* commands.inspectArchive.run(registry, {
            environmentId: ENV_A,
            input: {
              archiveBytesBase64: "AQID",
              password: Redacted.make("secret-pass-1"),
            },
          });
          expect(review.reviewId).toBe(REVIEW_ID_1);

          const requestedGrants = yield* commands.requestLinkedGrant.run(registry, {
            environmentId: ENV_A,
            input: {
              hostEnvironmentId: HOST_ENV,
              hostInstanceIds: [INSTANCE_CLAUDE],
              requestedExecutionModes: ["host"],
              requestedScopes: [],
            },
          });
          expect(requestedGrants).toHaveLength(1);
          expect(requestedGrants[0]?.grantId).toBe(GRANT_1);

          const disclosed = yield* commands.discloseExecutionLocation.run(registry, {
            environmentId: ENV_A,
            input: {
              grantId: GRANT_1,
              selectedMode: "host",
              projectId: PROJECT_1,
            },
          });
          expect(disclosed.credentialsRemainOnHost).toBe(true);

          const unlinked = yield* commands.unlinkLinkedAccount.run(registry, {
            environmentId: ENV_A,
            input: {
              grantId: GRANT_1,
              offline: true,
            },
          });
          expect(unlinked.status).toBe("pending_host_revocation");
          expect(calls.map((c) => c.method)).toEqual([
            PROVIDER_PORTABILITY_WS_METHODS.inspectArchive,
            PROVIDER_PORTABILITY_WS_METHODS.requestLinkedGrant,
            PROVIDER_PORTABILITY_WS_METHODS.discloseExecutionLocation,
            PROVIDER_PORTABILITY_WS_METHODS.unlinkLinkedAccount,
          ]);
        }),
      ),
    );
  });

  describe("mixed-result retry", () => {
    it("retries only unresolved entries without re-applying imported or skipped entries", () => {
      const commitResult: PortabilityCommitResult = {
        operationId: OP_ID_1,
        reviewId: REVIEW_ID_1,
        environmentId: ENV_A,
        replayedFromIdempotency: false,
        committedAt: BASE_TIME,
        outcomes: [
          {
            archiveLocalId: LOCAL_A,
            driver: DRIVER_CODEX,
            status: "imported",
            resolution: "import_as_new",
            committedInstanceId: INSTANCE_CODEX_KEY,
            verificationStatus: "verified",
            recoveryState: "complete",
            reasons: [],
            fallbackAlternatives: [],
          },
          {
            archiveLocalId: LOCAL_B,
            driver: DRIVER_CODEX,
            status: "skipped",
            resolution: "skip",
            verificationStatus: "not_applicable",
            recoveryState: "complete",
            reasons: [],
            fallbackAlternatives: [],
          },
          {
            archiveLocalId: LOCAL_C,
            driver: DRIVER_CLAUDE,
            status: "failed",
            resolution: "import_as_new",
            verificationStatus: "unverified",
            recoveryState: "requires_user_action",
            error: {
              code: "vault_reference_unresolved",
              message: "Bind destination secret reference before retrying.",
              retryable: true,
            },
            reasons: [],
            fallbackAlternatives: [],
          },
        ],
        errors: [],
      };

      const unresolved = extractUnresolvedEntries(commitResult);
      expect(unresolved.map((entry) => entry.archiveLocalId)).toEqual([LOCAL_C]);
      expect(unresolved[0]!.retryable).toBe(true);

      const allDecisions: ReadonlyArray<PortabilityCommitEntryDecision> = [
        {
          archiveLocalId: LOCAL_A,
          resolution: "import_as_new",
          allowDisabledConfigOnly: false,
          approvedEndpointOrigins: [],
          approvedVaultReferences: [],
          includeWarmUpPreference: false,
        },
        {
          archiveLocalId: LOCAL_B,
          resolution: "skip",
          allowDisabledConfigOnly: false,
          approvedEndpointOrigins: [],
          approvedVaultReferences: [],
          includeWarmUpPreference: false,
        },
        {
          archiveLocalId: LOCAL_C,
          resolution: "import_as_new",
          allowDisabledConfigOnly: false,
          approvedEndpointOrigins: [],
          approvedVaultReferences: [],
          includeWarmUpPreference: false,
        },
      ];
      expect(
        filterDecisionsForUnresolvedEntries(commitResult, allDecisions).map(
          (decision) => decision.archiveLocalId,
        ),
      ).toEqual([LOCAL_C]);

      const freshReview = makeReview(ENV_A, [
        makeReviewEntry({ archiveLocalId: LOCAL_A }),
        makeReviewEntry({ archiveLocalId: LOCAL_B, defaultResolution: "skip" }),
        makeReviewEntry({ archiveLocalId: LOCAL_C, driver: DRIVER_CLAUDE }),
      ]);
      const retryState = importReviewReducer(
        {
          environmentId: ENV_A,
          fileName: "backup.t3accounts",
          archiveDigest: DIGEST_A,
          secretDraft: null,
          review: null,
          decisionsByLocalId: {},
          warmUpOptions: {
            mapPreferences: false,
            enableAutomation: false,
            replaceSharedPrompt: false,
          },
          invalidatedReason: null,
          lastCommitResult: null,
        },
        { type: "hydrate_review", environmentId: ENV_A, review: freshReview },
      );

      const retryInput = buildMixedRetryCommitInput(retryState, commitResult, {
        operationId: OP_ID_2,
        context: { nowMs: BASE_TIME_MS },
      });
      expect(retryInput.ok).toBe(true);
      if (retryInput.ok) {
        expect(retryInput.retriedEntryIds).toEqual([LOCAL_C]);
        expect(retryInput.commitInput.decisions.map((d) => d.archiveLocalId)).toEqual([LOCAL_C]);
      }

      const allResolvedResult: PortabilityCommitResult = {
        ...commitResult,
        outcomes: [commitResult.outcomes[0]!, commitResult.outcomes[1]!],
      };
      const nothingToRetry = buildMixedRetryCommitInput(retryState, allResolvedResult, {
        operationId: OP_ID_2,
      });
      expect(nothingToRetry.ok).toBe(false);
      if (!nothingToRetry.ok) {
        expect(nothingToRetry.reason).toBe("nothing_to_retry");
      }
    });
  });

  describe("offline unlink, reconnect reconciliation, execution location, and handoff", () => {
    it("blocks locally unlinked grants across reconnect until host confirms revocation", () => {
      const ref1 = makeLinkedReference({ grantId: GRANT_1 });
      const ref2 = makeLinkedReference({
        grantId: GRANT_2,
        consumerInstanceId: ProviderInstanceId.make("linked-claude-2"),
        displayName: "Claude Secondary",
      });

      const localPicker = formatIndependentAccountForPicker({
        instanceId: INSTANCE_CODEX_KEY,
        driver: DRIVER_CODEX,
        displayName: "Codex Local",
        enabled: true,
        installed: true,
        auth: { status: "authenticated", type: "apiKey" },
      });
      expect(localPicker.kind).toBe("independent");
      expect(localPicker.canExport).toBe(true);
      expect(localPicker.credentialsRemainOnHost).toBe(false);

      let linkedState = createLinkedAccountsLocalState(ENV_A);
      linkedState = reconcileLinkedAccountsOnReconnect(linkedState, {
        listed: {
          environmentId: ENV_A,
          hostedGrants: [],
          linkedReferences: [ref1, ref2],
        },
      }).state;

      // Offline unlink immediately makes GRANT_1 unselectable while leaving GRANT_2 active.
      linkedState = applyOfflineLinkedAccountUnlink(linkedState, GRANT_1);
      const unlinkedPicker = formatLinkedAccountForPicker(
        linkedState.referencesByGrantId[GRANT_1]!,
      );
      expect(unlinkedPicker.isSelectableInPicker).toBe(false);
      expect(unlinkedPicker.canEditLocalCredentials).toBe(false);
      expect(unlinkedPicker.canExport).toBe(false);
      expect(unlinkedPicker.credentialsRemainOnHost).toBe(true);
      expect(unlinkedPicker.linkedStatus?.pendingHostRevocation).toBe(true);

      const formattedUnlink = formatLinkedUnlinkOutcome(
        { grantId: GRANT_1, unlinked: true, status: "pending_host_revocation" },
        "Workstation",
      );
      expect(formattedUnlink.isUnlinkedLocally).toBe(true);
      expect(formattedUnlink.isSelectable).toBe(false);

      // Host reconnects before sync completes and still reports GRANT_1 active: client keeps it blocked and schedules sync.
      const reconnectBeforeSync: LinkedAccountsListResult = {
        environmentId: ENV_A,
        hostedGrants: [],
        linkedReferences: [ref1, ref2],
      };
      const reconciledPending = reconcileLinkedAccountsOnReconnect(linkedState, {
        listed: reconnectBeforeSync,
        onlineHostIds: new Set([HOST_ENV]),
        verifiedHostEnvironmentId: HOST_ENV,
        hostIdentityMatches: true,
      });
      expect(reconciledPending.pendingRevocationsToSync).toEqual([GRANT_1]);
      expect(reconciledPending.state.referencesByGrantId[GRANT_1]!.status).toBe(
        "pending_host_revocation",
      );
      expect(reconciledPending.state.referencesByGrantId[GRANT_2]!.status).toBe("active");

      // Host confirms revocation: pending entry clears while unrelated GRANT_2 stays usable.
      const reconciledRevoked = reconcileLinkedAccountsOnReconnect(reconciledPending.state, {
        listed: {
          environmentId: ENV_A,
          hostedGrants: [],
          linkedReferences: [{ ...ref1, status: "revoked" }, ref2],
        },
        onlineHostIds: new Set([HOST_ENV]),
      });
      expect(reconciledRevoked.clearedPendingGrantIds).toEqual([GRANT_1]);
      expect(reconciledRevoked.state.pendingHostRevocationGrantIds).toEqual([]);
      expect(reconciledRevoked.state.referencesByGrantId[GRANT_2]!.status).toBe("active");

      // Identity mismatch on reconnect blocks GRANT_2 as identity_changed.
      const identityMismatch = reconcileLinkedAccountsOnReconnect(reconciledRevoked.state, {
        listed: {
          environmentId: ENV_A,
          hostedGrants: [],
          linkedReferences: [ref2],
        },
        onlineHostIds: new Set([HOST_ENV]),
        verifiedHostEnvironmentId: HOST_ENV,
        hostIdentityMatches: false,
      });
      expect(identityMismatch.state.referencesByGrantId[GRANT_2]!.status).toBe("identity_changed");
      expect(
        formatLinkedAccountStatus({ status: "identity_changed", hostLabel: "Workstation" })
          .isSelectable,
      ).toBe(false);
    });

    it("summarizes execution location and gates single-owner handoff confirmation", () => {
      const refBothModes = makeLinkedReference({
        allowedExecutionModes: ["host", "local_host_auth"],
        preferredExecutionMode: "local_host_auth",
      });
      const localSummary = summarizeExecutionLocation({
        reference: refBothModes,
        consumerEnvironmentId: ENV_A,
        consumerLabel: "Laptop",
        hostOnline: true,
        localHostAuthSupported: true,
      });
      expect(localSummary.available).toBe(true);
      expect(localSummary.checkoutLocation).toBe("consumer_workspace");
      expect(localSummary.executionEnvironmentId).toBe(ENV_A);
      expect(localSummary.credentialsRemainOnHost).toBe(true);

      const missingCheckout = summarizeExecutionLocation({
        reference: refBothModes,
        consumerEnvironmentId: ENV_A,
        consumerLabel: "Laptop",
        selectedMode: "host",
        hostOnline: true,
        hostHasCheckout: false,
      });
      expect(missingCheckout.available).toBe(false);
      expect(missingCheckout.alternatives.some((alt) => alt.kind === "link_account")).toBe(true);

      let handoffState = handoffReducer(
        {
          environmentId: ENV_A,
          phase: "idle",
          prepareInput: null,
          review: null,
          acceptedSourceImpact: false,
          outcome: null,
          error: null,
        },
        {
          type: "hydrate_handoff_review",
          environmentId: ENV_A,
          review: {
            transferId: TRANSFER_ID_1,
            sourceEnvironmentId: ENV_A,
            destinationEnvironmentId: ENV_B,
            sourceInstanceId: INSTANCE_CODEX_CHATGPT,
            driver: DRIVER_CODEX,
            authMethodId: "chatgpt",
            sourceImpact: {
              impactKind: "source_session_invalidated",
              summary: "Source session will sign out.",
              sourceInstanceId: INSTANCE_CODEX_CHATGPT,
              sourceEnvironmentId: ENV_A,
              requiresSourceReauthAfterTransfer: true,
            },
            confirmationDigest: DIGEST_A,
            expiresAt: EXPIRES_LATER,
            alternatives: [],
          },
        },
      );
      expect(canConfirmHandoff(handoffState, BASE_TIME_MS)).toBe(false);
      expect(buildHandoffConfirmInput(handoffState, "confirm", BASE_TIME_MS).ok).toBe(false);

      handoffState = handoffReducer(handoffState, {
        type: "set_accepted_source_impact",
        environmentId: ENV_A,
        accepted: true,
      });
      expect(canConfirmHandoff(handoffState, BASE_TIME_MS)).toBe(true);
      expect(canConfirmHandoff(handoffState, EXPIRES_LATER_MS)).toBe(false);

      const confirmInput = buildHandoffConfirmInput(handoffState, "confirm", BASE_TIME_MS);
      expect(confirmInput.ok).toBe(true);

      const outcome: PortabilityHandoffOutcome = {
        transferId: TRANSFER_ID_1,
        status: "transferred",
        sourceInstanceId: INSTANCE_CODEX_CHATGPT,
        sourceImpactApplied: true,
        destinationVerified: true,
        completedAt: BASE_TIME,
        fallbackAlternatives: [],
      };
      handoffState = handoffReducer(handoffState, {
        type: "record_handoff_outcome",
        environmentId: ENV_A,
        outcome,
      });
      expect(handoffState.phase).toBe("completed");
    });
  });
});
