import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { assert, describe, it, vi } from "@effect/vitest";
import {
  AuthAccessWriteScope,
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
} from "@t3tools/contracts/auth";
import {
  AuthSessionId,
  EnvironmentId,
  IsoDateTime,
  PositiveInt,
  ProjectId,
  ScheduledTaskId,
  ThreadId,
} from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  LinkedAccountGrantId,
  LinkedAccountsListResult,
  LinkedExecutionLocationDisclosure,
  PortabilityEligibilityListResult,
  PortabilityError,
  PortabilityHandoffReview,
  PortabilityTransferId,
  assertNoForbiddenSecretFields,
  type LinkedProviderAccountGrant,
  type LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";

import {
  AutomationPortabilityPorts,
  AutomationPortabilityService,
  layer as automationPortabilityLayer,
  toScheduledTaskAutomationCaller,
  type AutomationCallerContext,
  type AutomationPrivateReviewIntent,
} from "./automationPortabilityService.ts";
import type { LinkedHostGrantVerification } from "./linkedHostExecutionRouter.ts";

const ENV_ID = EnvironmentId.make("env-consumer-1");
const HOST_ENV_ID = EnvironmentId.make("env-host-1");
const HOST_INSTANCE_ID = ProviderInstanceId.make("inst-host-claude");
const CONSUMER_INSTANCE_ID = ProviderInstanceId.make("inst-consumer-claude");
const GRANT_ID = LinkedAccountGrantId.make("grant-active-1");
const DRIVER_KIND = ProviderDriverKind.make("claudeAgent");
const PROJECT_ID = ProjectId.make("proj-consumer-1");
const SCHEDULED_TASK_ID = ScheduledTaskId.make("sched-portability-1");
const THREAD_ID = ThreadId.make("thread-sched-1");
const SESSION_ID = AuthSessionId.make("sess-mcp-1");
const DIGEST = ArchiveDigest.make("a".repeat(64));

const isPortabilityError = Schema.is(PortabilityError);

const makeGrant = (
  overrides?: Partial<LinkedProviderAccountGrant>,
): LinkedProviderAccountGrant => ({
  grantId: GRANT_ID,
  hostEnvironmentId: HOST_ENV_ID,
  hostLabel: "Primary VPS",
  hostInstanceId: HOST_INSTANCE_ID,
  driver: DRIVER_KIND,
  accountHint: "dev@example.com",
  consumer: {
    environmentId: ENV_ID,
    label: "Workstation",
    peerLinkSubject: "peer-workstation",
  },
  bindingGeneration: PositiveInt.make(2),
  allowedExecutionModes: ["host", "local_host_auth"],
  scopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
  maxRuntimeMode: "auto-accept-edits",
  status: "active",
  allowOnwardDelegation: false,
  grantedAt: IsoDateTime.make("1970-01-01T00:00:00.000Z"),
  expiresAt: IsoDateTime.make("1970-01-01T02:00:00.000Z"),
  ...overrides,
});

const makeReference = (
  overrides?: Partial<LinkedProviderAccountReference>,
): LinkedProviderAccountReference => ({
  grantId: GRANT_ID,
  hostEnvironmentId: HOST_ENV_ID,
  hostLabel: "Primary VPS",
  hostInstanceId: HOST_INSTANCE_ID,
  consumerInstanceId: CONSUMER_INSTANCE_ID,
  driver: DRIVER_KIND,
  displayName: "Claude on Primary VPS",
  accountHint: "dev@example.com",
  bindingGeneration: PositiveInt.make(2),
  allowedExecutionModes: ["host", "local_host_auth"],
  preferredExecutionMode: "host",
  status: "active",
  ...overrides,
});

const makeEligibilityResult = (): PortabilityEligibilityListResult => ({
  environmentId: ENV_ID,
  accounts: [
    {
      instanceId: CONSUMER_INSTANCE_ID,
      driver: DRIVER_KIND,
      displayName: "Claude Primary",
      authMethodId: "oauth",
      disposition: "config_only",
      canExportConfig: true,
      canExportCredential: false,
      canExportSecretReference: false,
      canIncludeWarmUp: true,
      supportedExecutionModes: ["host"],
      reasons: [
        {
          code: "single_owner_exchange_only",
          message: "Requires private interactive review in Settings > Providers.",
          severity: "info",
        },
      ],
      fallbackAlternatives: [],
      methods: [],
      hasEndpointReviewItem: false,
      hasVaultReference: false,
    },
  ],
});

const makeLinkedAccountsResult = (): LinkedAccountsListResult => ({
  environmentId: ENV_ID,
  hostedGrants: [],
  linkedReferences: [makeReference()],
});

const makeDisclosure = (): LinkedExecutionLocationDisclosure => ({
  grantId: GRANT_ID,
  selectedMode: "host",
  availableModes: ["host", "local_host_auth"],
  hostEnvironmentId: HOST_ENV_ID,
  hostLabel: "Primary VPS",
  executionEnvironmentId: HOST_ENV_ID,
  executionEnvironmentLabel: "Primary VPS",
  checkoutLocation: "host_workspace",
  projectId: PROJECT_ID,
  workspacePath: "/srv/workspace/app",
  modelExchangeFlowDescription: "Runs on Primary VPS host; credentials remain on host.",
  credentialsRemainOnHost: true,
  alternatives: [],
});

const makeHandoffReview = (): PortabilityHandoffReview => ({
  transferId: PortabilityTransferId.make("transfer-1"),
  sourceEnvironmentId: HOST_ENV_ID,
  destinationEnvironmentId: ENV_ID,
  sourceInstanceId: HOST_INSTANCE_ID,
  destinationInstanceId: CONSUMER_INSTANCE_ID,
  driver: DRIVER_KIND,
  authMethodId: "chatgpt-oauth",
  sourceImpact: {
    impactKind: "source_session_invalidated",
    summary: "Source session will require fresh sign-in after transfer.",
    sourceInstanceId: HOST_INSTANCE_ID,
    sourceEnvironmentId: HOST_ENV_ID,
    requiresSourceReauthAfterTransfer: true,
  },
  confirmationDigest: DIGEST,
  expiresAt: IsoDateTime.make("1970-01-01T01:00:00.000Z"),
  alternatives: [],
});

const mcpCaller = (overrides?: Partial<AutomationCallerContext>): AutomationCallerContext => ({
  callerKind: "mcp_client",
  environmentId: ENV_ID,
  sessionId: SESSION_ID,
  subject: `mcp-client:${SESSION_ID}`,
  scopes: [
    AuthOrchestrationReadScope,
    AuthOrchestrationOperateScope,
    AuthProvidersManageScope,
    AuthAccessWriteScope,
  ],
  ...overrides,
});

interface HarnessOptions {
  readonly eligibilityResult?: unknown;
  readonly linkedAccountsResult?: unknown;
  readonly verification?: Option.Option<LinkedHostGrantVerification>;
  readonly disclosure?: unknown;
  readonly handoffReview?: PortabilityHandoffReview;
  readonly verifyGrantForUse?: AutomationPortabilityPorts["Service"]["verifyGrantForUse"];
  readonly verifyReferenceForUse?: AutomationPortabilityPorts["Service"]["verifyReferenceForUse"];
  readonly listEligibilityError?: PortabilityError | Error;
}

const makeHarness = (options: HarnessOptions = {}) => {
  const recordedIntents: AutomationPrivateReviewIntent[] = [];
  const fallbackAccountSwitchSpy = vi.fn();
  const verifyHostGrantSpy = vi.fn();

  const defaultVerification: LinkedHostGrantVerification = {
    grant: makeGrant(),
    hostOnline: true,
    hostPolicyScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
    peerScopes: [
      AuthOrchestrationReadScope,
      AuthOrchestrationOperateScope,
      AuthProvidersManageScope,
    ],
    hostMaxRuntimeMode: "auto",
    localHostAuthSupported: true,
  };

  const portsLayer = Layer.succeed(AutomationPortabilityPorts, {
    listEligibility: () =>
      options.listEligibilityError !== undefined
        ? isPortabilityError(options.listEligibilityError)
          ? Effect.fail(options.listEligibilityError)
          : Effect.die(options.listEligibilityError)
        : Effect.succeed(
            (options.eligibilityResult ??
              makeEligibilityResult()) as PortabilityEligibilityListResult,
          ),
    listLinkedAccounts: () =>
      Effect.succeed(
        (options.linkedAccountsResult ?? makeLinkedAccountsResult()) as LinkedAccountsListResult,
      ),
    discloseExecutionLocation: () =>
      Effect.succeed((options.disclosure ?? makeDisclosure()) as LinkedExecutionLocationDisclosure),
    verifyHostGrant: (input) => {
      verifyHostGrantSpy(input);
      return Effect.succeed(
        options.verification !== undefined
          ? options.verification
          : Option.some(defaultVerification),
      );
    },
    ...(options.verifyGrantForUse !== undefined
      ? { verifyGrantForUse: options.verifyGrantForUse }
      : {}),
    ...(options.verifyReferenceForUse !== undefined
      ? { verifyReferenceForUse: options.verifyReferenceForUse }
      : {}),
    prepareHandoff: () => Effect.succeed(options.handoffReview ?? makeHandoffReview()),
    recordReviewIntent: (intent) =>
      Effect.sync(() => {
        recordedIntents.push(intent);
      }),
  });

  const layer = automationPortabilityLayer.pipe(
    Layer.provide(portsLayer),
    Layer.provide(NodeCrypto.layer),
  );

  return { layer, recordedIntents, fallbackAccountSwitchSpy, verifyHostGrantSpy };
};

describe("AutomationPortabilityService", () => {
  it.effect(
    "returns strictly redacted status and linked account reports without secret fields",
    () =>
      Effect.gen(function* () {
        const { layer } = makeHarness();
        const status = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.getAccountPortabilityStatus(mcpCaller());
        }).pipe(Effect.provide(layer));

        assertNoForbiddenSecretFields(status);
        assert.strictEqual(status.environmentId, ENV_ID);
        assert.strictEqual(status.accounts.length, 1);

        const linked = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.listLinkedAccountStatus(mcpCaller());
        }).pipe(Effect.provide(layer));

        assertNoForbiddenSecretFields(linked);
        assert.strictEqual(linked.linkedReferences.length, 1);
      }),
  );

  it.effect(
    "rejects leaked passwords, credentials, archive bytes, or approval handles in port results and sanitizes errors",
    () =>
      Effect.gen(function* () {
        const { layer: leakyStatusLayer } = makeHarness({
          eligibilityResult: {
            ...makeEligibilityResult(),
            password: "leaked-password",
          },
        });
        const statusExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.getAccountPortabilityStatus(mcpCaller());
        }).pipe(Effect.provide(leakyStatusLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(statusExit));

        const { layer: leakyLinkedLayer } = makeHarness({
          linkedAccountsResult: {
            ...makeLinkedAccountsResult(),
            archiveBytes: "deadbeef",
          },
        });
        const linkedExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.listLinkedAccountStatus(mcpCaller());
        }).pipe(Effect.provide(leakyLinkedLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(linkedExit));

        const { layer: leakyDisclosureLayer } = makeHarness({
          disclosure: {
            ...makeDisclosure(),
            approvalHandle: "handle-secret-123",
          },
        });
        const discloseExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.discloseExecutionLocation(mcpCaller(), {
            grantId: GRANT_ID,
            selectedMode: "host",
          });
        }).pipe(Effect.provide(leakyDisclosureLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(discloseExit));

        const { layer: errorLayer } = makeHarness({
          listEligibilityError: new PortabilityError({
            reason: "storage",
            message: "Failed using Bearer super-secret-bearer-token and sk-live-secret-9999",
            retryable: false,
          }),
        });
        const errorExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.getAccountPortabilityStatus(
            mcpCaller({ redactValues: ["custom-secret-val"] }),
          );
        }).pipe(Effect.provide(errorLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(errorExit));
        if (Exit.isFailure(errorExit)) {
          const err = errorExit.cause.reasons.find((r) => r._tag === "Fail")
            ?.error as PortabilityError;
          assert.isFalse(err.message.includes("super-secret-bearer-token"));
          assert.isFalse(err.message.includes("sk-live-secret-9999"));
        }
      }),
  );

  it.effect(
    "initiates private review and handoff review requiring interactive confirmation and blocks automation self-approval",
    () =>
      Effect.gen(function* () {
        const { layer, recordedIntents } = makeHarness();

        const review = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.requestPrivateReview(mcpCaller(), {
            reviewKind: "import_archive",
            reason: "Need to restore account config with Bearer secret-token-123",
          });
        }).pipe(Effect.provide(layer));

        assert.strictEqual(review.status, "user_action_required");
        assert.strictEqual(review.settingsSection, "Settings > Providers");
        assert.strictEqual(review.interactiveConfirmationRequired, true);
        assert.strictEqual(review.allowsAutomatedCommit, false);
        assert.isFalse(review.reason?.includes("secret-token-123") ?? false);
        assert.strictEqual(recordedIntents.length, 1);

        const handoff = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.prepareHandoffRequest(mcpCaller(), {
            sourceEnvironmentId: ENV_ID,
            destinationEnvironmentId: HOST_ENV_ID,
            sourceInstanceId: CONSUMER_INSTANCE_ID,
            destinationInstanceId: HOST_INSTANCE_ID,
            authMethodId: "chatgpt-oauth",
          });
        }).pipe(Effect.provide(layer));

        assert.strictEqual(handoff.status, "user_action_required");
        assert.strictEqual(handoff.settingsSection, "Settings > Providers");
        assert.strictEqual(handoff.interactiveConfirmationRequired, true);
        assert.strictEqual(handoff.allowsAutomatedConfirm, false);

        const secretReviewExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.requestPrivateReview(mcpCaller(), {
            reviewKind: "import_archive",
            password: Redacted.make("my-password"),
          } as unknown as Parameters<typeof service.requestPrivateReview>[1]);
        }).pipe(Effect.provide(layer), Effect.exit);
        assert.isTrue(Exit.isFailure(secretReviewExit));

        const spoofedInteractiveCaller = {
          ...mcpCaller(),
          isAutomated: false,
          interactiveConfirmed: true,
        } as AutomationCallerContext;

        const privilegedOps = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          const exits = yield* Effect.all([
            service
              .decideLinkedGrant(spoofedInteractiveCaller, { grantId: GRANT_ID, approved: true })
              .pipe(Effect.exit),
            service
              .confirmHandoff(spoofedInteractiveCaller, { transferId: "transfer-1" })
              .pipe(Effect.exit),
            service.commitImport(spoofedInteractiveCaller, { reviewId: "rev-1" }).pipe(Effect.exit),
            service.exportArchive(spoofedInteractiveCaller, { selections: [] }).pipe(Effect.exit),
            service.inspectArchive(spoofedInteractiveCaller, { password: "pw" }).pipe(Effect.exit),
            service.submitPassword(spoofedInteractiveCaller, { password: "pw" }).pipe(Effect.exit),
          ]);
          return exits;
        }).pipe(Effect.provide(layer));

        for (const exit of privilegedOps) {
          assert.isTrue(Exit.isFailure(exit));
        }
      }),
  );

  it.effect(
    "enforces active grant, revocation, expiry, stale binding generation, and scope checks with zero silent fallback",
    () =>
      Effect.gen(function* () {
        const verifyGrantForUseSpy = vi.fn();
        const verifyReferenceForUseSpy = vi.fn();
        const { layer: activeLayer } = makeHarness({
          verifyGrantForUse: (params) =>
            Effect.sync(() => {
              verifyGrantForUseSpy(params);
              return {
                grant: makeGrant(),
                effectiveScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
                maxRuntimeMode: "auto-accept-edits" as const,
              };
            }),
          verifyReferenceForUse: (input) =>
            Effect.sync(() => {
              verifyReferenceForUseSpy(input);
              return makeReference();
            }),
        });

        const permitted = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.checkPermittedExecution(
            mcpCaller({ grantScopes: [AuthOrchestrationOperateScope] }),
            {
              grantId: GRANT_ID,
              executionMode: "local_host_auth",
              hostEnvironmentId: HOST_ENV_ID,
              hostInstanceId: HOST_INSTANCE_ID,
              expectedBindingGeneration: PositiveInt.make(2),
              requestedRuntimeMode: "auto-accept-edits",
              requiredScopes: [AuthOrchestrationOperateScope],
            },
          );
        }).pipe(Effect.provide(activeLayer));

        assert.strictEqual(permitted.permitted, true);
        assert.strictEqual(permitted.credentialsRemainOnHost, true);
        assert.strictEqual(permitted.silentAccountSwitchOccurred, false);
        assert.deepStrictEqual(permitted.effectiveScopes, [AuthOrchestrationOperateScope]);
        assert.strictEqual(verifyGrantForUseSpy.mock.calls.length, 1);
        assert.strictEqual(verifyReferenceForUseSpy.mock.calls.length, 1);

        const { layer: revokedLayer, verifyHostGrantSpy: revokedSpy } = makeHarness({
          verification: Option.some({
            grant: makeGrant({
              status: "revoked",
              revokedAt: IsoDateTime.make("1970-01-01T00:10:00.000Z"),
            }),
            hostOnline: true,
          }),
        });
        const revokedExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.checkPermittedExecution(mcpCaller(), {
            grantId: GRANT_ID,
            executionMode: "host",
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            expectedBindingGeneration: PositiveInt.make(2),
          });
        }).pipe(Effect.provide(revokedLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(revokedExit));
        assert.strictEqual(revokedSpy.mock.calls.length, 1);
        if (Exit.isFailure(revokedExit)) {
          const err = revokedExit.cause.reasons.find((r) => r._tag === "Fail")
            ?.error as PortabilityError;
          assert.strictEqual(err.reason, "grant_revoked");
          assert.include(err.message, "no fallback account was selected");
        }

        const { layer: expiredLayer } = makeHarness({
          verification: Option.some({
            grant: makeGrant({ expiresAt: IsoDateTime.make("1970-01-01T00:05:00.000Z") }),
            hostOnline: true,
          }),
        });
        yield* TestClock.adjust("10 minutes");
        const expiredExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.checkPermittedExecution(mcpCaller(), {
            grantId: GRANT_ID,
            executionMode: "host",
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            expectedBindingGeneration: PositiveInt.make(2),
          });
        }).pipe(Effect.provide(expiredLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(expiredExit));
        if (Exit.isFailure(expiredExit)) {
          const err = expiredExit.cause.reasons.find((r) => r._tag === "Fail")
            ?.error as PortabilityError;
          assert.strictEqual(err.reason, "grant_expired");
          assert.include(err.message, "no fallback account was selected");
        }

        const staleExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.checkPermittedExecution(mcpCaller(), {
            grantId: GRANT_ID,
            executionMode: "host",
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            expectedBindingGeneration: PositiveInt.make(1),
          });
        }).pipe(Effect.provide(activeLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(staleExit));
        if (Exit.isFailure(staleExit)) {
          const err = staleExit.cause.reasons.find((r) => r._tag === "Fail")
            ?.error as PortabilityError;
          assert.strictEqual(err.reason, "identity_changed");
        }

        const { layer: missingLayer } = makeHarness({ verification: Option.none() });
        const missingExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.checkPermittedExecution(mcpCaller(), {
            grantId: GRANT_ID,
            executionMode: "host",
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            expectedBindingGeneration: PositiveInt.make(2),
          });
        }).pipe(Effect.provide(missingLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(missingExit));
        if (Exit.isFailure(missingExit)) {
          const err = missingExit.cause.reasons.find((r) => r._tag === "Fail")
            ?.error as PortabilityError;
          assert.strictEqual(err.reason, "unauthorized");
          assert.include(err.message, "no fallback account was selected");
        }

        const { layer: offlineLayer } = makeHarness({
          verification: Option.some({
            grant: makeGrant(),
            hostOnline: false,
          }),
        });
        const offlineExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.checkPermittedExecution(mcpCaller(), {
            grantId: GRANT_ID,
            executionMode: "host",
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            expectedBindingGeneration: PositiveInt.make(2),
          });
        }).pipe(Effect.provide(offlineLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(offlineExit));
        if (Exit.isFailure(offlineExit)) {
          const err = offlineExit.cause.reasons.find((r) => r._tag === "Fail")
            ?.error as PortabilityError;
          assert.strictEqual(err.reason, "host_offline");
          assert.include(err.message, "no fallback account was selected");
        }

        const modeCeilingExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.checkPermittedExecution(mcpCaller(), {
            grantId: GRANT_ID,
            executionMode: "host",
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            expectedBindingGeneration: PositiveInt.make(2),
            requestedRuntimeMode: "full-access",
          });
        }).pipe(Effect.provide(activeLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(modeCeilingExit));
        if (Exit.isFailure(modeCeilingExit)) {
          const err = modeCeilingExit.cause.reasons.find((r) => r._tag === "Fail")
            ?.error as PortabilityError;
          assert.strictEqual(err.reason, "unauthorized");
        }

        const { layer: unsupportedLocalLayer } = makeHarness({
          verification: Option.some({
            grant: makeGrant(),
            hostOnline: true,
            localHostAuthSupported: false,
            localHostAuthUnavailableReason:
              "User action required: local host auth unavailable; no fallback account was selected.",
          }),
        });
        const unsupportedLocalExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.checkPermittedExecution(mcpCaller(), {
            grantId: GRANT_ID,
            executionMode: "local_host_auth",
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            expectedBindingGeneration: PositiveInt.make(2),
          });
        }).pipe(Effect.provide(unsupportedLocalLayer), Effect.exit);
        assert.isTrue(Exit.isFailure(unsupportedLocalExit));
        if (Exit.isFailure(unsupportedLocalExit)) {
          const err = unsupportedLocalExit.cause.reasons.find((r) => r._tag === "Fail")
            ?.error as PortabilityError;
          assert.strictEqual(err.reason, "unsupported_mode");
          assert.include(err.message, "no fallback account was selected");
        }
      }),
  );

  it.effect(
    "allows scheduled tasks to reach the same shared service methods without inline duplication",
    () =>
      Effect.gen(function* () {
        const { layer } = makeHarness();
        const scheduledCaller = toScheduledTaskAutomationCaller({
          environmentId: ENV_ID,
          scheduledTaskId: SCHEDULED_TASK_ID,
          runtimeMode: "full-access",
          interactionMode: "default",
          threadId: THREAD_ID,
        });

        assert.strictEqual(scheduledCaller.callerKind, "scheduled_task");
        assert.strictEqual(scheduledCaller.scheduledTaskId, SCHEDULED_TASK_ID);

        const { status, linked, review, disclosure, permitted } = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return {
            status: yield* service.getAccountPortabilityStatus(scheduledCaller),
            linked: yield* service.listLinkedAccountStatus(scheduledCaller),
            review: yield* service.requestPrivateReview(scheduledCaller, {
              reviewKind: "linked_account_grant",
              grantId: GRANT_ID,
            }),
            disclosure: yield* service.discloseExecutionLocation(scheduledCaller, {
              grantId: GRANT_ID,
              selectedMode: "host",
            }),
            permitted: yield* service.checkPermittedExecution(scheduledCaller, {
              grantId: GRANT_ID,
              executionMode: "host",
              hostEnvironmentId: HOST_ENV_ID,
              hostInstanceId: HOST_INSTANCE_ID,
              expectedBindingGeneration: PositiveInt.make(2),
            }),
          };
        }).pipe(Effect.provide(layer));

        assert.strictEqual(status.environmentId, ENV_ID);
        assert.strictEqual(linked.linkedReferences.length, 1);
        assert.strictEqual(review.requestedBy, "scheduled_task");
        assert.strictEqual(review.status, "user_action_required");
        assert.strictEqual(review.allowsAutomatedCommit, false);
        assert.strictEqual(disclosure.credentialsRemainOnHost, true);
        assert.strictEqual(permitted.permitted, true);

        const commitExit = yield* Effect.gen(function* () {
          const service = yield* AutomationPortabilityService;
          return yield* service.commitImport(scheduledCaller, { reviewId: "rev-1" });
        }).pipe(Effect.provide(layer), Effect.exit);
        assert.isTrue(Exit.isFailure(commitExit));
      }),
  );
});
