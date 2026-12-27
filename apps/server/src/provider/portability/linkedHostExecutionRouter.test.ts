import {
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
  type AuthEnvironmentScope,
} from "@t3tools/contracts/auth";
import {
  EnvironmentId,
  IsoDateTime,
  PositiveInt,
  ProjectId,
  RunId,
  ThreadId,
} from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantId,
  LinkedExecutionLocationDisclosure,
  PortabilityError,
  decodePortabilityPublicStrict,
  type LinkedProviderAccountGrant,
} from "@t3tools/contracts/providerPortability";
import { assert, describe, it, vi } from "@effect/vitest";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";

import {
  HostExecutionLaunchResult,
  LinkedHostExecutionPorts,
  LinkedHostExecutionRouter,
  layer as linkedHostExecutionRouterLayer,
  type AuthorizedRemoteLaunchRequest,
  type HostProjectDescriptor,
  type HostProjectLookupOutcome,
  type LinkedHostGrantVerification,
} from "./linkedHostExecutionRouter.ts";

const HOST_ENV_ID = EnvironmentId.make("env-vps-host");
const CONSUMER_ENV_ID = EnvironmentId.make("env-laptop-consumer");
const OTHER_ENV_ID = EnvironmentId.make("env-other-consumer");
const HOST_INSTANCE_ID = ProviderInstanceId.make("inst-vps-claude");
const FALLBACK_INSTANCE_ID = ProviderInstanceId.make("inst-laptop-fallback");
const GRANT_ID = LinkedAccountGrantId.make("grant-vps-1");
const HOST_PROJECT_ID = ProjectId.make("proj-vps-api");
const MISSING_PROJECT_ID = ProjectId.make("proj-missing");
const PERMITTED_PROJECT_ID = ProjectId.make("proj-vps-docs");
const CONSUMER_THREAD_ID = ThreadId.make("thread-laptop-origin-1");
const HOST_THREAD_ID = ThreadId.make("thread-vps-host-1");
const HOST_RUN_ID = RunId.make("run-vps-1");
const BINDING_GEN = PositiveInt.make(2);
const DRIVER_KIND = ProviderDriverKind.make("claudeAgent");

const decodeDisclosureStrict = decodePortabilityPublicStrict(LinkedExecutionLocationDisclosure);
const decodeLaunchResultStrict = decodePortabilityPublicStrict(HostExecutionLaunchResult);
const isPortabilityError = Schema.is(PortabilityError);

function makeGrant(overrides?: Partial<LinkedProviderAccountGrant>): LinkedProviderAccountGrant {
  return {
    grantId: GRANT_ID,
    hostEnvironmentId: HOST_ENV_ID,
    hostLabel: "Primary VPS",
    hostInstanceId: HOST_INSTANCE_ID,
    driver: DRIVER_KIND,
    accountHint: "dev@example.com",
    consumer: {
      environmentId: CONSUMER_ENV_ID,
      label: "Work Laptop",
      peerLinkSubject: "peer-laptop-1",
    },
    bindingGeneration: BINDING_GEN,
    allowedExecutionModes: ["host"],
    scopes: [AuthOrchestrationOperateScope, AuthOrchestrationReadScope],
    maxRuntimeMode: "auto-accept-edits",
    status: "active",
    allowOnwardDelegation: false,
    grantedAt: IsoDateTime.make("1970-01-01T00:00:00.000Z"),
    expiresAt: IsoDateTime.make("1970-01-01T01:00:00.000Z"),
    ...overrides,
  };
}

interface HarnessOptions {
  readonly verification?: Option.Option<LinkedHostGrantVerification>;
  readonly projectOutcome?: HostProjectLookupOutcome;
  readonly permittedProjects?: ReadonlyArray<HostProjectDescriptor>;
  readonly launchError?: PortabilityError | Error;
}

function makeHarness(options?: HarnessOptions) {
  const launchSpy = vi.fn<(request: AuthorizedRemoteLaunchRequest) => void>();
  const fileTransferSpy = vi.fn();
  const localThreadMutationSpy = vi.fn();
  const fallbackAccountSwitchSpy = vi.fn();

  const localThreadSnapshot = {
    threadId: CONSUMER_THREAD_ID,
    title: "Laptop debugging session",
    projectId: ProjectId.make("proj-laptop-local"),
    runtimeMode: "full-access" as const,
  };

  const defaultVerification: LinkedHostGrantVerification = {
    grant: makeGrant(),
    hostOnline: true,
    hostPolicyScopes: [AuthOrchestrationOperateScope, AuthOrchestrationReadScope],
    peerScopes: [
      AuthOrchestrationOperateScope,
      AuthOrchestrationReadScope,
      AuthProvidersManageScope,
    ],
    hostMaxRuntimeMode: "auto",
  };

  const verification =
    options?.verification !== undefined ? options.verification : Option.some(defaultVerification);

  const projectOutcome: HostProjectLookupOutcome = options?.projectOutcome ?? {
    status: "ready",
    project: {
      projectId: HOST_PROJECT_ID,
      title: "VPS API Service",
      workspacePath: "/srv/repos/vps-api",
    },
  };

  const permittedProjects: ReadonlyArray<HostProjectDescriptor> = options?.permittedProjects ?? [
    {
      projectId: PERMITTED_PROJECT_ID,
      title: "VPS Docs",
      workspacePath: "/srv/repos/vps-docs",
    },
  ];

  const portsLayer = Layer.succeed(LinkedHostExecutionPorts, {
    grants: {
      verifyGrant: () => Effect.succeed(verification),
    },
    hostProjects: {
      inspectProject: () => Effect.succeed(projectOutcome),
      listPermittedProjects: () => Effect.succeed(permittedProjects),
    },
    remoteLaunch: {
      launchHostThread: (request) =>
        Effect.gen(function* () {
          launchSpy(request);
          if (options?.launchError !== undefined) {
            if (isPortabilityError(options.launchError)) {
              return yield* options.launchError;
            }
            return yield* Effect.die(options.launchError);
          }
          return {
            threadId: HOST_THREAD_ID,
            runId: HOST_RUN_ID,
          };
        }),
    },
  });

  return {
    layer: linkedHostExecutionRouterLayer.pipe(Layer.provide(portsLayer)),
    launchSpy,
    fileTransferSpy,
    localThreadMutationSpy,
    fallbackAccountSwitchSpy,
    localThreadSnapshot,
  };
}

describe("LinkedHostExecutionRouter", () => {
  it.effect(
    "routes happy-path host execution with pinned hostInstanceId, confirmed projectId, threadOrigin, intersected scopes, and clamped runtimeMode",
    () =>
      Effect.gen(function* () {
        const harness = makeHarness({
          verification: Option.some({
            grant: makeGrant({
              scopes: [AuthOrchestrationOperateScope, AuthOrchestrationReadScope],
              maxRuntimeMode: "auto-accept-edits",
            }),
            hostOnline: true,
            hostPolicyScopes: [AuthOrchestrationOperateScope, AuthProvidersManageScope],
            peerScopes: [AuthOrchestrationOperateScope, AuthOrchestrationReadScope],
            hostMaxRuntimeMode: "auto",
          }),
        });

        const result = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.launchHostExecution({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            bindingGeneration: BINDING_GEN,
            projectId: HOST_PROJECT_ID,
            title: "Investigate VPS build",
            model: "claude-sonnet-4-5",
            requestedRuntimeMode: "full-access",
            interactionMode: "default",
            message: "Run tests on the VPS checkout.",
            callerScopes: [
              AuthOrchestrationOperateScope,
              AuthOrchestrationReadScope,
              AuthProvidersManageScope,
            ],
            threadOrigin: {
              originEnvironmentId: CONSUMER_ENV_ID,
              originLabel: "Work Laptop",
              originThreadId: CONSUMER_THREAD_ID,
              originThreadTitle: "Laptop debugging session",
              linkOrigin: {
                sessionId: "mcp-session-laptop-1",
                label: "Work Laptop",
                access: "full-access",
              },
            },
          });
        }).pipe(Effect.provide(harness.layer));

        const strictlyDecoded = decodeLaunchResultStrict(result);
        assert.strictEqual(strictlyDecoded.status, "launched");
        if (strictlyDecoded.status !== "launched") {
          assert.fail("Expected launched status");
        }
        assert.strictEqual(strictlyDecoded.threadId, HOST_THREAD_ID);
        assert.strictEqual(strictlyDecoded.runId, HOST_RUN_ID);
        assert.strictEqual(strictlyDecoded.hostInstanceId, HOST_INSTANCE_ID);
        assert.strictEqual(strictlyDecoded.projectId, HOST_PROJECT_ID);
        assert.strictEqual(strictlyDecoded.effectiveRuntimeMode, "auto-accept-edits");
        assert.deepStrictEqual(strictlyDecoded.effectiveScopes, [AuthOrchestrationOperateScope]);
        assert.strictEqual(strictlyDecoded.credentialsRemainOnHost, true);
        assert.deepStrictEqual(strictlyDecoded.threadOrigin.threadReference, {
          threadId: CONSUMER_THREAD_ID,
          environmentId: CONSUMER_ENV_ID,
          title: "Laptop debugging session",
        });

        assert.strictEqual(harness.launchSpy.mock.calls.length, 1);
        const launchCall = harness.launchSpy.mock.calls[0]?.[0];
        assert.strictEqual(launchCall?.hostInstanceId, HOST_INSTANCE_ID);
        assert.strictEqual(launchCall?.projectId, HOST_PROJECT_ID);
        assert.strictEqual(launchCall?.runtimeMode, "auto-accept-edits");
        assert.deepStrictEqual(launchCall?.effectiveScopes, [AuthOrchestrationOperateScope]);
        assert.strictEqual(launchCall?.threadOrigin.originEnvironmentId, CONSUMER_ENV_ID);
        assert.strictEqual(launchCall?.threadOrigin.originThreadId, CONSUMER_THREAD_ID);
        assert.strictEqual(harness.fileTransferSpy.mock.calls.length, 0);
        assert.strictEqual(harness.localThreadMutationSpy.mock.calls.length, 0);
        assert.strictEqual(harness.fallbackAccountSwitchSpy.mock.calls.length, 0);
      }),
  );

  it.effect(
    "enforces permission ceilings: clamps across grant/host/peer ceilings, never escalates upward, and rejects under explicit reject policy",
    () =>
      Effect.gen(function* () {
        const clampedHarness = makeHarness({
          verification: Option.some({
            grant: makeGrant({ maxRuntimeMode: "auto" }),
            hostOnline: true,
            hostMaxRuntimeMode: "auto-accept-edits",
            peerMaxRuntimeMode: "full-access",
          }),
        });

        const clampedToHost = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.launchHostExecution({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            bindingGeneration: BINDING_GEN,
            projectId: HOST_PROJECT_ID,
            title: "Clamped by host policy",
            model: "claude-sonnet-4-5",
            requestedRuntimeMode: "full-access",
            callerScopes: [AuthOrchestrationOperateScope],
          });
        }).pipe(Effect.provide(clampedHarness.layer));

        assert.strictEqual(clampedToHost.status, "launched");
        if (clampedToHost.status === "launched") {
          assert.strictEqual(clampedToHost.effectiveRuntimeMode, "auto-accept-edits");
        }

        const preservedLower = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.launchHostExecution({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            bindingGeneration: BINDING_GEN,
            projectId: HOST_PROJECT_ID,
            title: "Lower requested mode preserved",
            model: "claude-sonnet-4-5",
            requestedRuntimeMode: "approval-required",
            callerScopes: [AuthOrchestrationOperateScope],
          });
        }).pipe(Effect.provide(clampedHarness.layer));

        assert.strictEqual(preservedLower.status, "launched");
        if (preservedLower.status === "launched") {
          assert.strictEqual(preservedLower.effectiveRuntimeMode, "approval-required");
        }

        const rejectHarness = makeHarness({
          verification: Option.some({
            grant: makeGrant({ maxRuntimeMode: "auto-accept-edits" }),
            hostOnline: true,
          }),
        });

        const rejectedExit = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.launchHostExecution({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            bindingGeneration: BINDING_GEN,
            projectId: HOST_PROJECT_ID,
            title: "Escalation rejected",
            model: "claude-sonnet-4-5",
            requestedRuntimeMode: "full-access",
            ceilingPolicy: "reject",
            callerScopes: [AuthOrchestrationOperateScope],
          });
        }).pipe(Effect.provide(rejectHarness.layer), Effect.exit);

        assert.isTrue(Exit.isFailure(rejectedExit));
        if (Exit.isFailure(rejectedExit)) {
          const err = rejectedExit.cause.reasons.find((r) => r._tag === "Fail")?.error;
          assert.isTrue(isPortabilityError(err));
          if (isPortabilityError(err)) {
            assert.strictEqual(err.reason, "unauthorized");
          }
        }
        assert.strictEqual(rejectHarness.launchSpy.mock.calls.length, 0);

        const missingScopeExit = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.launchHostExecution({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            bindingGeneration: BINDING_GEN,
            projectId: HOST_PROJECT_ID,
            title: "Missing operate scope",
            model: "claude-sonnet-4-5",
            callerScopes: [AuthOrchestrationReadScope] as ReadonlyArray<AuthEnvironmentScope>,
          });
        }).pipe(Effect.provide(rejectHarness.layer), Effect.exit);

        assert.isTrue(Exit.isFailure(missingScopeExit));
        assert.strictEqual(rejectHarness.launchSpy.mock.calls.length, 0);
      }),
  );

  it.effect(
    "stops missing or unauthorized host checkout cleanly, offers permitted projects and explicit transfer alternative, performs zero file transfers, and leaves local thread untouched",
    () =>
      Effect.gen(function* () {
        for (const scenario of [
          { status: "not_found" as const, expectedReason: "project_not_found" as const },
          { status: "access_denied" as const, expectedReason: "project_access_denied" as const },
          { status: "checkout_missing" as const, expectedReason: "checkout_missing" as const },
        ]) {
          const harness = makeHarness({
            projectOutcome: { status: scenario.status },
            permittedProjects: [
              {
                projectId: PERMITTED_PROJECT_ID,
                title: "VPS Docs",
                workspacePath: "/srv/repos/vps-docs",
              },
            ],
          });
          const beforeLocalThread = structuredClone(harness.localThreadSnapshot);

          const result = yield* Effect.gen(function* () {
            const router = yield* LinkedHostExecutionRouter;
            return yield* router.launchHostExecution({
              grantId: GRANT_ID,
              consumerEnvironmentId: CONSUMER_ENV_ID,
              hostEnvironmentId: HOST_ENV_ID,
              hostInstanceId: HOST_INSTANCE_ID,
              bindingGeneration: BINDING_GEN,
              projectId: MISSING_PROJECT_ID,
              title: "Launch on missing project",
              model: "claude-sonnet-4-5",
              callerScopes: [AuthOrchestrationOperateScope],
              threadOrigin: {
                originEnvironmentId: CONSUMER_ENV_ID,
                originThreadId: CONSUMER_THREAD_ID,
                originThreadTitle: harness.localThreadSnapshot.title,
              },
            });
          }).pipe(Effect.provide(harness.layer));

          const decoded = decodeLaunchResultStrict(result);
          assert.strictEqual(decoded.status, "checkout_unavailable");
          if (decoded.status !== "checkout_unavailable") {
            assert.fail("Expected checkout_unavailable result");
          }
          assert.strictEqual(decoded.reason, scenario.expectedReason);
          assert.strictEqual(decoded.requestedProjectId, MISSING_PROJECT_ID);
          assert.strictEqual(decoded.permittedProjects.length, 1);
          assert.strictEqual(decoded.permittedProjects[0]?.projectId, PERMITTED_PROJECT_ID);
          assert.strictEqual(decoded.explicitTransferRecommended, true);
          assert.strictEqual(decoded.implicitTransferAttempted, false);
          assert.strictEqual(decoded.localThreadMutated, false);
          assert.strictEqual(decoded.credentialsRemainOnHost, true);
          assert.isTrue(
            decoded.alternatives.some((alt) => alt.kind === "single_owner_handoff"),
            "Expected explicit transfer alternative",
          );
          assert.isTrue(
            decoded.alternatives.some((alt) => alt.kind === "link_account"),
            "Expected permitted host project selection alternative",
          );
          assert.strictEqual(harness.launchSpy.mock.calls.length, 0);
          assert.strictEqual(harness.fileTransferSpy.mock.calls.length, 0);
          assert.strictEqual(harness.localThreadMutationSpy.mock.calls.length, 0);
          assert.deepStrictEqual(harness.localThreadSnapshot, beforeLocalThread);
        }
      }),
  );

  it.effect(
    "rejects revoked, expired, stale bindingGeneration, disallowed mode, offline host, identity change, mismatched targets, and onward delegation with zero launch and zero fallback switch",
    () =>
      Effect.gen(function* () {
        const cases: ReadonlyArray<{
          readonly name: string;
          readonly verification: Option.Option<LinkedHostGrantVerification>;
          readonly expectedReason: PortabilityError["reason"];
          readonly inputOverrides?: Partial<
            Parameters<LinkedHostExecutionRouter["Service"]["launchHostExecution"]>[0]
          >;
          readonly advanceMs?: Duration.Input;
        }> = [
          {
            name: "grant missing",
            verification: Option.none(),
            expectedReason: "unauthorized",
          },
          {
            name: "grant revoked",
            verification: Option.some({
              grant: makeGrant({ status: "revoked" }),
              hostOnline: true,
            }),
            expectedReason: "grant_revoked",
          },
          {
            name: "grant expired via TestClock",
            verification: Option.some({
              grant: makeGrant({ expiresAt: IsoDateTime.make("1970-01-01T00:05:00.000Z") }),
              hostOnline: true,
            }),
            advanceMs: "10 minutes",
            expectedReason: "grant_expired",
          },
          {
            name: "stale bindingGeneration",
            verification: Option.some({
              grant: makeGrant({ bindingGeneration: PositiveInt.make(5) }),
              hostOnline: true,
            }),
            expectedReason: "unauthorized",
          },
          {
            name: "host mode disallowed",
            verification: Option.some({
              grant: makeGrant({ allowedExecutionModes: ["local_host_auth"] }),
              hostOnline: true,
            }),
            expectedReason: "unsupported_mode",
          },
          {
            name: "host offline",
            verification: Option.some({
              grant: makeGrant(),
              hostOnline: false,
            }),
            expectedReason: "host_offline",
          },
          {
            name: "identity changed",
            verification: Option.some({
              grant: makeGrant({ status: "identity_changed" }),
              hostOnline: true,
            }),
            expectedReason: "identity_changed",
          },
          {
            name: "consumer environment mismatch",
            verification: Option.some({
              grant: makeGrant({ consumer: { environmentId: OTHER_ENV_ID } }),
              hostOnline: true,
            }),
            expectedReason: "unauthorized",
          },
          {
            name: "pinned hostInstanceId mismatch",
            verification: Option.some({
              grant: makeGrant({ hostInstanceId: FALLBACK_INSTANCE_ID }),
              hostOnline: true,
            }),
            expectedReason: "unauthorized",
          },
          {
            name: "onward delegation rejected",
            verification: Option.some({
              grant: makeGrant(),
              hostOnline: true,
            }),
            inputOverrides: { allowOnwardDelegation: true },
            expectedReason: "unauthorized",
          },
        ];

        for (const testCase of cases) {
          if (testCase.advanceMs !== undefined) {
            yield* TestClock.adjust(testCase.advanceMs);
          }

          const harness = makeHarness({ verification: testCase.verification });
          const exit = yield* Effect.gen(function* () {
            const router = yield* LinkedHostExecutionRouter;
            return yield* router.launchHostExecution({
              grantId: GRANT_ID,
              consumerEnvironmentId: CONSUMER_ENV_ID,
              hostEnvironmentId: HOST_ENV_ID,
              hostInstanceId: HOST_INSTANCE_ID,
              bindingGeneration: BINDING_GEN,
              projectId: HOST_PROJECT_ID,
              title: testCase.name,
              model: "claude-sonnet-4-5",
              callerScopes: [AuthOrchestrationOperateScope],
              ...testCase.inputOverrides,
            });
          }).pipe(Effect.provide(harness.layer), Effect.exit);

          assert.isTrue(Exit.isFailure(exit), `Expected failure for case: ${testCase.name}`);
          if (Exit.isFailure(exit)) {
            const err = exit.cause.reasons.find((r) => r._tag === "Fail")?.error;
            assert.isTrue(isPortabilityError(err));
            if (isPortabilityError(err)) {
              assert.strictEqual(err.reason, testCase.expectedReason);
            }
          }
          assert.strictEqual(harness.launchSpy.mock.calls.length, 0);
          assert.strictEqual(harness.fallbackAccountSwitchSpy.mock.calls.length, 0);
        }
      }),
  );

  it.effect(
    "redacts remote launch failures and never retries automatically or switches accounts",
    () =>
      Effect.gen(function* () {
        const secretMarker = "sk-synthetic-host-secret-98765";
        const harness = makeHarness({
          launchError: new PortabilityError({
            reason: "storage",
            message: `Host daemon error with token=${secretMarker} at /home/vps/.t3/secret`,
            retryable: true,
          }),
        });

        const exit = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.launchHostExecution({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            hostEnvironmentId: HOST_ENV_ID,
            hostInstanceId: HOST_INSTANCE_ID,
            bindingGeneration: BINDING_GEN,
            projectId: HOST_PROJECT_ID,
            title: "Launch fails cleanly",
            model: "claude-sonnet-4-5",
            callerScopes: [AuthOrchestrationOperateScope],
            redactValues: [secretMarker],
          });
        }).pipe(Effect.provide(harness.layer), Effect.exit);

        assert.isTrue(Exit.isFailure(exit));
        if (Exit.isFailure(exit)) {
          const err = exit.cause.reasons.find((r) => r._tag === "Fail")?.error;
          assert.isTrue(isPortabilityError(err));
          if (isPortabilityError(err)) {
            assert.isFalse(err.message.includes(secretMarker));
          }
        }
        assert.strictEqual(harness.launchSpy.mock.calls.length, 1);
        assert.strictEqual(harness.fallbackAccountSwitchSpy.mock.calls.length, 0);
      }),
  );

  it.effect(
    "discloseExecutionLocation distinguishes host vs consumer workspace, credentialsRemainOnHost: true, and unavailable local_host_auth reason + alternatives",
    () =>
      Effect.gen(function* () {
        const hostOnlyHarness = makeHarness({
          verification: Option.some({
            grant: makeGrant({ allowedExecutionModes: ["host"] }),
            hostOnline: true,
          }),
        });

        const hostDisclosure = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.discloseExecutionLocation({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            consumerLabel: "Work Laptop",
            selectedMode: "host",
            projectId: HOST_PROJECT_ID,
          });
        }).pipe(Effect.provide(hostOnlyHarness.layer));

        const strictHostDisclosure = decodeDisclosureStrict(hostDisclosure);
        assert.strictEqual(strictHostDisclosure.checkoutLocation, "host_workspace");
        assert.strictEqual(strictHostDisclosure.hostEnvironmentId, HOST_ENV_ID);
        assert.strictEqual(strictHostDisclosure.executionEnvironmentId, HOST_ENV_ID);
        assert.strictEqual(strictHostDisclosure.projectId, HOST_PROJECT_ID);
        assert.strictEqual(strictHostDisclosure.workspacePath, "/srv/repos/vps-api");
        assert.strictEqual(strictHostDisclosure.credentialsRemainOnHost, true);
        assert.deepStrictEqual(strictHostDisclosure.availableModes, ["host"]);
        assert.isUndefined(strictHostDisclosure.unavailableReason);

        const unavailableLocalHarness = makeHarness({
          verification: Option.some({
            grant: makeGrant({ allowedExecutionModes: ["host", "local_host_auth"] }),
            hostOnline: true,
            localHostAuthSupported: false,
            localHostAuthUnavailableReason:
              "Codex CLI login cannot isolate model exchange for local_host_auth.",
          }),
        });

        const unavailableLocalDisclosure = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.discloseExecutionLocation({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            consumerLabel: "Work Laptop",
            selectedMode: "local_host_auth",
            workspacePath: "/Users/dev/project",
          });
        }).pipe(Effect.provide(unavailableLocalHarness.layer));

        const strictUnavailableLocal = decodeDisclosureStrict(unavailableLocalDisclosure);
        assert.strictEqual(strictUnavailableLocal.checkoutLocation, "consumer_workspace");
        assert.strictEqual(strictUnavailableLocal.hostEnvironmentId, HOST_ENV_ID);
        assert.strictEqual(strictUnavailableLocal.executionEnvironmentId, CONSUMER_ENV_ID);
        assert.strictEqual(strictUnavailableLocal.credentialsRemainOnHost, true);
        assert.deepStrictEqual(strictUnavailableLocal.availableModes, ["host"]);
        assert.isDefined(strictUnavailableLocal.unavailableReason);
        assert.isTrue(
          strictUnavailableLocal.unavailableReason?.includes("local_host_auth") ?? false,
        );
        assert.isTrue(
          strictUnavailableLocal.alternatives.some(
            (alt) =>
              alt.kind === "link_account" && alt.supportedExecutionModes?.includes("host") === true,
          ),
        );
        assert.isTrue(strictUnavailableLocal.alternatives.some((alt) => alt.kind === "sign_in"));

        const supportedLocalHarness = makeHarness({
          verification: Option.some({
            grant: makeGrant({ allowedExecutionModes: ["host", "local_host_auth"] }),
            hostOnline: true,
            localHostAuthSupported: true,
          }),
        });

        const supportedLocalDisclosure = yield* Effect.gen(function* () {
          const router = yield* LinkedHostExecutionRouter;
          return yield* router.discloseExecutionLocation({
            grantId: GRANT_ID,
            consumerEnvironmentId: CONSUMER_ENV_ID,
            consumerLabel: "Work Laptop",
            selectedMode: "local_host_auth",
            workspacePath: "/Users/dev/project",
          });
        }).pipe(Effect.provide(supportedLocalHarness.layer));

        const strictSupportedLocal = decodeDisclosureStrict(supportedLocalDisclosure);
        assert.strictEqual(strictSupportedLocal.checkoutLocation, "consumer_workspace");
        assert.strictEqual(strictSupportedLocal.executionEnvironmentId, CONSUMER_ENV_ID);
        assert.strictEqual(strictSupportedLocal.credentialsRemainOnHost, true);
        assert.deepStrictEqual(strictSupportedLocal.availableModes, ["host", "local_host_auth"]);
        assert.isUndefined(strictSupportedLocal.unavailableReason);

        // Verify strict decoder rejects any leaked secret keys in public payloads.
        assert.throws(() =>
          decodeDisclosureStrict({
            ...strictSupportedLocal,
            apiKey: "sk-leak-attempt",
          }),
        );
      }),
  );
});
