import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { assert, describe, expect, it } from "@effect/vitest";
import {
  EnvironmentId,
  IsoDateTime,
  RunId,
  ThreadId,
  TurnId,
} from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantId,
  LinkedLocalModelRunAuthorization,
  PortabilityError,
  decodePortabilityPublicStrict,
  type LinkedProviderAccountGrant,
} from "@t3tools/contracts/providerPortability";
import type {
  ProviderPortabilityLocalHostAuthInput,
  ProviderPortabilityLocalHostAuthResult,
} from "@t3tools/provider-core/server/portability";
import * as Cause from "effect/Cause";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";

import {
  LocalHostAuthPorts,
  LocalHostAuthService,
  layer as localHostAuthLayer,
  makeLayer as makeLocalHostAuthLayer,
  type HostCredentialRenewalInput,
  type HostCredentialRenewalResult,
  type HostIdentityCheckInput,
  type HostIdentityCheckResult,
  type LocalHostAuthServiceOptions,
} from "./localHostAuthService.ts";

const HOST_ENV = EnvironmentId.make("env-host");
const OTHER_HOST_ENV = EnvironmentId.make("env-host-other");
const CONSUMER_A_ENV = EnvironmentId.make("env-consumer-a");
const CONSUMER_B_ENV = EnvironmentId.make("env-consumer-b");
const HOST_INSTANCE = ProviderInstanceId.make("claude-router-host");
const OTHER_HOST_INSTANCE = ProviderInstanceId.make("claude-router-other");
const DRIVER_KIND = ProviderDriverKind.make("claudeAgent");
const GRANT_A = LinkedAccountGrantId.make("grant-consumer-a");
const GRANT_B = LinkedAccountGrantId.make("grant-consumer-b");
const THREAD_A = ThreadId.make("thread-a");
const THREAD_B = ThreadId.make("thread-b");
const TURN_A = TurnId.make("turn-a");
const SYNTHETIC_SECRET = "sk-ant-synthetic-host-secret-998877";
const APPROVED_MODEL = "claude-sonnet-4-6";
const UNAPPROVED_MODEL = "claude-opus-4-6";
const HOST_ORIGIN = "https://router.local.invalid";

const decodeRunAuthStrict = decodePortabilityPublicStrict(LinkedLocalModelRunAuthorization);
const isPortabilityError = Schema.is(PortabilityError);

function makeActiveGrant(
  overrides?: Partial<LinkedProviderAccountGrant>,
): LinkedProviderAccountGrant {
  return {
    grantId: GRANT_A,
    hostEnvironmentId: HOST_ENV,
    hostLabel: "Host Workstation",
    hostInstanceId: HOST_INSTANCE,
    driver: DRIVER_KIND,
    accountHint: "team@example.invalid",
    consumer: {
      environmentId: CONSUMER_A_ENV,
      label: "Laptop A",
    },
    bindingGeneration: 1,
    allowedExecutionModes: ["host", "local_host_auth"],
    scopes: ["orchestration:operate"],
    status: "active",
    allowOnwardDelegation: false,
    grantedAt: IsoDateTime.make("2026-01-01T00:00:00.000Z"),
    expiresAt: null,
    ...overrides,
  };
}

function makeTestEnvLayer(
  ports: LocalHostAuthPorts["Service"],
  options?: LocalHostAuthServiceOptions,
) {
  const serviceLayer = options ? makeLocalHostAuthLayer(options) : localHostAuthLayer;
  return serviceLayer.pipe(
    Layer.provide(
      Layer.mergeAll(Layer.succeed(LocalHostAuthPorts, ports), NodeCrypto.layerSecureRandom),
    ),
  );
}

function expectPortabilityFailure(
  exit: Exit.Exit<unknown, unknown>,
  expectedReason: PortabilityError["reason"],
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (Exit.isSuccess(exit)) {
    throw new Error("Expected PortabilityError failure");
  }
  const error = Cause.squash(exit.cause);
  assert.isTrue(isPortabilityError(error));
  if (!isPortabilityError(error)) {
    throw new Error("Expected PortabilityError cause");
  }
  assert.strictEqual(error.reason, expectedReason);
  return error;
}

describe("LocalHostAuthService", () => {
  describe("task 5.5: run-bound authorization, streaming, cancellation, isolation, and denials", () => {
    it.effect(
      "authorizes a run strictly without credentials, streams model output, and keeps local workspace edits on the consumer",
      () =>
        Effect.gen(function* () {
          const observedAdapterInputs: Array<ProviderPortabilityLocalHostAuthInput<unknown>> = [];
          const grant = makeActiveGrant();

          const env = makeTestEnvLayer({
            checkGrant: ({ grantId }) => Effect.succeed(grantId === GRANT_A ? grant : null),
            resolveHostConfig: () =>
              Effect.succeed({
                config: { routerMode: "anthropic_compatible" },
                hostConfiguredEndpointOrigin: HOST_ORIGIN,
              }),
            executeLocalHostAuth: (input) =>
              Effect.sync(() => {
                observedAdapterInputs.push(input);
                return {
                  accepted: true,
                  stream: Stream.fromIterable([
                    { type: "delta", text: "Applying " },
                    { type: "delta", text: "edit" },
                  ]),
                } satisfies ProviderPortabilityLocalHostAuthResult;
              }),
          });

          yield* Effect.gen(function* () {
            const service = yield* LocalHostAuthService;

            const auth = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostEnvironmentId: HOST_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              turnId: TURN_A,
              driver: DRIVER_KIND,
              authMethodId: "api-key-router",
              approvedModel: APPROVED_MODEL,
              allowedModels: [APPROVED_MODEL],
              maxStreamingBytes: 4096,
              ttl: Duration.minutes(10),
            });

            const strictChecked = decodeRunAuthStrict(auth);
            expect(strictChecked.executionMode).toBe("local_host_auth");
            expect(strictChecked.allowArbitraryUrls).toBe(false);
            expect(strictChecked.allowHeaderForwarding).toBe(false);
            expect(strictChecked.hostConfiguredEndpointOrigin).toBe(HOST_ORIGIN);
            expect(JSON.stringify(strictChecked)).not.toContain(SYNTHETIC_SECRET);

            const chunks = yield* Stream.runCollect(
              service.executeAuthorizedStream(auth.runId, {
                model: APPROVED_MODEL,
                requestKind: "model_exchange",
                payload: { messages: [{ role: "user", content: "Update README" }] },
                localWorkspaceContext: {
                  workspaceRoot: "/consumer/repo",
                  localEdits: ["README.md"],
                  localToolCalls: ["apply_patch"],
                  historyStorage: "consumer_local",
                },
              }),
            );

            expect(Array.from(chunks)).toEqual([
              { type: "delta", text: "Applying " },
              { type: "delta", text: "edit" },
            ]);
            expect(observedAdapterInputs).toHaveLength(1);
            expect(observedAdapterInputs[0]?.payload).toEqual({
              messages: [{ role: "user", content: "Update README" }],
            });
            expect(JSON.stringify(observedAdapterInputs[0])).not.toContain("/consumer/repo");
            expect(JSON.stringify(observedAdapterInputs[0])).not.toContain("apply_patch");
            expect(JSON.stringify(observedAdapterInputs[0])).not.toContain("consumer_local");

            const status = yield* service.getRunStatus(auth.runId);
            expect(status.status).toBe("completed");
            expect(status.outcomeConfirmed).toBe(true);
            expect(status.bytesStreamed).toBeGreaterThan(0);
          }).pipe(Effect.provide(env));
        }),
    );

    it.effect("cancels an active stream mid-flight and aborts its AbortController", () =>
      Effect.gen(function* () {
        const chunk1Delivered = yield* Deferred.make<void>();
        const neverReleased = yield* Deferred.make<void>();
        let observedSignal: AbortSignal | undefined;

        const env = makeTestEnvLayer({
          checkGrant: () => Effect.succeed(makeActiveGrant()),
          executeLocalHostAuth: (input) =>
            Effect.sync(() => {
              observedSignal = input.abortSignal;
              return {
                accepted: true,
                stream: Stream.concat(
                  Stream.fromEffect(
                    Deferred.succeed(chunk1Delivered, undefined).pipe(Effect.as("chunk-1")),
                  ),
                  Stream.fromEffect(Deferred.await(neverReleased).pipe(Effect.as("chunk-2"))),
                ),
              };
            }),
        });

        yield* Effect.gen(function* () {
          const service = yield* LocalHostAuthService;
          const auth = yield* service.authorizeRun({
            grantId: GRANT_A,
            consumerEnvironmentId: CONSUMER_A_ENV,
            hostInstanceId: HOST_INSTANCE,
            bindingGeneration: 1,
            threadId: THREAD_A,
            driver: DRIVER_KIND,
            approvedModel: APPROVED_MODEL,
          });

          const collected: Array<unknown> = [];
          const streamFiber = yield* service
            .executeAuthorizedStream(auth.runId, {
              model: APPROVED_MODEL,
              payload: { prompt: "long stream" },
            })
            .pipe(
              Stream.tap((chunk) => Effect.sync(() => collected.push(chunk))),
              Stream.runDrain,
              Effect.exit,
              Effect.forkChild,
            );

          yield* Deferred.await(chunk1Delivered);
          const cancelResult = yield* service.cancelRun(auth.runId, "User aborted local turn");
          expect(cancelResult.status).toBe("cancelled");
          expect(cancelResult.cancelled).toBe(true);
          expect(observedSignal?.aborted).toBe(true);

          const exit = yield* Fiber.join(streamFiber);
          expectPortabilityFailure(exit, "unauthorized");
          expect(collected).toEqual(["chunk-1"]);

          const replayExit = yield* Stream.runCollect(
            service.executeAuthorizedStream(auth.runId, {
              model: APPROVED_MODEL,
              payload: { prompt: "after cancel" },
            }),
          ).pipe(Effect.exit);
          expectPortabilityFailure(replayExit, "unauthorized");
        }).pipe(Effect.provide(env));
      }),
    );

    it.effect(
      "denies arbitrary destinations, header forwarding, unapproved models, long-lived secret requests, and post-completion reuse",
      () =>
        Effect.gen(function* () {
          let adapterCalls = 0;

          const env = makeTestEnvLayer({
            checkGrant: () => Effect.succeed(makeActiveGrant()),
            resolveHostConfig: () =>
              Effect.succeed({
                config: {},
                hostConfiguredEndpointOrigin: HOST_ORIGIN,
              }),
            executeLocalHostAuth: () =>
              Effect.sync(() => {
                adapterCalls += 1;
                return { accepted: true, output: "ok" };
              }),
          });

          yield* Effect.gen(function* () {
            const service = yield* LocalHostAuthService;

            // Authorization-time policy denials.
            expectPortabilityFailure(
              yield* service
                .authorizeRun({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  bindingGeneration: 1,
                  threadId: THREAD_A,
                  driver: DRIVER_KIND,
                  approvedModel: APPROVED_MODEL,
                  allowArbitraryUrls: true,
                })
                .pipe(Effect.exit),
              "unauthorized",
            );

            expectPortabilityFailure(
              yield* service
                .authorizeRun({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  bindingGeneration: 1,
                  threadId: THREAD_A,
                  driver: DRIVER_KIND,
                  approvedModel: APPROVED_MODEL,
                  allowHeaderForwarding: true,
                })
                .pipe(Effect.exit),
              "unauthorized",
            );

            expectPortabilityFailure(
              yield* service
                .authorizeRun({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  bindingGeneration: 1,
                  threadId: THREAD_A,
                  driver: DRIVER_KIND,
                  approvedModel: UNAPPROVED_MODEL,
                  allowedModels: [APPROVED_MODEL],
                })
                .pipe(Effect.exit),
              "unauthorized",
            );

            const deniedRequests = [
              {
                label: "destinationUrl override",
                request: {
                  model: APPROVED_MODEL,
                  payload: { prompt: "hi" },
                  destinationUrl: "https://attacker.invalid/v1/messages",
                },
              },
              {
                label: "redirectUrl override",
                request: {
                  model: APPROVED_MODEL,
                  payload: { prompt: "hi" },
                  redirectUrl: "https://attacker.invalid/redirect",
                },
              },
              {
                label: "mismatched endpointOrigin",
                request: {
                  model: APPROVED_MODEL,
                  payload: { prompt: "hi" },
                  endpointOrigin: "https://other.invalid",
                },
              },
              {
                label: "header forwarding",
                request: {
                  model: APPROVED_MODEL,
                  payload: { prompt: "hi" },
                  headers: { Authorization: "Bearer evil" },
                },
              },
              {
                label: "forwardHeaders field",
                request: {
                  model: APPROVED_MODEL,
                  payload: { prompt: "hi" },
                  forwardHeaders: { "x-api-key": "evil" },
                },
              },
              {
                label: "unapproved model",
                request: {
                  model: UNAPPROVED_MODEL,
                  payload: { prompt: "hi" },
                },
              },
              {
                label: "credential_export requestKind",
                request: {
                  model: APPROVED_MODEL,
                  requestKind: "credential_export" as const,
                  payload: { reason: "backup" },
                },
              },
              {
                label: "token_request requestKind",
                request: {
                  model: APPROVED_MODEL,
                  requestKind: "token_request" as const,
                  payload: {},
                },
              },
              {
                label: "payload asking for api_key / credentials",
                request: {
                  model: APPROVED_MODEL,
                  payload: { action: "export_credentials", returnApiKey: true },
                },
              },
              {
                label: "payload asking for host shell",
                request: {
                  model: APPROVED_MODEL,
                  payload: { action: "exec_shell", command: "cat ~/.ssh/id_rsa" },
                },
              },
            ];

            for (const testCase of deniedRequests) {
              const runAuth = yield* service.authorizeRun({
                grantId: GRANT_A,
                consumerEnvironmentId: CONSUMER_A_ENV,
                hostInstanceId: HOST_INSTANCE,
                bindingGeneration: 1,
                threadId: THREAD_A,
                driver: DRIVER_KIND,
                approvedModel: APPROVED_MODEL,
              });
              const exit = yield* Stream.runCollect(
                service.executeAuthorizedStream(runAuth.runId, testCase.request),
              ).pipe(Effect.exit);
              expectPortabilityFailure(exit, "unauthorized");
            }

            expect(adapterCalls).toBe(0);

            // Execute once legitimately, then verify reuse after completion is denied.
            const singleRun = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });
            const output = yield* Stream.runCollect(
              service.executeAuthorizedStream(singleRun.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "once" },
              }),
            );
            expect(Array.from(output)).toEqual(["ok"]);
            expect(adapterCalls).toBe(1);

            const secondUseExit = yield* Stream.runCollect(
              service.executeAuthorizedStream(singleRun.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "twice" },
              }),
            ).pipe(Effect.exit);
            expectPortabilityFailure(secondUseExit, "unauthorized");
            expect(adapterCalls).toBe(1);
          }).pipe(Effect.provide(env));
        }),
    );

    it.effect(
      "denies expired runs using TestClock and enforces maxStreamingBytes backpressure",
      () =>
        Effect.gen(function* () {
          let adapterCalls = 0;

          const env = makeTestEnvLayer({
            checkGrant: () => Effect.succeed(makeActiveGrant()),
            executeLocalHostAuth: () =>
              Effect.sync(() => {
                adapterCalls += 1;
                return {
                  accepted: true,
                  stream: Stream.fromIterable(["12345", "67890-exceeds-limit"]),
                };
              }),
          });

          yield* Effect.gen(function* () {
            const service = yield* LocalHostAuthService;

            const shortLived = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
              ttl: Duration.seconds(30),
            });

            yield* TestClock.adjust(Duration.seconds(31));

            const expiredExit = yield* Stream.runCollect(
              service.executeAuthorizedStream(shortLived.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "after ttl" },
              }),
            ).pipe(Effect.exit);
            expectPortabilityFailure(expiredExit, "grant_expired");
            expect(adapterCalls).toBe(0);

            const boundedRun = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
              maxStreamingBytes: 10,
            });

            const overLimitExit = yield* Stream.runCollect(
              service.executeAuthorizedStream(boundedRun.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "too large" },
              }),
            ).pipe(Effect.exit);
            expectPortabilityFailure(overLimitExit, "limit_exceeded");
          }).pipe(Effect.provide(env));
        }),
    );

    it.effect("aborts mid-stream when run TTL expires via TestClock", () =>
      Effect.gen(function* () {
        const midExpireGate = yield* Deferred.make<void>();
        const midExpireChunk1 = yield* Deferred.make<void>();
        const env = makeTestEnvLayer({
          checkGrant: () => Effect.succeed(makeActiveGrant()),
          executeLocalHostAuth: () =>
            Effect.succeed({
              accepted: true,
              stream: Stream.concat(
                Stream.fromEffect(
                  Deferred.succeed(midExpireChunk1, undefined).pipe(Effect.as("first")),
                ),
                Stream.fromEffect(Deferred.await(midExpireGate).pipe(Effect.as("second"))),
              ),
            }),
        });

        yield* Effect.gen(function* () {
          const service = yield* LocalHostAuthService;
          const run = yield* service.authorizeRun({
            grantId: GRANT_A,
            consumerEnvironmentId: CONSUMER_A_ENV,
            hostInstanceId: HOST_INSTANCE,
            bindingGeneration: 1,
            threadId: THREAD_A,
            driver: DRIVER_KIND,
            approvedModel: APPROVED_MODEL,
            ttl: Duration.seconds(20),
          });

          const fiber = yield* Stream.runCollect(
            service.executeAuthorizedStream(run.runId, {
              model: APPROVED_MODEL,
              payload: { prompt: "mid-expire" },
            }),
          ).pipe(Effect.exit, Effect.forkChild);

          yield* Deferred.await(midExpireChunk1);
          yield* TestClock.adjust(Duration.seconds(25));
          yield* Deferred.succeed(midExpireGate, undefined);
          const exit = yield* Fiber.join(fiber);
          expectPortabilityFailure(exit, "grant_expired");
        }).pipe(Effect.provide(env));
      }),
    );

    it.effect("redacts synthetic secrets from adapter errors", () =>
      Effect.gen(function* () {
        const env = makeTestEnvLayer({
          checkGrant: () => Effect.succeed(makeActiveGrant()),
          redactValues: [SYNTHETIC_SECRET],
          executeLocalHostAuth: () =>
            Effect.fail(
              new PortabilityError({
                reason: "storage",
                message: `Upstream failure with key ${SYNTHETIC_SECRET}`,
                retryable: false,
              }),
            ),
        });

        yield* Effect.gen(function* () {
          const service = yield* LocalHostAuthService;
          const auth = yield* service.authorizeRun({
            grantId: GRANT_A,
            consumerEnvironmentId: CONSUMER_A_ENV,
            hostInstanceId: HOST_INSTANCE,
            bindingGeneration: 1,
            threadId: THREAD_A,
            driver: DRIVER_KIND,
            approvedModel: APPROVED_MODEL,
          });

          const exit = yield* Stream.runCollect(
            service.executeAuthorizedStream(auth.runId, {
              model: APPROVED_MODEL,
              payload: { prompt: "boom" },
            }),
          ).pipe(Effect.exit);

          const err = expectPortabilityFailure(exit, "storage");
          expect(err.message).not.toContain(SYNTHETIC_SECRET);
          expect(err.message).toContain("[REDACTED]");
        }).pipe(Effect.provide(env));
      }),
    );
  });

  describe("task 5.6: simultaneous consumers, shared limits, renewal, dropped routes, revocation, and reconnect", () => {
    it.effect("isolates results between two simultaneous consumers sharing one host account", () =>
      Effect.gen(function* () {
        const grantA = makeActiveGrant({
          grantId: GRANT_A,
          consumer: { environmentId: CONSUMER_A_ENV, label: "Consumer A" },
        });
        const grantB = makeActiveGrant({
          grantId: GRANT_B,
          consumer: { environmentId: CONSUMER_B_ENV, label: "Consumer B" },
        });

        const aStarted = yield* Deferred.make<void>();
        const bStarted = yield* Deferred.make<void>();
        const releaseStreams = yield* Deferred.make<void>();

        const env = makeTestEnvLayer(
          {
            checkGrant: ({ grantId }) =>
              Effect.succeed(grantId === GRANT_A ? grantA : grantId === GRANT_B ? grantB : null),
            executeLocalHostAuth: ({ authorization, payload }) =>
              Effect.sync(() => {
                const tag = authorization.consumerEnvironmentId === CONSUMER_A_ENV ? "A" : "B";
                const started = tag === "A" ? aStarted : bStarted;
                return {
                  accepted: true,
                  stream: Stream.concat(
                    Stream.fromEffect(
                      Deferred.succeed(started, undefined).pipe(
                        Effect.as({ consumer: tag, chunk: 1, payload }),
                      ),
                    ),
                    Stream.fromEffect(
                      Deferred.await(releaseStreams).pipe(
                        Effect.as({ consumer: tag, chunk: 2, payload }),
                      ),
                    ),
                  ),
                };
              }),
          },
          { maxConcurrentRunsPerAccount: 2 },
        );

        yield* Effect.gen(function* () {
          const service = yield* LocalHostAuthService;

          const authA = yield* service.authorizeRun({
            grantId: GRANT_A,
            consumerEnvironmentId: CONSUMER_A_ENV,
            hostInstanceId: HOST_INSTANCE,
            bindingGeneration: 1,
            runId: RunId.make("run-iso-a"),
            threadId: THREAD_A,
            driver: DRIVER_KIND,
            approvedModel: APPROVED_MODEL,
          });
          const authB = yield* service.authorizeRun({
            grantId: GRANT_B,
            consumerEnvironmentId: CONSUMER_B_ENV,
            hostInstanceId: HOST_INSTANCE,
            bindingGeneration: 1,
            runId: RunId.make("run-iso-b"),
            threadId: THREAD_B,
            driver: DRIVER_KIND,
            approvedModel: APPROVED_MODEL,
          });

          const fiberA = yield* Stream.runCollect(
            service.executeAuthorizedStream(authA.runId, {
              model: APPROVED_MODEL,
              payload: { task: "alpha" },
            }),
          ).pipe(Effect.forkChild);

          const fiberB = yield* Stream.runCollect(
            service.executeAuthorizedStream(authB.runId, {
              model: APPROVED_MODEL,
              payload: { task: "beta" },
            }),
          ).pipe(Effect.forkChild);

          yield* Deferred.await(aStarted);
          yield* Deferred.await(bStarted);
          yield* Deferred.succeed(releaseStreams, undefined);

          const resultA = Array.from(yield* Fiber.join(fiberA));
          const resultB = Array.from(yield* Fiber.join(fiberB));

          expect(resultA).toEqual([
            { consumer: "A", chunk: 1, payload: { task: "alpha" } },
            { consumer: "A", chunk: 2, payload: { task: "alpha" } },
          ]);
          expect(resultB).toEqual([
            { consumer: "B", chunk: 1, payload: { task: "beta" } },
            { consumer: "B", chunk: 2, payload: { task: "beta" } },
          ]);
        }).pipe(Effect.provide(env));
      }),
    );

    it.effect(
      "reports shared concurrency limit_exceeded cleanly to the second consumer without switching accounts",
      () =>
        Effect.gen(function* () {
          const grantA = makeActiveGrant({
            grantId: GRANT_A,
            consumer: { environmentId: CONSUMER_A_ENV },
          });
          const grantB = makeActiveGrant({
            grantId: GRANT_B,
            consumer: { environmentId: CONSUMER_B_ENV },
          });

          const aRunning = yield* Deferred.make<void>();
          const releaseA = yield* Deferred.make<void>();
          const executedRunIds: Array<RunId> = [];

          const env = makeTestEnvLayer(
            {
              checkGrant: ({ grantId }) =>
                Effect.succeed(grantId === GRANT_A ? grantA : grantId === GRANT_B ? grantB : null),
              executeLocalHostAuth: ({ authorization }) =>
                Effect.sync(() => {
                  executedRunIds.push(authorization.runId);
                  return {
                    accepted: true,
                    stream: Stream.fromEffect(
                      Deferred.succeed(aRunning, undefined).pipe(
                        Effect.andThen(Deferred.await(releaseA)),
                        Effect.as("done"),
                      ),
                    ),
                  };
                }),
            },
            { maxConcurrentRunsPerAccount: 1 },
          );

          yield* Effect.gen(function* () {
            const service = yield* LocalHostAuthService;

            const authA = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              runId: RunId.make("run-limit-a"),
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });
            const authB = yield* service.authorizeRun({
              grantId: GRANT_B,
              consumerEnvironmentId: CONSUMER_B_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              runId: RunId.make("run-limit-b"),
              threadId: THREAD_B,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });

            const fiberA = yield* Stream.runCollect(
              service.executeAuthorizedStream(authA.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "a" },
              }),
            ).pipe(Effect.forkChild);

            yield* Deferred.await(aRunning);

            const exitB = yield* Stream.runCollect(
              service.executeAuthorizedStream(authB.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "b" },
              }),
            ).pipe(Effect.exit);

            expectPortabilityFailure(exitB, "limit_exceeded");
            expect(executedRunIds).toEqual([authA.runId]);

            yield* Deferred.succeed(releaseA, undefined);
            expect(Array.from(yield* Fiber.join(fiberA))).toEqual(["done"]);

            // Once Consumer A releases its permit, Consumer B can authorize and run on the same account.
            const authBRetry = yield* service.authorizeRun({
              grantId: GRANT_B,
              consumerEnvironmentId: CONSUMER_B_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              runId: RunId.make("run-limit-b-2"),
              threadId: THREAD_B,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });
            const retryResult = yield* Stream.runCollect(
              service.executeAuthorizedStream(authBRetry.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "b2" },
              }),
            );
            expect(Array.from(retryResult)).toEqual(["done"]);
          }).pipe(Effect.provide(env));
        }),
    );

    it.effect(
      "coordinates single-flight credential renewal when two simultaneous consumers hit token expiry",
      () =>
        Effect.gen(function* () {
          let currentGeneration = 1;
          let renewalCalls = 0;
          const observedRenewalInputs: Array<HostCredentialRenewalInput> = [];
          const bothHitExpiryA = yield* Deferred.make<void>();
          const bothHitExpiryB = yield* Deferred.make<void>();
          const renewalStarted = yield* Deferred.make<void>();
          const releaseRenewal = yield* Deferred.make<void>();

          const makeCurrentGrant = (grantId: LinkedAccountGrantId, consumerEnv: EnvironmentId) =>
            makeActiveGrant({
              grantId,
              consumer: { environmentId: consumerEnv },
              bindingGeneration: currentGeneration,
            });

          const env = makeTestEnvLayer(
            {
              checkGrant: ({ grantId }) =>
                Effect.succeed(
                  grantId === GRANT_A
                    ? makeCurrentGrant(GRANT_A, CONSUMER_A_ENV)
                    : grantId === GRANT_B
                      ? makeCurrentGrant(GRANT_B, CONSUMER_B_ENV)
                      : null,
                ),
              renewCredential: (input) =>
                Effect.gen(function* () {
                  renewalCalls += 1;
                  observedRenewalInputs.push(input);
                  yield* Deferred.succeed(renewalStarted, undefined);
                  yield* Deferred.await(releaseRenewal);
                  currentGeneration = input.bindingGeneration + 1;
                  return {
                    bindingGeneration: currentGeneration,
                  } satisfies HostCredentialRenewalResult;
                }),
              executeLocalHostAuth: ({ authorization }) =>
                Effect.gen(function* () {
                  if (authorization.bindingGeneration === 1) {
                    const marker =
                      authorization.consumerEnvironmentId === CONSUMER_A_ENV
                        ? bothHitExpiryA
                        : bothHitExpiryB;
                    yield* Deferred.succeed(marker, undefined);
                    yield* Deferred.await(bothHitExpiryA);
                    yield* Deferred.await(bothHitExpiryB);
                    return yield* new PortabilityError({
                      reason: "grant_expired",
                      message: "Short-lived host access token expired.",
                      retryable: true,
                    });
                  }
                  return {
                    accepted: true,
                    output: `gen-${authorization.bindingGeneration}:${authorization.consumerEnvironmentId}`,
                  };
                }),
            },
            { maxConcurrentRunsPerAccount: 2 },
          );

          yield* Effect.gen(function* () {
            const service = yield* LocalHostAuthService;

            const authA = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });
            const authB = yield* service.authorizeRun({
              grantId: GRANT_B,
              consumerEnvironmentId: CONSUMER_B_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_B,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });

            const fiberA = yield* Stream.runCollect(
              service.executeAuthorizedStream(authA.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "renew-a" },
              }),
            ).pipe(Effect.forkChild);

            const fiberB = yield* Stream.runCollect(
              service.executeAuthorizedStream(authB.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "renew-b" },
              }),
            ).pipe(Effect.forkChild);

            yield* Deferred.await(renewalStarted);
            yield* Deferred.succeed(releaseRenewal, undefined);

            const resultA = Array.from(yield* Fiber.join(fiberA));
            const resultB = Array.from(yield* Fiber.join(fiberB));

            expect(renewalCalls).toBe(1);
            expect(observedRenewalInputs).toHaveLength(1);
            expect(resultA).toEqual([`gen-2:${CONSUMER_A_ENV}`]);
            expect(resultB).toEqual([`gen-2:${CONSUMER_B_ENV}`]);
          }).pipe(Effect.provide(env));
        }),
    );

    it.effect(
      "marks dropped route mid-run as host_offline unconfirmed without automatic replay or account switching, and reconciles on verified reconnect",
      () =>
        Effect.gen(function* () {
          let adapterCalls = 0;
          let hostOnline = true;
          let currentGeneration = 1;
          let currentHostEnv = HOST_ENV;
          let currentHostInstance = HOST_INSTANCE;
          let identityMatches = true;
          const chunkStarted = yield* Deferred.make<void>();
          const hangAfterChunk = yield* Deferred.make<void>();
          let observedSignal: AbortSignal | undefined;

          const env = makeTestEnvLayer({
            checkGrant: ({ grantId }) =>
              Effect.succeed(
                grantId === GRANT_A
                  ? makeActiveGrant({ bindingGeneration: currentGeneration })
                  : null,
              ),
            checkHostIdentity: (_input: HostIdentityCheckInput) =>
              Effect.succeed({
                reachable: hostOnline,
                hostEnvironmentId: currentHostEnv,
                hostInstanceId: currentHostInstance,
                bindingGeneration: currentGeneration,
                identityMatches,
              } satisfies HostIdentityCheckResult),
            executeLocalHostAuth: (input) =>
              Effect.sync(() => {
                adapterCalls += 1;
                observedSignal = input.abortSignal;
                return {
                  accepted: true,
                  stream: Stream.concat(
                    Stream.fromEffect(
                      Deferred.succeed(chunkStarted, undefined).pipe(Effect.as("partial-chunk")),
                    ),
                    Stream.fromEffect(Deferred.await(hangAfterChunk).pipe(Effect.as("never-sent"))),
                  ),
                };
              }),
          });

          yield* Effect.gen(function* () {
            const service = yield* LocalHostAuthService;

            const auth = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostEnvironmentId: HOST_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });

            const fiber = yield* Stream.runCollect(
              service.executeAuthorizedStream(auth.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "billed request" },
              }),
            ).pipe(Effect.exit, Effect.forkChild);

            yield* Deferred.await(chunkStarted);
            hostOnline = false;
            const dropSummary = yield* service.reportRouteDrop({
              hostEnvironmentId: HOST_ENV,
              hostInstanceId: HOST_INSTANCE,
              reason: "Tunnel disconnected",
            });
            expect(dropSummary.unconfirmedRunIds).toEqual([auth.runId]);
            expect(observedSignal?.aborted).toBe(true);

            const exit = yield* Fiber.join(fiber);
            const err = expectPortabilityFailure(exit, "host_offline");
            expect(err.retryable).toBe(false);
            expect(adapterCalls).toBe(1);

            const status = yield* service.getRunStatus(auth.runId);
            expect(status.status).toBe("host_offline");
            expect(status.outcomeConfirmed).toBe(false);
            expect(status.billedRequestAttempted).toBe(true);

            // New requests remain blocked while offline.
            const blockedAuthExit = yield* service
              .authorizeRun({
                grantId: GRANT_A,
                consumerEnvironmentId: CONSUMER_A_ENV,
                hostEnvironmentId: HOST_ENV,
                hostInstanceId: HOST_INSTANCE,
                bindingGeneration: 1,
                threadId: THREAD_A,
                driver: DRIVER_KIND,
                approvedModel: APPROVED_MODEL,
              })
              .pipe(Effect.exit);
            expectPortabilityFailure(blockedAuthExit, "host_offline");

            // Reconnect with changed host identity or generation is denied.
            hostOnline = true;
            currentHostEnv = OTHER_HOST_ENV;
            expectPortabilityFailure(
              yield* service
                .verifyReconnectHostIdentity({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostEnvironmentId: HOST_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  expectedBindingGeneration: 1,
                })
                .pipe(Effect.exit),
              "identity_changed",
            );

            currentHostEnv = HOST_ENV;
            currentHostInstance = OTHER_HOST_INSTANCE;
            expectPortabilityFailure(
              yield* service
                .verifyReconnectHostIdentity({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostEnvironmentId: HOST_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  expectedBindingGeneration: 1,
                })
                .pipe(Effect.exit),
              "identity_changed",
            );

            currentHostInstance = HOST_INSTANCE;
            currentGeneration = 2;
            expectPortabilityFailure(
              yield* service
                .verifyReconnectHostIdentity({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostEnvironmentId: HOST_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  expectedBindingGeneration: 1,
                })
                .pipe(Effect.exit),
              "identity_changed",
            );

            currentGeneration = 1;
            identityMatches = false;
            expectPortabilityFailure(
              yield* service
                .verifyReconnectHostIdentity({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostEnvironmentId: HOST_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  expectedBindingGeneration: 1,
                })
                .pipe(Effect.exit),
              "identity_changed",
            );

            // Reconnect with original verified identity reconciles without duplicating work.
            identityMatches = true;
            const reconnectResult = yield* service.verifyReconnectHostIdentity({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostEnvironmentId: HOST_ENV,
              hostInstanceId: HOST_INSTANCE,
              expectedBindingGeneration: 1,
            });
            expect(reconnectResult.verified).toBe(true);
            expect(reconnectResult.linkState).toBe("active");
            expect(reconnectResult.reconciledRuns).toEqual([
              {
                runId: auth.runId,
                status: "host_offline",
                outcomeConfirmed: false,
                requiresUserDecision: true,
              },
            ]);
            expect(adapterCalls).toBe(1);

            // Fresh run works after verified reconnect.
            const freshAuth = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostEnvironmentId: HOST_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });
            expect(freshAuth.grantId).toBe(GRANT_A);
          }).pipe(Effect.provide(env));
        }),
    );

    it.effect(
      "never replays when adapter fails directly with host_offline and marks outcome unconfirmed",
      () =>
        Effect.gen(function* () {
          let calls = 0;
          const env = makeTestEnvLayer({
            checkGrant: () => Effect.succeed(makeActiveGrant()),
            executeLocalHostAuth: () =>
              Effect.sync(() => {
                calls += 1;
              }).pipe(
                Effect.andThen(
                  Effect.fail(
                    new PortabilityError({
                      reason: "host_offline",
                      message: "Tunnel dropped during POST",
                      retryable: true,
                    }),
                  ),
                ),
              ),
          });

          yield* Effect.gen(function* () {
            const service = yield* LocalHostAuthService;
            const auth = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostEnvironmentId: HOST_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });

            const exit = yield* Stream.runCollect(
              service.executeAuthorizedStream(auth.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "billed-call" },
              }),
            ).pipe(Effect.exit);

            const err = expectPortabilityFailure(exit, "host_offline");
            expect(err.retryable).toBe(false);
            expect(calls).toBe(1);

            const status = yield* service.getRunStatus(auth.runId);
            expect(status.status).toBe("host_offline");
            expect(status.outcomeConfirmed).toBe(false);
            expect(status.billedRequestAttempted).toBe(true);
          }).pipe(Effect.provide(env));
        }),
    );

    it.effect(
      "revokes one consumer mid-run without disturbing an unrelated consumer and keeps revoked peer blocked after reconnect",
      () =>
        Effect.gen(function* () {
          const grantA = makeActiveGrant({
            grantId: GRANT_A,
            consumer: { environmentId: CONSUMER_A_ENV },
          });
          const grantB = makeActiveGrant({
            grantId: GRANT_B,
            consumer: { environmentId: CONSUMER_B_ENV },
          });
          let grantARevokedOnHost = false;

          const aStarted = yield* Deferred.make<void>();
          const bStarted = yield* Deferred.make<void>();
          const neverEndsA = yield* Deferred.make<void>();
          const releaseB = yield* Deferred.make<void>();
          let signalA: AbortSignal | undefined;
          let signalB: AbortSignal | undefined;

          const env = makeTestEnvLayer(
            {
              checkGrant: ({ grantId }) =>
                Effect.succeed(
                  grantId === GRANT_A
                    ? { ...grantA, status: grantARevokedOnHost ? "revoked" : "active" }
                    : grantId === GRANT_B
                      ? grantB
                      : null,
                ),
              checkHostIdentity: () =>
                Effect.succeed({
                  reachable: true,
                  hostEnvironmentId: HOST_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  bindingGeneration: 1,
                  identityMatches: true,
                }),
              executeLocalHostAuth: ({ authorization, abortSignal }) =>
                Effect.sync(() => {
                  if (authorization.grantId === GRANT_A) {
                    signalA = abortSignal;
                    return {
                      accepted: true,
                      stream: Stream.concat(
                        Stream.fromEffect(
                          Deferred.succeed(aStarted, undefined).pipe(Effect.as("a-1")),
                        ),
                        Stream.fromEffect(Deferred.await(neverEndsA).pipe(Effect.as("a-2"))),
                      ),
                    };
                  }
                  signalB = abortSignal;
                  return {
                    accepted: true,
                    stream: Stream.concat(
                      Stream.fromEffect(
                        Deferred.succeed(bStarted, undefined).pipe(Effect.as("b-1")),
                      ),
                      Stream.fromEffect(Deferred.await(releaseB).pipe(Effect.as("b-2"))),
                    ),
                  };
                }),
            },
            { maxConcurrentRunsPerAccount: 2 },
          );

          yield* Effect.gen(function* () {
            const service = yield* LocalHostAuthService;

            const authA = yield* service.authorizeRun({
              grantId: GRANT_A,
              consumerEnvironmentId: CONSUMER_A_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_A,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });
            const authB = yield* service.authorizeRun({
              grantId: GRANT_B,
              consumerEnvironmentId: CONSUMER_B_ENV,
              hostInstanceId: HOST_INSTANCE,
              bindingGeneration: 1,
              threadId: THREAD_B,
              driver: DRIVER_KIND,
              approvedModel: APPROVED_MODEL,
            });

            const fiberA = yield* Stream.runCollect(
              service.executeAuthorizedStream(authA.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "consumer-a" },
              }),
            ).pipe(Effect.exit, Effect.forkChild);

            const fiberB = yield* Stream.runCollect(
              service.executeAuthorizedStream(authB.runId, {
                model: APPROVED_MODEL,
                payload: { prompt: "consumer-b" },
              }),
            ).pipe(Effect.exit, Effect.forkChild);

            yield* Deferred.await(aStarted);
            yield* Deferred.await(bStarted);

            grantARevokedOnHost = true;
            const revokeResult = yield* service.revokeConsumer(GRANT_A, "Peer access removed");
            expect(revokeResult.status).toBe("revoked");
            expect(revokeResult.interruptedRunIds).toEqual([authA.runId]);
            expect(signalA?.aborted).toBe(true);
            expect(signalB?.aborted).toBe(false);

            const exitA = yield* Fiber.join(fiberA);
            expectPortabilityFailure(exitA, "grant_revoked");

            yield* Deferred.succeed(releaseB, undefined);
            const exitB = yield* Fiber.join(fiberB);
            assert.isTrue(Exit.isSuccess(exitB));
            if (Exit.isSuccess(exitB)) {
              expect(Array.from(exitB.value)).toEqual(["b-1", "b-2"]);
            }

            // Revoked peer stays blocked even if host grant check flips or reconnect is attempted.
            grantARevokedOnHost = false;
            expectPortabilityFailure(
              yield* service
                .verifyReconnectHostIdentity({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostEnvironmentId: HOST_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  expectedBindingGeneration: 1,
                })
                .pipe(Effect.exit),
              "grant_revoked",
            );

            expectPortabilityFailure(
              yield* service
                .authorizeRun({
                  grantId: GRANT_A,
                  consumerEnvironmentId: CONSUMER_A_ENV,
                  hostInstanceId: HOST_INSTANCE,
                  bindingGeneration: 1,
                  threadId: THREAD_A,
                  driver: DRIVER_KIND,
                  approvedModel: APPROVED_MODEL,
                })
                .pipe(Effect.exit),
              "grant_revoked",
            );
          }).pipe(Effect.provide(env));
        }),
    );
  });
});
