import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeHttpServer from "@effect/platform-node/NodeHttpServer";
import { assert, describe, it } from "@effect/vitest";
import {
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
} from "@t3tools/contracts/auth";
import {
  EnvironmentId,
  IsoDateTime,
  PositiveInt,
  ProjectId,
  RunId,
  ThreadId,
  TrimmedNonEmptyString,
} from "@t3tools/contracts/baseSchemas";
import type { ExecutionEnvironmentCapabilities } from "@t3tools/contracts/environment";
import { PeerLinkError } from "@t3tools/contracts/peerLink";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  LinkedAccountGrantId,
  PortabilityError,
  PortabilityHandoffReview,
  PortabilityTransferId,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import type { PortabilityDriverDescriptor } from "@t3tools/provider-core/server/portability";
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Queue from "effect/Queue";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as HttpRouter from "effect/http/HttpRouter";
import * as HttpServer from "effect/http/HttpServer";
import * as HttpServerRequest from "effect/http/HttpServerRequest";
import * as HttpServerResponse from "effect/http/HttpServerResponse";

import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import {
  LinkedAccountGrantService,
  inMemoryLayer as grantInMemoryLayer,
} from "./linkedAccountGrantService.ts";
import {
  PEER_PORTABILITY_ENDPOINTS,
  makePeerRemoteLaunchPort,
  makePeerRevocationPort,
  makePeerSingleOwnerTransferPort,
  type PeerLinksResolver,
} from "./peerTransportAdapters.ts";
import { SingleOwnerTransfer, layer as singleOwnerTransferLayer } from "./singleOwnerTransfer.ts";

const ENV_CONSUMER = EnvironmentId.make("env-consumer-laptop");
const ENV_HOST = EnvironmentId.make("env-host-vps");
const ENV_DEST = EnvironmentId.make("env-dest-workstation");
const HOST_INSTANCE_ID = ProviderInstanceId.make("codex-host-1");
const DEST_INSTANCE_ID = ProviderInstanceId.make("codex-dest-1");
const PROJECT_ID = ProjectId.make("proj-portability-1");
const THREAD_ID = ThreadId.make("thread-host-42");
const RUN_ID = RunId.make("run-host-42");
const GRANT_ID = LinkedAccountGrantId.make("grant-peer-1");
const DRIVER_CODEX = ProviderDriverKind.make("codex");
const FIXED_EXPIRES_AT_MS = 1_800_000_000_000;

const isPortabilityError = Schema.is(PortabilityError);
const decodeReviewStrict = decodePortabilityPublicStrict(PortabilityHandoffReview);
const decodeJsonBody = Schema.decodeOption(Schema.fromJsonString(Schema.Unknown));

const defaultCapabilities: ExecutionEnvironmentCapabilities = {
  repositoryIdentity: true,
  mcpModeLimitHeader: true,
  linkFence: true,
  peerLinks: true,
};

interface CapturedStubRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly bodyText: string;
  readonly bodyJson: unknown;
}

interface StubHttpReply {
  readonly status: number;
  readonly body?: unknown;
  readonly headers?: Record<string, string>;
  readonly hold?: boolean;
}

const startLoopbackStubPeer = (
  handler: (request: CapturedStubRequest) => StubHttpReply | Promise<StubHttpReply>,
) =>
  Effect.gen(function* () {
    const requests: Array<CapturedStubRequest> = [];
    const arrived = yield* Queue.unbounded<CapturedStubRequest>();
    const releaseHeld = yield* Deferred.make<void>();

    const routes = HttpRouter.add(
      "POST",
      "*",
      Effect.gen(function* () {
        const req = yield* HttpServerRequest.HttpServerRequest;
        const bodyText = yield* req.text;
        const parsedJson = decodeJsonBody(bodyText);
        const bodyJson = parsedJson._tag === "Some" ? parsedJson.value : undefined;
        const captured: CapturedStubRequest = {
          method: req.method,
          url: req.url,
          headers: req.headers,
          bodyText,
          bodyJson,
        };
        requests.push(captured);
        yield* Queue.offer(arrived, captured);

        const reply = yield* Effect.promise(() => Promise.resolve(handler(captured)));
        if (reply.hold) {
          yield* Deferred.await(releaseHeld);
          return HttpServerResponse.text("", { status: 503 });
        }
        const payload =
          reply.body === undefined
            ? ""
            : typeof reply.body === "string"
              ? reply.body
              : JSON.stringify(reply.body);
        return HttpServerResponse.text(payload, {
          status: reply.status,
          contentType: "application/json",
          ...(reply.headers !== undefined ? { headers: reply.headers } : {}),
        });
      }),
    );

    yield* HttpRouter.serve(routes, { disableListenLog: true, disableLogger: true }).pipe(
      Layer.fresh,
      Layer.build,
    );
    yield* Effect.addFinalizer(() => Deferred.succeed(releaseHeld, undefined));

    const address = (yield* HttpServer.HttpServer).address;
    if (address._tag === "UnixPathAddress") {
      return yield* Effect.die("Expected TCP loopback address");
    }

    return {
      url: `http://127.0.0.1:${address.port}`,
      requests,
      arrived,
    };
  });

function makeResolver(options: {
  readonly environmentId: EnvironmentId;
  readonly url: string;
  readonly token?: string;
  readonly capabilities?: ExecutionEnvironmentCapabilities;
  readonly linkError?: PeerLinkError;
}): PeerLinksResolver {
  return {
    resolve: (environmentId) => {
      if (options.linkError !== undefined) {
        return Effect.fail(options.linkError);
      }
      return Effect.succeed({
        link: {
          environmentId: options.environmentId ?? environmentId,
          label: "Remote Host",
          urls: [options.url],
          access: "auto",
          linkedAt: DateTime.makeUnsafe(0),
          expiresAt: DateTime.makeUnsafe(FIXED_EXPIRES_AT_MS),
          lastReachedAt: null,
          lastError: null,
        },
        url: options.url,
        token: options.token ?? "peer-link-bearer-token-fixture",
        capabilities: options.capabilities ?? defaultCapabilities,
      });
    },
  };
}

function expectPortabilityFailure(
  exit: Exit.Exit<unknown, PortabilityError>,
  expectedReason: PortabilityError["reason"],
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (Exit.isSuccess(exit)) {
    throw new Error("Expected PortabilityError failure");
  }
  const error = Cause.squash(exit.cause);
  assert.isTrue(isPortabilityError(error));
  if (!isPortabilityError(error)) {
    throw new Error("Expected PortabilityError");
  }
  assert.strictEqual(error.reason, expectedReason);
  return error;
}

const grantTestLayer = grantInMemoryLayer.pipe(Layer.provide(NodeCrypto.layerSecureRandom));

const transferTestLayer = singleOwnerTransferLayer.pipe(
  Layer.provide(Layer.mergeAll(NodeCrypto.layerDigest, NodeCrypto.layerSecureRandom)),
);

function makeSampleLaunchRequest() {
  return {
    grantId: GRANT_ID,
    hostEnvironmentId: ENV_HOST,
    hostInstanceId: HOST_INSTANCE_ID,
    bindingGeneration: PositiveInt.make(2),
    projectId: PROJECT_ID,
    title: "Run tests on host",
    model: "gpt-5.4",
    runtimeMode: "approval-required" as const,
    interactionMode: "default" as const,
    workspaceStrategy: { type: "root" as const },
    message: "Verify host build",
    clientRequestId: "req-launch-1",
    effectiveScopes: [AuthOrchestrationReadScope, AuthOrchestrationOperateScope],
    threadOrigin: {
      originEnvironmentId: ENV_CONSUMER,
      originLabel: TrimmedNonEmptyString.make("Laptop"),
      originThreadId: ThreadId.make("origin-thread-1"),
    },
  };
}

function makeSampleTransferReview(expiresAtMs = FIXED_EXPIRES_AT_MS): PortabilityHandoffReview {
  return decodeReviewStrict({
    transferId: PortabilityTransferId.make("transfer-peer-1"),
    sourceEnvironmentId: ENV_CONSUMER,
    destinationEnvironmentId: ENV_DEST,
    sourceInstanceId: HOST_INSTANCE_ID,
    destinationInstanceId: DEST_INSTANCE_ID,
    driver: DRIVER_CODEX,
    authMethodId: "chatgpt",
    sourceImpact: {
      impactKind: "source_session_invalidated",
      sourceInstanceId: HOST_INSTANCE_ID,
      sourceEnvironmentId: ENV_CONSUMER,
      requiresSourceReauthAfterTransfer: true,
      summary: "Source session will be invalidated after verified destination activation.",
    },
    confirmationDigest: ArchiveDigest.make("a".repeat(64)),
    expiresAt: IsoDateTime.make(DateTime.formatIso(DateTime.makeUnsafe(expiresAtMs))),
    alternatives: [
      {
        kind: "link_account",
        label: "Link host account instead",
      },
    ],
  });
}

describe("peerTransportAdapters", () => {
  describe("makePeerRemoteLaunchPort", () => {
    it.effect(
      "routes launchHostThread over loopback peer with pinned identity, scopes, runtimeMode, and no implicit uploads",
      () =>
        Effect.scoped(
          Effect.gen(function* () {
            const peer = yield* startLoopbackStubPeer((req) => {
              assert.strictEqual(req.method, "POST");
              assert.strictEqual(req.url, PEER_PORTABILITY_ENDPOINTS.remoteLaunch);
              assert.strictEqual(req.headers.authorization, "Bearer peer-launch-secret-token");
              assert.strictEqual(req.headers["t3-mode-limit"], "approval-required/default");
              return {
                status: 200,
                body: {
                  threadId: THREAD_ID,
                  runId: RUN_ID,
                  hostEnvironmentId: ENV_HOST,
                  hostInstanceId: HOST_INSTANCE_ID,
                  projectId: PROJECT_ID,
                },
              };
            });

            const port = makePeerRemoteLaunchPort({
              resolver: makeResolver({
                environmentId: ENV_HOST,
                url: peer.url,
                token: "peer-launch-secret-token",
              }),
            });

            const request = makeSampleLaunchRequest();
            const launched = yield* port.launchHostThread(request);

            assert.strictEqual(launched.threadId, THREAD_ID);
            assert.strictEqual(launched.runId, RUN_ID);
            assert.strictEqual(peer.requests.length, 1);

            const sentBody = peer.requests[0]!.bodyJson as Record<string, unknown>;
            assert.strictEqual(sentBody.grantId, GRANT_ID);
            assert.strictEqual(sentBody.hostEnvironmentId, ENV_HOST);
            assert.strictEqual(sentBody.hostInstanceId, HOST_INSTANCE_ID);
            assert.strictEqual(sentBody.projectId, PROJECT_ID);
            assert.strictEqual(sentBody.effectiveRuntimeMode, "approval-required");
            assert.deepStrictEqual(sentBody.effectiveScopes, [
              AuthOrchestrationReadScope,
              AuthOrchestrationOperateScope,
            ]);
            assert.deepStrictEqual(sentBody.threadOrigin, request.threadOrigin);
            assert.strictEqual(sentBody.implicitFileUploadsAllowed, false);
            assert.isUndefined(sentBody.attachments);
          }),
        ).pipe(Effect.provide(NodeHttpServer.layerTest)),
    );

    it.effect("rejects plain non-loopback http://example.com with insecure_transport", () =>
      Effect.gen(function* () {
        const port = makePeerRemoteLaunchPort({
          resolver: makeResolver({
            environmentId: ENV_HOST,
            url: "http://example.com:3773",
          }),
        });

        const exit = yield* Effect.exit(port.launchHostThread(makeSampleLaunchRequest()));
        expectPortabilityFailure(exit, "insecure_transport");
      }),
    );

    it.effect("fails cleanly with host_offline when peer is offline or unreachable", () =>
      Effect.gen(function* () {
        const port = makePeerRemoteLaunchPort({
          resolver: makeResolver({
            environmentId: ENV_HOST,
            url: "http://127.0.0.1:1",
            linkError: new PeerLinkError({
              reason: "unreachable",
              message: "Remote Host did not answer.",
            }),
          }),
        });

        const exit = yield* Effect.exit(port.launchHostThread(makeSampleLaunchRequest()));
        const err = expectPortabilityFailure(exit, "host_offline");
        assert.isTrue(err.retryable);
      }),
    );

    it.effect(
      "fails cleanly with handoff_unavailable on older unsupported peer capabilities or 404 endpoint",
      () =>
        Effect.scoped(
          Effect.gen(function* () {
            const legacyCapPort = makePeerRemoteLaunchPort({
              resolver: makeResolver({
                environmentId: ENV_HOST,
                url: "http://127.0.0.1:9999",
                capabilities: { repositoryIdentity: true },
              }),
            });
            const capExit = yield* Effect.exit(
              legacyCapPort.launchHostThread(makeSampleLaunchRequest()),
            );
            expectPortabilityFailure(capExit, "handoff_unavailable");

            const peer404 = yield* startLoopbackStubPeer(() => ({
              status: 404,
              body: { error: "Not found" },
            }));
            const legacyEndpointPort = makePeerRemoteLaunchPort({
              resolver: makeResolver({
                environmentId: ENV_HOST,
                url: peer404.url,
              }),
            });
            const endpointExit = yield* Effect.exit(
              legacyEndpointPort.launchHostThread(makeSampleLaunchRequest()),
            );
            expectPortabilityFailure(endpointExit, "handoff_unavailable");
          }),
        ).pipe(Effect.provide(NodeHttpServer.layerTest)),
    );

    it.effect("scrubs synthetic secret markers and paths from peer error responses", () =>
      Effect.scoped(
        Effect.gen(function* () {
          const syntheticSecret = "custom-synthetic-marker-xyz";
          const peerToken = "peer-link-secret-token-abc";
          const peer = yield* startLoopbackStubPeer(() => ({
            status: 403,
            body: {
              reason: "unauthorized",
              message: `Denied for Bearer secret-bearer-999 sk-live-secret1234 apiKey=inline-key-777 ${SECRET_REDACTED} ${syntheticSecret} ${peerToken} at /Users/alice/.t3/userdata/statev2.sqlite`,
            },
          }));

          const port = makePeerRemoteLaunchPort({
            resolver: makeResolver({
              environmentId: ENV_HOST,
              url: peer.url,
              token: peerToken,
            }),
            redactValues: [syntheticSecret],
          });

          const exit = yield* Effect.exit(port.launchHostThread(makeSampleLaunchRequest()));
          const err = expectPortabilityFailure(exit, "unauthorized");
          assert.notInclude(err.message, "secret-bearer-999");
          assert.notInclude(err.message, "sk-live-secret1234");
          assert.notInclude(err.message, "inline-key-777");
          assert.notInclude(err.message, SECRET_REDACTED);
          assert.notInclude(err.message, syntheticSecret);
          assert.notInclude(err.message, peerToken);
          assert.notInclude(err.message, "/Users/alice");
          assert.include(err.message, "[REDACTED]");
          assert.include(err.message, "[REDACTED_PATH]");
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
    );
  });

  describe("makePeerRevocationPort", () => {
    it.effect(
      "confirms online revocation over loopback and completes LinkedAccountGrantService.unlinkAccount",
      () =>
        Effect.scoped(
          Effect.gen(function* () {
            const peer = yield* startLoopbackStubPeer((req) => {
              assert.strictEqual(req.url, PEER_PORTABILITY_ENDPOINTS.revokeGrant);
              assert.strictEqual(req.headers.authorization, "Bearer revoke-token-1");
              const body = req.bodyJson as { readonly grantId: string };
              return {
                status: 200,
                body: { confirmed: body.grantId.length > 0, reason: "Revoked on host." },
              };
            });

            const revocationPort = makePeerRevocationPort({
              resolver: makeResolver({
                environmentId: ENV_HOST,
                url: peer.url,
                token: "revoke-token-1",
              }),
            });

            const grantService = yield* LinkedAccountGrantService;
            const requested = yield* grantService.requestGrant(
              {
                hostEnvironmentId: ENV_HOST,
                hostInstanceIds: [HOST_INSTANCE_ID],
                requestedExecutionModes: ["host"],
                requestedScopes: [AuthOrchestrationReadScope, AuthProvidersManageScope],
                maxRuntimeMode: "approval-required",
              },
              { environmentId: ENV_CONSUMER },
              [AuthOrchestrationReadScope, AuthProvidersManageScope],
            );
            const grant = requested[0]!;
            const approved = yield* grantService.decideGrant(
              {
                grantId: grant.grantId,
                approved: true,
                approvedExecutionModes: ["host"],
                approvedScopes: [AuthOrchestrationReadScope, AuthProvidersManageScope],
                maxRuntimeMode: "approval-required",
              },
              {
                hostEnvironmentId: ENV_HOST,
                hostInstanceId: HOST_INSTANCE_ID,
                driver: DRIVER_CODEX,
                bindingGeneration: PositiveInt.make(1),
                supportedExecutionModes: ["host"],
                hostPolicyScopes: [AuthOrchestrationReadScope, AuthProvidersManageScope],
              },
            );

            const revoked = yield* revocationPort.revokeGrant({
              grantId: approved.grantId,
              hostEnvironmentId: ENV_HOST,
              reason: "User unlinked",
            });
            assert.deepStrictEqual(revoked, {
              hostReachable: true,
              confirmed: true,
              reason: "Revoked on host.",
            });

            const unlinked = yield* grantService.unlinkAccount(
              { grantId: approved.grantId, offline: false },
              {
                consumerEnvironmentId: ENV_CONSUMER,
                hostReachable: revoked.hostReachable && revoked.confirmed,
              },
            );
            assert.strictEqual(unlinked.status, "revoked");
          }),
        ).pipe(Effect.provide(Layer.mergeAll(grantTestLayer, NodeHttpServer.layerTest))),
    );

    it.effect(
      "returns { hostReachable: false, confirmed: false } on offline, 500, or unsupported peer so unlink marks pending_host_revocation",
      () =>
        Effect.scoped(
          Effect.gen(function* () {
            const offlinePort = makePeerRevocationPort({
              resolver: makeResolver({
                environmentId: ENV_HOST,
                url: "http://127.0.0.1:1",
                linkError: new PeerLinkError({
                  reason: "unreachable",
                  message: "Host offline",
                }),
              }),
            });
            assert.deepStrictEqual(
              yield* offlinePort.revokeGrant({ grantId: GRANT_ID, hostEnvironmentId: ENV_HOST }),
              { hostReachable: false, confirmed: false },
            );

            const peer500 = yield* startLoopbackStubPeer(() => ({
              status: 500,
              body: { error: "Internal server error" },
            }));
            const port500 = makePeerRevocationPort({
              resolver: makeResolver({ environmentId: ENV_HOST, url: peer500.url }),
            });
            const result500 = yield* port500.revokeGrant({
              grantId: GRANT_ID,
              hostEnvironmentId: ENV_HOST,
            });
            assert.deepStrictEqual(result500, { hostReachable: false, confirmed: false });

            const peer404 = yield* startLoopbackStubPeer(() => ({
              status: 404,
              body: { error: "Not found" },
            }));
            const port404 = makePeerRevocationPort({
              resolver: makeResolver({ environmentId: ENV_HOST, url: peer404.url }),
            });
            assert.deepStrictEqual(
              yield* port404.revokeGrant({ grantId: GRANT_ID, hostEnvironmentId: ENV_HOST }),
              { hostReachable: false, confirmed: false },
            );

            const grantService = yield* LinkedAccountGrantService;
            const requested = yield* grantService.requestGrant(
              {
                hostEnvironmentId: ENV_HOST,
                hostInstanceIds: [HOST_INSTANCE_ID],
                requestedExecutionModes: ["host"],
                requestedScopes: [AuthOrchestrationReadScope, AuthProvidersManageScope],
                maxRuntimeMode: "approval-required",
              },
              { environmentId: ENV_CONSUMER },
              [AuthOrchestrationReadScope, AuthProvidersManageScope],
            );
            const grant = requested[0]!;
            const approved = yield* grantService.decideGrant(
              {
                grantId: grant.grantId,
                approved: true,
                approvedExecutionModes: ["host"],
                approvedScopes: [AuthOrchestrationReadScope, AuthProvidersManageScope],
                maxRuntimeMode: "approval-required",
              },
              {
                hostEnvironmentId: ENV_HOST,
                hostInstanceId: HOST_INSTANCE_ID,
                driver: DRIVER_CODEX,
                bindingGeneration: PositiveInt.make(1),
                supportedExecutionModes: ["host"],
                hostPolicyScopes: [AuthOrchestrationReadScope, AuthProvidersManageScope],
              },
            );

            const unlinked = yield* grantService.unlinkAccount(
              { grantId: approved.grantId, offline: true },
              {
                consumerEnvironmentId: ENV_CONSUMER,
                hostReachable: result500.hostReachable,
              },
            );
            assert.strictEqual(unlinked.status, "pending_host_revocation");
          }),
        ).pipe(Effect.provide(Layer.mergeAll(grantTestLayer, NodeHttpServer.layerTest))),
    );

    it.effect(
      "returns { hostReachable: false, confirmed: false } when revocation request times out",
      () =>
        Effect.scoped(
          Effect.gen(function* () {
            const hangingPeer = yield* startLoopbackStubPeer(() => ({
              status: 200,
              hold: true,
            }));

            const port = makePeerRevocationPort({
              resolver: makeResolver({ environmentId: ENV_HOST, url: hangingPeer.url }),
              requestTimeout: Duration.seconds(2),
            });

            const fiber = yield* port
              .revokeGrant({ grantId: GRANT_ID, hostEnvironmentId: ENV_HOST })
              .pipe(Effect.forkScoped);

            yield* Queue.take(hangingPeer.arrived);
            yield* TestClock.adjust(Duration.seconds(3));

            const result = yield* Fiber.join(fiber);
            assert.deepStrictEqual(result, { hostReachable: false, confirmed: false });
          }),
        ).pipe(Effect.provide(NodeHttpServer.layerTest)),
    );
  });

  describe("makePeerSingleOwnerTransferPort", () => {
    const supportedDriver: PortabilityDriverDescriptor<{ readonly profile?: string }> = {
      driverKind: DRIVER_CODEX,
      metadata: { displayName: "Codex" },
      portability: {
        disposition: "single_owner_handoff",
        methods: [
          {
            methodId: "chatgpt",
            label: "ChatGPT Sign-In",
            credentialOwner: "provider",
            credentialExportable: false,
            singleOwnerTransferSupported: true,
            disposition: "single_owner_handoff",
            prepareSingleOwnerTransfer: (input) =>
              Effect.succeed({
                impactKind: "source_session_invalidated",
                sourceInstanceId: input.sourceInstanceId,
                sourceEnvironmentId: input.sourceEnvironmentId,
                requiresSourceReauthAfterTransfer: true,
                summary: `Source ${input.sourceInstanceId} will be invalidated after handoff.`,
              }),
          },
        ],
      },
    };

    it.effect(
      "succeeds on verified destination transfer without storing in reusable archives",
      () =>
        Effect.scoped(
          Effect.gen(function* () {
            const peer = yield* startLoopbackStubPeer((req) => {
              assert.strictEqual(req.url, PEER_PORTABILITY_ENDPOINTS.singleOwnerTransfer);
              assert.strictEqual(req.headers.authorization, "Bearer transfer-secret-token");
              const body = req.bodyJson as Record<string, unknown>;
              assert.strictEqual(body.acceptedSourceImpact, true);
              assert.strictEqual(body.storeInReusableArchive, false);
              assert.isUndefined(body.ownerKey);
              return {
                status: 200,
                body: {
                  status: "transferred",
                  destinationInstanceId: DEST_INSTANCE_ID,
                  destinationVerified: true,
                  sourceImpactApplied: true,
                },
              };
            });

            const executeTransfer = makePeerSingleOwnerTransferPort({
              resolver: makeResolver({
                environmentId: ENV_DEST,
                url: peer.url,
                token: "transfer-secret-token",
              }),
            });

            const transferService = yield* SingleOwnerTransfer;
            const review = yield* transferService.prepare({
              handoff: {
                sourceEnvironmentId: ENV_CONSUMER,
                destinationEnvironmentId: ENV_DEST,
                sourceInstanceId: HOST_INSTANCE_ID,
                destinationInstanceId: DEST_INSTANCE_ID,
                authMethodId: "chatgpt",
              },
              driver: supportedDriver,
              config: { profile: "work" },
              ownerKey: "owner:alice",
            });

            const outcome = yield* transferService.confirm(
              {
                transferId: review.transferId,
                confirmationDigest: review.confirmationDigest,
                acceptedSourceImpact: true,
                decision: "confirm",
              },
              "owner:alice",
              executeTransfer,
            );

            assert.strictEqual(outcome.status, "transferred");
            assert.isTrue(outcome.destinationVerified);
            assert.isTrue(outcome.sourceImpactApplied);
            assert.strictEqual(peer.requests.length, 1);
          }),
        ).pipe(Effect.provide(Layer.mergeAll(transferTestLayer, NodeHttpServer.layerTest))),
    );

    it.effect(
      "returns rejected_by_destination with sourceImpactApplied: false when destination rejects or fails verification",
      () =>
        Effect.scoped(
          Effect.gen(function* () {
            const peer = yield* startLoopbackStubPeer(() => ({
              status: 409,
              body: {
                status: "rejected_by_destination",
                destinationInstanceId: DEST_INSTANCE_ID,
                message: "Destination rejected due to sk-secret-abc999",
                retryable: false,
              },
            }));

            const executeTransfer = makePeerSingleOwnerTransferPort({
              resolver: makeResolver({ environmentId: ENV_DEST, url: peer.url }),
            });

            const transferService = yield* SingleOwnerTransfer;
            const review = yield* transferService.prepare({
              handoff: {
                sourceEnvironmentId: ENV_CONSUMER,
                destinationEnvironmentId: ENV_DEST,
                sourceInstanceId: HOST_INSTANCE_ID,
                destinationInstanceId: DEST_INSTANCE_ID,
                authMethodId: "chatgpt",
              },
              driver: supportedDriver,
              config: { profile: "work" },
              ownerKey: "owner:alice",
            });

            const outcome = yield* transferService.confirm(
              {
                transferId: review.transferId,
                confirmationDigest: review.confirmationDigest,
                acceptedSourceImpact: true,
                decision: "confirm",
              },
              "owner:alice",
              executeTransfer,
            );

            assert.strictEqual(outcome.status, "rejected_by_destination");
            assert.isFalse(outcome.sourceImpactApplied);
            assert.isFalse(outcome.destinationVerified);
            assert.notInclude(outcome.error?.message ?? "", "sk-secret-abc999");

            const unverifiedPeer = yield* startLoopbackStubPeer(() => ({
              status: 200,
              body: {
                status: "transferred",
                destinationInstanceId: DEST_INSTANCE_ID,
                destinationVerified: false,
              },
            }));
            const unverifiedExecute = makePeerSingleOwnerTransferPort({
              resolver: makeResolver({ environmentId: ENV_DEST, url: unverifiedPeer.url }),
            });
            const unverifiedDirect = yield* unverifiedExecute({
              review: makeSampleTransferReview(),
              ownerKey: "owner:alice",
            });
            assert.strictEqual(unverifiedDirect.status, "rejected_by_destination");
          }),
        ).pipe(Effect.provide(Layer.mergeAll(transferTestLayer, NodeHttpServer.layerTest))),
    );

    it.effect("returns rejected_by_provider when provider rejects the handoff", () =>
      Effect.scoped(
        Effect.gen(function* () {
          const peer = yield* startLoopbackStubPeer(() => ({
            status: 422,
            body: {
              status: "rejected_by_provider",
              destinationInstanceId: DEST_INSTANCE_ID,
              sourceImpactApplied: false,
              message: "Provider refused single-owner session move.",
            },
          }));

          const executeTransfer = makePeerSingleOwnerTransferPort({
            resolver: makeResolver({ environmentId: ENV_DEST, url: peer.url }),
          });

          const result = yield* executeTransfer({
            review: makeSampleTransferReview(),
            ownerKey: "owner:alice",
          });

          assert.strictEqual(result.status, "rejected_by_provider");
          if (result.status === "rejected_by_provider") {
            assert.isFalse(result.sourceImpactApplied);
          }
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
    );

    it.effect(
      "rejects unverified non-loopback origin with insecure_transport before sending any bytes",
      () =>
        Effect.gen(function* () {
          let networkAttempted = false;
          const spyHttpClient = HttpClient.make((request) =>
            Effect.sync(() => {
              networkAttempted = true;
              return HttpClientResponse.fromWeb(request, new Response("{}", { status: 200 }));
            }),
          );

          const executeTransfer = makePeerSingleOwnerTransferPort({
            resolver: makeResolver({
              environmentId: ENV_DEST,
              url: "http://example.com:3773",
            }),
            httpClient: spyHttpClient,
          });

          const exit = yield* Effect.exit(
            executeTransfer({
              review: makeSampleTransferReview(),
              ownerKey: "owner:alice",
            }),
          );
          expectPortabilityFailure(exit, "insecure_transport");
          assert.isFalse(networkAttempted);

          const unverifiedTlsExecute = makePeerSingleOwnerTransferPort({
            resolver: makeResolver({
              environmentId: ENV_DEST,
              url: "https://peer.example.com",
            }),
            httpClient: spyHttpClient,
            transport: {
              scheme: "https",
              isTls: true,
              peerVerified: false,
            },
          });
          const tlsExit = yield* Effect.exit(
            unverifiedTlsExecute({
              review: makeSampleTransferReview(),
              ownerKey: "owner:alice",
            }),
          );
          expectPortabilityFailure(tlsExit, "insecure_transport");
          assert.isFalse(networkAttempted);
        }),
    );

    it.effect("rejects older unsupported peer with handoff_unavailable before sending bytes", () =>
      Effect.gen(function* () {
        let networkAttempted = false;
        const spyHttpClient = HttpClient.make((request) =>
          Effect.sync(() => {
            networkAttempted = true;
            return HttpClientResponse.fromWeb(request, new Response("{}", { status: 200 }));
          }),
        );

        const executeTransfer = makePeerSingleOwnerTransferPort({
          resolver: makeResolver({
            environmentId: ENV_DEST,
            url: "http://127.0.0.1:9999",
            capabilities: { repositoryIdentity: true },
          }),
          httpClient: spyHttpClient,
        });

        const exit = yield* Effect.exit(
          executeTransfer({
            review: makeSampleTransferReview(),
            ownerKey: "owner:alice",
          }),
        );
        expectPortabilityFailure(exit, "handoff_unavailable");
        assert.isFalse(networkAttempted);
      }),
    );
  });
});
