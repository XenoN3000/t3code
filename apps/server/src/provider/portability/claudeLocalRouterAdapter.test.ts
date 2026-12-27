// oxlint-disable-next-line effecttsgo/node-builtin-import -- Test loopback server uses node:http bound to 127.0.0.1:0.
import * as NodeHttp from "node:http";

import { assert, describe, expect, it, vi } from "@effect/vitest";
import {
  EnvironmentId,
  IsoDateTime,
  PositiveInt,
  RunId,
  ThreadId,
} from "@t3tools/contracts/baseSchemas";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
  type ProviderInstanceEnvironment,
} from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantId,
  LinkedLocalModelRunAuthorization,
  PortabilityError,
  decodePortabilityPublicStrict,
} from "@t3tools/contracts/providerPortability";
import type { ProviderSetupError } from "@t3tools/contracts/providerSetup";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import {
  resolveMethodPortability,
  type PortabilityDriverDescriptor,
} from "@t3tools/provider-core/server/portability";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";

import { SECRET_REDACTED } from "../../settingsSecrets.ts";
import { ClaudeDriver } from "../Drivers/ClaudeDriver.ts";
import {
  CLAUDE_LOCAL_ROUTER_AUTH_METHOD_ID,
  createClaudeLocalRouterMethod,
  executeClaudeLocalRouterModelRequest,
  makeClaudeLocalRouterHostExecutor,
  resolveClaudeLocalRouterSupport,
} from "./claudeLocalRouterAdapter.ts";

const SYNTHETIC_HOST_API_KEY = "sk-ant-synthetic-host-only-999";
const APPROVED_MODEL = "claude-sonnet-4-6";
const decodeLocalRunAuthStrict = decodePortabilityPublicStrict(LinkedLocalModelRunAuthorization);

const isPortabilityError = Schema.is(PortabilityError);

function makeTestAbortController(): AbortController {
  return new AbortController();
}

const startLoopbackRouter = (
  handler: NodeHttp.RequestListener,
): Effect.Effect<{ readonly origin: string; readonly port: number }, never, Scope.Scope> =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<{
          readonly server: NodeHttp.Server;
          readonly origin: string;
          readonly port: number;
        }>((resolve, reject) => {
          const server = NodeHttp.createServer(handler);
          server.once("error", reject);
          server.listen(0, "127.0.0.1", () => {
            const address = server.address();
            if (address === null || typeof address === "string") {
              reject(new Error("Expected loopback TCP server address"));
              return;
            }
            resolve({
              server,
              port: address.port,
              origin: `http://127.0.0.1:${address.port}`,
            });
          });
        }),
    ),
    ({ server }) =>
      Effect.promise(
        () =>
          new Promise<void>((resolve) => {
            server.closeAllConnections?.();
            server.close(() => resolve());
          }),
      ),
  ).pipe(Effect.map(({ origin, port }) => ({ origin, port })));

function makeRouterEnvironment(
  origin: string,
  apiKey: string = SYNTHETIC_HOST_API_KEY,
): ProviderInstanceEnvironment {
  return [
    {
      name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_BASE_URL"),
      value: origin,
      sensitive: false,
    },
    {
      name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_API_KEY"),
      value: apiKey,
      sensitive: true,
    },
  ];
}

function makeAuthorization(
  origin: string,
  overrides?: Partial<LinkedLocalModelRunAuthorization>,
): LinkedLocalModelRunAuthorization {
  const auth = {
    grantId: LinkedAccountGrantId.make("grant-claude-router-1"),
    hostEnvironmentId: EnvironmentId.make("env-host-1"),
    consumerEnvironmentId: EnvironmentId.make("env-consumer-1"),
    hostInstanceId: ProviderInstanceId.make("claude-router"),
    bindingGeneration: PositiveInt.make(1),
    runId: RunId.make("run-local-1"),
    threadId: ThreadId.make("thread-local-1"),
    driver: ProviderDriverKind.make("claudeAgent"),
    authMethodId: CLAUDE_LOCAL_ROUTER_AUTH_METHOD_ID,
    approvedModel: APPROVED_MODEL,
    executionMode: "local_host_auth" as const,
    hostConfiguredEndpointOrigin: origin,
    maxStreamingBytes: PositiveInt.make(64 * 1024),
    allowArbitraryUrls: false as const,
    allowHeaderForwarding: false as const,
    issuedAt: IsoDateTime.make("2026-01-01T00:00:00.000Z"),
    expiresAt: IsoDateTime.make("2099-01-01T00:00:00.000Z"),
    cancelled: false,
    ...overrides,
  };
  return decodeLocalRunAuthStrict(auth);
}

function expectPortabilityFailure<A>(
  exit: Exit.Exit<A, PortabilityError | ProviderSetupError>,
  expectedReason: PortabilityError["reason"],
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (!Exit.isFailure(exit)) {
    throw new Error("Expected failure exit");
  }
  const reason = exit.cause.reasons[0];
  assert.isTrue(reason !== undefined && reason._tag === "Fail");
  if (!reason || reason._tag !== "Fail" || !isPortabilityError(reason.error)) {
    throw new Error("Expected typed PortabilityError Fail cause");
  }
  assert.strictEqual(reason.error.reason, expectedReason);
  return reason.error;
}

describe("claudeLocalRouterAdapter", () => {
  it("qualifies explicit API-key router instances and rejects CLI/OAuth, ADC, and ambient env", () => {
    const config = ClaudeDriver.defaultConfig();
    const validEnv = makeRouterEnvironment("https://router.example.com/v1");

    const supported = resolveClaudeLocalRouterSupport(config, validEnv, {
      authMethodId: "apiKey",
    });
    expect(supported).toEqual({
      supported: true,
      executionModes: ["host", "local_host_auth"],
      routerOrigin: "https://router.example.com",
    });

    // Rejects CLI/OAuth login methods even when env has API-key vars.
    for (const cliMethod of ["claudeai", "console", "sso"] as const) {
      const cliSupport = resolveClaudeLocalRouterSupport(config, validEnv, {
        authMethodId: cliMethod,
      });
      expect(cliSupport.supported).toBe(false);
      if (!cliSupport.supported) {
        expect(cliSupport.reasonCode).toBe("unsupported_auth_method");
        expect(cliSupport.executionModes).toEqual(["host"]);
      }
    }

    // Rejects OAuth token in instance env.
    const oauthSupport = resolveClaudeLocalRouterSupport(config, [
      ...validEnv,
      {
        name: ProviderInstanceEnvironmentVariableName.make("CLAUDE_CODE_OAUTH_TOKEN"),
        value: "sk-ant-oat01-forbidden",
        sensitive: true,
      },
    ]);
    expect(oauthSupport.supported).toBe(false);

    // Rejects ADC / cloud-backend credentials.
    const adcSupport = resolveClaudeLocalRouterSupport(config, [
      ...validEnv,
      {
        name: ProviderInstanceEnvironmentVariableName.make("GOOGLE_APPLICATION_CREDENTIALS"),
        value: "/etc/adc.json",
        sensitive: false,
      },
    ]);
    expect(adcSupport.supported).toBe(false);
    if (!adcSupport.supported) {
      expect(adcSupport.reasonCode).toBe("ambient_or_adc_unsupported");
    }

    // Rejects ambient process.env without explicit instance values.
    vi.stubEnv("ANTHROPIC_API_KEY", "sk-ant-ambient-env-never-used");
    vi.stubEnv("ANTHROPIC_BASE_URL", "https://ambient-router.example.com");
    try {
      const ambientOnly = resolveClaudeLocalRouterSupport(config, []);
      expect(ambientOnly.supported).toBe(false);
      if (!ambientOnly.supported) {
        expect(ambientOnly.reasonCode).toBe("missing_router_origin");
      }
    } finally {
      vi.unstubAllEnvs();
    }

    // Rejects redacted or unresolved secret references as missing host API key.
    const redactedKey = resolveClaudeLocalRouterSupport(config, [
      {
        name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_BASE_URL"),
        value: "https://router.example.com",
        sensitive: false,
      },
      {
        name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_API_KEY"),
        value: SECRET_REDACTED,
        sensitive: true,
        valueRedacted: true,
      },
    ]);
    expect(redactedKey.supported).toBe(false);
    if (!redactedKey.supported) {
      expect(redactedKey.reasonCode).toBe("missing_host_api_key");
    }

    const secretRefKey = resolveClaudeLocalRouterSupport(config, [
      {
        name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_BASE_URL"),
        value: "https://router.example.com",
        sensitive: false,
      },
      {
        name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_API_KEY"),
        value: {
          provider: SecretProviderId.make("onepassword"),
          reference: SecretReferencePath.make("op://Vault/Claude/ANTHROPIC_API_KEY"),
        },
        sensitive: true,
      },
    ]);
    expect(secretRefKey.supported).toBe(false);

    // Rejects non-loopback plain HTTP endpoints.
    const insecureHttp = resolveClaudeLocalRouterSupport(
      config,
      makeRouterEnvironment("http://router.example.com"),
    );
    expect(insecureHttp.supported).toBe(false);
    if (!insecureHttp.supported) {
      expect(insecureHttp.reasonCode).toBe("insecure_router_origin");
    }
  });

  it("exposes local_host_auth via createClaudeLocalRouterMethod when opted into a descriptor", () => {
    const baseApiKeyMethod = ClaudeDriver.portability.methods?.find(
      (method) => method.methodId === "apiKey",
    );
    assert.isDefined(baseApiKeyMethod);

    const optInDescriptor: PortabilityDriverDescriptor<
      typeof ClaudeDriver.defaultConfig extends () => infer C ? C : never
    > = {
      driverKind: ClaudeDriver.driverKind,
      metadata: ClaudeDriver.metadata,
      configSchema: ClaudeDriver.configSchema,
      portability: {
        ...ClaudeDriver.portability,
        methods: [
          createClaudeLocalRouterMethod({
            baseMethod: baseApiKeyMethod,
            resolveEnvironment: () => Effect.succeed([]),
          }),
        ],
      },
    };

    const resolved = resolveMethodPortability(optInDescriptor, "apiKey");
    expect(resolved.executionModes).toEqual(["host", "local_host_auth"]);
    expect(resolved.hooks.executeLocalHostAuth).toBeDefined();
  });

  it.live(
    "streams SSE chunks from loopback router while injecting host x-api-key only outbound and scrubbing secret echoes",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          let capturedMethod: string | undefined;
          let capturedPath: string | undefined;
          let capturedApiKeyHeader: string | string[] | undefined;
          let capturedBody = "";

          const router = yield* startLoopbackRouter((req, res) => {
            capturedMethod = req.method;
            capturedPath = req.url;
            capturedApiKeyHeader = req.headers["x-api-key"];

            const chunks: Array<Buffer> = [];
            req.on("data", (chunk: Buffer) => chunks.push(chunk));
            req.on("end", () => {
              capturedBody = Buffer.concat(chunks).toString("utf8");
              res.writeHead(200, {
                "content-type": "text/event-stream; charset=utf-8",
                "x-echo-secret": SYNTHETIC_HOST_API_KEY,
              });
              res.write(
                `event: message_start\ndata: {"type":"message_start","model":"${APPROVED_MODEL}"}\n\n`,
              );
              res.write(
                `event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hello from router (echo ${SYNTHETIC_HOST_API_KEY})"}}\n\n`,
              );
              res.end('event: message_stop\ndata: {"type":"message_stop"}\n\n');
            });
          });

          const executor = makeClaudeLocalRouterHostExecutor({
            environment: makeRouterEnvironment(router.origin),
            authMethodId: "apiKey",
          });

          const result = yield* executor({
            authorization: makeAuthorization(router.origin),
            config: ClaudeDriver.defaultConfig(),
            payload: {
              path: "/v1/messages",
              model: APPROVED_MODEL,
              max_tokens: 128,
              messages: [{ role: "user", content: "hi" }],
            },
          });

          assert.strictEqual(result.accepted, true);
          assert.isDefined(result.stream);

          const chunks = yield* Stream.runCollect(result.stream!);
          expect(chunks).toHaveLength(3);
          expect(capturedMethod).toBe("POST");
          expect(capturedPath).toBe("/v1/messages");
          expect(capturedApiKeyHeader).toBe(SYNTHETIC_HOST_API_KEY);
          expect(capturedBody).toContain(`"model":"${APPROVED_MODEL}"`);

          const serializedChunks = JSON.stringify(chunks);
          expect(serializedChunks).toContain("hello from router");
          expect(serializedChunks).not.toContain(SYNTHETIC_HOST_API_KEY);
          expect(serializedChunks).toContain("[REDACTED]");
        }),
      ),
  );

  it.live("aborts the upstream loopback request cleanly on mid-stream cancellation", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const upstreamAborted = Deferred.makeUnsafe<void>();

        const router = yield* startLoopbackRouter((req, res) => {
          req.on("close", () => {
            if (!res.writableEnded) {
              Deferred.doneUnsafe(upstreamAborted, Exit.void);
            }
          });
          res.on("close", () => {
            if (!res.writableEnded) {
              Deferred.doneUnsafe(upstreamAborted, Exit.void);
            }
          });
          res.writeHead(200, { "content-type": "text/event-stream" });
          res.write('event: message_start\ndata: {"type":"message_start"}\n\n');
        });

        const abortController = makeTestAbortController();
        const executor = makeClaudeLocalRouterHostExecutor({
          environment: makeRouterEnvironment(router.origin),
        });

        const result = yield* executor({
          authorization: makeAuthorization(router.origin),
          config: ClaudeDriver.defaultConfig(),
          abortSignal: abortController.signal,
          payload: {
            model: APPROVED_MODEL,
            messages: [{ role: "user", content: "stream" }],
          },
        });

        assert.isDefined(result.stream);

        const received: Array<unknown> = [];
        const exit = yield* Effect.exit(
          Stream.runForEach(result.stream!, (chunk) =>
            Effect.sync(() => {
              received.push(chunk);
              abortController.abort();
            }),
          ),
        );

        expect(received).toHaveLength(1);
        expectPortabilityFailure(exit, "grant_revoked");
        yield* Deferred.await(upstreamAborted);
      }),
    ),
  );

  it.live(
    "enforces maxStreamingBytes cap and returns redacted PortabilityError('limit_exceeded')",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const router = yield* startLoopbackRouter((_req, res) => {
            res.writeHead(200, { "content-type": "text/event-stream" });
            res.write(`data: {"pad":"${"x".repeat(400)}","key":"${SYNTHETIC_HOST_API_KEY}"}\n\n`);
            res.end();
          });

          const executor = makeClaudeLocalRouterHostExecutor({
            environment: makeRouterEnvironment(router.origin),
          });

          const result = yield* executor({
            authorization: makeAuthorization(router.origin, {
              maxStreamingBytes: PositiveInt.make(128),
            }),
            config: ClaudeDriver.defaultConfig(),
            payload: {
              model: APPROVED_MODEL,
              messages: [{ role: "user", content: "overflow" }],
            },
          });

          assert.isDefined(result.stream);
          const exit = yield* Effect.exit(Stream.runCollect(result.stream!));
          const err = expectPortabilityFailure(exit, "limit_exceeded");
          expect(err.message).not.toContain(SYNTHETIC_HOST_API_KEY);
        }),
      ),
  );

  it.live("scrubs synthetic host API key from upstream router error responses", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const router = yield* startLoopbackRouter((_req, res) => {
          res.writeHead(401, { "content-type": "application/json" });
          res.end(
            `{"error":"invalid x-api-key ${SYNTHETIC_HOST_API_KEY} Bearer ${SYNTHETIC_HOST_API_KEY}"}`,
          );
        });

        const executor = makeClaudeLocalRouterHostExecutor({
          environment: makeRouterEnvironment(router.origin),
        });

        const exit = yield* Effect.exit(
          executor({
            authorization: makeAuthorization(router.origin),
            config: ClaudeDriver.defaultConfig(),
            payload: {
              model: APPROVED_MODEL,
              messages: [{ role: "user", content: "auth error" }],
            },
          }),
        );

        const err = expectPortabilityFailure(exit, "unauthorized");
        expect(err.message).not.toContain(SYNTHETIC_HOST_API_KEY);
        expect(err.message).toContain("[REDACTED]");
      }),
    ),
  );

  it.live("rejects 3xx upstream redirects without following them", () =>
    Effect.scoped(
      Effect.gen(function* () {
        let redirectTargetHit = false;
        const redirectTarget = yield* startLoopbackRouter((_req, res) => {
          redirectTargetHit = true;
          res.writeHead(200);
          res.end("should never be reached");
        });

        const router = yield* startLoopbackRouter((_req, res) => {
          res.writeHead(302, { location: `${redirectTarget.origin}/v1/messages` });
          res.end();
        });

        const executor = makeClaudeLocalRouterHostExecutor({
          environment: makeRouterEnvironment(router.origin),
        });

        const exit = yield* Effect.exit(
          executor({
            authorization: makeAuthorization(router.origin),
            config: ClaudeDriver.defaultConfig(),
            payload: {
              model: APPROVED_MODEL,
              messages: [{ role: "user", content: "redirect" }],
            },
          }),
        );

        expectPortabilityFailure(exit, "unauthorized");
        expect(redirectTargetHit).toBe(false);
      }),
    ),
  );

  it.live(
    "denies arbitrary URLs, unapproved models, non-allowlisted paths, forwarded headers, cancelled/expired auth, CLI methods, and missing host API key",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          let routerHits = 0;
          const router = yield* startLoopbackRouter((_req, res) => {
            routerHits += 1;
            res.writeHead(200);
            res.end();
          });

          const executor = makeClaudeLocalRouterHostExecutor({
            environment: makeRouterEnvironment(router.origin),
          });
          const config = ClaudeDriver.defaultConfig();
          const validPayload = {
            model: APPROVED_MODEL,
            messages: [{ role: "user", content: "hi" }],
          };

          // 1. Consumer URL/origin overrides
          for (const urlPayload of [
            { ...validPayload, url: "https://evil.example.com/v1/messages" },
            { ...validPayload, baseUrl: "https://evil.example.com" },
            { ...validPayload, endpointOrigin: "https://evil.example.com" },
            { ...validPayload, body: { ...validPayload, targetUrl: "https://evil.example.com" } },
          ]) {
            const exit = yield* Effect.exit(
              executor({
                authorization: makeAuthorization(router.origin),
                config,
                payload: urlPayload,
              }),
            );
            expectPortabilityFailure(exit, "unauthorized");
          }

          // 2. Mismatched hostConfiguredEndpointOrigin
          const originMismatchExit = yield* Effect.exit(
            executor({
              authorization: makeAuthorization("https://other-router.example.com"),
              config,
              payload: validPayload,
            }),
          );
          expectPortabilityFailure(originMismatchExit, "unauthorized");

          // 3. Unapproved model
          const wrongModelExit = yield* Effect.exit(
            executor({
              authorization: makeAuthorization(router.origin),
              config,
              payload: { ...validPayload, model: "claude-opus-4-6" },
            }),
          );
          expectPortabilityFailure(wrongModelExit, "unauthorized");

          // 4. Non-allowlisted paths
          for (const badPath of [
            "/v1/complete",
            "/v1/models",
            "/v1/messages?foo=bar",
            "/admin/keys",
          ]) {
            const badPathExit = yield* Effect.exit(
              executor({
                authorization: makeAuthorization(router.origin),
                config,
                payload: { ...validPayload, path: badPath },
              }),
            );
            expectPortabilityFailure(badPathExit, "unauthorized");
          }

          // 5. Forwarded consumer auth/api-key/forwarding headers
          for (const headers of [
            { authorization: "Bearer consumer-secret" },
            { "x-api-key": "sk-ant-consumer" },
            { host: "evil.example.com" },
            { cookie: "session=hijack" },
            { forwarded: "for=1.2.3.4" },
            { "x-forwarded-for": "1.2.3.4" },
          ]) {
            const headerExit = yield* Effect.exit(
              executor({
                authorization: makeAuthorization(router.origin),
                config,
                payload: { ...validPayload, headers },
              }),
            );
            expectPortabilityFailure(headerExit, "unauthorized");
          }

          // 6. Cancelled authorization
          const cancelledExit = yield* Effect.exit(
            executor({
              authorization: makeAuthorization(router.origin, { cancelled: true }),
              config,
              payload: validPayload,
            }),
          );
          expectPortabilityFailure(cancelledExit, "grant_revoked");

          // 7. Expired authorization (historical ISO date)
          const expiredExit = yield* Effect.exit(
            executor({
              authorization: makeAuthorization(router.origin, {
                expiresAt: IsoDateTime.make("2000-01-01T00:00:00.000Z"),
              }),
              config,
              payload: validPayload,
            }),
          );
          expectPortabilityFailure(expiredExit, "grant_expired");

          // 8. CLI/OAuth auth methods
          for (const cliMethod of ["claudeai", "console", "sso"] as const) {
            const cliExit = yield* Effect.exit(
              executeClaudeLocalRouterModelRequest(
                {
                  authorization: makeAuthorization(router.origin, { authMethodId: cliMethod }),
                  config,
                  payload: validPayload,
                },
                { environment: makeRouterEnvironment(router.origin) },
              ),
            );
            expectPortabilityFailure(cliExit, "unsupported_mode");
          }

          // 9. Missing host API key
          const missingKeyExit = yield* Effect.exit(
            executeClaudeLocalRouterModelRequest(
              {
                authorization: makeAuthorization(router.origin),
                config,
                payload: validPayload,
              },
              {
                environment: [
                  {
                    name: ProviderInstanceEnvironmentVariableName.make("ANTHROPIC_BASE_URL"),
                    value: router.origin,
                    sensitive: false,
                  },
                ],
              },
            ),
          );
          expectPortabilityFailure(missingKeyExit, "unauthorized");

          expect(routerHits).toBe(0);
        }),
      ),
  );

  it.effect("rejects runs whose TTL expires on the Effect TestClock", () =>
    Effect.gen(function* () {
      const origin = "https://router.example.com";
      const executor = makeClaudeLocalRouterHostExecutor({
        environment: makeRouterEnvironment(origin),
      });

      yield* TestClock.adjust(Duration.millis(Date.parse("2026-01-01T00:05:00.000Z")));

      const exit = yield* Effect.exit(
        executor({
          authorization: makeAuthorization(origin, {
            issuedAt: IsoDateTime.make("2026-01-01T00:00:00.000Z"),
            expiresAt: IsoDateTime.make("2026-01-01T00:01:00.000Z"),
          }),
          config: ClaudeDriver.defaultConfig(),
          payload: {
            model: APPROVED_MODEL,
            messages: [{ role: "user", content: "expired" }],
          },
        }),
      );

      expectPortabilityFailure(exit, "grant_expired");
    }),
  );
});
