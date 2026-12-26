// oxlint-disable effecttsgo/node-builtin-import -- Test generates synthetic RSA keys in memory for local JWT/JWKS verification.
import * as NodeCrypto from "node:crypto";

import * as NodePlatformCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import type { ChatGptReconnectProfile } from "@t3tools/contracts/providerSetup";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";

import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import { makeCodexChatGptAuth } from "./CodexChatGptAuth.ts";
import { subscribeChatGptHandoff } from "./CodexChatGptHandoff.ts";

const INSTANCE_ID = ProviderInstanceId.make("codex-handoff-test");
const ISSUER = "https://auth.synthetic.invalid";
const DISCOVERY_URL = `${ISSUER}/discovery`;
const RESOURCE = `${ISSUER}/v1`;
const RETURN_URL = "http://localhost:7001/welcome";
const REQUIRED_SCOPE = "chatgpt.tokens.use.direct";

const makeSyntheticOAuthHarness = Effect.fnUntraced(function* () {
  const keyPair = NodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const publicJwk = {
    ...keyPair.publicKey.export({ format: "jwk" }),
    kid: "synthetic-kid-1",
    alg: "RS256",
    use: "sig",
  };
  const signIdToken = (claims: Record<string, unknown>) => {
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const signingInput = `${encode({ alg: "RS256", kid: publicJwk.kid })}.${encode(claims)}`;
    const sig = NodeCrypto.sign("sha256", Buffer.from(signingInput), keyPair.privateKey);
    return `${signingInput}.${sig.toString("base64url")}`;
  };

  let subject = "user-valid-1";
  let email: string | null = "valid@example.test";
  let callbackClientId = "oaiapp_synthetic_1";
  let codeError: string | undefined;
  let lastAuthorizeUrl: URL | undefined;
  let idTokenExpOffsetSeconds = 3600;
  const exchanges: Array<URLSearchParams> = [];

  const httpClient = HttpClient.make((request) =>
    Effect.gen(function* () {
      if (request.url === DISCOVERY_URL) {
        return HttpClientResponse.fromWeb(
          request,
          Response.json({
            issuer: ISSUER,
            authorization_endpoint: `${ISSUER}/authorize`,
            token_endpoint: `${ISSUER}/token`,
            jwks_uri: `${ISSUER}/jwks`,
          }),
        );
      }
      if (request.url === `${ISSUER}/jwks`) {
        return HttpClientResponse.fromWeb(request, Response.json({ keys: [publicJwk] }));
      }
      if (request.url === `${ISSUER}/token`) {
        if (request.body._tag !== "Uint8Array") {
          return HttpClientResponse.fromWeb(
            request,
            Response.json({ error: "invalid_request" }, { status: 400 }),
          );
        }
        const body = new URLSearchParams(new TextDecoder().decode(request.body.body));
        exchanges.push(body);
        if (body.get("grant_type") === "refresh_token") {
          return HttpClientResponse.fromWeb(
            request,
            Response.json({
              access_token: "renewed-dest-access",
              refresh_token: "renewed-dest-refresh",
              token_type: "Bearer",
              expires_in: 3600,
              scope: `openid profile email offline_access resource.invoke ${REQUIRED_SCOPE}`,
            }),
          );
        }
        if (codeError) {
          return HttpClientResponse.fromWeb(
            request,
            Response.json({ error: codeError }, { status: 400 }),
          );
        }
        if (!lastAuthorizeUrl) {
          return HttpClientResponse.fromWeb(
            request,
            Response.json({ error: "invalid_grant" }, { status: 400 }),
          );
        }
        const nowSeconds = Math.floor((yield* Clock.currentTimeMillis) / 1000);
        const idToken = signIdToken({
          iss: ISSUER,
          aud: body.get("client_id")!,
          sub: subject,
          email,
          nonce: lastAuthorizeUrl.searchParams.get("nonce"),
          exp: nowSeconds + idTokenExpOffsetSeconds,
        });
        return HttpClientResponse.fromWeb(
          request,
          Response.json({
            access_token: "handoff-access-token",
            refresh_token: "handoff-refresh-token",
            id_token: idToken,
            token_type: "Bearer",
            expires_in: 3600,
            scope: `openid profile email offline_access resource.invoke ${REQUIRED_SCOPE}`,
          }),
        );
      }
      return HttpClientResponse.fromWeb(request, new Response("Not Found", { status: 404 }));
    }),
  );

  const loopbackHttp = yield* HttpClient.HttpClient;
  const triggerLoopbackCallback = (authorizationUrl: string) =>
    Effect.gen(function* () {
      lastAuthorizeUrl = new URL(authorizationUrl);
      const callback = new URL(lastAuthorizeUrl.searchParams.get("redirect_uri")!);
      callback.search = new URLSearchParams({
        code: "synthetic-auth-code",
        state: lastAuthorizeUrl.searchParams.get("state")!,
        ...(lastAuthorizeUrl.searchParams.get("client_id") === "dynamic_agent_client"
          ? { client_id: callbackClientId }
          : {}),
      }).toString();
      return yield* loopbackHttp.get(callback.toString());
    });

  const makeEnvironmentAuth = Effect.fnUntraced(function* (envId: EnvironmentId) {
    const storeContext = yield* Layer.build(
      ServerSecretStore.layer.pipe(
        Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-codex-handoff-test-" })),
      ),
    );
    const secrets = Context.get(storeContext, ServerSecretStore.ServerSecretStore);
    const auth = yield* makeCodexChatGptAuth({
      instanceId: INSTANCE_ID,
      discoveryUrl: DISCOVERY_URL,
      resource: RESOURCE,
    }).pipe(
      Effect.provideService(HttpClient.HttpClient, httpClient),
      Effect.provideService(ServerSecretStore.ServerSecretStore, secrets),
      Effect.provideService(ServerEnvironment.ServerEnvironmentIdentity, {
        getEnvironmentId: Effect.succeed(envId),
      }),
    );
    return { auth, secrets };
  });

  const runHandoff = (sourceEnvId: EnvironmentId, profile: ChatGptReconnectProfile | null) =>
    Effect.gen(function* () {
      const waiting = yield* Deferred.make<string>();
      const fiber = yield* subscribeChatGptHandoff(
        {
          instanceId: INSTANCE_ID,
          environmentId: sourceEnvId,
          attemptId: "synthetic-handoff-attempt",
          returnUrl: RETURN_URL,
          profile,
        },
        "owner",
        { discoveryUrl: DISCOVERY_URL, resource: RESOURCE },
      ).pipe(
        Stream.tap((event) =>
          event.phase === "auth" && event.state.phase === "waiting" && event.state.authorizationUrl
            ? Deferred.succeed(waiting, event.state.authorizationUrl)
            : Effect.void,
        ),
        Stream.runCollect,
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.forkChild,
      );
      const authUrl = yield* Deferred.await(waiting);
      yield* triggerLoopbackCallback(authUrl);
      const events = Array.from(yield* Fiber.join(fiber));
      return {
        events,
        finished: events.find((event) => event.phase === "finished"),
      };
    });

  return {
    httpClient,
    signIdToken,
    exchanges,
    makeEnvironmentAuth,
    runHandoff,
    setIdentity: (nextSubject: string, nextEmail: string | null) => {
      subject = nextSubject;
      email = nextEmail;
    },
    setCallbackClientId: (nextClientId: string) => {
      callbackClientId = nextClientId;
    },
    setCodeError: (nextError: string | undefined) => {
      codeError = nextError;
    },
    setIdTokenExpOffsetSeconds: (seconds: number) => {
      idTokenExpOffsetSeconds = seconds;
    },
  };
});

const provide = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  effect.pipe(
    Effect.scoped,
    Effect.provide(
      Layer.mergeAll(FetchHttpClient.layer, NodeServices.layer, NodePlatformCrypto.layer),
    ),
  );

describe("CodexChatGptHandoff", () => {
  it.effect(
    "completes valid reconnect handoff via temporary store and transfers refresh ownership to destination",
    () =>
      provide(
        Effect.gen(function* () {
          yield* TestClock.adjust("1000 seconds");
          const h = yield* makeSyntheticOAuthHarness();
          const sourceEnvId = EnvironmentId.make("00000000-0000-4000-8000-000000000101");
          const destEnvId = EnvironmentId.make("00000000-0000-4000-8000-000000000102");
          const source = yield* h.makeEnvironmentAuth(sourceEnvId);
          const destination = yield* h.makeEnvironmentAuth(destEnvId);

          const reconnectProfile: ChatGptReconnectProfile = {
            clientId: "oaiapp_synthetic_1",
            subject: "user-valid-1",
            email: "valid@example.test",
            connectionLabel: "Connection 1",
            sharingEnabled: true,
            redirectUri: "http://127.0.0.1:49152/auth/callback",
          };

          const { finished } = yield* h.runHandoff(sourceEnvId, reconnectProfile);
          assert.isDefined(finished);
          if (!finished || finished.phase !== "finished") return;

          // Temporary store inside subscribeChatGptHandoff leaves source persistent storage untouched.
          assert.isTrue(Option.isNone(yield* source.auth.read));
          assert.strictEqual(finished.profile.credentials.subject, "user-valid-1");
          assert.strictEqual(finished.profile.credentials.clientId, "oaiapp_synthetic_1");

          let stoppedSessions = false;
          const imported = yield* destination.auth.controller.importProfile!(
            finished.profile,
            Effect.sync(() => {
              stoppedSessions = true;
            }),
          );
          assert.isTrue(stoppedSessions);
          assert.strictEqual(imported.phase, "succeeded");

          const destSaved = Option.getOrThrow(yield* destination.auth.read);
          assert.strictEqual(destSaved.refreshToken, "handoff-refresh-token");

          // Destination now owns renewal when the access token enters the renewal margin.
          yield* TestClock.adjust("3500 seconds");
          const renewed = yield* destination.auth.access;
          assert.strictEqual(renewed.accessToken, "renewed-dest-access");
          assert.strictEqual(renewed.refreshToken, "renewed-dest-refresh");
        }),
      ),
  );

  it.effect(
    "rejects expired authorization codes, expired access records, and expired ID tokens without overwriting destination",
    () =>
      provide(
        Effect.gen(function* () {
          yield* TestClock.adjust("1000 seconds");
          const h = yield* makeSyntheticOAuthHarness();
          const sourceEnvId = EnvironmentId.make("00000000-0000-4000-8000-000000000201");
          const destEnvId = EnvironmentId.make("00000000-0000-4000-8000-000000000202");
          const destination = yield* h.makeEnvironmentAuth(destEnvId);

          // 1. Seed a valid active profile on destination first.
          const { finished: validSeed } = yield* h.runHandoff(sourceEnvId, null);
          assert.isDefined(validSeed);
          if (!validSeed || validSeed.phase !== "finished") return;
          yield* destination.auth.controller.importProfile!(validSeed.profile, Effect.void);
          const original = Option.getOrThrow(yield* destination.auth.read);

          // 2. Expired authorization code during handoff fails cleanly before emitting a finished profile.
          h.setCodeError("invalid_grant");
          const expiredCodeResult = yield* h.runHandoff(sourceEnvId, null);
          assert.isUndefined(expiredCodeResult.finished);
          const failedEvent = expiredCodeResult.events.find(
            (event) => event.phase === "auth" && event.state.phase === "failed",
          );
          assert.isDefined(failedEvent);
          h.setCodeError(undefined);

          // 3. Expired transferred access credentials are rejected without overwriting destination.
          const now = yield* Clock.currentTimeMillis;
          const expiredAccessResult = yield* destination.auth.controller.importProfile!(
            {
              ...validSeed.profile,
              credentials: { ...validSeed.profile.credentials, expiresAt: now - 1 },
            },
            Effect.void,
          ).pipe(Effect.result);
          assert.strictEqual(expiredAccessResult._tag, "Failure");
          assert.deepEqual(Option.getOrThrow(yield* destination.auth.read), original);

          // 4. Expired ID token (exp in the past) fails both during handoff and during destination import.
          h.setIdTokenExpOffsetSeconds(-60);
          const expiredJwtHandoff = yield* h.runHandoff(sourceEnvId, null);
          assert.isUndefined(expiredJwtHandoff.finished);
          const expiredJwtEvent = expiredJwtHandoff.events.find(
            (event) => event.phase === "auth" && event.state.phase === "failed",
          );
          assert.isDefined(expiredJwtEvent);
          h.setIdTokenExpOffsetSeconds(3600);

          const expiredIdToken = h.signIdToken({
            iss: ISSUER,
            aud: validSeed.profile.credentials.clientId,
            sub: validSeed.profile.credentials.subject,
            email: validSeed.profile.credentials.email,
            nonce: "nonce",
            exp: Math.floor(now / 1000) - 60,
          });
          const expiredJwtImportResult = yield* destination.auth.controller.importProfile!(
            {
              ...validSeed.profile,
              credentials: { ...validSeed.profile.credentials, idToken: expiredIdToken },
            },
            Effect.void,
          ).pipe(Effect.result);
          assert.strictEqual(expiredJwtImportResult._tag, "Failure");
          assert.deepEqual(Option.getOrThrow(yield* destination.auth.read), original);
        }),
      ),
  );

  it.effect(
    "rejects mismatched identities during reconnect handoff and destination import without mutating saved state",
    () =>
      provide(
        Effect.gen(function* () {
          yield* TestClock.adjust("1000 seconds");
          const h = yield* makeSyntheticOAuthHarness();
          const sourceEnvId = EnvironmentId.make("00000000-0000-4000-8000-000000000301");
          const destEnvId = EnvironmentId.make("00000000-0000-4000-8000-000000000302");
          const destination = yield* h.makeEnvironmentAuth(destEnvId);

          // Seed destination with user-valid-1 under oaiapp_synthetic_1.
          const { finished: initial } = yield* h.runHandoff(sourceEnvId, null);
          assert.isDefined(initial);
          if (!initial || initial.phase !== "finished") return;
          yield* destination.auth.controller.importProfile!(initial.profile, Effect.void);
          const original = Option.getOrThrow(yield* destination.auth.read);

          // 1. Reconnect handoff rejects when OAuth returns a different subject than the reconnect profile.
          h.setIdentity("user-intruder", "intruder@example.test");
          const mismatchHandoff = yield* h.runHandoff(sourceEnvId, {
            clientId: "oaiapp_synthetic_1",
            subject: "user-valid-1",
            email: "valid@example.test",
            connectionLabel: "Connection 1",
            sharingEnabled: true,
            redirectUri: "http://127.0.0.1:49152/auth/callback",
          });
          assert.isUndefined(mismatchHandoff.finished);
          const mismatchAuth = mismatchHandoff.events.find(
            (event) => event.phase === "auth" && event.state.phase === "failed",
          );
          assert.isDefined(mismatchAuth);
          if (mismatchAuth && mismatchAuth.phase === "auth") {
            assert.include(mismatchAuth.state.message!, "different ChatGPT account");
          }

          // 2. Destination import rejects mismatched profile/credential/JWT identities and existing clientId conflicts.
          const intruderJwt = h.signIdToken({
            iss: ISSUER,
            aud: initial.profile.credentials.clientId,
            sub: "user-intruder",
            email: "intruder@example.test",
            nonce: "nonce",
            exp: Math.floor((yield* Clock.currentTimeMillis) / 1000) + 3600,
          });
          const mismatchedProfiles = [
            // Registration subject differs from credential subject.
            {
              ...initial.profile,
              registration: { ...initial.profile.registration, subject: "user-other" },
            },
            // Registration email differs from credential email.
            {
              ...initial.profile,
              registration: { ...initial.profile.registration, email: "other@example.test" },
            },
            // Credential email differs from verified ID token email.
            {
              ...initial.profile,
              credentials: { ...initial.profile.credentials, email: "spoofed@example.test" },
            },
            // Untrusted issuer on transferred credentials.
            {
              ...initial.profile,
              credentials: { ...initial.profile.credentials, issuer: "https://untrusted.invalid" },
            },
            // Different subject claiming the same already-registered destination clientId.
            {
              registration: {
                ...initial.profile.registration,
                subject: "user-intruder",
                email: "intruder@example.test",
              },
              credentials: {
                ...initial.profile.credentials,
                subject: "user-intruder",
                email: "intruder@example.test",
                idToken: intruderJwt,
              },
            },
          ];

          for (const candidate of mismatchedProfiles) {
            const result = yield* destination.auth.controller.importProfile!(
              candidate,
              Effect.void,
            ).pipe(Effect.result);
            assert.strictEqual(result._tag, "Failure");
            assert.deepEqual(Option.getOrThrow(yield* destination.auth.read), original);
          }
        }),
      ),
  );
});
