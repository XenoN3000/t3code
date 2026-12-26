import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { assert, describe, expect, it } from "@effect/vitest";
import { AuthSessionId, EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  PortabilityArchiveHeader,
  PortabilityError,
  PortabilityOperationId,
  PortabilityReviewId,
  PortabilityTransferId,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MIN_N,
  T3_ACCOUNTS_MAGIC,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS,
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
} from "@t3tools/contracts/providerPortability";
import * as Cause from "effect/Cause";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as Redacted from "effect/Redacted";
import * as References from "effect/References";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as TestClock from "effect/testing/TestClock";
import * as Tracer from "effect/Tracer";

import {
  T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES,
  decodeArchiveBytes,
  serializeCanonicalHeader,
} from "./archiveCodec.ts";
import {
  DEFAULT_MAX_PASSWORD_SESSIONS_PER_CALLER,
  DEFAULT_PASSWORD_SESSION_TTL,
  PortabilityPasswordSessionId,
  PortabilityTransportGuard,
  assertNoSecretMarkers,
  layer as transportSecurityLayer,
  makePortabilityTransportGuard,
  type ConfidentialRouteTransport,
} from "./transportSecurity.ts";

const SYNTHETIC_PW_MARKER = "SYNTHETIC_PW_MARKER_991";
const SYNTHETIC_CIPHERTEXT_MARKER = "SYNTHETIC_CIPHERTEXT_MARKER_882";
const SYNTHETIC_API_KEY_MARKER = "SYNTHETIC_API_KEY_773";
const ALL_SYNTHETIC_MARKERS = [
  SYNTHETIC_PW_MARKER,
  SYNTHETIC_CIPHERTEXT_MARKER,
  SYNTHETIC_API_KEY_MARKER,
] as const;

const SESSION_A = AuthSessionId.make("session-alpha");
const SESSION_B = AuthSessionId.make("session-beta");
const ENV_A = EnvironmentId.make("env-alpha");
const ENV_B = EnvironmentId.make("env-beta");
const REVIEW_A = PortabilityReviewId.make("review-alpha");
const OP_A = PortabilityOperationId.make("op-alpha");

const isPortabilityError = Schema.is(PortabilityError);
const decodeHeaderSync = Schema.decodeUnknownSync(PortabilityArchiveHeader);

const testLayer = transportSecurityLayer.pipe(Layer.provide(NodeCrypto.layerSecureRandom));

const loopbackHttpTransport: ConfidentialRouteTransport = {
  scheme: "http",
  isLoopback: true,
  remoteAddress: "127.0.0.1",
  isTls: false,
  peerVerified: false,
  relayVerified: false,
};

const loopbackWsTransport: ConfidentialRouteTransport = {
  scheme: "ws",
  isLoopback: true,
  remoteAddress: "::1",
  isTls: false,
  peerVerified: false,
  relayVerified: false,
};

const verifiedTlsTransport: ConfidentialRouteTransport = {
  scheme: "https",
  isLoopback: false,
  isTls: true,
  peerVerified: true,
  verifiedPeerIdentity: "peer.example.invalid",
  relayVerified: false,
};

const verifiedWssTransport: ConfidentialRouteTransport = {
  scheme: "wss",
  isLoopback: false,
  isTls: true,
  peerVerified: true,
  verifiedPeerIdentity: "wss-peer.example.invalid",
  relayVerified: false,
};

const verifiedRelayTransport: ConfidentialRouteTransport = {
  scheme: "https",
  isLoopback: false,
  isTls: true,
  peerVerified: false,
  relayVerified: true,
  verifiedRelayIdentity: "relay-tunnel-1",
};

function buildSyntheticArchiveFrame(options?: {
  readonly totalBytes?: number;
  readonly magic?: string;
  readonly version?: number;
  readonly embeddedMarker?: string;
  readonly extraHeaderField?: boolean;
}): Buffer {
  const magicText = options?.magic ?? T3_ACCOUNTS_MAGIC;
  const version = options?.version ?? T3_ACCOUNTS_FORMAT_VERSION;
  const saltB64 = Buffer.alloc(32, 0x11).toString("base64");
  const ivB64 = Buffer.alloc(12, 0x22).toString("base64");
  const tagB64 = Buffer.alloc(16, 0x33).toString("base64");

  const makeHeaderBytes = (ciphertextLength: number): Uint8Array => {
    if (options?.extraHeaderField) {
      const padding = "x".repeat(17_000);
      return Buffer.from(
        JSON.stringify({
          magic: magicText,
          version,
          ciphertextLength,
          extra: padding,
        }),
        "utf8",
      );
    }
    const header = decodeHeaderSync({
      magic: T3_ACCOUNTS_MAGIC,
      version: T3_ACCOUNTS_FORMAT_VERSION,
      kdf: {
        algorithm: "scrypt",
        costN: T3_ACCOUNTS_KDF_MIN_N,
        blockSizeR: 8,
        parallelizationP: 1,
        keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
        salt: saltB64,
      },
      aead: {
        algorithm: "aes-256-gcm",
        iv: ivB64,
        authTag: tagB64,
      },
      ciphertextLength,
    });
    return serializeCanonicalHeader(header);
  };

  let ciphertextLength = 64;
  let headerBytes = makeHeaderBytes(ciphertextLength);
  if (options?.totalBytes !== undefined) {
    ciphertextLength = Math.max(
      1,
      options.totalBytes - T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES - headerBytes.byteLength,
    );
    headerBytes = makeHeaderBytes(ciphertextLength);
    ciphertextLength = Math.max(
      1,
      options.totalBytes - T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES - headerBytes.byteLength,
    );
    headerBytes = makeHeaderBytes(ciphertextLength);
  }

  const totalLength =
    T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + headerBytes.byteLength + ciphertextLength;
  const out = Buffer.alloc(totalLength, 0xab);
  Buffer.from(magicText.slice(0, 10).padEnd(10, "\0"), "ascii").copy(out, 0);
  out.writeUInt32BE(version, 10);
  out.writeUInt32BE(headerBytes.byteLength, 14);
  Buffer.from(headerBytes).copy(out, T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES);

  if (options?.embeddedMarker !== undefined) {
    const markerBytes = Buffer.from(options.embeddedMarker, "utf8");
    markerBytes.copy(
      out,
      T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + headerBytes.byteLength,
      0,
      Math.min(markerBytes.byteLength, ciphertextLength),
    );
  }

  return out;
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
    throw new Error("Expected PortabilityError cause");
  }
  assert.strictEqual(error.reason, expectedReason);
  return error;
}

describe("PortabilityTransportGuard", () => {
  describe("confidential route verification", () => {
    it.effect(
      "accepts loopback, verified HTTPS/WSS, verified encrypted relay, and verified trusted proxy routes",
      () =>
        Effect.gen(function* () {
          const guard = yield* PortabilityTransportGuard;

          const loopbackHttp = yield* guard.assertConfidentialRoute({
            operation: "password_entry",
            transport: loopbackHttpTransport,
          });
          expect(loopbackHttp).toEqual({
            verified: true,
            sensitivity: "secret_bearing",
            channel: "loopback",
          });

          const loopbackWs = yield* guard.assertConfidentialRoute({
            operation: "encrypted_upload",
            transport: loopbackWsTransport,
          });
          expect(loopbackWs.channel).toBe("loopback");

          const ipv4MappedLoopback = yield* guard.assertConfidentialRoute({
            operation: "credential_export",
            transport: {
              scheme: "http",
              remoteAddress: "::ffff:127.0.0.1",
            },
          });
          expect(ipv4MappedLoopback.channel).toBe("loopback");

          const tlsHttps = yield* guard.assertConfidentialRoute({
            operation: "credential_export",
            transport: verifiedTlsTransport,
          });
          expect(tlsHttps).toEqual({
            verified: true,
            sensitivity: "secret_bearing",
            channel: "verified_tls",
          });

          const tlsWss = yield* guard.assertConfidentialRoute({
            operation: "password_entry",
            transport: verifiedWssTransport,
          });
          expect(tlsWss.channel).toBe("verified_tls");

          const relay = yield* guard.assertConfidentialRoute({
            operation: "encrypted_download",
            transport: verifiedRelayTransport,
          });
          expect(relay).toEqual({
            verified: true,
            sensitivity: "secret_bearing",
            channel: "verified_relay",
          });

          const trustedProxy = yield* guard.assertConfidentialRoute({
            operation: "password_entry",
            transport: {
              scheme: "http",
              isLoopback: true,
              remoteAddress: "127.0.0.1",
              trustedProxyVerified: true,
              peerVerified: true,
              headers: {
                "x-forwarded-proto": "https",
                "x-forwarded-for": "100.64.0.10",
              },
            },
          });
          expect(trustedProxy.channel).toBe("verified_tls");
        }).pipe(Effect.provide(testLayer)),
    );

    it.effect(
      "rejects non-loopback HTTP/WS, unverified TLS, unverified relays, missing proof, and spoofed forwarded headers",
      () =>
        Effect.gen(function* () {
          const guard = yield* PortabilityTransportGuard;

          const rejectedTransports: ReadonlyArray<ConfidentialRouteTransport> = [
            // Plain non-loopback http / ws
            { scheme: "http", isLoopback: false, remoteAddress: "192.168.1.25", isTls: false },
            { scheme: "ws", isLoopback: false, remoteAddress: "203.0.113.10", isTls: false },
            // Unverified TLS
            { scheme: "https", isLoopback: false, isTls: true, peerVerified: false },
            {
              scheme: "wss",
              isLoopback: false,
              isTls: true,
              peerVerified: true,
              verifiedPeerIdentity: "   ",
            },
            // Unverified relay or unencrypted relay
            { scheme: "https", isLoopback: false, isTls: true, relayVerified: false },
            { scheme: "http", isLoopback: false, isTls: false, relayVerified: true },
            {
              scheme: "https",
              isLoopback: false,
              isTls: true,
              relayVerified: true,
              verifiedRelayIdentity: "",
            },
            // Missing transport proof
            {},
            // Contradictory loopback claim
            { scheme: "http", isLoopback: true, remoteAddress: "192.168.1.10" },
            // Downgraded headers
            { ...verifiedTlsTransport, transportHeader: "http" },
            { ...verifiedRelayTransport, transportHeader: "unverified" },
            // Spoofed forwarded headers without verified proxy trust
            {
              scheme: "http",
              isLoopback: true,
              remoteAddress: "127.0.0.1",
              headers: {
                "x-forwarded-proto": "https",
                "x-forwarded-for": "127.0.0.1",
              },
            },
            {
              scheme: "http",
              isLoopback: false,
              headers: {
                forwarded: "proto=https;for=127.0.0.1",
              },
            },
            {
              scheme: "http",
              isLoopback: true,
              headers: {
                "cf-ray": "abc123",
              },
            },
            // Trusted proxy with plaintext forwarded proto
            {
              scheme: "http",
              isLoopback: true,
              trustedProxyVerified: true,
              peerVerified: true,
              headers: {
                "x-forwarded-proto": "http",
              },
            },
          ];

          for (const transport of rejectedTransports) {
            const exit = yield* Effect.exit(
              guard.assertConfidentialRoute({
                operation: "password_entry",
                transport,
              }),
            );
            expectPortabilityFailure(exit, "insecure_transport");
          }
        }).pipe(Effect.provide(testLayer)),
    );

    it.effect(
      "allows configuration-only non-secret inspection on non-confidential routes while failing closed for secret-bearing operations",
      () =>
        Effect.gen(function* () {
          const guard = yield* PortabilityTransportGuard;
          const plaintextRemote: ConfidentialRouteTransport = {
            scheme: "http",
            isLoopback: false,
            remoteAddress: "192.168.1.40",
            isTls: false,
          };

          const configOnly = yield* guard.assertConfidentialRoute({
            operation: "configuration_inspection",
            sensitivity: "configuration_only",
            transport: plaintextRemote,
          });
          expect(configOnly).toEqual({
            verified: true,
            sensitivity: "configuration_only",
            channel: "configuration_only",
          });

          // Secret-bearing operation cannot be downgraded to configuration_only.
          const downgradedSecret = yield* Effect.exit(
            guard.assertConfidentialRoute({
              operation: "credential_export",
              sensitivity: "configuration_only",
              transport: plaintextRemote,
            }),
          );
          expectPortabilityFailure(downgradedSecret, "insecure_transport");
        }).pipe(Effect.provide(testLayer)),
    );
  });

  describe("authenticated private password entry session", () => {
    it.effect("supports open -> submit -> single-use consume and rejects replay", () =>
      Effect.gen(function* () {
        const guard = yield* PortabilityTransportGuard;

        const opened = yield* guard.openPasswordSession({
          sessionId: SESSION_A,
          operationKind: "inspect",
          environmentId: ENV_A,
          reviewId: REVIEW_A,
          operationId: OP_A,
          transport: loopbackHttpTransport,
        });
        expect(opened.status).toBe("open");
        expect(opened.sessionId).toBe(SESSION_A);
        expect(opened.environmentId).toBe(ENV_A);

        const submitted = yield* guard.submitPassword({
          passwordSessionId: opened.passwordSessionId,
          sessionId: SESSION_A,
          environmentId: ENV_A,
          password: SYNTHETIC_PW_MARKER,
          transport: verifiedTlsTransport,
        });
        expect(submitted.status).toBe("submitted");

        // Second submit on same session is rejected.
        const doubleSubmit = yield* Effect.exit(
          guard.submitPassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_A,
            password: SYNTHETIC_PW_MARKER,
          }),
        );
        expectPortabilityFailure(doubleSubmit, "stale_review");

        const consumed = yield* guard.consumePassword({
          passwordSessionId: opened.passwordSessionId,
          sessionId: SESSION_A,
          environmentId: ENV_A,
          operationKind: "inspect",
        });
        expect(Redacted.isRedacted(consumed)).toBe(true);
        expect(Redacted.value(consumed)).toBe(SYNTHETIC_PW_MARKER);

        // Single-use replay rejected.
        const replay = yield* Effect.exit(
          guard.consumePassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_A,
          }),
        );
        expectPortabilityFailure(replay, "stale_review");

        const counts = yield* guard.activeCounts;
        expect(counts.passwordSessions).toBe(0);
      }).pipe(Effect.provide(testLayer)),
    );

    it.effect("rejects wrong caller, wrong environment, or wrong operationKind", () =>
      Effect.gen(function* () {
        const guard = yield* PortabilityTransportGuard;

        const opened = yield* guard.openPasswordSession({
          sessionId: SESSION_A,
          operationKind: "export",
          environmentId: ENV_A,
        });

        const wrongCallerSubmit = yield* Effect.exit(
          guard.submitPassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_B,
            password: SYNTHETIC_PW_MARKER,
          }),
        );
        expectPortabilityFailure(wrongCallerSubmit, "unauthorized");

        yield* guard.submitPassword({
          passwordSessionId: opened.passwordSessionId,
          sessionId: SESSION_A,
          password: Redacted.make(SYNTHETIC_PW_MARKER),
        });

        const wrongCallerConsume = yield* Effect.exit(
          guard.consumePassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_B,
          }),
        );
        expectPortabilityFailure(wrongCallerConsume, "unauthorized");

        const wrongEnvConsume = yield* Effect.exit(
          guard.consumePassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_A,
            environmentId: ENV_B,
          }),
        );
        expectPortabilityFailure(wrongEnvConsume, "unauthorized");

        const wrongOpConsume = yield* Effect.exit(
          guard.consumePassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_A,
            operationKind: "inspect",
          }),
        );
        expectPortabilityFailure(wrongOpConsume, "unauthorized");

        const wrongCallerCancel = yield* Effect.exit(
          guard.cancelPasswordSession({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_B,
          }),
        );
        expectPortabilityFailure(wrongCallerCancel, "unauthorized");

        // Original caller can still consume after unauthorized probes.
        const valid = yield* guard.consumePassword({
          passwordSessionId: opened.passwordSessionId,
          sessionId: SESSION_A,
        });
        expect(Redacted.value(valid)).toBe(SYNTHETIC_PW_MARKER);
      }).pipe(Effect.provide(testLayer)),
    );

    it.effect("invalidates on cancel and expires via TestClock without real sleeps", () =>
      Effect.gen(function* () {
        const guard = yield* PortabilityTransportGuard;

        const session1 = yield* guard.openPasswordSession({
          sessionId: SESSION_A,
          operationKind: "export",
          environmentId: ENV_A,
        });
        yield* guard.submitPassword({
          passwordSessionId: session1.passwordSessionId,
          sessionId: SESSION_A,
          password: SYNTHETIC_PW_MARKER,
        });

        const cancelled = yield* guard.cancelPasswordSession({
          passwordSessionId: session1.passwordSessionId,
          sessionId: SESSION_A,
        });
        expect(cancelled.status).toBe("cancelled");

        const consumeAfterCancel = yield* Effect.exit(
          guard.consumePassword({
            passwordSessionId: session1.passwordSessionId,
            sessionId: SESSION_A,
          }),
        );
        expectPortabilityFailure(consumeAfterCancel, "review_cancelled");

        // TTL expiry checked strictly with TestClock.
        const session2 = yield* guard.openPasswordSession({
          sessionId: SESSION_A,
          operationKind: "inspect",
          environmentId: ENV_A,
        });
        yield* guard.submitPassword({
          passwordSessionId: session2.passwordSessionId,
          sessionId: SESSION_A,
          password: SYNTHETIC_PW_MARKER,
        });

        yield* TestClock.adjust(DEFAULT_PASSWORD_SESSION_TTL);

        const consumeExpired = yield* Effect.exit(
          guard.consumePassword({
            passwordSessionId: session2.passwordSessionId,
            sessionId: SESSION_A,
          }),
        );
        expectPortabilityFailure(consumeExpired, "review_expired");

        const submitExpired = yield* Effect.exit(
          guard.submitPassword({
            passwordSessionId: session2.passwordSessionId,
            sessionId: SESSION_A,
            password: SYNTHETIC_PW_MARKER,
          }),
        );
        expectPortabilityFailure(submitExpired, "review_expired");

        const unknownSession = yield* Effect.exit(
          guard.consumePassword({
            passwordSessionId: PortabilityPasswordSessionId.make("pws-missing"),
            sessionId: SESSION_A,
          }),
        );
        expectPortabilityFailure(unknownSession, "stale_review");
      }).pipe(Effect.provide(testLayer)),
    );

    it.effect("validates password length bounds without leaking password characters", () =>
      Effect.gen(function* () {
        const guard = yield* PortabilityTransportGuard;

        const opened = yield* guard.openPasswordSession({
          sessionId: SESSION_A,
          operationKind: "export",
          environmentId: ENV_A,
        });

        const tooShortSecret = "pwshort";
        expect(tooShortSecret.length).toBe(T3_ACCOUNTS_MIN_PASSWORD_LENGTH - 1);
        const shortExit = yield* Effect.exit(
          guard.submitPassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_A,
            password: tooShortSecret,
          }),
        );
        const shortErr = expectPortabilityFailure(shortExit, "unauthorized");
        expect(shortErr.message).not.toContain(tooShortSecret);

        const whitespaceOnly = " ".repeat(T3_ACCOUNTS_MIN_PASSWORD_LENGTH + 4);
        const blankExit = yield* Effect.exit(
          guard.submitPassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_A,
            password: whitespaceOnly,
          }),
        );
        expectPortabilityFailure(blankExit, "unauthorized");

        const tooLongSecret = `${SYNTHETIC_PW_MARKER}${"z".repeat(T3_ACCOUNTS_MAX_PASSWORD_LENGTH)}`;
        const longExit = yield* Effect.exit(
          guard.submitPassword({
            passwordSessionId: opened.passwordSessionId,
            sessionId: SESSION_A,
            password: tooLongSecret,
          }),
        );
        const longErr = expectPortabilityFailure(longExit, "limit_exceeded");
        expect(longErr.message).not.toContain(SYNTHETIC_PW_MARKER);
        expect(longErr.message).not.toContain("zzzz");

        // Session stays open so user can retry with valid password.
        const exactMin = "a".repeat(T3_ACCOUNTS_MIN_PASSWORD_LENGTH);
        const submitted = yield* guard.submitPassword({
          passwordSessionId: opened.passwordSessionId,
          sessionId: SESSION_A,
          password: exactMin,
        });
        expect(submitted.status).toBe("submitted");
        const consumed = yield* guard.consumePassword({
          passwordSessionId: opened.passwordSessionId,
          sessionId: SESSION_A,
        });
        expect(Redacted.value(consumed)).toBe(exactMin);
      }).pipe(Effect.provide(testLayer)),
    );

    it.effect(
      "enforces bounded active password sessions per caller and cleans up on scope close",
      () =>
        Effect.gen(function* () {
          const scope = yield* Scope.make();
          const guard = yield* makePortabilityTransportGuard().pipe(
            Effect.provideService(Scope.Scope, scope),
          );

          const handles = [];
          for (let index = 0; index < DEFAULT_MAX_PASSWORD_SESSIONS_PER_CALLER; index += 1) {
            handles.push(
              yield* guard.openPasswordSession({
                sessionId: SESSION_A,
                operationKind: "export",
                environmentId: ENV_A,
              }),
            );
          }

          const overflow = yield* Effect.exit(
            guard.openPasswordSession({
              sessionId: SESSION_A,
              operationKind: "export",
              environmentId: ENV_A,
            }),
          );
          expectPortabilityFailure(overflow, "limit_exceeded");

          // Another caller in the same environment still has its own bounded quota.
          const otherCaller = yield* guard.openPasswordSession({
            sessionId: SESSION_B,
            operationKind: "inspect",
            environmentId: ENV_A,
          });
          expect(otherCaller.status).toBe("open");

          yield* guard.submitPassword({
            passwordSessionId: handles[0]!.passwordSessionId,
            sessionId: SESSION_A,
            password: SYNTHETIC_PW_MARKER,
          });

          // Closing the service scope wipes active sessions via Effect.addFinalizer.
          yield* Scope.close(scope, Exit.void);
          const countsAfterClose = yield* guard.activeCounts;
          expect(countsAfterClose.passwordSessions).toBe(0);
        }).pipe(Effect.provide(NodeCrypto.layerSecureRandom)),
    );
  });

  describe("bounded encrypted file transport", () => {
    it.effect("enforces exact archive byte limit and rejects limit+1 for binary and base64", () =>
      Effect.gen(function* () {
        const guard = yield* PortabilityTransportGuard;

        const exactMaxFrame = buildSyntheticArchiveFrame({
          totalBytes: T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
        });
        expect(exactMaxFrame.byteLength).toBe(T3_ACCOUNTS_MAX_ARCHIVE_BYTES);

        const binaryHandle = yield* guard.stageEncryptedUpload({
          sessionId: SESSION_A,
          environmentId: ENV_A,
          archiveBytes: exactMaxFrame,
          transport: loopbackHttpTransport,
        });
        expect(binaryHandle.byteLength).toBe(T3_ACCOUNTS_MAX_ARCHIVE_BYTES);

        const readBinary = yield* guard.readStagedEncryptedUpload({
          transferId: binaryHandle.transferId,
          sessionId: SESSION_A,
          environmentId: ENV_A,
        });
        expect(readBinary.archiveBytes.byteLength).toBe(T3_ACCOUNTS_MAX_ARCHIVE_BYTES);

        const base64Handle = yield* guard.stageEncryptedUpload({
          sessionId: SESSION_A,
          environmentId: ENV_A,
          archiveBytesBase64: exactMaxFrame.toString("base64"),
          transport: verifiedTlsTransport,
        });
        expect(base64Handle.byteLength).toBe(T3_ACCOUNTS_MAX_ARCHIVE_BYTES);
        yield* guard.cancelEncryptedTransfer({
          transferId: base64Handle.transferId,
          sessionId: SESSION_A,
        });

        const oversizedFrame = buildSyntheticArchiveFrame({
          totalBytes: T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1,
        });
        expect(oversizedFrame.byteLength).toBe(T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1);

        const oversizedBinary = yield* Effect.exit(
          guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: oversizedFrame,
          }),
        );
        expectPortabilityFailure(oversizedBinary, "limit_exceeded");

        const oversizedBase64 = yield* Effect.exit(
          guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytesBase64: oversizedFrame.toString("base64"),
          }),
        );
        expectPortabilityFailure(oversizedBase64, "limit_exceeded");

        const massiveBase64 = "A".repeat(Math.ceil(T3_ACCOUNTS_MAX_ARCHIVE_BYTES / 3) * 4 + 128);
        const massiveExit = yield* Effect.exit(
          guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytesBase64: massiveBase64,
          }),
        );
        expectPortabilityFailure(massiveExit, "limit_exceeded");
      }).pipe(Effect.provide(testLayer)),
    );

    it.effect("enforces exact archiveCodec magic, version, and header bounds", () =>
      Effect.gen(function* () {
        const guard = yield* PortabilityTransportGuard;

        const badMagicExit = yield* Effect.exit(
          guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: buildSyntheticArchiveFrame({ magic: "WRONGMAGIC" }),
          }),
        );
        expectPortabilityFailure(badMagicExit, "invalid_archive");

        const badVersionExit = yield* Effect.exit(
          guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: buildSyntheticArchiveFrame({ version: 99 }),
          }),
        );
        expectPortabilityFailure(badVersionExit, "unsupported_version");

        const oversizedHeaderExit = yield* Effect.exit(
          guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: buildSyntheticArchiveFrame({ extraHeaderField: true }),
          }),
        );
        expectPortabilityFailure(oversizedHeaderExit, "limit_exceeded");

        const badBase64Exit = yield* Effect.exit(
          guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytesBase64: `not!valid!base64!${SYNTHETIC_CIPHERTEXT_MARKER}`,
          }),
        );
        const badBase64Err = expectPortabilityFailure(badBase64Exit, "invalid_archive");
        expect(badBase64Err.message).not.toContain(SYNTHETIC_CIPHERTEXT_MARKER);
      }).pipe(Effect.provide(testLayer)),
    );

    it.effect(
      "enforces concurrency cap, single-use upload/download tokens, caller binding, TTL expiry, cancel, and scope cleanup",
      () =>
        Effect.gen(function* () {
          const scope = yield* Scope.make();
          const guard = yield* makePortabilityTransportGuard().pipe(
            Effect.provideService(Scope.Scope, scope),
          );
          const frame = buildSyntheticArchiveFrame({ embeddedMarker: SYNTHETIC_CIPHERTEXT_MARKER });

          const staged1 = yield* guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: frame,
            transport: loopbackHttpTransport,
          });
          const staged2 = yield* guard.prepareEncryptedDownload({
            sessionId: SESSION_B,
            environmentId: ENV_B,
            archiveBytes: frame,
            transport: verifiedRelayTransport,
          });

          expect((yield* guard.activeCounts).stagedTransfers).toBe(
            T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS,
          );

          // Third concurrent staged transfer exceeds T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS.
          const thirdExit = yield* Effect.exit(
            guard.stageEncryptedUpload({
              sessionId: SESSION_A,
              environmentId: ENV_A,
              archiveBytes: frame,
            }),
          );
          expectPortabilityFailure(thirdExit, "limit_exceeded");

          // Wrong caller rejected on upload read, download consume, and cancel.
          const wrongRead = yield* Effect.exit(
            guard.readStagedEncryptedUpload({
              transferId: staged1.transferId,
              sessionId: SESSION_B,
            }),
          );
          expectPortabilityFailure(wrongRead, "unauthorized");

          const wrongDownload = yield* Effect.exit(
            guard.consumeEncryptedDownload({
              transferId: staged2.transferId,
              sessionId: SESSION_A,
            }),
          );
          expectPortabilityFailure(wrongDownload, "unauthorized");

          const wrongEnvDownload = yield* Effect.exit(
            guard.consumeEncryptedDownload({
              transferId: staged2.transferId,
              sessionId: SESSION_B,
              environmentId: ENV_A,
            }),
          );
          expectPortabilityFailure(wrongEnvDownload, "unauthorized");

          const wrongCancel = yield* Effect.exit(
            guard.cancelEncryptedTransfer({
              transferId: staged1.transferId,
              sessionId: SESSION_B,
            }),
          );
          expectPortabilityFailure(wrongCancel, "unauthorized");

          // Single-use read and consume succeed once and reject replay.
          const readUpload = yield* guard.readStagedEncryptedUpload({
            transferId: staged1.transferId,
            sessionId: SESSION_A,
            environmentId: ENV_A,
          });
          expect(Buffer.from(readUpload.archiveBytes).equals(frame)).toBe(true);

          const replayUpload = yield* Effect.exit(
            guard.readStagedEncryptedUpload({
              transferId: staged1.transferId,
              sessionId: SESSION_A,
            }),
          );
          expectPortabilityFailure(replayUpload, "stale_review");

          // Freeing staged1 allows a new transfer within concurrency cap.
          const staged3 = yield* guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: frame,
          });
          const cancelled3 = yield* guard.cancelEncryptedTransfer({
            transferId: staged3.transferId,
            sessionId: SESSION_A,
          });
          expect(cancelled3.status).toBe("cancelled");

          const readCancelled = yield* Effect.exit(
            guard.readStagedEncryptedUpload({
              transferId: staged3.transferId,
              sessionId: SESSION_A,
            }),
          );
          expectPortabilityFailure(readCancelled, "review_cancelled");

          // Single-use download token works once and rejects replay.
          const downloadResult = yield* guard.consumeEncryptedDownload({
            transferId: staged2.transferId,
            sessionId: SESSION_B,
            environmentId: ENV_B,
            transport: verifiedRelayTransport,
          });
          expect(Buffer.from(downloadResult.archiveBytes).equals(frame)).toBe(true);

          const replayDownload = yield* Effect.exit(
            guard.consumeEncryptedDownload({
              transferId: staged2.transferId,
              sessionId: SESSION_B,
            }),
          );
          expectPortabilityFailure(replayDownload, "stale_review");

          // TTL expiry via TestClock frees slot and rejects consumption.
          const staged4 = yield* guard.prepareEncryptedDownload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: frame,
          });
          yield* TestClock.adjust(Duration.minutes(5));
          const expiredDownload = yield* Effect.exit(
            guard.consumeEncryptedDownload({
              transferId: staged4.transferId,
              sessionId: SESSION_A,
            }),
          );
          expectPortabilityFailure(expiredDownload, "review_expired");

          // Missing transfer rejected.
          const missingTransfer = yield* Effect.exit(
            guard.readStagedEncryptedUpload({
              transferId: PortabilityTransferId.make("up-missing"),
              sessionId: SESSION_A,
            }),
          );
          expectPortabilityFailure(missingTransfer, "stale_review");

          // Stage one more and close scope to verify finalizer cleanup.
          yield* guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: frame,
          });
          expect((yield* guard.activeCounts).stagedTransfers).toBe(1);
          yield* Scope.close(scope, Exit.void);
          expect((yield* guard.activeCounts).stagedTransfers).toBe(0);
        }).pipe(Effect.provide(NodeCrypto.layerSecureRandom)),
    );

    it.effect(
      "supports envelope transport, isolates defensive buffers, and rejects insecure routes on entry/transfer methods",
      () =>
        Effect.gen(function* () {
          const guard = yield* PortabilityTransportGuard;
          const frame = buildSyntheticArchiveFrame({ embeddedMarker: SYNTHETIC_CIPHERTEXT_MARKER });
          const decodedFrame = yield* decodeArchiveBytes(frame);

          const stagedEnv = yield* guard.stageEncryptedUpload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            envelope: JSON.stringify(decodedFrame.envelope),
            transport: verifiedTlsTransport,
          });
          const readEnv = yield* guard.readStagedEncryptedUpload({
            transferId: stagedEnv.transferId,
            sessionId: SESSION_A,
          });
          expect(Buffer.from(readEnv.archiveBytes).equals(frame)).toBe(true);

          // Mutating caller input buffer after staging does not corrupt staged bytes.
          const mutableCopy = Buffer.from(frame);
          const stagedCopy = yield* guard.prepareEncryptedDownload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: mutableCopy,
            transport: verifiedTlsTransport,
          });
          mutableCopy.fill(0);
          const downloaded = yield* guard.consumeEncryptedDownload({
            transferId: stagedCopy.transferId,
            sessionId: SESSION_A,
            transport: verifiedTlsTransport,
          });
          expect(Buffer.from(downloaded.archiveBytes).equals(frame)).toBe(true);

          const insecureRoute: ConfidentialRouteTransport = {
            scheme: "http",
            isLoopback: false,
            isTls: false,
          };
          expectPortabilityFailure(
            yield* Effect.exit(
              guard.openPasswordSession({
                sessionId: SESSION_A,
                operationKind: "export",
                environmentId: ENV_A,
                transport: insecureRoute,
              }),
            ),
            "insecure_transport",
          );
          const validSession = yield* guard.openPasswordSession({
            sessionId: SESSION_A,
            operationKind: "export",
            environmentId: ENV_A,
          });
          expectPortabilityFailure(
            yield* Effect.exit(
              guard.submitPassword({
                passwordSessionId: validSession.passwordSessionId,
                sessionId: SESSION_A,
                password: SYNTHETIC_PW_MARKER,
                transport: insecureRoute,
              }),
            ),
            "insecure_transport",
          );
          expectPortabilityFailure(
            yield* Effect.exit(
              guard.stageEncryptedUpload({
                sessionId: SESSION_A,
                environmentId: ENV_A,
                archiveBytes: frame,
                transport: insecureRoute,
              }),
            ),
            "insecure_transport",
          );
          expectPortabilityFailure(
            yield* Effect.exit(
              guard.prepareEncryptedDownload({
                sessionId: SESSION_A,
                environmentId: ENV_A,
                archiveBytes: frame,
                transport: insecureRoute,
              }),
            ),
            "insecure_transport",
          );
          const downloadToken = yield* guard.prepareEncryptedDownload({
            sessionId: SESSION_A,
            environmentId: ENV_A,
            archiveBytes: frame,
            transport: verifiedTlsTransport,
          });
          expectPortabilityFailure(
            yield* Effect.exit(
              guard.consumeEncryptedDownload({
                transferId: downloadToken.transferId,
                sessionId: SESSION_A,
                transport: insecureRoute,
              }),
            ),
            "insecure_transport",
          );
        }).pipe(Effect.provide(testLayer)),
    );
  });

  describe("secret-marker redaction invariant across logs, traces, and errors", () => {
    it.effect(
      "never leaks synthetic password, ciphertext, or API key markers into logs, spans, or error responses",
      () =>
        Effect.gen(function* () {
          const capturedLogs: Array<unknown> = [];
          const capturedSpans: Array<unknown> = [];
          const capturedErrors: Array<PortabilityError> = [];

          const captureLogger = Logger.make((options) => {
            capturedLogs.push({
              level: options.logLevel,
              message: options.message,
              annotations: options.fiber.getRef(References.CurrentLogAnnotations),
              spans: options.fiber.getRef(References.CurrentLogSpans),
              cause: options.cause,
            });
          });

          const captureTracer = Tracer.make({
            span: (options) => {
              const span = new Tracer.NativeSpan(options);
              const origEnd = span.end.bind(span);
              span.end = (endTime, exit) => {
                origEnd(endTime, exit);
                capturedSpans.push({
                  name: span.name,
                  attributes: span.attributes,
                  events: span.events,
                  failureCause: Exit.isFailure(exit) ? exit.cause : undefined,
                });
              };
              return span;
            },
          });

          const recordFailure = <A>(effect: Effect.Effect<A, PortabilityError>) =>
            Effect.gen(function* () {
              const exit = yield* Effect.exit(effect);
              if (Exit.isFailure(exit)) {
                const err = Cause.squash(exit.cause);
                if (isPortabilityError(err)) {
                  capturedErrors.push(err);
                }
              }
              return exit;
            });

          yield* Effect.gen(function* () {
            const guard = yield* PortabilityTransportGuard;

            // 1. Route checks (valid + failing with synthetic API key in headers/peer identity).
            yield* guard.assertConfidentialRoute({
              operation: "password_entry",
              transport: {
                ...verifiedTlsTransport,
                verifiedPeerIdentity: SYNTHETIC_API_KEY_MARKER,
              },
            });
            yield* recordFailure(
              guard.assertConfidentialRoute({
                operation: "credential_export",
                transport: {
                  scheme: "http",
                  isLoopback: false,
                  headers: {
                    authorization: `Bearer ${SYNTHETIC_API_KEY_MARKER}`,
                    "x-forwarded-proto": "https",
                  },
                },
              }),
            );

            // 2. Password session lifecycle (valid + failing bounds + wrong caller + replay).
            const pwSession = yield* guard.openPasswordSession({
              sessionId: SESSION_A,
              operationKind: "export",
              environmentId: ENV_A,
              transport: loopbackHttpTransport,
            });
            yield* recordFailure(
              guard.submitPassword({
                passwordSessionId: pwSession.passwordSessionId,
                sessionId: SESSION_A,
                password: `${SYNTHETIC_PW_MARKER}${"x".repeat(T3_ACCOUNTS_MAX_PASSWORD_LENGTH)}`,
              }),
            );
            yield* guard.submitPassword({
              passwordSessionId: pwSession.passwordSessionId,
              sessionId: SESSION_A,
              password: SYNTHETIC_PW_MARKER,
              transport: verifiedTlsTransport,
            });
            yield* recordFailure(
              guard.consumePassword({
                passwordSessionId: pwSession.passwordSessionId,
                sessionId: SESSION_B,
              }),
            );
            const consumedPw = yield* guard.consumePassword({
              passwordSessionId: pwSession.passwordSessionId,
              sessionId: SESSION_A,
            });
            expect(Redacted.value(consumedPw)).toBe(SYNTHETIC_PW_MARKER);
            yield* recordFailure(
              guard.consumePassword({
                passwordSessionId: pwSession.passwordSessionId,
                sessionId: SESSION_A,
              }),
            );

            // 3. Encrypted upload/download lifecycle with embedded ciphertext marker.
            const archiveWithMarker = buildSyntheticArchiveFrame({
              embeddedMarker: SYNTHETIC_CIPHERTEXT_MARKER,
            });
            const uploaded = yield* guard.stageEncryptedUpload({
              sessionId: SESSION_A,
              environmentId: ENV_A,
              archiveBytesBase64: archiveWithMarker.toString("base64"),
              transport: verifiedRelayTransport,
            });
            yield* recordFailure(
              guard.stageEncryptedUpload({
                sessionId: SESSION_A,
                environmentId: ENV_A,
                archiveBytesBase64: `bad!${SYNTHETIC_CIPHERTEXT_MARKER}!${SYNTHETIC_API_KEY_MARKER}`,
              }),
            );
            const readUpload = yield* guard.readStagedEncryptedUpload({
              transferId: uploaded.transferId,
              sessionId: SESSION_A,
            });
            expect(readUpload.handle.byteLength).toBe(archiveWithMarker.byteLength);

            const preparedDownload = yield* guard.prepareEncryptedDownload({
              sessionId: SESSION_A,
              environmentId: ENV_A,
              archiveBytes: archiveWithMarker,
              transport: loopbackWsTransport,
            });
            const downloaded = yield* guard.consumeEncryptedDownload({
              transferId: preparedDownload.transferId,
              sessionId: SESSION_A,
              transport: loopbackWsTransport,
            });
            expect(downloaded.handle.byteLength).toBe(archiveWithMarker.byteLength);
          }).pipe(
            Effect.provide(
              Layer.merge(testLayer, Logger.layer([captureLogger], { mergeWithExisting: false })),
            ),
            Effect.withTracer(captureTracer),
          );

          expect(capturedSpans.length).toBeGreaterThan(0);
          expect(capturedErrors.length).toBeGreaterThan(0);
          expect(capturedLogs.length).toBeGreaterThan(0);

          assertNoSecretMarkers(capturedLogs, ALL_SYNTHETIC_MARKERS, "logs");
          assertNoSecretMarkers(capturedSpans, ALL_SYNTHETIC_MARKERS, "tracer-spans");
          assertNoSecretMarkers(capturedErrors, ALL_SYNTHETIC_MARKERS, "error-responses");
        }),
    );

    it("assertNoSecretMarkers detects raw markers, base64 markers, Redacted wrappers, and forbidden keys without echoing secrets", () => {
      assertNoSecretMarkers(
        { status: "ok", message: "safe summary", nested: [{ count: 1 }] },
        ALL_SYNTHETIC_MARKERS,
      );

      expect(() =>
        assertNoSecretMarkers({ detail: `oops ${SYNTHETIC_PW_MARKER}` }, ALL_SYNTHETIC_MARKERS),
      ).toThrow(/Detected secret marker #1/);

      for (const prefix of ["", "a", "ab", "prefix-"] as const) {
        let caughtEncodedMessage = "";
        try {
          assertNoSecretMarkers(
            {
              blob: Buffer.from(`${prefix}${SYNTHETIC_CIPHERTEXT_MARKER}`, "utf8").toString(
                "base64",
              ),
            },
            ALL_SYNTHETIC_MARKERS,
          );
        } catch (err) {
          caughtEncodedMessage = err instanceof Error ? err.message : String(err);
        }
        expect(caughtEncodedMessage).toContain("Detected");
        expect(caughtEncodedMessage).not.toContain(SYNTHETIC_CIPHERTEXT_MARKER);
      }

      expect(() =>
        assertNoSecretMarkers(
          { wrapped: Redacted.make(SYNTHETIC_PW_MARKER) },
          ALL_SYNTHETIC_MARKERS,
        ),
      ).toThrow(/Redacted wrapper/);

      expect(() => assertNoSecretMarkers({ apiKey: "anything" }, ALL_SYNTHETIC_MARKERS)).toThrow(
        /forbidden secret key/,
      );
    });
  });
});
