// oxlint-disable effecttsgo/node-builtin-import -- Test asserts Buffer/UTF-8 byte boundaries and inspects synthetic fixture bytes directly.
import * as NodeCrypto from "node:crypto";

import { assert, describe, expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";

import { EnvironmentId, IsoDateTime } from "@t3tools/contracts/baseSchemas";
import {
  ProviderDriverKind,
  ProviderInstanceEnvironmentVariableName,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  ArchiveDigest,
  PortabilityArchiveEnvelope,
  PortabilityArchiveLocalId,
  PortabilityArchivePayload,
  PortabilityError,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MAX_N,
  T3_ACCOUNTS_KDF_MAX_P,
  T3_ACCOUNTS_KDF_MAX_R,
  T3_ACCOUNTS_KDF_MIN_N,
  T3_ACCOUNTS_MAGIC,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS,
  T3_ACCOUNTS_MAX_ENTRIES,
  T3_ACCOUNTS_MAX_ENTRY_BYTES,
  T3_ACCOUNTS_MAX_HEADER_BYTES,
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
} from "@t3tools/contracts/providerPortability";
import { SecretProviderId, SecretReferencePath } from "@t3tools/contracts/secretReference";
import { WarmUpPrompt } from "@t3tools/contracts/warmUp";

import {
  PortabilityArchiveCodec,
  T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES,
  T3_ACCOUNTS_FROZEN_V1_KDF_PROFILE,
  buildHeaderAad,
  computeArchiveDigest,
  decodeArchiveBytes,
  decodeArchiveEnvelopeJson,
  encodeArchiveBytes,
  encodeArchiveEnvelopeJson,
  layer,
  makePortabilityArchiveCodec,
  serializeCanonicalHeader,
  type PortabilityKdfProfile,
  type ScryptDeriveKeyFn,
} from "./archiveCodec.ts";
import syntheticV1Fixture from "./fixtures/synthetic-v1.t3accounts.json" with { type: "json" };

const FAST_VALID_TEST_KDF_PROFILE: PortabilityKdfProfile = {
  algorithm: "scrypt",
  costN: T3_ACCOUNTS_KDF_MIN_N,
  blockSizeR: 8,
  parallelizationP: 1,
  keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
};

const decodePayloadSync = Schema.decodeSync(PortabilityArchivePayload);
const decodePayloadUnknownEffect = Schema.decodeUnknownEffect(PortabilityArchivePayload);
const decodeEnvelopeSync = Schema.decodeSync(PortabilityArchiveEnvelope);
const decodeEnvelopeUnknownEffect = Schema.decodeUnknownEffect(PortabilityArchiveEnvelope);
const isPortabilityError = Schema.is(PortabilityError);

const TEST_PASSWORD = Redacted.make("test-passphrase-for-portability-1");

function makeSamplePayload(): PortabilityArchivePayload {
  return decodePayloadSync({
    version: T3_ACCOUNTS_FORMAT_VERSION,
    exportedAt: IsoDateTime.make("2026-12-26T10:00:00.000Z"),
    sourceEnvironmentHint: {
      environmentId: EnvironmentId.make("env-test-source"),
      label: "Sensitive Workstation Label",
      os: "linux",
    },
    entries: [
      {
        archiveLocalId: PortabilityArchiveLocalId.make("entry-config-only"),
        driver: ProviderDriverKind.make("codex"),
        sourceInstanceIdHint: ProviderInstanceId.make("codex-cfg"),
        authMethodId: "chatgpt",
        credentialOwner: "none",
        settings: {
          displayName: "UniqueConfigDisplayName",
          enabled: true,
          defaultModel: "gpt-5.4",
        },
        credential: { kind: "config_only" },
      },
      {
        archiveLocalId: PortabilityArchiveLocalId.make("entry-reusable-key"),
        driver: ProviderDriverKind.make("claudeCode"),
        sourceInstanceIdHint: ProviderInstanceId.make("claude-reusable"),
        authMethodId: "api-key",
        credentialOwner: "t3",
        settings: {
          displayName: "UniqueReusableDisplayName",
          accentColor: "#10b981",
          enabled: true,
          usageAccess: "allowed",
          defaultModel: "claude-sonnet-4-5",
          modelOptions: [{ id: "thinking", value: true }],
          customModels: ["claude-sonnet-4-5"],
          endpoint: { origin: "https://unique-router.example.invalid", kind: "router" },
          portableOptions: { backend: "anthropic" },
        },
        identityHint: {
          accountEmail: "secret-identity-hint@example.invalid",
          workspaceId: "ws-secret-hint-123",
        },
        credential: {
          kind: "reusable_secret",
          fields: {
            apiKey: "synthetic-reusable-secret-value-xyz",
          },
        },
        warmUpPreference: {
          model: "claude-sonnet-4-5",
          selected: true,
          warmOnStart: false,
          warmEvery5h: true,
          sortOrder: 0,
        },
      },
      {
        archiveLocalId: PortabilityArchiveLocalId.make("entry-secret-ref"),
        driver: ProviderDriverKind.make("opencode"),
        sourceInstanceIdHint: ProviderInstanceId.make("opencode-vault"),
        authMethodId: "vault",
        credentialOwner: "vault",
        settings: {
          displayName: "UniqueVaultDisplayName",
          enabled: true,
        },
        credential: {
          kind: "external_reference",
          reference: {
            provider: SecretProviderId.make("onepassword"),
            reference: SecretReferencePath.make("op://SecretVault/UniqueItem/token"),
          },
          targetField: "apiKey",
          envVarName: ProviderInstanceEnvironmentVariableName.make("OPENCODE_SECRET_REF"),
        },
        secretReferences: [
          {
            reference: {
              provider: SecretProviderId.make("onepassword"),
              reference: SecretReferencePath.make("op://SecretVault/UniqueItem/token"),
            },
            targetField: "apiKey",
            envVarName: ProviderInstanceEnvironmentVariableName.make("OPENCODE_SECRET_REF"),
          },
        ],
        linkedAccountHint: {
          hostEnvironmentId: EnvironmentId.make("env-test-source"),
          hostLabel: "Sensitive Host Label",
          accountHint: "linked-account-hint@example.invalid",
          sourceInstanceId: ProviderInstanceId.make("opencode-vault"),
          suggestedModes: ["host", "local_host_auth"],
        },
      },
    ],
    warmUp: {
      sharedPrompt: WarmUpPrompt.make("unique-warmup-prompt-ping"),
    },
  });
}

function assertPortabilityFailure(
  exit: Exit.Exit<unknown, PortabilityError>,
  expectedReason: PortabilityError["reason"],
  forbiddenSubstrings: ReadonlyArray<string> = [],
): PortabilityError {
  assert.isTrue(Exit.isFailure(exit));
  if (!Exit.isFailure(exit)) {
    throw new Error("Expected failure exit");
  }
  const causeError = exit.cause.reasons.find((r) => r._tag === "Fail")?.error;
  assert.isTrue(isPortabilityError(causeError));
  if (!isPortabilityError(causeError)) {
    throw new Error("Expected PortabilityError failure");
  }
  expect(causeError.reason).toBe(expectedReason);
  const serialized = JSON.stringify(causeError);
  for (const forbidden of forbiddenSubstrings) {
    expect(causeError.message).not.toContain(forbidden);
    expect(serialized).not.toContain(forbidden);
  }
  return causeError;
}

describe("PortabilityArchiveCodec", () => {
  it.effect(
    "decrypts the frozen synthetic v1 interoperability fixture and matches payload and digest",
    () =>
      Effect.gen(function* () {
        const codec = yield* PortabilityArchiveCodec;
        const fixturePassword = Redacted.make("synthetic-test-password-v1");
        const envelope = yield* decodeEnvelopeUnknownEffect(syntheticV1Fixture.envelope);
        const expectedPayload = yield* decodePayloadUnknownEffect(
          syntheticV1Fixture.expectedPayload,
        );
        const expectedDigest = ArchiveDigest.make(syntheticV1Fixture.archiveDigest);

        expect(envelope.header.kdf.costN).toBe(T3_ACCOUNTS_FROZEN_V1_KDF_PROFILE.costN);
        expect(envelope.header.kdf.blockSizeR).toBe(T3_ACCOUNTS_FROZEN_V1_KDF_PROFILE.blockSizeR);
        expect(envelope.header.kdf.parallelizationP).toBe(
          T3_ACCOUNTS_FROZEN_V1_KDF_PROFILE.parallelizationP,
        );

        const fromEnvelope = yield* codec.decryptEnvelope({
          envelope: JSON.stringify(syntheticV1Fixture.envelope),
          password: fixturePassword,
        });
        expect(fromEnvelope.digest).toBe(expectedDigest);
        expect(fromEnvelope.payload).toEqual(expectedPayload);

        const binaryBytes = yield* encodeArchiveBytes(envelope);
        expect(computeArchiveDigest(binaryBytes)).toBe(expectedDigest);

        const fromBinary = yield* codec.decrypt({
          archiveBytes: binaryBytes,
          password: fixturePassword,
        });
        expect(fromBinary.digest).toBe(expectedDigest);
        expect(fromBinary.payload).toEqual(expectedPayload);
      }).pipe(Effect.provide(layer)),
  );

  it.effect(
    "round-trips all entry kinds, uses fresh salt/IV, and leaks zero metadata outside ciphertext",
    () =>
      Effect.gen(function* () {
        const codec = yield* PortabilityArchiveCodec;
        const payload = makeSamplePayload();

        const first = yield* codec.encrypt({
          payload,
          password: TEST_PASSWORD,
          options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
        });
        const second = yield* codec.encrypt({
          payload,
          password: TEST_PASSWORD,
          options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
        });

        expect(first.header.kdf.salt).not.toBe(second.header.kdf.salt);
        expect(first.header.aead.iv).not.toBe(second.header.aead.iv);
        expect(first.envelope.ciphertext).not.toBe(second.envelope.ciphertext);
        expect(first.digest).not.toBe(second.digest);

        expect(Buffer.from(first.header.aead.iv, "base64").byteLength).toBe(12);
        expect(Buffer.from(first.header.aead.authTag, "base64").byteLength).toBe(16);

        // Verify zero plaintext metadata/secrets appear in cleartext archive bytes or header.
        const rawText = Buffer.from(first.archiveBytes).toString("utf8");
        const headerText = Buffer.from(serializeCanonicalHeader(first.header)).toString("utf8");
        for (const secretOrMetadata of [
          "Sensitive Workstation Label",
          "UniqueConfigDisplayName",
          "UniqueReusableDisplayName",
          "UniqueVaultDisplayName",
          "unique-router.example.invalid",
          "secret-identity-hint@example.invalid",
          "ws-secret-hint-123",
          "synthetic-reusable-secret-value-xyz",
          "op://SecretVault/UniqueItem/token",
          "Sensitive Host Label",
          "linked-account-hint@example.invalid",
          "unique-warmup-prompt-ping",
          Redacted.value(TEST_PASSWORD),
        ]) {
          expect(rawText).not.toContain(secretOrMetadata);
          expect(headerText).not.toContain(secretOrMetadata);
        }

        const decodedBinary = yield* codec.decrypt({
          archiveBytes: first.archiveBytes,
          password: TEST_PASSWORD,
        });
        expect(decodedBinary.digest).toBe(first.digest);
        expect(decodedBinary.payload).toEqual(payload);

        const envelopeJson = yield* encodeArchiveEnvelopeJson(first.envelope);
        const decodedEnvelope = yield* codec.decryptEnvelope({
          envelope: envelopeJson,
          password: TEST_PASSWORD,
        });
        expect(decodedEnvelope.digest).toBe(first.digest);
        expect(decodedEnvelope.payload).toEqual(payload);
      }).pipe(Effect.provide(layer)),
  );

  it.effect(
    "rejects wrong password with a redacted error that never leaks secrets or plaintext",
    () =>
      Effect.gen(function* () {
        const codec = yield* PortabilityArchiveCodec;
        const payload = makeSamplePayload();
        const encrypted = yield* codec.encrypt({
          payload,
          password: TEST_PASSWORD,
          options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
        });

        const wrongPassword = Redacted.make("completely-wrong-password-999");
        const exit = yield* Effect.exit(
          codec.decrypt({
            archiveBytes: encrypted.archiveBytes,
            password: wrongPassword,
          }),
        );
        assertPortabilityFailure(exit, "wrong_password_or_tampered", [
          Redacted.value(wrongPassword),
          Redacted.value(TEST_PASSWORD),
          encrypted.header.kdf.salt,
          encrypted.header.aead.iv,
          encrypted.header.aead.authTag,
          "synthetic-reusable-secret-value-xyz",
          "UniqueReusableDisplayName",
        ]);
      }).pipe(Effect.provide(layer)),
  );

  it.effect(
    "rejects tampering with magic, version, header fields, KDF params, IV, authTag, and ciphertext",
    () =>
      Effect.gen(function* () {
        const codec = yield* PortabilityArchiveCodec;
        const payload = makeSamplePayload();
        const encrypted = yield* codec.encrypt({
          payload,
          password: TEST_PASSWORD,
          options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
        });

        // 1. Tamper binary magic
        const badMagic = Uint8Array.from(encrypted.archiveBytes);
        badMagic[0] = 0x58; // 'X'
        assertPortabilityFailure(
          yield* Effect.exit(codec.decrypt({ archiveBytes: badMagic, password: TEST_PASSWORD })),
          "invalid_archive",
        );

        // 2. Tamper binary preamble version -> unsupported_version
        const badPreambleVersion = Uint8Array.from(encrypted.archiveBytes);
        new DataView(badPreambleVersion.buffer).setUint32(10, 2, false);
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decrypt({ archiveBytes: badPreambleVersion, password: TEST_PASSWORD }),
          ),
          "unsupported_version",
        );

        // 3. Tamper envelope header version -> unsupported_version
        const badEnvelopeVersion = {
          ...encrypted.envelope,
          header: { ...encrypted.header, version: 2 as unknown as 1 },
        };
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decryptEnvelope({
              envelope: badEnvelopeVersion as unknown as PortabilityArchiveEnvelope,
              password: TEST_PASSWORD,
            }),
          ),
          "unsupported_version",
        );

        // 4. Tamper KDF params in-bounds (costN changed) -> fails AAD / key derivation
        const tamperedKdfEnvelope: PortabilityArchiveEnvelope = {
          ...encrypted.envelope,
          header: {
            ...encrypted.header,
            kdf: { ...encrypted.header.kdf, costN: 32_768 },
          },
        };
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decryptEnvelope({ envelope: tamperedKdfEnvelope, password: TEST_PASSWORD }),
          ),
          "wrong_password_or_tampered",
        );

        // 5. Tamper KDF salt (valid base64, different byte) -> fails AAD / key derivation
        const saltBytes = Buffer.from(encrypted.header.kdf.salt, "base64");
        saltBytes[0] = (saltBytes[0] ?? 0) ^ 0xff;
        const tamperedSaltEnvelope: PortabilityArchiveEnvelope = {
          ...encrypted.envelope,
          header: {
            ...encrypted.header,
            kdf: { ...encrypted.header.kdf, salt: saltBytes.toString("base64") },
          },
        };
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decryptEnvelope({ envelope: tamperedSaltEnvelope, password: TEST_PASSWORD }),
          ),
          "wrong_password_or_tampered",
        );

        // 6. Tamper AEAD IV -> fails AAD / GCM authentication
        const ivBytes = Buffer.from(encrypted.header.aead.iv, "base64");
        ivBytes[0] = (ivBytes[0] ?? 0) ^ 0xff;
        const tamperedIvEnvelope: PortabilityArchiveEnvelope = {
          ...encrypted.envelope,
          header: {
            ...encrypted.header,
            aead: { ...encrypted.header.aead, iv: ivBytes.toString("base64") },
          },
        };
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decryptEnvelope({ envelope: tamperedIvEnvelope, password: TEST_PASSWORD }),
          ),
          "wrong_password_or_tampered",
        );

        // 7. Tamper AEAD authTag -> fails GCM authentication
        const tagBytes = Buffer.from(encrypted.header.aead.authTag, "base64");
        tagBytes[0] = (tagBytes[0] ?? 0) ^ 0xff;
        const tamperedTagEnvelope: PortabilityArchiveEnvelope = {
          ...encrypted.envelope,
          header: {
            ...encrypted.header,
            aead: { ...encrypted.header.aead, authTag: tagBytes.toString("base64") },
          },
        };
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decryptEnvelope({ envelope: tamperedTagEnvelope, password: TEST_PASSWORD }),
          ),
          "wrong_password_or_tampered",
        );

        // 8. Tamper ciphertext byte in binary archive -> fails GCM authentication
        const tamperedCiphertext = Uint8Array.from(encrypted.archiveBytes);
        const lastIndex = tamperedCiphertext.byteLength - 1;
        tamperedCiphertext[lastIndex] = (tamperedCiphertext[lastIndex] ?? 0) ^ 0xff;
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decrypt({ archiveBytes: tamperedCiphertext, password: TEST_PASSWORD }),
          ),
          "wrong_password_or_tampered",
        );

        // 9. Tamper header JSON inside binary archive while keeping valid JSON and lengths -> AAD mismatch
        const decodedFrame = yield* decodeArchiveBytes(encrypted.archiveBytes);
        const modifiedHeader = {
          ...decodedFrame.header,
          kdf: { ...decodedFrame.header.kdf, parallelizationP: 2 },
        };
        const modifiedBytes = yield* encodeArchiveBytes({
          header: modifiedHeader,
          ciphertext: decodedFrame.envelope.ciphertext,
        });
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decrypt({ archiveBytes: modifiedBytes, password: TEST_PASSWORD }),
          ),
          "wrong_password_or_tampered",
        );

        // 10. Canonical AAD is deterministic regardless of property order
        expect(buildHeaderAad(encrypted.header)).toEqual(
          buildHeaderAad({
            ciphertextLength: encrypted.header.ciphertextLength,
            version: encrypted.header.version,
            magic: encrypted.header.magic,
            aead: { iv: encrypted.header.aead.iv, algorithm: encrypted.header.aead.algorithm },
            kdf: encrypted.header.kdf,
          }),
        );
      }).pipe(Effect.provide(layer)),
  );

  it.effect(
    "rejects oversized archives, headers, entry counts, single entries, and bad passwords before scrypt",
    () =>
      Effect.gen(function* () {
        let deriveCalls = 0;
        const countingDerive: ScryptDeriveKeyFn = (input) => {
          deriveCalls += 1;
          return Effect.callback<Buffer, PortabilityError>((resume) => {
            NodeCrypto.scrypt(
              input.passwordBytes,
              input.saltBytes,
              input.keyLengthBytes,
              {
                N: input.costN,
                r: input.blockSizeR,
                p: input.parallelizationP,
              },
              (err, key) => {
                if (err) {
                  resume(
                    Effect.fail(
                      new PortabilityError({
                        reason: "invalid_archive",
                        message: "KDF failed",
                        retryable: false,
                      }),
                    ),
                  );
                  return;
                }
                resume(Effect.succeed(key));
              },
            );
          });
        };

        const codec = yield* makePortabilityArchiveCodec({ deriveKey: countingDerive });

        // 1. Password too short / too long rejected before scrypt
        const tooShort = Redacted.make("x".repeat(T3_ACCOUNTS_MIN_PASSWORD_LENGTH - 1));
        const blankPassword = Redacted.make("        ");
        const tooLong = Redacted.make("x".repeat(T3_ACCOUNTS_MAX_PASSWORD_LENGTH + 1));

        assertPortabilityFailure(
          yield* Effect.exit(
            codec.encrypt({
              payload: makeSamplePayload(),
              password: tooShort,
              options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
            }),
          ),
          "invalid_archive",
          [Redacted.value(tooShort)],
        );
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.encrypt({
              payload: makeSamplePayload(),
              password: blankPassword,
              options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
            }),
          ),
          "invalid_archive",
        );
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.encrypt({
              payload: makeSamplePayload(),
              password: tooLong,
              options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
            }),
          ),
          "limit_exceeded",
          ["xxxx"],
        );
        expect(deriveCalls).toBe(0);

        // 2. Oversized total archive bytes rejected before scrypt
        const oversizedArchive = new Uint8Array(T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1);
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decrypt({ archiveBytes: oversizedArchive, password: TEST_PASSWORD }),
          ),
          "limit_exceeded",
        );
        expect(deriveCalls).toBe(0);

        // 3. Oversized header length in preamble rejected before JSON parsing or scrypt
        const oversizedHeaderArchive = new Uint8Array(T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + 64);
        oversizedHeaderArchive.set(Buffer.from(T3_ACCOUNTS_MAGIC, "ascii"), 0);
        const headerView = new DataView(oversizedHeaderArchive.buffer);
        headerView.setUint32(10, T3_ACCOUNTS_FORMAT_VERSION, false);
        headerView.setUint32(14, T3_ACCOUNTS_MAX_HEADER_BYTES + 1, false);
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decrypt({ archiveBytes: oversizedHeaderArchive, password: TEST_PASSWORD }),
          ),
          "limit_exceeded",
        );
        expect(deriveCalls).toBe(0);

        // 4. Oversized entry count on encrypt rejected before scrypt
        const basePayload = makeSamplePayload();
        const firstEntry = basePayload.entries[0]!;
        const tooManyEntries = Array.from({ length: T3_ACCOUNTS_MAX_ENTRIES + 1 }, (_, index) => ({
          ...firstEntry,
          archiveLocalId: PortabilityArchiveLocalId.make(`entry-${index}`),
        }));
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.encrypt({
              payload: { ...basePayload, entries: tooManyEntries },
              password: TEST_PASSWORD,
              options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
            }),
          ),
          "limit_exceeded",
        );
        expect(deriveCalls).toBe(0);

        // 5. Oversized single entry on encrypt rejected before scrypt
        const hugeFields: Record<string, string> = {};
        for (let i = 0; i < 40; i += 1) {
          hugeFields[`field_${i}`] = "a".repeat(15_000);
        }
        const oversizedEntryPayload = {
          ...basePayload,
          entries: [
            {
              ...basePayload.entries[1]!,
              credential: {
                kind: "reusable_secret" as const,
                fields: hugeFields,
              },
            },
          ],
        } as unknown as PortabilityArchivePayload;
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.encrypt({
              payload: oversizedEntryPayload,
              password: TEST_PASSWORD,
              options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
            }),
          ),
          "limit_exceeded",
        );
        expect(deriveCalls).toBe(0);

        // 6. Oversized entry count and oversized single entry inside encrypted payload rejected on decrypt
        // Build raw encrypted bytes bypassing encrypt's payload checks to simulate an adversarial archive.
        const buildRawEncryptedArchive = (rawPayloadObj: unknown) => {
          const salt = NodeCrypto.randomBytes(16);
          const iv = NodeCrypto.randomBytes(12);
          const key = NodeCrypto.scryptSync(Redacted.value(TEST_PASSWORD), salt, 32, {
            N: T3_ACCOUNTS_KDF_MIN_N,
            r: 8,
            p: 1,
          });
          const pt = Buffer.from(JSON.stringify(rawPayloadObj), "utf8");
          const kdf = {
            algorithm: "scrypt" as const,
            costN: T3_ACCOUNTS_KDF_MIN_N,
            blockSizeR: 8,
            parallelizationP: 1,
            keyLengthBytes: 32 as const,
            salt: salt.toString("base64"),
          };
          const aad = buildHeaderAad({
            magic: T3_ACCOUNTS_MAGIC,
            version: T3_ACCOUNTS_FORMAT_VERSION,
            kdf,
            aead: { algorithm: "aes-256-gcm", iv: iv.toString("base64") },
            ciphertextLength: pt.byteLength,
          });
          const cipher = NodeCrypto.createCipheriv("aes-256-gcm", key, iv);
          cipher.setAAD(aad);
          const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
          const tag = cipher.getAuthTag();
          const header = decodeEnvelopeSync({
            header: {
              magic: T3_ACCOUNTS_MAGIC,
              version: T3_ACCOUNTS_FORMAT_VERSION,
              kdf,
              aead: {
                algorithm: "aes-256-gcm",
                iv: iv.toString("base64"),
                authTag: tag.toString("base64"),
              },
              ciphertextLength: ct.byteLength,
            },
            ciphertext: ct.toString("base64"),
          });
          return encodeArchiveBytes(header);
        };

        const oversizedCountBytes = yield* buildRawEncryptedArchive({
          version: 1,
          exportedAt: "2026-12-26T10:00:00.000Z",
          entries: tooManyEntries,
        });
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decrypt({ archiveBytes: oversizedCountBytes, password: TEST_PASSWORD }),
          ),
          "limit_exceeded",
        );

        const oversizedEntryBytes = yield* buildRawEncryptedArchive({
          version: 1,
          exportedAt: "2026-12-26T10:00:00.000Z",
          entries: [
            {
              archiveLocalId: "huge-entry",
              driver: "codex",
              settings: { displayName: "Huge", enabled: true },
              padding: "z".repeat(T3_ACCOUNTS_MAX_ENTRY_BYTES + 1024),
            },
          ],
        });
        assertPortabilityFailure(
          yield* Effect.exit(
            codec.decrypt({ archiveBytes: oversizedEntryBytes, password: TEST_PASSWORD }),
          ),
          "limit_exceeded",
        );

        // Verify decodeArchiveEnvelopeJson rejects oversized JSON string before JSON.parse
        assertPortabilityFailure(
          yield* Effect.exit(decodeArchiveEnvelopeJson("x".repeat(12 * 1024 * 1024))),
          "limit_exceeded",
        );
      }),
  );

  it.effect(
    "rejects excessive or invalid KDF cost N, r, p, and memory budget before invoking scrypt",
    () =>
      Effect.gen(function* () {
        let deriveCalls = 0;
        const neverCalledDerive: ScryptDeriveKeyFn = () => {
          deriveCalls += 1;
          return Effect.die(new Error("scrypt must not be called for invalid KDF parameters"));
        };

        const codec = yield* makePortabilityArchiveCodec({ deriveKey: neverCalledDerive });

        // Start from the valid fixture envelope and tamper KDF params before calling decryptEnvelope.
        const baseEnvelope = yield* decodeEnvelopeUnknownEffect(syntheticV1Fixture.envelope);

        const invalidCases: Array<{
          readonly label: string;
          readonly kdfPatch: Record<string, unknown>;
          readonly expectedReason: PortabilityError["reason"];
        }> = [
          {
            label: "costN exceeds MAX_N",
            kdfPatch: { costN: T3_ACCOUNTS_KDF_MAX_N * 2, blockSizeR: 8, parallelizationP: 1 },
            expectedReason: "limit_exceeded",
          },
          {
            label: "costN below MIN_N",
            kdfPatch: { costN: T3_ACCOUNTS_KDF_MIN_N / 2, blockSizeR: 8, parallelizationP: 1 },
            expectedReason: "invalid_archive",
          },
          {
            label: "non-power-of-two costN",
            kdfPatch: { costN: 20_000, blockSizeR: 8, parallelizationP: 1 },
            expectedReason: "invalid_archive",
          },
          {
            label: "blockSizeR exceeds MAX_R",
            kdfPatch: {
              costN: T3_ACCOUNTS_KDF_MIN_N,
              blockSizeR: T3_ACCOUNTS_KDF_MAX_R + 1,
              parallelizationP: 1,
            },
            expectedReason: "limit_exceeded",
          },
          {
            label: "parallelizationP exceeds MAX_P",
            kdfPatch: {
              costN: T3_ACCOUNTS_KDF_MIN_N,
              blockSizeR: 8,
              parallelizationP: T3_ACCOUNTS_KDF_MAX_P + 1,
            },
            expectedReason: "limit_exceeded",
          },
          {
            label: "memory budget exceeds 128 MiB",
            kdfPatch: { costN: T3_ACCOUNTS_KDF_MAX_N, blockSizeR: 8, parallelizationP: 2 },
            expectedReason: "limit_exceeded",
          },
          {
            label: "OpenSSL maxmem 128*r*(N+p+2) exceeds 128 MiB",
            kdfPatch: { costN: T3_ACCOUNTS_KDF_MAX_N, blockSizeR: 8, parallelizationP: 1 },
            expectedReason: "limit_exceeded",
          },
          {
            label: "invalid KDF algorithm",
            kdfPatch: { algorithm: "pbkdf2" },
            expectedReason: "invalid_archive",
          },
          {
            label: "invalid keyLengthBytes",
            kdfPatch: { keyLengthBytes: 16 },
            expectedReason: "invalid_archive",
          },
        ];

        for (const testCase of invalidCases) {
          const tamperedEnvelope = {
            ...baseEnvelope,
            header: {
              ...baseEnvelope.header,
              kdf: {
                ...baseEnvelope.header.kdf,
                ...testCase.kdfPatch,
              },
            },
          } as unknown as PortabilityArchiveEnvelope;

          const exit = yield* Effect.exit(
            codec.decryptEnvelope({
              envelope: tamperedEnvelope,
              password: TEST_PASSWORD,
            }),
          );
          assertPortabilityFailure(exit, testCase.expectedReason);
        }

        // Also verify encrypt rejects out-of-bounds kdfProfile before scrypt
        const badProfileExit = yield* Effect.exit(
          codec.encrypt({
            payload: makeSamplePayload(),
            password: TEST_PASSWORD,
            options: {
              kdfProfile: {
                algorithm: "scrypt",
                costN: 24_576,
                blockSizeR: 8,
                parallelizationP: 1,
                keyLengthBytes: 32,
              },
            },
          }),
        );
        assertPortabilityFailure(badProfileExit, "invalid_archive");
        expect(deriveCalls).toBe(0);
      }),
  );

  it.effect(
    "enforces bounded KDF concurrency capped at T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS",
    () =>
      Effect.gen(function* () {
        let active = 0;
        let maxActive = 0;
        const enteredGates: Array<Deferred.Deferred<void>> = [];
        const releaseGates: Array<Deferred.Deferred<void>> = [];
        for (let i = 0; i < 4; i += 1) {
          enteredGates.push(yield* Deferred.make<void>());
          releaseGates.push(yield* Deferred.make<void>());
        }
        let nextIndex = 0;

        const gatedDerive: ScryptDeriveKeyFn = (input) =>
          Effect.gen(function* () {
            const index = nextIndex;
            nextIndex += 1;
            active += 1;
            maxActive = Math.max(maxActive, active);
            yield* Deferred.succeed(enteredGates[index]!, undefined);
            yield* Deferred.await(releaseGates[index]!);
            return yield* Effect.callback<Buffer, PortabilityError>((resume) => {
              NodeCrypto.scrypt(
                input.passwordBytes,
                input.saltBytes,
                input.keyLengthBytes,
                { N: input.costN, r: input.blockSizeR, p: input.parallelizationP },
                (err, key) => {
                  active -= 1;
                  if (err) {
                    resume(
                      Effect.fail(
                        new PortabilityError({
                          reason: "invalid_archive",
                          message: "KDF failed",
                          retryable: false,
                        }),
                      ),
                    );
                    return;
                  }
                  resume(Effect.succeed(key));
                },
              );
            });
          });

        const codec = yield* makePortabilityArchiveCodec({ deriveKey: gatedDerive });
        const payload = makeSamplePayload();

        const fiber = yield* Effect.all(
          Array.from({ length: 4 }, () =>
            codec.encrypt({
              payload,
              password: TEST_PASSWORD,
              options: { kdfProfile: FAST_VALID_TEST_KDF_PROFILE },
            }),
          ),
          { concurrency: "unbounded" },
        ).pipe(Effect.forkChild);

        // First two permits must enter deriveKey while the other two wait.
        yield* Deferred.await(enteredGates[0]!);
        yield* Deferred.await(enteredGates[1]!);
        yield* Effect.yieldNow;
        expect(active).toBe(T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS);
        expect(maxActive).toBe(T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS);
        expect(nextIndex).toBe(T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS);

        // Release the first two; remaining two proceed without exceeding the cap.
        yield* Deferred.succeed(releaseGates[0]!, undefined);
        yield* Deferred.succeed(releaseGates[1]!, undefined);
        yield* Deferred.await(enteredGates[2]!);
        yield* Deferred.await(enteredGates[3]!);
        expect(maxActive).toBe(T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS);

        yield* Deferred.succeed(releaseGates[2]!, undefined);
        yield* Deferred.succeed(releaseGates[3]!, undefined);

        const results = yield* Fiber.join(fiber);
        expect(results).toHaveLength(4);
        expect(active).toBe(0);
      }),
  );
});
