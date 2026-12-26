// oxlint-disable effecttsgo/node-builtin-import -- Effect has no scrypt or AES-256-GCM AEAD API; node:crypto implements memory-hard KDF and authenticated encryption.
import * as NodeCrypto from "node:crypto";

import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";

import {
  ArchiveDigest,
  PORTABILITY_STRICT_PARSE_OPTIONS,
  PortabilityArchiveEnvelope,
  PortabilityArchiveHeader,
  PortabilityArchivePayload,
  PortabilityError,
  T3_ACCOUNTS_AEAD_IV_BYTES,
  T3_ACCOUNTS_AEAD_TAG_BYTES,
  T3_ACCOUNTS_FORMAT_VERSION,
  T3_ACCOUNTS_KDF_KEY_BYTES,
  T3_ACCOUNTS_KDF_MAX_MEMORY_BYTES,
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
  type PortabilityAeadParams,
  type PortabilityErrorReason,
  type PortabilityKdfParams,
  type PortabilitySecretPassword,
} from "@t3tools/contracts/providerPortability";

export const T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES = 18;
export const T3_ACCOUNTS_ARCHIVE_SALT_BYTES = 32;

const MAGIC_BYTES = Buffer.from(T3_ACCOUNTS_MAGIC, "ascii");
const BASE64_OR_URL_PATTERN = /^[A-Za-z0-9+/_-]+={0,2}$/;
const MIN_SALT_BYTES = 16;
const MAX_SALT_BYTES = 96;
const MAX_ARCHIVE_BASE64_CHARS = Math.ceil(T3_ACCOUNTS_MAX_ARCHIVE_BYTES / 3) * 4 + 64;
const MAX_ENVELOPE_JSON_BYTES = MAX_ARCHIVE_BASE64_CHARS + T3_ACCOUNTS_MAX_HEADER_BYTES + 4096;

/**
 * Frozen format v1 KDF profile aligned with OWASP scrypt guidance (N=32768, r=8, p=3 -> 96 MiB
 * contract budget; OpenSSL maxmem requirement 32.005 MiB <= 128 MiB cap).
 */
export const T3_ACCOUNTS_FROZEN_V1_KDF_PROFILE = {
  algorithm: "scrypt",
  costN: 32_768,
  blockSizeR: 8,
  parallelizationP: 3,
  keyLengthBytes: T3_ACCOUNTS_KDF_KEY_BYTES,
} as const;

export interface PortabilityKdfProfile {
  readonly algorithm: "scrypt";
  readonly costN: number;
  readonly blockSizeR: number;
  readonly parallelizationP: number;
  readonly keyLengthBytes: typeof T3_ACCOUNTS_KDF_KEY_BYTES;
}

export interface DecodedArchiveFrame {
  readonly header: PortabilityArchiveHeader;
  readonly ciphertext: Uint8Array;
  readonly envelope: PortabilityArchiveEnvelope;
}

export interface EncryptedArchiveResult {
  readonly archiveBytes: Uint8Array;
  readonly envelope: PortabilityArchiveEnvelope;
  readonly header: PortabilityArchiveHeader;
  readonly digest: ArchiveDigest;
}

export interface DecryptedArchiveResult {
  readonly header: PortabilityArchiveHeader;
  readonly payload: PortabilityArchivePayload;
  readonly digest: ArchiveDigest;
}

export interface EncryptArchiveOptions {
  readonly kdfProfile?: PortabilityKdfProfile;
}

export type ScryptDeriveKeyFn = (input: {
  readonly passwordBytes: Uint8Array;
  readonly saltBytes: Uint8Array;
  readonly costN: number;
  readonly blockSizeR: number;
  readonly parallelizationP: number;
  readonly keyLengthBytes: number;
}) => Effect.Effect<Buffer, PortabilityError>;

const decodeHeaderStrict = Schema.decodeUnknownSync(PortabilityArchiveHeader);
const decodeEnvelopeStrict = Schema.decodeUnknownSync(PortabilityArchiveEnvelope);
const decodePayloadStrict = Schema.decodeUnknownSync(PortabilityArchivePayload);
const encodePayloadSync = Schema.encodeSync(PortabilityArchivePayload);
const UnknownJsonString = Schema.fromJsonString(Schema.Unknown);
const decodeUnknownJson = Schema.decodeUnknownEffect(UnknownJsonString);
const encodeUnknownJson = Schema.encodeEffect(UnknownJsonString);
const encodeEnvelopeJson = Schema.encodeEffect(Schema.fromJsonString(PortabilityArchiveEnvelope));
const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

function makePortabilityError(reason: PortabilityErrorReason, message: string): PortabilityError {
  return new PortabilityError({ reason, message, retryable: false });
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function decodeStrictBase64(value: string): Uint8Array | undefined {
  if (value.length === 0 || !BASE64_OR_URL_PATTERN.test(value)) {
    return undefined;
  }
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  if (normalized.length % 4 === 1) {
    return undefined;
  }
  const padded =
    normalized.length % 4 === 0 ? normalized : normalized + "=".repeat(4 - (normalized.length % 4));
  const decoded = Buffer.from(padded, "base64");
  if (decoded.byteLength === 0 || decoded.toString("base64") !== padded) {
    return undefined;
  }
  return decoded;
}

function validateKdfCostParameters(kdf: {
  readonly algorithm: unknown;
  readonly costN: unknown;
  readonly blockSizeR: unknown;
  readonly parallelizationP: unknown;
  readonly keyLengthBytes: unknown;
}): Effect.Effect<void, PortabilityError> {
  if (kdf.algorithm !== "scrypt") {
    return Effect.fail(makePortabilityError("invalid_archive", "Unsupported KDF algorithm."));
  }
  if (typeof kdf.costN !== "number" || !Number.isSafeInteger(kdf.costN)) {
    return Effect.fail(makePortabilityError("invalid_archive", "Invalid scrypt cost parameter N."));
  }
  if (kdf.costN > T3_ACCOUNTS_KDF_MAX_N) {
    return Effect.fail(
      makePortabilityError("limit_exceeded", "Archive scrypt cost N exceeds allowed limit."),
    );
  }
  if (kdf.costN < T3_ACCOUNTS_KDF_MIN_N || (kdf.costN & (kdf.costN - 1)) !== 0) {
    return Effect.fail(
      makePortabilityError(
        "invalid_archive",
        "Archive scrypt cost N must be a power of two within bounds.",
      ),
    );
  }

  if (typeof kdf.blockSizeR !== "number" || !Number.isSafeInteger(kdf.blockSizeR)) {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Invalid scrypt block size parameter r."),
    );
  }
  if (kdf.blockSizeR > T3_ACCOUNTS_KDF_MAX_R) {
    return Effect.fail(
      makePortabilityError("limit_exceeded", "Archive scrypt block size r exceeds allowed limit."),
    );
  }
  if (kdf.blockSizeR < 1) {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Invalid scrypt block size parameter r."),
    );
  }

  if (typeof kdf.parallelizationP !== "number" || !Number.isSafeInteger(kdf.parallelizationP)) {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Invalid scrypt parallelization parameter p."),
    );
  }
  if (kdf.parallelizationP > T3_ACCOUNTS_KDF_MAX_P) {
    return Effect.fail(
      makePortabilityError(
        "limit_exceeded",
        "Archive scrypt parallelization p exceeds allowed limit.",
      ),
    );
  }
  if (kdf.parallelizationP < 1) {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Invalid scrypt parallelization parameter p."),
    );
  }

  if (kdf.keyLengthBytes !== T3_ACCOUNTS_KDF_KEY_BYTES) {
    return Effect.fail(
      makePortabilityError("invalid_archive", "Invalid scrypt derived key length."),
    );
  }

  const contractMemoryBytes = 128 * kdf.costN * kdf.blockSizeR * kdf.parallelizationP;
  // OpenSSL EVP_PBE_scrypt enforces 128 * r * (N + p + 2) <= maxmem.
  const openSslMaxMemBytes = 128 * kdf.blockSizeR * (kdf.costN + kdf.parallelizationP + 2);
  if (
    !Number.isSafeInteger(contractMemoryBytes) ||
    !Number.isSafeInteger(openSslMaxMemBytes) ||
    contractMemoryBytes > T3_ACCOUNTS_KDF_MAX_MEMORY_BYTES ||
    openSslMaxMemBytes > T3_ACCOUNTS_KDF_MAX_MEMORY_BYTES
  ) {
    return Effect.fail(
      makePortabilityError("limit_exceeded", "Archive scrypt memory budget exceeds allowed limit."),
    );
  }
  return Effect.void;
}

function validateKdfParamsObject(
  kdf: unknown,
): Effect.Effect<{ readonly saltBytes: Uint8Array }, PortabilityError> {
  if (!isPlainRecord(kdf)) {
    return Effect.fail(makePortabilityError("invalid_archive", "Archive KDF parameters missing."));
  }
  return validateKdfCostParameters({
    algorithm: kdf["algorithm"],
    costN: kdf["costN"],
    blockSizeR: kdf["blockSizeR"],
    parallelizationP: kdf["parallelizationP"],
    keyLengthBytes: kdf["keyLengthBytes"],
  }).pipe(
    Effect.flatMap(() => {
      const salt = kdf["salt"];
      if (typeof salt !== "string" || salt.length < 16 || salt.length > 128) {
        return Effect.fail(makePortabilityError("invalid_archive", "Archive KDF salt is invalid."));
      }
      const saltBytes = decodeStrictBase64(salt);
      if (
        saltBytes === undefined ||
        saltBytes.byteLength < MIN_SALT_BYTES ||
        saltBytes.byteLength > MAX_SALT_BYTES
      ) {
        return Effect.fail(makePortabilityError("invalid_archive", "Archive KDF salt is invalid."));
      }
      return Effect.succeed({ saltBytes });
    }),
  );
}

interface ValidatedHeaderResult {
  readonly header: PortabilityArchiveHeader;
  readonly saltBytes: Uint8Array;
  readonly ivBytes: Uint8Array;
  readonly authTagBytes: Uint8Array;
}

const validateRawHeader = Effect.fn("PortabilityArchiveCodec.validateHeader")(function* (
  rawHeader: unknown,
) {
  if (!isPlainRecord(rawHeader)) {
    return yield* makePortabilityError("invalid_archive", "Archive header is malformed.");
  }
  if (rawHeader["magic"] !== T3_ACCOUNTS_MAGIC) {
    return yield* makePortabilityError("invalid_archive", "Archive header magic is invalid.");
  }
  if (rawHeader["version"] !== T3_ACCOUNTS_FORMAT_VERSION) {
    return yield* typeof rawHeader["version"] === "number" && Number.isInteger(rawHeader["version"])
      ? makePortabilityError(
          "unsupported_version",
          `Unsupported archive format version ${rawHeader["version"]}.`,
        )
      : makePortabilityError("invalid_archive", "Archive format version is invalid.");
  }

  const ciphertextLength = rawHeader["ciphertextLength"];
  if (typeof ciphertextLength === "number" && ciphertextLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    return yield* makePortabilityError(
      "limit_exceeded",
      "Archive ciphertext length exceeds allowed limit.",
    );
  }
  if (
    typeof ciphertextLength !== "number" ||
    !Number.isSafeInteger(ciphertextLength) ||
    ciphertextLength <= 0
  ) {
    return yield* makePortabilityError("invalid_archive", "Archive ciphertext length is invalid.");
  }

  const { saltBytes } = yield* validateKdfParamsObject(rawHeader["kdf"]);

  const header = yield* Effect.try({
    try: () => decodeHeaderStrict(rawHeader, PORTABILITY_STRICT_PARSE_OPTIONS),
    catch: () => makePortabilityError("invalid_archive", "Archive header failed validation."),
  });

  const ivBytes = decodeStrictBase64(header.aead.iv);
  if (ivBytes === undefined || ivBytes.byteLength !== T3_ACCOUNTS_AEAD_IV_BYTES) {
    return yield* makePortabilityError("invalid_archive", "Archive AEAD IV is invalid.");
  }
  const authTagBytes = decodeStrictBase64(header.aead.authTag);
  if (authTagBytes === undefined || authTagBytes.byteLength !== T3_ACCOUNTS_AEAD_TAG_BYTES) {
    return yield* makePortabilityError("invalid_archive", "Archive AEAD authTag is invalid.");
  }

  return {
    header,
    saltBytes,
    ivBytes,
    authTagBytes,
  } satisfies ValidatedHeaderResult;
});

function canonicalizeKdf(kdf: PortabilityKdfParams) {
  return {
    algorithm: kdf.algorithm,
    blockSizeR: kdf.blockSizeR,
    costN: kdf.costN,
    keyLengthBytes: kdf.keyLengthBytes,
    parallelizationP: kdf.parallelizationP,
    salt: kdf.salt,
  };
}

/** Deterministic canonical JSON serialization of all authenticated header fields except authTag. */
export function buildHeaderAad(
  header: Omit<PortabilityArchiveHeader, "aead"> & {
    readonly aead: Omit<PortabilityAeadParams, "authTag">;
  },
): Uint8Array {
  const canonicalAad = {
    aead: {
      algorithm: header.aead.algorithm,
      iv: header.aead.iv,
    },
    ciphertextLength: header.ciphertextLength,
    kdf: canonicalizeKdf(header.kdf),
    magic: header.magic,
    version: header.version,
  };
  return Buffer.from(JSON.stringify(canonicalAad), "utf8");
}

/** Deterministic canonical JSON serialization of the full archive header for binary framing. */
export function serializeCanonicalHeader(header: PortabilityArchiveHeader): Uint8Array {
  const canonicalHeader = {
    aead: {
      algorithm: header.aead.algorithm,
      authTag: header.aead.authTag,
      iv: header.aead.iv,
    },
    ciphertextLength: header.ciphertextLength,
    kdf: canonicalizeKdf(header.kdf),
    magic: header.magic,
    version: header.version,
  };
  return Buffer.from(JSON.stringify(canonicalHeader), "utf8");
}

/** Computes the lowercase SHA-256 hex ArchiveDigest over exact `.t3accounts` archive bytes. */
export function computeArchiveDigest(archiveBytes: Uint8Array): ArchiveDigest {
  const hex = NodeCrypto.createHash("sha256").update(archiveBytes).digest("hex");
  return ArchiveDigest.make(hex);
}

/** Encodes a validated `PortabilityArchiveEnvelope` into canonical `.t3accounts` binary framing. */
export const encodeArchiveBytes = Effect.fn("PortabilityArchiveCodec.encodeArchiveBytes")(
  function* (envelope: PortabilityArchiveEnvelope) {
    if (!isPlainRecord(envelope)) {
      return yield* makePortabilityError("invalid_archive", "Archive envelope is malformed.");
    }
    const { header } = yield* validateRawHeader(envelope.header);

    if (typeof envelope.ciphertext !== "string") {
      return yield* makePortabilityError("invalid_archive", "Archive ciphertext is missing.");
    }
    if (envelope.ciphertext.length > MAX_ARCHIVE_BASE64_CHARS) {
      return yield* makePortabilityError(
        "limit_exceeded",
        "Archive ciphertext exceeds allowed size limit.",
      );
    }

    const ciphertextBytes = decodeStrictBase64(envelope.ciphertext);
    if (ciphertextBytes === undefined) {
      return yield* makePortabilityError("invalid_archive", "Archive ciphertext is invalid.");
    }
    if (ciphertextBytes.byteLength !== header.ciphertextLength) {
      return yield* makePortabilityError(
        "invalid_archive",
        "Archive ciphertext length does not match header.",
      );
    }

    yield* Effect.try({
      try: () => decodeEnvelopeStrict(envelope, PORTABILITY_STRICT_PARSE_OPTIONS),
      catch: () => makePortabilityError("invalid_archive", "Archive envelope failed validation."),
    });

    const headerBytes = serializeCanonicalHeader(header);
    if (headerBytes.byteLength > T3_ACCOUNTS_MAX_HEADER_BYTES) {
      return yield* makePortabilityError(
        "limit_exceeded",
        "Archive header exceeds maximum allowed byte size.",
      );
    }

    const totalLength =
      T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + headerBytes.byteLength + ciphertextBytes.byteLength;
    if (totalLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
      return yield* makePortabilityError(
        "limit_exceeded",
        "Archive exceeds maximum allowed byte size.",
      );
    }

    const out = Buffer.allocUnsafe(totalLength);
    MAGIC_BYTES.copy(out, 0);
    out.writeUInt32BE(header.version, MAGIC_BYTES.byteLength);
    out.writeUInt32BE(headerBytes.byteLength, MAGIC_BYTES.byteLength + 4);
    Buffer.from(headerBytes).copy(out, T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES);
    Buffer.from(ciphertextBytes).copy(
      out,
      T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + headerBytes.byteLength,
    );
    return out;
  },
);

/**
 * Parses and validates `.t3accounts` binary framing before any expensive key derivation:
 * enforces total byte cap, magic, version, header length cap, KDF bounds, and ciphertext length.
 */
export const decodeArchiveBytes = Effect.fn("PortabilityArchiveCodec.decodeArchiveBytes")(
  function* (bytes: Uint8Array) {
    if (!(bytes instanceof Uint8Array)) {
      return yield* makePortabilityError("invalid_archive", "Archive input must be binary bytes.");
    }
    if (bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
      return yield* makePortabilityError(
        "limit_exceeded",
        "Archive exceeds maximum allowed byte size.",
      );
    }
    if (bytes.byteLength < T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES) {
      return yield* makePortabilityError("invalid_archive", "Archive is truncated or malformed.");
    }

    const magicSlice = bytes.subarray(0, MAGIC_BYTES.byteLength);
    if (!NodeCrypto.timingSafeEqual(magicSlice, MAGIC_BYTES)) {
      return yield* makePortabilityError("invalid_archive", "Archive header magic is invalid.");
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const preambleVersion = view.getUint32(MAGIC_BYTES.byteLength, false);
    if (preambleVersion !== T3_ACCOUNTS_FORMAT_VERSION) {
      return yield* makePortabilityError(
        "unsupported_version",
        `Unsupported archive format version ${preambleVersion}.`,
      );
    }

    const headerLength = view.getUint32(MAGIC_BYTES.byteLength + 4, false);
    if (headerLength === 0) {
      return yield* makePortabilityError("invalid_archive", "Archive header length is invalid.");
    }
    if (headerLength > T3_ACCOUNTS_MAX_HEADER_BYTES) {
      return yield* makePortabilityError(
        "limit_exceeded",
        "Archive header exceeds maximum allowed byte size.",
      );
    }
    if (T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + headerLength >= bytes.byteLength) {
      return yield* makePortabilityError("invalid_archive", "Archive is truncated or malformed.");
    }

    const headerSlice = bytes.subarray(
      T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES,
      T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + headerLength,
    );
    const headerJson = yield* Effect.try({
      try: () => utf8FatalDecoder.decode(headerSlice),
      catch: () => makePortabilityError("invalid_archive", "Archive header is not valid UTF-8."),
    });
    const rawHeader = yield* decodeUnknownJson(headerJson).pipe(
      Effect.mapError(() =>
        makePortabilityError("invalid_archive", "Archive header is not valid JSON."),
      ),
    );

    const validatedHeader = yield* validateRawHeader(rawHeader);
    const ciphertext = bytes.subarray(T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + headerLength);
    if (ciphertext.byteLength !== validatedHeader.header.ciphertextLength) {
      return yield* makePortabilityError(
        "invalid_archive",
        "Archive ciphertext length does not match header.",
      );
    }

    const envelope = yield* Effect.try({
      try: () =>
        decodeEnvelopeStrict(
          {
            header: validatedHeader.header,
            ciphertext: Buffer.from(ciphertext).toString("base64"),
          },
          PORTABILITY_STRICT_PARSE_OPTIONS,
        ),
      catch: () => makePortabilityError("invalid_archive", "Archive envelope failed validation."),
    });

    return {
      header: validatedHeader.header,
      ciphertext,
      envelope,
    } satisfies DecodedArchiveFrame;
  },
);

/** Encodes a validated `PortabilityArchiveEnvelope` as JSON after checking framing and size limits. */
export const encodeArchiveEnvelopeJson = Effect.fn(
  "PortabilityArchiveCodec.encodeArchiveEnvelopeJson",
)(function* (envelope: PortabilityArchiveEnvelope) {
  // Reuses binary framing validation so JSON envelopes enforce identical header and byte caps.
  yield* encodeArchiveBytes(envelope);
  return yield* encodeEnvelopeJson(envelope).pipe(
    Effect.mapError(() =>
      makePortabilityError("invalid_archive", "Archive envelope could not be encoded."),
    ),
  );
});

/** Parses and validates an envelope JSON string or object without performing key derivation. */
export const decodeArchiveEnvelopeJson = Effect.fn(
  "PortabilityArchiveCodec.decodeArchiveEnvelopeJson",
)(function* (input: PortabilityArchiveEnvelope | string | Uint8Array) {
  let rawEnvelope: unknown;
  if (typeof input === "string") {
    if (Buffer.byteLength(input, "utf8") > MAX_ENVELOPE_JSON_BYTES) {
      return yield* makePortabilityError(
        "limit_exceeded",
        "Archive envelope JSON exceeds maximum allowed byte size.",
      );
    }
    rawEnvelope = yield* decodeUnknownJson(input).pipe(
      Effect.mapError(() =>
        makePortabilityError("invalid_archive", "Archive envelope is not valid JSON."),
      ),
    );
  } else if (input instanceof Uint8Array) {
    if (input.byteLength > MAX_ENVELOPE_JSON_BYTES) {
      return yield* makePortabilityError(
        "limit_exceeded",
        "Archive envelope JSON exceeds maximum allowed byte size.",
      );
    }
    const envelopeJson = yield* Effect.try({
      try: () => utf8FatalDecoder.decode(input),
      catch: () => makePortabilityError("invalid_archive", "Archive envelope is not valid UTF-8."),
    });
    rawEnvelope = yield* decodeUnknownJson(envelopeJson).pipe(
      Effect.mapError(() =>
        makePortabilityError("invalid_archive", "Archive envelope is not valid JSON."),
      ),
    );
  } else {
    rawEnvelope = input;
  }

  if (!isPlainRecord(rawEnvelope)) {
    return yield* makePortabilityError("invalid_archive", "Archive envelope is malformed.");
  }
  const validatedHeader = yield* validateRawHeader(rawEnvelope["header"]);
  const ciphertext = rawEnvelope["ciphertext"];
  if (typeof ciphertext !== "string") {
    return yield* makePortabilityError("invalid_archive", "Archive ciphertext is missing.");
  }
  if (ciphertext.length > MAX_ARCHIVE_BASE64_CHARS) {
    return yield* makePortabilityError(
      "limit_exceeded",
      "Archive ciphertext exceeds allowed size limit.",
    );
  }
  const ciphertextBytes = decodeStrictBase64(ciphertext);
  if (ciphertextBytes === undefined) {
    return yield* makePortabilityError("invalid_archive", "Archive ciphertext is invalid.");
  }
  if (ciphertextBytes.byteLength !== validatedHeader.header.ciphertextLength) {
    return yield* makePortabilityError(
      "invalid_archive",
      "Archive ciphertext length does not match header.",
    );
  }

  const envelope = yield* Effect.try({
    try: () => decodeEnvelopeStrict(rawEnvelope, PORTABILITY_STRICT_PARSE_OPTIONS),
    catch: () => makePortabilityError("invalid_archive", "Archive envelope failed validation."),
  });

  // Enforce the exact binary header and total archive byte ceilings for JSON envelopes too.
  yield* encodeArchiveBytes(envelope);
  return envelope;
});

function extractValidatedPassword(
  password: PortabilitySecretPassword,
): Effect.Effect<string, PortabilityError> {
  const raw = Redacted.value(password);
  if (typeof raw !== "string") {
    return Effect.fail(makePortabilityError("invalid_archive", "Archive password is invalid."));
  }
  if (raw.length > T3_ACCOUNTS_MAX_PASSWORD_LENGTH) {
    return Effect.fail(
      makePortabilityError(
        "limit_exceeded",
        "Archive password exceeds the maximum allowed length.",
      ),
    );
  }
  if (raw.trim().length < T3_ACCOUNTS_MIN_PASSWORD_LENGTH) {
    return Effect.fail(
      makePortabilityError(
        "invalid_archive",
        "Archive password does not meet the minimum length requirement.",
      ),
    );
  }
  return Effect.succeed(raw);
}

const validateRawPayloadBounds = Effect.fn("PortabilityArchiveCodec.validatePayloadBounds")(
  function* (rawPayload: unknown) {
    if (!isPlainRecord(rawPayload)) {
      return yield* makePortabilityError("invalid_archive", "Archive payload is malformed.");
    }
    if (rawPayload["version"] !== T3_ACCOUNTS_FORMAT_VERSION) {
      return yield* typeof rawPayload["version"] === "number" &&
      Number.isInteger(rawPayload["version"])
        ? makePortabilityError(
            "unsupported_version",
            `Unsupported archive payload version ${rawPayload["version"]}.`,
          )
        : makePortabilityError("invalid_archive", "Archive payload version is invalid.");
    }

    const entries = rawPayload["entries"];
    if (!Array.isArray(entries)) {
      return yield* makePortabilityError("invalid_archive", "Archive payload entries are missing.");
    }
    if (entries.length > T3_ACCOUNTS_MAX_ENTRIES) {
      return yield* makePortabilityError(
        "limit_exceeded",
        "Archive entry count exceeds maximum allowed entries.",
      );
    }
    for (const entry of entries) {
      const encodedEntryJson = yield* encodeUnknownJson(entry).pipe(
        Effect.mapError(() =>
          makePortabilityError("invalid_archive", "Archive entry is not JSON-serializable."),
        ),
      );
      if (Buffer.byteLength(encodedEntryJson, "utf8") > T3_ACCOUNTS_MAX_ENTRY_BYTES) {
        return yield* makePortabilityError(
          "limit_exceeded",
          "Archive entry exceeds maximum allowed byte size.",
        );
      }
    }

    const decoded = yield* Effect.try({
      try: () => decodePayloadStrict(rawPayload, PORTABILITY_STRICT_PARSE_OPTIONS),
      catch: () => makePortabilityError("invalid_archive", "Archive payload failed validation."),
    });
    return decoded;
  },
);

const defaultDeriveKey: ScryptDeriveKeyFn = Effect.fn("PortabilityArchiveCodec.deriveKey")(
  function* (input) {
    return yield* Effect.callback<Buffer, PortabilityError>((resume) => {
      try {
        NodeCrypto.scrypt(
          input.passwordBytes,
          input.saltBytes,
          input.keyLengthBytes,
          {
            N: input.costN,
            r: input.blockSizeR,
            p: input.parallelizationP,
            maxmem: T3_ACCOUNTS_KDF_MAX_MEMORY_BYTES,
          },
          (error, derivedKey) => {
            if (error) {
              resume(
                Effect.fail(
                  makePortabilityError(
                    "invalid_archive",
                    "Key derivation failed for the archive parameters.",
                  ),
                ),
              );
              return;
            }
            resume(Effect.succeed(derivedKey));
          },
        );
      } catch {
        resume(
          Effect.fail(
            makePortabilityError(
              "invalid_archive",
              "Key derivation failed for the archive parameters.",
            ),
          ),
        );
      }
    });
  },
);

export class PortabilityArchiveCodec extends Context.Service<
  PortabilityArchiveCodec,
  {
    readonly encrypt: (input: {
      readonly payload: PortabilityArchivePayload;
      readonly password: PortabilitySecretPassword;
      readonly options?: EncryptArchiveOptions;
    }) => Effect.Effect<EncryptedArchiveResult, PortabilityError>;
    readonly decrypt: (input: {
      readonly archiveBytes: Uint8Array;
      readonly password: PortabilitySecretPassword;
    }) => Effect.Effect<DecryptedArchiveResult, PortabilityError>;
    readonly decryptEnvelope: (input: {
      readonly envelope: PortabilityArchiveEnvelope | string | Uint8Array;
      readonly password: PortabilitySecretPassword;
    }) => Effect.Effect<DecryptedArchiveResult, PortabilityError>;
  }
>()("t3/provider/portability/archiveCodec/PortabilityArchiveCodec") {}

/** Builds `PortabilityArchiveCodec` with a bounded KDF concurrency semaphore. */
export const makePortabilityArchiveCodec = Effect.fn("PortabilityArchiveCodec.make")(
  function* (options?: { readonly deriveKey?: ScryptDeriveKeyFn }) {
    const semaphore = yield* Semaphore.make(T3_ACCOUNTS_MAX_CONCURRENT_OPERATIONS);
    const deriveKey = options?.deriveKey ?? defaultDeriveKey;

    const decryptValidatedFrame = Effect.fn("PortabilityArchiveCodec.decryptFrame")(function* (
      frame: DecodedArchiveFrame,
      rawPassword: string,
    ) {
      const validatedHeader = yield* validateRawHeader(frame.header);
      const { header, saltBytes, ivBytes, authTagBytes } = validatedHeader;
      const aadBytes = buildHeaderAad(header);

      const plaintextBytes = yield* semaphore.withPermits(1)(
        Effect.acquireUseRelease(
          Effect.sync(() => Buffer.from(rawPassword, "utf8")),
          (passwordBuffer) =>
            Effect.acquireUseRelease(
              deriveKey({
                passwordBytes: passwordBuffer,
                saltBytes,
                costN: header.kdf.costN,
                blockSizeR: header.kdf.blockSizeR,
                parallelizationP: header.kdf.parallelizationP,
                keyLengthBytes: header.kdf.keyLengthBytes,
              }),
              (keyBuffer) =>
                Effect.try({
                  try: () => {
                    const decipher = NodeCrypto.createDecipheriv(
                      "aes-256-gcm",
                      keyBuffer,
                      ivBytes,
                      {
                        authTagLength: T3_ACCOUNTS_AEAD_TAG_BYTES,
                      },
                    );
                    decipher.setAAD(aadBytes);
                    decipher.setAuthTag(authTagBytes);
                    const first = decipher.update(frame.ciphertext);
                    const last = decipher.final();
                    const combined = Buffer.concat([first, last]);
                    first.fill(0);
                    last.fill(0);
                    return combined;
                  },
                  catch: () =>
                    makePortabilityError(
                      "wrong_password_or_tampered",
                      "Archive decryption failed: wrong password or archive contents were modified.",
                    ),
                }),
              (keyBuffer) =>
                Effect.sync(() => {
                  keyBuffer.fill(0);
                }),
            ),
          (passwordBuffer) =>
            Effect.sync(() => {
              passwordBuffer.fill(0);
            }),
        ),
      );

      const payload = yield* Effect.acquireUseRelease(
        Effect.succeed(plaintextBytes),
        (buffer) =>
          Effect.gen(function* () {
            const payloadJson = yield* Effect.try({
              try: () => utf8FatalDecoder.decode(buffer),
              catch: () =>
                makePortabilityError("invalid_archive", "Decrypted archive payload is invalid."),
            });
            const rawPayload = yield* decodeUnknownJson(payloadJson).pipe(
              Effect.mapError(() =>
                makePortabilityError("invalid_archive", "Decrypted archive payload is invalid."),
              ),
            );
            return yield* validateRawPayloadBounds(rawPayload);
          }),
        (buffer) =>
          Effect.sync(() => {
            buffer.fill(0);
          }),
      );

      return {
        header,
        payload,
      };
    });

    const encrypt: PortabilityArchiveCodec["Service"]["encrypt"] = Effect.fn(
      "PortabilityArchiveCodec.encrypt",
    )(function* (input) {
      const rawPassword = yield* extractValidatedPassword(input.password);
      const profile = input.options?.kdfProfile ?? T3_ACCOUNTS_FROZEN_V1_KDF_PROFILE;
      yield* validateKdfCostParameters(profile);

      const validatedPayload = yield* validateRawPayloadBounds(input.payload);
      const encodedPayload = yield* Effect.try({
        try: () => encodePayloadSync(validatedPayload),
        catch: () =>
          makePortabilityError("invalid_archive", "Archive payload could not be encoded."),
      });

      if (encodedPayload.entries.length > T3_ACCOUNTS_MAX_ENTRIES) {
        return yield* makePortabilityError(
          "limit_exceeded",
          "Archive entry count exceeds maximum allowed entries.",
        );
      }
      for (const entry of encodedPayload.entries) {
        const encodedEntryJson = yield* encodeUnknownJson(entry).pipe(
          Effect.mapError(() =>
            makePortabilityError("invalid_archive", "Archive entry could not be encoded."),
          ),
        );
        if (Buffer.byteLength(encodedEntryJson, "utf8") > T3_ACCOUNTS_MAX_ENTRY_BYTES) {
          return yield* makePortabilityError(
            "limit_exceeded",
            "Archive entry exceeds maximum allowed byte size.",
          );
        }
      }

      const encodedPayloadJson = yield* encodeUnknownJson(encodedPayload).pipe(
        Effect.mapError(() =>
          makePortabilityError("invalid_archive", "Archive payload could not be encoded."),
        ),
      );
      const plaintextBuffer = Buffer.from(encodedPayloadJson, "utf8");
      const ciphertextLength = plaintextBuffer.byteLength;
      if (ciphertextLength === 0 || ciphertextLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
        plaintextBuffer.fill(0);
        return yield* makePortabilityError(
          "limit_exceeded",
          "Archive payload exceeds maximum allowed byte size.",
        );
      }

      const saltBytes = NodeCrypto.randomBytes(T3_ACCOUNTS_ARCHIVE_SALT_BYTES);
      const ivBytes = NodeCrypto.randomBytes(T3_ACCOUNTS_AEAD_IV_BYTES);
      const saltB64 = saltBytes.toString("base64");
      const ivB64 = ivBytes.toString("base64");

      const kdfParams: PortabilityKdfParams = {
        algorithm: profile.algorithm,
        costN: profile.costN,
        blockSizeR: profile.blockSizeR,
        parallelizationP: profile.parallelizationP,
        keyLengthBytes: profile.keyLengthBytes,
        salt: saltB64,
      };

      const estimatedHeaderLength = serializeCanonicalHeader({
        magic: T3_ACCOUNTS_MAGIC,
        version: T3_ACCOUNTS_FORMAT_VERSION,
        kdf: kdfParams,
        aead: {
          algorithm: "aes-256-gcm",
          iv: ivB64,
          authTag: "A".repeat(24),
        },
        ciphertextLength,
      }).byteLength;

      if (
        estimatedHeaderLength > T3_ACCOUNTS_MAX_HEADER_BYTES ||
        T3_ACCOUNTS_ARCHIVE_PREAMBLE_BYTES + estimatedHeaderLength + ciphertextLength >
          T3_ACCOUNTS_MAX_ARCHIVE_BYTES
      ) {
        plaintextBuffer.fill(0);
        return yield* makePortabilityError(
          "limit_exceeded",
          "Archive exceeds maximum allowed byte size.",
        );
      }

      const aadBytes = buildHeaderAad({
        magic: T3_ACCOUNTS_MAGIC,
        version: T3_ACCOUNTS_FORMAT_VERSION,
        kdf: kdfParams,
        aead: {
          algorithm: "aes-256-gcm",
          iv: ivB64,
        },
        ciphertextLength,
      });

      const encrypted = yield* Effect.ensuring(
        semaphore.withPermits(1)(
          Effect.acquireUseRelease(
            Effect.sync(() => Buffer.from(rawPassword, "utf8")),
            (passwordBuffer) =>
              Effect.acquireUseRelease(
                deriveKey({
                  passwordBytes: passwordBuffer,
                  saltBytes,
                  costN: profile.costN,
                  blockSizeR: profile.blockSizeR,
                  parallelizationP: profile.parallelizationP,
                  keyLengthBytes: profile.keyLengthBytes,
                }),
                (keyBuffer) =>
                  Effect.try({
                    try: () => {
                      const cipher = NodeCrypto.createCipheriv("aes-256-gcm", keyBuffer, ivBytes, {
                        authTagLength: T3_ACCOUNTS_AEAD_TAG_BYTES,
                      });
                      cipher.setAAD(aadBytes);
                      const first = cipher.update(plaintextBuffer);
                      const last = cipher.final();
                      const authTag = cipher.getAuthTag();
                      const ciphertextBytes = Buffer.concat([first, last]);
                      first.fill(0);
                      last.fill(0);
                      return { ciphertextBytes, authTag };
                    },
                    catch: () =>
                      makePortabilityError("invalid_archive", "Archive encryption failed."),
                  }),
                (keyBuffer) =>
                  Effect.sync(() => {
                    keyBuffer.fill(0);
                  }),
              ),
            (passwordBuffer) =>
              Effect.sync(() => {
                passwordBuffer.fill(0);
              }),
          ),
        ),
        Effect.sync(() => {
          plaintextBuffer.fill(0);
        }),
      );

      const header = yield* Effect.try({
        try: () =>
          decodeHeaderStrict(
            {
              magic: T3_ACCOUNTS_MAGIC,
              version: T3_ACCOUNTS_FORMAT_VERSION,
              kdf: kdfParams,
              aead: {
                algorithm: "aes-256-gcm",
                iv: ivB64,
                authTag: encrypted.authTag.toString("base64"),
              },
              ciphertextLength: encrypted.ciphertextBytes.byteLength,
            },
            PORTABILITY_STRICT_PARSE_OPTIONS,
          ),
        catch: () => makePortabilityError("invalid_archive", "Archive header encoding failed."),
      });

      const envelope = yield* Effect.try({
        try: () =>
          decodeEnvelopeStrict(
            {
              header,
              ciphertext: encrypted.ciphertextBytes.toString("base64"),
            },
            PORTABILITY_STRICT_PARSE_OPTIONS,
          ),
        catch: () => makePortabilityError("invalid_archive", "Archive envelope encoding failed."),
      });

      const archiveBytes = yield* encodeArchiveBytes(envelope);
      const digest = computeArchiveDigest(archiveBytes);
      return {
        archiveBytes,
        envelope,
        header,
        digest,
      } satisfies EncryptedArchiveResult;
    });

    const decrypt: PortabilityArchiveCodec["Service"]["decrypt"] = Effect.fn(
      "PortabilityArchiveCodec.decrypt",
    )(function* (input) {
      const rawPassword = yield* extractValidatedPassword(input.password);
      const frame = yield* decodeArchiveBytes(input.archiveBytes);
      const digest = computeArchiveDigest(input.archiveBytes);
      const decrypted = yield* decryptValidatedFrame(frame, rawPassword);
      return {
        header: decrypted.header,
        payload: decrypted.payload,
        digest,
      } satisfies DecryptedArchiveResult;
    });

    const decryptEnvelope: PortabilityArchiveCodec["Service"]["decryptEnvelope"] = Effect.fn(
      "PortabilityArchiveCodec.decryptEnvelope",
    )(function* (input) {
      const rawPassword = yield* extractValidatedPassword(input.password);
      const envelope = yield* decodeArchiveEnvelopeJson(input.envelope);
      const archiveBytes = yield* encodeArchiveBytes(envelope);
      const frame = yield* decodeArchiveBytes(archiveBytes);
      const digest = computeArchiveDigest(archiveBytes);
      const decrypted = yield* decryptValidatedFrame(frame, rawPassword);
      return {
        header: decrypted.header,
        payload: decrypted.payload,
        digest,
      } satisfies DecryptedArchiveResult;
    });

    return PortabilityArchiveCodec.of({
      encrypt,
      decrypt,
      decryptEnvelope,
    });
  },
);

export const layer = Layer.effect(PortabilityArchiveCodec, makePortabilityArchiveCodec());
