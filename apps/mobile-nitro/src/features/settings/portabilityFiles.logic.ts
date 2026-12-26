import { environmentEndpointUrl } from "@t3tools/client-runtime/environment";
import type { PreparedConnection } from "@t3tools/client-runtime/connection";
import type { RemoteEnvironmentAuthorization } from "@t3tools/client-runtime/authorization";
import type { ManagedRelay } from "@t3tools/client-runtime/relay";
import {
  T3_ACCOUNTS_FILE_EXTENSION,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  type PortabilityOperationId,
} from "@t3tools/contracts/providerPortability";
import type { AttachmentPickerOptions, AttachmentPickResult } from "app-t3uikit";
import * as Base64 from "effect/encoding/Base64";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { msg } from "gt-i18n";

import { m as mNow, type MessageResolver } from "../../i18n/messages.ts";

export { T3_ACCOUNTS_FILE_EXTENSION, T3_ACCOUNTS_MAX_ARCHIVE_BYTES };

export class PortabilityFileError extends Schema.TaggedError<PortabilityFileError>()(
  "PortabilityFileError",
  {
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Unknown),
  },
) {}

export interface PickedPortabilityArchive {
  readonly name: string;
  readonly bytes: Uint8Array;
  readonly base64: string;
  readonly byteLength: number;
}

export interface SavePortabilityArchiveResult {
  readonly fileName: string;
  readonly saved: boolean;
  readonly cancelled: boolean;
}

export interface PortabilityFilesDeps {
  readonly pickDocuments: (options: AttachmentPickerOptions) => Promise<AttachmentPickResult>;
  readonly readCacheFileBytes: (path: string) => Promise<ArrayBuffer>;
  readonly removeCacheFiles: (path: string) => Promise<void>;
  readonly shareFile: (bytes: Uint8Array, fileName: string) => Promise<boolean>;
}

export type FetchLike = (
  input: string,
  init?: {
    readonly method?: string;
    readonly headers?: Readonly<Record<string, string>>;
    readonly credentials?: "include" | "omit" | "same-origin";
  },
) => Promise<Response>;

const DEFAULT_ARCHIVE_FILE_BASENAME = "t3code-provider-accounts";

export function defaultPortabilityPickerOptions(): AttachmentPickerOptions {
  return {
    selectionLimit: 1,
    includeVideos: false,
    maxImageBytes: T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
    maxImageEdge: 1,
    imageMimeTypes: [],
    maxVideoBytes: 0,
    shutterLabel: "",
    recordingLabel: "",
    startVideoLabel: "",
    stopVideoLabel: "",
  };
}

export function isValidT3AccountsFileName(fileName: string): boolean {
  const trimmed = fileName.trim();
  return (
    trimmed.length > T3_ACCOUNTS_FILE_EXTENSION.length &&
    trimmed.toLowerCase().endsWith(T3_ACCOUNTS_FILE_EXTENSION)
  );
}

export function buildPortabilityExportFileName(label?: string): string {
  const raw = (label ?? "")
    .trim()
    .replaceAll(/[\\/]/g, "-")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  const withoutExt = raw.toLowerCase().endsWith(T3_ACCOUNTS_FILE_EXTENSION)
    ? raw.slice(0, -T3_ACCOUNTS_FILE_EXTENSION.length)
    : raw;
  const stem = withoutExt.length > 0 ? withoutExt.slice(0, 64) : DEFAULT_ARCHIVE_FILE_BASENAME;
  return `${stem}${T3_ACCOUNTS_FILE_EXTENSION}`;
}

export function encodeArchiveBytesBase64(bytes: Uint8Array): string {
  return Base64.encode(bytes);
}

export function decodeArchiveBytesBase64(base64: string): Uint8Array {
  const decoded = Base64.decode(base64);
  if (Result.isFailure(decoded)) {
    throw new Error(mNow(msg("The archive payload could not be decoded.")));
  }
  return decoded.success;
}

async function cleanupPickedAttachments(
  attachments: AttachmentPickResult["attachments"],
  removeCacheFiles: PortabilityFilesDeps["removeCacheFiles"],
): Promise<void> {
  await Promise.allSettled(
    attachments.flatMap((attachment) => [
      removeCacheFiles(attachment.path),
      ...(attachment.thumbnailPath !== "" ? [removeCacheFiles(attachment.thumbnailPath)] : []),
    ]),
  );
}

/**
 * Picks a single encrypted `.t3accounts` archive via Nitro's native document picker, enforces the
 * extension and 8 MiB bound in JS (native `pickDocuments` does not filter by extension), and
 * always deletes copied cache files before returning.
 */
export async function pickPortabilityArchiveFileWithDeps(
  deps: PortabilityFilesDeps,
  resolve: MessageResolver = mNow,
): Promise<PickedPortabilityArchive | null> {
  const result = await deps.pickDocuments(defaultPortabilityPickerOptions());
  try {
    if (result.attachments.length === 0 && result.failedNames.length === 0) {
      return null;
    }
    if (result.failedNames.length > 0 && result.attachments.length === 0) {
      throw new Error(
        resolve(
          msg`Could not read '${{ name: result.failedNames[0]! }}'. Choose a valid .t3accounts file.`,
        ),
      );
    }
    if (result.attachments.length > 1) {
      throw new Error(resolve(msg("Select one .t3accounts archive file at a time.")));
    }
    const picked = result.attachments[0]!;
    if (!isValidT3AccountsFileName(picked.name)) {
      throw new Error(
        resolve(msg`Select a .t3accounts file instead of '${{ name: picked.name }}'.`),
      );
    }
    if (picked.sizeBytes <= 0) {
      throw new Error(resolve(msg("The selected .t3accounts archive is empty.")));
    }
    if (picked.sizeBytes > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
      throw new Error(
        resolve(msg`The selected archive exceeds the 8 MiB limit (${{ name: picked.name }}).`),
      );
    }
    const buffer = await deps.readCacheFileBytes(picked.path);
    const bytes = new Uint8Array(buffer);
    if (bytes.byteLength === 0) {
      throw new Error(resolve(msg("The selected .t3accounts archive is empty.")));
    }
    if (bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
      throw new Error(
        resolve(msg`The selected archive exceeds the 8 MiB limit (${{ name: picked.name }}).`),
      );
    }
    return {
      name: picked.name,
      bytes,
      base64: encodeArchiveBytesBase64(bytes),
      byteLength: bytes.byteLength,
    };
  } finally {
    await cleanupPickedAttachments(result.attachments, deps.removeCacheFiles);
  }
}

/**
 * Exports encrypted `.t3accounts` bytes via Nitro's native share/Save-to-Files sheet, enforcing
 * the 8 MiB cap and `.t3accounts` filename normalization.
 */
export async function savePortabilityArchiveFileWithDeps(
  input: {
    readonly fileName?: string;
    readonly bytes: Uint8Array;
  },
  deps: PortabilityFilesDeps,
  resolve: MessageResolver = mNow,
): Promise<SavePortabilityArchiveResult> {
  if (input.bytes.byteLength === 0) {
    throw new Error(resolve(msg("Cannot export an empty archive.")));
  }
  if (input.bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    throw new Error(resolve(msg("The exported archive exceeds the 8 MiB size limit.")));
  }
  const fileName = buildPortabilityExportFileName(input.fileName);
  const shared = await deps.shareFile(input.bytes, fileName);
  return {
    fileName,
    saved: shared,
    cancelled: !shared,
  };
}

export function buildPortabilityExportDownloadUrl(
  httpBaseUrl: string,
  operationId: PortabilityOperationId,
): string {
  return environmentEndpointUrl(
    httpBaseUrl,
    `/api/provider-portability/exports/${encodeURIComponent(operationId)}`,
  );
}

export const fetchAuthenticatedPortabilityExport = Effect.fn(
  "mobileNitro.portability.fetchAuthenticatedExport",
)(function* (input: {
  readonly prepared: Pick<
    PreparedConnection,
    "environmentId" | "httpBaseUrl" | "httpAuthorization" | "target"
  >;
  readonly operationId: PortabilityOperationId;
  readonly signer: Option.Option<ManagedRelay.ManagedRelayDpopSigner["Service"]>;
  readonly remoteAuthorization: Option.Option<
    RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization["Service"]
  >;
  readonly fetchFn: FetchLike;
}): Effect.fn.Return<Uint8Array, PortabilityFileError> {
  let httpBaseUrl = input.prepared.httpBaseUrl;
  let authorization = input.prepared.httpAuthorization;
  let rejectedAccessToken: string | undefined;

  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (authorization?._tag === "Dpop") {
      if (Option.isNone(input.remoteAuthorization)) {
        return yield* new PortabilityFileError({
          message: mNow(msg("No relay authorization service is available for archive download.")),
        });
      }
      if (authorization.directConnection !== undefined) {
        authorization = yield* input.remoteAuthorization.value
          .authorizeDirectDpopHttp(authorization.directConnection, rejectedAccessToken)
          .pipe(
            Effect.mapError(
              (cause) =>
                new PortabilityFileError({
                  message:
                    cause instanceof Error
                      ? cause.message
                      : mNow(msg("Could not authorize archive download.")),
                  cause,
                }),
            ),
          );
      } else {
        const renewed = yield* input.remoteAuthorization.value
          .authorizeDpopHttp({
            expectedEnvironmentId: input.prepared.environmentId,
            ...(rejectedAccessToken === undefined ? {} : { rejectedAccessToken }),
            ...(input.prepared.target._tag === "RelayConnectionTarget"
              ? {}
              : { directHttpBaseUrl: httpBaseUrl }),
          })
          .pipe(
            Effect.mapError(
              (cause) =>
                new PortabilityFileError({
                  message:
                    cause instanceof Error
                      ? cause.message
                      : mNow(msg("Could not authorize archive download.")),
                  cause,
                }),
            ),
          );
        if (input.prepared.target._tag === "RelayConnectionTarget") {
          httpBaseUrl = renewed.httpBaseUrl;
        }
        authorization = renewed.httpAuthorization;
      }
    }

    const url = buildPortabilityExportDownloadUrl(httpBaseUrl, input.operationId);
    const headers: Record<string, string> = {};
    if (authorization?._tag === "Bearer") {
      headers.authorization = `Bearer ${authorization.token}`;
    } else if (authorization?._tag === "Dpop") {
      if (Option.isNone(input.signer)) {
        return yield* new PortabilityFileError({
          message: mNow(msg("No DPoP signer is available to authorize archive download.")),
        });
      }
      const proof = yield* input.signer.value
        .createProof({ method: "GET", url, accessToken: authorization.accessToken })
        .pipe(
          Effect.mapError(
            (cause) =>
              new PortabilityFileError({
                message: mNow(msg("Could not sign the archive download request.")),
                cause,
              }),
          ),
        );
      headers.authorization = `DPoP ${authorization.accessToken}`;
      headers.dpop = proof;
    }

    const response = yield* Effect.tryPromise({
      try: () =>
        input.fetchFn(url, {
          method: "GET",
          headers,
          ...(authorization === null ? { credentials: "include" as const } : {}),
        }),
      catch: (cause) =>
        new PortabilityFileError({
          message:
            cause instanceof Error
              ? cause.message
              : mNow(msg("Could not download the encrypted provider archive.")),
          cause,
        }),
    });

    if (response.status === 401 && authorization?._tag === "Dpop" && attempt === 0) {
      rejectedAccessToken = authorization.accessToken;
      continue;
    }
    if (!response.ok) {
      return yield* new PortabilityFileError({
        message: mNow(
          msg`Archive download failed with status ${{ status: String(response.status) }}.`,
        ),
      });
    }

    const contentLengthHeader = response.headers.get("content-length");
    if (contentLengthHeader !== null) {
      const declaredLength = Number(contentLengthHeader);
      if (Number.isFinite(declaredLength) && declaredLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
        return yield* new PortabilityFileError({
          message: mNow(msg("The downloaded archive exceeds the 8 MiB size limit.")),
        });
      }
    }

    const arrayBuffer = yield* Effect.tryPromise({
      try: () => response.arrayBuffer(),
      catch: (cause) =>
        new PortabilityFileError({
          message: mNow(msg("Could not read the encrypted archive bytes.")),
          cause,
        }),
    });
    const bytes = new Uint8Array(arrayBuffer);
    if (bytes.byteLength === 0) {
      return yield* new PortabilityFileError({
        message: mNow(msg("The downloaded archive is empty.")),
      });
    }
    if (bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
      return yield* new PortabilityFileError({
        message: mNow(msg("The downloaded archive exceeds the 8 MiB size limit.")),
      });
    }
    return bytes;
  }

  return yield* new PortabilityFileError({
    message: mNow(msg("The environment rejected archive download authorization.")),
  });
});
