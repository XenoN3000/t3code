import type { PreparedConnection } from "@t3tools/client-runtime/connection";
import {
  T3_ACCOUNTS_FILE_EXTENSION,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
} from "@t3tools/contracts/providerPortability";

import { beginForegroundHandoff } from "../../lib/foreground-handoff";

const EXPORT_CACHE_DIRECTORY = "t3-portability-exports";

export interface PickedPortabilityArchive {
  readonly name: string;
  readonly bytes: Uint8Array;
}

export interface PortabilityFileEntryLike {
  readonly uri: string;
  readonly exists: boolean;
  readonly size?: number | null;
  write(bytes: Uint8Array): Promise<void>;
  bytes(): Promise<Uint8Array>;
  delete(): void;
}

export interface PortabilityDirectoryLike {
  readonly uri: string;
  readonly exists: boolean;
  create(options?: { readonly idempotent?: boolean; readonly intermediates?: boolean }): void;
  delete(): void;
}

export interface PortabilityFileSystemDeps {
  readonly documentPicker?: {
    readonly getDocumentAsync: (options: {
      readonly copyToCacheDirectory: boolean;
      readonly multiple: boolean;
      readonly type: string[];
    }) => Promise<{
      readonly canceled: boolean;
      readonly assets: ReadonlyArray<{
        readonly name: string;
        readonly uri: string;
        readonly size?: number | undefined;
      }>;
    }>;
  };
  readonly sharing?: {
    readonly isAvailableAsync: () => Promise<boolean>;
    readonly shareAsync: (
      uri: string,
      options?: {
        readonly mimeType?: string;
        readonly UTI?: string;
        readonly dialogTitle?: string;
      },
    ) => Promise<void>;
  };
  readonly fileSystem?: {
    readonly Directory: new (
      parent: PortabilityDirectoryLike | { readonly uri: string } | string,
      name?: string,
    ) => PortabilityDirectoryLike;
    readonly File: new (
      parent: PortabilityDirectoryLike | { readonly uri: string } | string,
      name?: string,
    ) => PortabilityFileEntryLike;
    readonly Paths: { readonly cache: { readonly uri: string } };
  };
  readonly beginForegroundHandoff?: () => () => void;
  readonly uuid?: () => string;
}

export function bytesToBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function sanitizeArchiveFileName(fileName: string): string {
  const base = fileName.split(/[\\/]/).at(-1)?.trim() ?? "";
  const cleaned = base.replace(/[^\w.-]+/g, "_") || "provider-accounts";
  return cleaned.endsWith(T3_ACCOUNTS_FILE_EXTENSION)
    ? cleaned
    : `${cleaned}${T3_ACCOUNTS_FILE_EXTENSION}`;
}

export function buildPortabilityExportDownloadUrl(
  httpBaseUrl: string,
  operationId: string,
): string {
  const base = httpBaseUrl.replace(/\/+$/, "");
  return `${base}/api/provider-portability/exports/${encodeURIComponent(operationId)}`;
}

function archiveTooLargeError(): Error {
  return new Error("The selected .t3accounts archive exceeds the 8 MiB maximum size limit.");
}

export async function downloadPortabilityExportArchive(input: {
  readonly prepared: PreparedConnection;
  readonly operationId: string;
  readonly signal?: AbortSignal;
}): Promise<Uint8Array> {
  const url = buildPortabilityExportDownloadUrl(input.prepared.httpBaseUrl, input.operationId);
  const headers: Record<string, string> = {};
  if (input.prepared.httpAuthorization?._tag === "Bearer") {
    headers.authorization = `Bearer ${input.prepared.httpAuthorization.token}`;
  } else if (input.prepared.httpAuthorization?._tag === "Dpop") {
    headers.authorization = `DPoP ${input.prepared.httpAuthorization.accessToken}`;
  } else if (input.prepared.socketHeaders) {
    Object.assign(headers, input.prepared.socketHeaders);
  }

  const response = await fetch(url, {
    method: "GET",
    headers,
    ...(input.prepared.httpAuthorization === null ? { credentials: "include" as const } : {}),
    ...(input.signal === undefined ? {} : { signal: input.signal }),
  });

  if (!response.ok) {
    throw new Error(`Could not download encrypted account archive (HTTP ${response.status}).`);
  }

  const buffer = await response.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  if (bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    throw archiveTooLargeError();
  }
  return bytes;
}

export async function saveAndSharePortabilityArchive(
  input: {
    readonly fileName: string;
    readonly bytes: Uint8Array;
    readonly dialogTitle?: string;
    readonly signal?: AbortSignal;
  },
  deps?: PortabilityFileSystemDeps,
): Promise<{ readonly shared: boolean }> {
  if (input.bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
    throw archiveTooLargeError();
  }
  if (input.signal?.aborted) {
    return { shared: false };
  }

  const Sharing = deps?.sharing ?? (await import("expo-sharing"));
  const available = await Sharing.isAvailableAsync();
  if (!available) {
    throw new Error("Saving and sharing files is unavailable on this device.");
  }
  if (input.signal?.aborted) {
    return { shared: false };
  }

  const fs = deps?.fileSystem;
  const expoFs = fs ? null : await import("expo-file-system");
  const cacheUri = fs ? fs.Paths.cache.uri : expoFs!.Paths.cache.uri;
  const makeUuid = deps?.uuid ?? (await import("../../lib/uuid")).uuidv4;
  const rootUri = `${cacheUri.replace(/\/+$/, "")}/${EXPORT_CACHE_DIRECTORY}`;
  const tempDirUri = `${rootUri}/${Date.now()}-${makeUuid()}`;
  const tempFileUri = `${tempDirUri}/${sanitizeArchiveFileName(input.fileName)}`;
  const rootCache = fs ? new fs.Directory(rootUri) : new expoFs!.Directory(rootUri);
  rootCache.create({ idempotent: true, intermediates: true });
  const tempDir = fs ? new fs.Directory(tempDirUri) : new expoFs!.Directory(tempDirUri);
  tempDir.create({ idempotent: true, intermediates: true });
  const tempFile = fs ? new fs.File(tempFileUri) : new expoFs!.File(tempFileUri);

  const endHandoff = (deps?.beginForegroundHandoff ?? beginForegroundHandoff)();
  try {
    await tempFile.write(input.bytes);
    if (input.signal?.aborted) {
      return { shared: false };
    }
    await Sharing.shareAsync(tempFile.uri, {
      mimeType: "application/octet-stream",
      UTI: "public.data",
      ...(input.dialogTitle === undefined ? {} : { dialogTitle: input.dialogTitle }),
    });
    return { shared: true };
  } finally {
    endHandoff();
    try {
      if (tempFile.exists) tempFile.delete();
    } catch {
      // Best-effort temp file cleanup.
    }
    try {
      if (tempDir.exists) tempDir.delete();
    } catch {
      // Best-effort temp directory cleanup.
    }
  }
}

export async function pickPortabilityArchiveFile(
  deps?: PortabilityFileSystemDeps,
): Promise<PickedPortabilityArchive | null> {
  const documentPicker = deps?.documentPicker ?? (await import("expo-document-picker"));
  const fs = deps?.fileSystem;
  const expoFs = fs ? null : await import("expo-file-system");
  const openFile = (uri: string) => (fs ? new fs.File(uri) : new expoFs!.File(uri));
  const endHandoff = (deps?.beginForegroundHandoff ?? beginForegroundHandoff)();
  let pickedUri: string | null = null;
  try {
    const result = await documentPicker.getDocumentAsync({
      copyToCacheDirectory: true,
      multiple: false,
      type: ["*/*"],
    });
    if (result.canceled || result.assets.length === 0) {
      return null;
    }
    const asset = result.assets[0];
    if (!asset) {
      return null;
    }
    pickedUri = asset.uri;

    if (typeof asset.size === "number" && asset.size > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
      throw archiveTooLargeError();
    }

    const file = openFile(asset.uri);
    if (typeof file.size === "number" && file.size > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
      throw archiveTooLargeError();
    }
    const bytes = await file.bytes();
    if (bytes.byteLength > T3_ACCOUNTS_MAX_ARCHIVE_BYTES) {
      throw archiveTooLargeError();
    }

    return {
      name: asset.name,
      bytes,
    };
  } finally {
    endHandoff();
    if (pickedUri !== null) {
      try {
        const cached = openFile(pickedUri);
        if (cached.exists) {
          cached.delete();
        }
      } catch {
        // Best-effort temp copy cleanup.
      }
    }
  }
}
