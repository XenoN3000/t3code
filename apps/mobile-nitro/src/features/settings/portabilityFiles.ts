import { T3UIKit } from "app-t3uikit";

import { m as mNow, type MessageResolver } from "../../i18n/messages.ts";
import { platformFetch } from "../../platform/globals.ts";
import { t3Platform } from "../../platform/native.ts";
import { shareFile } from "../../ui/uikit.ts";
import {
  buildPortabilityExportDownloadUrl,
  buildPortabilityExportFileName,
  decodeArchiveBytesBase64,
  encodeArchiveBytesBase64,
  fetchAuthenticatedPortabilityExport as fetchAuthenticatedPortabilityExportWithFetch,
  isValidT3AccountsFileName,
  pickPortabilityArchiveFileWithDeps,
  PortabilityFileError,
  savePortabilityArchiveFileWithDeps,
  T3_ACCOUNTS_FILE_EXTENSION,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  type PickedPortabilityArchive,
  type PortabilityFilesDeps,
  type SavePortabilityArchiveResult,
} from "./portabilityFiles.logic.ts";

export {
  buildPortabilityExportDownloadUrl,
  buildPortabilityExportFileName,
  decodeArchiveBytesBase64,
  encodeArchiveBytesBase64,
  isValidT3AccountsFileName,
  PortabilityFileError,
  T3_ACCOUNTS_FILE_EXTENSION,
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  type PickedPortabilityArchive,
  type PortabilityFilesDeps,
  type SavePortabilityArchiveResult,
};

let nativeUiKit: T3UIKit | undefined;

function defaultDeps(): PortabilityFilesDeps {
  return {
    pickDocuments: (options) => {
      nativeUiKit ??= new T3UIKit();
      return nativeUiKit.pickDocuments(options);
    },
    readCacheFileBytes: (path) => t3Platform().readCacheFileBytes(path),
    removeCacheFiles: (path) => t3Platform().removeCacheFiles(path),
    shareFile,
  };
}

export async function pickPortabilityArchiveFile(
  deps: PortabilityFilesDeps = defaultDeps(),
  resolve: MessageResolver = mNow,
): Promise<PickedPortabilityArchive | null> {
  return pickPortabilityArchiveFileWithDeps(deps, resolve);
}

export async function savePortabilityArchiveFile(
  input: {
    readonly fileName?: string;
    readonly bytes: Uint8Array;
  },
  deps: PortabilityFilesDeps = defaultDeps(),
  resolve: MessageResolver = mNow,
): Promise<SavePortabilityArchiveResult> {
  return savePortabilityArchiveFileWithDeps(input, deps, resolve);
}

export function fetchAuthenticatedPortabilityExport(
  input: Omit<Parameters<typeof fetchAuthenticatedPortabilityExportWithFetch>[0], "fetchFn"> & {
    readonly fetchFn?: Parameters<
      typeof fetchAuthenticatedPortabilityExportWithFetch
    >[0]["fetchFn"];
  },
) {
  return fetchAuthenticatedPortabilityExportWithFetch({
    ...input,
    fetchFn: input.fetchFn ?? platformFetch,
  });
}
