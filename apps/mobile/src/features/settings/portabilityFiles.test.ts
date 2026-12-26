import type { PreparedConnection } from "@t3tools/client-runtime/connection";
import { T3_ACCOUNTS_MAX_ARCHIVE_BYTES } from "@t3tools/contracts/providerPortability";
import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";

import {
  buildPortabilityExportDownloadUrl,
  downloadPortabilityExportArchive,
  pickPortabilityArchiveFile,
  saveAndSharePortabilityArchive,
  type PortabilityDirectoryLike,
  type PortabilityFileEntryLike,
  type PortabilityFileSystemDeps,
} from "./portabilityFiles";

function createHarness() {
  const deletedPaths: string[] = [];
  const writtenBytes: Uint8Array[] = [];
  let fileSize = 16;
  const fileBytes = new Uint8Array([1, 2, 3, 4]);
  const getDocumentAsync = vi.fn();
  const isAvailableAsync = vi.fn(async () => true);
  const shareAsync = vi.fn(async () => {});

  class MockDirectory implements PortabilityDirectoryLike {
    readonly uri: string;
    exists = true;
    constructor(
      parent: PortabilityDirectoryLike | { readonly uri: string } | string,
      name?: string,
    ) {
      const base = typeof parent === "string" ? parent : parent.uri;
      this.uri = name ? `${base}/${name}` : base;
    }
    create() {}
    delete() {
      deletedPaths.push(this.uri);
    }
  }

  class MockFile implements PortabilityFileEntryLike {
    readonly uri: string;
    exists = true;
    constructor(
      parent: PortabilityDirectoryLike | { readonly uri: string } | string,
      name?: string,
    ) {
      const base = typeof parent === "string" ? parent : parent.uri;
      this.uri = name ? `${base}/${name}` : base;
    }
    get size() {
      return fileSize;
    }
    async write(bytes: Uint8Array) {
      writtenBytes.push(bytes);
    }
    async bytes() {
      return fileBytes;
    }
    delete() {
      deletedPaths.push(this.uri);
    }
  }

  const deps: PortabilityFileSystemDeps = {
    documentPicker: { getDocumentAsync },
    sharing: { isAvailableAsync, shareAsync },
    fileSystem: {
      Directory: MockDirectory,
      File: MockFile,
      Paths: { cache: { uri: "file:///cache" } },
    },
    beginForegroundHandoff: () => () => {},
    uuid: () => "00000000-0000-4000-8000-000000000000",
  };

  return {
    deps,
    deletedPaths,
    writtenBytes,
    getDocumentAsync,
    isAvailableAsync,
    shareAsync,
    setFileSize: (next: number) => {
      fileSize = next;
    },
  };
}

describe("portabilityFiles", () => {
  let harness: ReturnType<typeof createHarness>;

  beforeEach(() => {
    harness = createHarness();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("builds export download URL against the environment origin", () => {
    expect(buildPortabilityExportDownloadUrl("https://host.example.com:8443/", "op/123")).toBe(
      "https://host.example.com:8443/api/provider-portability/exports/op%2F123",
    );
  });

  it("downloads encrypted export bytes with bearer auth and rejects oversized responses", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      arrayBuffer: async () => new Uint8Array([9, 8, 7]).buffer,
    });
    vi.stubGlobal("fetch", fetchMock);

    const prepared = {
      httpBaseUrl: "https://remote.example.test",
      httpAuthorization: { _tag: "Bearer", token: "secret-token" },
    } as unknown as PreparedConnection;

    const bytes = await downloadPortabilityExportArchive({
      prepared,
      operationId: "op-1",
    });
    expect(Array.from(bytes)).toEqual([9, 8, 7]);
    expect(fetchMock).toHaveBeenCalledWith(
      "https://remote.example.test/api/provider-portability/exports/op-1",
      expect.objectContaining({
        method: "GET",
        headers: { authorization: "Bearer secret-token" },
      }),
    );

    fetchMock.mockResolvedValueOnce({
      ok: true,
      arrayBuffer: async () => new Uint8Array(T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1).buffer,
    });
    await expect(
      downloadPortabilityExportArchive({ prepared, operationId: "op-2" }),
    ).rejects.toThrow();
  });

  it("writes, shares, and always deletes temp export files in finally", async () => {
    const result = await saveAndSharePortabilityArchive(
      {
        fileName: "workstation",
        bytes: new Uint8Array([1, 2, 3]),
      },
      harness.deps,
    );
    expect(result).toEqual({ shared: true });
    expect(harness.writtenBytes).toHaveLength(1);
    expect(harness.shareAsync).toHaveBeenCalledTimes(1);
    expect(harness.deletedPaths.length).toBeGreaterThanOrEqual(2);

    harness.deletedPaths.length = 0;
    harness.shareAsync.mockRejectedValueOnce(new Error("share failed"));
    await expect(
      saveAndSharePortabilityArchive(
        {
          fileName: "workstation.t3accounts",
          bytes: new Uint8Array([1, 2, 3]),
        },
        harness.deps,
      ),
    ).rejects.toThrow("share failed");
    expect(harness.deletedPaths.length).toBeGreaterThanOrEqual(2);
  });

  it("rejects oversized export archives and honors abort cancellation", async () => {
    await expect(
      saveAndSharePortabilityArchive(
        {
          fileName: "too-big.t3accounts",
          bytes: new Uint8Array(T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1),
        },
        harness.deps,
      ),
    ).rejects.toThrow();

    const controller = new AbortController();
    controller.abort();
    const cancelled = await saveAndSharePortabilityArchive(
      {
        fileName: "cancelled.t3accounts",
        bytes: new Uint8Array([1, 2]),
        signal: controller.signal,
      },
      harness.deps,
    );
    expect(cancelled).toEqual({ shared: false });
    expect(harness.shareAsync).not.toHaveBeenCalled();
  });

  it("picks .t3accounts file, returns null on cancel, rejects > 8 MiB, and deletes temp copy", async () => {
    harness.getDocumentAsync.mockResolvedValueOnce({ canceled: true, assets: [] });
    expect(await pickPortabilityArchiveFile(harness.deps)).toBeNull();

    harness.getDocumentAsync.mockResolvedValueOnce({
      canceled: false,
      assets: [{ name: "bundle.t3accounts", uri: "file:///cache/picked.t3accounts", size: 4 }],
    });
    const picked = await pickPortabilityArchiveFile(harness.deps);
    expect(picked).toEqual({
      name: "bundle.t3accounts",
      bytes: new Uint8Array([1, 2, 3, 4]),
    });
    expect(harness.deletedPaths).toContain("file:///cache/picked.t3accounts");

    harness.deletedPaths.length = 0;
    harness.getDocumentAsync.mockResolvedValueOnce({
      canceled: false,
      assets: [
        {
          name: "huge.t3accounts",
          uri: "file:///cache/huge.t3accounts",
          size: T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1,
        },
      ],
    });
    await expect(pickPortabilityArchiveFile(harness.deps)).rejects.toThrow();
    expect(harness.deletedPaths).toContain("file:///cache/huge.t3accounts");
  });
});
