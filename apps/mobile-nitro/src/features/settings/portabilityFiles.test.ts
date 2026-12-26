import { describe, expect, it } from "@effect/vitest";
import { BearerConnectionTarget, RelayConnectionTarget } from "@t3tools/client-runtime/connection";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { PortabilityOperationId } from "@t3tools/contracts/providerPortability";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { vi } from "vite-plus/test";

import {
  T3_ACCOUNTS_MAX_ARCHIVE_BYTES,
  buildPortabilityExportDownloadUrl,
  buildPortabilityExportFileName,
  decodeArchiveBytesBase64,
  encodeArchiveBytesBase64,
  fetchAuthenticatedPortabilityExport,
  isValidT3AccountsFileName,
  pickPortabilityArchiveFileWithDeps,
  savePortabilityArchiveFileWithDeps,
  type FetchLike,
  type PortabilityFilesDeps,
} from "./portabilityFiles.logic.ts";

const resolveIdentity = ((value: unknown) => {
  if (typeof value === "string") return value;
  if (value && typeof value === "object" && "i" in value) {
    return String((value as { readonly i: string }).i);
  }
  return String(value);
}) as Parameters<typeof pickPortabilityArchiveFileWithDeps>[1];

function makeDeps(overrides: Partial<PortabilityFilesDeps> = {}): PortabilityFilesDeps {
  return {
    pickDocuments: vi.fn(async () => ({ attachments: [], failedNames: [] })),
    readCacheFileBytes: vi.fn(async () => new Uint8Array([1, 2, 3]).buffer),
    removeCacheFiles: vi.fn(async () => {}),
    shareFile: vi.fn(async () => true),
    ...overrides,
  };
}

describe("portabilityFiles", () => {
  it("validates and normalizes .t3accounts filenames and base64 payloads", () => {
    expect(isValidT3AccountsFileName("backup.t3accounts")).toBe(true);
    expect(isValidT3AccountsFileName("BACKUP.T3ACCOUNTS")).toBe(true);
    expect(isValidT3AccountsFileName(".t3accounts")).toBe(false);
    expect(isValidT3AccountsFileName("backup.json")).toBe(false);

    expect(buildPortabilityExportFileName()).toBe("t3code-provider-accounts.t3accounts");
    expect(buildPortabilityExportFileName("Mac Studio / Dev")).toBe("Mac-Studio-Dev.t3accounts");
    expect(buildPortabilityExportFileName("my-box.t3accounts")).toBe("my-box.t3accounts");

    const raw = new Uint8Array([10, 20, 30, 40]);
    const encoded = encodeArchiveBytesBase64(raw);
    expect(decodeArchiveBytesBase64(encoded)).toEqual(raw);
  });

  it("returns null on cancellation and cleans up picked cache files on valid or rejected picks", async () => {
    const cancelDeps = makeDeps();
    expect(await pickPortabilityArchiveFileWithDeps(cancelDeps, resolveIdentity)).toBeNull();

    const wrongExtDeps = makeDeps({
      pickDocuments: vi.fn(async () => ({
        attachments: [
          {
            path: "composer-attachments/wrong.json",
            name: "wrong.json",
            mimeType: "application/json",
            sizeBytes: 12,
            kind: "file",
            width: 0,
            height: 0,
            thumbnailPath: "composer-attachments/wrong-thumb.jpg",
          },
        ],
        failedNames: [],
      })),
    });
    await expect(
      pickPortabilityArchiveFileWithDeps(wrongExtDeps, resolveIdentity),
    ).rejects.toThrow();
    expect(wrongExtDeps.removeCacheFiles).toHaveBeenCalledWith("composer-attachments/wrong.json");
    expect(wrongExtDeps.removeCacheFiles).toHaveBeenCalledWith(
      "composer-attachments/wrong-thumb.jpg",
    );

    const oversizedDeps = makeDeps({
      pickDocuments: vi.fn(async () => ({
        attachments: [
          {
            path: "composer-attachments/huge.t3accounts",
            name: "huge.t3accounts",
            mimeType: "application/octet-stream",
            sizeBytes: T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1,
            kind: "file",
            width: 0,
            height: 0,
            thumbnailPath: "",
          },
        ],
        failedNames: [],
      })),
    });
    await expect(
      pickPortabilityArchiveFileWithDeps(oversizedDeps, resolveIdentity),
    ).rejects.toThrow();
    expect(oversizedDeps.removeCacheFiles).toHaveBeenCalledWith(
      "composer-attachments/huge.t3accounts",
    );

    const bytes = new Uint8Array([1, 2, 3, 4]);
    const validDeps = makeDeps({
      pickDocuments: vi.fn(async () => ({
        attachments: [
          {
            path: "composer-attachments/ok.t3accounts",
            name: "ok.t3accounts",
            mimeType: "application/octet-stream",
            sizeBytes: bytes.byteLength,
            kind: "file",
            width: 0,
            height: 0,
            thumbnailPath: "",
          },
        ],
        failedNames: [],
      })),
      readCacheFileBytes: vi.fn(async () => bytes.buffer),
    });
    const picked = await pickPortabilityArchiveFileWithDeps(validDeps, resolveIdentity);
    expect(picked).toEqual({
      name: "ok.t3accounts",
      bytes,
      base64: encodeArchiveBytesBase64(bytes),
      byteLength: 4,
    });
    expect(validDeps.removeCacheFiles).toHaveBeenCalledWith("composer-attachments/ok.t3accounts");
  });

  it("enforces bounds and cancellation status when saving exported archives", async () => {
    await expect(
      savePortabilityArchiveFileWithDeps({ bytes: new Uint8Array(0) }, makeDeps(), resolveIdentity),
    ).rejects.toThrow();
    await expect(
      savePortabilityArchiveFileWithDeps(
        { bytes: new Uint8Array(T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 1) },
        makeDeps(),
        resolveIdentity,
      ),
    ).rejects.toThrow();

    const saved = await savePortabilityArchiveFileWithDeps(
      { fileName: "Workstation", bytes: new Uint8Array([1, 2, 3]) },
      makeDeps({ shareFile: vi.fn(async () => true) }),
      resolveIdentity,
    );
    expect(saved).toEqual({ fileName: "Workstation.t3accounts", saved: true, cancelled: false });

    const cancelled = await savePortabilityArchiveFileWithDeps(
      { fileName: "Workstation", bytes: new Uint8Array([1, 2, 3]) },
      makeDeps({ shareFile: vi.fn(async () => false) }),
      resolveIdentity,
    );
    expect(cancelled).toEqual({
      fileName: "Workstation.t3accounts",
      saved: false,
      cancelled: true,
    });
  });

  it.effect("downloads authenticated exports with DPoP 401 retry and size bounds", () =>
    Effect.gen(function* () {
      const operationId = PortabilityOperationId.make("op-123");
      const envId = EnvironmentId.make("env-1");
      expect(buildPortabilityExportDownloadUrl("https://host.test", operationId)).toBe(
        "https://host.test/api/provider-portability/exports/op-123",
      );

      const expiresAtEpochMs = 1_800_000_000_000;
      const payload = new Uint8Array([7, 8, 9]);
      const fetchFn = vi
        .fn<FetchLike>()
        .mockResolvedValueOnce(new Response(null, { status: 401 }))
        .mockResolvedValueOnce(new Response(payload, { status: 200 }));
      const authorizeDpopHttp = vi
        .fn()
        .mockReturnValueOnce(
          Effect.succeed({
            httpBaseUrl: "https://relay.test",
            httpAuthorization: {
              _tag: "Dpop" as const,
              accessToken: "tok-1",
              expiresAtEpochMs,
            },
          }),
        )
        .mockReturnValueOnce(
          Effect.succeed({
            httpBaseUrl: "https://relay.test",
            httpAuthorization: {
              _tag: "Dpop" as const,
              accessToken: "tok-2",
              expiresAtEpochMs,
            },
          }),
        );

      const bytes = yield* fetchAuthenticatedPortabilityExport({
        prepared: {
          environmentId: envId,
          httpBaseUrl: "https://relay.test",
          httpAuthorization: {
            _tag: "Dpop",
            accessToken: "tok-1",
            expiresAtEpochMs,
          },
          target: new RelayConnectionTarget({
            environmentId: envId,
            label: "Relay",
          }),
        },
        operationId,
        signer: Option.some({
          createProof: vi.fn(() => Effect.succeed("proof-jwt")),
        } as unknown as Parameters<
          typeof fetchAuthenticatedPortabilityExport
        >[0]["signer"] extends Option.Option<infer T>
          ? T
          : never),
        remoteAuthorization: Option.some({
          authorizeDpopHttp,
        } as unknown as Parameters<
          typeof fetchAuthenticatedPortabilityExport
        >[0]["remoteAuthorization"] extends Option.Option<infer T>
          ? T
          : never),
        fetchFn,
      });

      expect(bytes).toEqual(payload);
      expect(authorizeDpopHttp).toHaveBeenNthCalledWith(2, {
        expectedEnvironmentId: envId,
        rejectedAccessToken: "tok-1",
      });

      const oversizedResponse = new Response(new Uint8Array(1), {
        status: 200,
        headers: { "content-length": String(T3_ACCOUNTS_MAX_ARCHIVE_BYTES + 10) },
      });
      const failure = yield* Effect.flip(
        fetchAuthenticatedPortabilityExport({
          prepared: {
            environmentId: envId,
            httpBaseUrl: "https://direct.test",
            httpAuthorization: { _tag: "Bearer", token: "secret-bearer" },
            target: new BearerConnectionTarget({
              environmentId: envId,
              label: "Direct",
              connectionId: "conn-1",
            }),
          },
          operationId,
          signer: Option.none(),
          remoteAuthorization: Option.none(),
          fetchFn: vi.fn<FetchLike>(async () => oversizedResponse),
        }),
      );
      expect(failure._tag).toBe("PortabilityFileError");
    }),
  );
});
