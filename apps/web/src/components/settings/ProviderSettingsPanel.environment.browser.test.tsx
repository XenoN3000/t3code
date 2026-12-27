import { RegistryContext } from "@effect/atom-react";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import type { ProviderAuthState } from "@t3tools/contracts/providerSetup";
import {
  ArchiveDigest,
  PortabilityArchiveLocalId,
  PortabilityOperationId,
  PortabilityReviewId,
  type PortabilityCommitInput,
  type PortabilityCommitResult,
  type PortabilityInspectionReview,
} from "@t3tools/contracts/providerPortability";
import type { ServerConfig, ServerProvider } from "@t3tools/contracts/server";
import { DEFAULT_UNIFIED_SETTINGS, type UnifiedSettings } from "@t3tools/contracts/settings";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import type * as Atom from "effect/reactivity/Atom";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vite-plus/test";
import { page, userEvent } from "vite-plus/test/browser";

import "~/index.css";
import { act, render } from "../../../test/render";

const state = vi.hoisted(() => ({
  providers: null as unknown as Atom.Writable<ReadonlyArray<ServerProvider>>,
  config: null as unknown as Atom.Writable<ServerConfig | null>,
  providerAuthQuery: null as unknown,
  providerAuth: null as ProviderAuthState | null,
  settings: null as unknown as UnifiedSettings,
  canManageProviders: true,
  canWriteSettings: true,
  searchTargetId: null as string | null,
  readEnvironmentIds: [] as string[],
  updateEnvironmentIds: [] as string[],
  mutationEnvironmentIds: [] as string[],
  refresh: vi.fn(),
  updateProvider: vi.fn(),
  uninstall: vi.fn(),
  acceptUrlAuth: vi.fn(),
  listLinkedAccounts: vi.fn(),
  inspectArchive: vi.fn(),
  commitImport: vi.fn(),
  cancelReview: vi.fn(),
  updateSettings: vi.fn(),
  updateModelPreferences: vi.fn(),
  mutateProviderInstance: vi.fn(),
  confirm: vi.fn<() => Promise<boolean>>(),
  openInstance: vi.fn(),
}));

vi.mock(import("../../state/server"), async (original) => {
  const actual = await original();
  const { Atom } = await import("effect/reactivity");
  const providers = Atom.make<ReadonlyArray<ServerProvider>>([]).pipe(Atom.keepAlive);
  state.providers = providers;
  const config = Atom.make<ServerConfig | null>(null).pipe(Atom.keepAlive);
  state.config = config;
  const providerAuth = Atom.make(null);
  state.providerAuthQuery = providerAuth;
  const commandLabels = {
    refreshProviders: "refresh",
    updateProvider: "update",
    uninstallAcpRegistryManagedBinary: "uninstall",
    acceptAcpRegistryUrlAuth: "accept-url-auth",
  } as const;
  const labelled = Object.fromEntries(
    Object.entries(commandLabels).map(([key, label]) => [
      key,
      { ...actual.serverEnvironment[key as keyof typeof commandLabels], label },
    ]),
  );
  return {
    ...actual,
    providersIgnoringCheckedAtAtom: (() => providers) as never,
    serverEnvironment: {
      ...actual.serverEnvironment,
      ...labelled,
      configValueAtom: (() => config) as never,
      providerAuthState: (() => providerAuth) as never,
      providersValueAtom: (() => providers) as never,
    } as never,
  };
});
vi.mock(import("../../state/use-atom-command"), async (original) => ({
  ...(await original()),
  useAtomCommand: ((command: { label?: string }) =>
    ({
      refresh: state.refresh,
      update: state.updateProvider,
      uninstall: state.uninstall,
      "accept-url-auth": state.acceptUrlAuth,
      "environment-data:linked-accounts:list": state.listLinkedAccounts,
      "environment-data:provider-portability:inspect-archive": state.inspectArchive,
      "environment-data:provider-portability:commit-import": state.commitImport,
      "environment-data:provider-portability:cancel-review": state.cancelReview,
    })[command.label ?? ""] ?? vi.fn()) as never,
}));
vi.mock(import("../../state/providerPortability"), async (original) => {
  const actual = await original();
  const { Atom } = await import("effect/reactivity");
  const allow = Atom.make(true);
  return {
    ...actual,
    portabilityCommands: {
      ...actual.portabilityCommands,
      exportArchive: {
        ...actual.portabilityCommands.exportArchive,
        permissionAtom: () => allow,
      },
      inspectArchive: {
        ...actual.portabilityCommands.inspectArchive,
        permissionAtom: () => allow,
      },
      commitImport: {
        ...actual.portabilityCommands.commitImport,
        permissionAtom: () => allow,
      },
      requestLinkedGrant: {
        ...actual.portabilityCommands.requestLinkedGrant,
        permissionAtom: () => allow,
      },
    },
  };
});
vi.mock(import("~/localApi"), async (original) => {
  const api = { dialogs: { confirm: state.confirm } };
  return {
    ...(await original()),
    readLocalApi: (() => api) as never,
    ensureLocalApi: (() => api) as never,
  };
});
vi.mock(import("../../state/query"), async (original) => ({
  ...(await original()),
  useEnvironmentQuery: ((query: unknown) => ({
    data: query === state.providerAuthQuery ? state.providerAuth : null,
    error: null,
    isPending: false,
    refresh: vi.fn(),
  })) as never,
}));
vi.mock(import("../../hooks/useSettings"), async (original) => ({
  ...(await original()),
  useEnvironmentSettings: ((environmentId: string) => {
    state.readEnvironmentIds.push(environmentId);
    return state.settings;
  }) as never,
  useUpdateEnvironmentSettings: ((environmentId: string) => {
    state.updateEnvironmentIds.push(environmentId);
    return state.updateSettings;
  }) as never,
  useUpdateEnvironmentModelPreferences: (() => state.updateModelPreferences) as never,
  usePersistEnvironmentProviderInstanceMutation: ((environmentId: string) => {
    state.mutationEnvironmentIds.push(environmentId);
    return state.mutateProviderInstance;
  }) as never,
}));
vi.mock(import("../../state/session"), async (original) => {
  const scope = (environmentId: string, requested: string) =>
    environmentId === "remote-device" &&
    (requested === "providers:manage"
      ? state.canManageProviders
      : requested === "settings:write"
        ? state.canWriteSettings
        : requested === "orchestration:read");
  return {
    ...(await original()),
    useEnvironmentScope: scope as never,
    readEnvironmentScope: scope as never,
  };
});
vi.mock(import("../../state/entities"), async (original) => ({
  ...(await original()),
  useProjects: (() => []) as never,
}));
vi.mock(import("./settingsLayout"), async (original) => ({
  ...(await original()),
  useSettingsSearchTargetId: () => state.searchTargetId,
  SettingsRow: (({
    id,
    title,
    description,
    status,
    control,
    children,
  }: {
    id?: string;
    title: ReactNode;
    description?: ReactNode;
    status?: ReactNode;
    control?: ReactNode;
    children?: ReactNode;
  }) => (
    <div id={id}>
      <h4>{title}</h4>
      {description}
      {status}
      {control}
      {children}
    </div>
  )) as never,
}));
vi.mock(import("./UsageProviderSettings"), async (original) => ({
  ...(await original()),
  UsageProviderSettings: (() => null) as never,
}));
vi.mock(import("../ProviderUpdatesAction"), async (original) => ({
  ...(await original()),
  ProviderUpdatesAction: (() => null) as never,
}));

import { appAtomRegistry } from "~/rpc/atomRegistry";
import { providerManualRefreshStampAtom } from "../../state/server";
import { EnvironmentProviderSettings } from "./ProviderSettingsPanel";

const environmentId = EnvironmentId.make("remote-device");
const codexId = ProviderInstanceId.make("codex");
const customId = ProviderInstanceId.make("codex_work");

function provider(): ServerProvider {
  return {
    instanceId: codexId,
    driver: ProviderDriverKind.make("codex"),
    enabled: true,
    installed: true,
    version: "1.0.0",
    status: "ready",
    auth: { status: "authenticated" },
    checkedAt: "2026-07-24T12:00:00.000Z",
    models: [{ slug: "chosen", name: "Chosen", isCustom: false, capabilities: null }],
    slashCommands: [],
    skills: [],
    versionAdvisory: {
      status: "behind_latest",
      currentVersion: "1.0.0",
      latestVersion: "1.1.0",
      updateCommand: "pnpm add -g @openai/codex@latest",
      canUpdate: true,
      checkedAt: "2026-07-24T12:00:00.000Z",
      message: "Update available.",
    },
  };
}

const setProviders = (providers: ReadonlyArray<ServerProvider>) =>
  act(async () => appAtomRegistry.set(state.providers, providers));

function panel(options?: {
  readonly readOnly?: boolean;
  readonly openInstanceId?: ProviderInstanceId;
}) {
  return (
    <RegistryContext.Provider value={appAtomRegistry}>
      <div className="@container/providers">
        <EnvironmentProviderSettings
          environmentId={environmentId}
          environmentLabel="Remote device"
          {...(options?.readOnly === undefined ? {} : { readOnly: options.readOnly })}
          openInstanceId={options?.openInstanceId}
          onOpenInstance={state.openInstance}
        />
      </div>
    </RegistryContext.Provider>
  );
}

async function setup() {
  await page.viewport(1280, 900);
  state.settings = DEFAULT_UNIFIED_SETTINGS;
  state.canManageProviders = true;
  state.canWriteSettings = true;
  state.searchTargetId = null;
  state.providerAuth = null;
  state.readEnvironmentIds = [];
  state.updateEnvironmentIds = [];
  state.mutationEnvironmentIds = [];
  state.updateSettings.mockReset();
  state.updateModelPreferences.mockReset();
  state.mutateProviderInstance.mockReset().mockResolvedValue(AsyncResult.success({}));
  state.confirm.mockReset().mockResolvedValue(false);
  state.openInstance.mockReset();
  state.refresh.mockReset().mockResolvedValue(AsyncResult.success(undefined));
  state.updateProvider.mockReset().mockResolvedValue(AsyncResult.success(undefined));
  state.uninstall.mockReset().mockResolvedValue(AsyncResult.success({}));
  state.acceptUrlAuth.mockReset().mockResolvedValue(AsyncResult.success({ accepted: true }));
  state.listLinkedAccounts.mockReset().mockResolvedValue(
    AsyncResult.success({
      environmentId,
      hostedGrants: [],
      linkedReferences: [],
    }),
  );
  state.inspectArchive.mockReset();
  state.commitImport.mockReset();
  state.cancelReview.mockReset().mockResolvedValue(AsyncResult.success({ cancelled: true }));
  await act(async () => appAtomRegistry.set(state.config, null));
  await setProviders([]);
}

describe("EnvironmentProviderSettings routing", () => {
  it("does not substitute another account when the requested instance was removed", async () => {
    await setup();
    await setProviders([provider()]);
    await using _screen = await render(panel({ openInstanceId: customId }));
    await expect
      .element(page.getByText("This provider is no longer available on this device."))
      .toBeVisible();
    expect(state.updateSettings).not.toHaveBeenCalled();
  });

  it("updates one provider instance without sending a stale whole map", async () => {
    await setup();
    state.settings = {
      ...DEFAULT_UNIFIED_SETTINGS,
      providerInstances: {
        [customId]: {
          driver: ProviderDriverKind.make("codex"),
          enabled: true,
          displayName: "Work",
        },
      },
    };
    await using _screen = await render(panel({ openInstanceId: customId }));
    await userEvent.click(page.getByRole("switch", { name: "Enable Work" }).first());

    expect(state.mutateProviderInstance).toHaveBeenCalledWith(
      {
        operation: "upsert",
        instanceId: customId,
        instance: { driver: ProviderDriverKind.make("codex"), enabled: false, displayName: "Work" },
      },
      {},
    );
  });

  it("routes explicit ACP browser authentication consent to the selected environment", async () => {
    await setup();
    const instanceId = ProviderInstanceId.make("acpRegistry_antigravity");
    const action = {
      elicitationId: "google-login-1",
      url: "https://accounts.google.com/login",
      message: "Continue with Google",
    };
    state.settings = {
      ...DEFAULT_UNIFIED_SETTINGS,
      providerInstances: {
        [instanceId]: {
          driver: ProviderDriverKind.make("acpRegistry"),
          enabled: true,
          config: { agentId: "antigravity" },
        },
      },
    };
    await setProviders([
      {
        ...provider(),
        instanceId,
        driver: ProviderDriverKind.make("acpRegistry"),
        auth: { status: "unauthenticated", action },
      },
    ]);
    await using _screen = await render(panel({ openInstanceId: instanceId }));
    const link = page.getByRole("link", { name: "Continue authentication" });
    link.element().addEventListener("click", (event) => event.preventDefault());
    await userEvent.click(link);

    expect(state.acceptUrlAuth).toHaveBeenCalledWith({
      environmentId,
      input: { instanceId, elicitationId: action.elicitationId },
    });
  });

  it("lists an ACP instance once when its id is a built-in driver's default id", async () => {
    await setup();
    const instanceId = ProviderInstanceId.make("antigravity");
    state.settings = {
      ...DEFAULT_UNIFIED_SETTINGS,
      providerInstances: {
        [instanceId]: {
          driver: ProviderDriverKind.make("acpRegistry"),
          enabled: true,
          displayName: "Antigravity",
          config: { source: "local", commandPath: "/path/to/acp-agent", commandArgs: ["acp"] },
        },
      },
    };
    await setProviders([
      {
        ...provider(),
        instanceId,
        driver: ProviderDriverKind.make("acpRegistry"),
        displayName: "Antigravity",
      },
    ]);
    await using _screen = await render(panel());
    const rows = page.getByRole("navigation").getByRole("button", { name: /Antigravity/ });
    await expect.element(rows.first()).toBeVisible();

    expect(rows.elements()).toHaveLength(1);
  });

  it("lets a signed-out managed Codex account switch to the existing CLI", async () => {
    await setup();
    const codex = ProviderDriverKind.make("codex");
    state.settings = {
      ...DEFAULT_UNIFIED_SETTINGS,
      providerInstances: {
        [codexId]: {
          driver: codex,
          enabled: true,
          config: { enabled: true, setupMode: "managed" },
        },
      },
    };
    state.providerAuth = {
      instanceId: codexId,
      phase: "idle",
      flowId: null,
      authorizationUrl: null,
      expiresAt: null,
      message: null,
      methods: [{ id: "chatgpt-profile:work", name: "Work", description: null, type: "agent" }],
    };
    await setProviders([
      {
        ...provider(),
        auth: { status: "unauthenticated" },
        setup: { canAuthenticate: true, canInstall: true },
      },
    ]);
    await using _screen = await render(panel({ openInstanceId: codexId }));
    await expect.element(page.getByRole("button", { name: "Reconnect account" })).toBeVisible();
    await userEvent.click(page.getByRole("button", { name: "Use existing CLI" }).element());

    expect(state.mutateProviderInstance).toHaveBeenCalledWith(
      {
        operation: "upsert",
        instanceId: codexId,
        instance: {
          driver: codex,
          enabled: true,
          config: { enabled: true, setupMode: "existing" },
        },
      },
      {},
    );
  });
});

describe("EnvironmentProviderSettings instance removal", () => {
  it("offers delete for an ACP instance whose id is a built-in driver's default id", async () => {
    await setup();
    const instanceId = ProviderInstanceId.make("antigravity");
    state.settings = {
      ...DEFAULT_UNIFIED_SETTINGS,
      providerInstances: {
        [instanceId]: {
          driver: ProviderDriverKind.make("acpRegistry"),
          enabled: true,
          displayName: "Antigravity",
          config: { source: "local", commandPath: "/path/to/acp-agent", commandArgs: ["acp"] },
        },
      },
    };
    await using _screen = await render(panel({ openInstanceId: instanceId }));

    await userEvent.click(page.getByRole("button", { name: "More actions for Antigravity" }));
    await expect.element(page.getByRole("menuitem", { name: "Remove provider" })).toBeVisible();
  });

  it("deletes a custom instance only once the user confirms", async () => {
    await setup();
    state.settings = {
      ...DEFAULT_UNIFIED_SETTINGS,
      providerInstances: {
        [customId]: { driver: ProviderDriverKind.make("codex"), enabled: true },
      },
    };
    await using _screen = await render(panel({ openInstanceId: customId }));
    const remove = async () => {
      await userEvent.click(page.getByRole("button", { name: "More actions for Codex" }));
      await userEvent.click(page.getByRole("menuitem", { name: "Remove provider" }));
    };
    await remove();

    expect(state.mutateProviderInstance).not.toHaveBeenCalled();
    expect(state.confirm).toHaveBeenCalledOnce();

    state.confirm.mockResolvedValue(true);
    await remove();
    await vi.waitFor(() =>
      expect(state.mutateProviderInstance).toHaveBeenCalledWith({
        operation: "remove",
        instanceId: customId,
      }),
    );
    await vi.waitFor(() => expect(state.openInstance).toHaveBeenCalledWith(null));
  });
  it("keeps an edit made while the previous one is still saving", async () => {
    await setup();
    const driver = ProviderDriverKind.make("codex");
    state.settings = {
      ...DEFAULT_UNIFIED_SETTINGS,
      providerInstances: { [customId]: { driver, displayName: "Work" } },
    };
    const finish: Array<() => void> = [];
    state.mutateProviderInstance.mockImplementation(
      ({ instance }) =>
        new Promise((resolve) => {
          finish.push(() =>
            resolve(AsyncResult.success({ providerInstances: { [customId]: instance } })),
          );
        }),
    );
    await using _screen = await render(panel({ openInstanceId: customId }));

    await userEvent.fill(page.getByRole("textbox", { name: "Display name" }), "Home");
    await userEvent.click(page.getByRole("switch", { name: /in Usage/ }));
    await vi.waitFor(() => expect(finish).toHaveLength(1));
    finish[0]!();
    await vi.waitFor(() => expect(finish).toHaveLength(2));
    finish[1]!();

    expect(state.mutateProviderInstance).toHaveBeenLastCalledWith(
      {
        operation: "upsert",
        instanceId: customId,
        instance: { driver, displayName: "Home", usageAccess: "allowed" },
      },
      {},
    );
  });

  it("lets a provider manager without settings access turn on automatic CLI updates", async () => {
    await setup();
    state.canWriteSettings = false;
    await using _screen = await render(panel());
    await userEvent.click(page.getByRole("switch", { name: "Automatically update provider CLIs" }));

    expect(state.updateSettings).toHaveBeenCalledWith({ autoUpdateProviders: true });
  });

  it("records the latest server checkedAt on refresh completion after a concurrent provider push", async () => {
    await setup();
    const initial = provider();
    await setProviders([initial]);
    let resolveRefresh!: (value: AsyncResult.AsyncResult<undefined>) => void;
    state.refresh.mockImplementationOnce(
      () =>
        new Promise<AsyncResult.AsyncResult<undefined>>((resolve) => {
          resolveRefresh = resolve;
        }),
    );

    await using _screen = await render(panel());
    await userEvent.click(page.getByRole("button", { name: /Refresh provider status/ }));
    expect(state.refresh).toHaveBeenCalledTimes(1);

    // A concurrent provider push advances checkedAt before the refresh RPC resolves.
    const concurrentCheckedAt = "2026-07-24T12:01:00.000Z";
    await setProviders([{ ...initial, checkedAt: concurrentCheckedAt }]);

    await act(async () => {
      resolveRefresh(AsyncResult.success(undefined));
    });

    await expect
      .poll(
        () => appAtomRegistry.get(providerManualRefreshStampAtom(environmentId))?.serverCheckedAt,
      )
      .toBe(concurrentCheckedAt);
  });
});

describe("EnvironmentProviderSettings provider portability", () => {
  it("gates portability UI on featureFlags.providerPortability and retries only unresolved import entries", async () => {
    await setup();
    await using _screen = await render(panel());
    expect(page.getByRole("button", { name: "Export" }).elements()).toHaveLength(0);
    expect(page.getByRole("button", { name: "Import" }).elements()).toHaveLength(0);
    expect(page.getByText("Linked accounts & host grants").elements()).toHaveLength(0);

    await act(async () =>
      appAtomRegistry.set(state.config, {
        environment: { capabilities: {} },
        featureFlags: { providerPortability: true },
      } as unknown as ServerConfig),
    );
    await expect.element(page.getByRole("button", { name: "Export" })).toBeVisible();
    await expect.element(page.getByRole("button", { name: "Import" })).toBeVisible();
    await expect.element(page.getByText("Linked accounts & host grants")).toBeVisible();

    const localA = PortabilityArchiveLocalId.make("acct-a");
    const localB = PortabilityArchiveLocalId.make("acct-b");
    const digest = ArchiveDigest.make("a".repeat(64));
    const makeReview = (reviewId: string): PortabilityInspectionReview => ({
      reviewId: PortabilityReviewId.make(reviewId),
      formatVersion: 1,
      binding: {
        sessionId: "sess-1" as never,
        destinationEnvironmentId: environmentId,
        archiveDigest: digest,
        instanceRevisions: {},
      },
      inspectedAt: "2026-07-24T12:00:00.000Z",
      expiresAt: "2099-07-24T12:00:00.000Z",
      entries: [
        {
          archiveLocalId: localA,
          driver: ProviderDriverKind.make("codex"),
          displayName: "Codex A",
          disposition: "independent_reusable",
          compatibility: "compatible",
          conflictStatus: "none",
          defaultResolution: "import_as_new",
          allowedResolutions: ["skip", "import_as_new"],
          hasCredential: true,
          hasWarmUpPreference: false,
          unavailableModels: [],
          endpointReviewItems: [],
          vaultReviewItems: [],
          reasons: [],
          fallbackAlternatives: [],
        },
        {
          archiveLocalId: localB,
          driver: ProviderDriverKind.make("claudeAgent"),
          displayName: "Claude B",
          disposition: "independent_reusable",
          compatibility: "compatible",
          conflictStatus: "none",
          defaultResolution: "import_as_new",
          allowedResolutions: ["skip", "import_as_new"],
          hasCredential: true,
          hasWarmUpPreference: false,
          unavailableModels: [],
          endpointReviewItems: [],
          vaultReviewItems: [],
          reasons: [],
          fallbackAlternatives: [],
        },
      ],
      status: "active",
    });

    state.inspectArchive
      .mockResolvedValueOnce(AsyncResult.success(makeReview("review-1")))
      .mockResolvedValueOnce(AsyncResult.success(makeReview("review-2")));

    const mixedResult: PortabilityCommitResult = {
      operationId: PortabilityOperationId.make("op-1"),
      reviewId: PortabilityReviewId.make("review-1"),
      environmentId,
      replayedFromIdempotency: false,
      committedAt: "2026-07-24T12:01:00.000Z",
      outcomes: [
        {
          archiveLocalId: localA,
          driver: ProviderDriverKind.make("codex"),
          status: "imported",
          resolution: "import_as_new",
          displayName: "Codex A",
          verificationStatus: "verified",
          recoveryState: "complete",
          reasons: [],
          fallbackAlternatives: [],
        },
        {
          archiveLocalId: localB,
          driver: ProviderDriverKind.make("claudeAgent"),
          status: "failed",
          resolution: "import_as_new",
          displayName: "Claude B",
          verificationStatus: "unverified",
          recoveryState: "requires_user_action",
          error: { code: "verify_failed", message: "Timed out", retryable: true },
          reasons: [],
          fallbackAlternatives: [],
        },
      ],
      errors: [],
    };
    state.commitImport
      .mockResolvedValueOnce(AsyncResult.success(mixedResult))
      .mockResolvedValueOnce(
        AsyncResult.success({
          ...mixedResult,
          reviewId: PortabilityReviewId.make("review-2"),
          outcomes: [
            {
              ...mixedResult.outcomes[1]!,
              status: "imported",
              verificationStatus: "verified",
              recoveryState: "complete",
            },
          ],
        }),
      );

    await userEvent.click(page.getByRole("button", { name: "Import" }));
    const fileInput = page.getByLabelText("Choose .t3accounts archive file");
    await userEvent.upload(
      fileInput,
      new File([new Uint8Array([1, 2, 3])], "team.t3accounts", {
        type: "application/octet-stream",
      }),
    );
    await userEvent.fill(page.getByLabelText("Archive password"), "correct-horse-battery");
    await userEvent.click(page.getByRole("button", { name: "Inspect archive" }));
    await expect.element(page.getByText("Review changes before importing")).toBeVisible();

    await userEvent.click(page.getByRole("button", { name: "Commit import" }));
    await expect.element(page.getByText("Import completed with unresolved entries")).toBeVisible();

    await userEvent.click(page.getByRole("button", { name: "Retry unresolved only" }));
    await expect.element(page.getByText("Retrying unresolved entries only")).toBeVisible();
    await userEvent.upload(
      page.getByLabelText("Choose .t3accounts archive file"),
      new File([new Uint8Array([1, 2, 3])], "team.t3accounts", {
        type: "application/octet-stream",
      }),
    );
    await userEvent.fill(page.getByLabelText("Archive password"), "correct-horse-battery");
    await userEvent.click(page.getByRole("button", { name: "Inspect archive" }));
    await expect.element(page.getByText("Claude B")).toBeVisible();
    expect(page.getByText("Codex A").elements()).toHaveLength(0);

    await userEvent.click(page.getByRole("button", { name: "Retry unresolved entries" }));
    await expect.element(page.getByText("Import complete")).toBeVisible();
    const secondCommitCall = state.commitImport.mock.calls[1]?.[0] as {
      readonly input: PortabilityCommitInput;
    };
    expect(secondCommitCall.input.decisions.map((d) => d.archiveLocalId)).toEqual([localB]);
  });
});
