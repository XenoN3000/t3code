import { useAtomValue } from "@effect/atom-react";
import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import {
  buildHandoffConfirmInput,
  buildMixedRetryCommitInput,
  buildPortabilityCommitInput,
  buildPortabilityExportRequest,
  canConfirmHandoff,
  createEnvironmentExportSelectionState,
  createEnvironmentHandoffState,
  createEnvironmentImportReviewState,
  deriveExportSelectionSummary,
  extractUnresolvedEntries,
  formatLinkedAccountStatus,
  formatLinkedUnlinkOutcome,
  validateReviewForCommit,
  type ExportAccountFieldOption,
} from "@t3tools/client-runtime/provider-portability";
import type { ProvidersEnvironment } from "@t3tools/client-runtime/providers-matrix";
import {
  isAtomCommandInterrupted,
  runAtomCommand,
  squashAtomCommandFailure,
  type AtomCommandResult,
} from "@t3tools/client-runtime/state/runtime";
import { AuthOrchestrationReadScope } from "@t3tools/contracts/auth";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  PortabilityOperationId,
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
  type LinkedAccountGrantStatus,
  type LinkedExecutionMode,
  type LinkedProviderAccountGrant,
  type LinkedProviderAccountReference,
  type PortabilityConflictStatus,
  type PortabilityDisposition,
  type PortabilityDuplicateResolution,
  type PortabilityEntryCompatibilityStatus,
  type PortabilityEntryOutcomeStatus,
  type PortabilityHandoffOutcomeStatus,
  type PortabilityReviewEntry,
  type PortabilitySourceImpactKind,
} from "@t3tools/contracts/providerPortability";
import type { ServerProvider } from "@t3tools/contracts/server";
import * as Atom from "effect/reactivity/Atom";
import * as Redacted from "effect/Redacted";
import { msg } from "gt-i18n";
import { type StackNavigationProp, useNavigation, useRoute } from "nitro-ui-navigation";
import { View } from "nitro-ui-renderer";
import { useState } from "react";

import { type MessageResolver, m as mNow, useMessages } from "../../i18n/messages.ts";
import { randomUUID } from "../../platform/native.ts";
import type { SettingsRoutes } from "../../routes.ts";
import { environmentPresentations } from "../../state/environments.ts";
import {
  dispatchPortabilityWorkflow,
  downloadPortabilityExportArchive,
  isProviderPortabilityEnabled,
  markOfflineLinkedAccountUnlink,
  portabilityCommands,
  portabilityWorkflowAtom,
  readOnlineEnvironmentIds,
  refreshAndReconcileLinkedAccounts,
  useLinkedAccountsForEnvironment,
} from "../../state/providerPortability.ts";
import { appAtomRegistry } from "../../state/registry.ts";
import { readEnvironmentScope, serverEnvironment } from "../../state/server.ts";
import { GroupedSection } from "../../ui/Grouped.tsx";
import { MenuOverlay } from "../../ui/MenuButton.tsx";
import { NavigationBar } from "../../ui/NavigationBar.tsx";
import { confirm, dismissKeyboard } from "../../ui/uikit.ts";
import {
  ActionRow,
  ChoiceRow,
  FieldRow,
  Note,
  SettingsPage,
  StatusRow,
  TextBlock,
  ToggleRow,
  ValueRow,
} from "./controls.tsx";
import { formatExecutionModeLabel } from "../modelPicker/executionLocationDisclosure.ts";
import {
  buildPortabilityExportFileName,
  pickPortabilityArchiveFile,
  savePortabilityArchiveFile,
} from "./portabilityFiles.ts";
import { ProblemRow } from "./ProblemRow.tsx";

function dispositionLabel(disposition: PortabilityDisposition, resolve: MessageResolver): string {
  switch (disposition) {
    case "independent_reusable":
      return resolve(msg("Reusable credentials"));
    case "single_owner_handoff":
      return resolve(msg("Single-owner handoff"));
    case "external_sign_in_required":
      return resolve(msg("External sign-in required"));
    case "config_only":
      return resolve(msg("Settings only"));
    case "expired":
      return resolve(msg("Expired"));
    case "unavailable":
      return resolve(msg("Unavailable"));
    case "uninstalled_driver":
      return resolve(msg("Driver not installed"));
  }
}

function compatibilityLabel(
  status: PortabilityEntryCompatibilityStatus,
  resolve: MessageResolver,
): string {
  switch (status) {
    case "compatible":
      return resolve(msg("Compatible"));
    case "compatible_with_setup":
      return resolve(msg("Compatible (requires setup)"));
    case "uninstalled_driver":
      return resolve(msg("Driver not installed"));
    case "unsupported_models":
      return resolve(msg("Unsupported models"));
    case "incompatible_identity":
      return resolve(msg("Incompatible identity"));
    case "expired_credential":
      return resolve(msg("Expired credential"));
    case "unverifiable_credential":
      return resolve(msg("Unverifiable credential"));
    case "linked_hint_only":
      return resolve(msg("Linked host hint only"));
  }
}

function conflictStatusLabel(
  status: PortabilityConflictStatus,
  resolve: MessageResolver,
): string | undefined {
  switch (status) {
    case "none":
      return undefined;
    case "display_name_collision":
      return resolve(msg("Name collision"));
    case "verified_identity_match":
      return resolve(msg("Matches existing"));
    case "verified_identity_mismatch":
      return resolve(msg("Identity mismatch"));
    case "target_active_or_shared":
      return resolve(msg("Active or shared"));
  }
}

function commitOutcomeStatusLabel(
  status: PortabilityEntryOutcomeStatus,
  resolve: MessageResolver,
): string {
  switch (status) {
    case "imported":
      return resolve(msg("Imported"));
    case "replaced":
      return resolve(msg("Replaced"));
    case "skipped":
      return resolve(msg("Skipped"));
    case "disabled_config_only":
      return resolve(msg("Disabled (config only)"));
    case "failed":
      return resolve(msg("Failed"));
    case "handoff_required":
      return resolve(msg("Handoff required"));
    case "expired":
      return resolve(msg("Expired"));
    case "unverified":
      return resolve(msg("Unverified"));
  }
}

function handoffImpactLabel(kind: PortabilitySourceImpactKind, resolve: MessageResolver): string {
  switch (kind) {
    case "source_session_invalidated":
      return resolve(msg("Source session invalidated"));
    case "source_switched_to_unauthenticated":
      return resolve(msg("Source signed out"));
    case "source_unchanged_fresh_signin":
      return resolve(msg("Source unchanged"));
    case "concurrent_use_prohibited":
      return resolve(msg("Concurrent use prohibited"));
  }
}

function handoffOutcomeLabel(
  status: PortabilityHandoffOutcomeStatus,
  resolve: MessageResolver,
): string {
  switch (status) {
    case "transferred":
      return resolve(msg("Transferred"));
    case "cancelled":
      return resolve(msg("Cancelled"));
    case "rejected_by_destination":
      return resolve(msg("Rejected by destination"));
    case "rejected_by_provider":
      return resolve(msg("Rejected by provider"));
    case "expired":
      return resolve(msg("Expired"));
    case "unavailable":
      return resolve(msg("Unavailable"));
  }
}

function grantStatusLabel(status: LinkedAccountGrantStatus, resolve: MessageResolver): string {
  switch (status) {
    case "active":
      return resolve(msg("Active"));
    case "pending":
      return resolve(msg("Pending"));
    case "revoked":
      return resolve(msg("Revoked"));
    case "expired":
      return resolve(msg("Expired"));
    case "pending_host_revocation":
      return resolve(msg("Pending revocation"));
    case "host_offline":
      return resolve(msg("Host offline"));
    case "identity_changed":
      return resolve(msg("Identity changed"));
  }
}

const NO_PROVIDERS_ATOM = Atom.make<ReadonlyArray<ServerProvider>>([]).pipe(
  Atom.withLabel("nitro:provider-portability:no-providers"),
);

function commandFailureText(
  result: AtomCommandResult<unknown, unknown>,
  resolve: MessageResolver,
  fallback: string,
): string | null {
  if (result._tag === "Success") return null;
  if (isAtomCommandInterrupted(result)) return null;
  const failure = squashAtomCommandFailure(result);
  return failure instanceof Error
    ? (errorDisplayMessage(failure, resolve) ?? failure.message)
    : fallback;
}

function usePortabilityEnvironments(preferredId?: EnvironmentId) {
  const presentations = useAtomValue(environmentPresentations.presentationsAtom);
  const enabled = [...presentations.values()].filter(
    (entry) =>
      entry.connection.phase === "connected" && isProviderPortabilityEnabled(entry.serverConfig),
  );
  const [selectedId, setSelectedId] = useState<EnvironmentId | undefined>(preferredId);
  const active =
    enabled.find((entry) => entry.entry.target.environmentId === selectedId) ??
    enabled.find((entry) => entry.entry.target.environmentId === preferredId) ??
    enabled[0] ??
    null;
  return { enabled, active, setSelectedId };
}

function EnvironmentSelectorSection(props: {
  readonly enabled: ReturnType<typeof usePortabilityEnvironments>["enabled"];
  readonly active: NonNullable<ReturnType<typeof usePortabilityEnvironments>["active"]>;
  readonly onSelect: (environmentId: EnvironmentId) => void;
}) {
  const m = useMessages();
  if (props.enabled.length < 2) return null;
  return (
    <GroupedSection title={m(msg("Environment"))}>
      <ValueRow
        label={m(msg("Target environment"))}
        value={props.active.entry.target.label}
        chevron="down"
        menu={
          <MenuOverlay
            accessibilityTitle={m(msg("Target environment"))}
            items={props.enabled.map((entry) => ({
              id: entry.entry.target.environmentId,
              title: entry.entry.target.label,
              group: "",
              on: entry.entry.target.environmentId === props.active.entry.target.environmentId,
            }))}
            onSelect={(id) => {
              const found = props.enabled.find((entry) => entry.entry.target.environmentId === id);
              if (found) props.onSelect(found.entry.target.environmentId);
            }}
          />
        }
      />
    </GroupedSection>
  );
}

/**
 * Shown in Settings → Providers only when at least one connected environment enables the
 * `providerPortability` feature flag; completely absent when the flag is off.
 */
export function ProviderPortabilitySection(props: {
  readonly online: ReadonlyArray<ProvidersEnvironment>;
}) {
  const m = useMessages();
  const navigation = useNavigation<StackNavigationProp<SettingsRoutes>>();
  const workflow = useAtomValue(portabilityWorkflowAtom);
  const enabledEnvironments = props.online.filter((env) =>
    isProviderPortabilityEnabled(env.config),
  );
  const primary = enabledEnvironments[0];
  const canExport = useAtomValue(
    portabilityCommands.exportArchive.permissionAtom(primary?.environmentId ?? null),
  );
  const canInspect = useAtomValue(
    portabilityCommands.inspectArchive.permissionAtom(primary?.environmentId ?? null),
  );
  const canListLinked = useAtomValue(
    portabilityCommands.listLinkedAccounts.permissionAtom(primary?.environmentId ?? null),
  );
  const linked = useLinkedAccountsForEnvironment(primary?.environmentId ?? null);

  if (enabledEnvironments.length === 0 || primary === undefined) {
    return null;
  }

  const interruptedImport = enabledEnvironments.some(
    (env) => workflow.importsByEnvironment[env.environmentId]?.invalidatedReason != null,
  );
  const interruptedExport = enabledEnvironments.some(
    (env) => workflow.exportsByEnvironment[env.environmentId]?.lastInterruptionReason != null,
  );
  const linkedCount = linked.references.length + linked.hostedGrants.length;

  return (
    <GroupedSection
      title={m(msg("Account portability"))}
      separated
      footer={m(
        msg(
          "Move encrypted provider account bundles between environments or link accounts without copying credentials.",
        ),
      )}
    >
      {interruptedImport || interruptedExport ? (
        <StatusRow
          title={m(msg("Interrupted transfer cleared"))}
          line={m(msg("Draft secrets were wiped when the connection or app state changed."))}
          lineTone="danger"
        />
      ) : null}
      <ActionRow
        icon="square.and.arrow.up"
        title={m(msg("Export accounts"))}
        disabled={!canExport}
        line={!canExport ? m(msg("Requires provider management permission")) : undefined}
        onPress={() =>
          navigation.push("ProviderPortabilityExport", { environmentId: primary.environmentId })
        }
      />
      <ActionRow
        icon="square.and.arrow.down"
        title={m(msg("Import accounts"))}
        disabled={!canInspect}
        line={!canInspect ? m(msg("Requires provider management permission")) : undefined}
        onPress={() =>
          navigation.push("ProviderPortabilityImport", { environmentId: primary.environmentId })
        }
      />
      <ActionRow
        icon="link"
        title={m(msg("Linked accounts & grants"))}
        disabled={!canListLinked}
        line={
          linkedCount > 0 ? m(msg`${{ count: String(linkedCount) }} active or pending`) : undefined
        }
        onPress={() =>
          navigation.push("ProviderPortabilityLinked", { environmentId: primary.environmentId })
        }
      />
    </GroupedSection>
  );
}

// ── Export Screen ──

export function ProviderPortabilityExportScreen() {
  const m = useMessages();
  const navigation = useNavigation<StackNavigationProp<SettingsRoutes>>();
  const route = useRoute();
  const preferredId = (route.params as SettingsRoutes["ProviderPortabilityExport"])?.environmentId;
  const { enabled, active, setSelectedId } = usePortabilityEnvironments(preferredId);
  const environmentId = active?.entry.target.environmentId ?? null;
  const workflow = useAtomValue(portabilityWorkflowAtom);
  const exportState =
    environmentId === null
      ? null
      : (workflow.exportsByEnvironment[environmentId] ??
        createEnvironmentExportSelectionState(environmentId));
  const canList = useAtomValue(portabilityCommands.listEligibility.permissionAtom(environmentId));
  const canExport = useAtomValue(portabilityCommands.exportArchive.permissionAtom(environmentId));

  const [confirmPassword, setConfirmPassword] = useState("");
  const [passwordFieldKey, setPasswordFieldKey] = useState(0);
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  if (active === null || environmentId === null || exportState === null) {
    return (
      <View layout={{ flex: 1 }}>
        <NavigationBar itemStyle="standard" title={{ text: m(msg("Export accounts")) }} />
        <SettingsPage>
          <Note>
            {m(
              msg(
                "Connect an environment with provider account portability enabled to export accounts.",
              ),
            )}
          </Note>
        </SettingsPage>
      </View>
    );
  }

  const envLabel = active.entry.target.label;
  const loadEligibility = async () => {
    if (loading || !canList) return;
    setLoading(true);
    setError(null);
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.listEligibility,
      { environmentId, input: {} },
      { reportFailure: false },
    );
    setLoading(false);
    const failure = commandFailureText(
      result,
      mNow,
      mNow(msg("Could not inspect exportable provider accounts.")),
    );
    if (failure !== null) {
      setError(failure);
      return;
    }
    if (result._tag === "Success") {
      dispatchPortabilityWorkflow({
        scope: "export",
        action: { type: "hydrate_eligibility", environmentId, result: result.value },
      });
    }
  };

  const summary = deriveExportSelectionSummary(exportState, m);
  const passwordText =
    exportState.passwordDraft === null ? "" : Redacted.value(exportState.passwordDraft);
  const passwordsMatch = passwordText.length > 0 && passwordText === confirmPassword;
  const canRunExport =
    canExport &&
    !exporting &&
    summary.canSubmit &&
    passwordsMatch &&
    exportState.passwordDraft !== null;

  const setAccountOption = (
    instanceId: ProviderInstanceId,
    option: ExportAccountFieldOption,
    value: boolean,
  ) => {
    dispatchPortabilityWorkflow({
      scope: "export",
      action: { type: "set_account_option", environmentId, instanceId, option, value },
    });
  };

  const runExport = async () => {
    dismissKeyboard();
    if (!canRunExport) return;
    const operationId = PortabilityOperationId.make(randomUUID());
    const built = buildPortabilityExportRequest(exportState, { operationId }, mNow);
    if (!built.ok) {
      setError(built.blockingReasons[0] ?? mNow(msg("Complete the export selection first.")));
      return;
    }
    setExporting(true);
    setError(null);
    setStatusMessage(null);
    const exportResult = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.exportArchive,
      { environmentId, input: built.secretRequest },
      { reportFailure: false },
    );
    if (exportResult._tag !== "Success") {
      setExporting(false);
      setError(
        commandFailureText(
          exportResult,
          mNow,
          mNow(msg("Could not create the encrypted provider archive.")),
        ),
      );
      return;
    }
    const status = exportResult.value as { readonly operationId: PortabilityOperationId };
    const downloadResult = await runAtomCommand(
      appAtomRegistry,
      downloadPortabilityExportArchive,
      { environmentId, input: { operationId: status.operationId } },
      { reportFailure: false },
    );
    if (downloadResult._tag !== "Success") {
      setExporting(false);
      setError(
        commandFailureText(
          downloadResult,
          mNow,
          mNow(msg("Could not download the encrypted provider archive.")),
        ),
      );
      return;
    }
    try {
      const saved = await savePortabilityArchiveFile(
        {
          fileName: buildPortabilityExportFileName(envLabel),
          bytes: downloadResult.value,
        },
        undefined,
        mNow,
      );
      dispatchPortabilityWorkflow({
        scope: "export",
        action: { type: "clear_password_draft", environmentId },
      });
      setConfirmPassword("");
      setPasswordFieldKey((current) => current + 1);
      setStatusMessage(
        saved.cancelled
          ? mNow(msg("Share sheet closed without saving the archive."))
          : mNow(msg`Exported ${{ fileName: saved.fileName }}.`),
      );
    } catch (saveError) {
      setError(
        saveError instanceof Error
          ? saveError.message
          : mNow(msg("Could not save the exported archive.")),
      );
    } finally {
      setExporting(false);
    }
  };

  const cancelExport = () => {
    dispatchPortabilityWorkflow({
      scope: "export",
      action: { type: "reset_environment", environmentId },
    });
    setConfirmPassword("");
    setPasswordFieldKey((current) => current + 1);
    setError(null);
    setStatusMessage(null);
    if (navigation.isFocused()) navigation.goBack();
  };

  return (
    <View layout={{ flex: 1 }}>
      <NavigationBar itemStyle="standard" title={{ text: m(msg("Export accounts")) }} />
      <SettingsPage lazy>
        <EnvironmentSelectorSection
          enabled={enabled}
          active={active}
          onSelect={(nextId) => {
            setSelectedId(nextId);
            setConfirmPassword("");
            setPasswordFieldKey((current) => current + 1);
            setError(null);
            setStatusMessage(null);
          }}
        />
        {exportState.lastInterruptionReason !== null ? (
          <Note tone="danger">
            {m(msg("Previous export password draft was cleared after interruption."))}
          </Note>
        ) : null}
        <GroupedSection title={m(msg("Accounts"))} separated>
          <ActionRow
            icon="arrow.clockwise"
            title={
              exportState.accountOrder.length === 0
                ? m(msg("Load exportable accounts"))
                : m(msg("Refresh accounts"))
            }
            busy={loading}
            busyTitle={m(msg("Checking accounts…"))}
            disabled={!canList}
            onPress={() => void loadEligibility()}
          />
          {exportState.accountOrder.length > 0 ? (
            <ActionRow
              icon="checkmark.circle"
              title={
                summary.selectedCount === exportState.accountOrder.length
                  ? m(msg("Deselect all"))
                  : m(msg("Select all"))
              }
              onPress={() =>
                dispatchPortabilityWorkflow({
                  scope: "export",
                  action: {
                    type: "set_all_accounts",
                    environmentId,
                    selected: summary.selectedCount < exportState.accountOrder.length,
                  },
                })
              }
            />
          ) : null}
        </GroupedSection>
        {exportState.accountOrder.map((instanceId) => {
          const draft = exportState.accounts[instanceId];
          const eligibility = exportState.eligibilityByInstanceId[instanceId];
          if (!draft || !eligibility) return null;
          const reasonNote = eligibility.reasons.map((item) => item.message).join(" ");
          return (
            <GroupedSection
              key={instanceId}
              title={eligibility.displayName}
              separated
              {...(reasonNote ? { footer: reasonNote } : {})}
            >
              <ToggleRow
                title={m(msg("Include in archive"))}
                description={dispositionLabel(eligibility.disposition, m)}
                value={draft.selected}
                onChange={(selected) =>
                  dispatchPortabilityWorkflow({
                    scope: "export",
                    action: { type: "toggle_account", environmentId, instanceId, selected },
                  })
                }
              />
              {draft.selected ? (
                <>
                  <ToggleRow
                    title={m(msg("Settings"))}
                    value={draft.includeSettings}
                    disabled={!eligibility.canExportConfig}
                    onChange={(value) => setAccountOption(instanceId, "includeSettings", value)}
                  />
                  <ToggleRow
                    title={m(msg("Credentials"))}
                    value={draft.includeCredential || draft.includeFullSession}
                    disabled={!eligibility.canExportCredential && !eligibility.canExportFullSession}
                    onChange={(value) => {
                      setAccountOption(instanceId, "includeCredential", value);
                      if (!eligibility.canExportCredential && eligibility.canExportFullSession) {
                        setAccountOption(instanceId, "includeFullSession", value);
                      }
                    }}
                  />
                  <ToggleRow
                    title={m(msg("Local login files & env keys"))}
                    value={draft.includeFullSession}
                    disabled={!eligibility.canExportFullSession}
                    onChange={(value) => setAccountOption(instanceId, "includeFullSession", value)}
                  />
                  <ToggleRow
                    title={m(msg("Vault secret references"))}
                    value={draft.includeSecretReferences}
                    disabled={!eligibility.canExportSecretReference}
                    onChange={(value) =>
                      setAccountOption(instanceId, "includeSecretReferences", value)
                    }
                  />
                  <ToggleRow
                    title={m(msg("Snapshot vault secret values"))}
                    value={draft.includeResolvedVaultSecrets}
                    disabled={!eligibility.canResolveVaultSecrets}
                    onChange={(value) =>
                      setAccountOption(instanceId, "includeResolvedVaultSecrets", value)
                    }
                  />
                  <ToggleRow
                    title={m(msg("Warm-up preference"))}
                    value={draft.includeWarmUpPreference}
                    disabled={!eligibility.canIncludeWarmUp}
                    onChange={(value) =>
                      setAccountOption(instanceId, "includeWarmUpPreference", value)
                    }
                  />
                  <ToggleRow
                    title={m(msg("Linked host hint"))}
                    value={draft.includeLinkedHint}
                    disabled={eligibility.supportedExecutionModes.length === 0}
                    onChange={(value) => setAccountOption(instanceId, "includeLinkedHint", value)}
                  />
                </>
              ) : null}
            </GroupedSection>
          );
        })}
        <GroupedSection
          title={m(msg("Encryption"))}
          separated
          problem={
            passwordText.length > 0 && confirmPassword.length > 0 && !passwordsMatch
              ? m(msg("Archive passwords do not match."))
              : undefined
          }
          footer={m(
            msg`Use between ${{ min: String(T3_ACCOUNTS_MIN_PASSWORD_LENGTH) }} and ${{ max: String(T3_ACCOUNTS_MAX_PASSWORD_LENGTH) }} characters. Lost passwords cannot be recovered.`,
          )}
        >
          <ToggleRow
            title={m(msg("Include warm-up prompt"))}
            value={exportState.includeWarmUpPrompt}
            onChange={(value) =>
              dispatchPortabilityWorkflow({
                scope: "export",
                action: { type: "set_include_warm_up_prompt", environmentId, value },
              })
            }
          />
          <FieldRow
            key={`export-password:${environmentId}:${passwordFieldKey}`}
            label={m(msg("Password"))}
            placeholder={m(msg("Private archive password"))}
            defaultValue={passwordText}
            secret
            verbatim
            disabled={exporting}
            onChange={(password) =>
              dispatchPortabilityWorkflow({
                scope: "export",
                action: { type: "set_password_draft", environmentId, password },
              })
            }
          />
          <FieldRow
            key={`export-confirm:${environmentId}:${passwordFieldKey}`}
            label={m(msg("Confirm"))}
            placeholder={m(msg("Repeat password"))}
            defaultValue={confirmPassword}
            secret
            verbatim
            disabled={exporting}
            onChange={setConfirmPassword}
          />
          {summary.requiresPasswordLossAcknowledgement ? (
            <ToggleRow
              title={m(msg("I understand lost passwords cannot be recovered"))}
              value={exportState.acknowledgePasswordLossWarning}
              onChange={(acknowledged) =>
                dispatchPortabilityWorkflow({
                  scope: "export",
                  action: { type: "set_password_loss_acknowledged", environmentId, acknowledged },
                })
              }
            />
          ) : null}
          {summary.requiresRotatingSessionAcknowledgement ? (
            <ToggleRow
              title={m(msg("I understand live logins may sign out another online device"))}
              value={exportState.acknowledgeRotatingSessionWarning}
              onChange={(acknowledged) =>
                dispatchPortabilityWorkflow({
                  scope: "export",
                  action: {
                    type: "set_rotating_session_acknowledged",
                    environmentId,
                    acknowledged,
                  },
                })
              }
            />
          ) : null}
        </GroupedSection>
        {summary.warnings.length > 0 ? (
          <GroupedSection title={m(msg("Warnings"))} separated>
            {summary.warnings.map((warning) => (
              <TextBlock
                key={warning.instanceId}
                title={warning.displayName}
                lines={[
                  ...warning.reasons.map((item) => item.message),
                  ...warning.fallbackAlternatives.map((alt) => alt.description ?? alt.label),
                ]}
              />
            ))}
          </GroupedSection>
        ) : null}
        {error === null ? null : (
          <GroupedSection>
            <ProblemRow title={m(msg("Export failed"))} reason={error} />
          </GroupedSection>
        )}
        {statusMessage === null ? null : <Note>{statusMessage}</Note>}
        <GroupedSection separated>
          <ActionRow
            icon="square.and.arrow.up"
            title={m(msg("Export .t3accounts archive"))}
            busy={exporting}
            busyTitle={m(msg("Encrypting and exporting…"))}
            spinner
            disabled={!canRunExport}
            line={summary.blockingReasons[0]}
            onPress={() => void runExport()}
          />
          <ActionRow
            icon="xmark"
            title={m(msg("Cancel"))}
            destructive
            disabled={exporting}
            onPress={cancelExport}
          />
        </GroupedSection>
      </SettingsPage>
    </View>
  );
}

// ── Import Screen ──

function resolutionLabel(resolution: PortabilityDuplicateResolution, resolve: MessageResolver) {
  switch (resolution) {
    case "skip":
      return resolve(msg("Skip"));
    case "import_as_new":
      return resolve(msg("Import as new copy"));
    case "replace":
      return resolve(msg("Replace existing account"));
  }
}

export function ProviderPortabilityImportScreen() {
  const m = useMessages();
  const route = useRoute();
  const preferredId = (route.params as SettingsRoutes["ProviderPortabilityImport"])?.environmentId;
  const { enabled, active, setSelectedId } = usePortabilityEnvironments(preferredId);
  const environmentId = active?.entry.target.environmentId ?? null;
  const workflow = useAtomValue(portabilityWorkflowAtom);
  const importState =
    environmentId === null
      ? null
      : (workflow.importsByEnvironment[environmentId] ??
        createEnvironmentImportReviewState(environmentId));
  const canInspect = useAtomValue(portabilityCommands.inspectArchive.permissionAtom(environmentId));
  const canCommit = useAtomValue(portabilityCommands.commitImport.permissionAtom(environmentId));

  const [password, setPassword] = useState("");
  const [passwordFieldKey, setPasswordFieldKey] = useState(0);
  const [busy, setBusy] = useState<"picking" | "inspecting" | "committing" | "cancelling" | null>(
    null,
  );
  const [error, setError] = useState<string | null>(null);

  if (active === null || environmentId === null || importState === null) {
    return (
      <View layout={{ flex: 1 }}>
        <NavigationBar itemStyle="standard" title={{ text: m(msg("Import accounts")) }} />
        <SettingsPage>
          <Note>
            {m(
              msg(
                "Connect an environment with provider account portability enabled to import accounts.",
              ),
            )}
          </Note>
        </SettingsPage>
      </View>
    );
  }

  const pickFile = async () => {
    if (busy !== null) return;
    setBusy("picking");
    setError(null);
    try {
      const picked = await pickPortabilityArchiveFile(undefined, mNow);
      if (picked === null) return;
      dispatchPortabilityWorkflow({
        scope: "import",
        action: {
          type: "set_archive_draft",
          environmentId,
          fileName: picked.name,
          archiveBytesBase64: picked.base64,
          password,
        },
      });
    } catch (pickError) {
      setError(
        pickError instanceof Error
          ? pickError.message
          : mNow(msg("Could not read the selected .t3accounts file.")),
      );
    } finally {
      setBusy(null);
    }
  };

  const inspect = async () => {
    dismissKeyboard();
    const draft = importState.secretDraft;
    if (
      busy !== null ||
      !canInspect ||
      draft === null ||
      password.trim().length < T3_ACCOUNTS_MIN_PASSWORD_LENGTH
    ) {
      return;
    }
    setBusy("inspecting");
    setError(null);
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.inspectArchive,
      {
        environmentId,
        input: {
          archiveBytesBase64: draft.archiveBytesBase64,
          password: Redacted.make(password),
        },
      },
      { reportFailure: false },
    );
    setBusy(null);
    setPassword("");
    setPasswordFieldKey((current) => current + 1);
    if (result._tag !== "Success") {
      setError(
        commandFailureText(result, mNow, mNow(msg("Could not decrypt or inspect the archive."))),
      );
      return;
    }
    dispatchPortabilityWorkflow({
      scope: "import",
      action: { type: "hydrate_review", environmentId, review: result.value },
    });
  };

  const cancelReview = async () => {
    const review = importState.review;
    if (busy !== null || review === null) return;
    setBusy("cancelling");
    setError(null);
    await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.cancelReview,
      { environmentId, input: { reviewId: review.reviewId } },
      { reportFailure: false },
    );
    dispatchPortabilityWorkflow({
      scope: "import",
      action: { type: "mark_review_status", environmentId, status: "cancelled" },
    });
    dispatchPortabilityWorkflow({
      scope: "import",
      action: { type: "wipe_secret_draft", environmentId },
    });
    setBusy(null);
  };

  const commit = async (retryPrevious?: NonNullable<typeof importState.lastCommitResult>) => {
    if (busy !== null || !canCommit) return;
    const operationId = PortabilityOperationId.make(randomUUID());
    const built = retryPrevious
      ? buildMixedRetryCommitInput(importState, retryPrevious, { operationId }, mNow)
      : buildPortabilityCommitInput(importState, { operationId }, mNow);
    if (!built.ok) {
      setError(built.message);
      return;
    }
    setBusy("committing");
    setError(null);
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.commitImport,
      { environmentId, input: built.commitInput },
      { reportFailure: false },
    );
    setBusy(null);
    if (result._tag !== "Success") {
      setError(commandFailureText(result, mNow, mNow(msg("Could not import provider accounts."))));
      return;
    }
    dispatchPortabilityWorkflow({
      scope: "import",
      action: { type: "record_commit_result", environmentId, result: result.value },
    });
  };

  const validation = validateReviewForCommit(importState, undefined, m);
  const review = importState.review;
  const unresolved =
    importState.lastCommitResult === null
      ? []
      : extractUnresolvedEntries(importState.lastCommitResult);

  return (
    <View layout={{ flex: 1 }}>
      <NavigationBar itemStyle="standard" title={{ text: m(msg("Import accounts")) }} />
      <SettingsPage lazy>
        <EnvironmentSelectorSection
          enabled={enabled}
          active={active}
          onSelect={(nextId) => {
            setSelectedId(nextId);
            setPassword("");
            setPasswordFieldKey((current) => current + 1);
            setError(null);
          }}
        />
        {importState.invalidatedReason !== null ? (
          <GroupedSection title={m(msg("Interrupted workflow recovery"))} separated>
            <TextBlock
              tone="danger"
              title={m(msg("Inspection cleared"))}
              lines={[
                m(
                  msg`The previous import review was invalidated (${{ reason: importState.invalidatedReason }}) and secret drafts were wiped. Pick and inspect the archive again to continue.`,
                ),
              ]}
            />
            <ActionRow
              icon="arrow.counterclockwise"
              title={m(msg("Start fresh"))}
              onPress={() =>
                dispatchPortabilityWorkflow({
                  scope: "import",
                  action: { type: "reset_environment", environmentId },
                })
              }
            />
          </GroupedSection>
        ) : null}
        {review !== null &&
        (review.status === "cancelled" || review.status === "expired") &&
        importState.invalidatedReason === null ? (
          <Note>
            {review.status === "cancelled"
              ? m(msg("Review cancelled. Inspect the archive again to import."))
              : m(msg("Review expired. Inspect the archive again to import."))}
          </Note>
        ) : null}
        <GroupedSection title={m(msg("Archive file"))} separated>
          <ActionRow
            icon="doc"
            title={importState.fileName ?? m(msg("Choose .t3accounts file"))}
            busy={busy === "picking"}
            busyTitle={m(msg("Reading archive…"))}
            line={
              importState.secretDraft === null
                ? m(msg("Encrypted .t3accounts bundle up to 8 MiB"))
                : m(msg("Ready to inspect"))
            }
            onPress={() => void pickFile()}
          />
          <FieldRow
            key={`import-password:${environmentId}:${passwordFieldKey}`}
            label={m(msg("Password"))}
            placeholder={m(msg("Archive password"))}
            defaultValue={password}
            secret
            verbatim
            disabled={busy !== null}
            onChange={setPassword}
          />
          <ActionRow
            icon="magnifyingglass"
            title={m(msg("Inspect archive"))}
            busy={busy === "inspecting"}
            busyTitle={m(msg("Decrypting and inspecting…"))}
            spinner
            disabled={
              !canInspect ||
              busy !== null ||
              importState.secretDraft === null ||
              password.trim().length < T3_ACCOUNTS_MIN_PASSWORD_LENGTH
            }
            onPress={() => void inspect()}
          />
        </GroupedSection>
        {review !== null && review.status === "active" ? (
          <>
            <GroupedSection
              title={m(msg("Review"))}
              separated
              footer={
                review.sourceEnvironmentHint?.label
                  ? m(msg`Exported from ${{ host: review.sourceEnvironmentHint.label }}.`)
                  : undefined
              }
            >
              <StatusRow
                title={m(msg`${{ count: String(review.entries.length) }} entries in archive`)}
              />
              <ActionRow
                icon="xmark"
                title={m(msg("Cancel review"))}
                destructive
                busy={busy === "cancelling"}
                onPress={() => void cancelReview()}
              />
            </GroupedSection>
            {review.entries.map((entry: PortabilityReviewEntry) => {
              const decision = importState.decisionsByLocalId[entry.archiveLocalId];
              if (!decision) return null;
              const notes = [
                ...entry.reasons.map((item) => item.message),
                ...(entry.unavailableModels.length > 0
                  ? [m(msg`Unavailable models: ${{ models: entry.unavailableModels.join(", ") }}`)]
                  : []),
                ...(entry.linkedAccountHint
                  ? [
                      m(
                        msg`Linked hint from ${{ host: entry.linkedAccountHint.hostLabel ?? entry.linkedAccountHint.hostEnvironmentId }} (requires host approval after import).`,
                      ),
                    ]
                  : []),
                ...entry.fallbackAlternatives.map((alt) => alt.description ?? alt.label),
              ];
              return (
                <GroupedSection
                  key={entry.archiveLocalId}
                  title={`${entry.displayName} (${entry.driver})`}
                  separated
                  {...(notes.length > 0 ? { footer: notes.join(" ") } : {})}
                >
                  <StatusRow
                    title={compatibilityLabel(entry.compatibility, m)}
                    value={conflictStatusLabel(entry.conflictStatus, m)}
                  />
                  {entry.allowedResolutions.map((resolution) => (
                    <ChoiceRow
                      key={resolution}
                      title={resolutionLabel(resolution, m)}
                      selected={decision.resolution === resolution}
                      onPress={() =>
                        dispatchPortabilityWorkflow({
                          scope: "import",
                          action: {
                            type: "set_entry_resolution",
                            environmentId,
                            archiveLocalId: entry.archiveLocalId,
                            resolution,
                          },
                        })
                      }
                    />
                  ))}
                  {decision.resolution !== "skip" ? (
                    <FieldRow
                      label={m(msg("Display name"))}
                      defaultValue={decision.displayName ?? entry.displayName}
                      verbatim
                      onChange={(displayName) =>
                        dispatchPortabilityWorkflow({
                          scope: "import",
                          action: {
                            type: "set_entry_display_name",
                            environmentId,
                            archiveLocalId: entry.archiveLocalId,
                            displayName,
                          },
                        })
                      }
                    />
                  ) : null}
                  {decision.resolution !== "skip" &&
                  (entry.compatibility === "uninstalled_driver" ||
                    entry.compatibility === "unsupported_models") ? (
                    <ToggleRow
                      title={m(msg("Import disabled config only"))}
                      value={decision.allowDisabledConfigOnly}
                      onChange={(allowDisabledConfigOnly) =>
                        dispatchPortabilityWorkflow({
                          scope: "import",
                          action: {
                            type: "set_entry_allow_disabled_config_only",
                            environmentId,
                            archiveLocalId: entry.archiveLocalId,
                            allowDisabledConfigOnly,
                          },
                        })
                      }
                    />
                  ) : null}
                  {decision.resolution !== "skip"
                    ? entry.endpointReviewItems.map((endpoint) => {
                        const approved = decision.approvedEndpointOrigins.includes(
                          endpoint.endpointOrigin,
                        );
                        return (
                          <ToggleRow
                            key={endpoint.endpointOrigin}
                            title={m(msg`Approve endpoint ${{ origin: endpoint.endpointOrigin }}`)}
                            description={endpoint.warning}
                            value={approved}
                            onChange={(nextApproved) =>
                              dispatchPortabilityWorkflow({
                                scope: "import",
                                action: {
                                  type: "set_endpoint_approval",
                                  environmentId,
                                  archiveLocalId: entry.archiveLocalId,
                                  endpointOrigin: endpoint.endpointOrigin,
                                  approved: nextApproved,
                                },
                              })
                            }
                          />
                        );
                      })
                    : null}
                  {decision.resolution !== "skip"
                    ? entry.vaultReviewItems.map((vault) => {
                        const ref = {
                          provider: vault.secretProvider,
                          reference: vault.referencePath,
                        };
                        const approved = decision.approvedVaultReferences.some(
                          (item) =>
                            item.provider === ref.provider && item.reference === ref.reference,
                        );
                        return (
                          <ToggleRow
                            key={`${vault.secretProvider}:${vault.referencePath}`}
                            title={m(msg`Approve secret ref ${{ path: vault.referencePath }}`)}
                            description={
                              vault.availableOnDestination
                                ? vault.targetField
                                : m(
                                    msg`Unavailable on destination (${{ field: vault.targetField }})`,
                                  )
                            }
                            value={approved}
                            onChange={(nextApproved) =>
                              dispatchPortabilityWorkflow({
                                scope: "import",
                                action: {
                                  type: "set_vault_approval",
                                  environmentId,
                                  archiveLocalId: entry.archiveLocalId,
                                  reference: ref,
                                  approved: nextApproved,
                                },
                              })
                            }
                          />
                        );
                      })
                    : null}
                  {decision.resolution !== "skip" && entry.hasWarmUpPreference ? (
                    <ToggleRow
                      title={m(msg("Import warm-up preference"))}
                      value={decision.includeWarmUpPreference}
                      onChange={(includeWarmUpPreference) =>
                        dispatchPortabilityWorkflow({
                          scope: "import",
                          action: {
                            type: "set_entry_warm_up_opt_in",
                            environmentId,
                            archiveLocalId: entry.archiveLocalId,
                            includeWarmUpPreference,
                          },
                        })
                      }
                    />
                  ) : null}
                </GroupedSection>
              );
            })}
            <GroupedSection title={m(msg("Warm-up options"))} separated>
              <ToggleRow
                title={m(msg("Map warm-up preferences"))}
                value={importState.warmUpOptions.mapPreferences}
                onChange={(mapPreferences) =>
                  dispatchPortabilityWorkflow({
                    scope: "import",
                    action: {
                      type: "set_warm_up_options",
                      environmentId,
                      patch: { mapPreferences },
                    },
                  })
                }
              />
              <ToggleRow
                title={m(msg("Enable warm-up automation"))}
                value={importState.warmUpOptions.enableAutomation}
                onChange={(enableAutomation) =>
                  dispatchPortabilityWorkflow({
                    scope: "import",
                    action: {
                      type: "set_warm_up_options",
                      environmentId,
                      patch: { enableAutomation },
                    },
                  })
                }
              />
              <ToggleRow
                title={m(msg("Replace shared warm-up prompt"))}
                value={importState.warmUpOptions.replaceSharedPrompt}
                onChange={(replaceSharedPrompt) =>
                  dispatchPortabilityWorkflow({
                    scope: "import",
                    action: {
                      type: "set_warm_up_options",
                      environmentId,
                      patch: { replaceSharedPrompt },
                    },
                  })
                }
              />
            </GroupedSection>
            <GroupedSection separated>
              <ActionRow
                icon="checkmark.circle"
                title={m(msg("Commit import"))}
                busy={busy === "committing"}
                busyTitle={m(msg("Importing accounts…"))}
                spinner
                disabled={!canCommit || busy !== null || !validation.valid}
                line={validation.valid ? undefined : validation.message}
                onPress={() => void commit()}
              />
            </GroupedSection>
          </>
        ) : null}
        {importState.lastCommitResult !== null ? (
          <GroupedSection title={m(msg("Import outcome"))} separated>
            {importState.lastCommitResult.outcomes.map((outcome) => (
              <StatusRow
                key={outcome.archiveLocalId}
                title={outcome.displayName ?? outcome.driver}
                value={commitOutcomeStatusLabel(outcome.status, m)}
                line={outcome.error?.message}
                lineTone={outcome.error ? "danger" : undefined}
              />
            ))}
            {unresolved.length > 0 ? (
              <ActionRow
                icon="arrow.clockwise"
                title={m(msg`Retry unresolved only (${{ count: String(unresolved.length) }})`)}
                busy={busy === "committing"}
                disabled={!canCommit || busy !== null}
                onPress={() => void commit(importState.lastCommitResult!)}
              />
            ) : null}
          </GroupedSection>
        ) : null}
        {error === null ? null : (
          <GroupedSection>
            <ProblemRow title={m(msg("Import failed"))} reason={error} />
          </GroupedSection>
        )}
      </SettingsPage>
    </View>
  );
}

// ── Single-Owner Handoff Screen ──

export function ProviderPortabilityHandoffScreen() {
  const m = useMessages();
  const navigation = useNavigation<StackNavigationProp<SettingsRoutes>>();
  const { environmentId, instanceId } = useRoute()
    .params as SettingsRoutes["ProviderPortabilityHandoff"];
  const presentations = useAtomValue(environmentPresentations.presentationsAtom);
  const source = presentations.get(environmentId);
  const destinations = [...presentations.values()].filter(
    (entry) =>
      entry.entry.target.environmentId !== environmentId &&
      entry.connection.phase === "connected" &&
      isProviderPortabilityEnabled(entry.serverConfig),
  );
  const [destinationId, setDestinationId] = useState<EnvironmentId | undefined>(
    destinations[0]?.entry.target.environmentId,
  );
  const activeDestination =
    destinations.find((entry) => entry.entry.target.environmentId === destinationId) ??
    destinations[0] ??
    null;
  const workflow = useAtomValue(portabilityWorkflowAtom);
  const handoffState =
    workflow.handoffsByEnvironment[environmentId] ?? createEnvironmentHandoffState(environmentId);
  const canPrepare = useAtomValue(portabilityCommands.prepareHandoff.permissionAtom(environmentId));
  const canConfirm = useAtomValue(portabilityCommands.confirmHandoff.permissionAtom(environmentId));
  const provider = useAtomValue(serverEnvironment.providersValueAtom(environmentId))?.find(
    (candidate) => candidate.instanceId === instanceId,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const authMethodId =
    (provider?.auth as { readonly methodId?: string } | undefined)?.methodId ?? "default";

  const prepare = async () => {
    if (busy || !canPrepare || activeDestination === null) return;
    setBusy(true);
    setError(null);
    const input = {
      sourceEnvironmentId: environmentId,
      destinationEnvironmentId: activeDestination.entry.target.environmentId,
      sourceInstanceId: instanceId,
      authMethodId,
    };
    dispatchPortabilityWorkflow({
      scope: "handoff",
      action: { type: "start_prepare", environmentId, input },
    });
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.prepareHandoff,
      { environmentId, input },
      { reportFailure: false },
    );
    setBusy(false);
    if (result._tag !== "Success") {
      const message =
        commandFailureText(
          result,
          mNow,
          mNow(msg("Single-owner handoff is unavailable for this account.")),
        ) ?? mNow(msg("Single-owner handoff is unavailable for this account."));
      setError(message);
      dispatchPortabilityWorkflow({
        scope: "handoff",
        action: {
          type: "fail_handoff",
          environmentId,
          error: { code: "handoff_unavailable", message, retryable: false },
        },
      });
      return;
    }
    dispatchPortabilityWorkflow({
      scope: "handoff",
      action: { type: "hydrate_handoff_review", environmentId, review: result.value },
    });
  };

  const submitDecision = async (decision: "confirm" | "cancel") => {
    if (busy || !canConfirm) return;
    const built = buildHandoffConfirmInput(handoffState, decision, Date.now(), mNow);
    if (!built.ok) {
      setError(built.message);
      return;
    }
    setBusy(true);
    setError(null);
    if (decision === "confirm") {
      dispatchPortabilityWorkflow({
        scope: "handoff",
        action: { type: "mark_confirming", environmentId },
      });
    }
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.confirmHandoff,
      { environmentId, input: built.input },
      { reportFailure: false },
    );
    setBusy(false);
    if (result._tag !== "Success") {
      setError(commandFailureText(result, mNow, mNow(msg("Could not complete account handoff."))));
      return;
    }
    dispatchPortabilityWorkflow({
      scope: "handoff",
      action: { type: "record_handoff_outcome", environmentId, outcome: result.value },
    });
    if (result.value.status === "cancelled" && navigation.isFocused()) {
      navigation.goBack();
    }
  };

  return (
    <View layout={{ flex: 1 }}>
      <NavigationBar itemStyle="standard" title={{ text: m(msg("Transfer account")) }} />
      <SettingsPage lazy>
        <GroupedSection title={m(msg("Source"))} separated>
          <StatusRow
            title={provider?.displayName ?? String(instanceId)}
            value={source?.entry.target.label}
          />
        </GroupedSection>
        {destinations.length === 0 ? (
          <Note>
            {m(
              msg(
                "Connect another environment with provider account portability enabled to transfer this account.",
              ),
            )}
          </Note>
        ) : (
          <GroupedSection title={m(msg("Destination"))} separated>
            {destinations.map((entry) => (
              <ChoiceRow
                key={entry.entry.target.environmentId}
                title={entry.entry.target.label}
                selected={
                  entry.entry.target.environmentId === activeDestination?.entry.target.environmentId
                }
                disabled={busy}
                onPress={() => setDestinationId(entry.entry.target.environmentId)}
              />
            ))}
            <ActionRow
              icon="arrow.left.arrow.right"
              title={m(msg("Prepare handoff"))}
              busy={busy && handoffState.phase === "preparing"}
              disabled={busy || !canPrepare || activeDestination === null}
              onPress={() => void prepare()}
            />
          </GroupedSection>
        )}
        {handoffState.review !== null ? (
          <GroupedSection title={m(msg("Source impact"))} separated>
            <TextBlock
              title={handoffImpactLabel(handoffState.review.sourceImpact.impactKind, m)}
              lines={[
                handoffState.review.sourceImpact.summary,
                ...handoffState.review.alternatives.map((alt) => alt.description ?? alt.label),
              ]}
            />
            <ToggleRow
              title={m(msg("Confirm source account impact"))}
              value={handoffState.acceptedSourceImpact}
              disabled={busy || handoffState.phase !== "reviewing"}
              onChange={(accepted) =>
                dispatchPortabilityWorkflow({
                  scope: "handoff",
                  action: { type: "set_accepted_source_impact", environmentId, accepted },
                })
              }
            />
            <ActionRow
              icon="checkmark.circle"
              title={m(msg("Confirm transfer"))}
              busy={busy && handoffState.phase === "confirming"}
              disabled={busy || !canConfirm || !canConfirmHandoff(handoffState)}
              onPress={() => void submitDecision("confirm")}
            />
            <ActionRow
              icon="xmark"
              title={m(msg("Cancel handoff"))}
              destructive
              disabled={busy}
              onPress={() => void submitDecision("cancel")}
            />
          </GroupedSection>
        ) : null}
        {handoffState.outcome !== null ? (
          <GroupedSection title={m(msg("Outcome"))} separated>
            <StatusRow
              title={handoffOutcomeLabel(handoffState.outcome.status, m)}
              line={handoffState.outcome.error?.message}
              lineTone={handoffState.outcome.error ? "danger" : undefined}
            />
          </GroupedSection>
        ) : null}
        {error === null ? null : (
          <GroupedSection>
            <ProblemRow title={m(msg("Handoff unavailable"))} reason={error} />
          </GroupedSection>
        )}
      </SettingsPage>
    </View>
  );
}

// ── Linked Accounts & Grants Screen ──

export function ProviderPortabilityLinkedScreen() {
  const m = useMessages();
  const route = useRoute();
  const preferredId = (route.params as SettingsRoutes["ProviderPortabilityLinked"])?.environmentId;
  const { enabled, active, setSelectedId } = usePortabilityEnvironments(preferredId);
  const environmentId = active?.entry.target.environmentId ?? null;
  const linked = useLinkedAccountsForEnvironment(environmentId);
  const onlineHostIds = readOnlineEnvironmentIds();
  const presentations = useAtomValue(environmentPresentations.presentationsAtom);

  const canRequest = useAtomValue(
    portabilityCommands.requestLinkedGrant.permissionAtom(environmentId),
  );
  const canDecide = useAtomValue(
    portabilityCommands.decideLinkedGrant.permissionAtom(environmentId),
  );
  const canRevoke = useAtomValue(
    portabilityCommands.revokeLinkedGrant.permissionAtom(environmentId),
  );
  const canUnlink = useAtomValue(
    portabilityCommands.unlinkLinkedAccount.permissionAtom(environmentId),
  );

  const hostCandidates = enabled.filter(
    (entry) => entry.entry.target.environmentId !== environmentId,
  );
  const [selectedHostId, setSelectedHostId] = useState<EnvironmentId | undefined>(
    hostCandidates[0]?.entry.target.environmentId,
  );
  const activeHost =
    hostCandidates.find((entry) => entry.entry.target.environmentId === selectedHostId) ??
    hostCandidates[0] ??
    null;
  const hostProviders = useAtomValue(
    activeHost === null
      ? NO_PROVIDERS_ATOM
      : serverEnvironment.providersValueAtom(activeHost.entry.target.environmentId),
  );
  const [selectedHostInstanceId, setSelectedHostInstanceId] = useState<
    ProviderInstanceId | undefined
  >(undefined);
  const effectiveHostInstance =
    hostProviders?.find((p) => p.instanceId === selectedHostInstanceId) ??
    hostProviders?.[0] ??
    null;
  const [allowHostMode, setAllowHostMode] = useState(true);
  const [allowLocalAuthMode, setAllowLocalAuthMode] = useState(true);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (active === null || environmentId === null) {
    return (
      <View layout={{ flex: 1 }}>
        <NavigationBar itemStyle="standard" title={{ text: m(msg("Linked accounts")) }} />
        <SettingsPage>
          <Note>
            {m(
              msg(
                "Connect an environment with provider account portability enabled to manage linked accounts.",
              ),
            )}
          </Note>
        </SettingsPage>
      </View>
    );
  }

  const refresh = async () => {
    if (busy || !readEnvironmentScope(environmentId, AuthOrchestrationReadScope)) return;
    setBusy(true);
    setError(null);
    const reconciled = await refreshAndReconcileLinkedAccounts(environmentId);
    setBusy(false);
    if (reconciled !== null && reconciled.clearedPendingGrantIds.length > 0) {
      setNotice(mNow(msg("Synced pending offline unlinks with reconnected hosts.")));
    }
  };

  const unlinkReference = async (reference: LinkedProviderAccountReference) => {
    if (busy || !canUnlink) return;
    const hostOnline = onlineHostIds.has(reference.hostEnvironmentId);
    const confirmed = await confirm({
      title: mNow(msg("Unlink account?")),
      message: hostOnline
        ? mNow(msg`Remove linked access to ${{ name: reference.displayName }}.`)
        : mNow(
            msg`Host ${{ host: reference.hostLabel ?? reference.hostEnvironmentId }} is offline. Remove locally now and revoke on the host when it reconnects.`,
          ),
      confirmText: mNow(msg("Unlink")),
      destructive: true,
    });
    if (!confirmed) return;
    setBusy(true);
    setError(null);
    if (!hostOnline) {
      markOfflineLinkedAccountUnlink(environmentId, reference.grantId);
    }
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.unlinkLinkedAccount,
      { environmentId, input: { grantId: reference.grantId, offline: !hostOnline } },
      { reportFailure: false },
    );
    setBusy(false);
    if (result._tag !== "Success") {
      setError(
        commandFailureText(result, mNow, mNow(msg("Could not unlink the provider account."))),
      );
      return;
    }
    const presentation = formatLinkedUnlinkOutcome(result.value, reference.hostLabel, mNow);
    setNotice(presentation.detail);
    await refreshAndReconcileLinkedAccounts(environmentId, { syncPendingRevocations: false });
  };

  const decideGrant = async (
    grant: LinkedProviderAccountGrant,
    approved: boolean,
    modes: ReadonlyArray<LinkedExecutionMode>,
  ) => {
    if (busy || !canDecide) return;
    setBusy(true);
    setError(null);
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.decideLinkedGrant,
      {
        environmentId,
        input: {
          grantId: grant.grantId,
          approved,
          approvedExecutionModes: approved ? [...modes] : [],
          approvedScopes: approved ? [...grant.scopes] : [],
          ...(grant.maxRuntimeMode === undefined ? {} : { maxRuntimeMode: grant.maxRuntimeMode }),
        },
      },
      { reportFailure: false },
    );
    setBusy(false);
    if (result._tag !== "Success") {
      setError(commandFailureText(result, mNow, mNow(msg("Could not update grant decision."))));
      return;
    }
    await refreshAndReconcileLinkedAccounts(environmentId);
  };

  const revokeGrant = async (grant: LinkedProviderAccountGrant) => {
    if (busy || !canRevoke) return;
    setBusy(true);
    setError(null);
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.revokeLinkedGrant,
      { environmentId, input: { grantId: grant.grantId } },
      { reportFailure: false },
    );
    setBusy(false);
    if (result._tag !== "Success") {
      setError(commandFailureText(result, mNow, mNow(msg("Could not revoke linked grant."))));
      return;
    }
    await refreshAndReconcileLinkedAccounts(environmentId);
  };

  const requestGrant = async () => {
    if (busy || !canRequest || activeHost === null || effectiveHostInstance === null) return;
    const modes: LinkedExecutionMode[] = [];
    if (allowHostMode) modes.push("host");
    if (allowLocalAuthMode) modes.push("local_host_auth");
    if (modes.length === 0) {
      setError(mNow(msg("Select at least one execution mode to request.")));
      return;
    }
    setBusy(true);
    setError(null);
    const [firstMode, ...restModes] = modes;
    const result = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.requestLinkedGrant,
      {
        environmentId,
        input: {
          hostEnvironmentId: activeHost.entry.target.environmentId,
          hostInstanceIds: [effectiveHostInstance.instanceId],
          requestedExecutionModes: [firstMode!, ...restModes],
          requestedScopes: [],
        },
      },
      { reportFailure: false },
    );
    setBusy(false);
    if (result._tag !== "Success") {
      setError(
        commandFailureText(result, mNow, mNow(msg("Could not request linked account grant."))),
      );
      return;
    }
    setNotice(mNow(msg("Linked account grant requested.")));
    await refreshAndReconcileLinkedAccounts(environmentId);
  };

  return (
    <View layout={{ flex: 1 }}>
      <NavigationBar itemStyle="standard" title={{ text: m(msg("Linked accounts")) }} />
      <SettingsPage lazy>
        <EnvironmentSelectorSection
          enabled={enabled}
          active={active}
          onSelect={(nextId) => {
            setSelectedId(nextId);
            setError(null);
            setNotice(null);
          }}
        />
        <GroupedSection separated>
          <ActionRow
            icon="arrow.clockwise"
            title={m(msg("Refresh & reconcile links"))}
            busy={busy}
            busyTitle={m(msg("Reconciling…"))}
            onPress={() => void refresh()}
          />
        </GroupedSection>
        {notice === null ? null : <Note>{notice}</Note>}
        {linked.error === null ? null : (
          <GroupedSection>
            <ProblemRow title={m(msg("Could not load linked accounts"))} reason={linked.error} />
          </GroupedSection>
        )}
        <GroupedSection
          title={m(msg("Linked accounts on this environment"))}
          separated
          footer={m(msg("Credentials stay on the host environment and are never copied here."))}
        >
          {linked.references.length === 0 ? (
            <Note>{m(msg("No linked accounts configured on this environment."))}</Note>
          ) : (
            linked.references.map((reference) => {
              const hostOnline =
                presentations.get(reference.hostEnvironmentId)?.connection.phase === "connected";
              const status = formatLinkedAccountStatus(
                {
                  status:
                    reference.status === "active" && !hostOnline
                      ? "host_offline"
                      : reference.status,
                  hostLabel: reference.hostLabel,
                  lastError: reference.lastError,
                },
                m,
              );
              return (
                <View key={reference.grantId}>
                  <StatusRow
                    title={`${reference.displayName} · ${status.badge}`}
                    value={reference.allowedExecutionModes
                      .map((mode) => formatExecutionModeLabel(mode, m))
                      .join(", ")}
                    line={status.detail}
                    lineTone={status.tone === "error" ? "danger" : undefined}
                  />
                  <ActionRow
                    icon="link.badge.plus"
                    title={
                      hostOnline
                        ? m(msg`Unlink ${{ name: reference.displayName }}`)
                        : m(msg`Unlink offline (${{ name: reference.displayName }})`)
                    }
                    destructive
                    disabled={busy || !canUnlink}
                    onPress={() => void unlinkReference(reference)}
                  />
                </View>
              );
            })
          )}
        </GroupedSection>
        <GroupedSection
          title={m(msg("Hosted grants"))}
          separated
          footer={m(msg("Onward delegation is disabled for all linked grants."))}
        >
          {linked.hostedGrants.length === 0 ? (
            <Note>{m(msg("No linked grants hosted by this environment."))}</Note>
          ) : (
            linked.hostedGrants.map((grant) => (
              <View key={grant.grantId}>
                <StatusRow
                  title={`${grant.consumer.label ?? grant.consumer.environmentId} (${grant.driver})`}
                  value={grantStatusLabel(grant.status, m)}
                  line={
                    grant.statusReason ??
                    grant.allowedExecutionModes
                      .map((mode) => formatExecutionModeLabel(mode, m))
                      .join(", ")
                  }
                />
                {grant.status === "pending" ? (
                  <>
                    <ActionRow
                      icon="checkmark.circle"
                      title={m(msg("Approve (host & local auth)"))}
                      disabled={busy || !canDecide}
                      onPress={() => void decideGrant(grant, true, ["host", "local_host_auth"])}
                    />
                    <ActionRow
                      icon="checkmark"
                      title={m(msg("Approve (host only)"))}
                      disabled={busy || !canDecide}
                      onPress={() => void decideGrant(grant, true, ["host"])}
                    />
                    <ActionRow
                      icon="checkmark"
                      title={m(msg("Approve (local auth only)"))}
                      disabled={busy || !canDecide}
                      onPress={() => void decideGrant(grant, true, ["local_host_auth"])}
                    />
                    <ActionRow
                      icon="xmark"
                      title={m(msg("Reject grant"))}
                      destructive
                      disabled={busy || !canDecide}
                      onPress={() => void decideGrant(grant, false, [])}
                    />
                  </>
                ) : grant.status === "active" ? (
                  <ActionRow
                    icon="xmark.circle"
                    title={m(msg("Revoke grant"))}
                    destructive
                    disabled={busy || !canRevoke}
                    onPress={() => void revokeGrant(grant)}
                  />
                ) : null}
              </View>
            ))
          )}
        </GroupedSection>
        {hostCandidates.length > 0 ? (
          <GroupedSection title={m(msg("Request linked grant"))} separated>
            <ValueRow
              label={m(msg("Host environment"))}
              value={activeHost?.entry.target.label ?? ""}
              chevron="down"
              menu={
                <MenuOverlay
                  accessibilityTitle={m(msg("Host environment"))}
                  items={hostCandidates.map((entry) => ({
                    id: entry.entry.target.environmentId,
                    title: entry.entry.target.label,
                    group: "",
                    on: entry.entry.target.environmentId === activeHost?.entry.target.environmentId,
                  }))}
                  onSelect={(id) => {
                    const picked = hostCandidates.find(
                      (entry) => entry.entry.target.environmentId === id,
                    );
                    if (picked) {
                      setSelectedHostId(picked.entry.target.environmentId);
                      setSelectedHostInstanceId(undefined);
                    }
                  }}
                />
              }
            />
            {effectiveHostInstance !== null && hostProviders !== null ? (
              <ValueRow
                label={m(msg("Host account"))}
                value={
                  effectiveHostInstance.displayName ?? String(effectiveHostInstance.instanceId)
                }
                chevron="down"
                menu={
                  <MenuOverlay
                    accessibilityTitle={m(msg("Host account"))}
                    items={hostProviders.map((candidate) => ({
                      id: candidate.instanceId,
                      title: candidate.displayName ?? String(candidate.instanceId),
                      group: "",
                      on: candidate.instanceId === effectiveHostInstance.instanceId,
                    }))}
                    onSelect={(id) =>
                      setSelectedHostInstanceId(
                        hostProviders.find((c) => c.instanceId === id)?.instanceId,
                      )
                    }
                  />
                }
              />
            ) : null}
            <ToggleRow
              title={m(msg("Allow host execution"))}
              value={allowHostMode}
              onChange={setAllowHostMode}
            />
            <ToggleRow
              title={m(msg("Allow local execution with host auth"))}
              value={allowLocalAuthMode}
              onChange={setAllowLocalAuthMode}
            />
            <ActionRow
              icon="link.badge.plus"
              title={m(msg("Request grant"))}
              disabled={busy || !canRequest || effectiveHostInstance === null}
              onPress={() => void requestGrant()}
            />
          </GroupedSection>
        ) : null}
        {error === null ? null : (
          <GroupedSection>
            <ProblemRow title={m(msg("Linked account error"))} reason={error} />
          </GroupedSection>
        )}
      </SettingsPage>
    </View>
  );
}
