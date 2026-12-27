import { useAtomValue } from "@effect/atom-react";
import {
  assessProviderPortabilityCompatibility,
  buildPortabilityExportRequest,
  createEnvironmentExportSelectionState,
  deriveExportSelectionSummary,
  exportSelectionReducer,
  type ExportAccountFieldOption,
} from "@t3tools/client-runtime/provider-portability";
import type { ProvidersEnvironment } from "@t3tools/client-runtime/providers-matrix";
import { runAtomCommand } from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
} from "@t3tools/contracts/providerPortability";
import * as Option from "effect/Option";
import { useGT, useMessages } from "gt-react-native";
import { useCallback, useEffect, useReducer, useState } from "react";

import { AppText as Text } from "../../components/ui/AppText";
import * as Dialog from "../../components/ui/Dialog";
import { ListActionRow } from "../../components/ui/ListActionRow";
import { ListChoiceRow } from "../../components/ui/ListChoiceRow";
import { ListInputRow } from "../../components/ui/ListInputRow";
import { ListSection } from "../../components/ui/ListSection";
import { ListToggleRow } from "../../components/ui/ListToggleRow";
import { Sheet } from "../../components/ui/Sheet";
import { SheetFormScrollView } from "../../components/ui/SheetFormScrollView";
import { appAtomRegistry } from "../../state/atom-registry";
import { asExportStatusResult, portabilityCommands } from "../../state/providerPortability";
import { usePreparedConnection } from "../../state/session";
import {
  downloadPortabilityExportArchive,
  saveAndSharePortabilityArchive,
} from "./portabilityFiles";

export function ProviderPortabilityExportSheet(props: {
  readonly environments: ReadonlyArray<ProvidersEnvironment>;
  readonly initialEnvironmentId?: EnvironmentId;
  readonly onClose: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const [open, setOpen] = useState(true);
  const [selectedEnvId, setSelectedEnvId] = useState<EnvironmentId>(
    props.initialEnvironmentId ?? props.environments[0]!.environmentId,
  );
  const environment =
    props.environments.find((env) => env.environmentId === selectedEnvId) ?? props.environments[0]!;
  const prepared = Option.getOrNull(usePreparedConnection(environment.environmentId));
  const canExport = useAtomValue(
    portabilityCommands.exportArchive.permissionAtom(environment.environmentId),
  );
  const compatibility = assessProviderPortabilityCompatibility(
    environment.config?.environment.capabilities as Readonly<Record<string, unknown>> | undefined,
    m,
  );

  const [selectionState, dispatch] = useReducer(
    exportSelectionReducer,
    environment.environmentId,
    createEnvironmentExportSelectionState,
  );
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [loadingEligibility, setLoadingEligibility] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const loadEligibility = useCallback(async () => {
    setLoadingEligibility(true);
    setError(null);
    const exit = await runAtomCommand(
      appAtomRegistry,
      portabilityCommands.listEligibility,
      { environmentId: environment.environmentId, input: {} },
      { reportFailure: false },
    );
    setLoadingEligibility(false);
    if (exit._tag === "Success") {
      dispatch({
        type: "hydrate_eligibility",
        environmentId: environment.environmentId,
        result: exit.value,
      });
    } else {
      setError(gt`Could not load exportable provider accounts.`);
    }
  }, [environment.environmentId, gt]);

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- fetches account eligibility when the export sheet opens or switches environment
  useEffect(() => {
    void Promise.resolve().then(() => loadEligibility());
  }, [loadEligibility]);

  const accounts = selectionState.accountOrder
    .map((id) => selectionState.eligibilityByInstanceId[id])
    .filter((item): item is NonNullable<typeof item> => item !== undefined);

  const summary = deriveExportSelectionSummary(selectionState, m);
  const passwordTooShort = password.length > 0 && password.length < T3_ACCOUNTS_MIN_PASSWORD_LENGTH;
  const passwordTooLong = password.length > T3_ACCOUNTS_MAX_PASSWORD_LENGTH;
  const passwordMismatch = confirmPassword.length > 0 && password !== confirmPassword;

  const toggleOption = (
    instanceId: ProviderInstanceId,
    option: ExportAccountFieldOption,
    value: boolean,
  ) => {
    dispatch({
      type: "set_account_option",
      environmentId: environment.environmentId,
      instanceId,
      option,
      value,
    });
  };

  const handlePasswordChange = (next: string) => {
    setPassword(next);
    dispatch({
      type: "set_password_draft",
      environmentId: environment.environmentId,
      password: next.length > 0 ? next : null,
    });
  };

  const handleExport = async () => {
    if (submitting || !canExport) return;
    if (password !== confirmPassword) {
      setError(gt`Passwords do not match.`);
      return;
    }
    if (!prepared) {
      setError(gt`Environment connection is not ready.`);
      return;
    }
    const built = buildPortabilityExportRequest(selectionState, undefined, m);
    if (!built.ok) {
      setError(built.blockingReasons.join(" ") || gt`Check your export selection and password.`);
      return;
    }
    setSubmitting(true);
    setError(null);
    setStatusMessage(null);
    const exportFileName = `${environment.label || "t3"}-accounts.t3accounts`;
    const dialogTitle = gt`Save encrypted provider accounts`;
    try {
      const exit = await runAtomCommand(
        appAtomRegistry,
        portabilityCommands.exportArchive,
        { environmentId: environment.environmentId, input: built.secretRequest },
        { reportFailure: false },
      );
      if (exit._tag !== "Success") {
        setError(gt`Export failed. Verify your selection and password and try again.`);
      } else {
        const status = asExportStatusResult(exit.value);
        if (!status) {
          setError(gt`Export completed without a downloadable archive reference.`);
        } else {
          const bytes = await downloadPortabilityExportArchive({
            prepared,
            operationId: status.operationId,
          });
          const shared = await saveAndSharePortabilityArchive({
            fileName: exportFileName,
            bytes,
            dialogTitle,
          });
          if (shared.shared) {
            setStatusMessage(gt`Encrypted .t3accounts archive exported.`);
            handlePasswordChange("");
            setConfirmPassword("");
          } else {
            setStatusMessage(gt`Export cancelled.`);
          }
        }
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : gt`Could not export archive.`);
    }
    setSubmitting(false);
  };

  const handleCancel = () => {
    if (submitting) {
      Dialog.alert(
        gt`Cancel export?`,
        gt`An export is currently in progress.`,
        [
          { text: gt`Keep waiting`, style: "cancel" },
          {
            text: gt`Close`,
            style: "destructive",
            onPress: () => setOpen(false),
          },
        ],
        { cancelable: true },
      );
      return;
    }
    setOpen(false);
  };

  return (
    <Sheet
      title={gt`Export provider accounts`}
      open={open}
      fullHeight
      dismissDisabled={submitting}
      onCloseRequest={handleCancel}
      onClose={props.onClose}
      confirm={{
        label: gt`Export`,
        loading: submitting,
        disabled:
          submitting ||
          !canExport ||
          summary.selectedCount === 0 ||
          password.length < T3_ACCOUNTS_MIN_PASSWORD_LENGTH ||
          password.length > T3_ACCOUNTS_MAX_PASSWORD_LENGTH ||
          password !== confirmPassword ||
          !selectionState.acknowledgePasswordLossWarning ||
          (summary.requiresRotatingSessionAcknowledgement &&
            !selectionState.acknowledgeRotatingSessionWarning),
        onPress: () => void handleExport(),
      }}
    >
      <SheetFormScrollView>
        {props.environments.length > 1 ? (
          <ListSection title={gt`Environment`} separated>
            {props.environments.map((env) => (
              <ListChoiceRow
                key={env.environmentId}
                label={env.label}
                selected={env.environmentId === environment.environmentId}
                disabled={submitting}
                onPress={() => setSelectedEnvId(env.environmentId)}
              />
            ))}
          </ListSection>
        ) : null}

        {!compatibility.supported && compatibility.unavailableReason ? (
          <ListSection
            title={gt`Compatibility`}
            footer={compatibility.fallbackMessage ?? undefined}
          >
            <Text className="px-4 py-3 text-sm text-foreground-muted">
              {compatibility.unavailableReason}
            </Text>
          </ListSection>
        ) : null}

        <ListSection
          title={gt`Accounts`}
          footer={
            loadingEligibility
              ? gt`Loading eligible accounts…`
              : gt`Only eligible independent accounts can be exported.`
          }
          separated
        >
          {accounts.length === 0 && !loadingEligibility ? (
            <Text className="px-4 py-3 text-sm text-foreground-muted">
              {gt`No provider accounts found on this environment.`}
            </Text>
          ) : null}
          {accounts.map((account) => {
            const draft = selectionState.accounts[account.instanceId];
            const selected = draft?.selected ?? false;
            const eligible =
              account.canExportConfig ||
              account.canExportCredential ||
              account.canExportSecretReference;
            return (
              <ListChoiceRow
                key={account.instanceId}
                label={account.displayName}
                description={
                  eligible
                    ? account.driver
                    : (account.reasons[0]?.message ?? gt`Not eligible for export`)
                }
                multiple
                selected={selected}
                disabled={!eligible || submitting}
                onPress={() =>
                  dispatch({
                    type: "toggle_account",
                    environmentId: environment.environmentId,
                    instanceId: account.instanceId,
                    selected: !selected,
                  })
                }
              />
            );
          })}
          <ListActionRow
            label={gt`Refresh accounts`}
            loading={loadingEligibility}
            disabled={submitting}
            onPress={() => void loadEligibility()}
          />
        </ListSection>

        {summary.selectedCount > 0 ? (
          <ListSection title={gt`Included data`} separated>
            {accounts
              .filter((account) => selectionState.accounts[account.instanceId]?.selected)
              .map((account) => {
                const draft = selectionState.accounts[account.instanceId]!;
                return (
                  <ListSection
                    key={`${account.instanceId}-fields`}
                    title={account.displayName}
                    separated
                  >
                    <ListToggleRow
                      label={gt`Include settings`}
                      value={draft.includeSettings}
                      disabled={!account.canExportConfig || submitting}
                      onValueChange={(value) =>
                        toggleOption(account.instanceId, "includeSettings", value)
                      }
                    />
                    <ListToggleRow
                      label={gt`Include credentials`}
                      value={draft.includeCredential || draft.includeFullSession}
                      disabled={
                        (!account.canExportCredential && !account.canExportFullSession) ||
                        submitting
                      }
                      onValueChange={(value) => {
                        toggleOption(account.instanceId, "includeCredential", value);
                        if (!account.canExportCredential && account.canExportFullSession) {
                          toggleOption(account.instanceId, "includeFullSession", value);
                        }
                      }}
                    />
                    <ListToggleRow
                      label={gt`Include local login files & env keys`}
                      value={draft.includeFullSession}
                      disabled={!account.canExportFullSession || submitting}
                      onValueChange={(value) =>
                        toggleOption(account.instanceId, "includeFullSession", value)
                      }
                    />
                    <ListToggleRow
                      label={gt`Include secret references`}
                      value={draft.includeSecretReferences}
                      disabled={!account.canExportSecretReference || submitting}
                      onValueChange={(value) =>
                        toggleOption(account.instanceId, "includeSecretReferences", value)
                      }
                    />
                    <ListToggleRow
                      label={gt`Snapshot vault secret values`}
                      value={draft.includeResolvedVaultSecrets}
                      disabled={!account.canResolveVaultSecrets || submitting}
                      onValueChange={(value) =>
                        toggleOption(account.instanceId, "includeResolvedVaultSecrets", value)
                      }
                    />
                    <ListToggleRow
                      label={gt`Include warm-up preference`}
                      value={draft.includeWarmUpPreference}
                      disabled={!account.canIncludeWarmUp || submitting}
                      onValueChange={(value) =>
                        toggleOption(account.instanceId, "includeWarmUpPreference", value)
                      }
                    />
                    <ListToggleRow
                      label={gt`Include linked account hint`}
                      value={draft.includeLinkedHint}
                      disabled={account.supportedExecutionModes.length === 0 || submitting}
                      onValueChange={(value) =>
                        toggleOption(account.instanceId, "includeLinkedHint", value)
                      }
                    />
                  </ListSection>
                );
              })}
          </ListSection>
        ) : null}

        <ListSection
          title={gt`Encryption password`}
          problem={
            passwordTooShort
              ? gt`Password must be at least ${{ min: T3_ACCOUNTS_MIN_PASSWORD_LENGTH }} characters.`
              : passwordTooLong
                ? gt`Password is too long.`
                : passwordMismatch
                  ? gt`Passwords do not match.`
                  : (error ?? undefined)
          }
          footer={
            statusMessage ??
            gt`Choose a private password. T3 Code does not store this password and cannot recover a lost archive.`
          }
          separated
        >
          <ListInputRow
            label={gt`Password`}
            secret
            value={password}
            placeholder={gt`At least ${{ min: T3_ACCOUNTS_MIN_PASSWORD_LENGTH }} characters`}
            disabled={submitting}
            onChangeText={handlePasswordChange}
          />
          <ListInputRow
            label={gt`Confirm`}
            secret
            value={confirmPassword}
            placeholder={gt`Re-enter password`}
            disabled={submitting}
            onChangeText={setConfirmPassword}
          />
          <ListToggleRow
            label={gt`I understand lost passwords cannot be recovered`}
            value={selectionState.acknowledgePasswordLossWarning}
            disabled={submitting}
            onValueChange={(acknowledged) =>
              dispatch({
                type: "set_password_loss_acknowledged",
                environmentId: environment.environmentId,
                acknowledged,
              })
            }
          />
          {summary.requiresRotatingSessionAcknowledgement ? (
            <ListToggleRow
              label={gt`I understand live logins may sign out another online device`}
              value={selectionState.acknowledgeRotatingSessionWarning}
              disabled={submitting}
              onValueChange={(acknowledged) =>
                dispatch({
                  type: "set_rotating_session_acknowledged",
                  environmentId: environment.environmentId,
                  acknowledged,
                })
              }
            />
          ) : null}
        </ListSection>
      </SheetFormScrollView>
    </Sheet>
  );
}
