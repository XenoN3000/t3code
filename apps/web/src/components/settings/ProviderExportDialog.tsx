import { useAtomValue } from "@effect/atom-react";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  T3_ACCOUNTS_MAX_PASSWORD_LENGTH,
  T3_ACCOUNTS_MIN_PASSWORD_LENGTH,
  type PortabilityDisposition,
} from "@t3tools/contracts/providerPortability";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import { msg, T, useGT, useMessages, type Msg } from "gt-react";
import { AlertTriangleIcon, ArrowRightLeftIcon, DownloadIcon, InfoIcon } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";

import { useStableCallback } from "../../hooks/useStableCallback";
import {
  buildPortabilityExportRequest,
  createEnvironmentExportSelectionState,
  deriveExportSelectionSummary,
  dispatchPortabilityWorkflow,
  downloadExportedArchiveBytes,
  newPortabilityOperationId,
  portabilityCommands,
  providerPortabilityWorkflowAtom,
  saveArchiveToClient,
} from "../../state/providerPortability";
import { useAtomCommand } from "../../state/use-atom-command";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "../ui/alert";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Checkbox } from "../ui/checkbox";
import {
  Dialog,
  DialogAction,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";
import { Label } from "../ui/label";
import { toastManager } from "../ui/toast";

type ExportPhase =
  | "idle"
  | "loading"
  | "exporting"
  | "downloading"
  | "saving"
  | "completed"
  | "cancelled"
  | "error";

const DISPOSITION_LABELS: Readonly<Record<PortabilityDisposition, string | Msg>> = {
  independent_reusable: msg("Reusable"),
  single_owner_handoff: msg("Single-owner handoff"),
  external_sign_in_required: msg("Sign in on destination"),
  config_only: msg("Settings only"),
  expired: msg("Expired"),
  unavailable: msg("Unavailable"),
  uninstalled_driver: msg("Driver not installed"),
};

export function ProviderExportDialog({
  open,
  onOpenChange,
  environmentId,
  environmentLabel,
  onOpenHandoff,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly environmentId: EnvironmentId;
  readonly environmentLabel: string;
  readonly onOpenHandoff?: (
    instanceId: ProviderInstanceId,
    driver: ProviderDriverKind,
    authMethodId: string,
  ) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogPopup className="max-w-2xl">
        {open ? (
          <ProviderExportDialogBody
            environmentId={environmentId}
            environmentLabel={environmentLabel}
            onClose={() => onOpenChange(false)}
            onOpenHandoff={onOpenHandoff}
          />
        ) : null}
      </DialogPopup>
    </Dialog>
  );
}

function ProviderExportDialogBody({
  environmentId,
  environmentLabel,
  onClose,
  onOpenHandoff,
}: {
  readonly environmentId: EnvironmentId;
  readonly environmentLabel: string;
  readonly onClose: () => void;
  readonly onOpenHandoff?:
    | ((instanceId: ProviderInstanceId, driver: ProviderDriverKind, authMethodId: string) => void)
    | undefined;
}) {
  const gt = useGT();
  const resolveNow = useMessages();
  const workflow = useAtomValue(providerPortabilityWorkflowAtom);
  const exportState =
    workflow.exportsByEnvironment[environmentId] ??
    createEnvironmentExportSelectionState(environmentId);
  const canExport = useAtomValue(portabilityCommands.exportArchive.permissionAtom(environmentId));
  const listEligibility = useAtomCommand(portabilityCommands.listEligibility, {
    reportFailure: false,
  });
  const exportArchive = useAtomCommand(portabilityCommands.exportArchive, {
    reportFailure: false,
  });

  const [phase, setPhase] = useState<ExportPhase>("loading");
  const [statusError, setStatusError] = useState<string | null>(null);
  const [savedFileName, setSavedFileName] = useState<string | null>(null);
  const [passwordInput, setPasswordInput] = useState("");
  const [confirmPasswordInput, setConfirmPasswordInput] = useState("");
  const requestGenerationRef = useRef(0);

  const passwordId = useId();
  const confirmPasswordId = useId();
  const ackId = useId();
  const rotatingAckId = useId();
  const warmUpPromptId = useId();

  const loadEligibility = useStableCallback(async () => {
    const gen = ++requestGenerationRef.current;
    setPhase("loading");
    setStatusError(null);
    const result = await listEligibility({ environmentId, input: {} });
    if (requestGenerationRef.current !== gen) return;
    if (result._tag === "Success") {
      dispatchPortabilityWorkflow({
        scope: "export",
        action: { type: "hydrate_eligibility", environmentId, result: result.value },
      });
      setPhase("idle");
      return;
    }
    if (!isAtomCommandInterrupted(result)) {
      const error = squashAtomCommandFailure(result);
      setStatusError(
        error instanceof Error
          ? (errorDisplayMessage(error, resolveNow) ?? error.message)
          : gt`Could not load exportable provider accounts.`,
      );
      setPhase("error");
    }
  });

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- fetches eligible provider accounts when the export dialog opens
  useEffect(() => {
    void loadEligibility();
    return () => {
      requestGenerationRef.current += 1;
      dispatchPortabilityWorkflow({
        scope: "export",
        action: { type: "clear_password_draft", environmentId },
      });
    };
  }, [environmentId, loadEligibility]);

  const summary = deriveExportSelectionSummary(exportState, resolveNow);
  const passwordsMatch =
    passwordInput.length > 0 && passwordInput.trim() === confirmPasswordInput.trim();
  const hasConfirmMismatch = confirmPasswordInput.length > 0 && !passwordsMatch;
  const isBusy =
    phase === "loading" || phase === "exporting" || phase === "downloading" || phase === "saving";
  const allSelected =
    exportState.accountOrder.length > 0 &&
    exportState.accountOrder.every((id) => exportState.accounts[id]?.selected === true);

  const handlePasswordChange = (value: string) => {
    setPasswordInput(value);
    dispatchPortabilityWorkflow({
      scope: "export",
      action: { type: "set_password_draft", environmentId, password: value },
    });
  };

  const handleCancel = () => {
    requestGenerationRef.current += 1;
    setPasswordInput("");
    setConfirmPasswordInput("");
    dispatchPortabilityWorkflow({
      scope: "export",
      action: { type: "clear_password_draft", environmentId },
    });
    setPhase("cancelled");
    onClose();
  };

  const handleExport = async () => {
    if (!canExport || !passwordsMatch) return;
    const built = buildPortabilityExportRequest(
      exportState,
      { operationId: newPortabilityOperationId() },
      resolveNow,
    );
    if (!built.ok) {
      setStatusError(built.blockingReasons[0] ?? gt`Export settings are incomplete.`);
      return;
    }
    const gen = ++requestGenerationRef.current;
    setStatusError(null);
    setSavedFileName(null);
    setPhase("exporting");

    const exportResult = await exportArchive({
      environmentId,
      input: built.secretRequest,
    });
    if (requestGenerationRef.current !== gen) return;
    if (exportResult._tag === "Failure") {
      if (!isAtomCommandInterrupted(exportResult)) {
        const error = squashAtomCommandFailure(exportResult);
        setStatusError(
          error instanceof Error
            ? (errorDisplayMessage(error, resolveNow) ?? error.message)
            : gt`Failed to create encrypted provider archive.`,
        );
        setPhase("error");
      }
      return;
    }

    setPhase("downloading");
    const downloadResult = await downloadExportedArchiveBytes(
      environmentId,
      exportResult.value,
    ).then(
      (bytes) => ({ ok: true as const, bytes }),
      (error: unknown) => ({ ok: false as const, error }),
    );
    if (requestGenerationRef.current !== gen) return;
    if (!downloadResult.ok) {
      setStatusError(
        downloadResult.error instanceof Error
          ? downloadResult.error.message
          : gt`Could not download encrypted archive bytes.`,
      );
      setPhase("error");
      return;
    }

    setPhase("saving");
    const saveResult = await saveArchiveToClient({
      bytes: downloadResult.bytes,
      defaultFileName: `${environmentLabel.toLowerCase().replace(/[^a-z0-9]+/gi, "-")}-providers.t3accounts`,
    }).then(
      (value) => ({ ok: true as const, value }),
      (error: unknown) => ({ ok: false as const, error }),
    );
    if (requestGenerationRef.current !== gen) return;
    if (!saveResult.ok) {
      setStatusError(
        saveResult.error instanceof Error
          ? saveResult.error.message
          : gt`Could not save the encrypted archive.`,
      );
      setPhase("error");
      return;
    }
    if (saveResult.value.canceled) {
      setPhase("cancelled");
      return;
    }

    setPasswordInput("");
    setConfirmPasswordInput("");
    dispatchPortabilityWorkflow({
      scope: "export",
      action: { type: "clear_password_draft", environmentId },
    });
    setSavedFileName(saveResult.value.fileName);
    setPhase("completed");
    toastManager.add({
      type: "success",
      title: gt`Provider accounts exported`,
      description: gt`Saved encrypted bundle ${{ file: saveResult.value.fileName }}.`,
    });
  };

  return (
    <>
      <DialogHeader>
        <DialogTitle>
          <T>Export provider accounts</T>
        </DialogTitle>
        <DialogDescription>
          {gt`Create an encrypted .t3accounts bundle from ${{ environment: environmentLabel }}.`}
        </DialogDescription>
      </DialogHeader>

      <DialogPanel>
        {exportState.lastInterruptionReason !== null ? (
          <Alert variant="warning">
            <AlertTriangleIcon />
            <AlertTitle>
              <T>Previous export was interrupted</T>
            </AlertTitle>
            <AlertDescription>
              {gt`Any in-memory archive password was cleared (${{ reason: exportState.lastInterruptionReason }}). Review your selections and re-enter a password to continue.`}
            </AlertDescription>
            <AlertAction>
              <Button size="xs" variant="outline" onClick={() => void loadEligibility()}>
                <T>Refresh accounts</T>
              </Button>
            </AlertAction>
          </Alert>
        ) : null}

        {!canExport ? (
          <Alert variant="info">
            <InfoIcon />
            <AlertDescription>
              <T>This connection does not have permission to export provider accounts.</T>
            </AlertDescription>
          </Alert>
        ) : null}

        {statusError ? (
          <Alert variant="error" role="alert">
            <AlertTriangleIcon />
            <AlertTitle>
              <T>Export failed</T>
            </AlertTitle>
            <AlertDescription>{statusError}</AlertDescription>
          </Alert>
        ) : null}

        {phase === "completed" && savedFileName ? (
          <Alert variant="info" role="status">
            <DownloadIcon />
            <AlertTitle>
              <T>Encrypted archive saved</T>
            </AlertTitle>
            <AlertDescription>
              {gt`Saved ${{ file: savedFileName }}. Keep your archive password safe. It cannot be recovered.`}
            </AlertDescription>
          </Alert>
        ) : null}

        {phase === "cancelled" ? (
          <Alert variant="info" role="status">
            <InfoIcon />
            <AlertDescription>
              <T>Save canceled. Your selections remain ready if you want to save again.</T>
            </AlertDescription>
          </Alert>
        ) : null}

        <div className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-medium text-foreground">
              <T>Accounts to include</T>
            </h3>
            {exportState.accountOrder.length > 0 ? (
              <Button
                size="xs"
                variant="ghost"
                disabled={isBusy}
                onClick={() =>
                  dispatchPortabilityWorkflow({
                    scope: "export",
                    action: {
                      type: "set_all_accounts",
                      environmentId,
                      selected: !allSelected,
                    },
                  })
                }
              >
                {allSelected ? <T>Clear all</T> : <T>Select all</T>}
              </Button>
            ) : null}
          </div>

          {phase === "loading" ? (
            <p className="text-xs text-muted-foreground" aria-live="polite">
              <T>Checking provider account eligibility…</T>
            </p>
          ) : exportState.accountOrder.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              <T>No provider accounts were found on this environment.</T>
            </p>
          ) : (
            <div className="space-y-2.5">
              {exportState.accountOrder.map((instanceId) => {
                const eligibility = exportState.eligibilityByInstanceId[instanceId];
                const draft = exportState.accounts[instanceId];
                if (!eligibility || !draft) return null;
                const accountCheckboxId = `${passwordId}-acct-${instanceId}`;
                const supportsHandoff =
                  eligibility.disposition === "single_owner_handoff" ||
                  eligibility.fallbackAlternatives.some(
                    (alt) => alt.kind === "single_owner_handoff",
                  );

                return (
                  <div
                    key={instanceId}
                    className="space-y-2 rounded-lg border border-border/70 bg-card/40 p-3"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <label
                        htmlFor={accountCheckboxId}
                        className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5"
                      >
                        <Checkbox
                          id={accountCheckboxId}
                          checked={draft.selected}
                          disabled={isBusy}
                          onCheckedChange={(checked) =>
                            dispatchPortabilityWorkflow({
                              scope: "export",
                              action: {
                                type: "toggle_account",
                                environmentId,
                                instanceId,
                                selected: Boolean(checked),
                              },
                            })
                          }
                        />
                        <span className="min-w-0 space-y-0.5 break-words">
                          <span className="block truncate text-sm font-medium text-foreground">
                            {eligibility.displayName}
                          </span>
                          <span className="block break-all text-xs text-muted-foreground">
                            {eligibility.driver}
                            {eligibility.identityHint?.accountEmail
                              ? ` · ${eligibility.identityHint.accountEmail}`
                              : ""}
                          </span>
                        </span>
                      </label>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Badge variant="outline" size="sm">
                          {resolveNow(DISPOSITION_LABELS[eligibility.disposition])}
                        </Badge>
                        {supportsHandoff && onOpenHandoff ? (
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={isBusy}
                            onClick={() => {
                              const authMethodId =
                                eligibility.authMethodId ??
                                eligibility.methods[0]?.methodId ??
                                "default";
                              onClose();
                              onOpenHandoff(instanceId, eligibility.driver, authMethodId);
                            }}
                          >
                            <ArrowRightLeftIcon />
                            <T>Handoff</T>
                          </Button>
                        ) : null}
                      </div>
                    </div>

                    {eligibility.reasons.length > 0 ? (
                      <ul className="space-y-0.5 ps-6 text-xs text-muted-foreground">
                        {eligibility.reasons.map((reason) => (
                          <li key={`${reason.code}:${reason.message}`}>{reason.message}</li>
                        ))}
                      </ul>
                    ) : null}

                    {draft.selected ? (
                      <div className="grid grid-cols-1 gap-1.5 ps-6 pt-1 sm:grid-cols-2">
                        <FieldOptionCheckbox
                          id={`${accountCheckboxId}-settings`}
                          label={gt`Settings`}
                          checked={draft.includeSettings}
                          disabled={isBusy || !eligibility.canExportConfig}
                          onCheckedChange={(value) =>
                            dispatchPortabilityWorkflow({
                              scope: "export",
                              action: {
                                type: "set_account_option",
                                environmentId,
                                instanceId,
                                option: "includeSettings",
                                value,
                              },
                            })
                          }
                        />
                        <FieldOptionCheckbox
                          id={`${accountCheckboxId}-cred`}
                          label={gt`Credentials`}
                          checked={draft.includeCredential || draft.includeFullSession}
                          disabled={
                            isBusy ||
                            (!eligibility.canExportCredential && !eligibility.canExportFullSession)
                          }
                          onCheckedChange={(value) => {
                            dispatchPortabilityWorkflow({
                              scope: "export",
                              action: {
                                type: "set_account_option",
                                environmentId,
                                instanceId,
                                option: "includeCredential",
                                value,
                              },
                            });
                            if (
                              !eligibility.canExportCredential &&
                              eligibility.canExportFullSession
                            ) {
                              dispatchPortabilityWorkflow({
                                scope: "export",
                                action: {
                                  type: "set_account_option",
                                  environmentId,
                                  instanceId,
                                  option: "includeFullSession",
                                  value,
                                },
                              });
                            }
                          }}
                        />
                        <FieldOptionCheckbox
                          id={`${accountCheckboxId}-full-session`}
                          label={gt`Local login files & env keys`}
                          checked={draft.includeFullSession}
                          disabled={isBusy || !eligibility.canExportFullSession}
                          onCheckedChange={(value) =>
                            dispatchPortabilityWorkflow({
                              scope: "export",
                              action: {
                                type: "set_account_option",
                                environmentId,
                                instanceId,
                                option: "includeFullSession",
                                value,
                              },
                            })
                          }
                        />
                        <FieldOptionCheckbox
                          id={`${accountCheckboxId}-vault`}
                          label={gt`Secret references`}
                          checked={draft.includeSecretReferences}
                          disabled={isBusy || !eligibility.canExportSecretReference}
                          onCheckedChange={(value) =>
                            dispatchPortabilityWorkflow({
                              scope: "export",
                              action: {
                                type: "set_account_option",
                                environmentId,
                                instanceId,
                                option: "includeSecretReferences",
                                value,
                              },
                            })
                          }
                        />
                        <FieldOptionCheckbox
                          id={`${accountCheckboxId}-vault-resolved`}
                          label={gt`Snapshot vault secret values`}
                          checked={draft.includeResolvedVaultSecrets}
                          disabled={isBusy || !eligibility.canResolveVaultSecrets}
                          onCheckedChange={(value) =>
                            dispatchPortabilityWorkflow({
                              scope: "export",
                              action: {
                                type: "set_account_option",
                                environmentId,
                                instanceId,
                                option: "includeResolvedVaultSecrets",
                                value,
                              },
                            })
                          }
                        />
                        <FieldOptionCheckbox
                          id={`${accountCheckboxId}-warmup`}
                          label={gt`Warm-up preference`}
                          checked={draft.includeWarmUpPreference}
                          disabled={isBusy || !eligibility.canIncludeWarmUp}
                          onCheckedChange={(value) =>
                            dispatchPortabilityWorkflow({
                              scope: "export",
                              action: {
                                type: "set_account_option",
                                environmentId,
                                instanceId,
                                option: "includeWarmUpPreference",
                                value,
                              },
                            })
                          }
                        />
                        <FieldOptionCheckbox
                          id={`${accountCheckboxId}-linked`}
                          label={gt`Linked host hint`}
                          checked={draft.includeLinkedHint}
                          disabled={isBusy || eligibility.supportedExecutionModes.length === 0}
                          onCheckedChange={(value) =>
                            dispatchPortabilityWorkflow({
                              scope: "export",
                              action: {
                                type: "set_account_option",
                                environmentId,
                                instanceId,
                                option: "includeLinkedHint",
                                value,
                              },
                            })
                          }
                        />
                        {eligibility.fullSessionNote ? (
                          <p className="text-2xs text-muted-foreground sm:col-span-2">
                            {eligibility.fullSessionNote}
                          </p>
                        ) : null}
                        {!eligibility.canResolveVaultSecrets && !eligibility.canIncludeWarmUp ? (
                          <p className="text-2xs text-muted-foreground sm:col-span-2">
                            <T>
                              Vault snapshots and warm-up options are disabled when this account has
                              none configured.
                            </T>
                          </p>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="space-y-2 border-t border-border/60 pt-3">
          <FieldOptionCheckbox
            id={warmUpPromptId}
            label={gt`Include shared warm-up prompt`}
            checked={exportState.includeWarmUpPrompt}
            disabled={isBusy}
            onCheckedChange={(value) =>
              dispatchPortabilityWorkflow({
                scope: "export",
                action: { type: "set_include_warm_up_prompt", environmentId, value },
              })
            }
          />
        </div>

        <div className="space-y-3 border-t border-border/60 pt-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor={passwordId}>
                <T>Archive password</T>
              </Label>
              <Input
                id={passwordId}
                type="password"
                autoComplete="new-password"
                disabled={isBusy}
                minLength={T3_ACCOUNTS_MIN_PASSWORD_LENGTH}
                maxLength={T3_ACCOUNTS_MAX_PASSWORD_LENGTH}
                value={passwordInput}
                onChange={(event) => handlePasswordChange(event.target.value)}
                placeholder={gt`At least ${T3_ACCOUNTS_MIN_PASSWORD_LENGTH} characters`}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor={confirmPasswordId}>
                <T>Confirm password</T>
              </Label>
              <Input
                id={confirmPasswordId}
                type="password"
                autoComplete="new-password"
                disabled={isBusy}
                aria-invalid={hasConfirmMismatch || undefined}
                value={confirmPasswordInput}
                onChange={(event) => setConfirmPasswordInput(event.target.value)}
                placeholder={gt`Re-enter password`}
              />
            </div>
          </div>
          {hasConfirmMismatch ? (
            <p className="text-xs text-destructive" role="alert">
              <T>Passwords do not match.</T>
            </p>
          ) : null}

          {summary.requiresPasswordLossAcknowledgement ? (
            <label htmlFor={ackId} className="flex cursor-pointer items-start gap-2.5 text-xs">
              <Checkbox
                id={ackId}
                checked={exportState.acknowledgePasswordLossWarning}
                disabled={isBusy}
                onCheckedChange={(checked) =>
                  dispatchPortabilityWorkflow({
                    scope: "export",
                    action: {
                      type: "set_password_loss_acknowledged",
                      environmentId,
                      acknowledged: Boolean(checked),
                    },
                  })
                }
              />
              <span className="text-muted-foreground">
                <T>
                  I understand that encrypted archives cannot be recovered if I forget this
                  password.
                </T>
              </span>
            </label>
          ) : null}

          {summary.requiresRotatingSessionAcknowledgement ? (
            <label
              htmlFor={rotatingAckId}
              className="flex cursor-pointer items-start gap-2.5 rounded-md border border-border bg-muted/40 p-2.5 text-xs"
            >
              <Checkbox
                id={rotatingAckId}
                checked={exportState.acknowledgeRotatingSessionWarning}
                disabled={isBusy}
                onCheckedChange={(checked) =>
                  dispatchPortabilityWorkflow({
                    scope: "export",
                    action: {
                      type: "set_rotating_session_acknowledged",
                      environmentId,
                      acknowledged: Boolean(checked),
                    },
                  })
                }
              />
              <span className="text-muted-foreground">
                <T>
                  I understand this backup contains live login files, ambient API keys, or resolved
                  vault secrets, and rotating OAuth sessions may sign out the other device if both
                  stay online at once.
                </T>
              </span>
            </label>
          ) : null}

          {summary.blockingReasons.length > 0 && summary.selectedCount > 0 ? (
            <p className="text-xs text-muted-foreground">{summary.blockingReasons[0]}</p>
          ) : null}
        </div>
      </DialogPanel>

      <DialogFooter>
        <Button variant="outline" onClick={handleCancel}>
          <T>Cancel</T>
        </Button>
        <DialogAction
          disabled={!canExport || isBusy || !summary.canSubmit || !passwordsMatch}
          onClick={() => void handleExport()}
        >
          <DownloadIcon />
          {phase === "exporting" ? (
            <T>Encrypting…</T>
          ) : phase === "downloading" ? (
            <T>Downloading…</T>
          ) : phase === "saving" ? (
            <T>Saving…</T>
          ) : (
            <T>Export archive</T>
          )}
        </DialogAction>
      </DialogFooter>
    </>
  );
}

function FieldOptionCheckbox({
  id,
  label,
  checked,
  disabled,
  onCheckedChange,
}: {
  readonly id: string;
  readonly label: string;
  readonly checked: boolean;
  readonly disabled: boolean;
  readonly onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <label
      htmlFor={id}
      className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground"
    >
      <Checkbox
        id={id}
        checked={checked}
        disabled={disabled}
        onCheckedChange={(next) => onCheckedChange(Boolean(next))}
      />
      <span>{label}</span>
    </label>
  );
}
