import { useAtomValue } from "@effect/atom-react";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  T3_ACCOUNTS_FILE_EXTENSION,
  type PortabilityCommitResult,
  type PortabilityConflictStatus,
  type PortabilityDuplicateResolution,
  type PortabilityEntryCompatibilityStatus,
  type PortabilityEntryOutcomeStatus,
  type PortabilityReviewEntry,
} from "@t3tools/contracts/providerPortability";
import type { ImportEntryDecisionDraft } from "@t3tools/client-runtime/provider-portability";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import * as Redacted from "effect/Redacted";
import { msg, T, useGT, useMessages, type Msg } from "gt-react";
import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  FileUpIcon,
  InfoIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";

import {
  buildMixedRetryCommitInput,
  buildPortabilityCommitInput,
  createEnvironmentImportReviewState,
  dispatchPortabilityWorkflow,
  extractUnresolvedEntries,
  isDesktopArchiveBridgeAvailable,
  newPortabilityOperationId,
  pickArchiveFromDesktop,
  portabilityCommands,
  providerPortabilityWorkflowAtom,
  readBrowserArchiveFile,
  uint8ArrayToBase64,
  validateReviewForCommit,
} from "../../state/providerPortability";
import { useEnvironmentSessionId } from "../../state/session";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "../ui/select";
import { toastManager } from "../ui/toast";

const RESOLUTION_LABELS: Readonly<Record<PortabilityDuplicateResolution, string | Msg>> = {
  skip: msg("Skip"),
  import_as_new: msg("Import as new copy"),
  replace: msg("Replace existing"),
};

const COMPATIBILITY_LABELS: Readonly<Record<PortabilityEntryCompatibilityStatus, string | Msg>> = {
  compatible: msg("Compatible"),
  compatible_with_setup: msg("Compatible (setup required)"),
  uninstalled_driver: msg("Driver not installed"),
  unsupported_models: msg("Unsupported models"),
  incompatible_identity: msg("Incompatible identity"),
  expired_credential: msg("Credential expired"),
  unverifiable_credential: msg("Credential unverified"),
  linked_hint_only: msg("Linked hint only"),
};

const CONFLICT_LABELS: Readonly<Record<PortabilityConflictStatus, string | Msg>> = {
  none: msg("No conflict"),
  display_name_collision: msg("Name collision"),
  verified_identity_match: msg("Matching account"),
  verified_identity_mismatch: msg("Identity mismatch"),
  target_active_or_shared: msg("Target in use"),
};

const OUTCOME_STATUS_LABELS: Readonly<Record<PortabilityEntryOutcomeStatus, string | Msg>> = {
  imported: msg("Imported"),
  replaced: msg("Replaced"),
  skipped: msg("Skipped"),
  disabled_config_only: msg("Saved disabled"),
  failed: msg("Failed"),
  handoff_required: msg("Handoff required"),
  expired: msg("Expired"),
  unverified: msg("Unverified"),
};

const VERIFICATION_STATUS_LABELS: Readonly<
  Record<"verified" | "unverified" | "expired" | "not_applicable", string | Msg>
> = {
  verified: msg("Verified"),
  unverified: msg("Unverified"),
  expired: msg("Expired"),
  not_applicable: msg("Not applicable"),
};

export function ProviderImportDialog({
  open,
  onOpenChange,
  environmentId,
  environmentLabel,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly environmentId: EnvironmentId;
  readonly environmentLabel: string;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogPopup className="max-w-3xl">
        {open ? (
          <ProviderImportDialogBody
            environmentId={environmentId}
            environmentLabel={environmentLabel}
            onClose={() => onOpenChange(false)}
          />
        ) : null}
      </DialogPopup>
    </Dialog>
  );
}

function ProviderImportDialogBody({
  environmentId,
  environmentLabel,
  onClose,
}: {
  readonly environmentId: EnvironmentId;
  readonly environmentLabel: string;
  readonly onClose: () => void;
}) {
  const gt = useGT();
  const resolveNow = useMessages();
  const sessionId = useEnvironmentSessionId(environmentId);
  const workflow = useAtomValue(providerPortabilityWorkflowAtom);
  const importState =
    workflow.importsByEnvironment[environmentId] ??
    createEnvironmentImportReviewState(environmentId);

  const canInspect = useAtomValue(portabilityCommands.inspectArchive.permissionAtom(environmentId));
  const canCommit = useAtomValue(portabilityCommands.commitImport.permissionAtom(environmentId));
  const inspectArchive = useAtomCommand(portabilityCommands.inspectArchive, {
    reportFailure: false,
  });
  const cancelReview = useAtomCommand(portabilityCommands.cancelReview, {
    reportFailure: false,
  });
  const commitImport = useAtomCommand(portabilityCommands.commitImport, {
    reportFailure: false,
  });

  const [passwordInput, setPasswordInput] = useState("");
  const [isInspecting, setIsInspecting] = useState(false);
  const [isCommitting, setIsCommitting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pendingRetryResult, setPendingRetryResult] = useState<PortabilityCommitResult | null>(
    null,
  );
  const fileInputRef = useRef<HTMLInputElement>(null);
  const generationRef = useRef(0);

  const filePickerId = useId();
  const passwordId = useId();

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- clears in-memory archive/password secrets when the import dialog closes
  useEffect(() => {
    return () => {
      generationRef.current += 1;
      dispatchPortabilityWorkflow({
        scope: "import",
        action: { type: "wipe_secret_draft", environmentId },
      });
    };
  }, [environmentId]);

  const applySelectedArchive = (file: { readonly name: string; readonly bytes: Uint8Array }) => {
    setActionError(null);
    dispatchPortabilityWorkflow({
      scope: "import",
      action: {
        type: "set_archive_draft",
        environmentId,
        fileName: file.name,
        archiveBytesBase64: uint8ArrayToBase64(file.bytes),
        password: passwordInput,
      },
    });
  };

  const handleChooseFile = async () => {
    setActionError(null);
    if (isDesktopArchiveBridgeAvailable()) {
      const picked = await pickArchiveFromDesktop().then(
        (value) => ({ ok: true as const, value }),
        (error: unknown) => ({ ok: false as const, error }),
      );
      if (!picked.ok) {
        setActionError(
          picked.error instanceof Error ? picked.error.message : gt`Could not open archive file.`,
        );
        return;
      }
      if (picked.value !== null) {
        applySelectedArchive(picked.value);
      }
      return;
    }
    fileInputRef.current?.click();
  };

  const handleBrowserFileChange = async (fileList: FileList | null) => {
    const file = fileList?.[0];
    if (!file) return;
    const loaded = await readBrowserArchiveFile(file).then(
      (value) => ({ ok: true as const, value }),
      (error: unknown) => ({ ok: false as const, error }),
    );
    if (!loaded.ok) {
      setActionError(
        loaded.error instanceof Error ? loaded.error.message : gt`Could not read archive file.`,
      );
      return;
    }
    applySelectedArchive(loaded.value);
  };

  const handlePasswordChange = (value: string) => {
    setPasswordInput(value);
    dispatchPortabilityWorkflow({
      scope: "import",
      action: {
        type: "set_archive_draft",
        environmentId,
        fileName: importState.fileName,
        password: value,
      },
    });
  };

  const handleInspect = async () => {
    if (!canInspect || !importState.secretDraft || passwordInput.trim().length === 0) return;
    const gen = ++generationRef.current;
    setActionError(null);
    setIsInspecting(true);
    const result = await inspectArchive({
      environmentId,
      input: {
        archiveBytesBase64: importState.secretDraft.archiveBytesBase64,
        password: Redacted.make(passwordInput),
      },
    });
    if (generationRef.current !== gen) return;
    setIsInspecting(false);
    if (result._tag === "Success") {
      dispatchPortabilityWorkflow({
        scope: "import",
        action: { type: "hydrate_review", environmentId, review: result.value },
      });
      return;
    }
    if (!isAtomCommandInterrupted(result)) {
      const error = squashAtomCommandFailure(result);
      setActionError(
        error instanceof Error
          ? (errorDisplayMessage(error, resolveNow) ?? error.message)
          : gt`Could not decrypt or inspect the archive.`,
      );
    }
  };

  const handleCommit = async () => {
    if (!canCommit) return;
    const context = {
      nowMs: Date.now(),
      currentEnvironmentId: environmentId,
      ...(sessionId ? { currentSessionId: sessionId as never } : {}),
    };
    const built =
      pendingRetryResult !== null
        ? buildMixedRetryCommitInput(
            importState,
            pendingRetryResult,
            { operationId: newPortabilityOperationId(), context },
            resolveNow,
          )
        : buildPortabilityCommitInput(
            importState,
            { operationId: newPortabilityOperationId(), context },
            resolveNow,
          );

    if (!built.ok) {
      setActionError(built.message);
      return;
    }

    const gen = ++generationRef.current;
    setActionError(null);
    setIsCommitting(true);
    const result = await commitImport({
      environmentId,
      input: built.commitInput,
    });
    if (generationRef.current !== gen) return;
    setIsCommitting(false);
    if (result._tag === "Success") {
      setPasswordInput("");
      setPendingRetryResult(null);
      dispatchPortabilityWorkflow({
        scope: "import",
        action: { type: "record_commit_result", environmentId, result: result.value },
      });
      const unresolved = extractUnresolvedEntries(result.value);
      toastManager.add({
        type: unresolved.length > 0 ? "warning" : "success",
        title:
          unresolved.length > 0
            ? gt`Import completed with unresolved items`
            : gt`Provider accounts imported`,
        description:
          unresolved.length > 0
            ? gt`${{ count: unresolved.length }} entries still need attention.`
            : gt`Finished importing into ${{ environment: environmentLabel }}.`,
      });
      return;
    }
    if (!isAtomCommandInterrupted(result)) {
      const error = squashAtomCommandFailure(result);
      setActionError(
        error instanceof Error
          ? (errorDisplayMessage(error, resolveNow) ?? error.message)
          : gt`Import failed.`,
      );
    }
  };

  const handleCancel = async () => {
    generationRef.current += 1;
    if (importState.review && importState.review.status === "active") {
      await cancelReview({
        environmentId,
        input: { reviewId: importState.review.reviewId },
      });
    }
    setPasswordInput("");
    setPendingRetryResult(null);
    dispatchPortabilityWorkflow({
      scope: "import",
      action: { type: "reset_environment", environmentId },
    });
    onClose();
  };

  const handleStartOver = () => {
    setActionError(null);
    setPasswordInput("");
    setPendingRetryResult(null);
    dispatchPortabilityWorkflow({
      scope: "import",
      action: { type: "reset_environment", environmentId },
    });
  };

  const handlePrepareRetryUnresolved = () => {
    if (!importState.lastCommitResult) return;
    setActionError(null);
    setPasswordInput("");
    setPendingRetryResult(importState.lastCommitResult);
    dispatchPortabilityWorkflow({
      scope: "import",
      action: { type: "reset_environment", environmentId },
    });
  };

  const review = importState.review;
  const commitResult = importState.lastCommitResult;
  const unresolvedEntries = commitResult ? extractUnresolvedEntries(commitResult) : [];
  const pendingRetryIds = pendingRetryResult
    ? new Set(extractUnresolvedEntries(pendingRetryResult).map((item) => item.archiveLocalId))
    : null;
  const visibleReviewEntries =
    review && pendingRetryIds
      ? review.entries.filter((entry) => pendingRetryIds.has(entry.archiveLocalId))
      : (review?.entries ?? []);
  const reviewValidation = review
    ? validateReviewForCommit(
        importState,
        {
          currentEnvironmentId: environmentId,
          ...(sessionId ? { currentSessionId: sessionId as never } : {}),
        },
        resolveNow,
      )
    : null;
  const isInterrupted =
    importState.invalidatedReason !== null ||
    (review !== null &&
      (review.status === "stale" || review.status === "expired" || review.status === "cancelled"));
  const isBusy = isInspecting || isCommitting;

  return (
    <>
      <DialogHeader>
        <DialogTitle>
          <T>Import provider accounts</T>
        </DialogTitle>
        <DialogDescription>
          {gt`Inspect an encrypted .t3accounts bundle before applying changes to ${{ environment: environmentLabel }}.`}
        </DialogDescription>
      </DialogHeader>

      <DialogPanel>
        {isInterrupted ? (
          <Alert variant="warning">
            <AlertTriangleIcon />
            <AlertTitle>
              <T>Import review requires re-inspection</T>
            </AlertTitle>
            <AlertDescription>
              {gt`The previous review is no longer current (${{ reason: importState.invalidatedReason ?? review?.status ?? "stale" }}). In-memory secrets were cleared; inspect the archive again to continue.`}
            </AlertDescription>
            <AlertAction>
              <Button size="xs" variant="outline" onClick={handleStartOver}>
                <T>Start over</T>
              </Button>
            </AlertAction>
          </Alert>
        ) : null}

        {!canInspect || !canCommit ? (
          <Alert variant="info">
            <InfoIcon />
            <AlertDescription>
              <T>This connection does not have full permission to import provider accounts.</T>
            </AlertDescription>
          </Alert>
        ) : null}

        {actionError ? (
          <Alert variant="error" role="alert">
            <AlertTriangleIcon />
            <AlertTitle>
              <T>Import notice</T>
            </AlertTitle>
            <AlertDescription>{actionError}</AlertDescription>
          </Alert>
        ) : null}

        {pendingRetryResult !== null && commitResult === null ? (
          <Alert variant="info">
            <RotateCcwIcon />
            <AlertTitle>
              <T>Retrying unresolved entries only</T>
            </AlertTitle>
            <AlertDescription>
              {gt`Re-inspect your .t3accounts archive to retry the ${{ count: pendingRetryIds?.size ?? 0 }} unresolved entries. Accounts that succeeded or were skipped previously will not be modified.`}
            </AlertDescription>
          </Alert>
        ) : null}

        {commitResult === null ? (
          <div className="space-y-3 rounded-lg border border-border/70 bg-card/40 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5">
                <Label htmlFor={filePickerId}>
                  <T>Encrypted archive (.t3accounts)</T>
                </Label>
                <p className="text-xs text-muted-foreground">
                  {importState.fileName ?? gt`No file selected`}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <input
                  ref={fileInputRef}
                  id={filePickerId}
                  type="file"
                  accept={T3_ACCOUNTS_FILE_EXTENSION}
                  aria-label={gt`Choose .t3accounts archive file`}
                  className="sr-only"
                  onChange={(event) => {
                    void handleBrowserFileChange(event.target.files);
                    event.target.value = "";
                  }}
                />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={isBusy}
                  onClick={() => void handleChooseFile()}
                >
                  <FileUpIcon />
                  <T>Choose file</T>
                </Button>
              </div>
            </div>

            <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
              <div className="flex-1 space-y-1.5">
                <Label htmlFor={passwordId}>
                  <T>Archive password</T>
                </Label>
                <Input
                  id={passwordId}
                  type="password"
                  autoComplete="current-password"
                  disabled={isBusy}
                  value={passwordInput}
                  onChange={(event) => handlePasswordChange(event.target.value)}
                  placeholder={gt`Enter archive password`}
                />
              </div>
              <Button
                size="sm"
                variant="outline"
                disabled={
                  !canInspect ||
                  isBusy ||
                  importState.secretDraft === null ||
                  passwordInput.trim().length === 0
                }
                onClick={() => void handleInspect()}
              >
                <ShieldCheckIcon />
                {isInspecting ? <T>Inspecting…</T> : <T>Inspect archive</T>}
              </Button>
            </div>
          </div>
        ) : null}

        {review && commitResult === null ? (
          <div className="space-y-3">
            <Alert variant="info">
              <ShieldCheckIcon />
              <AlertTitle>
                <T>Review changes before importing</T>
              </AlertTitle>
              <AlertDescription>
                <T>
                  Inspecting made no changes to your environment. Resolve any conflicts and approve
                  endpoints or secret references below.
                </T>
              </AlertDescription>
            </Alert>

            <div className="space-y-2.5">
              {visibleReviewEntries.map((entry) => (
                <ImportReviewEntryCard
                  key={entry.archiveLocalId}
                  environmentId={environmentId}
                  entry={entry}
                  decision={importState.decisionsByLocalId[entry.archiveLocalId]}
                  disabled={isBusy || isInterrupted}
                />
              ))}
            </div>

            {review.warmUp ? (
              <div className="space-y-2 rounded-lg border border-border/70 bg-card/40 p-3">
                <h4 className="text-sm font-medium text-foreground">
                  <T>Warm-up defaults (off by default for new copies)</T>
                </h4>
                <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                  <Checkbox
                    checked={importState.warmUpOptions.mapPreferences}
                    disabled={isBusy}
                    onCheckedChange={(checked) =>
                      dispatchPortabilityWorkflow({
                        scope: "import",
                        action: {
                          type: "set_warm_up_options",
                          environmentId,
                          patch: { mapPreferences: Boolean(checked) },
                        },
                      })
                    }
                  />
                  <T>Map warm-up preferences for imported accounts</T>
                </label>
                <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                  <Checkbox
                    checked={importState.warmUpOptions.enableAutomation}
                    disabled={isBusy}
                    onCheckedChange={(checked) =>
                      dispatchPortabilityWorkflow({
                        scope: "import",
                        action: {
                          type: "set_warm_up_options",
                          environmentId,
                          patch: { enableAutomation: Boolean(checked) },
                        },
                      })
                    }
                  />
                  <T>Enable scheduled warm-up automation</T>
                </label>
                {review.warmUp.hasSharedPrompt ? (
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                    <Checkbox
                      checked={importState.warmUpOptions.replaceSharedPrompt}
                      disabled={isBusy}
                      onCheckedChange={(checked) =>
                        dispatchPortabilityWorkflow({
                          scope: "import",
                          action: {
                            type: "set_warm_up_options",
                            environmentId,
                            patch: { replaceSharedPrompt: Boolean(checked) },
                          },
                        })
                      }
                    />
                    <T>Replace destination shared warm-up prompt</T>
                  </label>
                ) : null}
              </div>
            ) : null}

            {reviewValidation && !reviewValidation.valid ? (
              <p className="text-xs text-warning-foreground">{reviewValidation.message}</p>
            ) : null}
          </div>
        ) : null}

        {commitResult ? (
          <div className="space-y-3">
            <Alert variant={unresolvedEntries.length > 0 ? "warning" : "info"} role="status">
              {unresolvedEntries.length > 0 ? <AlertTriangleIcon /> : <CheckCircle2Icon />}
              <AlertTitle>
                {unresolvedEntries.length > 0 ? (
                  <T>Import completed with unresolved entries</T>
                ) : (
                  <T>Import complete</T>
                )}
              </AlertTitle>
              <AlertDescription>
                {unresolvedEntries.length > 0
                  ? gt`${{ count: unresolvedEntries.length }} entries require attention. Resolved accounts will not be modified if you retry unresolved entries.`
                  : gt`Processed ${{ count: commitResult.outcomes.length }} provider accounts.`}
              </AlertDescription>
            </Alert>

            <div className="space-y-2">
              {commitResult.outcomes.map((outcome) => (
                <div
                  key={outcome.archiveLocalId}
                  className="space-y-1 rounded-lg border border-border/70 bg-card/40 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="min-w-0 truncate font-medium text-foreground">
                      {outcome.displayName ?? outcome.archiveLocalId} ({outcome.driver})
                    </span>
                    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                      <Badge variant="outline" size="sm">
                        {resolveNow(OUTCOME_STATUS_LABELS[outcome.status])}
                      </Badge>
                      <Badge variant="outline" size="sm">
                        {resolveNow(VERIFICATION_STATUS_LABELS[outcome.verificationStatus])}
                      </Badge>
                    </div>
                  </div>
                  {outcome.error ? (
                    <p className="text-destructive">{outcome.error.message}</p>
                  ) : null}
                  {outcome.reasons.map((reason) => (
                    <p key={`${reason.code}:${reason.message}`} className="text-muted-foreground">
                      {reason.message}
                    </p>
                  ))}
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </DialogPanel>

      <DialogFooter>
        {commitResult === null ? (
          <>
            <Button variant="outline" disabled={isCommitting} onClick={() => void handleCancel()}>
              <T>Cancel</T>
            </Button>
            {review ? (
              <DialogAction
                disabled={
                  !canCommit ||
                  isBusy ||
                  isInterrupted ||
                  (reviewValidation !== null && !reviewValidation.valid)
                }
                onClick={() => void handleCommit()}
              >
                {isCommitting ? (
                  <T>Importing…</T>
                ) : pendingRetryResult !== null ? (
                  <T>Retry unresolved entries</T>
                ) : (
                  <T>Commit import</T>
                )}
              </DialogAction>
            ) : null}
          </>
        ) : (
          <>
            {unresolvedEntries.length > 0 ? (
              <Button
                variant="outline"
                disabled={!canCommit || isBusy}
                onClick={handlePrepareRetryUnresolved}
              >
                <RotateCcwIcon />
                <T>Retry unresolved only</T>
              </Button>
            ) : null}
            <Button onClick={onClose}>
              <T>Done</T>
            </Button>
          </>
        )}
      </DialogFooter>
    </>
  );
}

function ImportReviewEntryCard({
  environmentId,
  entry,
  decision,
  disabled,
}: {
  readonly environmentId: EnvironmentId;
  readonly entry: PortabilityReviewEntry;
  readonly decision: ImportEntryDecisionDraft | undefined;
  readonly disabled: boolean;
}) {
  const gt = useGT();
  const resolveNow = useMessages();
  const resolutionId = useId();
  const displayNameId = useId();

  if (!decision) return null;

  return (
    <div className="space-y-2.5 rounded-lg border border-border/70 bg-card/40 p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="text-sm font-medium text-foreground">{entry.displayName}</div>
          <div className="text-xs text-muted-foreground">
            {entry.driver}
            {entry.identityHint?.accountEmail ? ` · ${entry.identityHint.accountEmail}` : ""}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant="outline" size="sm">
            {resolveNow(COMPATIBILITY_LABELS[entry.compatibility])}
          </Badge>
          {entry.conflictStatus !== "none" ? (
            <Badge variant="warning" size="sm">
              {resolveNow(CONFLICT_LABELS[entry.conflictStatus])}
            </Badge>
          ) : null}
        </div>
      </div>

      {entry.reasons.length > 0 ? (
        <ul className="space-y-0.5 text-xs text-muted-foreground">
          {entry.reasons.map((reason) => (
            <li key={`${reason.code}:${reason.message}`}>{reason.message}</li>
          ))}
        </ul>
      ) : null}

      {entry.unavailableModels.length > 0 ? (
        <div className="rounded border border-border/60 bg-background/50 px-2.5 py-1.5 text-xs">
          <span className="font-medium text-foreground">
            <T>Unavailable models on destination:</T>
          </span>{" "}
          <span className="text-muted-foreground">{entry.unavailableModels.join(", ")}</span>
        </div>
      ) : null}

      <div className="grid gap-2.5 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor={resolutionId}>
            <T>Conflict resolution</T>
          </Label>
          <Select
            value={decision.resolution}
            disabled={disabled}
            onValueChange={(value) => {
              if (!value) return;
              dispatchPortabilityWorkflow({
                scope: "import",
                action: {
                  type: "set_entry_resolution",
                  environmentId,
                  archiveLocalId: entry.archiveLocalId,
                  resolution: value as PortabilityDuplicateResolution,
                },
              });
            }}
          >
            <SelectTrigger
              id={resolutionId}
              aria-label={gt`Conflict resolution for ${entry.displayName}`}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {entry.allowedResolutions.map((resolution) => (
                <SelectItem key={resolution} value={resolution}>
                  {resolveNow(RESOLUTION_LABELS[resolution])}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {decision.resolution === "import_as_new" ? (
          <div className="space-y-1">
            <Label htmlFor={displayNameId}>
              <T>Display name</T>
            </Label>
            <Input
              id={displayNameId}
              disabled={disabled}
              value={decision.displayName ?? ""}
              onChange={(event) =>
                dispatchPortabilityWorkflow({
                  scope: "import",
                  action: {
                    type: "set_entry_display_name",
                    environmentId,
                    archiveLocalId: entry.archiveLocalId,
                    displayName: event.target.value,
                  },
                })
              }
            />
          </div>
        ) : null}
      </div>

      {entry.compatibility === "uninstalled_driver" && decision.resolution !== "skip" ? (
        <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
          <Checkbox
            checked={decision.allowDisabledConfigOnly}
            disabled={disabled}
            onCheckedChange={(checked) =>
              dispatchPortabilityWorkflow({
                scope: "import",
                action: {
                  type: "set_entry_allow_disabled_config_only",
                  environmentId,
                  archiveLocalId: entry.archiveLocalId,
                  allowDisabledConfigOnly: Boolean(checked),
                },
              })
            }
          />
          <T>Import disabled configuration only (unknown or uninstalled driver)</T>
        </label>
      ) : null}

      {entry.endpointReviewItems.length > 0 && decision.resolution !== "skip" ? (
        <div className="space-y-1.5 border-t border-border/60 pt-2">
          <div className="text-xs font-medium text-foreground">
            <T>Endpoint approvals</T>
          </div>
          {entry.endpointReviewItems.map((endpoint) => {
            const approved = decision.approvedEndpointOrigins.includes(endpoint.endpointOrigin);
            return (
              <label
                key={endpoint.endpointOrigin}
                className="flex cursor-pointer items-start gap-2 text-xs text-muted-foreground"
              >
                <Checkbox
                  checked={approved}
                  disabled={disabled}
                  onCheckedChange={(checked) =>
                    dispatchPortabilityWorkflow({
                      scope: "import",
                      action: {
                        type: "set_endpoint_approval",
                        environmentId,
                        archiveLocalId: entry.archiveLocalId,
                        endpointOrigin: endpoint.endpointOrigin,
                        approved: Boolean(checked),
                      },
                    })
                  }
                />
                <span>
                  <code dir="ltr" className="font-mono text-foreground">
                    {endpoint.endpointOrigin}
                  </code>{" "}
                  ({endpoint.kind}){endpoint.warning ? `: ${endpoint.warning}` : ""}
                </span>
              </label>
            );
          })}
        </div>
      ) : null}

      {entry.vaultReviewItems.length > 0 && decision.resolution !== "skip" ? (
        <div className="space-y-1.5 border-t border-border/60 pt-2">
          <div className="text-xs font-medium text-foreground">
            <T>Vault secret references</T>
          </div>
          {entry.vaultReviewItems.map((vault) => {
            const approved = decision.approvedVaultReferences.some(
              (ref) =>
                ref.provider === vault.secretProvider && ref.reference === vault.referencePath,
            );
            return (
              <label
                key={`${vault.secretProvider}:${vault.referencePath}`}
                className="flex cursor-pointer items-start gap-2 text-xs text-muted-foreground"
              >
                <Checkbox
                  checked={approved}
                  disabled={disabled}
                  onCheckedChange={(checked) =>
                    dispatchPortabilityWorkflow({
                      scope: "import",
                      action: {
                        type: "set_vault_approval",
                        environmentId,
                        archiveLocalId: entry.archiveLocalId,
                        reference: {
                          provider: vault.secretProvider,
                          reference: vault.referencePath,
                        },
                        approved: Boolean(checked),
                      },
                    })
                  }
                />
                <span>
                  {vault.secretProvider}:{" "}
                  <code dir="ltr" className="font-mono text-foreground">
                    {vault.referencePath}
                  </code>{" "}
                  → {vault.targetField}{" "}
                  {vault.availableOnDestination
                    ? gt`(available on destination)`
                    : gt`(not yet bound on destination)`}
                </span>
              </label>
            );
          })}
        </div>
      ) : null}

      {entry.hasWarmUpPreference && decision.resolution !== "skip" ? (
        <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
          <Checkbox
            checked={decision.includeWarmUpPreference}
            disabled={disabled}
            onCheckedChange={(checked) =>
              dispatchPortabilityWorkflow({
                scope: "import",
                action: {
                  type: "set_entry_warm_up_opt_in",
                  environmentId,
                  archiveLocalId: entry.archiveLocalId,
                  includeWarmUpPreference: Boolean(checked),
                },
              })
            }
          />
          <T>Include warm-up schedule preference for this account</T>
        </label>
      ) : null}
    </div>
  );
}
