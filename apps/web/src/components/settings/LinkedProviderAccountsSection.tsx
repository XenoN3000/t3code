import { useAtomValue } from "@effect/atom-react";
import { AuthProvidersManageScope, type AuthGrantScope } from "@t3tools/contracts/auth";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import type {
  LinkedAccountGrantDecisionInput,
  LinkedAccountGrantStatus,
  LinkedAccountsListResult,
  LinkedExecutionMode,
  LinkedProviderAccountGrant,
  LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import { msg, T, useGT, useMessages, type Msg } from "gt-react";
import { Link2Icon, RefreshCwIcon, ShieldAlertIcon, UnlinkIcon } from "lucide-react";
import { useEffect, useId, useState } from "react";

import { useStableCallback } from "../../hooks/useStableCallback";
import { useEnvironments } from "../../state/environments";
import {
  applyLocalOfflineUnlink,
  formatLinkedAccountStatus,
  formatLinkedUnlinkOutcome,
  portabilityCommands,
  reconcileEnvironmentLinkedAccounts,
} from "../../state/providerPortability";
import { useAtomCommand } from "../../state/use-atom-command";
import { Alert, AlertDescription, AlertTitle } from "../ui/alert";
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
import { SettingsSection } from "./settingsLayout";

const GRANT_STATUS_LABELS: Readonly<Record<LinkedAccountGrantStatus, string | Msg>> = {
  active: msg("Active"),
  pending: msg("Pending"),
  revoked: msg("Revoked"),
  expired: msg("Expired"),
  pending_host_revocation: msg("Pending revocation"),
  host_offline: msg("Host offline"),
  identity_changed: msg("Identity changed"),
};

const EXECUTION_MODE_LABELS: Readonly<Record<LinkedExecutionMode, string | Msg>> = {
  host: msg("Host workspace"),
  local_host_auth: msg("Local + Host Auth"),
};

export function LinkedProviderAccountsSection({
  environmentId,
  environmentLabel,
  readOnly,
  autoOpenRequestDialog,
  onRequestDialogHandled,
}: {
  readonly environmentId: EnvironmentId;
  readonly environmentLabel: string;
  readonly readOnly: boolean;
  readonly autoOpenRequestDialog?: boolean | undefined;
  readonly onRequestDialogHandled?: (() => void) | undefined;
}) {
  const gt = useGT();
  const resolveNow = useMessages();
  const { environments } = useEnvironments();

  const canRequestGrant = useAtomValue(
    portabilityCommands.requestLinkedGrant.permissionAtom(environmentId),
  );
  const canDecideGrant = useAtomValue(
    portabilityCommands.decideLinkedGrant.permissionAtom(environmentId),
  );
  const canRevokeGrant = useAtomValue(
    portabilityCommands.revokeLinkedGrant.permissionAtom(environmentId),
  );
  const canUnlink = useAtomValue(
    portabilityCommands.unlinkLinkedAccount.permissionAtom(environmentId),
  );

  const listLinkedAccounts = useAtomCommand(portabilityCommands.listLinkedAccounts, {
    reportFailure: false,
  });
  const requestLinkedGrant = useAtomCommand(portabilityCommands.requestLinkedGrant, {
    reportFailure: false,
  });
  const decideLinkedGrant = useAtomCommand(portabilityCommands.decideLinkedGrant, {
    reportFailure: false,
  });
  const revokeLinkedGrant = useAtomCommand(portabilityCommands.revokeLinkedGrant, {
    reportFailure: false,
  });
  const unlinkLinkedAccount = useAtomCommand(portabilityCommands.unlinkLinkedAccount, {
    reportFailure: false,
  });

  const [listed, setListed] = useState<LinkedAccountsListResult | null>(null);
  const [reconciledRefs, setReconciledRefs] = useState<
    ReadonlyArray<LinkedProviderAccountReference>
  >([]);
  const [pendingSyncCount, setPendingSyncCount] = useState(0);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [requestDialogOpen, setRequestDialogOpen] = useState(false);
  const [decisionGrant, setDecisionGrant] = useState<LinkedProviderAccountGrant | null>(null);
  const effectiveRequestDialogOpen =
    requestDialogOpen || (Boolean(autoOpenRequestDialog) && !readOnly);

  const refreshAndReconcile = useStableCallback(async (targetEnvironmentId: EnvironmentId) => {
    setIsLoading(true);
    setErrorMessage(null);
    const result = await listLinkedAccounts({ environmentId: targetEnvironmentId, input: {} });
    if (result._tag === "Failure") {
      setIsLoading(false);
      if (!isAtomCommandInterrupted(result)) {
        const error = squashAtomCommandFailure(result);
        setErrorMessage(
          error instanceof Error
            ? (errorDisplayMessage(error, resolveNow) ?? error.message)
            : gt`Could not load linked provider accounts.`,
        );
      }
      return;
    }

    const onlineHostIds = new Set(
      environments
        .filter((env) => env.connection.phase === "connected")
        .map((env) => env.environmentId),
    );
    const reconciled = reconcileEnvironmentLinkedAccounts(targetEnvironmentId, result.value, {
      onlineHostIds,
    });
    for (const grantId of reconciled.pendingRevocationsToSync) {
      await unlinkLinkedAccount({
        environmentId: targetEnvironmentId,
        input: { grantId, offline: false },
      });
    }
    setPendingSyncCount(reconciled.pendingRevocationsToSync.length);
    setListed(result.value);
    setReconciledRefs(Object.values(reconciled.state.referencesByGrantId));
    setIsLoading(false);
  });

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- loads and reconciles linked accounts when the section mounts or switches environment
  useEffect(() => {
    void refreshAndReconcile(environmentId);
  }, [environmentId, refreshAndReconcile]);

  const handleUnlink = async (reference: LinkedProviderAccountReference) => {
    const hostConnected = environments.some(
      (env) =>
        env.environmentId === reference.hostEnvironmentId && env.connection.phase === "connected",
    );
    const offline = !hostConnected;
    if (offline) {
      applyLocalOfflineUnlink(environmentId, reference.grantId);
    }
    const result = await unlinkLinkedAccount({
      environmentId,
      input: { grantId: reference.grantId, offline },
    });
    if (result._tag === "Success") {
      const presentation = formatLinkedUnlinkOutcome(result.value, reference.hostLabel, resolveNow);
      toastManager.add({
        type: presentation.pendingHostRevocation ? "warning" : "success",
        title: presentation.badge,
        description: presentation.detail,
      });
      await refreshAndReconcile(environmentId);
      return;
    }
    if (!isAtomCommandInterrupted(result)) {
      const error = squashAtomCommandFailure(result);
      toastManager.add({
        type: "error",
        title: gt`Could not unlink account`,
        description:
          error instanceof Error
            ? (errorDisplayMessage(error, resolveNow) ?? error.message)
            : gt`Failed to unlink linked provider account.`,
      });
    }
  };

  const handleRevoke = async (grant: LinkedProviderAccountGrant) => {
    const result = await revokeLinkedGrant({
      environmentId,
      input: { grantId: grant.grantId, reason: "Revoked by host owner" },
    });
    if (result._tag === "Success") {
      toastManager.add({
        type: "success",
        title: gt`Host grant revoked`,
      });
      await refreshAndReconcile(environmentId);
      return;
    }
    if (!isAtomCommandInterrupted(result)) {
      const error = squashAtomCommandFailure(result);
      toastManager.add({
        type: "error",
        title: gt`Could not revoke grant`,
        description:
          error instanceof Error
            ? (errorDisplayMessage(error, resolveNow) ?? error.message)
            : gt`Failed to revoke grant.`,
      });
    }
  };

  const references = reconciledRefs.length > 0 ? reconciledRefs : (listed?.linkedReferences ?? []);
  const grants = listed?.hostedGrants ?? [];

  return (
    <SettingsSection
      id="provider-linked-accounts"
      title={gt`Linked accounts & host grants`}
      description={gt`Link provider accounts from another connected environment without copying credentials onto ${{ environment: environmentLabel }}.`}
      headerAction={
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="xs"
            variant="ghost"
            disabled={isLoading}
            onClick={() => void refreshAndReconcile(environmentId)}
          >
            <RefreshCwIcon />
            <T>Reconcile</T>
          </Button>
          {!readOnly && canRequestGrant ? (
            <Button size="xs" variant="outline" onClick={() => setRequestDialogOpen(true)}>
              <Link2Icon />
              <T>Request link</T>
            </Button>
          ) : null}
        </div>
      }
    >
      <div className="space-y-4 p-3 sm:p-4">
        {pendingSyncCount > 0 ? (
          <Alert variant="info">
            <RefreshCwIcon />
            <AlertDescription>
              {gt`Synced ${{ count: pendingSyncCount }} pending offline revocation(s) with reconnected host(s).`}
            </AlertDescription>
          </Alert>
        ) : null}

        {errorMessage ? (
          <Alert variant="error" role="alert">
            <ShieldAlertIcon />
            <AlertTitle>
              <T>Could not load linked accounts</T>
            </AlertTitle>
            <AlertDescription>{errorMessage}</AlertDescription>
          </Alert>
        ) : null}

        <div className="space-y-2">
          <h4 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
            <T>Linked accounts on this environment</T>
          </h4>
          {references.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              <T>No linked provider accounts on this environment.</T>
            </p>
          ) : (
            <div className="space-y-2">
              {references.map((reference) => {
                const hostOnline = environments.some(
                  (env) =>
                    env.environmentId === reference.hostEnvironmentId &&
                    env.connection.phase === "connected",
                );
                const status = formatLinkedAccountStatus(
                  {
                    status:
                      reference.status === "active" && !hostOnline
                        ? "host_offline"
                        : reference.status,
                    hostLabel: reference.hostLabel,
                    lastError: reference.lastError,
                  },
                  resolveNow,
                );
                return (
                  <div
                    key={reference.grantId}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-card/40 p-3"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-foreground">
                          {reference.displayName}
                        </span>
                        <Badge
                          variant={status.tone === "error" ? "destructive" : "outline"}
                          size="sm"
                        >
                          {status.badge}
                        </Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">{status.detail}</p>
                      {reference.allowedExecutionModes.length > 0 ? (
                        <p className="text-xs text-muted-foreground">
                          {gt`Allowed modes: ${{ modes: reference.allowedExecutionModes.join(", ") }}`}
                        </p>
                      ) : null}
                    </div>
                    {!readOnly && canUnlink ? (
                      <Button
                        size="xs"
                        variant="outline"
                        onClick={() => void handleUnlink(reference)}
                      >
                        <UnlinkIcon />
                        {hostOnline ? <T>Unlink</T> : <T>Unlink offline</T>}
                      </Button>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="space-y-2 border-t border-border/60 pt-3">
          <h4 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
            <T>Host grants shared from this environment</T>
          </h4>
          {grants.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              <T>No host grants issued by this environment.</T>
            </p>
          ) : (
            <div className="space-y-2">
              {grants.map((grant) => (
                <div
                  key={grant.grantId}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-card/40 p-3"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-foreground">
                        {grant.consumer.label ?? grant.consumer.environmentId} · {grant.driver}
                      </span>
                      <Badge variant="outline" size="sm">
                        {resolveNow(GRANT_STATUS_LABELS[grant.status])}
                      </Badge>
                      <Badge variant="outline" size="sm">
                        <T>No onward delegation</T>
                      </Badge>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {gt`Modes: ${{
                        modes: grant.allowedExecutionModes
                          .map((mode) => resolveNow(EXECUTION_MODE_LABELS[mode]))
                          .join(", "),
                      }}`}
                      {grant.statusReason ? ` · ${grant.statusReason}` : ""}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {!readOnly && canDecideGrant && grant.status === "pending" ? (
                      <Button size="xs" variant="outline" onClick={() => setDecisionGrant(grant)}>
                        <T>Review request</T>
                      </Button>
                    ) : null}
                    {!readOnly && canRevokeGrant && grant.status === "active" ? (
                      <Button size="xs" variant="outline" onClick={() => void handleRevoke(grant)}>
                        <T>Revoke</T>
                      </Button>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <RequestLinkedGrantDialog
        open={effectiveRequestDialogOpen}
        onOpenChange={(open) => {
          setRequestDialogOpen(open);
          if (!open && autoOpenRequestDialog) {
            onRequestDialogHandled?.();
          }
        }}
        environmentId={environmentId}
        onSubmit={async (input) => {
          const result = await requestLinkedGrant({ environmentId, input });
          if (result._tag === "Success") {
            toastManager.add({
              type: "success",
              title: gt`Linked account request sent`,
            });
            setRequestDialogOpen(false);
            if (autoOpenRequestDialog) {
              onRequestDialogHandled?.();
            }
            await refreshAndReconcile(environmentId);
            return true;
          }
          if (!isAtomCommandInterrupted(result)) {
            const error = squashAtomCommandFailure(result);
            toastManager.add({
              type: "error",
              title: gt`Could not request link`,
              description:
                error instanceof Error
                  ? (errorDisplayMessage(error, resolveNow) ?? error.message)
                  : gt`Link request failed.`,
            });
          }
          return false;
        }}
      />

      <DecideLinkedGrantDialog
        grant={decisionGrant}
        onOpenChange={(open) => {
          if (!open) setDecisionGrant(null);
        }}
        onDecide={async (input) => {
          const result = await decideLinkedGrant({ environmentId, input });
          if (result._tag === "Success") {
            toastManager.add({
              type: "success",
              title: input.approved ? gt`Grant approved` : gt`Grant rejected`,
            });
            setDecisionGrant(null);
            await refreshAndReconcile(environmentId);
            return true;
          }
          if (!isAtomCommandInterrupted(result)) {
            const error = squashAtomCommandFailure(result);
            toastManager.add({
              type: "error",
              title: gt`Could not update grant`,
              description:
                error instanceof Error
                  ? (errorDisplayMessage(error, resolveNow) ?? error.message)
                  : gt`Failed to record grant decision.`,
            });
          }
          return false;
        }}
      />
    </SettingsSection>
  );
}

function RequestLinkedGrantDialog({
  open,
  onOpenChange,
  environmentId,
  onSubmit,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly environmentId: EnvironmentId;
  readonly onSubmit: (input: {
    readonly hostEnvironmentId: EnvironmentId;
    readonly hostInstanceIds: readonly [ProviderInstanceId, ...ProviderInstanceId[]];
    readonly requestedExecutionModes: readonly [LinkedExecutionMode, ...LinkedExecutionMode[]];
    readonly requestedScopes: readonly AuthGrantScope[];
  }) => Promise<boolean>;
}) {
  const gt = useGT();
  const { environments } = useEnvironments();
  const hostCandidates = environments.filter(
    (env) => env.environmentId !== environmentId && env.connection.phase === "connected",
  );
  const [hostId, setHostId] = useState<string>(hostCandidates[0]?.environmentId ?? "");
  const [instanceIdInput, setInstanceIdInput] = useState("codex");
  const [allowHostMode, setAllowHostMode] = useState(true);
  const [allowLocalHostAuthMode, setAllowLocalHostAuthMode] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const hostSelectId = useId();
  const instanceInputId = useId();

  const modes: LinkedExecutionMode[] = [
    ...(allowHostMode ? (["host"] as const) : []),
    ...(allowLocalHostAuthMode ? (["local_host_auth"] as const) : []),
  ];
  const [firstMode, ...restModes] = modes;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogPopup className="max-w-md">
        <DialogHeader>
          <DialogTitle>
            <T>Request linked provider account</T>
          </DialogTitle>
          <DialogDescription>
            <T>
              Request delegated execution from a host environment. Credentials remain on the host.
            </T>
          </DialogDescription>
        </DialogHeader>
        <DialogPanel>
          <div className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor={hostSelectId}>
                <T>Host environment</T>
              </Label>
              <Select value={hostId} onValueChange={(value) => setHostId(value ?? "")}>
                <SelectTrigger id={hostSelectId}>
                  <SelectValue placeholder={gt`Select host environment`} />
                </SelectTrigger>
                <SelectContent>
                  {hostCandidates.map((env) => (
                    <SelectItem key={env.environmentId} value={env.environmentId}>
                      {env.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor={instanceInputId}>
                <T>Host provider instance ID</T>
              </Label>
              <Input
                id={instanceInputId}
                value={instanceIdInput}
                onChange={(event) => setInstanceIdInput(event.target.value)}
                placeholder="codex"
              />
            </div>
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-foreground">
                <T>Requested execution modes (no onward delegation)</T>
              </div>
              <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                <Checkbox
                  checked={allowHostMode}
                  onCheckedChange={(checked) => setAllowHostMode(Boolean(checked))}
                />
                <T>Run on host workspace (host)</T>
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                <Checkbox
                  checked={allowLocalHostAuthMode}
                  onCheckedChange={(checked) => setAllowLocalHostAuthMode(Boolean(checked))}
                />
                <T>Run locally with host-managed auth (local_host_auth)</T>
              </label>
            </div>
          </div>
        </DialogPanel>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            <T>Cancel</T>
          </Button>
          <DialogAction
            disabled={
              submitting ||
              !hostId ||
              instanceIdInput.trim().length === 0 ||
              firstMode === undefined
            }
            onClick={async () => {
              if (!hostId || firstMode === undefined) return;
              setSubmitting(true);
              await onSubmit({
                hostEnvironmentId: hostId as EnvironmentId,
                hostInstanceIds: [instanceIdInput.trim() as ProviderInstanceId],
                requestedExecutionModes: [firstMode, ...restModes],
                requestedScopes: [AuthProvidersManageScope],
              });
              setSubmitting(false);
            }}
          >
            {submitting ? <T>Requesting…</T> : <T>Send request</T>}
          </DialogAction>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}

function DecideLinkedGrantDialog({
  grant,
  onOpenChange,
  onDecide,
}: {
  readonly grant: LinkedProviderAccountGrant | null;
  readonly onOpenChange: (open: boolean) => void;
  readonly onDecide: (input: LinkedAccountGrantDecisionInput) => Promise<boolean>;
}) {
  const resolveNow = useMessages();
  const [selectedModes, setSelectedModes] = useState<ReadonlyArray<LinkedExecutionMode>>(["host"]);
  const [lastGrantId, setLastGrantId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (grant && grant.grantId !== lastGrantId) {
    setLastGrantId(grant.grantId);
    setSelectedModes([...grant.allowedExecutionModes]);
  }

  const toggleMode = (mode: LinkedExecutionMode, enabled: boolean) => {
    setSelectedModes((current) =>
      enabled ? [...new Set([...current, mode])] : current.filter((item) => item !== mode),
    );
  };

  return (
    <Dialog open={grant !== null} onOpenChange={onOpenChange}>
      <DialogPopup className="max-w-md">
        {grant ? (
          <>
            <DialogHeader>
              <DialogTitle>
                <T>Review linked account request</T>
              </DialogTitle>
              <DialogDescription>
                <T>
                  Approve all or a subset of execution modes. Onward delegation is always disabled.
                </T>
              </DialogDescription>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-3 text-xs">
                <p className="text-muted-foreground">
                  {grant.consumer.label ?? grant.consumer.environmentId} → {grant.hostInstanceId} (
                  {grant.driver})
                </p>
                <div className="space-y-1.5">
                  <div className="font-medium text-foreground">
                    <T>Approved execution modes</T>
                  </div>
                  {(["host", "local_host_auth"] as const).map((mode) => (
                    <label
                      key={mode}
                      className="flex cursor-pointer items-center gap-2 text-muted-foreground"
                    >
                      <Checkbox
                        checked={selectedModes.includes(mode)}
                        disabled={!grant.allowedExecutionModes.includes(mode)}
                        onCheckedChange={(checked) => toggleMode(mode, Boolean(checked))}
                      />
                      <span>{resolveNow(EXECUTION_MODE_LABELS[mode])}</span>
                    </label>
                  ))}
                </div>
                <p className="text-muted-foreground">
                  <T>Onward delegation is disabled (credentials never leave this host).</T>
                </p>
              </div>
            </DialogPanel>
            <DialogFooter>
              <Button
                variant="outline"
                disabled={submitting}
                onClick={async () => {
                  setSubmitting(true);
                  await onDecide({
                    grantId: grant.grantId,
                    approved: false,
                    approvedExecutionModes: [],
                    approvedScopes: [],
                    reason: "Rejected by host owner",
                  });
                  setSubmitting(false);
                }}
              >
                <T>Reject</T>
              </Button>
              <DialogAction
                disabled={submitting || selectedModes.length === 0}
                onClick={async () => {
                  setSubmitting(true);
                  await onDecide({
                    grantId: grant.grantId,
                    approved: true,
                    approvedExecutionModes: selectedModes,
                    approvedScopes: grant.scopes,
                  });
                  setSubmitting(false);
                }}
              >
                <T>Approve</T>
              </DialogAction>
            </DialogFooter>
          </>
        ) : null}
      </DialogPopup>
    </Dialog>
  );
}
