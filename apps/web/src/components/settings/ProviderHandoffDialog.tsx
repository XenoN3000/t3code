import { useAtomValue } from "@effect/atom-react";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import { T, useGT, useMessages } from "gt-react";
import { AlertTriangleIcon, ArrowRightLeftIcon, CheckCircle2Icon, InfoIcon } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";

import { useStableCallback } from "../../hooks/useStableCallback";
import { useEnvironments } from "../../state/environments";
import {
  buildHandoffConfirmInput,
  canConfirmHandoff,
  createEnvironmentHandoffState,
  dispatchPortabilityWorkflow,
  portabilityCommands,
  providerPortabilityWorkflowAtom,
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
import { Label } from "../ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "../ui/select";

export function ProviderHandoffDialog({
  open,
  onOpenChange,
  environmentId,
  environmentLabel,
  instanceId,
  driver,
  authMethodId,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly environmentId: EnvironmentId;
  readonly environmentLabel: string;
  readonly instanceId: ProviderInstanceId;
  readonly driver: ProviderDriverKind;
  readonly authMethodId?: string | undefined;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogPopup className="max-w-lg">
        {open ? (
          <ProviderHandoffDialogBody
            environmentId={environmentId}
            environmentLabel={environmentLabel}
            instanceId={instanceId}
            driver={driver}
            authMethodId={authMethodId ?? "default"}
            onClose={() => onOpenChange(false)}
          />
        ) : null}
      </DialogPopup>
    </Dialog>
  );
}

function ProviderHandoffDialogBody({
  environmentId,
  environmentLabel,
  instanceId,
  driver,
  authMethodId,
  onClose,
}: {
  readonly environmentId: EnvironmentId;
  readonly environmentLabel: string;
  readonly instanceId: ProviderInstanceId;
  readonly driver: ProviderDriverKind;
  readonly authMethodId: string;
  readonly onClose: () => void;
}) {
  const gt = useGT();
  const resolveNow = useMessages();
  const { environments } = useEnvironments();
  const workflow = useAtomValue(providerPortabilityWorkflowAtom);
  const handoffState =
    workflow.handoffsByEnvironment[environmentId] ?? createEnvironmentHandoffState(environmentId);
  const canConfirm = useAtomValue(portabilityCommands.confirmHandoff.permissionAtom(environmentId));
  const prepareHandoff = useAtomCommand(portabilityCommands.prepareHandoff, {
    reportFailure: false,
  });
  const confirmHandoff = useAtomCommand(portabilityCommands.confirmHandoff, {
    reportFailure: false,
  });

  const destinationOptions = environments.filter(
    (env) => env.environmentId !== environmentId && env.connection.phase === "connected",
  );
  const [destinationEnvironmentId, setDestinationEnvironmentId] = useState<EnvironmentId | null>(
    () => destinationOptions[0]?.environmentId ?? null,
  );
  const [requestError, setRequestError] = useState<string | null>(null);
  const generationRef = useRef(0);
  const destId = useId();
  const impactAckId = useId();

  const destinationEnv = environments.find((env) => env.environmentId === destinationEnvironmentId);

  const prepare = useStableCallback(async (targetEnvId: EnvironmentId) => {
    const gen = ++generationRef.current;
    setRequestError(null);
    const input = {
      sourceEnvironmentId: environmentId,
      destinationEnvironmentId: targetEnvId,
      sourceInstanceId: instanceId,
      authMethodId,
    };
    dispatchPortabilityWorkflow({
      scope: "handoff",
      action: { type: "start_prepare", environmentId, input },
    });
    const result = await prepareHandoff({ environmentId, input });
    if (requestGenerationRefStale(generationRef, gen)) return;
    if (result._tag === "Success") {
      dispatchPortabilityWorkflow({
        scope: "handoff",
        action: { type: "hydrate_handoff_review", environmentId, review: result.value },
      });
      return;
    }
    if (!isAtomCommandInterrupted(result)) {
      const error = squashAtomCommandFailure(result);
      const message =
        error instanceof Error
          ? (errorDisplayMessage(error, resolveNow) ?? error.message)
          : gt`Single-owner handoff is not available for this account.`;
      setRequestError(message);
      dispatchPortabilityWorkflow({
        scope: "handoff",
        action: {
          type: "fail_handoff",
          environmentId,
          error: { code: "handoff_prepare_failed", message, retryable: false },
        },
      });
    }
  });

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- resets handoff state when the dialog unmounts
  useEffect(() => {
    return () => {
      generationRef.current += 1;
      dispatchPortabilityWorkflow({
        scope: "handoff",
        action: { type: "reset_environment", environmentId },
      });
    };
  }, [environmentId]);

  const handleDecision = async (decision: "confirm" | "cancel") => {
    if (handoffState.review === null) {
      onClose();
      return;
    }
    const built = buildHandoffConfirmInput(handoffState, decision, Date.now(), resolveNow);
    if (!built.ok) {
      setRequestError(built.message);
      return;
    }
    const gen = ++generationRef.current;
    setRequestError(null);
    dispatchPortabilityWorkflow({
      scope: "handoff",
      action: { type: "mark_confirming", environmentId },
    });
    const result = await confirmHandoff({ environmentId, input: built.input });
    if (requestGenerationRefStale(generationRef, gen)) return;
    if (result._tag === "Success") {
      dispatchPortabilityWorkflow({
        scope: "handoff",
        action: { type: "record_handoff_outcome", environmentId, outcome: result.value },
      });
      if (decision === "cancel") {
        onClose();
      }
      return;
    }
    if (!isAtomCommandInterrupted(result)) {
      const error = squashAtomCommandFailure(result);
      setRequestError(
        error instanceof Error
          ? (errorDisplayMessage(error, resolveNow) ?? error.message)
          : gt`Could not complete single-owner handoff.`,
      );
    }
  };

  const review = handoffState.review;
  const isBusy = handoffState.phase === "preparing" || handoffState.phase === "confirming";
  const confirmAllowed = canConfirm && canConfirmHandoff(handoffState);
  const destinationLabel =
    destinationEnv?.label ?? review?.destinationEnvironmentId ?? destinationEnvironmentId ?? "";

  return (
    <>
      <DialogHeader>
        <DialogTitle>
          <T>Single-owner account handoff</T>
        </DialogTitle>
        <DialogDescription>
          {gt`Move ${{ driver }} (${{ instanceId }}) from ${{ environment: environmentLabel }} to another connected environment.`}
        </DialogDescription>
      </DialogHeader>

      <DialogPanel>
        {destinationOptions.length === 0 ? (
          <Alert variant="info">
            <InfoIcon />
            <AlertTitle>
              <T>No connected destination environment</T>
            </AlertTitle>
            <AlertDescription>
              <T>
                Connect another environment first, or sign in directly on the destination machine.
              </T>
            </AlertDescription>
          </Alert>
        ) : (
          <div className="space-y-2">
            <Label htmlFor={destId}>
              <T>Destination environment</T>
            </Label>
            <div className="flex flex-wrap items-center gap-2">
              <div className="min-w-0 flex-1">
                <Select
                  value={destinationEnvironmentId ?? ""}
                  onValueChange={(value) =>
                    setDestinationEnvironmentId(value ? (value as EnvironmentId) : null)
                  }
                  disabled={isBusy || handoffState.phase === "completed"}
                >
                  <SelectTrigger id={destId}>
                    <SelectValue placeholder={gt`Choose destination environment`} />
                  </SelectTrigger>
                  <SelectContent>
                    {destinationOptions.map((env) => (
                      <SelectItem key={env.environmentId} value={env.environmentId}>
                        {env.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              {review === null && destinationEnvironmentId ? (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={isBusy}
                  onClick={() => void prepare(destinationEnvironmentId)}
                >
                  <T>Prepare handoff</T>
                </Button>
              ) : null}
            </div>
          </div>
        )}

        {requestError ? (
          <Alert variant="error" role="alert">
            <AlertTriangleIcon />
            <AlertTitle>
              <T>Handoff unavailable</T>
            </AlertTitle>
            <AlertDescription>{requestError}</AlertDescription>
          </Alert>
        ) : null}

        {review ? (
          <div className="space-y-3 rounded-lg border border-border/70 bg-card/40 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="min-w-0 truncate text-sm font-medium text-foreground">
                {destinationLabel}
              </span>
              <Badge variant="outline" size="sm">
                <T>Ready to transfer</T>
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground">{review.sourceImpact.summary}</p>
            {review.sourceImpact.requiresSourceReauthAfterTransfer ? (
              <Alert variant="warning">
                <AlertTriangleIcon />
                <AlertDescription>
                  <T>
                    This source account will require signing in again on this environment after the
                    transfer completes.
                  </T>
                </AlertDescription>
              </Alert>
            ) : null}
            {review.alternatives.length > 0 ? (
              <ul className="space-y-1 text-xs text-muted-foreground">
                {review.alternatives.map((alt) => (
                  <li key={`${alt.kind}:${alt.label}`}>
                    {alt.label}
                    {alt.description ? `: ${alt.description}` : ""}
                  </li>
                ))}
              </ul>
            ) : null}
            {handoffState.phase === "reviewing" ? (
              <label
                htmlFor={impactAckId}
                className="flex cursor-pointer items-start gap-2 pt-1 text-xs"
              >
                <Checkbox
                  id={impactAckId}
                  checked={handoffState.acceptedSourceImpact}
                  disabled={isBusy}
                  onCheckedChange={(checked) =>
                    dispatchPortabilityWorkflow({
                      scope: "handoff",
                      action: {
                        type: "set_accepted_source_impact",
                        environmentId,
                        accepted: Boolean(checked),
                      },
                    })
                  }
                />
                <span className="text-foreground">
                  {gt`Confirm moving this single-owner account to ${{ destination: destinationLabel }}.`}
                </span>
              </label>
            ) : null}
          </div>
        ) : null}

        {handoffState.phase === "completed" && handoffState.outcome ? (
          <Alert variant="info" role="status">
            <CheckCircle2Icon />
            <AlertTitle>
              <T>Handoff completed</T>
            </AlertTitle>
            <AlertDescription>
              {gt`Account transferred (${{ status: handoffState.outcome.status }}).`}
            </AlertDescription>
          </Alert>
        ) : null}
      </DialogPanel>

      <DialogFooter>
        <Button variant="outline" disabled={isBusy} onClick={() => void handleDecision("cancel")}>
          {handoffState.phase === "completed" ? <T>Close</T> : <T>Cancel</T>}
        </Button>
        {handoffState.phase !== "completed" && review !== null ? (
          <DialogAction
            disabled={!confirmAllowed || isBusy}
            onClick={() => void handleDecision("confirm")}
          >
            <ArrowRightLeftIcon />
            {handoffState.phase === "confirming" ? <T>Transferring…</T> : <T>Confirm transfer</T>}
          </DialogAction>
        ) : null}
      </DialogFooter>
    </>
  );
}

function requestGenerationRefStale(ref: { current: number }, expected: number): boolean {
  return ref.current !== expected;
}
