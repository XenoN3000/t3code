import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type {
  LinkedExecutionLocationDisclosure,
  LinkedExecutionMode,
  LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import { T, useGT, useMessages } from "gt-react";
import { AlertTriangleIcon, HardDriveIcon, Link2Icon } from "lucide-react";
import { useState } from "react";

import type { ProviderInstanceEntry } from "../../providerInstances";
import {
  resolvePickerAccountPresentation,
  resolvePickerExecutionLocation,
} from "../../state/providerPortability";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";

export function ModelPickerOriginDisclosure({
  entry,
  environmentId,
  environmentLabel,
  workspaceCwd,
  linkedReferences,
  onlineHostIds,
  disclosure,
  localHostAuthSupported,
  onSelectMode,
}: {
  readonly entry: ProviderInstanceEntry;
  readonly environmentId: EnvironmentId | null;
  readonly environmentLabel?: string | undefined;
  readonly workspaceCwd?: string | null | undefined;
  readonly linkedReferences: ReadonlyArray<LinkedProviderAccountReference>;
  readonly onlineHostIds?: ReadonlySet<EnvironmentId> | undefined;
  readonly disclosure?: LinkedExecutionLocationDisclosure | undefined;
  readonly localHostAuthSupported?: boolean | undefined;
  readonly onSelectMode?: ((mode: LinkedExecutionMode) => void) | undefined;
}) {
  const gt = useGT();
  const messages = useMessages();
  const [selectedModeByGrantId, setSelectedModeByGrantId] = useState<
    Readonly<Record<string, LinkedExecutionMode>>
  >({});

  const { account, reference } = resolvePickerAccountPresentation({
    entry,
    linkedReferences,
    environmentLabel,
    onlineHostIds,
    resolve: messages,
  });

  const selectedMode = reference !== null ? selectedModeByGrantId[reference.grantId] : undefined;

  const location =
    reference !== null && environmentId !== null
      ? resolvePickerExecutionLocation({
          reference,
          consumerEnvironmentId: environmentId,
          consumerLabel: environmentLabel,
          selectedMode,
          disclosure,
          onlineHostIds,
          localHostAuthSupported,
          workspacePath: workspaceCwd ?? undefined,
          resolve: messages,
        })
      : null;

  return (
    <div
      data-model-picker-origin-disclosure="true"
      className="shrink-0 space-y-1.5 border-b border-border/70 bg-background/40 px-3 py-2 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-1.5">
        <div className="flex min-w-0 items-center gap-1.5">
          {account.kind === "linked" ? (
            <Link2Icon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
          ) : (
            <HardDriveIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
          )}
          <Badge
            variant={
              account.linkedStatus?.tone === "error"
                ? "destructive"
                : account.linkedStatus?.tone === "warning"
                  ? "warning"
                  : "outline"
            }
            size="sm"
          >
            {account.badgeLabel}
          </Badge>
        </div>
        <span className="min-w-0 truncate text-muted-foreground">{account.subtitle}</span>
      </div>

      {location ? (
        <div className="space-y-1 text-muted-foreground">
          <div className="flex flex-wrap items-center justify-between gap-1">
            <span>
              {location.executionEnvironmentLabel} · {location.checkoutLabel}
            </span>
            {location.availableModes.length > 1 ? (
              <div className="flex items-center gap-1" role="group" aria-label={gt`Execution mode`}>
                {location.availableModes.map((mode) => (
                  <Button
                    key={mode}
                    type="button"
                    size="xs"
                    variant={location.selectedMode === mode ? "secondary" : "ghost"}
                    onClick={() => {
                      if (reference !== null) {
                        setSelectedModeByGrantId((current) => ({
                          ...current,
                          [reference.grantId]: mode,
                        }));
                      }
                      onSelectMode?.(mode);
                    }}
                  >
                    {mode === "host" ? <T>Host</T> : <T>Local + Host Auth</T>}
                  </Button>
                ))}
              </div>
            ) : null}
          </div>
          {workspaceCwd ? (
            <div dir="ltr" className="truncate font-mono text-2xs text-muted-foreground/90">
              {workspaceCwd}
            </div>
          ) : null}
          <p className="leading-snug">{location.modelDataFlowSummary}</p>
          {!location.available && location.unavailableReason ? (
            <div className="flex items-start gap-1.5 rounded border border-warning/40 bg-warning/10 px-2 py-1 text-warning-foreground">
              <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
              <div className="min-w-0 space-y-0.5 break-words">
                <p>{location.unavailableReason}</p>
                {location.alternatives.length > 0 ? (
                  <p className="text-2xs text-muted-foreground">
                    {location.alternatives.map((alt) => alt.label).join(" · ")}
                  </p>
                ) : null}
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
