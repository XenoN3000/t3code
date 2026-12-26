import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ResolvedKeybindingsConfig } from "@t3tools/contracts/keybindings";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import {
  LinkedAccountGrantId,
  type LinkedProviderAccountReference,
} from "@t3tools/contracts/providerPortability";
import { useState } from "react";
import { createPortal } from "react-dom";
import { expect, it, vi } from "vite-plus/test";
import { page, userEvent } from "vite-plus/test/browser";

import { OwnerWindowContext } from "../../lib/ownerWindow";
import { act, render } from "../../../test/render";
import { deriveProviderInstanceEntries } from "../../providerInstances";
import { PortalContainerContext } from "../ui/portal-container";
import { ProviderModelPicker } from "./ProviderModelPicker";

const instanceId = ProviderInstanceId.make("codex");

function Picker({ keybindings = [] }: { keybindings?: ResolvedKeybindingsConfig }) {
  const [model, setModel] = useState("original");
  return (
    <>
      <output aria-label="Selected model">{model}</output>
      <ProviderModelPicker
        environmentId={null}
        activeInstanceId={instanceId}
        model={model}
        lockedProvider={null}
        instanceEntries={deriveProviderInstanceEntries([
          {
            instanceId,
            driver: ProviderDriverKind.make("codex"),
            enabled: true,
            installed: true,
            version: null,
            status: "ready",
            auth: { status: "authenticated" },
            checkedAt: "2026-01-01T00:00:00.000Z",
            models: [],
            slashCommands: [],
            skills: [],
          },
        ])}
        keybindings={keybindings}
        modelOptionsByInstance={
          new Map([
            [
              instanceId,
              [
                { slug: "original", name: "Original model" },
                { slug: "target", name: "Target model" },
              ],
            ],
          ])
        }
        triggerAriaLabel="Choose model"
        onInstanceModelChange={(_, selected) => setModel(selected)}
      />
    </>
  );
}

it("keeps composition keys out of model selection and dismissal", async () => {
  await using screen = await render(<Picker />);
  await page.getByRole("button", { name: "Choose model" }).click();
  const search = page.getByPlaceholder("Search models...");
  await search.fill("Target");
  await expect.element(page.getByRole("option", { name: /Target model/ })).toBeVisible();

  for (const nativeEvent of [{ isComposing: true }, { keyCode: 229 }]) {
    for (const key of ["Enter", "Escape"]) {
      const event = new KeyboardEvent("keydown", {
        key,
        ...nativeEvent,
        bubbles: true,
        cancelable: true,
      });
      await act(() => search.element().dispatchEvent(event));
      expect(event.defaultPrevented).toBe(false);
      await expect.element(search).toBeVisible();
      await expect
        .element(screen.getByRole("status", { name: "Selected model" }))
        .toHaveTextContent("original");
    }
  }

  await userEvent.keyboard("{Enter}");
  await expect.element(search).not.toBeInTheDocument();
  await expect
    .element(screen.getByRole("status", { name: "Selected model" }))
    .toHaveTextContent("target");
  await page.getByRole("button", { name: "Choose model" }).click();
  await expect.element(search).toBeVisible();
  await userEvent.keyboard("{Escape}");
  await expect.element(search).not.toBeInTheDocument();
});

it("locks background scroll on the owning pop-out window instead of the main window", async () => {
  const popout = window.open("about:blank", "", "popup,width=640,height=480");
  if (popout === null) throw new Error("expected pop-out window to open");
  using _popout = { [Symbol.dispose]: () => popout.close() };

  await using _screen = await render(
    createPortal(
      <OwnerWindowContext value={popout}>
        <PortalContainerContext value={popout.document.body}>
          <Picker />
        </PortalContainerContext>
      </OwnerWindowContext>,
      popout.document.body,
    ),
  );

  const trigger = popout.document.querySelector<HTMLButtonElement>(
    'button[aria-label="Choose model"]',
  );
  if (trigger === null) throw new Error("expected model picker trigger in pop-out");
  await act(() => trigger.click());
  const pickerContent = await vi.waitFor(() => {
    const node = popout.document.querySelector<HTMLElement>("[data-model-picker-content]");
    expect(node).not.toBeNull();
    return node!;
  });

  const PopoutWheelEvent = (popout as typeof window).WheelEvent;
  const wheel = (target: EventTarget, Wheel: typeof WheelEvent = PopoutWheelEvent) => {
    const event = new Wheel("wheel", { bubbles: true, cancelable: true, deltaY: 120 });
    target.dispatchEvent(event);
    return event.defaultPrevented;
  };

  expect(wheel(popout.document.body)).toBe(true);
  expect(popout.document.body.style.overflow).toBe("hidden");
  expect(wheel(pickerContent)).toBe(false);
  expect(wheel(document.body, WheelEvent)).toBe(false);
  expect(document.body.style.overflow).not.toBe("hidden");

  await act(() => trigger.click());
  await vi.waitFor(() =>
    expect(popout.document.querySelector("[data-model-picker-content]")).toBeNull(),
  );
  expect(wheel(popout.document.body)).toBe(false);
  expect(popout.document.body.style.overflow).toBe("");
});

it("discloses linked account origin, execution modes, and host-offline unavailability", async () => {
  const envConsumer = EnvironmentId.make("env-laptop");
  const envHost = EnvironmentId.make("env-studio");
  const linkedId = ProviderInstanceId.make("linked-claude");
  const onSelect = vi.fn();

  const linkedReference: LinkedProviderAccountReference = {
    grantId: LinkedAccountGrantId.make("grant-linked-1"),
    hostEnvironmentId: envHost,
    hostLabel: "Studio Mac",
    hostInstanceId: ProviderInstanceId.make("claude"),
    consumerInstanceId: linkedId,
    driver: ProviderDriverKind.make("claudeAgent"),
    displayName: "Claude (Studio)",
    accountHint: "dev@example.com",
    bindingGeneration: 1,
    allowedExecutionModes: ["host", "local_host_auth"],
    preferredExecutionMode: "host",
    status: "active",
  };

  function LinkedPicker({ hostOnline }: { readonly hostOnline: boolean }) {
    return (
      <ProviderModelPicker
        environmentId={envConsumer}
        environmentLabel="Laptop"
        portabilityEnabled
        linkedReferences={[linkedReference]}
        onlineHostIds={hostOnline ? new Set([envHost]) : new Set()}
        activeInstanceId={linkedId}
        model="claude-sonnet-4"
        lockedProvider={null}
        instanceEntries={deriveProviderInstanceEntries([
          {
            instanceId: linkedId,
            driver: ProviderDriverKind.make("claudeAgent"),
            enabled: true,
            installed: true,
            version: null,
            status: "ready",
            auth: { status: "authenticated" },
            checkedAt: "2026-01-01T00:00:00.000Z",
            models: [],
            slashCommands: [],
            skills: [],
          },
        ])}
        keybindings={[]}
        modelOptionsByInstance={
          new Map([[linkedId, [{ slug: "claude-sonnet-4", name: "Claude Sonnet 4" }]]])
        }
        triggerAriaLabel="Choose linked model"
        onInstanceModelChange={onSelect}
      />
    );
  }

  await using screen = await render(<LinkedPicker hostOnline />);
  await expect.element(page.getByText("Linked from Studio Mac").first()).toBeVisible();
  await page.getByRole("button", { name: /Choose linked model/ }).click();

  await expect.element(page.getByText(/Checkout on Studio Mac/)).toBeVisible();
  await userEvent.click(page.getByRole("button", { name: "Local + Host Auth" }));
  await expect.element(page.getByText(/Checkout on Laptop/)).toBeVisible();
  await expect.element(page.getByText(/without copying credentials/)).toBeVisible();

  await screen.rerender(<LinkedPicker hostOnline={false} />);
  await expect
    .element(page.getByText(/Studio Mac is unreachable|Studio Mac is offline/).first())
    .toBeVisible();
  const option = page.getByRole("option", { name: /Claude Sonnet 4/ });
  await expect.element(option).toHaveAttribute("aria-disabled", "true");
  await option.click({ force: true });
  expect(onSelect).not.toHaveBeenCalled();
});
