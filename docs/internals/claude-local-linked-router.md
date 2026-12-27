# Claude local linked router execution

`local_host_auth` allows a consumer environment to run a model exchange locally while keeping provider credentials solely on the host environment. For Claude Code, only an explicit instance-scoped API-key router configuration qualifies.

## Proven integration boundary

[claudeLocalRouterAdapter.ts](../../apps/server/src/provider/portability/claudeLocalRouterAdapter.ts) implements the host-side `executeLocalHostAuth` adapter and its eligibility resolver:

- **Qualification (`resolveClaudeLocalRouterSupport`)**: Requires an enabled `claudeAgent` instance using the `apiKey` method, an explicit custom router origin in `ANTHROPIC_BASE_URL` (HTTPS, or HTTP restricted to loopback), and an explicit literal `ANTHROPIC_API_KEY` on the instance environment.
- **Run-bound execution (`executeClaudeLocalRouterModelRequest` / `makeClaudeLocalRouterHostExecutor`)**: Validates [`LinkedLocalModelRunAuthorization`](../../packages/contracts/src/providerPortability.ts#L839-L865), pins outbound requests to `/v1/messages` on the host-configured router origin, injects `x-api-key` only on the host-to-router request, enforces `maxStreamingBytes` and `AbortSignal` cancellation, and scrubs the host key from streamed payloads and error responses.
- **Loopback proof**: [claudeLocalRouterAdapter.test.ts](../../apps/server/src/provider/portability/claudeLocalRouterAdapter.test.ts) verifies end-to-end streaming, mid-stream cancellation, byte-cap enforcement, error redaction, and policy denials against an ephemeral `127.0.0.1` HTTP stub with synthetic credentials (`sk-ant-synthetic-host-only-999`).

## Unsupported configurations

- **CLI, subscription, and OAuth logins**: `claudeai`, `console`, `sso`, and instances carrying `CLAUDE_CODE_OAUTH_TOKEN` remain `host`-only.
- **Ambient and cloud-backend credentials**: Host `process.env` variables, ADC (`GOOGLE_APPLICATION_CREDENTIALS`), Vertex, Bedrock, and Foundry backends are never inherited or used.
- **Consumer transport overrides**: Arbitrary destination URLs, non-allowlisted paths, consumer header forwarding, and upstream HTTP `3xx` redirects are rejected.

## Enabling `local_host_auth` on `ClaudeDriver`

[`ClaudeDriver.ts`](../../apps/server/src/provider/Drivers/ClaudeDriver.ts) keeps `executionModes: ["host"]` until the host run-bound authorization service (`LocalHostAuthService`, Task 5.5) is connected to the runtime. Once connected, opt the `apiKey` portability method in via `createClaudeLocalRouterMethod` (or call `executeClaudeLocalRouterModelRequest` directly) with the host's resolved instance environment provider.
