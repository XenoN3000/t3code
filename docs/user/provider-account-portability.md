# Provider account portability

Move provider accounts, safe settings, and eligible credentials between T3 Code environments using encrypted `.t3accounts` backup files, linked host accounts, or single-owner handoffs.

> **Execution mode**: All built-in providers currently run on **host execution** (the environment that hosts the provider CLI and credentials). A compatible local-auth adapter is not yet verified for running models directly on another device without the host.

## Backup contents (`.t3accounts`)

Exporting an account creates a password-encrypted `.t3accounts` archive.

### What is included

- **Selected accounts**: Only the provider instances you choose to export.
- **Portable settings**: Display name, accent color, enabled state, usage access setting, default model, model options, custom models, and safe provider-specific options (such as reasoning/service tier, compaction settings, GCP project/region, or ACP agent metadata).
- **Eligible credentials (optional)**: Explicit instance-scoped API keys or tokens when the provider method supports reusable export and you choose to include credentials.
- **External secret references (optional)**: Unresolved [secret references](./secrets.md) (such as 1Password `op://` paths) are preserved as descriptors without resolving their secret values.
- **Warm-up preferences (optional)**: Per-account [provider warm-up](./warm-up.md) settings (selected state, warm on start, 5-hour schedule, sort order) and the shared warm-up prompt.
- **Linked-account hints (optional)**: A reference to the source environment and account so you can re-link on the destination. Importing a hint grants no access on its own.

### What is excluded

- **Unselected accounts** on the source environment.
- **Machine-specific paths and commands**: Binary paths, config/home directories, and launch commands.
- **Ambient and arbitrary environment variables**: Host shell logins (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `META_API_KEY`, `GH_TOKEN`, `GITHUB_TOKEN`), Application Default Credentials (ADC) files, and unrelated instance environment variables.
- **Resolved vault secret values**: Secret values from 1Password or other secret managers are never resolved into the archive.
- **Permissions and history**: Approval rules, permission grants, and thread histories.
- **Warm-up runtime state**: Warm-up run history, past errors, and active timers.
- **Exclusive rotating OAuth sessions**: Excluded from default reusable exports. When you explicitly enable **Local login files & env keys** (or **Snapshot vault secret values**) and acknowledge the live-login warning, T3 Code includes allowlisted local auth files, ambient API keys, and resolved vault values inside the encrypted `.t3accounts` archive and restores auth files into an isolated per-instance folder on the destination (`portability-homes/<driver>/<instanceId>/`). Rotating OAuth sessions may sign out the other device if both stay online and refresh at once, and logins kept only in an OS keychain cannot be copied as plain files.

### Archive encryption

A `.t3accounts` file is encrypted with your backup password using memory-hard key derivation (`scrypt`) and authenticated encryption (`AES-256-GCM`). Only the minimal format version and encryption parameters (salt, KDF, and cipher parameters) remain unencrypted in the file header—account names, hints, settings, secret references, warm-up preferences, and any included credentials are all encrypted.

---

## Password loss and credential rotation

- **No password recovery**: There is no password reset, backdoor, or recovery key. If you lose the password for a `.t3accounts` archive, the file cannot be decrypted—create a new backup from a signed-in environment instead.
- **Rotating or revoking credentials**: Rotating or revoking an API key at the provider—or unlinking a peer environment—does **not** invalidate or update copies already stored inside an older `.t3accounts` file. Treat backup files as sensitive secrets, store them securely, and export a fresh backup after rotating keys (retiring old archives).

### Restoring a reusable credential vs. approving a single-owner handoff

| Flow                            | How it works                                                                                                                        | Source impact                                                                                                                                                                              |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Restore reusable credential** | Imports an independent copy of an API key, token, or secret reference from a `.t3accounts` file onto the destination.               | None. The destination works offline from the source environment without affecting the source's login.                                                                                      |
| **Single-owner handoff**        | Interactive, one-time transfer for exclusive rotating OAuth sessions (never stored in `.t3accounts`), with a separate confirmation. | Disclosed before you approve—for example, a fresh temporary ChatGPT sign-in leaves the source session unchanged while the destination takes ownership of the new rotating refresh session. |

---

## Selective restore and conflict decisions

Importing a `.t3accounts` archive always starts with a review step before any local accounts or settings are modified.

### Reviewing a backup before import

After you enter the backup password, review the summary for each account and any flagged items:

- **Custom or external endpoints**: Custom API base URLs (such as `ANTHROPIC_BASE_URL`, `CURSOR_API_ENDPOINT`, or OpenCode `serverUrl` values classified as local services or external servers) are highlighted so you can verify where requests will be sent.
- **External secret references**: Unresolved [secret references](./secrets.md) (such as `op://` paths) are shown so you can confirm the destination can resolve them or bind a different secret.
- **Unavailable models**: Default or custom models from the source that are unavailable on the destination are flagged.
- **Missing drivers or CLIs**: Providers whose CLI or driver is not installed on the destination are marked so you can install them or import configuration only.
- **Cross-platform differences**: Machine-specific paths, launch commands, and host shell logins are excluded from backups; review any OS-specific setup you need to recreate on the destination.

### Per-account conflict actions

For each account in the backup, choose how to apply it on the destination:

- **Skip** (default for duplicates): Leaves any matching local account untouched and ignores this entry.
- **Import as new**: Creates a fresh, isolated provider account on the destination without modifying existing accounts.
- **Replace**: Updates an existing local account in place. Replace is only available when the target account is **idle** (no active run), **unshared** (not backing active linked grants that would be disrupted), and **identity-compatible** (same provider and compatible identity). Replacing preserves your local approval rules and existing thread associations—T3 Code never silently repoints threads to a different account.

### Warm-up defaults on restore

- **New copies** imported into the destination start **unchecked** in [provider warm-up](./warm-up.md) with automated warm-up **off**.
- **Existing schedules and shared prompt**: Your destination's existing warm-up schedules and shared warm-up prompt are preserved unless you explicitly choose to overwrite them.

### Walkthrough: mixed-result import and retrying unresolved entries

Suppose you restore a `.t3accounts` file containing three accounts and get a mixed result:

1. **Account A** (an instance-scoped API key) imports as a new account and is ready to use.
2. **Account B** matches an existing local account and is **Skipped**.
3. **Account C** fails validation or cannot finish yet—for example, its credential expired, a secret reference is unresolved, the provider CLI is not signed in, or a single-owner handoff/link approval was not completed.

To resolve only **Account C** without affecting **Account A** or **Account B**:

1. **Leave completed and skipped accounts untouched**: Do not delete or re-import Account A or Account B.
2. **Fix the blocker for Account C**: Sign in to your secret manager or provider CLI, install the missing driver, complete the single-owner handoff, or request link approval from the host.
3. **Retry only the unresolved entry**: Retry Account C from the import review, or reopen the `.t3accounts` file with **Account C** selected and **Account A** and **Account B** left unselected (or set to **Skip**).
4. **Optional configuration-only fallback**: If you want Account C's safe settings on the destination before its credential is ready, import it as **configuration-only (disabled)**. T3 Code will not run requests on a disabled or unverified account and will never silently fall back to another account.

---

## Linked accounts, execution location, and revocation

Instead of copying credentials, you can link a destination environment to an account hosted on another T3 Code environment.

### Requesting and approving a link

- **Backup hints grant no access**: Importing a linked-account hint from a `.t3accounts` file only identifies the source environment and account—it does not authorize access.
- **Explicit host approval**: The account host must explicitly approve every link request **per account**, **per peer environment**, and **per execution mode**.
- **No onward sharing**: A linked peer can use the approved grant only for itself and cannot re-share that link with another device.

### Execution location and model data flow

Each linked grant specifies where execution happens and what crosses the connection:

- **Host execution**: The coding agent, tool calls, file edits, and thread history all run and stay on the **account host**, governed by the host's approval rules and project access.
- **Local execution with host authorization**: The coding agent, tool calls, file edits, and thread history stay on **your local device**. Only authorized model requests (the necessary prompts and tool results) pass through the host; long-lived credentials never leave the host. (All built-in providers currently require **host execution** until a provider has a verified local-auth adapter.)

### Host availability

- **Offline host**: Linked accounts stop working whenever the host environment is offline or unreachable.
- **No silent replay or fallback**: T3 Code never silently replays potentially billed requests after a disconnect and never silently switches to a different account.
- **Reconnecting**: When the host comes back online, T3 Code verifies the **same host identity and active grant** before allowing the linked account to run again.

### Revocation, offline unlink, and independent copies

- **Revoking on the host**: Revoking a peer's grant on the host immediately blocks that peer and cancels active work using the grant where possible.
- **Unlinking while offline**: Unlinking a linked account from your local device while the host is offline stops local use immediately and marks the link as **revocation pending** until the device reconnects to the host.
- **Replacing or signing out on the host**: Replacing a host account or signing out of it invalidates dependent linked grants for that account.
- **Independent credentials have a separate lifecycle**: Unlinking or revoking a peer does **not** invalidate independent credential copies restored from a `.t3accounts` archive, nor does it invalidate credentials inside older `.t3accounts` backup files. If a `.t3accounts` file is exposed, rotate the affected keys directly at the provider and retire old archives.

---

## Portability matrix

Every built-in provider and custom ACP agent has a declared portability policy, execution mode, and fallback path when credentials cannot be exported directly.

### Codex

Guide: [Codex](./providers-codex.md) · Conformance: [codexPortability.test.ts](../../apps/server/src/provider/portability/codexPortability.test.ts)

| Method (`id`)                                                  | Credential portable                                            | Single-owner handoff | Execution mode | Fallbacks                                                                                              |
| -------------------------------------------------------------- | -------------------------------------------------------------- | -------------------- | -------------- | ------------------------------------------------------------------------------------------------------ |
| **OpenAI API key (instance-scoped)** (`apiKey`)                | **Yes** (`OPENAI_API_KEY`; ambient env & `auth.json` excluded) | No                   | Host           | Bind secret reference on destination · Export safe configuration only                                  |
| **Codex CLI account** (`cli-login`)                            | **No** (owned by `codex` CLI `auth.json`)                      | No                   | Host           | Sign in with Codex CLI on destination · Link host Codex CLI account · Export safe configuration only   |
| **Sign in with ChatGPT** (`chatgpt`)                           | **No** (exclusive rotating refresh session)                    | **Yes**              | Host           | Transfer via single-owner ChatGPT handoff · Link host ChatGPT profile · Export safe configuration only |
| **Use a different ChatGPT account** (`chatgpt-change-account`) | **No** (exclusive rotating refresh session)                    | **Yes**              | Host           | Transfer via single-owner ChatGPT handoff · Link host ChatGPT profile · Export safe configuration only |

### Claude Code

Guide: [Claude](./providers-claude.md) · Conformance: [claudeCursorPortability.test.ts](../../apps/server/src/provider/portability/claudeCursorPortability.test.ts)

Custom `ANTHROPIC_BASE_URL` values are flagged as router endpoints for review on import.

| Method (`id`)                        | Credential portable                                                                   | Single-owner handoff | Execution mode | Fallbacks                                                                                    |
| ------------------------------------ | ------------------------------------------------------------------------------------- | -------------------- | -------------- | -------------------------------------------------------------------------------------------- |
| **Claude API key** (`apiKey`)        | **Yes** (instance `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN`; ambient env excluded) | No                   | Host           | Bind secret reference · Export safe configuration only                                       |
| **Claude subscription** (`claudeai`) | **No** (managed by Claude Code CLI)                                                   | No                   | Host           | Sign in with Claude on destination · Link this host account · Export safe configuration only |
| **Anthropic Console** (`console`)    | **No** (managed by Claude Code CLI)                                                   | No                   | Host           | Sign in with Claude on destination · Link this host account · Export safe configuration only |
| **Single sign-on** (`sso`)           | **No** (managed by Claude Code CLI)                                                   | No                   | Host           | Sign in with Claude on destination · Link this host account · Export safe configuration only |

### Grok Build

Guide: [Grok Build](./providers-grok.md) · Conformance: [claudeCursorPortability.test.ts](../../apps/server/src/provider/portability/claudeCursorPortability.test.ts)

Grok Build preserves the `cursor` driver ID. Custom `apiEndpoint` / `CURSOR_API_ENDPOINT` values are flagged for review on import.

| Method (`id`)                           | Credential portable                                                          | Single-owner handoff | Execution mode | Fallbacks                                                                                        |
| --------------------------------------- | ---------------------------------------------------------------------------- | -------------------- | -------------- | ------------------------------------------------------------------------------------------------ |
| **Grok Build API key** (`api-key`)      | **Yes** (instance `CURSOR_API_KEY`; ambient env & vendor keychains excluded) | No                   | Host           | Bind secret reference · Export safe configuration only                                           |
| **Sign in with Grok Build** (`browser`) | **No** (host-bound session)                                                  | No                   | Host           | Sign in with Grok Build on destination · Link this host account · Export safe configuration only |

### Antigravity

Guide: [Antigravity](./providers-antigravity.md) · Conformance: [antigravityCopilotPortability.test.ts](../../apps/server/src/provider/portability/antigravityCopilotPortability.test.ts)

| Method (`id`)                                     | Credential portable                                                                                                      | Single-owner handoff | Execution mode | Fallbacks                                                                                                                                         |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | -------------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Gemini API key** (`gemini-api-key`)             | **Yes** (instance `apiKey` or `GEMINI_API_KEY`; ambient env excluded)                                                    | No                   | Host           | Bind secret reference on destination · Export safe configuration only                                                                             |
| **Agent Platform (Vertex AI)** (`agent-platform`) | **Conditional** (**Yes** with explicit `apiKey` or `GOOGLE_API_KEY`; **No** when using project + location with host ADC) | No                   | Host           | Bind secret reference on destination · Configure Vertex AI or ADC on destination · Link host Antigravity account · Export safe configuration only |
| **Google account** (`oauth-personal`)             | **No** (external Antigravity CLI profile)                                                                                | No                   | Host           | Sign in with Google on destination · Link host Antigravity account · Export safe configuration only                                               |
| **Gemini Enterprise** (`oauth-business`)          | **No** (external CLI/cloud login; `gcpProject` and `gcpLocation` export without credentials)                             | No                   | Host           | Sign in with Gemini Enterprise on destination · Link host Gemini Enterprise account · Export safe configuration only                              |

### GitHub Copilot

Guide: [GitHub Copilot](./providers-copilot.md) · Conformance: [antigravityCopilotPortability.test.ts](../../apps/server/src/provider/portability/antigravityCopilotPortability.test.ts)

Repository `gh` and `git` credentials always stay separate and unchanged across all GitHub Copilot portability methods.

| Method (`id`)                                          | Credential portable                                                                                          | Single-owner handoff | Execution mode | Fallbacks                                                                                                                          |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------ | -------------------- | -------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| **Instance GitHub token** (`instance-token`)           | **Yes** (instance `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, or `GITHUB_TOKEN`; ambient tokens & `gh` CLI excluded) | No                   | Host           | Bind secret reference on destination · Sign in with GitHub Copilot on destination · Export safe configuration only                 |
| **GitHub.com** (`github`)                              | **No** (Copilot CLI / host keychain)                                                                         | No                   | Host           | Sign in with GitHub.com on destination · Link host GitHub Copilot account · Export safe configuration only                         |
| **GitHub Enterprise Cloud (`ghe.com`)** (`enterprise`) | **No** (Copilot CLI)                                                                                         | No                   | Host           | Sign in with GitHub Enterprise Cloud on destination · Link host GitHub Copilot Enterprise account · Export safe configuration only |
| **GitHub CLI (`gh`) login** (`gh-cli`)                 | **No** (shared host `gh` auth)                                                                               | No                   | Host           | Sign in with GitHub Copilot or `gh` CLI on destination · Link host GitHub Copilot account · Export safe configuration only         |

### OpenCode, fx, Kiro, Pi, Muse Code, and ACP

Conformance: [simpleDriversPortability.test.ts](../../apps/server/src/provider/portability/simpleDriversPortability.test.ts)

| Provider & guide                    | Method (`id`)                                | Credential portable                                                                                                                                                                                                     | Single-owner handoff | Execution mode | Fallbacks & notes                                                                                                                                                     |
| ----------------------------------- | -------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [OpenCode](./providers-opencode.md) | Configuration-only (no separate auth method) | **No** (`serverPassword` is not exported as a secret; secret references on `serverPassword` are preserved unresolved; model auth is separate from server auth)                                                          | No                   | Host           | Export safe configuration only · Sign in or configure model auth on destination. `serverUrl` is classified as `local_service` or `external_server` for import review. |
| [fx](./providers-fx.md)             | **fx CLI login** (`cli-login`)               | **No** (shared machine `fx` login; preserves `customModels`, `effort`, and `mode`)                                                                                                                                      | No                   | Host           | Export safe configuration only · Sign in with fx CLI on destination                                                                                                   |
| [Kiro](./providers-kiro.md)         | **Kiro CLI login** (`cli-login`)             | **No** (external `kiro-cli`; installed binary does not verify auth)                                                                                                                                                     | No                   | Host           | Sign in with Kiro CLI on destination · Export safe configuration only                                                                                                 |
| [Pi](./providers-pi.md)             | **Pi CLI login** (`cli-login`)               | **No** (external `pi`; preserves safe `launchArgs` and `customModels`, strips secret flags such as `--api-key=...`)                                                                                                     | No                   | Host           | Sign in with Pi CLI on destination · Export safe configuration only                                                                                                   |
| [Muse Code](./providers-muse.md)    | **Muse Code CLI login** (`cli-login`)        | **No** (external `muse`; installed binary does not verify auth)                                                                                                                                                         | No                   | Host           | Sign in with Muse Code CLI on destination · Export safe configuration only                                                                                            |
| [Muse Code](./providers-muse.md)    | **Instance `META_API_KEY`** (`env-api-key`)  | **No** literal export (host `META_API_KEY` is stripped; explicit instance `META_API_KEY` secret reference is preserved unresolved)                                                                                      | No                   | Host           | Bind secret reference on destination · Sign in with Muse Code CLI on destination                                                                                      |
| [ACP providers](./providers-acp.md) | **ACP agent authentication** (`acp-auth`)    | **No** (ACP Registry & manual local agents manage auth externally without reading vendor stores; preserves `source`, `agentId`, `authMethodId`, `distribution`, `customModels`; strips `commandPath` and `commandArgs`) | No                   | Host           | Authenticate ACP agent on destination · Export safe configuration only                                                                                                |
