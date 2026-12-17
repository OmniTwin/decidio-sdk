# Changelog — decidio (Python)

Release notes for the Python client SDK. `@decidio/sdk` (npm) ships the same changes under the same
version (the two are conformance-locked twins). Each entry names what changed, what a reader must do on
upgrade, and what proved it.

## Unreleased

## 0.27.8 - receipts by D-0030, and the sign-in prompt's words (2026-12-16)

- **`receipt D-0030` finds the sealed record.** A record number now works as you type it (`D-0030`, `D.0030`, `d0030`, `D0030`),
  not only with the middle dot (`D·0030`). Who may read the record is unchanged: a Restricted decision is still refused to the
  command line's own sign-in.
- **The sign-in prompt reads `password (Enter = email me a sign-in code):`.**
- The npm package's `connect` and hook changes in this release (a revoked `.env` token, masking after a backtick or a bracket) are
  in commands only the npm package has.
- On upgrade: nothing to do.

## 0.27.7 - a Restricted decision opens only in Decidio's app, and `approvals` counts the ones waiting (2026-12-15)

- **A Restricted decision is not served to the command line's own sign-in.** `receipt`, `approvals approve` and `approvals reject`
  on a Restricted decision now stop with one line: it opens only in Decidio on the web or the phone, where you download its receipt
  (Download receipt on the web, Export receipt on the phone) and verify it offline with `npx @decidio/verify`. Decidio's server
  refuses it from a session `python -m decidio login` signed in, so a coding agent in your terminal can't read it either.
- **`approvals` says how many Restricted requests wait for you.** They are not listed, but never silently missing: the list says
  "N Restricted requests wait for you: open them in Decidio on the web or the phone" (on stderr with `--json`, whose output is
  unchanged).
- **The phone `npx @decidio/sdk phone` sets up, and a browser opened for an approval, still open Restricted decisions.** They are your own phone and
  browser.
- On upgrade: nothing to do. An earlier release prints the server's refusal as raw JSON, and its `approvals` list leaves the
  Restricted requests out without counting them: upgrade to see the count.

## 0.27.6 - `init` guides a workspace member, and the README is corrected (2026-12-14)

- **`init` tells a workspace member where to add an agent.** Only the workspace owner registers an agent from the command line. A
  member who runs `init` or `quickstart` is now told to ask for the agent on the web, Agents › Add an agent, where the owner allows
  it, in place of the server's raw refusal. The command still exits 1 and writes nothing.
- **The README is corrected.** It no longer says the package has no provenance attestation or repository link: PyPI serves
  each release's attestation, which names its public source repository. Against hosted Decidio, resume parked actions with
  the worker; the signed resume webhook is for operator deployments. Nothing to do on upgrade.
- The version moves with `@decidio/sdk` 0.27.6, whose other changes are for the coding-agent hook (database passwords
  masked on the approval card, the hook's release in the cloud request code, and the update notice on the first prompt).

## 0.27.5 - the version moves with @decidio/sdk (2026-12-14)

- **No change to the package's code or behavior.** The version moves with `@decidio/sdk` 0.27.5, a release for the coding-agent
  hook in Claude Code (a repository's update in its session, and the pause's one prompt).

## 0.27.4 - the version moves with @decidio/sdk (2026-12-13)

- **No change to the package's code or behavior.** The version moves with `@decidio/sdk` 0.27.4, a release for the coding-agent
  hook (Claude Code, Codex and Cursor).

## 0.27.3 - the version moves with @decidio/sdk (2026-12-12)

- **No change to the package's code or behavior.** The version moves with `@decidio/sdk` 0.27.3, a release for Claude
  Code's Decidio approvals setup.

## 0.27.2 - the version moves with @decidio/sdk (2026-12-12)

- **No change to the package's code or behavior.** The version moves with `@decidio/sdk` 0.27.2, a release for Claude
  Code's Decidio approvals setup.
- Upgrade: nothing to do.

## 0.27.1 - the version moves with @decidio/sdk (2026-12-11)

- **No change to the package's code or behavior.** The version moves with `@decidio/sdk` 0.27.1, a release for Claude
  Code's Decidio approvals in a cloud session.
- Upgrade: nothing to do.

## 0.27.0 - the version moves with @decidio/sdk (2026-12-11)

- **No change to the package's code or behavior.** The version moves with `@decidio/sdk` 0.27.0, a release for Claude
  Code's Decidio approvals.
- Upgrade: nothing to do.

## 0.26.1 - the version moves with @decidio/sdk (2026-12-10)

- **No change to the package's code or behavior.** The version moves with `@decidio/sdk` 0.26.1, a release for the Claude
  Code plugins.
- Upgrade: nothing to do.

## 0.26.0 - US spelling, and the version moves with @decidio/sdk (2026-12-08)

- **Messages and documentation use US spelling** (organization, recognize, behavior, license). The words are the same
  otherwise. Code that matches the text of a message should match the US spelling: `unrecognized authorization verdict`,
  `does not recognize`, `canonicalize`.
- `https://decidio-prod-api.onrender.com` counts as production: links from the command line open `app.decidioai.com`.
- The first-run question (Production or Staging) and `quickstart --demo` are in `@decidio/sdk` only.
- Upgrade: code that matches a message's text should match the US spelling.

## 0.25.0 - the version moves with @decidio/sdk (2026-12-06)

- No change to how the Python SDK behaves.
- Upgrade: nothing to change.

## 0.24.0 - the version moves with @decidio/sdk (2026-12-05)

- No change to how the Python SDK behaves. The docs for `DecidioBlocked` quote the server's current reason for a
  workspace with no policy in force: only a coding agent's commands go to a person, and every other agent request is
  blocked until a policy is on.
- Upgrade: nothing to change.

## 0.23.0 - a suspended request says where it waits (2026-12-02)

- **`@guard.approve` returns the decorated function's own value.** BREAKING for Python decorator callers who
  read `.value`. A decorator now does what a Python decorator conventionally does: `create_opp(o)` returns what `create_opp`
  returned, async-aware, with the name, signature and docstring kept. `@guard.approve(describe, returns="execution")` returns
  the full `ProtectedExecution` as before; any other `returns` raises `TypeError` at decoration. `guard.protect` and
  `guard.protect_best_effort` are unchanged. Nothing Decidio recorded goes quiet: the SDK still prints when the report wasn't
  recorded or the execution wasn't confirmed, and `with_context=True` still hands the function its decision id as
  `idempotency_key`. **Upgrade:** drop `.value` after a decorated call, or decorate with `returns="execution"`. npm is
  unaffected: TypeScript has no decorator for plain functions.

- **The receipt verifier is its own package: `decidio-verify` (Apache-2.0).** The verifier and its RFC 8785
  canonicaliser moved, unchanged, into [`decidio-verify`](https://pypi.org/project/decidio-verify/), the Python twin of
  `@decidio/verify`, so anyone can check a receipt under Apache-2.0 without this SDK. `decidio` depends on it, pinned to
  the same version, and `decidio.verify` and `decidio.jcs` are its modules (the same objects), so
  `from decidio import verify`, `from decidio.verify import verify_receipt`, `python -m decidio.verify` and
  `python -m decidio verify` work as before. New: `decidio-verify receipt.json` and `python -m decidio_verify`. Upgrade:
  nothing to change; `pip install -U decidio` brings both.
- **A suspended request says where it waits.** `DecidioSuspended`'s message no longer says "It will resume when a human
  approves." It says the request is parked in this agent's pending store (`.decidio-pending/` on local disk by default) and
  resumes when a human approves and a worker or webhook runs against that same store; a redeploy that loses the store loses
  the request. `guard.worker()` prints one line at start naming the directory. Upgrade: nothing to change; keep
  `DECIDIO_PENDING_DIR` on persistent storage, or build `ResumeController(store=...)` on a shared store.
- **`@guard.approve(describe)` without `action=` resumes in a fresh process.** A cold `guard.worker()` logged
  "cannot resume … no function is registered" on every poll until `action=` was given. It now runs each such wrapper's
  `describe` on the parked, integrity-checked arguments and takes the one whose answer is that request's action, amount and
  scope. None or several run nothing (`no_handler`, as before), and the no-handler lines print once per decision. Declaring
  `action=` stays the direct way.
- **The docstrings say what `@guard.approve` returns ** `decidio/__init__.py` and `Guard.approve` said "no rename,
  no call-site change", but the decorator returns a `ProtectedExecution`, as `guard.protect` does: a caller that used the
  result reads `.value` (a caller that read `r["status"]` crashed after the action had run). Words only; no behaviour change,
  nothing to do on upgrade.
- **A tokenless 401 says no agent token is set, and the evidence gap reads plainly.** With no `DECIDIO_API_TOKEN`, a
  401/403's `DecidioHttpError` said the token "may have expired or been revoked"; it now says no agent token is set, then the
  same `init` line (still `retryable` False; a guard that sent a token keeps the old words). `DecidioHttpError` takes an
  optional `tokenless=` keyword. The unconfirmed-execution diagnostic read "no a record id ... and no a success flag"; it
  reads "no record id ... and no success flag". No upgrade step.

## 0.22.0 - a default block says why (2026-11-29)

- **A block with no policy in force says why.** In a new workspace with no rule switched on, Decidio blocks every agent
  request. `DecidioBlocked` carries Decidio's own reason: "No policy is in force in this workspace, so Decidio blocks every
  agent request. The workspace owner switches on a rule in Rules." An empty reason now falls back to "blocked by policy".
  The README no longer says a new agent's requests go to a person by default.
- The Claude Code hook's changes in `@decidio/sdk` 0.22.0 (the 5 s hold, the pause from a prompt with no source) are in the
  TypeScript command line only. Upgrade: nothing to change.

## 0.21.0 - managed approvals and source-available SDKs (2026-11-20)

- **A new licence: the Functional Source License (FSL-1.1-ALv2)**. From this release the `decidio` package is licensed under
  FSL-1.1-ALv2 instead of Apache-2.0: any use except a product or service that competes with Decidio, and each version also
  becomes available under Apache-2.0 two years after its release. 0.20.1 and earlier stay Apache-2.0. Nothing to change in
  your code.
- **Requests nobody answers: a typed `unanswered` outcome**. An agent's request a person must approve
  now closes seven days after it was asked if nobody decides it, and no authority is granted. `/agent/status` still answers `state:
  "rejected"` and adds the typed `closedBy: {"reason": "unanswered", "deadline": ...}`. The blocking wait, `check_approval` (new
  code `unanswered`, with `deadline`) and `approval_refusal` raise the new **`DecidioUnanswered`** (alias `DecidioUnansweredError`;
  `code`, `decision_id`, `deadline`) - NOT `DecidioRejected`, and not `expired`. The durable resume discards the parked action as
  final with the outcome status `unanswered`; a refused `/agent/confirm` for such a request names it. New exports:
  `DecidioUnanswered`, `DecidioUnansweredError`, `unanswered_of`, `UNANSWERED_WORDS`.

## 0.20.1 - published with attestations (2026-11-18)

- **The first Python release from the public repository** (`OmniTwin/decidio-sdk`, PyPI trusted publishing, PEP 740
  attestations). 0.20.0 never reached PyPI: the upload action's older twine refused its metadata.
  Unchanged from 0.19.0 otherwise; it moves in lockstep with `@decidio/sdk` (0.20.0 was npm only).

## Earlier releases

Notes for releases before 0.20.0 are not carried in this file.
