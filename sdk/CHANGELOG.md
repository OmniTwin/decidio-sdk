# Changelog — @decidio/sdk

Release notes for the client SDK. The Python package `decidio` ships under the same version; the core -
the gate, signing, receipts and the verifier - is conformance-locked between the two, while the command line's
first-run surfaces (the fork, `--demo`, the code sign-in) are TypeScript-first and named as such in the parity
allowlist. Each entry names what changed, what a reader must do on upgrade, and what proved it.

## Unreleased

## 0.27.8 - receipts by D-0030, a clear way out of a revoked .env, and more masking in held commands (2026-12-16)

- **`receipt D-0030` finds the sealed record.** A record number now works as you type it (`D-0030`, `D.0030`, `d0030`, `D0030`),
  not only with the middle dot (`D·0030`). Who may read the record is unchanged: a Restricted decision is still refused to the
  command line's own sign-in.
- **`connect` with a revoked token in your project's `.env` says what to do.** When the token Decidio refuses came from the
  project's `.env` (or your shell), `connect` names that file and says to remove `DECIDIO_API_TOKEN` and `DECIDIO_AGENT_ID` from
  it, then run `connect` again. It no longer suggests `--force`, which replaces a connection and can't change the `.env`. The file
  is never edited for you.
- **A database password is masked after a backtick or a bracket.** The approver's card masks `mysql -pSecret`, `sqlcmd -P …`,
  `redis-cli -a …` and the other database clients' passwords when the program follows a backtick, `(`, `[` or `$(` - as in a prompt
  that quotes the command in backticks - as it already did after a space or a quote.
- **The sign-in prompt reads `password (Enter = email me a sign-in code):`.**
- On upgrade: nothing to do. With an earlier release, a D-number lookup works once the server is updated; the `.env` advice and
  the masking need this release. Plugin users: in Claude Code, run `/plugin marketplace update decidio`, update the plugin, then
  restart Claude Code.

## 0.27.7 - a Restricted decision opens only in Decidio's app, and `approvals` counts the ones waiting (2026-12-15)

- **A Restricted decision is not served to the command line's own sign-in.** `receipt`, `approvals approve` and `approvals reject`
  on a Restricted decision now stop with one line: it opens only in Decidio on the web or the phone, where you download its receipt
  (Download receipt on the web, Export receipt on the phone) and verify it offline with `npx @decidio/verify`. Decidio's server
  refuses it from a session `login` signed in, so a coding agent in your terminal can't read it either.
- **`approvals` says how many Restricted requests wait for you.** They are not listed, but never silently missing: the list says
  "N Restricted requests wait for you: open them in Decidio on the web or the phone" (on stderr with `--json`, whose output is
  unchanged).
- **The phone `phone` sets up, and a browser opened for an approval, still open Restricted decisions.** They are your own phone and
  browser.
- On upgrade: nothing to do. An earlier release prints the server's refusal as raw JSON, and its `approvals` list leaves the
  Restricted requests out without counting them: upgrade to see the count.

## 0.27.6 - the hook masks database passwords, `init` guides a member, and a cloud session hears its repository's Decidio is behind (2026-12-14)

- **The hook masks database passwords on the approver's card.** A held command's password argument now reads `[REDACTED]` in the
  request Decidio receives and on the approval card: mysql's `-pPASS` (also mysqldump, mysqladmin and mariadb), `--password PASS`,
  `sqlcmd -P PASS`, `redis-cli -a PASS`, the `-p PASS` of sshpass, mongosh, cqlsh and mycli, a URL password with no user name
  (`postgres://:PASS@host`), and GitLab (`glpat-`), npm (`npm_`) and Stripe restricted (`rk_live_`) keys. A `-p` that isn't a
  password (`mkdir -p`, `git log -p`, `ssh -p 22`, mysql's `-P 3306`) is shown as typed. The approval still binds the full command.
  On upgrade: nothing to do.
- **`init` tells a workspace member where to add an agent.** Only the workspace owner registers an agent from the command line. A
  member who runs `init` or `quickstart` is now told to ask for the agent on the web, Agents › Add an agent, where the owner allows
  it, in place of the server's raw refusal. The command still exits 1 and writes nothing.
- **The README is corrected.** It no longer says the package has no provenance attestation or repository link: npm shows
  the package's provenance and its public source repository. Against hosted Decidio, resume parked actions with the worker;
  the signed resume webhook is for operator deployments. Nothing to do on upgrade.
- **The request code names the hook's release.** In a Claude Code cloud session, the request code a refused command hands
  `guard_request`, and the pause Claude asks `guard_pause` for, now carry this release's version, outside the request the
  approver sees and the grant's binding. Decidio's server uses it for one line, once a session, when the repository's Decidio is
  an earlier release; it changes nothing that is asked, approved, granted or paused. A repository on 0.27.5 or earlier, which
  sends no version, gets the same line. On upgrade: nothing to do.
- **The update notice shows in the web app.** With the decidio-approvals plugin, the line that says this repository's Decidio is an
  earlier release now comes with the person's first prompt in the session (not one that starts with "decidio"), for Claude to
  pass on, instead of at session start: a plugin that finishes loading after a cloud session started has its session-start
  message dropped. `DECIDIO_NO_UPDATE_CHECK=1` still stops it.
- **Where a cloud session lacks the plugin, the refusal says how to add it:** add the Decidio marketplace in claude.ai (Customize ›
  Plugins › Add › Add marketplace, `OmniTwin/decidio-plugins`), then add `decidio-approvals`.

## 0.27.5 - a repository's Decidio updates in its session, and a pause takes one prompt (2026-12-14)

- **A repository on an earlier release updates in the session.** With the decidio-approvals plugin for Claude Code, a session that
  opens a repository whose committed Decidio is an earlier release says so once, naming both releases. Typing `decidio update`
  rewrites `.claude/decidio/` and Decidio's hooks in `.claude/settings.json` to the plugin's release (the workspace key and every
  other setting kept) and, on a branch that isn't the default, commits only those four files and pushes the branch. It changes
  nothing for an edited launcher or hook line, a newer or equal release, a pre-release, or other staged changes. `DECIDIO_NO_UPDATE_CHECK=1`
  stops the notice. On upgrade: nothing to do; the update itself is how a committed repository moves to this release.
- **`decidio pause` in a cloud session takes one prompt.** The person confirms the pause on their phone, in Slack or Teams, and the
  pause starts: `guard_pause` waits up to 25 seconds for the confirmation on its first call, and Claude Code no longer asks before
  calling it. The refusals, the session binding and the 12-hour limit are unchanged.
- **Claude says it is waiting before it asks.** A refused command's request code now tells Claude to tell the person, in one line
  that starts with ⏸, that the command waits for a person's approval, and then to call `guard_request`; the pause says the same
  before `guard_pause`.

## 0.27.4 - PowerShell blocks are read, routine cleanup takes PowerShell's common parameters, and a refused connection reconnects (2026-12-13)

- **A destructive command inside a PowerShell block now asks.** `Remove-Item -Recurse`, a force push, a publish and the other held
  commands inside `if (…) { … }`, `try { … } catch { … }`, `foreach`, `while`, `switch`, `. { }`, `Invoke-Command -ScriptBlock { }`
  or `Start-Job { }` ran without a request before; they wait for a person now, from Claude Code's PowerShell tool and from Codex. A
  delete of `node_modules` inside a block asks too; sent on its own, it runs.
- **Routine cleanup in PowerShell accepts the common parameters.** `Remove-Item -Recurse -Force node_modules` runs with
  `-ErrorAction` (or `-ea`), `-WarningAction`, `-InformationAction` (space or colon form), `-Verbose` and `-Confirm:$false`. A held
  delete that names such a folder says how to send it so it runs, when it would, in the shell's own form (`rm -rf` in a POSIX shell,
  `Remove-Item` in PowerShell); a line that changes folder first gets no such note. In PowerShell, Codex and Cursor, a folder with
  a link inside or more than 2,000 entries still asks.
- **A refused computer connection reconnects.** When Decidio refuses this computer's stored connection (revoked, expired, or made
  for another account), the hook says so and the next try connects the computer again, as it connects one that was never connected.
  While Decidio itself is unavailable, its refusals don't count: the connection is kept and the command is refused as before.
  `doctor` says `connect --force` for it, and `connect` names whose connection is in use and how to connect another account.
- **Waiting lines start with ⏸**, and the session-start text and the line `connect` prints say what waits for a person and what
  runs without asking.
- Upgrade: nothing to do.

## 0.27.3 - "Enable Decidio" commits and pushes; live-system tools ask for any verb but their reads, and routine cleanup runs (2026-12-13)

- **Commands that act on live systems ask for any verb but their reads.** kubectl (and oc), helm, terraform (and tofu, terragrunt),
  pulumi, aws, gcloud, gsutil, az, doctl, fly, vercel, netlify, heroku, firebase, wrangler, railway, eksctl, vault, airflow, amtool
  and swa now wait for a person on any command but their reads and local ones (`get`, `describe`, `logs`, `plan`, `diff`, `list`,
  `show`, `login` and the like). The options before the verb are skipped (`kubectl -n prod delete pod x` waits), and so are `npx`,
  `pnpm exec`, `bun x` and `npm exec`. `kubectl apply`, `kubectl exec`, `helm upgrade`, `fly deploy`, `vercel --prod`, `aws ecs
  update-service` and `az webapp deploy` ran without a request before. kubectl and helm on a cluster on this machine (kind,
  minikube, Docker Desktop, k3d, Rancher Desktop, colima, OrbStack) still run, unless the line points elsewhere (`--kubeconfig`,
  `--server`, `--cluster`, `KUBECONFIG=`). A copy to a bucket (`aws s3 cp`, `gsutil cp`) still runs. Pointing this machine at a production target
  waits: `kubectl config use-context prod-…`, `gcloud config configurations activate`, `gcloud container clusters get-credentials`,
  `aws eks update-kubeconfig`, `aws sso login` and `az account set` with a name that has `prod` or `production` in it. So do
  `ansible-playbook` without `--check`, Spark and YARN cluster jobs, `dvc gc --cloud`, `gh workflow run`, `gh secret set`, `rclone
  sync` and `azcopy sync --delete-destination`. On upgrade: where these are routine, the person can type `decidio pause infra` for
  the session.
- **Machine-wide changes wait.** Anything run as root with `sudo` or `doas`; a kill by name or port (`pkill`, `killall`, `taskkill
  /IM`, `Stop-Process -Name`, `kill-port`, `kill -1`); a global git setting, `setx`, a User or Machine environment variable, or the
  registry; a service start, stop or restart; a machine-wide install, upgrade or removal (`winget`, `choco`, `scoop`, `brew
  upgrade`, `apt upgrade`, `dotnet tool --global`, `playwright install --with-deps`); and the trust store (`dotnet dev-certs
  --trust`, `certutil -addstore`). So does root's own shell (`sudo -s`, `sudo -i`). `sudo -u <user> <command>` is read as that command, and a command run as root is named by what it
  does first (`sudo sh -c "rm -rf /srv"` is a folder delete).
- **More publishing, discarding and data deletes wait.** Approving a pull request (`gh pr review --approve`, or `gh api` to
  `…/pulls/<n>/reviews` with `event=APPROVE`), pushing a tag (`git push origin v1.4.0`, `git push --tags`), `docker
  buildx build --push`, `git checkout -- .`, `git checkout HEAD .`, `git checkout -f`, `git restore .` or a folder, `git switch --discard-changes` and `gh
  pr merge --delete-branch`. One file's `git restore` still runs. `dotnet ef database drop` and `update 0`, `bq rm`, `bq load|query
  --replace`, `bq cp -f` and `mlflow gc` wait as database deletes.
- **Routine cleanup runs.** A delete of build output inside the project runs when it is the typed line's first command and nothing
  runs alongside it: `rm -rf node_modules && npm ci`, `rm -rf .venv`, `find . -type d -name __pycache__ -prune -exec rm -rf {} +`,
  and `Remove-Item -Recurse` of a folder that holds no link (Windows PowerShell 5.1 deletes what a link inside points at, so
  `.\node_modules` still asks; so does PowerShell's `rm -r`, which is Remove-Item). `.venv`, `.mypy_cache`, `.ruff_cache` and `.tox` join the build-output names. On the typed line,
  `build`, `dist`, `out`, `target`, `tmp`, `coverage`, `bin` and `obj` count only where git ignores the folder and tracks nothing inside it, so
  `rm -rf build` asks in a project that commits `build/`. A `find` runs only when it selects those folders by name (one group of
  `-name … -o -name …` at most) and follows no links. A line an MCP tool runs on another computer or in its own folder (an SSH or
  terminal tool) gets none of this. `docker image prune` and `docker builder prune` run.
- **One exemption is narrower.** A project script's clean of build output runs without a request only when the script is the typed
  line's first command (`npm run clean` runs; `echo x && npm run clean` asks): a command before it could have turned the folder
  into a link.
- **Inline code changing the `.claude` folder waits in more spellings**: Ruby's calls without parentheses, fs-extra however it is
  loaded, Python's imported and aliased `replace`, `move` and `rmtree`, a `Path` held in a name, and Perl's `rename` and
  `File::Copy::move`.
- **Inline deletes and decoded commands wait in more spellings.** A recursive delete in inline code through `` require(`rimraf`) ``,
  a rimraf subpath or path, a call nested past three parentheses, options before the code (`node --input-type=commonjs -e`,
  `python3 -X utf8 -c`, `perl -MFile::Path=rmtree -e`, `node --eval=…`, `python3 -c"…"`), fs-extra's `remove` of a folder, and
  `deno eval` with `Deno.remove`. Inline code that changes `.claude` waits when the call spans several lines or is made on
  `(require("fs-extra"))`, and when the code names `.claude` as a string of its own and a move, rename or delete verb is written
  anywhere in it (called in a loop, a function, through a destructuring or an alias, or as a member looked up by a written name), or
  shells out to a command whose own text starts with `rm`, `mv` or `cp` (`subprocess.run(["rm", "-rf", d])`,
  `execSync("rm -rf .claude")`). A verb or command the code builds from pieces as it runs is not read. Text decoded by `base64 -d`,
  `xxd -r` or `openssl enc -d` and piped to a shell or an interpreter (`python3 -m json.tool` included), or run by `sh -c`, `eval`
  or `source`, waits as pipe-to-shell.
- **A command after a background `&` or `|&` is read.** `true & rm -rf src` and `sleep 0 & git push --force origin main` ran without a
  request before; each command on the line is now read on its own (`2>&1`, `&>` and `>&2` are still redirections). A line with an `&` is
  also read as before, with the `&` as text: it waits, or is refused, if either reading would be.
- **The waiting text says how to get through.** A command waiting for a person also says the user can type `decidio pause <kind>`
  to let commands like it run for the session; whoever approves the computer's commands confirms it in Slack, Teams or the Decidio
  phone app.

- **Enable Decidio commits and pushes.** The Decidio approvals plugin's `enable --policy='<key>'` now, on a branch other than
  the repository's default branch, commits `.claude/settings.json` and the three `.claude/decidio/` files, and only them, as "Turn
  on Decidio approvals", and pushes the branch to `origin`. Claude Code's dialog for the command says so, with the branch and any
  earlier commits the push would also send. On the default branch it commits nothing. It refuses, changing nothing, when other
  changes are staged or a merge or rebase is in progress. It commits only after Claude Code's dialog asked about it; run from a
  terminal, it writes the files and commits nothing. On upgrade: nothing to do.
- **The next command after enabling is checked.** Until Claude Code loads a repository's new hooks, the plugin runs them itself
  in that session, and each command is checked once.
- **The turn-on dialog names the files.** `GUARD_TURN_ON_ASK` names the launcher, package.json and package-lock.json.
- **Inline code that names Decidio's folder in quotes is asked about.** `python3 -c 'shutil.rmtree(".claude/decidio")'` ran
  without a request before; it is now refused like `rm -rf .claude/decidio`.
- **Recursive deletes in inline code wait like `rm -rf`.** `node -e 'fs.rmSync("build",{recursive:true})'`, `python3 -c
  'shutil.rmtree("build")'`, `rimraf build` and `npx rimraf dist` now wait for a person, as `rm -rf build` does; in the project's own
  scripts (package.json, a Makefile), a clean of build output (`dist`, `build`, `coverage` and the like) still runs. Inline code that
  names `.claude` and deletes, renames, moves or copies it, copies a folder onto it, or writes Decidio's files, waits too.
- **Fewer false refusals.** Inline code (`node -e`, `python -c`, ...) that names only the `.claude` folder runs; one naming a
  file that turns Decidio's check on or off is still asked about. A read-only line may also use `cd <folder>`, `echo`, `printf`,
  `pwd`, `date` and `stat`. A refusal of a command that only names Decidio's files says how to read them so the command runs, and
  in a Claude Code cloud session a refusal says the command can't be approved from a cloud session.
- **A quoted name is caught.** Code naming `.claude/decidio` in quotes (`shutil.rmtree(".claude/decidio")`) is now asked about.

## 0.27.2 - a fast, quiet "Enable Decidio" (2026-12-12)

- **Enable Decidio is one command.** The Decidio approvals plugin's launcher takes
  `node "<plugin>/hooks/decidio-hook.mjs" enable --policy=<key>`: it copies the launcher and its lockfile to `.claude/decidio/`
  and adds Decidio's hooks to `.claude/settings.json`, keeping every other setting and hook. Claude Code asks the person first,
  in its own dialog, for exactly that command. It changes nothing when Decidio's hooks are already there, a file in
  `.claude/decidio/` differs, `.claude` is a link or the key isn't one. The skill uses it instead of writing the hooks by hand.
  On upgrade: nothing to do; repositories already turned on keep working.
- **The first download starts earlier.** After enabling, the repository's launcher downloads Decidio's pinned code in the
  background, so the first hooked command doesn't wait for it.
- **The setup commit's refusal names the line to use.** In a Claude Code cloud session, a commit of Decidio's setup files in
  another form (a multi-line message) is still refused; the refusal now ends with the one line that gets the person's dialog.
- **Plain reads of Decidio's own files run.** `grep`, `cat`, `head`, `tail`, `ls`, `wc`, `diff`, `sed -n '<address>p'` and
  `git diff|log|show` on `.claude/settings.json` or `.claude/decidio/` are no longer refused when the line only reads (patterns
  in quotes with `|`, `(` or `=>` included). Anything else naming those files still waits for a person. Also now waiting for a
  person: `sed --i…` (GNU sed's abbreviation of `--in-place`), `git -c … diff`, a variable set in front (`GIT_EXTERNAL_DIFF=… git
  diff`), `git diff --ext-diff` and a reader run from a path (`./cat`) on those files.

## 0.27.1 - "Enable Decidio" works in a Claude Code cloud session (2026-12-11)

- **The setup's commit can be confirmed in a cloud session.** Once a repository's Decidio hooks were on, Claude Code's usual
  commit of the four files "Enable Decidio" writes (`.claude/settings.json` and `.claude/decidio/`'s launcher, package.json and
  package-lock.json), whose message names the settings file, was refused in a Claude Code cloud session as a change to Decidio's
  own check. The Decidio approvals skill now gives one exact command (`git add` of those files, then `git commit -m "..."`), and
  in a cloud session that command opens Claude Code's own
  "Turn on Decidio" dialog when what it commits turns Decidio on and nothing else: only those files, each as the working tree
  has it; Decidio's hooks added, none removed, no `disableAllHooks`, no Decidio plugin switched off; this release's launcher; a
  lockfile holding only Decidio's two packages from the npm registry. Any other command keeps the answer it had before.
  On upgrade: nothing to do.
- **The Decidio approvals plugin asks before turning Decidio on even without its SDK.** Where the plugin's files arrive without
  the SDK Claude Code's installer adds (a plugin added in claude.ai and synced to a cloud session), its launcher now opens the
  same dialog before a write that adds Decidio's hooks to the repository. It still downloads nothing. The launcher changed, so
  the dialog for turning Decidio on expects this release's launcher in `.claude/decidio/launch.mjs`.
- **The plugins' connections.** The Decidio plugin's connector names itself with `x-client-id: claude-plugin`; the Decidio
  approvals plugin's coding connection is named `decidio-coding` and sends no header.

## 0.27.0 - Decidio approvals for a whole repository, with no npx in the hooks (2026-12-11)

- **An approval no longer skips Claude Code's own permission prompt.** Once a person approves a held command, or the person
  pauses the guard, Decidio's Claude Code hook now returns no permission decision (exit 0, with a line for the person) instead
  of `allow`. Claude Code's own check then decides as usual: in auto mode the command runs; a permission mode or rule that would
  ask still asks, and a deny rule still refuses. Decidio only adds a check. Codex and Cursor keep an explicit allow, since they
  have no prompt of their own. On upgrade: nothing to do; in a mode that asks, an approved command now shows Claude Code's prompt
  as well.
- **Through the Decidio approvals plugin or a repository's committed launcher, the hook no longer reads the Claude Code session
  transcript.** The launcher keeps each prompt the person types (the session's last two, on that computer only, removed when a
  later session starts once a day old); when a command needs a person's approval, the hook sends the latest one, masked and cut
  to 1,000 characters, so the approver still sees what was asked. A prompt Claude Code reports the person didn't type is not
  kept, and `DECIDIO_HOOK_SHARE_PROMPT=0` still keeps and sends none. Where approvals are on, the session's first line now says
  that the approver sees the latest prompt. A settings-file install (`connect`) is unchanged. On upgrade: nothing to do.
- **The session hook of the Decidio approvals plugin (and of a repository's committed launcher) gives Claude only Decidio's
  fixed guard sentence**, not the person's Decidio context; that comes from Decidio's connector or `decidio` plugin. A
  settings-file install (`connect`) is unchanged.
- **The Claude Code plugin `decidio-approvals` 0.16.0 runs this release with no `npx`.** It pins `@decidio/sdk` in its own
  `package.json` with a `package-lock.json` (sha512 per package); Claude Code installs them when the plugin is installed, and
  every hook runs that copy with Node directly. The plugin no longer installs the `decidio` plugin with it, and brings its own
  connection to Decidio (`https://mcp.decidioai.com/mcp/coding`) for the four tools the hooks use: `guard_request`,
  `guard_pause`, `connect_device` and `enable_guard`.
- **"Enable Decidio" turns approvals on for a repository.** It copies the plugin's launcher to `.claude/decidio/launch.mjs`
  with its `package.json` and `package-lock.json`, and adds Decidio's hooks to `.claude/settings.json`. For a computer
  without the plugin, the launcher downloads the same pinned packages from npm into a per-user cache folder, checked against
  the lockfile's checksums, and runs nothing if one differs.
- **Claude Code asks the person before a write adds Decidio's hooks to a settings file**, in its own dialog, saying what
  changes and for whom. A change that removes or alters the repository's committed hooks (lines running
  `.claude/decidio/launch.mjs`) is asked about like any other change to Decidio's hooks.
  The dialog is shown only when `.claude/decidio/launch.mjs` is this release's launcher (`LAUNCHER_SHA256`); with the
  launcher missing or different, the write is a full Decidio approval request instead. Changing, moving or deleting a file
  in `.claude/decidio/` once it exists is asked about too, from the file tools and from the shell; creating it is not.
  `hook install` and `hook lock` add the matching Write, Edit and MultiEdit filters (31 handlers).
- **The session says once when Decidio's code was downloaded for a repository's hooks**: that someone with write access
  turned approvals on, which version was downloaded and the checksum it was checked against.
- **Messages for a cloud session name the plugin's tools, not the connector.** A refused command in a Claude Code cloud
  session asks through Decidio's `guard_request` tool, which the Decidio approvals plugin adds; the words say to add the
  plugin, or to allow the tool in the session's permissions. `decidio check`'s steps say the same.
- Upgrade: with `decidio-approvals` installed, update it from the marketplace. A repository whose `.claude/settings.json`
  holds Decidio's older `npx -y @decidio/sdk@<version> hook ...` lines keeps working without the plugin; with the plugin,
  both would check the same command, so run "Enable Decidio" again to move the repository to the launcher (a person approves
  removing the old lines).

## 0.26.1 - the Claude Code plugins declare the hosts they reach (2026-12-10)

- **No change to the SDK's code or behavior.** The version moves so the Claude Code plugins published with it reach the
  public marketplace: `decidio` 0.1.5 and `decidio-approvals` 0.15.8 declare the hosts they reach (`network.hosts`:
  `mcp.decidioai.com`, and for the approvals plugin also `registry.npmjs.org` and `api.github.com`), and `decidio-approvals`
  runs this release (`npx -y @decidio/sdk@0.26.1 hook <event>`).
- Upgrade: nothing to do. With the plugins installed, update them from the marketplace to pick up the declared hosts.

## 0.26.0 - the first run asks which Decidio, the demo's links follow it, and US spelling (2026-12-08)

- **The first run asks which Decidio: Production or Staging (invite only).** The bare `npx @decidio/sdk` (and `quickstart` on
  a terminal with no sign-in) asks it first. Production goes straight to one menu: the local demo, wiring up your own agent
  (`init`), putting Decidio on your phone, and sign in or out; your own agent and your phone sign you in first. Staging is
  written to the folder's `.env` as `DECIDIO_API_URL`, so the commands that follow stay there, and then asks whether you have
  an invite, as before, with the two-minute tour. The question is skipped when `DECIDIO_API_URL` is set (shell or `.env`),
  when `DECIDIO_SESSION_TOKEN` is set, when this terminal is already signed in (that sign-in's Decidio is used), and without
  a terminal, so scripts are unchanged. Before, the first run offered the staging tour to everyone, and a sign-in there sent
  no email unless the address had an invite.
- **`quickstart --demo`'s web and phone links use the Decidio you target**: production by default, staging when
  `DECIDIO_API_URL` names it, and a self-hosted Decidio's own (one that has no relay leaves the tour terminal-only, as when
  offline). Before, they always went through staging. `DECIDIO_DEMO_RELAY_URL` still names another relay.
- **`https://decidio-prod-api.onrender.com` counts as production** (the first run's menu, and links to `app.decidioai.com`),
  in both CLIs.
- **Messages and documentation use US spelling** (organization, recognize, behavior, license). The words are the same
  otherwise. Code that matches the text of a message should match the US spelling: `unrecognized authorization verdict`,
  `does not recognize`.
- Upgrade: code that matches a message's text should match the US spelling. Scripts, and terminals with `DECIDIO_API_URL`,
  `DECIDIO_SESSION_TOKEN` or a sign-in, see no new question.

## 0.25.0 - `update` moves every Decidio hook on this computer, and a refusal names no other route (2026-12-06)

- **`update` moves every Decidio hook on this computer to the running release.** New command: `npx @decidio/sdk@latest update`.
  It moves Codex's and Cursor's copies (`~/.decidio/codex`, `~/.decidio/cursor`) and the Claude Code hooks `connect` wrote in
  `~/.claude/settings.json` and the project's `.claude/settings.local.json`. `connect` (any host) and `y` at the upgrade prompt
  now do the same. The hook lines in Codex's and Cursor's `hooks.json` don't change, so neither host asks for approval again.
  Older copies are removed and the previous one is kept. Nothing to do on upgrade: run `update` once to bring older installs
  forward.
- **With the Decidio plugin on, `connect` removes Decidio's old Claude Code settings hooks.** Only Decidio's own entries go, and
  it says so. Before, an earlier `connect`'s hooks stayed beside the plugin's, and every command was checked twice.
- **A hook that is behind the latest release says so once per session**, at session start, with the command to run (Claude Code
  settings-file hooks and Codex; on Cursor, the agent is asked to say it in its reply to a chat's first prompt). Off with `DECIDIO_NO_UPDATE_CHECK=1`.
- **After a person rejects a command, or a policy blocks it, the agent is told not to suggest running it another way**,
  including in the person's own terminal or with the host's `!`, and to name who to ask instead. This applies to Claude Code,
  Codex and Cursor, and to `hook wait`'s answer.
- **No Node deprecation warning (DEP0190) on Windows** from `connect` for Claude Code or from the upgrade prompt's `y`.

## 0.24.0 - a Windows folder delete waits for a person, and Cursor waits for its approval (2026-12-05)

- **A Windows delete of a folder is held without `-Recurse`.** `Remove-Item <folder> -Force` deleted a folder and what was in it
  without asking. Now `Remove-Item`, `ri`, `del`, `erase` and `rd` (and `rm` and `rmdir` on Windows) on a folder that has anything
  in it count as a recursive delete, with or without `-Recurse` or `/s`. So does `[IO.Directory]::Delete`, and so does a delete
  whose target the hook can't read: a variable, a wildcard, piped input, or a relative path after a change of folder on the same
  line. Deleting a file or an empty folder runs as before. This applies to Claude Code, Codex and Cursor.
- **One command that deletes many files is held without a recursive flag.** `xargs rm`, a delete in a loop over a variable
  (bash `for`/`while`, PowerShell `ForEach-Object`/`foreach`/`%`, cmd `for ... do del`), and a delete of everything in a folder
  (`rm dir/*`, `rm -f *`, `Remove-Item *`, `Get-ChildItem | Remove-Item`) now count as recursive deletes. `rm *.log` and other
  narrower patterns run as before. A folder deleted file by file, one call per file, still isn't held: the hook reads one call
  at a time.
- **`hook wait` takes the record number.** `hook wait D·0012` (or `D-0012`, `D0012`) waits on the decision a command held on
  the same computer named.
- **Cursor's Delete tool is held as the shell command it amounts to.** Deleting a folder counts as `rm -r` and waits for a
  person. Deleting a file counts as `rm` and runs. A Delete call that names no path is refused.
- **Cursor waits for the approval itself.** A held command tells Cursor to run `npx @decidio/sdk hook wait <id> --host cursor`
  and then retry exactly the same command. If that wait can't reach Decidio, Cursor retries every 10 seconds, up to 4 times,
  then asks you. `hook wait` takes `--host`, so it reads that agent's own connection.
- **A plain `connect` run by Cursor's agent connects Cursor**, and says so (as it already did for Codex). Inside Claude Code or
  Codex, their own connections still come first.
- **Decidio's Claude Code hook stands aside when Cursor calls it.** Cursor also runs the hooks in Claude Code's settings and
  plugins, so the same command could be asked twice. Now, where Cursor's own Decidio hook is
  installed, it is asked once, by that hook; without it, the Claude Code hook still answers. `connect --host cursor`
  says so.
- **Windows: `connect --host codex|cursor` no longer prints Node 24's DEP0190 warning.** The npm command is now quoted where
  needed, so a home folder with a space in its name installs too.
- The docs for `DecidioBlockedError` quote the server's current reason for a workspace with no policy in force: only a
  coding agent's commands go to a person, and every other agent request is blocked until a policy is on.
- Upgrade: nothing to change. Connect each coding agent you use once (`connect`, `connect --host codex`, `connect --host cursor`).

## 0.23.0 - a suspended request says where it waits, and the command line says where a command goes (2026-12-02)

- **Codex on your computer (`connect --host codex`, `hook lock --host codex`).** The guard holds Codex CLI and Codex Desktop's
  destructive commands.
  - Trial mode writes `~/.codex/hooks.json`. Codex runs the hook only after the person approves it in Codex → Settings → Hooks.
  - On Linux, the lock merges into `/etc/codex/requirements.toml`.
  - A fail-closed launcher refuses the command when the guard crashes, hangs, is missing or answers in another shape.
  - `hook pretool|posttool|prompt|session` take `--host <id>`; the default is `claude-code`, so existing lines are unchanged.
  - Codex in the cloud isn't held.
  - Upgrade: nothing to change for Claude Code.
  - Each coding host has its own connection, so Codex's requests are filed under a Codex agent. Codex asks you to pair once.
- **Cursor on your computer (`connect --host cursor`, `hook lock --host cursor`).** The guard holds the destructive commands and
  file writes of Cursor's agent CLI and its desktop app (now called Grok Build).
  - Trial mode writes `~/.cursor/hooks.json`, which Cursor reads at once. The hook is written with `failClosed`, and a launcher
    refuses the command when the guard crashes, hangs, is missing or answers in another shape.
  - On Linux, the lock merges into `/etc/cursor/hooks.json` and removes Decidio's user-level hook; elsewhere `--print` gives the
    handlers for device management.
  - The hook reads input that starts with a byte-order mark, as Cursor sends it on Windows.
  - Cursor's MCP tool calls and cloud agents aren't held yet.
  - Upgrade: nothing to change for Claude Code or Codex.
- **The guard holds a command that removes or changes its own hook files however it is written.** A command that names
  Claude Code's settings or plugin files, or Codex's `hooks.json`/`config.toml`, and does more than read them now waits for a
  person. This covers a variable holding the path, a .NET or Python or Node call, a path built from parts, and Codex's own
  patch command run from the shell. Reading those files (`cat`, `Get-Content`, `git diff`, `sed -n`) still runs.
  - Upgrade: nothing to change. A command that touches those files in a new way may now ask where it ran before.
- **Codex on Windows with Node in `C:\Program Files`.** `connect --host codex` now works with Node's default install folder, and
  with a Windows profile folder that has a space in it.
- **`connect` run by Codex sets up Codex.** In a Codex session, a plain `connect` connects Codex (as `--host codex`) and says so.
- **The lock now disables bypass mode where Claude Code reads it.** Earlier locks put `disableBypassPermissionsMode` at the top
  level of the managed settings, where Claude Code ignores it, so a locked computer could still start in bypass mode. It now sits
  under `permissions`.
  - Upgrade: re-run the lock (`cd / && sudo -H npx @decidio/sdk@<version> hook lock`, with `--strict` if you used it), or re-deploy
    `hook lock --print`'s document wherever your device management holds it.
- **`hook lock --print` on Windows prints a Windows document.** Node runs by absolute path with no shell, Node's start-up
  variables (`NODE_OPTIONS` and the rest) are pinned empty, and Claude's file tools can't edit PowerShell profiles or Decidio's own
  folder. It also says what the lock needs: the SDK installed from an administrator prompt under `C:\Program Files\Decidio` (never
  `C:\ProgramData`), Node installed for all users, and the document delivered through the `Settings` value under
  `HKLM\SOFTWARE\Policies\ClaudeCode` (Intune, Group Policy), claude.ai's server-managed settings, or
  `C:\Program Files\ClaudeCode\managed-settings.d`. Native Windows has no sandbox: `--strict` is refused there (run Claude Code
  in WSL2 for it).
- **On macOS, `hook lock` refuses where your organisation's Claude Code profile outranks the lock's file**, and says to put
  `--print`'s document in that profile.
- **A protection score.** `connect` and `doctor` say how hard Decidio is to switch off on this computer - Weak (trial, or a lock
  that a higher source outranks), Fair (locked), Good (locked, and Claude Code itself the administrator's install), Strong (and
  the sandbox, or the lock delivered by device management) - and the one next step. On macOS and Linux, `doctor` offers to run the
  lock (it shows the command and asks first). A trial computer's session start mentions the score once a week; a computer whose
  lock is outranked, every session. The session-start report adds whether `claude` is the administrator's install, so the
  dashboard's Computers panel shows each computer's score.
  - Upgrade: update Decidio's server before this SDK reaches your computers; an older server refuses the new report field (the
    report is best effort, so only that report is lost).
- **Reading a hook file through PowerShell's pipeline no longer asks.** `Get-Item ... | Select-Object ...` and the other read-only
  pipeline commands run; deleting or writing through a pipe still asks.
- **`connect` run inside Codex's sandbox says what to do.** Codex's sandbox has no network access, so `connect` there can't reach
  Decidio; it now says so and asks for the same command to be run outside the sandbox (Codex asks you to approve that) or in a
  terminal.
- **A held command on Codex is retried by Codex itself.** Codex's sandbox can't run a background `hook wait`, so the refusal tells
  Codex to wait 10 seconds and retry exactly the same command, up to 4 times, then to ask you once it has waited about a minute. Each
  retry asks about the same request, never a new one. Claude Code is unchanged.
- **The README has a "Coding agents" section:** Claude Code, Codex, and Cursor (coming soon).
- **A Mac whose Claude Code profile outranks the lock is told so (macOS).** Claude Code takes its managed settings from the first
  source that has any, and an organisation's device-management profile (`com.anthropic.claudecode`) comes before the
  managed-settings folder where `hook lock` writes. With such a profile, the lock is never read. `connect` now reads the profile
  before saying "Locked" or offering the lock: when it outranks the lock, `connect` says the lock won't hold, points to
  `npx @decidio/sdk hook managed-settings` (the hooks for that profile, or `"managedSourcesBehavior": "merge"` in it), and leaves
  the computer in trial mode. A profile that can't be read is warned about. On such a computer the person's own hook line
  reports it to the workspace, and the Computers panel shows "locked, but outranked by a device profile".
- **The guard asks before a change to Claude Code's device-management profile (macOS).** A shell write, move or delete of
  `/Library/Managed Preferences/com.anthropic.claudecode*` or a per-user copy, `defaults write|import|delete|rename` on
  `com.anthropic.claudecode`, any other command that names that domain or file and does more than read it (a script run by
  `python -c` too), and `profiles install|remove` ask a person, sudo or not. Reading the profile and listing profiles
  don't. `plutil`, `PlistBuddy`, `ditto`, `install` and `rsync` now count as writers of the paths they name, for the lock's
  folders too.
- **The guard on the lock now sees macOS's lock folders (macOS).** The lock's folders on a Mac are under
  `/Library/Application Support`, a path with a space. A shell command that wrote, moved or deleted there, quoted
  (`'/Library/Application Support/ClaudeCode/...'`) or escaped (`Application\ Support`), was read as two words. So it didn't ask,
  where the same command on Linux asks. Every spelling now asks, and reading there still doesn't. The same reading applies to any
  quoted path to Claude Code's settings.
- **Commands run from a project reached through a link are read as inside it.** When the folder Claude Code reports was a
  linked spelling of the project (macOS's `/tmp` and `/var` lead to `/private/...`), the hook treated it as outside the project.
  It didn't read the project's Makefile or package scripts, and it showed the request's folder as an absolute path. The hook now
  compares through links.
- **The update notice under a linked folder names the local upgrade.** A project-local install in a linked folder was offered
  `npm i -g`. It is now offered `npm i @decidio/sdk@latest` in the project.
- **The lock offer and the lock's commands use `sudo -H` (macOS).** On macOS, sudo keeps the person's home folder and PATH
  (measured). So `connect`'s lock offer and the printed `sudo npx ... hook lock` left root-owned files in the person's npm cache,
  and their next `npm` or `npx` failed with EACCES. The offer now runs `sudo -H /usr/bin/env PATH=<the checked Node's folder>:/usr/bin:/bin
  <its npx> ...`, so npx finds the administrator's Node even when nvm or Homebrew comes first in PATH. Every printed line says
  `cd / && sudo -H npx @decidio/sdk ...`. Linux is unchanged (its sudo already resets HOME). Upgrade: if an earlier lock left
  root-owned files, run `sudo chown -R "$(id -u):$(id -g)" ~/.npm` once.

- **`@decidio/verify` checks receipts again when npm runs it (security fix; upgrade now).** Run through npm's bin link
  (`npx @decidio/verify`, `node_modules/.bin/decidio-verify`, a global install), 0.22.0 and earlier printed nothing and
  exited 0 for any receipt, an empty `{}` included, so `decidio-verify receipts/*.json && promote` promoted anything. It
  now recognises its own link and, if it can't tell, verifies rather than skipping. Not affected: `node dist/cli.js`, the
  Windows `.cmd` shim, `npx @decidio/sdk verify` and the Python verifier. Upgrade: use 0.23.0; nothing else changes.

- **The command line says where a command goes and what a late yes does.** A held command's line to the
  person names the workspace; the reason Claude reads still carries no workspace name. `connect --force` says which workspace's
  connection it replaces. `connect` says what a held command sends (the command with secrets removed, its folder and branch,
  the last prompt) and who reads it. The warning for a Claude Code older than 2.1.295 reads plainly and still blocks nothing.
  `receipt` with no sign-in says you're not signed in, instead of "no sealed record". No upgrade step.
- **A suspended request says where it waits.** `DecidioSuspendedError`'s message no longer says "It will resume when a
  human approves." It says the request is parked in this agent's pending store (`.decidio-pending/` on local disk by
  default) and resumes when a human approves and a worker or webhook runs against that same store; a redeploy that loses the
  store loses the request. `guard.worker()` prints one line at start naming the directory. Upgrade: nothing to change; keep
  `DECIDIO_PENDING_DIR` on persistent storage, or build the controller with `createDecidioResume({ store })` on a shared store.
- **A wrapper without a declared `action` resumes in a fresh process.** `guard.protect(fn, describe)` in durable mode
  is now found by a cold `guard.worker()`: the worker runs each such wrapper's `describe` on the parked, integrity-checked
  arguments and takes the one whose answer is that request's action, amount and scope. None or several run nothing
  (`no_handler`, as before), and the no-handler lines print once per decision instead of on every poll. Declaring
  `{ action }` stays the direct way.
- **The Python docstrings say what `@guard.approve` returns ** They said "no rename, no call-site change", but the
  decorator returns a `ProtectedExecution`, as `guard.protect` does here: a caller that used the result reads `.value`. Words
  only; no behaviour change, nothing to do on upgrade. The web app's Agents page says the same.
- **A tokenless 401 says no agent token is set, and `connect` stops offering the web to its own approver.** With no
  `DECIDIO_API_TOKEN`, a 401/403's `DecidioHttpError` said the token "may have expired or been revoked"; it now says no agent
  token is set, then the same `init` line (still `retryable: false`; a guard that sent a token keeps the old words).
  `new DecidioHttpError(status, endpoint, body?, tokenless?)` takes the new flag last and optional. When the approver is the
  person connecting, `connect` says "Approvals go to <you> - on the phone app, Slack or Teams", no longer "or the web", which
  the line after it rules out. No upgrade step.

## 0.22.0 - the hook answers in seconds, and a default block says why (2026-11-29)

- **The Claude Code hook answers within a few seconds while a person decides.** The default hold is now 5 s instead of
  90 s, because Claude Code shows nothing while a hook holds. `DECIDIO_HOOK_HOLD_MS` still overrides it, under the same
  120 s cap. A request that is already decided, or decided within those seconds, still passes in the same call. Otherwise
  the deny's first line says who approves, where, and the D-number, and Claude runs `hook wait <id>` in the background and
  retries the same command once it is approved. Upgrade: nothing to change; set `DECIDIO_HOOK_HOLD_MS` to keep a longer hold.
- **A pause asked from a prompt that carries no source is asked, not refused.** Some Claude Code versions send no source
  with a submitted prompt, so `decidio pause` was refused there. It now makes the same pause request a person confirms in
  Slack, Teams or the phone app, marked as unreported. A prompt marked with any other source is still refused.
- **A block with no policy in force says why.** In a new workspace with no rule switched on, Decidio blocks every agent
  request. `DecidioBlockedError` carries Decidio's own reason: "No policy is in force in this workspace, so Decidio blocks
  every agent request. The workspace owner switches on a rule in Rules." The README no longer says a new agent's requests
  go to a person by default.
- Tested: the 5 s default, the deny's single line break and the block's reason, in both the TypeScript and Python SDKs.

## 0.21.0 - managed approvals and source-available SDKs (2026-11-20)

- **Recorded emergency approvals for managed Claude Code.** During a Decidio outage, an administrator can enable the
  emergency route on a locked computer. Interactive requests still require a local approval. Background requests stay
  held. When the computer reconnects, it files the emergency review for an Executive.
- **GitHub deploy setup uses decidio-actions v1.4.0.** New workflows generated by `github init` pin this version.
- **Coding-agent commands require a person.** Workspace policy can route a command to an approver. The approver still
  decides whether it can run.

- **A new licence: the Functional Source License (FSL-1.1-ALv2)**. From this release `@decidio/sdk`, the `decidio` command
  on npm and the `decidio` Python package are licensed under FSL-1.1-ALv2 instead of Apache-2.0. You may use, change and
  redistribute them for anything except a product or service that competes with Decidio, and each version also becomes
  available under Apache-2.0 two years after its release. `@decidio/verify` stays Apache-2.0, so anyone can check a receipt.
  0.20.1 and earlier stay Apache-2.0. Nothing to change in your code.
- **`dist/cli.d.ts` no longer ships**. The command line's type declarations were never importable (the package's exports map
  has no entry for them), so nothing that builds against the SDK changes. The `decidio` command is unchanged.
- **`@decidio/verify`: `verifyBoundRequest` checks the request an agent receipt was sealed for, offline**. An agent receipt sealed
  by Decidio now carries `authority.boundRequest`: a hash of the agent's own request commitment and, for a coding-agent command that
  went to a person, Decidio's digest of what its gate received. `verifyBoundRequest(vc, { request, commitmentKey?, gateKey? }, issuer?)`
  verifies the receipt, checks the disclosed request's amount (within half a cent, looser above about 5.6×10^12), action and scope against what the receipt seals in the
  clear (the action and scope byte for byte; one that holds a masked name doesn't verify offline yet), then rebuilds every sealed
  digest under its key. It returns the receipt's issuer and requester (whose DID counts only when `identityVerified` is true). The arguments and the context rest on the agent's commitment alone (Decidio shows the context to the approver but seals no
  digest of it, beyond a coding-agent card's seven committed details). The README gives both key derivations.
  TypeScript only. **On upgrade:** nothing to do; receipts sealed before carry no bound request and are reported as such.
- **The hook sees through links and hard links**. A path is followed through the
  links on the way - the file's own included, and a link whose target isn't made yet - and a file with a second name is compared by
  identity (device and inode) with the settings files in your and the project's `.claude`, so a shell write through a link to Claude
  Code's settings or the Decidio plugin's files, or through a hard link to those settings, is asked about as `decidio-guard`, with
  the real file on the card. Claude's Write and Edit tools get the same check whenever Claude
  Code starts the hook for them - by the path's spelling, so a hard link never matches and a link is unmeasured. `ln`, `link`, `cp -l`/`cp -s` and `mklink` over a
  protected file, or making a second name for one, are asked about. A recursive delete through a linked folder names where it leads
  and binds the real place (a re-pointed link is a new request). A card field cut to its limit ends "… (+N characters)". **On
  upgrade:** nothing to do; a path that is plainly itself reads and binds as before.
- **`hook lock --strict` holds Claude's file tools too, and fails closed without its sandbox**.
  The strict lock now adds Read deny rules for the credential folders it already hides from shell commands (Claude Code's sandbox
  holds shell commands only), and sets the sandbox's `failIfUnavailable`: on Linux without bubblewrap and socat, on WSL1 (or on Ubuntu while
  AppArmor's restriction on user namespaces stops bubblewrap, until it has the profile Claude Code's sandboxing page gives), Claude
  Code refuses to start instead of running unsandboxed. **Upgrade:** run `hook lock --strict` again on locked computers to pick it
  up; a computer whose sandbox never started (Claude Code said nothing) then won't start Claude Code until it has one. A strict
  lock's "Updates:" line and the `--print` it names now keep `--strict` (they printed the plain command). The pause's reply also
  names the teammate approver who confirms it.

- **Requests nobody answers: a typed `unanswered` outcome**. An agent's request a person must approve now has a deadline: seven days from when it was asked (no grace). If
  nobody decides it by then, Decidio closes it and no authority is granted. `/agent/status` still answers `state: "rejected"` - so
  an older SDK stops rather than waits - and adds the typed `closedBy: { reason: "unanswered", deadline }` (`reason` stays the
  person's own words, so it is null here). This SDK reads it: the blocking wait, `checkApproval` (new code `unanswered`, with
  `deadline`) and `approvalRefusal` throw the new **`DecidioUnansweredError`** (`code: "unanswered"`, `decisionId`, `deadline`) - it
  is NOT `DecidioRejectedError` (nobody refused it) and not `expired` (that is an approval that lapsed before it ran). The durable
  resume discards the parked action as final with the new outcome status `unanswered`. The coding-agent hook and `hook wait` say
  "closed unanswered" - never "the person refused it" - and a retry of the same change asks again (Decidio closes the old request
  and makes a new one). A `/agent/confirm` refused for such a request names it in its note. New exports: `DecidioUnansweredError`,
  `unansweredOf`, `UNANSWERED_WORDS`. **On upgrade:** code that catches `DecidioRejectedError` to mean "a person said no" no longer
  sees unanswered requests there - catch `DecidioUnansweredError` to ask again.

## 0.20.1 - the Python package reaches PyPI (2026-11-18)

- **No code change from 0.20.0.** 0.20.0 published to npm with provenance, but its PyPI upload was refused by the upload action's
  older twine (Metadata-Version 2.5), so PyPI went from 0.19.0 straight to 0.20.1. The public workflow now uses
  `pypa/gh-action-pypi-publish` v1.14.3 and checks the Python build with the same twine before anything is published. The Claude plugin (`decidio-approvals` 0.15.1) runs 0.20.1.

## 0.20.0 - published with provenance, and the hook guards Monitor and MCP calls (2026-11-17)

- **Published from a public repository, with provenance.**
  - From this release, `@decidio/sdk`, `@decidio/verify` and `decidio` are built and published by
    [`OmniTwin/decidio-sdk`](https://github.com/OmniTwin/decidio-sdk) through npm trusted publishing. Each version carries a
    provenance statement naming the commit and workflow run that built it, and `npm audit signatures` checks it.
  - The Python package carries PyPI attestations.
  - **Upgrade:** none. The package's code and contents are unchanged by this.
- **The Claude plugin and cloud sessions run 0.20.0.** The `decidio-approvals` plugin (0.15.0) and the hook set Decidio's
  connector writes for a cloud session (`enable_guard`) pin this release. That set now matches the plugin's: it also gates Monitor
  and the MCP tool calls the hook reads, and shows the one-time notice after other MCP calls.
- **The hook reads inside task runners**. `make`, `just` and `npm`/`pnpm`/`yarn`/`bun` scripts (pre/post scripts, the install lifecycle, the common workspace
  selectors, arguments after the script name) are read up to three files deep, and each line is checked by the same rules as a typed
  command: a force push in a `predeploy` script, or `make deploy`, now asks. **Changed:** a delete of plain build output inside the
  project (`dist`, `build`, `node_modules` and the like) in a script the hook follows no longer asks - `npm run build` with
  `rm -rf dist && tsc` asked before and is quiet now; typing `rm -rf dist` still asks. It is quiet only in a script that doesn't
  change folder or run other code first: a recipe that does `cd web && rm -rf dist`, or a typed `cd web && npm run build`, asks (use
  `npm run build -w web`).
- **`github lockdown`: lock a deploy down for you**. Run by the
  workspace owner in the bound repository's checkout, it signs in through GitHub's own CLI (`gh auth login --web`; Decidio never
  sees the token), reads Decidio's lock-down check, and plans the three settings - the Actions policy on the deploy workflow,
  production's branches with the admins-only rollback rule, and a "reviewed changes" ruleset that nobody bypasses (or none, with
  `--without-review-rule`) with CODEOWNERS lines written to the checkout. It applies only on a yes (`--yes --plan <id>` from a dry
  run), then reports to Decidio what GitHub shows. **Applying is off by default for now:** it needs `DECIDIO_GITHUB_LOCKDOWN_APPLY=1` until it has been proven on a real
  repository; the dry run and the plan work without it.

- **The coding-agent hook trusts only Decidio's signed answers**. A policy's yes, a person's approval and a pause let a command through only when Decidio signed that answer
  for this request, this Claude Code session and this run (a fresh challenge each run), checked against the issuer built into this
  SDK for the host it asks - never one the `.env`, settings or the server names. A host with no built-in issuer (a stand-in on
  this computer, a look-alike, localhost) is refused before anything is asked. A person's approval is claimed - spent - before the
  `allow`, so the same approval can't run twice. **Upgrade:** none for hosted Decidio. A self-hosted Decidio is refused by the hook until the lock pins its issuer
  (`hook lock`).

## Earlier releases

Notes for releases before 0.20.0 are not carried in this file.
