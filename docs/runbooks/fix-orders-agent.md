# Runbook: the fix orders agent (security update pull requests)

Who runs it: an AI agent on Alix's laptop that has the `github` skill and git access to the Redwood repositories.
What it does: it takes the **fix orders** that managers and developers create with "Order a fix PR" on a project's
Fix tab in Sentinel, updates the listed packages in the project's lockfiles, reviews its own diff for security,
opens **one pull request per order**, and reports the PR link back to Sentinel.
Sentinel never pushes to a repository and never opens a PR itself.

## 0. Once: the token

The owner creates on `https://sentinel.preview.example/admin/tokens` a token named `fix agent` with the scope `fix`
(90 days, fresh TOTP code). Save it on the laptop, never in a repository:

```bash
install -d -m 700 ~/.config/sentinel
( umask 077; printf 'export SENTINEL_API_TOKEN=%s\nexport SENTINEL_URL=https://sentinel.preview.example\n' \
    "<paste the token here>" > ~/.config/sentinel/fix.env )
```

Never print the token and never put it in a commit, a PR, a chat or a log. A leaked token: the owner revokes it on
`/admin/tokens`.

## 1. When to run

When Alix asks, or when the Admin menu of Sentinel shows a number next to "Fix orders". As a DSH scheduled task
(optional, weekdays at 10:00):

```text
DTSTART;TZID=Europe/Bucharest:20261201T100000
RRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR
```

Prompt of the task: `Follow docs/runbooks/fix-orders-agent.md in /home/alix/web/sentinel.`

## 2. Rules

1. One pull request per order, from the branch `sentinel/fix-<id>` (the `branch` field) to the default branch.
2. Never push to the default branch, never force-push, never merge the PR yourself, never delete branches.
3. Change only lockfiles. Change a manifest (`composer.json`, `package.json`, …) only when the lockfile cannot reach
   the fixed version without it, never across a major version, and say so in the PR text.
4. Never run the project's install scripts or plugins (`--no-scripts`, `--no-plugins`, `--ignore-scripts`).
5. Never set the state `merged`: Sentinel sets it when the scans stop finding the vulnerabilities.
6. Never put the token, a password, a customer's data or a server path that is not in the order into a PR.

## 3. Get the open orders

```bash
. ~/.config/sentinel/fix.env
curl -fsS -H "Authorization: Bearer $SENTINEL_API_TOKEN" "$SENTINEL_URL/api/v1/fix-orders?state=open" > /tmp/fix-orders.json
```

Shape:

```json
{"orders": [{"id": 3, "server": "redwood-staging", "project": "alpha", "name": "Alpha shop", "state": "open",
             "repo_url": "https://github.com/redwood/alpha-shop", "branch": "sentinel/fix-3",
             "lockfiles": ["composer.lock"],
             "items": [{"pkg": "monolog/monolog", "eco": "composer", "installed": "2.9.1", "fixed": "2.9.3",
                        "lockfile": "composer.lock", "vulns": ["CVE-2099-0101"]}],
             "created_at": "2026-11-28T09:00:00+00:00", "updated_at": "2026-11-28T09:00:00+00:00",
             "pr_url": "", "note": ""}]}
```

`lockfile` is the path relative to the project's directory on the server; it is normally the same path in the
repository. Other states: `?state=claimed`, `?state=pr_open`, `?state=live` (all three).

## 4. For each order, one at a time

Set `ID` to the order's `id`, then:

**a. Claim it**

```bash
curl -fsS -X POST -H "Authorization: Bearer $SENTINEL_API_TOKEN" -H "Content-Type: application/json" \
     --data "{\"state\": \"claimed\", \"branch\": \"sentinel/fix-$ID\", \"note\": \"PR agent is working on it.\"}" \
     "$SENTINEL_URL/api/v1/fix-orders/$ID"
```

A 409 means another run has it: skip the order.

**b. Branch**

```bash
WORK=$(mktemp -d); git clone --quiet "<repo_url>" "$WORK/repo" && cd "$WORK/repo"
git switch -c "sentinel/fix-$ID"
```

Find each `lockfile` with `git ls-files`; when the path is not in the repository, look for the one file of that name
whose directory matches the project; when there are several or none, leave the item out and say so in the PR text.

**c. Update, per ecosystem (in the lockfile's directory)**

- `composer`: `composer update <pkg> [<pkg> …] --with-dependencies --no-install --no-scripts --no-plugins`
- `npm` (`package-lock.json`): `npm install --package-lock-only --ignore-scripts <pkg>@<fixed>`
- `npm` (`yarn.lock`): `yarn up <pkg>@<fixed>` (Yarn 2+) or `yarn upgrade <pkg>@<fixed> --ignore-scripts` (Yarn 1)
- `npm` (`pnpm-lock.yaml`): `pnpm update --lockfile-only <pkg>@<fixed>`
- any other: the ecosystem's own tool, lockfile only; when unsure, leave the item out.

Then check every item: the version in the lockfile is the `fixed` version or newer. An item that did not reach it
stays in the PR text under "Not updated" with the reason the tool printed.

**d. Security review (before any push)**

Review your own diff (`git diff --stat` and `git diff`). When a security review skill is installed on the laptop
(for example `cloudflare/security-audit-skill`, MIT licence), run it on this diff; else read the diff yourself.
Look for: packages added or removed that are not in the order; a package source or dist URL that is not the
ecosystem's usual registry; new install scripts, plugins or binaries; a version that went down; files changed that
are not lockfiles (or the one allowed manifest change). Write the result in the PR text under the heading
"Security review". When the review finds something you cannot explain, do not push: report
`{"state": "claimed", "note": "Security review stopped the PR: <what>"}` and tell Alix.

**e. Commit and push the branch**

```bash
git add -A && git commit -m "Security updates from Sentinel fix order #$ID"
git push -u origin "sentinel/fix-$ID"
```

**f. Open the pull request** with the `github` skill: source `sentinel/fix-$ID`, destination the default branch,
title `Sentinel fix order #<id>: security updates for <name>`, description from the template in section 5.

**g. Report the PR**

```bash
curl -fsS -X POST -H "Authorization: Bearer $SENTINEL_API_TOKEN" -H "Content-Type: application/json" \
     --data "{\"state\": \"pr_open\", \"branch\": \"sentinel/fix-$ID\", \"pr_url\": \"<PR link>\", \"note\": \"<n> of <m> packages updated.\"}" \
     "$SENTINEL_URL/api/v1/fix-orders/$ID"
```

The PR link must be `https` on the host of `repo_url` (for GitHub
`https://github.com/<workspace>/<repo>/pull-requests/<n>`); else Sentinel answers 400
`{"error": "pr_url must be https on the host of repo_url."}`.

**h. Nothing to change?** When no item could be updated, push nothing and report:

```bash
curl -fsS -X POST -H "Authorization: Bearer $SENTINEL_API_TOKEN" -H "Content-Type: application/json" \
     --data "{\"state\": \"closed\", \"note\": \"No update possible: <reason>\"}" "$SENTINEL_URL/api/v1/fix-orders/$ID"
```

**i. Clean up**: `cd / && rm -rf -- "$WORK"` (check that `$WORK` is the `mktemp` directory first).

## 5. PR text template

```markdown
Sentinel fix order #<id> for <name> (<server>/<project>).

## Updated
| Package | From | To | Lockfile | Fixes |
|---|---|---|---|---|
| monolog/monolog | 2.9.1 | 2.9.3 | composer.lock | CVE-2099-0101 |

## Not updated
- <package>: <reason> (or "Nothing.")

## Security review
<tool used, or "Read the diff by hand">. <what was checked>. <result: "No concern." or the finding>.

## How to test
Deploy the branch on staging, run the usual checks of the shop. Sentinel marks the order merged after the next scan
no longer finds these vulnerabilities.

Made by the Sentinel fix orders agent. Do not merge without a human review.
```

## 6. After the run

Delete `/tmp/fix-orders.json`. Tell Alix: which orders got a PR (with the links), which were skipped and why.
Sentinel shows the PR link on the project's Overview and Fix tab, and on `/admin/fix-orders`.
