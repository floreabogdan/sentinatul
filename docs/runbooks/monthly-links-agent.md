# Runbook: the monthly links agent

Who runs it: an AI agent on Alix's laptop that has the `github` and `jira` skills.
What it does: once a month it asks Sentinel which projects lack links (repository, Jira project, owner,
environment), looks them up in GitHub and Jira, and sends **suggestions** back. Nothing changes in Sentinel until
the owner approves a suggestion on `https://sentinel.preview.example/admin/links`.
It never writes to GitHub or Jira.

## 0. Once: the token

1. The owner opens `https://sentinel.preview.example/admin/tokens`, creates a token named `links agent` with the scope
   `links` (90 days), and confirms with a fresh TOTP code. The page shows the token once.
2. On the laptop, save it in a file only Alix can read, never in a repository:

```bash
install -d -m 700 ~/.config/sentinel
( umask 077; printf 'export SENTINEL_API_TOKEN=%s\nexport SENTINEL_URL=https://sentinel.preview.example\n' \
    "<paste the token here>" > ~/.config/sentinel/links.env )
```

Rules for the token: never print it, never put it in a commit, a PR, a Jira comment, a chat or a log. If it leaks,
the owner revokes it on `/admin/tokens` and makes a new one.

## 1. Schedule

Day 1 of every month, 09:00 Europe/Bucharest. As a DSH scheduled task (new session each time):

```text
DTSTART;TZID=Europe/Bucharest:20261201T090000
RRULE:FREQ=MONTHLY;BYMONTHDAY=1
```

Prompt of the task: `Follow docs/runbooks/monthly-links-agent.md in /home/alix/web/sentinel.`

## 2. Check the token

```bash
. ~/.config/sentinel/links.env
curl -fsS -H "Authorization: Bearer $SENTINEL_API_TOKEN" "$SENTINEL_URL/api/v1/token"
```

Answer: `{"name": "links agent", "scopes": ["links"], "expires_at": "2027-02-26T09:00:00+00:00", "user": "alix"}`.
A 401 means the token is unknown, expired or revoked: stop and tell Alix. When `expires_at` is less than 14 days
away, tell Alix so the owner makes a new token before the next run.

## 3. Get the work list

```bash
curl -fsS -H "Authorization: Bearer $SENTINEL_API_TOKEN" "$SENTINEL_URL/api/v1/links/todo" > /tmp/links-todo.json
```

Shape:

```json
{"generated_at": "2026-12-01T07:00:01+00:00",
 "projects": [{"server": "redwood-staging", "project": "alpha", "name": "Alpha shop", "path": "/var/www/docker/alpha",
               "kind": "magento2", "git_remote": "github.com/redwood/alpha-shop", "sites": ["alpha.preview.example"],
               "known": {"owner": "", "repo_url": "", "jira_key": "", "pair": "", "env": "", "notes": ""},
               "missing": ["owner", "repo_url", "jira_key", "env"],
               "hints": {"authors": ["Ana Author"], "pair_candidates": []}}]}
```

Only projects with something missing are listed (add `?all=1` to see every project). A field that already has a
pending suggestion is not in `missing`.

## 4. Look each missing field up

Work project by project. Suggest a value only when you found evidence for it; when unsure, suggest nothing. The
evidence is one short sentence (at most 300 characters) that tells the owner where the value comes from.

- `repo_url`: with the `github` skill, open the repository named by `git_remote` (`github.com/<workspace>/<repo>`).
  When it exists, suggest `https://github.com/<workspace>/<repo>` (https, no `.git`, no user name), evidence
  `git remote of the project; repository exists in GitHub`. When `git_remote` is empty, search GitHub for the
  project name and the site names; suggest only when exactly one repository matches, and name the match in the evidence.
- `jira_key`: with the `jira` skill, search the Jira projects (example.atlassian.net) for the project name, the site
  name and the repository name. Suggest the key (upper case, like `SLV2`) only when one project clearly matches;
  evidence `Jira project "<name>" (<key>) matches <what>`.
- `owner`: the person responsible for the project, as a plain name (at most 80 characters). Take the lead of the
  Jira project when there is one (evidence `lead of Jira project <key>`); else the most frequent name in
  `hints.authors` that is a Redwood colleague (evidence `most commits in the repository`). Owner names are shown only
  to Redwood staff in Sentinel.
- `env`: one of `production`, `staging`, `dev`, from the site names: a host with `preview`, `staging` or `stage` is
  `staging`; a host with `dev.` or `-dev` is `dev`; the customer's public domain is `production`. When the sites
  disagree or are empty, suggest nothing.
- `pair` (the same shop on another server): Sentinel suggests these by itself from equal git remotes. Suggest one only
  when GitHub shows that two projects of the list deploy the same repository and Sentinel did not list it;
  value `<server>/<project>`, evidence `same repository <workspace>/<repo>`.

## 5. Send the suggestions

Write all suggestions into one file (at most 500 per call; split into more calls when there are more):

```json
{"suggestions": [
  {"server": "redwood-staging", "project": "alpha", "field": "repo_url",
   "value": "https://github.com/redwood/alpha-shop",
   "evidence": "git remote of the project; repository exists in GitHub"},
  {"server": "redwood-staging", "project": "alpha", "field": "jira_key", "value": "SLV2",
   "evidence": "Jira project \"Alpha shop\" (SLV2) matches the project name"}]}
```

```bash
curl -fsS -X POST -H "Authorization: Bearer $SENTINEL_API_TOKEN" -H "Content-Type: application/json" \
     --data @/tmp/links-suggestions.json "$SENTINEL_URL/api/v1/links/suggest"
```

Answer: `{"accepted": 2, "ignored": 0, "errors": []}`. `ignored` counts values Sentinel already has or already holds
as pending. Each entry of `errors` names the position (`index`, from 0) and the reason, for example
`{"index": 1, "error": "Unknown server or project."}`; fix those entries and send only them again. A 400 with
`{"error": "Send {\"suggestions\": [...]}."}` means the file is not in the shape above. A 429 means too many calls:
wait 60 seconds.

## 6. Finish

Delete `/tmp/links-todo.json` and `/tmp/links-suggestions.json`. Tell Alix in two lines: how many suggestions were
accepted, how many projects still lack links, and the page to review: `https://sentinel.preview.example/admin/links`.
