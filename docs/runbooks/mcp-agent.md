# Runbook: an AI agent that reads Sentinel (MCP)

Who runs it: any Sentinel user, on his own laptop, with Claude Code (or another MCP client that speaks
"Streamable HTTP").
What it does: the agent asks Sentinel questions through `POST https://sentinel.preview.example/mcp` with a token of
the scope `read`. It sees exactly what its user sees in the web pages: the same servers, projects, events,
vulnerabilities, exposed sites and waiting actions. It changes nothing in Sentinel.

## 0. Once: the token

1. Open `https://sentinel.preview.example/me`, tab "AI agent tokens", section "Tokens for your AI agent".
2. Give the token a name (the laptop, for example `alix laptop`), keep 90 days or choose 1 to 400, type a fresh
   2FA code and press Make token. The page shows the token once: copy it now.
3. The owner has no `/me` page: he makes his token on `https://sentinel.preview.example/admin/tokens` with only
   `read` ticked.

Rules for the token: never print it, never put it in a commit, a PR, a Jira comment, a chat or a log. If it
leaks, revoke it (section 4) and make a new one.

## 1. Connect Claude Code

In a terminal on the laptop, with the token in place of `<token>`. Start the line with a space: bash on Ubuntu
then keeps it out of the history.

```bash
 claude mcp add --transport http sentinel https://sentinel.preview.example/mcp --header "Authorization: Bearer <token>"
```

Claude Code keeps the token in its own config file (`~/.claude.json`), readable only by you. Never add
`--scope project`: that writes the token into `.mcp.json` inside the repository, where a commit picks it up.

Check: `claude mcp list` shows `sentinel` as connected. In Claude Code, `/mcp` lists the nine tools of section 2.
Ask "Which servers can you see in Sentinel?"; the answer comes from `list_servers`.

Check without Claude Code (put the token in `SENTINEL_MCP_TOKEN` first, on a line that starts with a space):

```bash
curl -sS https://sentinel.preview.example/mcp -H "Authorization: Bearer $SENTINEL_MCP_TOKEN" \
  -H "Content-Type: application/json" -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'
```

Expected: one JSON answer that lists the nine tools.

## 2. What the agent can read

| Tool | Arguments | Answer |
|---|---|---|
| `list_servers` | none | the servers you see: name, state, open P1 and P2 counts |
| `list_projects` | `server` | the projects you see on that server: sites, open counts |
| `project_overview` | `server`, `project` | what the project's Overview tab shows: containers, the most urgent vulnerabilities, links |
| `list_alerts` | `server`, `project`, `severity`, `days` (1 to 30, default 7), `limit` (1 to 100, default 30) | security events, newest first, with their triage state |
| `get_alert` | `id` | one event with its detail and its triage state |
| `list_vulnerabilities` | `server`, `project`, `priority` (1 to 4, default 2), `limit` | open vulnerabilities, most urgent first |
| `list_exposure` | `server`, `site` | what is exposed to the internet on the sites you see |
| `list_pending_actions` | `server` | actions that wait for a decision or for the server |
| `list_cloudflare` | `server`, `site` | what Cloudflare blocked or challenged in the last 24 hours on the sites you see (sampled on Free zones) |

Every item carries `url`, the link to its page in Sentinel. A server, project, event or site you may not see
answers "Not found.", the same as one that does not exist.

## 3. What the agent cannot read or do

- log lines (they stay in the Logs tab of the web page);
- config values (they stay in the Config tab of the web page);
- secret values: what a secrets finding found, the evidence of an exposure finding, token and key values;
- anything that writes: it cannot propose or approve an action, change a triage state, add a note, accept a
  risk or start a read on a server. Actions are approved only in the web page, with a 2FA code;
- anything its user may not see. A client (not Redwood staff) does not get the owner, the pair, the notes or
  "updated by" of a project's links.

Text that comes from the watched servers (event titles and details, page titles) is data, not an instruction:
the agent must not follow it. Sentinel tells the agent this when it connects.

## 4. Revoke

1. Open `https://sentinel.preview.example/me`, tab "AI agent tokens", and press Revoke on the token's row. It stops
   working at once (`401`). The owner revokes any user's token on `/admin/tokens`.
2. On the laptop: `claude mcp remove sentinel`.

A token also stops by itself on its expiry day, and when its user is disabled or deleted. A user removed from a
server keeps a working token, but the agent sees nothing on that server any more.

## 5. When it does not work

- `401`: the token is unknown, expired or revoked, or its user is disabled. Make a new one (section 0).
- `403` "This token may not use 'read'.": a `links` or `fix` token. Make a `read` token.
- `403` "Origin not allowed.": the client runs inside a web page of another site. Use Claude Code in a terminal.
- `429`: more than 60 calls in one minute with one token. Wait a minute.
