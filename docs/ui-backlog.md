# UI backlog (Alix, 2026-11-24)

Drill-down requests collected during multi-server part 1. Proposed as **part 1b** (UI only), except:
SSH keys per admin and the invite/user page items → part 2 (per-user access); the pending-update AI page → part 4
(AI project summary).

Threats
- Alerts per day panel: click an attack type → only those attacks; click a country → only that country; click a day bar in the chart → only that day.
- Top tiles (high / medium / low / attacker IPs / failed SSH): clickable → details.
- Last poll tile: short history of previous updates + "update now" button.

Access
- Tiles (SSH keys, logins, failed SSH) clickable.
- Checks clickable → more detail about the check.
- SSH keys: add an admin's key; per admin: where they have keys, on which server, which key. (part 2)

Host
- Tiles and checks clickable (same as Access).
- Certificates: click → project page.

Project page (new)
- Details: code (Magento etc. version), path on disk, server, who handles it, etc.
- Certificates and Inventory "running containers" link here.

Pending updates
- Page per update where the AI describes what the package does, what it affects, the risk, which modules/projects can be affected. (part 4)

Users
- Invite: choose the server(s), preconfigure each user's projects. (part 2)
- User/admin page: nicer; table of projects (and servers); "member of a project" separate from "gets mail"; see who else is in the same project. (part 2)
- Bottom-left user in sidebar → my user page.

Audit log
- Click a user / IP / action → filter the log by it.

## Ideas (Alix, 2026-11-25)

Login IPs (m01874, m01888)
- Table `login_ips` (user, ip, first/last seen, count). First IP of a user saved silently.
- New IP that is not in `SENTINEL_TRUSTED_NETS` (start: Redwood VPN 66.77.77.30) → save it + mail ONLY to that user (ip, country, time, "this wasn't me" = close all his sessions). Once seen, the IP stays assigned to the user (no mail again).
- Everywhere an IP is shown (logs, audit, mails, /ip page): name the user next to it, e.g. `1.2.3.4 (tavi)`; VPN IP → "Redwood VPN".
- First: confirm nginx-proxy overwrites X-Real-IP / X-Forwarded-For (sentinel/web.py client_ip trusts them).

Remote probe pause / decommission (m01913) — DONE in probe-install-keys (probe 1.3.0): pause/resume
(owner + manager, TOTP), decommission (owner, TOTP + server name), DECOMMISSIONED.txt left on the server
(nothing deleted), archive read-only (owner only); deleting archived data after N days is still open.
- "Pause" from the server page: at next poll the probe stops collecting/sending, asks once an hour; "Resume" restarts it.
- "Decommission" (TOTP): probe removes what it added (SENTINEL-BAN chain, nginx deny include), disables its timers/cron, deletes its token, sends a last "stopped" report; server shows "Decommissioned"; uploads refused.
- No signature needed (worst case a compromised Sentinel only stops probes). Open: delete /opt/sentinel-probe or leave DECOMMISSIONED.txt with the removal command (proposed: leave); keep server data as archive or delete after N days.
