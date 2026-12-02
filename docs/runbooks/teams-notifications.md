# Runbook: Microsoft Teams alerts

Who does it: the owner (Alix), once per Teams channel, and again when a link stops working.
What it gives: Sentinel posts a card to a Teams channel for each new critical or high alert (or medium too, if you
choose it) of the servers and projects you tie to the link, and, if you want, for each action that waits for
approval. The card has one button, "Open in Sentinel". Teams cannot answer Sentinel: nothing is approved, muted or
fixed from Teams.

Sentinel uses a Teams **workflow** (Power Automate) that the template "Send webhook alerts to a channel" makes. It
does not use the old "Incoming Webhook" connector and it has no bot.

## 0. Before you start

- You need a Teams account that can post in the channel and that may make workflows (the "Workflows" app).
- You need your 2FA app: adding, changing, testing and deleting a link on Sentinel each ask for a fresh code.
- The link Teams gives you is a **secret**: whoever has it can post in the channel. Do not paste it in a chat, a
  ticket, a commit or a mail. Paste it only in Sentinel. Sentinel never shows it again: its pages show the host and
  the last 4 characters.

## 1. Make the workflow in Teams

1. In Teams, open the channel that should get the alerts.
2. Click `...` (More options) next to the channel name, then **Workflows**.
3. Choose the template **"Send webhook alerts to a channel"**.
4. Give it a name that says what it is, for example `Sentinel alerts`. Click **Next**.
5. Check the team and the channel. Click **Add workflow**.
6. Teams shows a link that starts with `https://` and whose host ends with `.logic.azure.com` or
   `.powerplatform.com`. Copy it. Sentinel refuses any other host.

## 2. Add co-owners

A workflow belongs to the account that made it. **A workflow dies with its owner's account**: when that account is
deleted or disabled (someone leaves the company), the link stops working and the channel gets nothing more.

1. Open `https://make.powerautomate.com` with the same account and go to **My flows**.
2. Open the workflow you made in step 1.
3. In the **Owners** box click **Edit** and add at least one co-owner who stays: Alix and one colleague.
4. Leave "Who can trigger the flow" as the template set it ("Anyone"); Sentinel sends no Microsoft login.

## 3. Paste the link in Sentinel

1. Open `https://sentinel.preview.example/admin/teams` (menu Admin → System → **Teams alerts**).
2. Fill in **Name** (the channel name is a good one), paste the link in **Link**, choose the alerts (critical and
   high, or critical, high and medium), tick **Actions that wait for approval** if this channel should get those,
   type a fresh 2FA code and click **Add link**.
3. On the page of the link, in **Servers and projects**, either tick **All servers** (in the add form or in the
   settings), or choose a
   server, tick **The whole server** or some of its projects, type a fresh code and **Save**. Do this for each
   server. A link with nothing chosen gets no card. Approval cards go only to a link that has the whole server.

## 4. Send a test card

1. On the page of the link click **Send a test card** (with a fresh code).
2. In the channel a card "Test card from Sentinel" appears, with the link name and your user name.
3. Sentinel says "Test card sent. Look in the Teams channel." when Teams answered `202`. If it says "Teams did not
   take the card: ...", read the reason after the colon and see step 5. A test card does not count as a failed post.

The link is **On** when you add it. To stop it for a while, untick **On: send cards** in the settings and **Save**.

## 5. When a link stops working

What you see:

- On `/admin/teams` and on the page of the link the state is **Failing: N failed posts in a row**, with the last
  error, for example `Last error: HTTP 404: ...` (the workflow was deleted or its owner is gone), `HTTP 403`, or
  `No answer: ...` (Teams did not answer in 10 seconds).
- After 5 failed posts in a row the owner gets ONE mail: `[Sentinel] A Teams link stopped working`, with a link to
  `/admin/teams`. Sentinel keeps trying in the next rounds; the alerts still go by mail as before.

What to do:

1. In Teams, check that the workflow still exists and its owner account is active (step 2). If it is gone, make a
   new one (step 1) and add co-owners (step 2).
2. On the page of the link paste the new link in **New link** in the settings, type a fresh code and **Save**. Saving
   starts the count of failed posts again from 0.
3. Send a test card (step 4).

## 6. Limits to know

- Teams answers `202` when it took a card. Any other answer is a failed post.
- One message is at most 28 KB. Sentinel keeps a card well under that and cuts long texts.
- More than about 4 requests a second to one link gives `429` (too many requests). Sentinel waits between posts,
  sends at most 10 cards to one link in one round (then one card "open Sentinel to see the others"), and stops
  posting to a link for the round at the first `429` or when Teams does not answer.
- It is one-way: Sentinel posts, Teams shows. The button only opens the page in Sentinel, where you log in as usual.
- Deleting the link in Sentinel does not delete the workflow: delete it in Teams too (`...` → Workflows).
