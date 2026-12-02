# Traffic classifier gate (plan 09 Task 25, Step 0)

- Date: 2026-11-29 (22:25 Europe/Bucharest)
- Where: live database of redwood-staging (`/var/www/utils/sentinel`, container `sentinel`, `/data/sentinel.db`),
  read-only. The host still runs `main` at 3efb823: plan 09 is not deployed, so the tables `traffic_samples` and
  `traffic_patterns` and the kv `dict_rounds` do not exist there yet. The values below are what
  `trafficquality.gate` and `trafficquality.metrics` return on such a database.

| Value | Number |
|---|---|
| rounds | 0 |
| cold_marked | 0 |
| cold_suspicious | 0 |
| miss | None (fewer than 100 marks) |
| hot_marked | 0 |
| hot_suspicious | 0 |
| precision | None (fewer than 100 marks) |
| reason | 0 of 2 dictionary review rounds done. |

Gate open: no

No classifier code was written. Check again after plan 09 is deployed, two dictionary review rounds are done on
`/admin/intel`, and at least 100 rows of each sample are marked on `/admin/intel/quality`.
