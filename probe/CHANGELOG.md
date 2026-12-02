# Sentinel probe changelog

One section per release, newest first. The text under `## <version>` goes into the signed manifest as is
(`tools/probe_release.py prepare`), and Sentinel shows it on the Probe releases page: plain sentences, no markup.


## 2.0.4

- indicators: new rule eval-request, eval() of a request value or a header ($_REQUEST, $_POST, $_SERVER["HTTP_..."] and the like, also through one call such as stripslashes). The one-line webshell found on meridian (demo.skylark.example, pub/payload.php) matched no rule before. Sentinel raises it to critical.
- indicators: new rule upload-client-name, move_uploaded_file() that stores an upload under the file name the client sent, so a .php file lands where the script runs.
- indicators: after an update that adds a rule, every PHP file outside vendor/ is read again (within the run budget, over as many runs as it takes), not only the files that had hits, so files already on disk are checked by the new rule.
- indicators: when a run reaches its 500 findings, a rule holding many of them gives way to a rule seen later in the walk: 1900 uploads of one kind no longer hide a single webshell of another kind. A finding never pushes out a more severe one; every finding left out is still counted.

## 2.0.3

- indicators: a PHP string of octal escapes that is not closed within 64 characters no longer makes the escaped-name rule try every way of splitting it. One such PolyShell upload on meridian held every probe run on that file until systemd stopped it after 30 minutes, so nothing was uploaded from 30 November and the update to 2.0.2 rolled back.
- indicators: the pattern check of one file (web files and .js files) stops after 10 seconds; the file is then reported as scan-timeout and is not read again until it changes, so a file shaped to slow a rule can no longer stop the whole run.
- indicators: the images that deploy copies to pub/static (theme and module icons, once per theme and locale) are no longer remembered one by one: 150000 svg files of one Hyvä shop filled the web root memory on redwood-staging. PHP files in pub/static are still remembered and checked.
- indicators: the usual dotfile lines PATH="$HOME/.local/bin:$HOME/bin:$PATH" (RHEL, cPanel) and if [ -d "$HOME/.local/bin" ] (Debian .profile) are no longer reported as a shell using a hidden directory.

## 2.0.2

- indicators: PHP hidden in an image is reported only when the bytes after <?= read as PHP (a variable, a call, a backtick, a string); a jpg, png or webp whose binary data happens to contain <?= is no longer high.
- indicators: the resized copies of the catalog images (catalog/product/cache, Amasty webp and optimizer folders, wysiwyg .thumbs) are no longer remembered one by one, so the web root memory no longer fills up on large shops and new PHP files there are detected again; a PHP file in those folders is still checked.
- indicators: a long base64 run is not reported inside a raster image or as the payload of a data:image or data:font URI (an SVG icon embedding a PNG).
- indicators: the JavaScript rules that pair two signs (card fields and a request, a WebSocket and atob) need both within 20 KB of each other, so a Magento JS bundle that concatenates the card validation and an unrelated image loader is no longer critical.
- indicators: standard dotfile lines (a tool directory such as ~/.local/bin or ~/.cargo/bin added to PATH, the ~/.bashrc.d loop) are no longer reported as a shell using a hidden directory.
- indicators: an interpreter that runs a script file (python3 /usr/bin/supervisord -c ...) is no longer an interpreter one-liner, and a Java process mapping the JNI libraries it unpacked and deleted in /tmp is no longer a deleted library.
- indicators: the files whose findings were made by the rules of an older probe are read again once with the current rules, so the false positives above close without waiting for the file to change.

## 2.0.1

- A plain user's home is reached through a /home that allows only passing through, so the projects of cPanel accounts are found again.
- A project root that is itself a project (composer.json beside composer.lock, wp-config.php, artisan or bin/magento) is reported as one project, not as one project per folder inside it.
- The web root of an nginx site written through a variable (set $MAGE_ROOT ...; root $MAGE_ROOT/pub) is resolved, and a Magento site with only set $MAGE_ROOT gets its pub folder, so a shop served by the host's nginx is tied to its project.

## 2.0.0

- The probe is now one zipapp file with the same name, sentinel-probe.py, signed like every release. The installed updater takes it as it took every 1.x release: no reinstall, the same selftest, the same rollback within one hour.
- New collectors describe each project (from the project roots, docker compose labels, web server vhosts and mounts, and marker files), its containers and how they connect, its documentation files (cut at 48 KB, secrets masked) and its git state. git runs as the owner of the directory, never as root, never fetches.
- A heartbeat every 4 minutes from the poll timer carries CPU and memory per container, docker events, a check of each site (at most 60, 5 seconds each) and the probe's own memory, so Sentinel can tell a silent probe from a quiet server. A plain user sends no heartbeat unless config.json says "beat": true.
- Reads: Sentinel can ask for the last lines of one container log (tail), a fresh audit or inventory (collect) and data-store checks (datastore), each only when the key is listed in "reads" in config.json on the server. Log lines are masked before they leave the server. A plain user answers only collect, within 5 minutes.
- Data-store checks run fixed read-only queries from a catalogue shipped with the probe against MySQL or MariaDB and Redis, with the application's own account. Running the database's own client inside its container needs "datastore": {"exec": true}.
- Nine new actions, each approved in Sentinel with a 2FA code and each enabled only when it is listed in "actions" in config.json: stop and start a container, stop and start a project, roll back a container to its previous image, isolate a container from its networks and reconnect it, run a recipe and deploy a commit. run_recipe runs an argv list typed by the admin in config.json; Sentinel only names the recipe. deploy_commit fetches and fast-forwards a git checkout as its owner and can run one recipe after it. Containers listed in "protected_containers" are never stopped or isolated.
- Failed uploads wait in state/outbox and are sent again after 5 minutes; an inventory whose files did not change is sent as a short note instead of the whole bundle.
- A dictionary of attack paths from Sentinel is kept in state/dict.json and matched against the access logs on the server; only the counts of hits are sent.
- New commands: version --json, check-config, explain (every path the probe reads and every command it runs, and whether each is on), doctor (config problems, missing tools, run times, outbox size, last errors) and recipes (configured and suggested recipes per project type).
- New optional config.json keys: reads, beat, sites, project_depth, docs, git, errors, error_logs, datastore, recipes, protected_containers and dict. An unknown key is reported by doctor and on the Probe page, it never stops the probe.

## 1.9.0

- image libraries: a scoped npm package keeps its full name (@babel/core, not core). The short name made the server and Trivy match it against another package with the same last part.
- audit: audit.json carries the kernel's range of ephemeral ports (ephemeral: [low, high], from ip_local_port_range), so the server can tell a short-lived UDP socket from a new service.

## 1.8.0

- indicators: new PHP rules for a superglobal read through $GLOBALS, superglobal or function names written as hex or octal escapes, four or more command functions in one file and code hidden after long runs of blanks.
- indicators: a PHP file in pub/ of a Magento root that is not one of its entry points (index.php, get.php, static.php, health_check.php, cron.php, errors/) is high, also on the first run.
- indicators: a file named like an image in an upload folder that starts as an ELF program, a script or PHP is high.
- indicators: the Magento DB check also reads layout updates, widget instances and email templates, flags iframes from hosts outside the allow-list, template directives that reach filter callbacks, integrations made in the last 30 days with access to all API resources, and runs the JavaScript skimmer rules on every script it reads.
- indicators: new area javascript for Magento roots: .js files in pub/static, app/design, app/code and lib/web changed after the last static deploy, and every .js file in pub/media, are checked for skimmers (encoded checkout strings, WebSocket with atob, card fields sent by sendBeacon or an image, long fromCharCode lists, eval of decoded text, PHP in a .js file). Files over 512 KB are read at the start and the end; unchanged files are not read again; a drop of more than half of a root's .js files is reported.
- indicators: indicators.json carries the hashes of new or changed web and .js files (up to 5000 per run, none at the baseline) and the deploy markers of each Magento root (static deploy version and time, composer.lock time).
- indicators: new area integrity. Once a week the files of sshd, sudo, PAM, libkeyutils, libc, liblzma and a few other packages are compared with the dpkg md5sums (rpm -V on rpm hosts; reported as not checked when neither exists), and the web roots, tmp folders and /home are searched for SUID/SGID files and file capabilities. Every run reads the places persistence hides: pam_exec lines, sshd AuthorizedKeysCommand and ForceCommand, udev RUN, modprobe install, APT hooks, ld.so.conf.d folders, systemd generators, lingering users, a core_pattern pipe to an unknown program and git hooks in the web roots. Items present at the first run are remembered; a new one is reported for a week. Each finding names its ATT&CK technique.
- indicators: the processes area also reports a shell or download tool started by php-fpm, nginx, Apache or MySQL (PHP mail() calling sendmail excepted), a shell whose input and output are one TCP connection, crypto miner command lines and a library mapped from a deleted file in a tmp folder or one that no longer exists. Each names its ATT&CK technique.
- posture: new composer part per project with a composer.lock: repositories over plain http (host only), secure-http turned off, allow-plugins set to true, auth.json readable by everyone, abandoned locked packages and vendor namespaces that appeared since earlier runs (shown for a week). No credential, URL path or file content is sent.
- logs: the docker reader also follows a docker data root moved elsewhere (birch: /storage2/docker), only for the exact json-file path under the root that docker info reports.

## 1.7.0

- Hardening facts in audit.json (posture): for every running container whether it is privileged, on the host network, has the docker socket mounted, publishes a database port on every address, runs as root, has no restart policy, uses an image on :latest or has no memory limit.
- Secret scan of the project folders, at most once every 20 hours or when the projects change: keys and tokens (AWS, GitHub, Slack, Stripe live, Google API, private key blocks, passwords in URLs), passwords written in docker-compose files and .env files readable by everyone. Only the rule, the file and the line leave the server, never the value. vendor, node_modules, generated and similar folders and app/etc/env.php are skipped; symlinks are never followed; every scan stops after 90 seconds, 20000 files or 300 findings.
- Magento hardening facts per shop: deploy mode, whether the admin is on the default /admin path (the path itself is never sent), whether app/etc/env.php is readable by everyone, whether the admin 2FA module is disabled and which of var, generated, pub/media, pub/static and app/etc are writable by everyone.
- Rescan now: when a manager asks for it in Sentinel, the next poll answers with a rescan request and the probe collects and uploads a fresh inventory at once instead of waiting for its hourly run. The probe reports the new rescan command in its status, runs each request once and at most one rescan per hour; a paused probe runs none.
- Container connections: as root the probe now also reads the connections inside each container's network namespace (each namespace once), so the network check sees what a container connects to. It sends the outgoing remote address and port of each container, at most 500, for Sentinel to compare with blocklists. As a plain user these are not visible and the capability says so.
- Protections in audit.json: whether CrowdSec, its bouncers and fail2ban are running (from the process list), when each bouncer last pulled its decisions (cscli bouncers list), how many firewall rules are loaded and a hash of the ruleset (nft or iptables, root only), whether the probe timers are enabled, and whether the docker daemon listens on TCP (-H tcp:// or hosts in daemon.json). Sentinel raises one high event when a protection that was running stops.
- Health in audit.json: free space and inodes of the root disk, /var/lib/docker and the project roots, available memory and the count of out-of-memory kills, the state, health, restart count, compose project and image of every container, whether NTP is synchronised, and the clock difference with Sentinel measured on each upload.
- Backups: Sentinel can list backup file patterns (config.json "backups", a name and an absolute glob each); the probe reports how many files match and the age and size of the newest, never reading them. At most 20 patterns and 1000 files per pattern.
- A PHP opening tag in any file under pub/media/custom_options is reported as a high indicator (PolyShell, APSB25-94), whatever the file extension.
- The secret scan knows about 40 more kinds of keys and tokens (GitLab, OpenAI, Anthropic, SendGrid, Twilio, Shopify, npm, PyPI, DigitalOcean, Vault, Sentry, Hugging Face, Datadog, Cloudflare and others), adapted from the gitleaks rules (MIT licence). Each rule first looks for a keyword and checks the randomness of the value; the generic API key rule is left out because it is too noisy.

## 1.6.0

- Application libraries inside docker images: for every running image the probe lists the Python, Node, PHP Composer, Ruby, .NET and Java (jar, war, ear) libraries and sends them as one CycloneDX SBOM per image (images/<id>/app-libs.cdx.json). Sentinel scans the SBOM with Trivy; there is no Trivy on the server.
- The image is read through a container that is created and never started (docker create, docker export, docker rm). Only the package metadata files are read, in memory, each under a size limit (1 MB, 8 MB for composer installed.json and .deps.json, 64 MB for jars), and nothing of the image is written to disk. Symlinks and devices are skipped, an export stops after 5 minutes (what was read is kept and marked as truncated), and images over 8 GB are skipped.
- Inside a jar only META-INF/maven/*/*/pom.properties is read (at most 64 KB each, at most 10000 entries); jars inside jars, Go and Rust binaries are not checked. Package files that cannot be read give no components and never stop the run.
- An image is exported once in its life: the SBOM is cached per image id, at most 5 new images are exported per run (image_libs_max_new; the others wait for the next run), an SBOM has at most 20000 components and 4 MB, and the SBOMs of one bundle at most 32 MB.
- New capability image_libs: how many images have an SBOM and how many wait, denied without docker access, with the blind spots (Go/Rust binaries, nested jars). Switched off with "image_libs": false in config.json.

## 1.5.0

- Log shipping, off until config.json has a logs block: the probe sends the new lines of nginx, Apache and ssh logs to Sentinel, where CrowdSec reads them, so attacks on this server show on its own Threats page. Sources are files under /var/log, docker containers (json-file logs) or journald units; Sentinel never names a path.
- A new timer, sentinel-probe-logs.timer, runs every minute as root with a read-only system except the probe state. install.sh installs it but does not switch it on; a probe updated from 1.4 gets it only when install.sh runs again.
- Each run reads at most 20 MB or 200000 lines, only complete lines, and the first run starts at the last 24 hours. Rotated files are finished before the new one is read; a file that was truncated, rotated away or skipped over a budget is reported as a gap with its reason.
- Secrets in query strings, Cookie and Authorization lines and control characters are masked on the server before anything is written or sent, the same way Sentinel masks them.
- Batches wait in the state folder (gzip, mode 0600, at most 50 MB, the oldest dropped first with a gap) and are written before the read positions are saved, so a crash can send lines twice but never loses them. One request sends at most 10 MB.
- Sentinel sends back the daily budget of this server; above twice that the probe stops for the day and reports the skipped bytes as a gap.
- logs --propose prints a logs block for config.json from the logs it finds here (web server access logs, auth.log or secure, the ssh unit, an nginx-proxy container); it changes nothing.
- A plain-user install does not send logs: logs exits with needs root.

## 1.4.0

- Plain-user mode for servers without root access: install.sh --user installs the probe into ~/.sentinel-probe (mode 0700) with a config owned by that user (mode 0600), and runs it from two crontab lines marked sentinel-probe (collect at minute 17 of every hour, poll and update check every 5 minutes). Other crontab lines are kept as they are; install.sh --uninstall --user removes only the marked lines and ~/.sentinel-probe.
- Signed updates work in plain-user mode too: the updater changes files only under ~/.sentinel-probe, runs the new release's selftest as that user and starts its first collect itself (no systemd).
- In plain-user mode the probe never acts on the server: no actions, no ban, and updates only when they are offered by hand in Sentinel, whatever the config says.
- New capability status needs-root: a collector that only root can read (sshd, logins, fail2ban, firewall, sudoers, other users' keys, socket owners, docker, Lynis) is reported as not available without root instead of denied when the probe is not root.
- Signs of compromise (indicators), off until switched on per server in Sentinel: read-only checks of crontabs, login files and SSH keys (fingerprints only), system files, running processes, network connections, web roots, temporary directories and logins. Results go into indicators.json in the bundle, at most 1 MB, with a status per check and what was not available without root.
- Web roots are hashed once and afterwards only new or changed files are read again, the first 512 KB of PHP files and .htaccess or .user.ini files are matched against webshell rules, PHP files under media, static and upload folders are checked even on the first run (only their first 64 KB), and the first run is marked as a baseline. Each web root has its own baseline: a root that could not be opened at first, or was added later, gets its first run when it opens instead of all its files being reported as new. Only files that can carry code are remembered (PHP and similar, .htaccess, .user.ini, critical files, images in upload folders), and the memory has a size limit: files over it are still checked on every run but never reported as new. Symlinks are never followed (not even the web root itself), only regular files are opened, directories deeper than 40 levels give one finding and are not walked, and every run stops after 2 minutes, 20000 files or 500 findings and continues on the next run where it stopped. If the memory file cannot be read, the check reports an error and starts a new baseline on the next run instead of doing it silently.
- Hashes of critical files (index.php, pub/index.php, pub/get.php, pub/static.php, app/etc/*.php and the crontab, login and system files) are sent on every run, so Sentinel can see a change even when the probe's own baseline was wiped.
- Optional samples: the first 64 KB of text files that a webshell rule flagged high, each content once, at most 20 per bundle. A sample is sent only while the file still has the content that was flagged, never from files whose name marks configuration or keys (wp-config.php, env.php, .env, *.ini, *.pem, *.key and similar), and with passwords, keys, tokens and private key blocks masked line by line.
- Snippets mask more secrets (keys, salts, crypt keys, bearer tokens, private key blocks) and the whole line is masked before it is cut, so a cut cannot leave a secret without the word that marks it.
- Optional Magento database check: the database settings are read from app/etc/env.php without running PHP, the password goes into a temporary option file that is always deleted and is the only option file the client reads, the database must be on this machine (a socket of root or mysql, or a local port that root or mysql listens on), and fixed read-only queries look for injected scripts in design settings, CMS blocks and CMS pages. The password and other secrets are never sent.
- Outbound connections to an unusual port are high; connections to a known port (web, mail, DNS, MySQL, Redis, Elasticsearch, SSH, RabbitMQ) are reported too, as low rows for the page, one per remote host and port per day.
- A new PHP file is medium, and high in upload or writable folders (media, static, uploads, var, tmp), except in the code Magento generates itself (generated, var/generation, var/di), which stays medium. When 20 or more new PHP files appear under vendor or generated code in one run, as after a deploy, they become one low row instead of one row each; a file among them that matches a content rule still gets its own row.
- When the probe's memory of the web roots is lost (unreadable or too large), Sentinel raises a high event, because the next run starts a new baseline.
- A change seen once (a new crontab line, a new SSH key, a changed login file, a new system unit or kernel module, a new user) is reported again on every run for 7 days, even when it went away. What the probe remembers as already reported, and which samples it sent, is saved only after Sentinel answered that it stored the indicators, so a failed upload, or indicators that Sentinel dropped because they are switched off there, lose nothing. When indicators are switched off in the config, what a failed upload left half saved is thrown away.
- External tools (crontab, last, mysql, ssh-keygen) are run by absolute path from the fixed system path only.
- At most 2000 hashes of critical files per run, and half of them are kept for the web roots, so many home directories cannot push out the web roots' critical files.
- A plain-user install refuses to run as root, and install.sh --user reads the crontab in the C locale, so it works whatever language the server speaks.
- Scripts loaded from hosts that anybody can upload to (cloud storage, public CDNs of packages) are no longer allowed by default: a shop that uses them allows them for its server in Sentinel.
- Names skipped as noise in web roots (var subfolders, node_modules, .git) never hide anything inside a public upload folder: node_modules is skipped only beside a package.json, the first level of .git is still read, and Magento's own var subfolders and pub/static/_cache are skipped only in a Magento root.
- Templates in Magento's var/view_preprocessed (.phtml only) are matched against the webshell rules too; a new one there is not reported as a new PHP file, because a cache flush rebuilds them.
- The memory of the web roots is shared between them: when it is full for one root, that root gets a medium finding and its new files are still checked but not reported as new, instead of this happening silently.
- A web root that is missing for a while keeps its baseline for 7 days and gets a low finding, so its files are not all reported as new when it comes back.
- The built-in list of allowed script hosts names www.google.com, apis.google.com and www.gstatic.com instead of all of google.com.
- Indicators and samples need a Sentinel that accepts them: update Sentinel before switching indicators on, because an older Sentinel refuses the whole bundle.

## 1.3.0

- Project roots can be patterns with * and ? inside one path component, for example /home/*/projects. Matches are directories only, symlinks are never followed, directories that others can write to are refused, and the number of matches is limited.
- The bundle reports what each project root matched and what was refused, and the capability report has a project_roots entry.
- Patterns that are not absolute, use a double star or brackets, start with a wildcard or point at / or system directories (/proc, /sys, /dev, /run, /boot, /tmp, /var/tmp) are refused.
- Apache vhosts inside containers are also read from the Bitnami layout (/opt/bitnami/apache/conf, its vhosts folder and the files httpd.conf includes) and from the official httpd image.
- A document root written as ${VAR} is resolved from Define, or from the container environment when the name does not look like a secret and the value is an existing directory inside the container; the environment is not sent.
- Reading one container's web config is limited (500 files, 2000 opens, 8 MB, 20 seconds, 120 seconds for all containers together, nothing read under /proc, /sys or /dev), long config lines are skipped and parsing stays fast on any input.
- Containers are reported with their short id and network addresses, so container vhosts and host vhosts that proxy to a container can be matched to projects.
- The probe and its updater never open a FIFO, a device or a terminal when they read a file: the file is looked up without opening it, checked, and only a regular file is opened.
- Install from the bundle on Sentinel's install screen: install.sh asks for the probe key with echo off (or reads it with --token-stdin), checks its shape, never prints it, prints the signing key fingerprint and keeps a copy of itself in /opt/sentinel-probe/install.sh for --uninstall.
- New set-token command: a new probe key is typed with echo off, checked with Sentinel and only then written into config.json; the old key stays when Sentinel refuses the new one.
- Pause from Sentinel: the probe stops collecting, uploading and running actions, asks Sentinel once an hour and resumes when the pause is lifted.
- Decommission from Sentinel: the probe removes its ban rules, leaves DECOMMISSIONED.txt with the removal commands, reports to Sentinel, blanks its key and stops its timers; it deletes no files. install.sh on such a host takes the new config.json, removes the marker and unmasks the timers; --collect-now fails loudly when the first inventory did not reach Sentinel.
- Without actions and with updates off the probe still asks Sentinel once an hour, so a pause or a decommission reaches it.
- The nginx-proxy ban is emptied and nginx reloaded on uninstall-ban; the previous map comes back when the reload fails.
- Lynis runs again when the config names it (lynis: its directory or binary): only when the whole path, and for a directory its whole tree, belongs to root, is writable by nobody else and holds no symlink.
- The status sent with every poll names the probe state (running or paused) and the commands it knows.

## 1.2.0

- Signed self-update: the probe takes a release Sentinel offers only when it is signed with the release key installed with it, newer than the installed one and allowed by the config (updates: off, manual or auto; manual when not set).
- A separate updater checks the release again, runs a selftest of the new code, switches to it and goes back to the previous release when the new one does not check in within 1 hour. A release that failed here is not taken again.
- New layout under /opt/sentinel-probe: releases/, current, release-key.json and sentinel-probe-updater.py. Probes 1.1 and older are never offered an update: they need one manual reinstall with install.sh.
- Listening ports are read on old ss versions without -H (Ubuntu 16.04).
- As root, nginx vhosts are read from nginx -T and apache vhosts from apache2ctl -S when the config files give none; more apache config paths are read, and web servers in containers are read through their own root.
- Proxy targets in vhosts are reported without user:password.
- Config links the probe does not trust are reported as not trusted instead of empty, and no listening port or no vhost while a web server runs is reported as an error.

## 1.1.0

- Every bundle carries a capability report (capabilities.json): for each collector ok, empty, denied, missing-tool or error, with a short reason.
- Values the probe could not read are reported as unknown instead of being guessed.
- On EL hosts (no dpkg) the inventory lists the rpm packages.
- Run as a plain user in a cPanel-like home, only public_html and the folders named in project_dirs count as projects.
- The capability report has a size limit.

## 1.0.0

- First release (part 1).
