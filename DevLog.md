## ABOUT THE DEVLOG

I created this devlog because I have too many thoughts to keep in my head. Here, I'll share upcoming updates, planned features, and recent changes.

## THE START -- VERSION 7 & AI USAGE

I can already hear you saying, "What the hell is this guy doing jumping from v6.1 to v7.0? Just go linear!" Fair enough.

I do jump around, but my versioning is based on impact. Small tweaks bump the Y in vX.Y, while major changes like a full refactor or a new WebUI earn a full major bump.

Version 7 is a huge update in my head. I started coding with frontier AI models like Gemini 4 Neon and Opus 5.5, and they've been a massive help. Pushing 50k lines in under an hour with rising quality is wild.
I wrote the first 5 versions myself, then AI brought a huge leap in speed and reliability. I'll admit it: they might just be better than me.

Of course, a critical failure or fatal bug can still wreck someone's PC. That's why I'm fixing those bugs and testing everything on my own machines first, with my bare hands.

Enough talk. Internals are more important.

---

## ARCHITECTURE & WHAT I EXPECT AND SOME IMPORTANT THINGS (for me)

I'm going to stop calling this an RMM.
Remote monitoring and management is only one part of what MASS Portal does now, so I'll call the whole thing an operations mesh: machines, network, AI compute and the people operating them in one place. RMM becomes the "fleet" part of it.

### What's in it

- **fleet:** inventory, monitoring, patches, software deployment, scripts, policies. It's multi tenant (org, client, site, group, node) because I want it to work for a home lab and for someone with a few clients
- **compute mesh:** each node can offer its GPU or CPU to the AI. Models run on the machine that has the hardware, and nothing leaves the network unless you set it up that way
- **agent operator:** you write what you want in plain language and the agent does it, through the same checks a manual action goes through
- **remote access:** desktop, console, files, processes. It works on LAN. Machines behind NAT need a relay, which I haven't started
- **network and edge:** SNMP and wake on LAN now, IPMI later
- **automation:** scheduler, alerts, notification channels, predictive health, automatic tickets
- **platform:** REST API, webhooks, plugins. The UI and the AI use the same tool registry, so anything available in the UI is available to the AI and the API
- **mobile:** the android app, later with approvals from the phone

### Safety design

I run a local model with its safety training removed, so I can't count on the model to behave. Every tool has a risk level (read only, changes something, destructive), a minimum role and a timeout.
There are three modes: strict, where the agent can only read, hybrid, where reads run and anything that changes something waits for my approval, and autonomous, which is opt in and admin only.
All actions are written to an audit log where each entry is hashed together with the previous one, so edits can be detected.
I got this wrong once. The agent shut my PC down without asking, in a mode where it should have asked. That was my own machine.
On a client's server it would have been a real problem, and it's the reason the gate is the first thing I'm fixing.

### What I expect from V7

Trust matters more than feature count. An RMM that does a lot but can't be left running unattended isn't useful.
Every way of executing an action (chat, scheduler, API, scripts) has to go through the same policy check. Right now chat does and the other paths still need to be closed.
Approvals and shutdown countdowns have to survive a page reload, and I should be able to cancel a scheduled shutdown from any page.
I want tests on real Windows and Linux VMs. Compiling and passing unit tests isn't enough.
The docs should say what's finished and what isn't.

### Notes to myself

- don't publish until the gate is closed everywhere and I've tested it on my own machines
- AI "done" reports get checked before I believe them
- secrets stay out of the repo, installer and backups, scan before every push
- private repo first
- telemetry off by default
- keep the status list accurate
- write down what breaks

### Where things are

Fleet tools and multi tenancy are built but not tested on real fleets. The compute mesh and the agent operator work and I use them regularly. The policy check is enforced in chat and I'm closing the other paths.
Approval cards and the shutdown countdown work, surviving reloads isn't done.
Remote desktop, console and files work on LAN.
SNMP and wake on LAN are built and need testing with real devices. Notifications and scheduled patching have settings but aren't connected yet. Predictive health is built and needs tuning.
Tenant isolation and ticketing sync are unfinished.
Android is still on the previous version.

### Order of work

1. policy check on every path, persistent approvals
2. tenant isolation, login hardening, encrypted secrets
3. notifications, scheduled patching, service watchers
4. VM tests and CI
5. relay, ticketing, signed self update
6. android, docs, one command install, first public release

### Before trying V7

It's a pre release. Don't run it on machines you care about or on anyone else's machines. The agent runs with admin rights, so a bug in it affects every machine it manages. Use a VM or a spare PC. If you find a security problem, tell me privately instead of posting it publicly. I am going to publish a full version in releases. 


---

## EUS-7.0-rc7 MILESTONE

- **Unified Configuration Center (53 typed settings):** Single-source-of-truth schema (`config_schema.hpp/.cpp`), atomic `config.json` persistence, hot-reload, graceful restart, secret masking, and JSON export/import.
- **SI Mesh `llama.cpp` Auto-Start & Unlimited Tokens:** Auto-discovers `llama-server` and local `.gguf` models (plus Ollama blob fallback), auto-starts cleanly with `--alias <clean_name> -ngl 99 -c 0 --jinja`, removes all artificial context/output/history/`mem.md`/tool-output limits, and strips hashes from model names.
- **Frosted-Glass WebUI & Desktop View:** New frosted-glass `index.html` with collapsible 4-group rail, volumetric star glow, smooth collapsible animations, and rate-limit-exempt `/api/desktop/*` streaming.
- **Legacy Installer Cleanup & CI Fixes:** Removed `MASS-Portal-Installer.exe` (`Mast-Operation-Mesh-Installer.exe` only), guarded `quote_win_arg` for Linux GCC ASan/UBSan (`-Werror`), fixed Windows E2E `GET /v1/ssa/models` timeout via non-blocking loopback pre-checks (`110 / 110` C++ tests + `33` Windows E2E tests).
