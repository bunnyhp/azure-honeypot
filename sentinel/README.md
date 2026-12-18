# Microsoft Sentinel with a honeypot

A small cloud company to defend: one Linux machine on the internet that lets attackers in (Cowrie, a fake SSH and telnet server), and Microsoft Sentinel that watches it and your Azure account. Everything as code, one command up, one command down.

```
internet -> srv1 (Cowrie in a container, no real SSH) -> Azure Monitor agent -> table Cowrie_CL -> Sentinel: 4 rules, 1 page with a map
your own Azure account ----------------------------------> table AzureActivity ---------^
```

| File | What |
|---|---|
| `up.sh`, `../teardown.sh sentinel` | build and delete. `up.sh` finds the region by itself: a student subscription allows only a few |
| `who.sh` | prints who came, from where and how they got in |
| `main.bicep` | budget of $10 with mails first, then the group `rg-demo-sentinel` and the log of your Azure account |
| `lab.bicep` | workspace with a daily limit, Sentinel, table, machine, firewall (in: 22 and 23; out: only web and DNS) |
| `honeypot.yaml` | what the machine does at its first start |
| `rules.bicep`, `kql/` | the detections with MITRE ATT&CK, and the page |

| Rule | What it finds | ATT&CK |
|---|---|---|
| `honeypot-guessing` | one address tries more than 20 different names and passwords in an hour | T1110 |
| `honeypot-download` | an intruder signs in and fetches a file (High), types in a script (Medium) or only writes a test file (Low) | T1105 |
| `azure-new-rights` | somebody gets a new role in your Azure account | T1098 |
| `azure-run-command` | a command is run on a machine through Azure | T1651 |

**Cost** (Microsoft's price list, a region in the US, 16 Dec 2026): machine $6.86, disk $2.40, address $3.65 a month, about $0.42 a day. Sentinel is free for the first 31 days, then $4.30 per GB; the limit of 0.1 GB a day keeps that under $13 a month. A student account pays this from its credit. The budget only sends mails, at $5 and at $10: it stops nothing.

**Safety:** the machine has no way into your home and holds no key or password of yours. It can call out only on web ports, so it cannot guess passwords elsewhere. Your own subscription only, never one from work.

**Tested on 17 Dec 2026** in an Azure for Students subscription: built in 7 minutes. The first intruder came within a minute after the trap opened, got in with `root` and a simple password and typed the opening lines of a Mirai-type bot. Four minutes later it stood in Sentinel. `teardown.sh sentinel` has not been run against a real account yet.

**The first two incidents are your own.** Sentinel gives itself a right on its workspace when it is switched on (`azure-new-rights`), and a look inside the machine is a command through Azure (`azure-run-command`).

**What the first intruder changed:** `honeypot-download` also fired on `/bin/busybox UNSTABLE`, a line that only asks what kind of machine this is. Now the rule wants a fetch command with an address or a file name behind it.

**What the first six hours changed:** 1. Incidents 3 and 4 say "fetched a file", and nothing was fetched: Cowrie logs a download also when somebody types text into a file, and `url` is empty then. The rule now says what it was: fetched (High), a script typed in by hand (Medium), only a test file (Low). 2. An address from Brazil tried 232 names and passwords in 27 minutes and no alarm came: the rule counted wrong passwords, and the trap says yes to almost everything. Now it counts different pairs. Incidents 5 to 8 are the same six hours, seen by the corrected rules. The whole story is the portfolio text `azure-honeypot`.

Exercises: 1. Close incidents 3 and 4 in Sentinel as "False positive - incorrect alert logic" and write one sentence why. 2. Find out from the log who got the new right, and why that is harmless. 3. Write one more rule from what the intruders really typed, for example for the line that clears the firewall.
