# The loudest attacker of the day raised no alarm

I put a fake server on the internet, let attackers in and let Microsoft Sentinel watch. After six hours I compared what really happened with what my rules had reported. Two of my rules were wrong. This is how I found out and what they say now.

Everything is code: one command builds it, one deletes it, and it costs $0.42 a day.

## Who came

17 December 2026, 14:17 to 20:15 UTC. One machine, one address, nobody was told about it.

| | |
|---|---|
| Addresses | 36, from 18 countries |
| First visit | within a minute after the server was up |
| Visits | 315 |
| Got in | 8 addresses, 246 times. The trap says yes to almost every password |
| Only looked | 28 addresses never tried a password |
| Commands typed | 413 |
| Files fetched from the internet | none |

| Time (UTC) | Address in | What the log shows | ATT&CK |
|---|---|---|---|
| 14:17, then nine more visits | USA | Telnet. Signs in, asks for a shell, runs `/bin/busybox UNSTABLE`, leaves. A real device answers "applet not found", and then the bot knows what it is talking to | T1078.001, T1059.004 |
| 14:58 | Japan | 53 commands in 85 seconds. Clears the firewall, tries ten folders for one where it may write, and types the same script into each. The script goes through the running programs and stops its rivals. It leaves the word `FICORA`, a botnet that [Fortinet described in 2024](https://thehackernews.com/2024/12/ficora-and-kaiten-botnets-exploit-old-d.html) | T1562.004, T1083, T1059.004, T1489 |
| 15:03 | Brazil | SSH. 232 different pairs of name and password in 27 minutes. After each success one command, `uname`, and gone: it collects servers for later | T1110.001, T1082 |
| 15:29, 19:30 | Ukraine, Azerbaijan | Telnet. Signs in and types nothing | T1078.001 |
| 18:01 | China | Telnet. Five commands, its word is `MIRAI` | T1059.004 |
| 19:00 | China | 48 commands in 12 seconds. The same work with a shorter script | T1083, T1059.004, T1489 |
| 19:08 | United Arab Emirates | Clears the firewall, writes a test file into one folder after the other, deletes them again | T1562.004, T1083, T1070.004 |

The country is where the address is registered. It does not say who sits behind it. None of them typed like a person.

## What my alarms said

| Rule | First version | What was wrong | Now, on the same six hours |
|---|---|---|---|
| One address guesses passwords | **No alarm** | It counted wrong passwords. A trap that says yes to everybody has none, so the address with 232 pairs stayed invisible | Counts different pairs, right or wrong, more than 20 in an hour. **1 alarm, the right one.** The next busiest address had 5 |
| An intruder fetches a file | **2 alarms, severity High** | Nothing was fetched. Cowrie writes the event `file_download` also when somebody types text into a file. The field `url` is empty then | Three names: "fetched a file" (High) needs an address, then "typed in a script" (Medium) and "only wrote a test file" (Low). **0 High, 2 Medium, 1 Low** |
| Somebody gets new rights in my Azure account | 1 alarm | Nothing. Sentinel gives itself a right when it is switched on | unchanged |
| A command is sent into a machine through Azure | 1 alarm | Nothing. It was me | unchanged |

**What I learned:** a quiet rule is not a good rule. The two false alarms were easy to see. The missing one I found only because I counted the raw log and asked why nobody had told me about Brazil.

**And my first correction was wrong too.** It called everything without an address harmless. That put two visitors who typed in a whole script next to one who only tested. I noticed it when I wrote the table above and the log did not agree with my sentence.

## After a whole day

The trap stayed on until the next morning, now with the corrected rules.

| First 24 hours | |
|---|---|
| Addresses | 137, from 38 countries |
| Visits | 2,595 |
| Got in | 44 addresses, 2,352 times |
| Only looked | 91 addresses never tried a password |
| Commands typed | 9,951 |

**The corrected rule held.** Two more addresses guessed passwords: 1,286 different pairs in the night and 500 the next day. Both raised the alarm, after 48 and 43 minutes, and no other address did.

**One address would not give up.** It came back 253 times in 18 hours over Telnet, typed 6,999 commands and fetched its six files again and again. Cowrie keeps such a file but never starts it.

## How fast

From the event to the log it takes 92 seconds (half of them) and two minutes at most for 95 of 100. From the visit at 14:58 to the incident it took 28 minutes, because the rules run once an hour. Sentinel can run them every five minutes. For a trap once an hour is enough, for a real server it is not.

## How it is built

```
internet -> srv1 (Cowrie in a container, no real SSH) -> Azure Monitor agent -> own table -> Sentinel: 4 rules, 1 page with a map
my own Azure account ------------------------------------> activity log ---------------------^
```

| Path | What |
|---|---|
| `sentinel/up.sh`, `teardown.sh` | build and delete |
| `sentinel/main.bicep`, `lab.bicep` | a budget that sends mails first, then workspace, machine and firewall |
| `sentinel/rules.bicep`, `sentinel/kql/` | the four detections, and the page |
| `sentinel/who.sh` | who came, in the terminal |

**It cannot hurt anybody.** In: only ports 22 and 23, and both end in the trap. Out: only web and DNS, so it cannot guess passwords elsewhere. It has its own network and no key of mine. Azure gives it an identity for the log agent, and that identity has no rights. I tried to reach my home from inside it: no way.

## What I would tell the owner of a real server

- You have one minute. Close first, connect second.
- SSH with keys only, no passwords. No telnet at all.
- 75 of the 81 names were tried with the name as the password: `gitlab`, `jenkins`, `postgres`, `guest`. An account that a program uses needs no login.

## Limits

One day, one address, one region. Cowrie is a good fake, but a fake: in the first six hours it did not know 54 of the 413 commands, and a careful person would notice. What a bot does after a real infection is not in this log, because the trap never starts what it fetched.

## Run it

In your own subscription, never in one from work.

```bash
az login --use-device-code
bash sentinel/up.sh you@example.com    # 7 minutes
bash sentinel/who.sh
bash teardown.sh sentinel
```
