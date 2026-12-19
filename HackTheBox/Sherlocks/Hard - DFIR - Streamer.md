# Streamer

**Scenario**

> Simon Stark is a dev at forela who recently planned to stream some coding sessions with colleagues on which he received appreciation from CEO and other colleagues too. He unknowingly installed a well known streaming software which he found by google search and was one of the top URL being promoted by google ads. Unfortunately things took a wrong turn and a security incident took place. Analyze the triaged artifacts provided to find out what happened exactly.

**Provided files**

`Streamer.zip` (MD5: `724EB4C4F8F8C60DD838192712570AFF`) contains a KAPE triage collection of `C:` from the host `Forela-Wkstn001`. There is no memory image, so the story comes from the `$MFT`, the USN journal, the event logs, the firewall log, Amcache, Prefetch and the shellbags.

Tools: MFTECmd, EvtxECmd, AmcacheParser, PECmd, SBECmd and Timeline Explorer (all Eric Zimmerman), plus `grep` in WSL.


## What's the original name of the malicious zip file which the user downloaded thinking it was a legit copy of the software?

The `$MFT` only shows the current state of a file, and the browser history had nothing useful. If the file was renamed after the download, its original name is gone from the `$MFT`. The USN journal (`$Extend\$J`) keeps a log of every create, rename and delete on the volume, including the old names, so we parse that:

```
MFTECmd.exe -f C:\...\Streamer\Acquisition\C\$Extend\$J --csv C:\...\out\MFT --csvf mftj.csv
```

![usnjrnl parse](images/Streamer/01-usnjrnl-parse.png)

We open the CSV in Timeline Explorer and filter for `Extension = .zip`:

![usn zip filter](images/Streamer/02-usn-zip-filter.png)

A lot of entries have the same name: `OBS-Studio-28.1.2-Full-Installer-x64.zip`. In the `Update Reasons` column, the first entry for this name is a `FileCreate`, so this is the name the file had when it landed on disk.

![usn filecreate](images/Streamer/03-usn-filecreate.png)

**Answer:** `OBS-Studio-28.1.2-Full-Installer-x64.zip`


## Simon Stark renamed the downloaded zip file to something else. What's the renamed Name of the file alongside the full path?

Right below the download, the same entry number shows a rename chain in `Update Reasons`: `RenameOldName` → `RenameNewName` → `RenameNewName | Close`. Each `RenameOldName` record holds the name before the rename and each `RenameNewName` record holds the name after it. The last new name is `Obs Streaming Software.zip`.

![usn rename chain](images/Streamer/04-usn-rename-chain.png)

The journal only stores the parent entry number, not the full path. To resolve it, we parse the `$MFT` as well:

```
MFTECmd.exe -f C:\...\Streamer\Acquisition\C\$MFT --csv C:\...\out\MFT --csvf MFTstreamer.csv
```

![mft parse](images/Streamer/05-mft-parse.png)

In Timeline Explorer we filter for `File Name contains obs`. This brings up the zip and the folder it was extracted to, `Obs Streaming Software`. Both are in `.\Users\Simon.stark\Documents\Streaming Software`.

![mft obs filter](images/Streamer/06-mft-obs-filter.png)

**Answer:** `C:\Users\Simon.stark\Documents\Streaming Software\Obs Streaming Software.zip`


## What's the timestamp when the file was renamed?

This is already in the USN journal. All three records of the rename chain have the same `Update Timestamp`:

![rename timestamp](images/Streamer/07-rename-timestamp.png)

**Answer:** `2023-05-05 10:22:23`


## What's the Full URL from where the software was downloaded?

When a browser saves a file from the internet, Windows adds a `Zone.Identifier` alternate data stream (Mark of the Web) to it. The stream records the zone and usually the `ReferrerUrl` and `HostUrl`. It is small, so it is stored resident inside the file's MFT record. We take the entry number of the zip from the journal (`129184`) and dump that MFT record:

```
MFTECmd.exe -f C:\...\Streamer\Acquisition\C\$MFT --de 129184
```

![zone identifier](images/Streamer/08-zone-identifier.png)

The `Zone.Identifier` stream has `ZoneId=3` (Internet), and the `HostUrl` is the download link. The domain `obsproicet.net` is a typosquat of the real `obsproject.com`.

**Answer:** `http://obsproicet.net/download/v28_23/OBS-Studio-28.1.2-Full-Installer-x64.zip`


## Dig down deeper and find the IP Address on which the malicious domain was being hosted.

The Microsoft-Windows-DNS-Client/Operational log records every lookup the host makes. Event `3008` is logged when a query finishes and includes the results. We parse all event logs into one CSV, since we'll need more of them later:

```
.\EvtxECmd.exe -d C:\...\Streamer\Acquisition\C\Windows\System32\winevt\Logs\ --csv C:\...\out --csvf all_events_streamer.csv
```

In Timeline Explorer we filter for `Time Created = 2023-05-05`, `Provider = DNS`, `Event Id = 3008` and `Payload contains obsproicet`:

![dns 3008 filter](images/Streamer/09-dns-3008-filter.png)

In the `Payload` column, the `QueryResults` of the third-to-last entry contain `::ffff:13.232.96.186`. That is an IPv4-mapped IPv6 address (it comes from an AAAA query, `QueryType 28`), so the actual IPv4 address is `13.232.96.186`.

![dns 3008 ip](images/Streamer/10-dns-3008-ip.png)

**Answer:** `13.232.96.186`


## Multiple Source ports connected to communicate and download the malicious file from the malicious website. Answer the highest source port number from which the machine connected to the malicious website.

The Windows Firewall log is enabled on this host and records every allowed connection with source and destination ports. It is at:

```
C:\Windows\System32\LogFiles\Firewall\pfirewall.log
```

We grep it for the IP from the last question:

```
cat /mnt/.../Streamer/Acquisition/C/Windows/System32/LogFiles/Firewall/pfirewall.log | grep 13.232.96.186
```

![firewall log](images/Streamer/11-firewall-log.png)

Every line is a connection from `172.17.79.129` to `13.232.96.186`, and the source ports go up to `50045`. The firewall log uses local time. The connections are at `15:19`–`15:24`, while the same activity is at `10:19`–`10:24` UTC in the event logs, so the host was on UTC+5.

**Answer:** `50045`


## The zip file had a malicious setup file in it which would install a piece of malware and a legit instance of OBS studio software so the user has no idea they got compromised. Find the hash of the setup file.

Amcache (`Amcache.hve`) records executables that were present or run on the system, including their SHA1 hash. We parse it:

```
.\AmcacheParser.exe -f C:\...\Streamer\Acquisition\C\Windows\AppCompat\Programs\Amcache.hve --csv C:\...\out\amcache
```

AmcacheParser writes several CSVs. The one we need is `UnassociatedFileEntries`, which lists executables that don't belong to an installed program. A setup file run directly from a download folder lands there. We filter for `Full Path contains obs` and get two results:

![amcache obs](images/Streamer/12-amcache-obs.png)

The first entry is `obs-studio-28.1.2-full-installer-x64.exe` in `...\documents\streaming software\obs streaming software\`, the folder the zip was extracted to. Its product name is `web compilate`, which doesn't fit OBS. The second entry is the legitimate OBS, which the installer placed in `c:\program files (x86)\strlocalgate\` with the product name `obs studio`.

Scrolling left to the `SHA1` column of the first entry:

![amcache sha1](images/Streamer/13-amcache-sha1.png)

**Answer:** `35e3582a9ed14f8a4bb81fd6aca3f0009c78a3a1`


## The malicious software automatically installed a backdoor on the victim's workstation. What's the name and filepath of the backdoor?

Back in the USN journal, we filter for `Extension = .exe` and go to the time right after the download (around `10:22`):

![usn exe backdoor](images/Streamer/14-usn-exe-backdoor.png)

The fake installer is written between `10:22:34` and `10:23:14`, then `OBS-Studio.exe` is created at `10:23:17`. Two seconds later a file with a random-looking name appears: `lat takewode libigax weloj jihi quimodo datex dob cijoyi mawiropo.exe`. No real software is named like that.

Without the extension filter, a Prefetch file for the same name is created shortly after, at `10:23:31`. Prefetch files are only created when a program runs, so the backdoor was executed.

![usn prefetch](images/Streamer/15-usn-prefetch.png)

The journal doesn't give us the full path, but the Prefetch file does. It lists every file the program touched in its first seconds, including its own executable. We parse it with PECmd:

```
.\PECmd.exe -f 'C:\...\Streamer\Acquisition\C\Windows\prefetch\LAT TAKEWODE LIBIGAX WELOJ JI-D8A6D943.pf'
```

![pecmd files referenced](images/Streamer/16-pecmd-files-referenced.png)

Under `Files referenced`, entry 12 is the executable in `\USERS\SIMON.STARK\MILOYEKI KER KONOYOGI\`.

**Answer:** `C:\Users\Simon.stark\Miloyeki ker konoyogi\lat takewode libigax weloj jihi quimodo datex dob cijoyi mawiropo.exe`


## Find the prefetch hash of the backdoor.

Prefetch files are named `<first 29 characters of the exe name>-<hash>.pf`. The hash is calculated from the path of the executable, so the same exe in two folders gets two different Prefetch files. PECmd shows it at the top of the output, along with a run count of `1` and the last run at `10:23:21`:

![pecmd hash](images/Streamer/17-pecmd-hash.png)

**Answer:** `D8A6D943`


## The backdoor is also used as a persistence mechanism in a stealthy manner to blend in the environment. What's the name used for persistence mechanism to make it look legit?

Right after the backdoor runs, the USN journal shows a write to `SvcRestartTask` in the Tasks folder at `10:23:20`. That points to scheduled task activity, so a scheduled task is the likely persistence.

![usn svcrestarttask](images/Streamer/18-usn-svcrestarttask.png)

We go back to the event log CSV in Timeline Explorer and look at `10:23:20`–`10:23:21`. There are TaskScheduler events: `106` (task registered) and `140` (task updated). The matching Security events are `4698` (task created) and `4702` (task updated).

![taskscheduler events](images/Streamer/19-taskscheduler-events.png)

The `Payload` column shows which tasks were touched:

![task payloads](images/Streamer/20-task-payloads.png)

The last `TaskUpdated` event at `10:23:21` is for a task called `COMSurrogate`, registered by `FORELA\simon.stark`:

![task comsurrogate](images/Streamer/21-task-comsurrogate.png)

The Security event below it contains the full task XML. It has a logon trigger, runs with the highest available privileges, and its action runs the backdoor from `C:\Users\Simon.stark\Miloyeki ker konoyogi\`. The name copies COM Surrogate (`dllhost.exe`), a legitimate Windows process that is always running, so it doesn't stand out in a task list.

![task xml](images/Streamer/22-task-xml.png)

**Answer:** `COMSurrogate`


## What's the bogus/invalid randomly named domain which the malware tried to reach?

Back to the DNS-Client log. Event `3006` is logged when a DNS query starts, so it shows every name the host tried to resolve, even if the lookup failed. We filter for `Event Id = 3006` and go to the time the backdoor ran (`10:23`):

![dns 3006 filter](images/Streamer/23-dns-3006-filter.png)

In the `Payload` column, most queries are normal Microsoft and telemetry domains. Four are not: a long random string under the label `oaueeewy3pdy31g3k...`.

![dns 3006 payloads](images/Streamer/24-dns-3006-payloads.png)

They were made at `10:23:19`, `10:23:23` (twice) and `10:23:27`. That starts at the same second the backdoor was written to disk.

![dns 3006 times](images/Streamer/25-dns-3006-times.png)

Opening one of the payloads shows the full name. `.qopgwwytep` is not a valid TLD, so the lookup can never resolve. Random names like this are typical for malware that generates its C2 domains (DGA).

![dns bogus domain](images/Streamer/26-dns-bogus-domain.png)

**Answer:** `oaueeewy3pdy31g3kpqorpc4e.qopgwwytep`


## The malware tried exfiltrating the data to a s3 bucket. What's the url of s3 bucket?

Same CSV. We remove the event ID filter and search for `s3`. Right after the last bogus lookup, there's a burst of DNS-Client events at `10:23:28`:

![dns s3 search](images/Streamer/27-dns-s3-search.png)

Almost all of them are queries for the same S3 host:

![dns s3 queries](images/Streamer/28-dns-s3-queries.png)

![dns s3 bucket](images/Streamer/29-dns-s3-bucket.png)

`bbuseruploads.s3.amazonaws.com` is the bucket Bitbucket uses for user uploads. Around the same time the log also shows queries for `bitbucket.org`. Using a trusted service like this makes the traffic look less suspicious than a connection to an unknown server.

**Answer:** `bbuseruploads.s3.amazonaws.com`


## What topic was simon going to stream about in week 1? Find a note or something similar and recover its content to answer the question.

We're looking for a note, so we filter the MFT CSV for `Extension contains txt` and `Parent Path contains simon`. Most results are app cache files, but one stands out: `Week 1 plan.txt` in `.\Users\Simon.stark\Documents\Coding Jam sessions`, entry `5443`.

![mft week1 plan](images/Streamer/30-mft-week1-plan.png)

The file itself isn't in the triage, but small files (roughly under 700 bytes) are stored resident inside their MFT record. So we can read the content directly from the `$MFT`:

```
MFTECmd.exe -f C:\...\Streamer\Acquisition\C\$MFT --de 5443
```

![mft resident note](images/Streamer/31-mft-resident-note.png)

The `$DATA` attribute is resident and decodes to: *In week 1 we will go through "Filesystem Security" topic.*

**Answer:** `Filesystem Security`


## What's the name of Security Analyst who triaged the infected workstation?

The analyst had to browse to their tools in Explorer on the infected host. Shellbags record every folder a user opens in Explorer, including folders on network shares. They are stored per user in `NTUSER.DAT` and `UsrClass.dat`, so we parse them for all users:

```
./SBECmd.exe -d 'C:\...\Streamer\Acquisition\C\Users' --csv 'C:\...\out\shellbags' --csvf bag.csv
```

![sbecmd output](images/Streamer/32-sbecmd-output.png)

Most of the output files are exactly 227 bytes, which means they contain only the CSV header. The files with data are `CyberJunkie_UsrClass`, `happy.grunwald_UsrClass` and the two Simon Stark files. We start with `Simon.stark_NTUSER_bag.csv`:

![shellbags cyberjunkie](images/Streamer/33-shellbags-cyberjunkie.png)

Under Simon's profile, someone opened `\\DESKTOP-887GK2L\Users` and then went into `CyberJunkie\Desktop\Forela-Triage-Workstation\Acquisiton and Triage tools`. So the tools ran from the analyst's own machine, from the user folder of `CyberJunkie`.

**Answer:** `CyberJunkie`


## What's the network path from where acquisition tools were run?

The answer comes from the same shellbag entries. SBECmd shows this `Absolute Path` for the tools folder:

```
Desktop\Computers and Devices\DESKTOP-887GK2L\DESKTOP-887GK2L\Users\CyberJunkie\Desktop\Forela-Triage-Workstation\Acquisiton and Triage tools
```

This path already contains everything, it just has to be turned into a UNC path. `Desktop\Computers and Devices` is only Explorer's network view and gets dropped, the doubled `DESKTOP-887GK2L` becomes `\\DESKTOP-887GK2L`, and the rest stays as it is. `Acquisiton` is spelled that way in the evidence, so the answer has to use the same spelling.

**Answer:** `\\DESKTOP-887GK2L\Users\CyberJunkie\Desktop\Forela-Triage-Workstation\Acquisiton and Triage tools`
