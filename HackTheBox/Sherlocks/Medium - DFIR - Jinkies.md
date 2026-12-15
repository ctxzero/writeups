
# Jinkies

**Scenario**

> You're a third-party IR consultant and your manager has just forwarded you a case from a small-sized startup named cloud-guru-management ltd. They're currently building out a product with their team of developers, but the CEO has received word of mouth communications that their Intellectual Property has been stolen and is in use elsewhere.
> 
> The user in question says she may have accidentally shared her Documents folder and they have stated they think the attack happened on the 6th of October. The user also states she was away from her computer on this day.
> 
> There is not a great deal more information from the company besides this. An investigation was initiated into the root cause of this potential theft from Cloud-guru; however, the team has failed to discover the cause of the leak. They have gathered some preliminary evidence for you to go via a KAPE triage. It's up to you to discover the story of how this all came to be.

**Provided files**

A KAPE triage collection of the host `VELMAD100` (zip MD5: `0e60b94d70edcb2148447b686c0be41b`). There is no memory image, so everything comes from the registry, the event logs, the browser history and the `$MFT`.

Tools: Registry Explorer, EvtxECmd, MFTECmd and Timeline Explorer (all Eric Zimmerman), impacket, DB Browser for SQLite.

## Which folders were shared on the host? (Please give your answer comma separated, like this: c:\program files\share1, D:\folder\share2)

The user thinks she shared her Documents folder, so we check which shares actually exist. Windows stores them in the `SYSTEM` hive:

```
SYSTEM\ControlSet001\Services\LanmanServer\Shares
```

We open `TriageData\C\Windows\system32\config\SYSTEM` in Registry Explorer and go to that key. It has two values, one per share: `Users` and `Documents`.

![lanmanserver shares](images/Jinkies/01-lanmanserver-shares.png)

The value names are only the share names. The shared folder is in the `Path=` line of each value's data.

![share users](images/Jinkies/02-share-users.png)

![share documents](images/Jinkies/03-share-documents.png)

So it is not just Documents: the whole `C:\Users` folder is shared as well.

**Answer:** `C:\Users\Velma\Documents, C:\Users`

## What was the file that gave the attacker access to the user's account?

The Documents share is the most likely way in, so we look for credentials in it. A recursive search for `password` in `TriageData\C\users\Velma\Documents`:

```
grep -r "password"
```

![grep password](images/Jinkies/04-grep-password.png)

Most hits are source code of a Java login project. The first hit is different: `bk_db.ibd`, a binary file. `.ibd` is the file format InnoDB (MySQL) uses to store a table on disk. A database table in a folder called `bk` (backup) next to a login project very likely holds user accounts, so we read the strings in it.

```
strings 'Python Scripts + things/web server project/testing/logon website/bk/bk_db.ibd'
```

![strings ibd](images/Jinkies/05-strings-ibd.png)

It is a user table: password, email and name, in plaintext. Searching it for the user:

```
strings 'Python Scripts + things/web server project/testing/logon website/bk/bk_db.ibd' > creds
&& cat creds | grep velma
```

![grep velma](images/Jinkies/06-grep-velma.png)

Velma's own account is in there: `velma.dinkley@gmail.com` with the password `peakTwins2023fc`. Anyone who could open the share could read it.

**Answer:** `bk_db.ibd`

## How many user credentials were found in the file?

Every record has exactly one email address, so counting the lines with an `@` counts the records.

```
grep @ creds | wc -l
```

![count credentials](images/Jinkies/07-count-credentials.png)

**Answer:** `216`

## What is the NT hash of the user's password?

The NT hash is the MD4 of the password encoded as UTF-16LE. I used an online generator:

![ntlm hash](images/Jinkies/08-ntlm-hash.png)

In a real case, don't paste a client's password into a website. A short python script does the same!

**Answer:** `967452709ae89eaeef4e2c951c3882ce`

## Is the user's computer password the same as the password found in the ibd file? (Yes or No)

We need the NT hash of Velma's local Windows account and compare it with the one we just calculated. The local hashes are in the `SAM` hive, encrypted with the boot key from the `SYSTEM` hive. impacket's secretsdump decrypts them offline:

```
impacket-secretsdump LOCAL -system SYSTEM -sam SAM
```

![secretsdump](images/Jinkies/09-secretsdump.png)

`Velma:1002` has the NT hash `967452709ae89eaeef4e2c951c3882ce`, the same as the hash of the password from the database. She reused that password for her Windows account, so the leaked file gave the attacker a working login for her machine.

**Answer:** `Yes`

## What was the time the attacker first interactively logged on to our user's host?

Logons are recorded in `Security.evtx`. We convert it to CSV with EvtxECmd and open it in Timeline Explorer, which is much faster to filter than Event Viewer.

```
EvtxECmd.exe -f "...\Jinkies_KAPE_output\TriageData\C\Windows\system32\winevt\logs\Security.evtx" --csv "...\out\logs" --csvf log.csv
```

![evtxecmd security](images/Jinkies/10-evtxecmd-security.png)

Filter: event ID `4624` (successful logon), target user `VELMAD100\Velma`, logon type 3, sorted by time.

![logon filter](images/Jinkies/11-logon-filter.png)

![logon source](images/Jinkies/12-logon-source.png)

Logon type 3 means a network logon, not an interactive one. The first two events (17:15:56 and 17:16:09) come from `192.168.157.151`. These are the attacker authenticating over the network with Velma's credentials, for example against the share. That IP is worth noting as an IOC.

The third event at 17:17:23 is the one that marks the start of the interactive session. In the Sysmon log (next question), the processes of a new desktop session start two seconds later: `rdpclip.exe`, `userinit.exe` and `explorer.exe`. `rdpclip.exe` only runs in RDP sessions, so the attacker logged on over Remote Desktop. To confirm the logon type, also look for type 10 (RemoteInteractive) events around that time.

**Answer:** `2023-10-06 17:17:23`

## What's the first command the attacker issues into the Command Line?

Process creation is in the Sysmon log, which this host has. We convert it the same way:

```
EvtxECmd.exe -f "...\Jinkies_KAPE_output\TriageData\C\Windows\system32\winevt\logs\Microsoft-Windows-Sysmon%4Operational.evtx" --csv "...\out\sysmon" --csvf log.csv
```

![evtxecmd sysmon](images/Jinkies/13-evtxecmd-sysmon.png)

Filter: event ID `1` (process creation), 2023-10-06, user `VELMAD100\Velma`, sorted by time. Then we scroll to the logon at 17:17.

![sysmon filter](images/Jinkies/14-sysmon-filter.png)

The command lines are in the `Executable Info` column. After the session processes (`rdpclip`, `userinit`, `explorer`), the attacker opens `cmd.exe` and the first command is `whoami`. Shortly after, `net group` and `net users` follow: basic recon of who they are and which accounts exist.

![first commands](images/Jinkies/15-first-commands.png)

**Answer:** `whoami`

## What is the name of the file that the attacker opens in VSCode shortly before launching the web browser?

Further down in the same view, there is a block of `Code.exe` processes (VS Code), followed by `chrome.exe`.

![vscode chrome](images/Jinkies/16-vscode-chrome.png)

VS Code starts many helper processes (`--type=gpu-process`, `--type=utility` ...). Only the first one, without `--type`, contains the file that was opened. Its full command line:

![vscode file](images/Jinkies/17-vscode-file.png)

```
"C:\Users\Velma\AppData\Local\Programs\Microsoft VS Code\Code.exe" "C:\Users\Velma\Desktop\cloud-gurustuff\official guru terminal aws script\Version-1.0.1 - TERMINAL LOGIN.py"
```

This is the company's own code, which is the intellectual property the scenario is about.

**Answer:** `Version-1.0.1 - TERMINAL LOGIN.py`

## What's the domain name of the location the attacker likely exfiltrated the file to?

Right after the file, the attacker opens Chrome, so we look at the browser history. Chrome keeps it in an SQLite database:

```
TriageData\C\users\Velma\Appdata\Local\Google\Chrome\User Data\Default\History
```

We open it in DB Browser for SQLite and look at the `urls` table.

![chrome history](images/Jinkies/18-chrome-history.png)

Before that, the history is Velma's normal activity (XAMPP, Sysmon config). Then there is a Google search for `pastes.io` and a visit to `https://pastes.io/`, a paste site where you can upload text and share it via a link. Right after, there are searches for "can you see history in incognito", and Sysmon shows Chrome being started with `--incognito`. The attacker tried to hide what happened next, so the paste itself is not in the history. That is why the question says _likely_.

**Answer:** `pastes.io`

## What is the handle of the attacker?

Still in the Sysmon processes, a little later, Notepad opens a file in Velma's Pictures folder:

![notepad learn](images/Jinkies/19-notepad-learn.png)

```
"C:\Windows\system32\NOTEPAD.EXE" C:\Users\Velma\Pictures\learn.txt
```

That file is not in the triage collection, because KAPE did not collect the Pictures folder:

![velma folder](images/Jinkies/20-velma-folder.png)

The `$MFT` was collected, though. It has an entry for every file on the volume, so we parse it:

```
MFTECmd.exe -f "...\Jinkies_KAPE_output\TriageData\C\$MFT" --csv "...\out\MFT" --csvf MFT.csv
```

![mftecmd](images/Jinkies/21-mftecmd.png)

Filtering for `learn.txt` in Timeline Explorer gives the entry in `.\Users\Velma\Pictures`, entry number `78533`. `In Use` is ticked, so the file was not deleted. It is just missing from the collection.

![mft learn](images/Jinkies/22-mft-learn.png)

The CSV does not shaow file content, so we dump the full record:

```
MFTECmd.exe -f "...\Jinkies_KAPE_output\TriageData\C\$MFT" --de 78533
```

![mft dump](images/Jinkies/23-mft-dump.png)

The file is only 55 bytes (`0x37`). Files that small are stored directly in the MFT record (`Resident: True`), so its content is in the `DATA` attribute:

```
lol check your drives next time, idiot

~pwnmaster12
```

The file was created at 17:23:46, about six minutes after the attacker logged on.

**Answer:** `pwnmaster12`