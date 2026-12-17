# Detroit Becomes Human

**Scenario**

> Alonzo Spire is fascinated by AI after noticing the recent uptick in usage of AI tools to help aid in daily tasks. He came across a sponsored post on social media about an AI tool by Google. The post had a massive reach, and the Page which posted had 200k + followers. Without any second thought, he downloaded the tool provided via the Post. But after installing it he could not find the tool on his system which raised his suspicions. A DFIR analyst was notified of a possible incident on Forela's sysadmin machine. You are tasked to help the analyst in analysis to find the true source of this odd incident.

**Provided files**

`detroitbecomehuman.zip` (MD5: `55b93517ac8a633d79e10cfce50ced4a`) contains a KAPE triage collection of `C:` from the host `Forela-Wkstn001`. There is no memory image, so the story comes from the browser history, the event logs, the `$MFT` and the registry.

Tools: DB Browser for SQLite, EvtxECmd, MFTECmd, MFT Explorer, Registry Explorer and Timeline Explorer (all Eric Zimmerman).


## What is the full link of a social media post which is part of the malware campaign, and was unknowingly opened by Alonzo spire?

Alonzo found the tool through a post he opened in his browser, so we start with his browser history. He used Edge, which keeps its history in an SQLite database:

```
Triage\C\Users\alonzo.spire\AppData\Local\Microsoft\Edge\User Data\Default\History
```

We open it in DB Browser for SQLite and look at the `urls` table.

![edge history](images/DetroitBecomesHuman/01-edge-history.png)

The history tells the story in order: Bing searches for "ai assistant for pc" and "google ai", then a visit to the real `gemini.google.com`, then a Facebook post from the page `AI.ultra.new`, titled "Gemini.AI - Introducing AI ...". Right after it comes an `l.facebook.com` link, Facebook's redirect for external links, pointing to Google Drive. That is the click on the download link in the post.

**Answer:** `https://www.facebook.com/AI.ultra.new/posts/pfbid0BqpxXypMtY5dWGy2GDfpRD4cQRppdNEC9SSa72FmPVKqik9iWNa2mRkpx9xziAS1l`


## Can you confirm the timestamp in UTC when alonzo visited this post?

The `urls` table has a `last_visit_time` column. Chromium browsers store it as a WebKit timestamp: microseconds since 1601-01-01 UTC. I converted the value with https://www.epochconverter.com/webkit:

![webkit timestamp](images/DetroitBecomesHuman/02-webkit-timestamp.png)

**Answer:** `2024-03-19 04:30:00`


## Alonzo downloaded a file on the system thinking it was an AI Assistant tool. What is name of the archive file downloaded?

Downloads are in the same database, in the `downloads` table. The `current_path` column shows where each file was saved.

![downloads](images/DetroitBecomesHuman/03-downloads.png)

The last download (id 5) is a `.rar` archive dressed up as the AI tool:

```
C:\Users\alonzo.spire\Downloads\AI.Gemini Ultra For PC V1.0.1.rar
```

**Answer:** `AI.Gemini Ultra For PC V1.0.1.rar`


## What was the full direct url from where the file was downloaded?

The history already showed the Facebook redirect to Google Drive. Every hop of a download, including redirects, is stored in the `downloads_url_chains` table. Download id 5 has four entries.

![download url chain](images/DetroitBecomesHuman/04-download-url-chain.png)

`chain_index` gives the order: 0 is the Facebook redirect, 1 and 2 are Drive redirects, 3 is the last hop, where the file was actually served from.

**Answer:** `https://drive.usercontent.google.com/download?id=1z-SGnYJCPE0HA_Faz6N7mD5qf0E-A76H&export=download`


## Alonzo then proceeded to install the newly download app, thinking that its a legit AI tool. What is the true product version which was installed?

Windows Installer writes every installation to the Application event log. We convert all event logs to one CSV with EvtxECmd and open it in Timeline Explorer:

```
EvtxECmd.exe -d "...\detroitbecomehuman\Triage\C\Windows\System32\winevt\logs" --csv "...\out\Events" --csvf events.csv
```

![evtxecmd](images/DetroitBecomesHuman/05-evtxecmd.png)

A first filter on `Executable Info` contains `gemini` shows that the archive contained an MSI that was run:

![msi gemini](images/DetroitBecomesHuman/06-msi-gemini.png)

Both events come from the provider `MsiInstaller`:

![msiinstaller](images/DetroitBecomesHuman/07-msiinstaller.png)

![installer start exit](images/DetroitBecomesHuman/08-installer-start-exit.png)

They only say "Installer Started" and "Installer Exited" (event IDs 1040 and 1042), which is not enough. The events about what was actually installed do not contain the file name, so we filter on the provider instead: `Provider` contains `installer`, 2024-03-19.

![installer filter](images/DetroitBecomesHuman/09-installer-filter.png)

Two more events show up at 04:31:33:

![installer events](images/DetroitBecomesHuman/10-installer-events.png)

Event 1033, "A program was installed", lists the product that Windows registered:

![product version](images/DetroitBecomesHuman/11-product-version.png)

```
Install, 3.32.3, 1033, 0, Google, (NULL)
```

The fields are product name, version, language, status and manufacturer. The MSI was called "Google AI Gemini Ultra For PC V1.0.1", but what it registered is a product named "Install", version 3.32.3, from "Google". Status `0` means success. The real version has nothing to do with "V1.0.1".

**Answer:** `3.32.3`


## When was the malicious product/package successfully installed on the system?

The event right before it, 11707 "Installation completed successfully", has the time:

![install time](images/DetroitBecomesHuman/12-install-time.png)

**Answer:** `2024-03-19 04:31:33`


## The malware used a legitimate location to stage its file on the endpoint. Can you find out the Directory path of this location?

We now know when the installation ran, so we look at which files were created at that time. The `$MFT` has an entry for every file. We parse it to CSV and open it in Timeline Explorer:

```
MFTECmd.exe -f "...\detroitbecomehuman\Triage\C\$MFT" --csv "...\out\MFT" --csvf MFT.csv
```

Every file has two sets of timestamps:
- **`$STANDARD_INFORMATION` (0x10):** can be changed from user mode, which is exactly what timestomping does.
- **`$FILE_NAME` (0x30):** is only set by the file system itself.

We filter on `Created0x30` = 2024-03-19 and scroll to 04:31.

![mft staging](images/DetroitBecomesHuman/13-mft-staging.png)

At 04:31:20, during the installation, a whole set of files appears under `Program Files (x86)\Google\Install`:
- `install.cmd`
- `ru.ps1`
- `background.js`, `content.js`, `manifest.json`
- DLLs and `.xls` files

Their `Created0x10` says 2024-01-22, two months before the download. That is the reason to trust 0x30 here: the 0x10 times were carried over from the attacker's machine and do not show when the files arrived on this host.

`Program Files (x86)\Google` is where Chrome and Google Update normally live. Files in there don't look out of place, especially after installing something "from Google". The malware created its own `Install` folder inside it.

One more thing: `nmmhkkegccagdldgiimedpic` is 32 letters from a to p. That is the format of a Chrome extension ID, and the folder holds exactly the files of an extension: `manifest.json`, `background.js`, `content.js`. So the payload is a malicious browser extension.

**Answer:** `C:\Program Files (x86)\Google`


## The malware executed a command from a file. What is name of this file?

The only script in the staging folder that runs commands is the batch file we already saw:

**Answer:** `install.cmd`


## What are the contents of the file from question 8? Remove whitespace to avoid format issues.

`install.cmd` is only 94 bytes. Files that small are stored directly in their MFT record, so we can read the content without having the file itself. We take its entry number from Timeline Explorer:

![mft install cmd](images/DetroitBecomesHuman/14-mft-install-cmd.png)

and dump the record:

```
MFTECmd.exe -f "...\detroitbecomehuman\Triage\C\$MFT" --de 51471
```

![install cmd content](images/DetroitBecomesHuman/15-install-cmd-content.png)

The `DATA` attribute is `Resident: True`, and the ASCII line shows the content:

```
@echo off
powershell -ExecutionPolicy Bypass -File "%~dp0nmmhkkegccagdldgiimedpic/ru.ps1"
```

`%~dp0` is the folder the batch file is in. So it runs `ru.ps1` from the extension folder, with the execution policy bypassed.

**Answer:** `@echooffpowershell-ExecutionPolicyBypass-File"%~dp0nmmhkkegccagdldgiimedpic/ru.ps1"`


## What was the command executed from this file according to the logs?

The file only shows what was meant to run. The PowerShell logs show what actually ran, with `%~dp0` resolved. Back in the event log CSV: channel contains `powershell`, 2024-03-19.

![powershell filter](images/DetroitBecomesHuman/16-powershell-filter.png)

From 04:31:20, right after the files were created, there are PowerShell events (40961/40962, 600, 400, 403). In the classic "Windows PowerShell" log, `HostApplication` in `Payload Data1` holds the full command line:

![powershell command](images/DetroitBecomesHuman/17-powershell-command.png)

**Answer:** `powershell -ExecutionPolicy Bypass -File C:\Program Files (x86)\Google\Install\nmmhkkegccagdldgiimedpic/ru.ps1`


## Under malware staging Directory, a js file resides which is very small in size.What is the hex offset for this file on the filesystem?

The small JS file is `content.js` (258 bytes) in the extension folder. Same procedure: take the entry number from Timeline Explorer and dump the record.

![mft content js](images/DetroitBecomesHuman/18-mft-content-js.png)

```
MFTECmd.exe -f "...\detroitbecomehuman\Triage\C\$MFT" --de 64067
```

![content js offset](images/DetroitBecomesHuman/19-content-js-offset.png)

The header of the record shows `Offset: 0x3E90C00`. That is where the record, and with it the resident file content, sits.

**Answer:** `3E90C00`


## Recover the contents of this js file so we can forward this to our RE/MA team for further analysis and understanding of this infection chain. To sanitize the payload, remove whitespaces.

`content.js` is resident too, so its content is a little further down in the same output:

![content js data](images/DetroitBecomesHuman/20-content-js-data.png)

```js
var isContentScriptExecuted = localStorage.getItem('contentScriptExecuted');
if (!isContentScriptExecuted) {
chrome.runtime.sendMessage({ action: 'executeFunction' }, function (response) {
  localStorage.setItem('contentScriptExecuted', true);
});
}
```

This is the content script of the extension. On the first page it runs in, it tells the extension's background script to `executeFunction`, then sets a flag in `localStorage` so it only happens once. The actual work happens in `background.js`, which is what the RE/MA team should look at next.

**Answer:** `varisContentScriptExecuted=localStorage.getItem('contentScriptExecuted');if(!isContentScriptExecuted){chrome.runtime.sendMessage({action:'executeFunction'},function(response){localStorage.setItem('contentScriptExecuted',true);});}`


## Upon seeing no AI Assistant app being run, alonzo tried searching it from file explorer. What keywords did he use to search?

Searches typed into the File Explorer search box are stored per user in the registry, in his `NTUSER.DAT`:

```
Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery
```

We load `C:\Users\alonzo.spire\NTUSER.DAT` into Registry Explorer. Next to it are `ntuser.dat.LOG1` and `ntuser.dat.LOG2`. These are the hive's transaction logs. Changes are written there first and only later moved into the hive itself. If Registry Explorer reports the hive as dirty, let it replay the logs, otherwise recent entries can be missing.

![ntuser logs](images/DetroitBecomesHuman/21-ntuser-logs.png)

Registry Explorer decodes `WordWheelQuery` into readable search terms:

![wordwheelquery](images/DetroitBecomesHuman/22-wordwheelquery.png)

**Answer:** `Google Ai Gemini tool`


## When did alonzo searched it?

The values in `WordWheelQuery` have no timestamp of their own. What we do have is the key's last write time, which changes every time a search is added. This is the only entry and it has MRU position 0 (most recent), so the last write time is the time of this search:

![wordwheelquery time](images/DetroitBecomesHuman/23-wordwheelquery-time.png)

04:32:11 is about a minute after the installation finished. That fits: he installed it, found nothing and started looking.

**Answer:** `2024-03-19 04:32:11`


## After alonzo could not find any AI tool on the system, he became suspicious, contacted the security team and deleted the downloaded file. When was the file deleted by alonzo?

A file deleted in Explorer goes to the Recycle Bin, as a pair of files in the user's folder under `$Recycle.Bin`:
- **`$R...`:** the file itself
- **`$I...`:** metadata, including the original path and the time of deletion

Alonzo's folder is the one with his SID, `S-1-5-21-3239415629-1862073780-2394361899-1104`. The same SID is in the user field of the MsiInstaller event earlier.

We open the `$MFT` in MFT Explorer, go to that folder and filter for `rar`:

![recycle bin](images/DetroitBecomesHuman/24-recycle-bin.png)

The data of `$I2MU60B.rar` contains the original path `C:\Users\alonzo.spire\Downloads\AI.Gemini Ultra For PC V1.0.1.rar`. The `$I` file is created at the moment of deletion, so its creation time is the deletion time: 04:34:16. Its partner `$R2MU60B.rar` was created at 04:30:23, the time of the download.

**Answer:** `2024-03-19 04:34:16`


## Looking back at the starting point of this infection, please find the md5 hash of the malicious installer.

The `.rar` was deleted, and the MSI from inside it is not in the triage collection, so we can't hash it ourselves. A campaign file like this has probably been analysed publicly, so we search for the exact name of the MSI:

![search msi](images/DetroitBecomesHuman/25-search-msi.png)

The first result is an ANY.RUN sandbox report for `Google AI Gemini Ultra For PC V1.0.1.msi`, marked as malicious:

![anyrun md5](images/DetroitBecomesHuman/26-anyrun-md5.png)

How do we know it is the same file? The `$MFT` from question 7 has the copy of the MSI that Windows Installer keeps, `C:\Windows\Installer\120fe8.msi`. It is 741,888 bytes, the same size as the analysed sample. If that file had been collected, you would hash it directly instead of trusting the report.

**Answer:** `BF17D7F8DAC7DF58B37582CEC39E609D`
