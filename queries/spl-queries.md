# SPL Queries Used in the Project

This file documents the Splunk searches (SPL, Search Processing Language) I used in my controlled Windows lab for **SOC Log Monitoring and Brute-Force Attack Detection Using Splunk**.

All seven queries below were taken from my own Splunk screenshots. Results are listed only where a screenshot shows them.

---

## Project Environment

| Item | Value |
|---|---|
| Operating system | Windows 11 Pro |
| SIEM | Splunk Enterprise 10.0.1 |
| Index | `main` |
| Sourcetype | `WinEventLog:Security` |
| Host shown in Splunk | `LAPTOP-QTQAF2JP` |
| Test account | `SOC-Test` (local test account) |

**Windows events used**

| Event ID | Meaning |
|---|---|
| 4624 | An account was successfully logged on |
| 4625 | An account failed to log on |

---

## Query Overview

| # | Purpose | Event ID | Time range used | Result shown in screenshot |
|---|---|---|---|---|
| 1 | Count failed logins | 4625 | All time | `SOC-Test`: 10 failed logins |
| 2 | Failed login details | 4625 | All time | 10 events |
| 3 | Successful logins (details) | 4624 | All time | 2 events (24 Nov and 22 Nov 2026) |
| 4 | Successful logins, last 30 minutes | 4624 | `earliest=-30m` | 2 events on 30 Nov 2026 |
| 5 | Rolling 5-minute window, threshold 3 | 4625 | November 2026 | 2 rows: 3 and 4 |
| 6 | Rolling 5-minute window, threshold 5 (earlier test) | 4625 | All time | 0 events |
| 7 | Rolling 5-minute window, threshold 5 (later test) | 4625 | `earliest=-15m` | 1 row: `Failed_Attempts` = 5 |

---

## Detection Logic Explanation

Queries 5, 6 and 7 use the same idea: a **rolling five-minute window** that counts failed logins per account.

```spl
| sort 0 _time
| streamstats time_window=5m count as Failed_Attempts by Target_Account
| where Failed_Attempts >= 5
```

| Part | What it does |
|---|---|
| `sort 0 _time` | Puts the events in time order. `streamstats` with a time window needs ordered events. The `0` removes the default limit on how many events `sort` returns. |
| `streamstats` | Calculates a running statistic for each event as the events pass through the search. Unlike `stats`, it keeps every event and adds a new field to it. |
| `time_window=5m` | For each event, only the events from the previous 5 minutes are counted, so the window moves forward with each event. |
| `count as Failed_Attempts` | Counts the failed logons inside the window and stores the number in the `Failed_Attempts` field. In Query 6 the field is named `Failures_in_5m`. |
| `by Target_Account` | Keeps a separate count for each account. |
| `where Failed_Attempts >= 5` | Keeps only the events where the count in the window reached the threshold. |

Because the count is calculated at each event, the time shown in a result is the time of the event at which the five-minute count reached the threshold.

A rolling window is useful in a SOC because it catches bursts of failures. A single total for the whole day can hide them.

### How Queries 5, 6 and 7 differ

| | Query 5 | Query 6 | Query 7 |
|---|---|---|---|
| Threshold | 3 or more in 5 minutes | 5 or more in 5 minutes | 5 or more in 5 minutes |
| Count field | `Failed_Attempts` | `Failures_in_5m` | `Failed_Attempts` |
| Time range | November 2026 | All time (search run around 25 Nov 2026) | Last 15 minutes (`earliest=-15m`, search run on 30 Nov 2026) |
| Stage of project | Earlier investigation | Earlier test | Later controlled test |
| Result | 2 rows: 3 and 4 | 0 events | 1 row: 5 |
| What it shows | The rolling window works with a lower threshold | No events met the five-attempt threshold in the selected search period | `SOC-Test` reached 5 failed attempts within 5 minutes |

Query 5 uses a threshold of 3 and **does not show a five-attempt result**. Only Query 7 shows `Failed_Attempts` = 5.

---

## Queries

### Query 1: Failed login count for SOC-Test

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| rex field=Message "(?s)Account For Which Logon Failed:.*?Account Name:\s*(?<Target_Account>[^\r\n]+)"
| eval Target_Account=trim(Target_Account)
| where Target_Account="SOC-Test"
| stats count as Total_Failed_Logins by Target_Account
```

**What it does:** Finds failed logon events (4625). The `rex` command pulls the name of the account that failed to log on out of the event message. The search keeps only `SOC-Test` and counts its failed logins.

**Why it is useful in a SOC:** A count of failed logins per account is a starting point for spotting password guessing.

**Result in my evidence:** `SOC-Test` shows **10** failed logins. The search metadata shows the search was run on 26 Nov 2026. The screenshot is kept in my local evidence backup and is not included in this repository.

---

### Query 2: Failed login details for SOC-Test

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| rex field=Message "(?s)Account For Which Logon Failed:.*?Account Name:\s*(?<Target_Account>[^\r\n]+)"
| eval Target_Account=trim(Target_Account)
| where Target_Account="SOC-Test"
| sort - _time
| table _time Target_Account Account_Name user Logon_Type Caller_Process_Name Message
```

**What it does:** Lists every failed logon for `SOC-Test`, newest first, with the logon type, the process that made the request, and the full event message.

**Why it is useful in a SOC:** An analyst reads the details of each failure to understand its cause. In my screenshot the failure reason is "Unknown user name or bad password", with Logon Type 2.

**Result in my evidence:** 10 events (search run on 26 Nov 2026). The `Account_Name` column lists the accounts named in the event message. Personal details are covered with black boxes in the published screenshot.

**Screenshot:** [05-splunk-failed-login-event-details.png](../screenshots/05-splunk-failed-login-event-details.png)

---

### Query 3: Successful logins for SOC-Test (event details)

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4624
| rex field=Message "(?s)New Logon:.*?Account Name:\s*(?<Target_Account>[^\r\n]+)"
| eval Target_Account=trim(Target_Account)
| where Target_Account="SOC-Test"
| table _time Target_Account Logon_Type Caller_Process_Name Message
| sort - _time
```

**What it does:** Finds successful logons (4624) for `SOC-Test` and shows them newest first.

**Why it is useful in a SOC:** Seeing successful logins next to failed ones helps an analyst notice a success that follows a run of failures.

**Result in my evidence:** 2 events, on 24 Nov 2026 (12:44:39.523 PM) and 22 Nov 2026 (3:40:19.548 PM). The time range was **All time**, and the search metadata shows it was run on 26 Nov 2026. The screenshot is kept in my local evidence backup.

---

### Query 4: Successful logins for SOC-Test in the last 30 minutes

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4624 earliest=-30m
| rex field=Message "(?s)New Logon:.*?Account Name:\s*(?<Target_Account>[^\r\n]+)"
| eval Target_Account=trim(Target_Account)
| where Target_Account="SOC-Test"
| sort -_time
| table _time Target_Account host
```

**What it does:** Finds successful logons (4624) for `SOC-Test`, limited to the 30 minutes before the search was run, and shows the time, account and host.

**Why it is useful in a SOC:** Checking a short, recent window quickly shows whether a login happened soon after suspicious activity.

**Result in my evidence:** 2 events on 30 Nov 2026, at 11:32:09.214 PM and 11:24:57.331 PM, on host `LAPTOP-QTQAF2JP`. The search metadata shows it was run on 30 Nov 2026 at about 11:39 PM.

**Screenshot:** [08-successful-login-after-test.png](../screenshots/08-successful-login-after-test.png)

> **Note on Queries 3 and 4:** These are two separate searches, run at different times and with different time ranges. Query 3 was run on 26 Nov 2026 over All time. Query 4 was run on 30 Nov 2026 and covers only the last 30 minutes. Both happened to return 2 events, but they are **different events from different search sessions**, and their results should not be combined or compared as one result.

---

### Query 5: Rolling 5-minute failed-login search, threshold 3 (earlier investigation)

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| rex field=Message "Account For Which Logon Failed:\s+Security ID:\s+\S+\s+Account Name:\s+(?<Target_Account>[^\r\n]+)"
| search Target_Account="SOC-Test"
| sort 0 _time
| streamstats time_window=5m count AS Failed_Attempts by Target_Account
| where Failed_Attempts >= 3
| table _time Target_Account Failed_Attempts
```

**What it does:** Counts failed logons per account in a rolling 5-minute window and keeps counts of **3 or more**.

**Why it is useful in a SOC:** It shows how a rolling window finds short bursts of failures, using a lower threshold that is easier to reach.

**Result in my evidence:** The time range was November 2026. Two rows were returned:

| _time | Target_Account | Failed_Attempts |
|---|---|---|
| 2026-11-22 15:40:03.003 | SOC-Test | 3 |
| 2026-11-22 15:42:04.776 | SOC-Test | 4 |

**This query uses a threshold of 3. It is not a five-attempt result.**

**Screenshot:** [06-rolling-window-threshold-3.png](../screenshots/06-rolling-window-threshold-3.png)

---

### Query 6: Rolling 5-minute search, threshold 5 (earlier test)

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| rex field=Message "(?s)Account For Which Logon Failed:.*?Account Name:\s*(?<Target_Account>[^\r\n]+)"
| eval Target_Account=trim(Target_Account)
| where Target_Account="SOC-Test"
| sort 0 _time
| streamstats time_window=5m count as Failures_in_5m by Target_Account
| where Failures_in_5m >= 5
| table _time Target_Account Failures_in_5m Caller_Process_Name
```

**What it does:** Uses the same rolling window with a threshold of **5 failures in 5 minutes**.

**Why it is useful in a SOC:** It shows that a detection search stays quiet when activity is below its threshold.

**Result in my evidence:** **0 events** ("No results found"). No events met the five-attempt threshold in the selected search period (All time, search run around 25 Nov 2026).

**Screenshot:** not included in this repository (kept in my local evidence backup).

---

### Query 7: Rolling 5-minute search, threshold 5 (later controlled test)

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-15m
| rex field=Message "(?s)Account For Which Logon Failed:.*?Account Name:\s*(?<Target_Account>[^\r\n]+)"
| eval Target_Account=trim(Target_Account)
| where Target_Account="SOC-Test"
| sort 0 _time
| streamstats time_window=5m count as Failed_Attempts by Target_Account
| where Failed_Attempts >= 5
| table _time Target_Account Failed_Attempts
```

**What it does:** Uses the same threshold-5 rolling window, limited to the 15 minutes before the search was run.

**Why it is useful in a SOC:** This is the style of search that could later be saved as an alert for repeated failed logins against one account.

**Detection result (1 event):**

| Field | Value |
|---|---|
| `Target_Account` | **SOC-Test** |
| `Failed_Attempts` | **5** |
| Timestamp (`_time`) | **2026-11-30 23:31:57.701** |

**Related successful logon:** Query 4 shows a successful logon (Event ID 4624) for `SOC-Test` recorded at **23:32:09.214**, about 12 seconds (11.5 seconds) after the detection time. This is supporting context only. It does not prove that the same person performed both activities, and it does not show that the successful login was caused by the failed attempts.

**Screenshots:** [07-rolling-detection-five-failures.png](../screenshots/07-rolling-detection-five-failures.png) and [08-successful-login-after-test.png](../screenshots/08-successful-login-after-test.png)

---

## Dashboard Searches

The dashboard **SOC Authentication Monitoring** has four panels: failed logins for SOC-Test, successful logins for SOC-Test, a Windows authentication events trend chart (Event IDs 4624 and 4625), and a successful-versus-failed login chart.

The individual panel searches were **not captured in the available screenshots**, so they are **not documented here as verified SPL queries**. The dashboard is shown in [09-soc-authentication-dashboard.png](../screenshots/09-soc-authentication-dashboard.png).

---

## Project Limitations

- This is a **controlled local Windows lab**, not a production or enterprise environment.
- The project covers **Windows authentication event monitoring** (Event IDs 4624 and 4625) for one test account.
- The detection searches are **not automatically configured alerts**. They were run manually in Splunk Search & Reporting.
- The project demonstrates **monitoring and detection, not attack prevention**.

---

## Suggested Future Improvement — Not Executed

> **This query was not run in my project.** It is only a suggestion for future work. It is not part of my evidence, and no results are claimed for it.

The idea is to add the host name to the grouping and to keep the highest count per account, which would make a saved alert easier to read.

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| rex field=Message "(?s)Account For Which Logon Failed:.*?Account Name:\s*(?<Target_Account>[^\r\n]+)"
| eval Target_Account=trim(Target_Account)
| sort 0 _time
| streamstats time_window=5m count as Failed_Attempts by Target_Account host
| where Failed_Attempts >= 5
| stats max(Failed_Attempts) as Max_Failures_In_5m by Target_Account host
```
