# Project Report: SOC Log Monitoring and Brute-Force Attack Detection Using Splunk

**Author:** Adithyan P S
**Project type:** Hands-on SOC lab (controlled Windows environment)
**Repository:** [adithyan-p-s/splunk-soc-log-monitoring-brute-force-detection](https://github.com/adithyan-p-s/splunk-soc-log-monitoring-brute-force-detection)

---

## Contents

1. [Introduction](#1-introduction)
2. [Problem Statement](#2-problem-statement)
3. [Objectives](#3-objectives)
4. [Lab Environment](#4-lab-environment)
5. [Tools Used](#5-tools-used)
6. [Implementation Methodology](#6-implementation-methodology)
7. [Windows Log Collection Configuration](#7-windows-log-collection-configuration)
8. [Authentication Event Investigation](#8-authentication-event-investigation)
9. [Failed Login Analysis](#9-failed-login-analysis)
10. [Rolling Five-Minute Detection Approach](#10-rolling-five-minute-detection-approach)
11. [Dashboard Development](#11-dashboard-development)
12. [Test Observations](#12-test-observations)
13. [Limitations](#13-limitations)
14. [Conclusion](#14-conclusion)
15. [Future Improvements](#15-future-improvements)

---

## 1. Introduction

Login activity is one of the first things a Security Operations Center (SOC) watches. Many attacks start with someone guessing passwords, which shows up as a run of failed logins. A SIEM (Security Information and Event Management) tool such as Splunk collects logs in one place so that analysts can search them, build views of them, and spot patterns.

This project is a small, controlled lab built on my own Windows 11 laptop. I sent Windows Security Event Logs to Splunk Enterprise, studied successful and failed logins, and tested a search that detects repeated failed logins inside a rolling five-minute window. I wrote this report to show what I actually did, what the evidence shows, and what the limits of the project are.

---

## 2. Problem Statement

A simple count of failed logins does not show when they happened. Ten failures spread over a week are normal, but ten failures in five minutes are suspicious. The problem I worked on was:

> How can Windows authentication events be collected in Splunk, and how can a search identify several failed logins for one account inside a short time window?

---

## 3. Objectives

- Collect Windows Security Event Logs in Splunk.
- Monitor authentication activity using Event IDs 4624 (successful logon) and 4625 (failed logon).
- Investigate failed and successful login events for a dedicated test account.
- Use SPL (Search Processing Language) to extract account names and count failed logins.
- Demonstrate a controlled brute-force-style detection test using a rolling five-minute window.
- Present the authentication activity on a Splunk dashboard.
- Document the results honestly, including the limits of the test.

---

## 4. Lab Environment

| Item | Value |
|---|---|
| Operating system | Windows 11 Pro |
| SIEM | Splunk Enterprise 10.0.1 |
| Splunk Web | `http://localhost:8000` |
| Index | `main` |
| Sourcetype | `WinEventLog:Security` |
| Host shown in Splunk | `LAPTOP-QTQAF2JP` |
| Test account | `SOC-Test` (local Windows account) |

The lab is a single machine. Splunk, the Windows event source and the test account are all on the same laptop. There is no network of other computers and no real users.

---

## 5. Tools Used

| Tool | How I used it |
|---|---|
| Windows 11 Pro | Lab machine that produced the logs |
| Windows Event Viewer | Looking at Security log events directly in Windows |
| Windows Security Log | Source of Event IDs 4624 and 4625 |
| Windows Command Prompt (`auditpol`) | Turning on and checking the Logon audit policy |
| Splunk Enterprise 10.0.1 | Collecting and searching the logs |
| Splunk Search & Reporting | Running SPL searches and building the dashboard |
| SPL | Extracting fields, filtering, counting and detecting |

---

## 6. Implementation Methodology

I carried out the project in these stages:

1. Installed Splunk Enterprise 10.0.1 on Windows 11.
2. Set up Splunk to collect the Windows Security Event Log.
3. Turned on Windows auditing for successful and failed logons.
4. Checked that Event ID 4624 (success) and Event ID 4625 (failure) were being recorded.
5. Created a local test account named `SOC-Test`.
6. Produced controlled failed login events, and then successful login events.
7. Searched the events in Splunk and used SPL to extract account names and count failed logins.
8. Investigated a rolling five-minute window for failed logins.
9. Built a dashboard named **SOC Authentication Monitoring**.
10. Ran a controlled detection test.
11. Saved screenshots as evidence.

Stages 1 and 2 are described in this report but are not shown in screenshots in the repository.

---

## 7. Windows Log Collection Configuration

### Windows logon auditing

By default, Windows may not record every logon event. I used the `auditpol` command in an administrator Command Prompt to turn on auditing for the **Logon** subcategory, for both success and failure. A second `auditpol` command then confirmed the setting as **Success and Failure**.

![auditpol output showing Logon auditing set to Success and Failure](../screenshots/02-windows-logon-auditing.png)

*Figure 1. The Logon audit setting is "Success and Failure".*

### Splunk collection

In Splunk I set up the Windows Security event log as a data input. The events go to the `main` index with the sourcetype `WinEventLog:Security`. The Splunk input settings screen is not included as a screenshot, so this part is described in text only. The events themselves can be seen in the Splunk searches later in this report.

---

## 8. Authentication Event Investigation

### Event ID 4624: successful logon

I first checked the original events in Windows Event Viewer. The Security log, filtered to Event ID 4624, shows entries marked **Audit Success**.

![Event Viewer filtered to Event ID 4624](../screenshots/01-windows-security-logs.png)

*Figure 2. Windows Event Viewer, Security log, Event ID 4624.*

### Event ID 4625: failed logon

Filtering the Security log to Event ID 4625 shows entries marked **Audit Failure**. In the filtered view, the events are dated 19 Nov and 22 Nov 2026. In the event I opened, the account name is `SOC-Test`, the Logon Type is 2, and the reason is "Unknown user name or bad password".

![Event Viewer filtered to Event ID 4625](../screenshots/04-failed-login-events-event-viewer.png)

*Figure 3. Windows Event Viewer, Security log, Event ID 4625 (5 events in this filter).*

### The test account

To keep the testing separate from my own account, I created a local account named `SOC-Test` and used only that account for the failed and successful logins.

![SOC-Test local account](../screenshots/03-soc-test-local-account.png)

*Figure 4. The `SOC-Test` local account in Windows Settings. Personal details were cropped out.*

### Successful logins in Splunk

In Splunk I searched Event ID 4624 for `SOC-Test`. One search covered All time and was run on 26 Nov 2026. It returned 2 events (24 Nov and 22 Nov 2026). A separate search, run on 30 Nov 2026 and limited to the last 30 minutes, returned 2 events at 11:32:09.214 PM and 11:24:57.331 PM. These are two different searches run at different times, so their results are not combined. The 30 Nov search is shown in Figure 8. The queries are in [spl-queries.md](../queries/spl-queries.md).

---

## 9. Failed Login Analysis

### Counting failed logins

I used SPL to read the account name from the event text, keep only `SOC-Test`, and count the failed logins. The search returned **10 failed logins** for `SOC-Test` (run on 26 Nov 2026).

### Looking at each event

A second search listed every failed login with its details. The events show:

- **Logon Type 2**, which is an interactive logon, meaning a person typing at the machine.
- **Failure reason:** "Unknown user name or bad password".
- **Status** `0xC000006D` and **Sub Status** `0xC000006A`. These are standard Windows codes, and `0xC000006A` usually means the user name was valid but the password was wrong.

![Splunk failed-login event details](../screenshots/05-splunk-failed-login-event-details.png)

*Figure 5. Splunk search listing the failed logins for `SOC-Test`. Some personal details are covered with black boxes.*

---

## 10. Rolling Five-Minute Detection Approach

A fixed total can hide a burst of failures, so I used a rolling window. In SPL this is done with `streamstats` and `time_window=5m`:

```spl
| sort 0 _time
| streamstats time_window=5m count as Failed_Attempts by Target_Account
| where Failed_Attempts >= 5
```

- `sort 0 _time` puts the events in time order, which `streamstats` needs.
- `streamstats time_window=5m` counts, for every event, the failures from the previous five minutes.
- `by Target_Account` gives each account its own count.
- `where Failed_Attempts >= 5` keeps only the moments when the count reached the threshold.

I ran this logic three times, and the results are different, so they are kept separate here.

| Run | Threshold | Result |
|---|---|---|
| Earlier investigation | 3 or more in 5 minutes | 2 rows: 3 (2026-11-22 15:40:03.003) and 4 (2026-11-22 15:42:04.776) |
| Earlier test | 5 or more in 5 minutes | 0 events: no events met the five-attempt threshold in the selected search period |
| Later controlled test | 5 or more in 5 minutes | 1 row: `SOC-Test`, `Failed_Attempts` = 5, at 2026-11-30 23:31:57.701 |

![Rolling window search with threshold of 3](../screenshots/06-rolling-window-threshold-3.png)

*Figure 6. Threshold of 3 or more. The results are 3 and 4. This figure does not show a five-attempt result.*

The earlier threshold-5 search (0 events) is not published as a screenshot, but it is kept in my local evidence backup. I mention it because a detection search should stay quiet when the threshold is not reached.

---

## 11. Dashboard Development

I created a Splunk dashboard named **SOC Authentication Monitoring**. Its description reads: "Monitoring Windows authentication events, successful and failed logins, and identifying potential brute-force activity using Splunk." It has four panels:

1. **Failed Login Attempts - SOC-Test**: a table showing 10 failed logins.
2. **Successful Logins - SOC-Test**: a table showing 2 successful logins.
3. **Windows Authentication Events Trend**: a chart of Event IDs 4624 and 4625 over time.
4. **Successful vs Failed Login Activity**: a chart of successful and failed logins over time.

![SOC Authentication Monitoring dashboard](../screenshots/09-soc-authentication-dashboard.png)

*Figure 7. The dashboard. The charts cover 22 to 26 Nov 2026, so this view was captured before the 30 Nov detection test.*

The individual searches behind the four panels were not captured in my screenshots. They are therefore not documented as verified SPL queries.

---

## 12. Test Observations

### The controlled detection test (30 Nov 2026)

| Observation | Value |
|---|---|
| Account | `SOC-Test` |
| Failed attempts in the rolling five-minute window | **5** |
| Detection time shown | **2026-11-30 23:31:57.701** |
| Successful logon (Event ID 4624) recorded for `SOC-Test` | **2026-11-30 23:32:09.214** |

The successful logon was recorded about 12 seconds after the detection time.

![Successful logons for SOC-Test](../screenshots/08-successful-login-after-test.png)

*Figure 8. Splunk search showing successful logons for `SOC-Test`, including 11:32:09.214 PM on 30 Nov 2026.*

![Rolling window search with threshold of 5](../screenshots/07-rolling-detection-five-failures.png)

*Figure 9. Threshold of 5 or more. The result is `SOC-Test`, `Failed_Attempts` = 5, at 2026-11-30 23:31:57.701.*

### What these observations mean

- The detection search found five failed logins for `SOC-Test` inside a five-minute window, and the earlier threshold-5 search found none.
- The successful logon shortly afterwards is supporting context only. It does **not** prove that the same person performed both activities, and it does **not** show that the successful login was caused by the failed attempts.
- The failed logins were created by me on purpose, so this shows how the search behaves in a test.

---

## 13. Limitations

- This is a **controlled local Windows lab**, not a production or enterprise environment.
- It covers **Windows authentication event monitoring** for one test account on one machine.
- The detection searches were run manually. They are **not automatically configured alerts**.
- The project demonstrates **monitoring and detection, not attack prevention**.
- The activity was generated by me, so the results do not show how the search would perform against a real attacker.
- The Splunk data input settings and the dashboard panel searches are not shown in the screenshots.
- Some searches use relative time ranges (for example, the last 15 minutes), so running them again later returns different results.

---

## 14. Conclusion

In this project I collected Windows Security Event Logs in Splunk, enabled logon auditing, created a dedicated test account, and investigated successful (4624) and failed (4625) logins with SPL. I built a dashboard to show the authentication activity, and I tested a rolling five-minute search. The later controlled test returned `SOC-Test` with five failed attempts at 2026-11-30 23:31:57.701, while the earlier threshold-5 search had returned no result.

The project is a small lab, not a production system, and it has the limits listed above. It gave me practical experience with how Windows records logins, how to search and count events in Splunk, and why a rolling time window is more useful than a plain total.

---

## 15. Future Improvements

- Save the rolling-window search as a **scheduled Splunk alert** that notifies an analyst.
- Add **more event types**, such as account lockouts (4740) and new account creation (4720).
- Monitor **several accounts and several hosts**.
- Add the **source address** and **logon type** to the detection output.
- Map the detection to **MITRE ATT&CK** (brute force).
- Test with a **larger and more realistic** set of events.
- Capture and document the **dashboard panel searches** and the **Splunk data input settings**.
