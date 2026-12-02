# SOC Log Monitoring and Brute-Force Attack Detection Using Splunk

A hands-on SOC lab project that uses **Splunk Enterprise** to collect **Windows Security Event Logs**, investigate successful and failed logins, and demonstrate a **rolling five-minute failed-login detection** search.

> **Note:** This is a controlled lab on my own Windows 11 laptop. It is a learning project, not an enterprise or production deployment.

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Objectives](#objectives)
3. [Tools and Technologies](#tools-and-technologies)
4. [Lab Environment](#lab-environment)
5. [Workflow](#workflow)
6. [Windows Security Log Collection](#windows-security-log-collection)
7. [Event ID 4624: Successful Logon](#event-id-4624-successful-logon)
8. [Event ID 4625: Failed Logon](#event-id-4625-failed-logon)
9. [SOC-Test: Controlled Testing Account](#soc-test-controlled-testing-account)
10. [SPL Searches and Investigation](#spl-searches-and-investigation)
11. [Rolling Five-Minute Detection Approach](#rolling-five-minute-detection-approach)
12. [Dashboard Overview](#dashboard-overview)
13. [Detection Test Findings and Limitations](#detection-test-findings-and-limitations)
14. [Screenshots and Evidence](#screenshots-and-evidence)
15. [Key Learning Outcomes](#key-learning-outcomes)
16. [Future Improvements](#future-improvements)
17. [Repository Structure](#repository-structure)
18. [About Me](#about-me)
19. [Disclaimer](#disclaimer)

---

## Project Overview

Security teams watch login activity to spot password-guessing (brute-force) attempts. In this project I:

- sent Windows Security logs to Splunk,
- turned on Windows logon auditing so that both successful and failed logins are recorded,
- created a dedicated test account called `SOC-Test`,
- produced controlled failed and successful logins,
- searched and analysed the events with SPL (Search Processing Language),
- built a Splunk dashboard, and
- tested a search that finds repeated failed logins inside a rolling five-minute window.

I wrote this project so that a recruiter or SOC team lead can see what I built, what I tested, and what the evidence shows.

---

## Objectives

- Collect Windows Security Event Logs in Splunk.
- Monitor authentication activity (Event IDs 4624 and 4625).
- Investigate failed and successful logins for a test account.
- Write SPL searches that pull out account names and count failed logins.
- Demonstrate a controlled brute-force-style detection test using a rolling five-minute window.
- Present the results on a Splunk dashboard.
- Document the work honestly, including its limits.

---

## Tools and Technologies

| Tool | Use |
|---|---|
| Windows 11 Pro | Lab machine and source of the logs |
| Splunk Enterprise 10.0.1 | SIEM used to collect, search and visualise logs |
| Splunk Search & Reporting | Running SPL searches and building the dashboard |
| SPL (Search Processing Language) | Splunk's search language |
| Windows Event Viewer | Checking the original Windows events |
| Windows Security Log | Source of authentication events |
| Windows Command Prompt (`auditpol`) | Checking the logon audit policy |

---

## Lab Environment

| Item | Value |
|---|---|
| Operating system | Windows 11 Pro |
| SIEM | Splunk Enterprise 10.0.1 |
| Splunk Web | `http://localhost:8000` |
| Index | `main` |
| Sourcetype | `WinEventLog:Security` |
| Host shown in Splunk | `LAPTOP-QTQAF2JP` |
| Test account | `SOC-Test` |

Everything runs on one machine. Splunk and the test account are on the same laptop.

---

## Workflow

```text
Windows 11 laptop
   │  (logon auditing enabled: Success and Failure)
   ▼
Windows Security Event Log  ──►  Event ID 4624 / Event ID 4625
   │
   ▼
Splunk Enterprise (index: main, sourcetype: WinEventLog:Security)
   │
   ├──► SPL searches: investigate and count failed / successful logins
   ├──► Rolling 5-minute search: find bursts of failed logins
   └──► Dashboard: SOC Authentication Monitoring
```

---

## Windows Security Log Collection

1. **Logon auditing** was turned on in Windows so that both successful and failed logons are written to the Security log. The `auditpol` output below shows the Logon setting as **Success and Failure**.
2. **Splunk** was set up to collect the Windows Security log into the `main` index with the sourcetype `WinEventLog:Security`.
3. I checked the events in Windows Event Viewer and then searched for them in Splunk.

The Splunk input configuration screen is not shown in a screenshot in this repository.

![Windows logon auditing set to Success and Failure](screenshots/02-windows-logon-auditing.png)

*The `auditpol` command confirms that Logon auditing is set to "Success and Failure".*

---

## Event ID 4624: Successful Logon

Event ID **4624** means an account was successfully logged on. In Event Viewer I filtered the Security log to Event ID 4624. The events appear with the keyword **Audit Success**.

![Windows Security log filtered to Event ID 4624](screenshots/01-windows-security-logs.png)

*Windows Event Viewer, Security log, filtered to Event ID 4624 (Audit Success).*

---

## Event ID 4625: Failed Logon

Event ID **4625** means an account failed to log on. These events appear with the keyword **Audit Failure**. In the event I opened, the account was `SOC-Test`, the Logon Type was 2, and the failure reason was "Unknown user name or bad password".

![Windows Security log filtered to Event ID 4625](screenshots/04-failed-login-events-event-viewer.png)

*Windows Event Viewer, Security log, filtered to Event ID 4625. The filter shows 5 events.*

---

## SOC-Test: Controlled Testing Account

I created a local Windows account named **`SOC-Test`** to produce failed and successful logins in a safe way. Using a dedicated test account kept the test separate from my own account and from any real users.

![SOC-Test local account in Windows Settings](screenshots/03-soc-test-local-account.png)

*Windows Settings, Accounts, Other users: the `SOC-Test` local account. Personal details were cropped out before publishing.*

---

## SPL Searches and Investigation

I used SPL to pull the account name out of the event text, filter for `SOC-Test`, and count or list the events. The full queries, with explanations, are in **[queries/spl-queries.md](queries/spl-queries.md)**.

| Search | Purpose | Result shown in my evidence |
|---|---|---|
| Failed login count (4625) | Count failed logins for `SOC-Test` | 10 failed logins |
| Failed login details (4625) | List each failed login with its details | 10 events |
| Successful logins (4624) | List successful logins for `SOC-Test` | 2 events (24 Nov and 22 Nov 2026) |
| Successful logins, last 30 minutes (4624) | Check for a login just after the test | 2 events on 30 Nov 2026 |

The last two searches were run at different times with different time ranges, so they are separate results.

![Splunk failed-login event details](screenshots/05-splunk-failed-login-event-details.png)

*Splunk search listing the failed logins for `SOC-Test`. Some personal details are covered with black boxes.*

---

## Rolling Five-Minute Detection Approach

A single total, such as "10 failed logins this week", can hide a burst of failures. A **rolling window** counts failures per account over the last five minutes, for every event. My searches use `streamstats` with `time_window=5m`:

```spl
| sort 0 _time
| streamstats time_window=5m count as Failed_Attempts by Target_Account
| where Failed_Attempts >= 5
```

- `sort 0 _time` puts the events in time order.
- `streamstats time_window=5m` counts the failures from the previous five minutes at each event.
- `by Target_Account` keeps a separate count for each account.
- `where Failed_Attempts >= 5` keeps only the moments when the count reached the threshold.

I ran this idea with two thresholds. They are shown separately below so they are not confused.

### Earlier investigation: threshold of 3

![Rolling five-minute search with threshold of 3](screenshots/06-rolling-window-threshold-3.png)

*Threshold of **3 or more**. It returned two rows for `SOC-Test`: 3 (2026-11-22 15:40:03.003) and 4 (2026-11-22 15:42:04.776). This screenshot does not show a five-attempt result.*

### Later controlled test: threshold of 5

![Rolling five-minute search with threshold of 5](screenshots/07-rolling-detection-five-failures.png)

*Threshold of **5 or more**. It returned one row: `SOC-Test`, `Failed_Attempts` = **5**, at **2026-11-30 23:31:57.701**.*

---

## Dashboard Overview

I built a Splunk dashboard called **SOC Authentication Monitoring**. It has four panels:

1. **Failed Login Attempts - SOC-Test** (table)
2. **Successful Logins - SOC-Test** (table)
3. **Windows Authentication Events Trend** (chart of Event IDs 4624 and 4625 over time)
4. **Successful vs Failed Login Activity** (chart over time)

![SOC Authentication Monitoring dashboard](screenshots/09-soc-authentication-dashboard.png)

*The dashboard shows 10 failed logins and 2 successful logins for `SOC-Test`, and the charts cover activity from 22 to 26 Nov 2026. It was captured before the 30 Nov detection test, which is shown in the screenshots above and below.*

The searches behind the individual panels were not captured in my screenshots, so they are not listed as verified queries.

---

## Detection Test Findings and Limitations

### What I found

| Stage | Search | Result |
|---|---|---|
| Earlier investigation | Rolling 5-minute window, threshold 3 | Two results: 3 and 4 failed attempts (22 Nov 2026) |
| Earlier test | Rolling 5-minute window, threshold 5 | No events met the five-attempt threshold in the selected search period |
| Later controlled test | Rolling 5-minute window, threshold 5 | `SOC-Test`, `Failed_Attempts` = **5**, at **2026-11-30 23:31:57.701** |

The earlier threshold-5 search did not return a result. I am noting this on purpose, because a detection search is only believable if it also stays quiet when the threshold is not reached. That screenshot is kept in my local evidence backup and is not published here.

### Successful login after the test

A successful Windows logon (Event ID 4624) for `SOC-Test` was recorded at **2026-11-30 23:32:09.214**, about 12 seconds after the detection time.

![Successful logon events for SOC-Test](screenshots/08-successful-login-after-test.png)

*Splunk search showing successful logons for `SOC-Test`, including the one at 11:32:09.214 PM on 30 Nov 2026.*

This is supporting context only. It does not prove that the same person performed both activities, and it does not show that the successful login was caused by the failed attempts.

### Limitations

- This is a **controlled local Windows lab**, not a production or enterprise environment.
- It covers **Windows authentication event monitoring** for one test account.
- The detection searches were run manually. They are **not automatically configured alerts**.
- The project demonstrates **monitoring and detection, not attack prevention**.
- The failed logins were created by me on purpose, so the results show how the search behaves in a test, not how it would perform against real attackers.

---

## Screenshots and Evidence

| # | File | What it shows |
|---|---|---|
| 01 | [01-windows-security-logs.png](screenshots/01-windows-security-logs.png) | Event Viewer, Security log, Event ID 4624 |
| 02 | [02-windows-logon-auditing.png](screenshots/02-windows-logon-auditing.png) | Logon auditing set to Success and Failure |
| 03 | [03-soc-test-local-account.png](screenshots/03-soc-test-local-account.png) | `SOC-Test` local account |
| 04 | [04-failed-login-events-event-viewer.png](screenshots/04-failed-login-events-event-viewer.png) | Event Viewer, Event ID 4625 |
| 05 | [05-splunk-failed-login-event-details.png](screenshots/05-splunk-failed-login-event-details.png) | Splunk failed-login details (some details hidden) |
| 06 | [06-rolling-window-threshold-3.png](screenshots/06-rolling-window-threshold-3.png) | Rolling window search, threshold 3 (results 3 and 4) |
| 07 | [07-rolling-detection-five-failures.png](screenshots/07-rolling-detection-five-failures.png) | Rolling window search, threshold 5 (result 5) |
| 08 | [08-successful-login-after-test.png](screenshots/08-successful-login-after-test.png) | Successful logons for `SOC-Test` on 30 Nov 2026 |
| 09 | [09-soc-authentication-dashboard.png](screenshots/09-soc-authentication-dashboard.png) | SOC Authentication Monitoring dashboard |

Personal details were hidden or cropped in screenshots 03 and 05 before publishing. The full SPL is in [queries/spl-queries.md](queries/spl-queries.md), and a longer write-up is in [report/project-report.md](report/project-report.md).

---

## Key Learning Outcomes

- How Windows records successful (4624) and failed (4625) logons, and how to turn on logon auditing.
- How to bring Windows Security logs into Splunk and search them by index and sourcetype.
- How to pull a field out of event text with `rex`, then filter and count with SPL.
- How `streamstats` with `time_window` creates a rolling window to find bursts of failed logins.
- Why the time range of a search matters, and why results from different searches should not be mixed.
- How to build a Splunk dashboard with tables and charts.
- How to describe test results honestly, including a test that did not reach its threshold.

---

## Future Improvements

- Save the rolling-window search as a **scheduled Splunk alert**.
- Add **more event types**, such as account lockouts (4740) and new account creation (4720).
- Watch **several accounts and several hosts** instead of one test account.
- Add the **source address** and **logon type** to the detection results.
- Map the detection to a framework such as **MITRE ATT&CK** (brute force).
- Test with a **larger and more realistic** set of events.

---

## Repository Structure

```text
splunk-soc-log-monitoring-brute-force-detection/
├── README.md
├── screenshots/
│   └── 01 to 09 (PNG evidence screenshots)
├── queries/
│   └── spl-queries.md
└── report/
    └── project-report.md
```

---

## About Me

I am **Adithyan P S**, a cybersecurity fresher and B.Com Finance graduate. I have completed ADCD v3 (Advanced Diploma in Cyber Defence), CEH v13 (Certified Ethical Hacker) and Hackviser CORE (Certified Cybersecurity Foundations). I am looking for entry-level roles such as SOC Analyst L1, Junior SOC Analyst, Cybersecurity Intern and Security Monitoring Analyst.

GitHub: [adithyan-p-s](https://github.com/adithyan-p-s)

---

## Disclaimer

This project is for **learning and portfolio purposes only**. It was done in a controlled lab on my own computer, using my own test account. It is not a production deployment and does not represent professional SOC work experience. No passwords or private credentials are included in this repository, and personal details were hidden in the screenshots.
