 Linux Auth Log Monitoring and SSH Brute-Force Detection


 Lab overview
 
 This lab was built to practice Splunk Search Processing Language (SPL) using real Linux authentication logs forwarded from Kali Linux into Splunk Enterprise running on a MacBook. In this setup, Kali Linux served as the attacker, the log-generating host, and the Universal Forwarder system, while the MacBook hosted Splunk Enterprise as the search head and indexer. The purpose of the lab was to detect failed SSH login attempts, extract useful fields from raw log data, identify attack sources, count repeated authentication failures, analyze attack activity over time, and create a threshold-based brute-force detection rule. The dataset used throughout the lab was /var/log/auth.log.
 Lab architecture
 •	Kali Linux
 o	Attacker
 o	Host generating authentication logs
 o	Universal Forwarder installed
 o	Source of /var/log/auth.log
 •	MacBook
 o	Splunk Enterprise
 o	Search Head
 o	Indexer
 o	Receives and analyzes forwarded logs
 In this lab, the failed SSH attempts were generated on Kali Linux using ssh fakeuser@localhost, which caused the logs to show the loopback IPv6 address ::1 as the source IP.
 This lab demonstrated how Splunk SPL can be used to monitor Linux authentication logs, detect failed SSH login attempts, extract attacker source IPs and targeted usernames, analyze failed authentication patterns over time, and build a threshold-based alert for brute-force detection. Kali Linux acted as the attacker, log-generating host, and Universal Forwarder system, while Splunk Enterprise on macOS served as the search head and indexer. The lab successfully detected repeated failed SSH login attempts from source ::1 against the invalid username fakeuser, with the brute-force threshold being triggered in two separate one-minute windows.
  
 
Confirm data ingestion and visibility Query

I ran this Query;

index=main source="/var/log/auth.log" | table _time host _raw

The output is

<img src="images/image1.png" style="width:6.5in;height:3.51111in" alt="Screenshot 1" />
This was used to verify that Splunk was successfully receiving and indexing events from /var/log/auth.log. This search displayed the event timestamp, the host field, and the raw log message. The output confirmed that forwarded logs from Kali Linux were arriving correctly in Splunk. It also showed that the data source, host name, and raw authentication events were available for analysis. This step established that the data pipeline between Kali Linux and Splunk Enterprise was functioning properly before moving into detection work.

Detect failed SSH login attempts Query

## I ran this Query;

index=main source="/var/log/auth.log" | table _time host _raw

<img src="images/image2.png" style="width:6.5in;height:3.51111in" alt="Screenshot 2" />

This filtered the authentication log for events containing the phrase Failed password, which is a standard indicator of unsuccessful SSH authentication attempts in Linux auth logs. At first, this search returned no results because no recent failed SSH attempts had been generated. After several bad SSH login attempts were created on Kali Linux, the query returned events such as Failed password for invalid user fakeuser from ::1. This confirmed that failed SSH login attempts were being logged and could be detected by Splunk.

## Extract the source IP address from failed SSH events Query

index=main source="/var/log/auth.log" "Failed password"
| rex "for (invalid user )?(?<user>\S+) from (?<src_ip>[0-9a-fA-F:\.]+)"

<img src="images/image3.png" style="width:6.5in;height:3.51111in" alt="Screenshot 3" />

This used the rex command to apply a regular expression to the raw log data and extract the source IP address into a field named src_ip. In the returned results, the extracted source IP was ::1, which is the IPv6 loopback address. This happened because the failed SSH attempts were executed on Kali Linux against localhost, meaning the attacker and target were the same machine. This step was important because it transformed raw log text into structured data that could be counted, grouped, and used in later detection logic.

## Count failed SSH attempts by source IP Query

index=main source="/var/log/auth.log" "Failed password"
| rex "from (?<src_ip\>[0-9a-fA-F:\.]+)"
| stats count by src_ip
| sort – count


<img src="images/image4.png" style="width:6.5in;height:3.51111in" alt="Screenshot 4" />
This counted the number of failed SSH login attempts for each extracted source IP address. The output showed that ::1 had a count of 3, meaning that the same source generated three failed authentication attempts. This search is a basic but powerful detection query because it identifies which source IPs are producing repeated failures. In a real SOC environment, this kind of aggregation helps analysts quickly identify suspicious hosts that may be performing brute-force activity.

## Extract both source IP and targeted username Query

index=main source="/var/log/auth.log" ("Failed password" OR "Invalid user")
| rex "for (invalid user )?(?<user>\S+) from (?<src_ip\>[0-9a-fA-F:\.]+
| stats count values(user) by src_ip
| sort – count

This went deeper by extracting both the attempted username and the source IP address from SSH authentication failure events. The query returned ::1 with a count of 3 and the username fakeuser. This showed that the same source repeatedly attempted to authenticate using the same invalid username. This kind of search helps reveal attack behavior by showing which accounts are being targeted and by which sources. In a larger environment, the same logic could expose dictionary attacks, spray attacks, or repeated.
attempts against privileged usernames such as root or admin

<img src="images/image5.png" style="width:6.5in;height:3.51111in" alt="Screenshot 5" />
Analyze failed SSH activity over time Query

index=main source="/var/log/auth.log" "Failed password"
| rex "from (?<src_ip\>[0-9a-fA-F:\.]+)"
| bin _time span=1m
| stats count by _time src_ip
| sort _time

<img src="images/image6.png" style="width:6.5in;height:3.51111in" alt="Screenshot 6" />



This part grouped failed login events into one-minute buckets using the bin command and then counted how many failures occurred from each source during each time window. The result showed that source ::1 generated 3 failed login attempts in the minute 2026-04-15 23:15:00. This search was used to analyze attacker behavior over time rather than just total volume. Time-based grouping is essential in SOC analysis because brute-force attacks are usually identified by repeated attempts within a short period rather than by isolated events.



## Build a threshold-based brute-force detection query

index=main source="/var/log/auth.log" "Failed password"
| rex "from (?<src_ip>[0-9a-fA-F:\]+)"
| bin _time span=1m
| stats count by _time src_ip
| where count >= 3


<img src="images/image7.png" style="width:6.5in;height:3.51111in" alt="Screenshot 7" />


This turned the earlier time-based analysis into a true detection rule by filtering for only those time windows where the count of failed SSH attempts was three or greater. The output showed that source ::1 met this threshold in the minute 2026-**04-15** 23:15:00. Later, the same query also identified another matching window at 2026-04-15 23:46:00, again with a count of 3. This means that the brute-force threshold was triggered in two separate one-minute periods. This is a realistic SOC detection technique because analysts and alerting systems often look for repeated failed login attempts from a single source within a short time interval.

## Alert query for failed SSH events**


index=main source="/var/log/auth.log" "Failed password"
| rex "from (?<src_ip>[0-9a-fA-F:\.]+)"
| bin _time span=1m
| stats count by _time src_ip
| where count >= 3

This alert query is designed to detect possible SSH brute-force activity in Linux authentication logs. It searches the main index for events from /var/log/auth.log that contain the phrase Failed password, which identifies unsuccessful SSH login attempts. The query then uses rex to extract the attacking source IP address from each raw log event. After that, it groups the events into one-minute time buckets using bin _time span=1m. The stats count by _time src_ipcommand then counts how many failed login attempts came from each source IP during each one-minute interval. Finally, the where count >= 3 condition filters the results
so that only sources with three or more failed login attempts in one minute are returned.

This logic is useful because normal user mistakes usually involve only one or two failed attempts, while multiple failures in a short period are more consistent with brute-force or password-guessing behavior. In this lab, the query returned two detections for source ::1, one at 2026-04-15 23:15:00 and another at 2026-04-15 23:46:00, with three failed login attempts in each one-minute bucket. This confirmed that the alert query was working correctly and could detect repeated hostile authentication behavior.

## Alert settings query for SSH Brute Force Detection**

index=main source="/var/log/auth.log" "Failed password"
| rex "from (?<src_ip\>[0-9a-fA-F:\.]+)"
| bin _time span=1m\
| stats count by _time src_ip
| where count >= 3\

Alert type: Scheduled

Time range: Last 15 minutes

Run every: 5 minutes

Trigger condition: Number of Results > 0

 Trigger mode: Once for each result

The alert was configured as a scheduled alert so that Splunk could run the brute-force detection query automatically at regular intervals. A search time range of the last 15 minutes was recommended so that recent failed authentication activity would be included in every execution of the query. A schedule of every 5 minutes was recommended to ensure that suspicious behavior could be detected quickly without waiting too long between searches. The trigger condition was set to Number of Results > 0, which means the alert will fire whenever the query returns at least one matching brute-force detection. The trigger mode was set to Once for each result, which allows each matching time-and-source combination to be treated as an individual detection.

In this lab, the query returned two results:

2026-04-15 23:15:00 ::1 3

2026-04-15 23:46:00 ::1 3

This means that the same source IP, ::1, met the brute-force threshold in two separate one-minute windows. Because the alert is configured to trigger on results, Splunk can use this query to notify the analyst whenever this threshold is reached again in future activity. The settings therefore turn the SPL detection logic into a reusable SOC monitoring control.
