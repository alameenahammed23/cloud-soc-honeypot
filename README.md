<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
</head>
<body>

<h1>Building a Cloud SOC Honeypot on Microsoft Azure</h1>

<h2>Introduction</h2>
<p>
    To strengthen my practical cybersecurity skills, I built a cloud-based Security Operations Center (SOC) honeypot 
    in Microsoft Azure. The purpose of this project was to observe real-world attack behavior, collect Windows SecurityEvent 
    logs, enrich attacker IP addresses with geographic data, and visualize global brute-force attempts using Microsoft Sentinel.
</p>
<p>
    This project simulates a real SOC environment and demonstrates capabilities in cloud security, SIEM configuration, 
    log analysis, and threat intelligence enrichment.
</p>

<hr>

<h2>What is a Honeypot?</h2>
<p>A honeypot is a deliberately exposed system designed to attract attackers. It is used to:</p>
<ul>
    <li>Capture attacker behaviour</li>
    <li>Observe intrusion techniques</li>
    <li>Collect logs and indicators of compromise</li>
    <li>Analyse malicious activity in a controlled environment</li>
</ul>
<p>
    By deploying a honeypot in the cloud, it becomes visible to global attackers, allowing the collection of real brute-force 
    activities and failed login attempts.
</p>

<hr>

<h2>What This Project Is</h2>
<p>
    This is a cloud-based honeypot built using Microsoft Azure and Microsoft Sentinel. A Windows Virtual Machine (VM) was deployed with 
    intentionally open inbound rules, allowing attackers to attempt remote login. Logs were captured using the Azure Monitor Agent and 
    forwarded to a Log Analytics Workspace. Microsoft Sentinel was then used to correlate, enrich, and visualise the data on a world attack map.
</p>

<p><strong>System workflow:</strong></p>
<p><strong>VM → Azure Monitor Agent → Log Analytics Workspace → Sentinel → KQL → Attack Map</strong></p>

<hr>

<h2>Benefits of This Project</h2>
<ul>
    <li>Demonstrates hands-on SIEM and SOC skills</li>
    <li>Builds practical experience with Azure security tools</li>
    <li>Shows understanding of log ingestion, correlation, and enrichment</li>
    <li>Provides exposure to KQL and threat analytics</li>
    <li>Offers real attacker data instead of simulated events</li>
    <li>Strong portfolio project for cybersecurity roles</li>
    <li>Shows initiative in studying real-world attack behaviour</li>
</ul>

<hr>

<h2>Tools Used</h2>
<ul>
    <li>Microsoft Azure</li>
    <li>Azure Windows Virtual Machine</li>
    <li>Network Security Group (NSG)</li>
    <li>Log Analytics Workspace</li>
    <li>Azure Monitor Agent</li>
    <li>Microsoft Sentinel</li>
    <li>Kusto Query Language (KQL)</li>
    <li>GeoIP Watchlist (CSV)</li>
    <li>Sentinel Workbook Dashboard</li>
</ul>

<hr>

<h2>How I Built It</h2>

<h3>1. Deployed the Honeypot VM</h3>
<ul>
    <li>Created a Windows VM with a public IP address</li>
    <li>Placed it in a new Azure resource group</li>
    <li>Allowed all inbound traffic in the NSG (Any → Any → Any)</li>
    <li>This exposed the VM to global brute-force login attempts</li>
</ul>

<p><em>(Check VM overview screenshot)</em></p>
<p><em>(Check NSG rules screenshot)</em></p>

<hr>

<h3>2. Collected Security Logs</h3>
<ul>
    <li>Created a Log Analytics Workspace</li>
    <li>Configured a Data Collection Rule to forward Windows Security logs</li>
    <li>The Azure Monitor Agent was automatically installed</li>
    <li>Logs began collecting Event ID 4625 (failed login attempts)</li>
</ul>

<p><em>(Check failed login screenshot)</em></p>

<hr>

<h3>3. Analysed Attack Data Using KQL</h3>

<h4>Query 1: Failed login accounts and IP addresses</h4>
<pre>
SecurityEvent
| where EventID == 4625
| project TimeGenerated, Account, IpAddress
</pre>

<h4>Query 2: Enriched geographic mapping of attacker IPs</h4>
<pre>
let GeoIPDB_FULL = _GetWatchlist("geoip");
SecurityEvent
| where EventID == 4625
| evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network)
| summarize FailureCount = count() by IpAddress, latitude, longitude, cityname, countryname
| project FailureCount, AttackerIp = IpAddress, latitude, longitude, city = cityname, country = countryname
</pre>

<p>This allowed me to correlate attacker IPs with geographical locations and identify global brute-force patterns.</p>

<hr>

<h3>4. Built the Attack Map in Sentinel</h3>
<ul>
    <li>Used Microsoft Sentinel Workbooks</li>
    <li>Visualised enriched data on a world map</li>
    <li>Displayed attacker locations and frequency</li>
    <li>Updated live as new attacks occurred</li>
</ul>

<p><em>(Check attack map screenshot)</em></p>

<hr>

<h2>What I Learned</h2>
<ul>
    <li>How honeypots work in real security environments</li>
    <li>Cloud security fundamentals in Azure</li>
    <li>How attackers perform large-scale brute-force attacks</li>
    <li>Log ingestion pipelines and centralisation</li>
    <li>Writing effective KQL queries</li>
    <li>Using Sentinel for correlation and dashboards</li>
    <li>Understanding IP-to-location enrichment with watchlists</li>
    <li>Importance of monitoring Event ID 4625</li>
</ul>

<hr>

<h2>Conclusion</h2>
<p>
    Building a cloud SOC honeypot gave me practical exposure to how attackers operate in the real world. By combining Azure, 
    Log Analytics, Sentinel, and KQL, I created a functioning mini-SIEM system capable of collecting, enriching, and visualising 
    attack activity. This project strengthened my skills in cloud security, monitoring, and threat analytics.
</p>

</body>
</html>
