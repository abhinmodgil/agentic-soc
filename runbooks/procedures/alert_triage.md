# Alert Triage Runbook

## Purpose
This runbook provides the step-by-step procedure for triaging incoming security alerts. Follow each step in order. Do not skip steps.

## Step 1: Read and Understand the Alert
- Read the raw alert carefully, including ALL fields
- Identify the alert source (Wazuh rule ID, rule description, rule level)
- Understand what the rule is designed to detect
- Note the timestamp, source agent, and affected system

## Step 2: Review Extracted Entities
- Review all entities extracted from the alert: IPs, domains, hashes, users, hosts, processes
- Note any encoded or obfuscated values and their decoded content
- Understand the relationships: who did what, on which system, connecting to where

## Step 3: Evaluate Enrichment Data
- Check threat intelligence results (MISP): Are any IOCs associated with known campaigns or threat actors?
- Check geographic data: Are external IPs from expected or unexpected locations?
- Check reputation scores: Are any entities flagged as malicious?
- Check Wazuh history: Has this entity triggered alerts before? How often?
- Check Active Directory data: What is the user's role? Do they have admin privileges?

## Step 4: Compare Against Behavior Baselines
- If baseline data is available, compare current activity against normal patterns
- Check: Is the login time normal for this user?
- Check: Is the source IP/location normal for this user?
- Check: Is this process normally run by this user or on this host?
- Check: Is this alert volume normal for this host?
- Any significant deviation from baseline increases suspicion

## Step 5: Check for Known False Positive Patterns
- Is this a known noisy rule that frequently fires on benign activity?
- Is the activity consistent with legitimate administrative tasks?
- Is the user/host known to perform this type of activity routinely?
- Is there a change management ticket or maintenance window that explains this activity?

## Step 6: Map to MITRE ATT&CK
- Identify which MITRE ATT&CK techniques are represented in this alert
- Consider the tactic (WHY the attacker does it) and technique (HOW they do it)
- If multiple techniques are present, consider whether they form a coherent attack chain

## Step 7: Assess Confidence Level
- HIGH confidence: Strong, unambiguous evidence supporting your verdict (multiple corroborating signals)
- MEDIUM confidence: Reasonable evidence but some ambiguity or missing context
- LOW confidence: Limited evidence, could go either way, needs more investigation

## Step 8: Make Your Verdict
Based on all the above steps:
- **TRUE_POSITIVE**: Clear indicators of malicious or unauthorized activity
- **FALSE_POSITIVE**: Confirmed benign activity, explainable by normal operations
- **SUSPICIOUS**: Cannot determine with confidence, requires deeper investigation

## Step 9: Determine Escalation
- FALSE_POSITIVE with HIGH confidence → CLOSE the alert, document reasoning
- TRUE_POSITIVE or SUSPICIOUS → INVESTIGATE_FURTHER by Tier 2
- TRUE_POSITIVE with HIGH confidence and critical severity → ESCALATE_IMMEDIATELY

## Step 10: Document Your Analysis
- Clearly state your verdict, confidence, and reasoning
- List all evidence that supports your decision
- Identify gaps in information that would improve the analysis
- Recommend specific next steps for the next analyst
