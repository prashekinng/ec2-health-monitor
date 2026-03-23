#!/usr/bin/env python3
"""
scripts/ec2_health_check.py

Checks the health of your AWS EC2 fleet and posts a summary to Slack.

What it checks:
  1. EC2 instance states  - which are running, stopped, terminated
  2. CloudWatch alarms    - any alarms currently in ALARM state
  3. Security groups      - flags any SG with port 22 open to 0.0.0.0/0
  4. Overall health score - RED / AMBER / GREEN based on findings

Run locally:
  pip install boto3 requests
  export AWS_ACCESS_KEY_ID=...
  export AWS_SECRET_ACCESS_KEY=...
  export AWS_DEFAULT_REGION=us-east-1
  export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
  python scripts/ec2_health_check.py
"""

import boto3
import requests
import json
import os
import sys
from datetime import datetime, timezone


# ── Config ────────────────────────────────────────────────────────────────────
AWS_REGION        = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
# If set, only check instances with this tag key=value e.g. "Environment=prod"
TAG_FILTER_KEY    = os.environ.get("TAG_FILTER_KEY", "")
TAG_FILTER_VALUE  = os.environ.get("TAG_FILTER_VALUE", "")


# ── AWS Clients ───────────────────────────────────────────────────────────────
ec2_client = boto3.client("ec2", region_name=AWS_REGION)
cw_client  = boto3.client("cloudwatch", region_name=AWS_REGION)


def get_ec2_instances():
    """
    Fetches all EC2 instances in the account.
    If TAG_FILTER_KEY is set, only returns instances with that tag.
    Returns a list of dicts with the fields we care about.
    """
    filters = []
    if TAG_FILTER_KEY and TAG_FILTER_VALUE:
        filters.append({
            "Name": f"tag:{TAG_FILTER_KEY}",
            "Values": [TAG_FILTER_VALUE]
        })

    response = ec2_client.describe_instances(Filters=filters)

    instances = []
    for reservation in response["Reservations"]:
        for inst in reservation["Instances"]:
            # Get the Name tag if it exists
            name = "unnamed"
            for tag in inst.get("Tags", []):
                if tag["Key"] == "Name":
                    name = tag["Value"]
                    break

            # Calculate how long the instance has been in its current state
            launch_time = inst.get("LaunchTime")
            if launch_time:
                age_hours = (datetime.now(timezone.utc) - launch_time).total_seconds() / 3600
            else:
                age_hours = 0

            instances.append({
                "id":            inst["InstanceId"],
                "name":          name,
                "state":         inst["State"]["Name"],  # running, stopped, terminated etc.
                "type":          inst.get("InstanceType", "unknown"),
                "az":            inst.get("Placement", {}).get("AvailabilityZone", "unknown"),
                "public_ip":     inst.get("PublicIpAddress", "none"),
                "private_ip":    inst.get("PrivateIpAddress", "none"),
                "launch_time":   launch_time.strftime("%Y-%m-%d %H:%M UTC") if launch_time else "unknown",
                "age_hours":     round(age_hours, 1),
                "sg_ids":        [sg["GroupId"] for sg in inst.get("SecurityGroups", [])],
            })

    return instances


def get_cloudwatch_alarms():
    """
    Fetches all CloudWatch alarms currently in ALARM state.
    These are the ones actively firing — not OK or INSUFFICIENT_DATA.
    """
    response = cw_client.describe_alarms(StateValue="ALARM")
    alarms = []
    for alarm in response["MetricAlarms"]:
        alarms.append({
            "name":        alarm["AlarmName"],
            "metric":      alarm.get("MetricName", "unknown"),
            "namespace":   alarm.get("Namespace", "unknown"),
            "description": alarm.get("AlarmDescription", "no description"),
            "updated":     alarm["StateUpdatedTimestamp"].strftime("%Y-%m-%d %H:%M UTC"),
        })
    return alarms


def check_security_groups(instance_sg_ids):
    """
    Checks if any security groups attached to our instances
    have port 22 (SSH) open to 0.0.0.0/0 (the entire internet).

    This is a security misconfiguration — SSH should only be open
    to specific IPs (your office, VPN range etc.).

    Returns a list of flagged SG IDs with details.
    """
    if not instance_sg_ids:
        return []

    # Deduplicate SG IDs across all instances
    unique_sg_ids = list(set(instance_sg_ids))

    response = ec2_client.describe_security_groups(GroupIds=unique_sg_ids)
    flagged = []

    for sg in response["SecurityGroups"]:
        for rule in sg.get("IpPermissions", []):
            # Check if port 22 is open
            from_port = rule.get("FromPort", 0)
            to_port   = rule.get("ToPort", 0)
            if not (from_port <= 22 <= to_port):
                continue

            # Check if open to 0.0.0.0/0 (all IPv4)
            for ip_range in rule.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    flagged.append({
                        "sg_id":   sg["GroupId"],
                        "sg_name": sg.get("GroupName", "unknown"),
                        "issue":   "Port 22 (SSH) open to 0.0.0.0/0",
                    })

    return flagged


def calculate_health_score(instances, alarms, flagged_sgs):
    """
    Calculates an overall health status:
      GREEN  - everything looks good
      AMBER  - some issues but nothing critical
      RED    - critical issues (stopped instances or active alarms)
    """
    stopped    = [i for i in instances if i["state"] == "stopped"]
    terminated = [i for i in instances if i["state"] == "terminated"]
    running    = [i for i in instances if i["state"] == "running"]

    if alarms or stopped:
        return "RED"
    elif flagged_sgs:
        return "AMBER"
    else:
        return "GREEN"


def build_slack_message(instances, alarms, flagged_sgs, health):
    """
    Builds a Slack Block Kit message.
    Block Kit is Slack's rich message format — cards with sections,
    dividers, and formatted text. Much cleaner than plain text.

    The message structure:
      - Header with health status emoji
      - EC2 summary (counts by state)
      - Stopped instances list (if any)
      - Active CloudWatch alarms (if any)
      - Security group findings (if any)
      - Footer with timestamp and region
    """
    now       = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    running   = [i for i in instances if i["state"] == "running"]
    stopped   = [i for i in instances if i["state"] == "stopped"]
    other     = [i for i in instances if i["state"] not in ("running", "stopped", "terminated")]

    # Health emoji and color
    if health == "RED":
        emoji  = ":red_circle:"
        color  = "#E74C3C"
        status = "ACTION REQUIRED"
    elif health == "AMBER":
        emoji  = ":large_yellow_circle:"
        color  = "#F39C12"
        status = "REVIEW NEEDED"
    else:
        emoji  = ":large_green_circle:"
        color  = "#2ECC71"
        status = "ALL HEALTHY"

    blocks = [
        # Header
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{emoji} EC2 Fleet Health Report - {status}"
            }
        },
        {"type": "divider"},

        # Summary counts
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Region*\n{AWS_REGION}"},
                {"type": "mrkdwn", "text": f"*Checked at*\n{now}"},
                {"type": "mrkdwn", "text": f"*:white_check_mark: Running*\n{len(running)} instance(s)"},
                {"type": "mrkdwn", "text": f"*:x: Stopped*\n{len(stopped)} instance(s)"},
                {"type": "mrkdwn", "text": f"*:bell: Active Alarms*\n{len(alarms)}"},
                {"type": "mrkdwn", "text": f"*:warning: SG Findings*\n{len(flagged_sgs)}"},
            ]
        },
    ]

    # Stopped instances detail
    if stopped:
        blocks.append({"type": "divider"})
        stopped_text = "*:x: Stopped Instances (need attention):*\n"
        for inst in stopped:
            stopped_text += f"  • `{inst['id']}` ({inst['name']}) — {inst['type']} — stopped\n"
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": stopped_text}
        })

    # Active CloudWatch alarms
    if alarms:
        blocks.append({"type": "divider"})
        alarm_text = "*:bell: Active CloudWatch Alarms:*\n"
        for alarm in alarms:
            alarm_text += f"  • `{alarm['name']}` — {alarm['metric']} — since {alarm['updated']}\n"
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": alarm_text}
        })

    # Security group findings
    if flagged_sgs:
        blocks.append({"type": "divider"})
        sg_text = "*:warning: Security Group Findings:*\n"
        for sg in flagged_sgs:
            sg_text += f"  • `{sg['sg_id']}` ({sg['sg_name']}) — {sg['issue']}\n"
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": sg_text}
        })

    # Running instances list (always show)
    if running:
        blocks.append({"type": "divider"})
        run_text = "*:white_check_mark: Running Instances:*\n"
        for inst in running:
            run_text += f"  • `{inst['id']}` ({inst['name']}) — {inst['type']} — {inst['public_ip']} — up {inst['age_hours']}h\n"
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": run_text}
        })

    # No instances at all
    if not instances:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": ":information_source: No EC2 instances found in this region/filter."}
        })

    # Footer
    blocks.append({"type": "divider"})
    blocks.append({
        "type": "context",
        "elements": [{"type": "mrkdwn", "text": f"Automated health check | Region: {AWS_REGION} | Run by GitHub Actions"}]
    })

    return {
        "attachments": [{
            "color": color,
            "blocks": blocks
        }]
    }


def post_to_slack(message):
    """
    Posts the message to Slack via the incoming webhook URL.
    The webhook URL is stored as a GitHub Secret — never in code.
    """
    if not SLACK_WEBHOOK_URL:
        print("WARNING: SLACK_WEBHOOK_URL not set. Printing message instead.")
        print(json.dumps(message, indent=2))
        return

    response = requests.post(
        SLACK_WEBHOOK_URL,
        data=json.dumps(message),
        headers={"Content-Type": "application/json"}
    )

    if response.status_code == 200:
        print("Slack notification sent successfully.")
    else:
        print(f"ERROR: Slack returned {response.status_code}: {response.text}")
        sys.exit(1)


def print_summary(instances, alarms, flagged_sgs, health):
    """Prints a plain-text summary to the GitHub Actions log."""
    print("\n" + "="*60)
    print(f"EC2 FLEET HEALTH REPORT — {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print("="*60)
    print(f"Region:          {AWS_REGION}")
    print(f"Total instances: {len(instances)}")
    print(f"Running:         {len([i for i in instances if i['state'] == 'running'])}")
    print(f"Stopped:         {len([i for i in instances if i['state'] == 'stopped'])}")
    print(f"Active alarms:   {len(alarms)}")
    print(f"SG findings:     {len(flagged_sgs)}")
    print(f"Health status:   {health}")
    print("="*60)

    if instances:
        print("\nINSTANCES:")
        for i in instances:
            print(f"  {i['state'].upper():12} {i['id']:20} {i['name']:25} {i['type']:12} {i['public_ip']}")

    if alarms:
        print("\nACTIVE ALARMS:")
        for a in alarms:
            print(f"  {a['name']} — {a['metric']}")

    if flagged_sgs:
        print("\nSECURITY FINDINGS:")
        for sg in flagged_sgs:
            print(f"  {sg['sg_id']} ({sg['sg_name']}) — {sg['issue']}")

    print()


def main():
    print("Starting EC2 fleet health check...")

    # 1. Get all EC2 instances
    print("Fetching EC2 instances...")
    instances = get_ec2_instances()
    print(f"Found {len(instances)} instances.")

    # 2. Get active CloudWatch alarms
    print("Checking CloudWatch alarms...")
    alarms = get_cloudwatch_alarms()
    print(f"Found {len(alarms)} active alarms.")

    # 3. Check security groups for SSH open to world
    print("Auditing security groups...")
    all_sg_ids = []
    for inst in instances:
        all_sg_ids.extend(inst["sg_ids"])
    flagged_sgs = check_security_groups(all_sg_ids)
    print(f"Found {len(flagged_sgs)} security group findings.")

    # 4. Calculate health score
    health = calculate_health_score(instances, alarms, flagged_sgs)

    # 5. Print summary to Actions log
    print_summary(instances, alarms, flagged_sgs, health)

    # 6. Build and send Slack message
    print("Sending Slack notification...")
    message = build_slack_message(instances, alarms, flagged_sgs, health)
    post_to_slack(message)

    # 7. Exit with error code if health is RED
    # This makes the GitHub Actions job show as FAILED when there are issues
    # so you get a GitHub notification on top of the Slack alert.
    if health == "RED":
        print("Health status is RED — exiting with error code.")
        sys.exit(1)

    print("Health check complete.")


if __name__ == "__main__":
    main()
