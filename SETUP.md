# EC2 Fleet Health Monitor — Complete Setup Guide

A GitHub Actions workflow that automatically checks your AWS EC2 fleet
health every day and posts a formatted report to Slack.

---

## What this does

Every day at 9am UTC (and on every push), GitHub Actions:
1. Spins up a fresh Ubuntu VM
2. Runs ec2_health_check.py which calls AWS to check:
   - EC2 instance states (running / stopped / terminated)
   - CloudWatch alarms currently firing
   - Security groups with SSH open to 0.0.0.0/0
3. Calculates a health score: GREEN / AMBER / RED
4. Posts a formatted Slack message with the findings
5. Fails the job (red X in GitHub) if health is RED

---

## STEP 1 — Create a Slack Incoming Webhook

1. Go to https://api.slack.com/apps
2. Click "Create New App" → "From scratch"
3. Name it: "EC2 Health Monitor" → pick your workspace → Create
4. Left sidebar: click "Incoming Webhooks"
5. Toggle "Activate Incoming Webhooks" to ON
6. Click "Add New Webhook to Workspace"
7. Pick a channel (create one called #ec2-alerts) → Allow
8. Copy the Webhook URL — it looks like:
   https://hooks.slack.com/services/T.../B.../...
9. Keep this URL — you'll add it as a GitHub Secret

---

## STEP 2 — Create GitHub repo and add secrets

1. Create a new GitHub repo called: ec2-health-monitor
2. Go to Settings → Secrets and variables → Actions
3. Add these 3 secrets:

   Name: AWS_ACCESS_KEY_ID
   Value: your AWS access key

   Name: AWS_SECRET_ACCESS_KEY
   Value: your AWS secret key

   Name: SLACK_WEBHOOK_URL
   Value: the webhook URL from Step 1

---

## STEP 3 — Push the project files

On your laptop:
```powershell
cd C:\Users\prash\Downloads\ec2-health-monitor
git init
git remote add origin https://github.com/YOUR_USERNAME/ec2-health-monitor.git
git add .
git commit -m "initial commit - EC2 health monitor"
git push origin main
```

The push to main immediately triggers the workflow.
Go to GitHub → Actions tab to watch it run.

---

## STEP 4 — Check it worked

1. Go to GitHub → Actions tab → click the running workflow
2. Click "EC2 Health Check" job
3. Watch each step complete
4. Check your Slack #ec2-alerts channel — you should see a message

If you have no EC2 instances running, the message will say
"No EC2 instances found" — that's fine, the workflow still ran correctly.

---

## STEP 5 — Test with a real EC2 instance

To see the full health report with real data:

```powershell
# Deploy the todoapp EC2 from earlier
cd C:\Users\prash\Downloads\todoapp-infra\to-do-app
venv\Scripts\activate
pulumi up

# Then trigger the health check manually:
# GitHub → Actions → EC2 Fleet Health Monitor → Run workflow
```

You'll see your EC2 instance appear in the Slack report with its
state, IP, instance type, and uptime.

To test the RED alert (stopped instance):
```powershell
# Stop the instance from AWS console
# Then trigger the workflow manually
# Slack message will show RED with the stopped instance highlighted
```

---

## STEP 6 — Test the manual trigger with inputs

1. GitHub → Actions → EC2 Fleet Health Monitor
2. Click "Run workflow"
3. You'll see two input fields:
   - Region: type us-east-1 (or any region you use)
   - Tag filter: type prod (to only check prod-tagged instances)
4. Click "Run workflow"
5. Watch it run and post to Slack

---

## What you can say in an interview

"I built a scheduled GitHub Actions workflow that runs daily health
checks across our EC2 fleet. It uses boto3 to check instance states,
active CloudWatch alarms, and security group misconfigurations. The
results are posted to a Slack channel as a formatted card — green for
healthy, amber for warnings, red for critical issues. The job also
fails with a non-zero exit code when health is RED, which triggers a
GitHub notification on top of the Slack alert. This replaced a manual
morning check that someone had to do every day."

---

## File structure

```
ec2-health-monitor/
├── .github/
│   └── workflows/
│       └── ec2-health-check.yml   ← GitHub Actions workflow
├── scripts/
│   └── ec2_health_check.py        ← Python health check script
├── requirements.txt
└── SETUP.md                       ← this file
```
