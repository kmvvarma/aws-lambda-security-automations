"""
Lambda: Security Group Overly Permissive Rule Remediation
Auto-revokes ingress rules that allow 0.0.0.0/0 on sensitive ports
(SSH:22, RDP:3389, DB ports). Triggered by Security Hub or EventBridge.
"""

import json
import logging
import os
from datetime import datetime, timezone
import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

ec2 = boto3.client("ec2")
sns = boto3.client("sns")

SNS_TOPIC_ARN   = os.environ.get("SNS_TOPIC_ARN", "")
DRY_RUN         = os.environ.get("DRY_RUN", "false").lower() == "true"

# Ports that must NEVER be open to 0.0.0.0/0
BLOCKED_PORTS = {
    22:    "SSH",
    3389:  "RDP",
    3306:  "MySQL",
    5432:  "PostgreSQL",
    1433:  "MSSQL",
    6379:  "Redis",
    27017: "MongoDB",
    9200:  "Elasticsearch",
}

PUBLIC_CIDRS = ["0.0.0.0/0", "::/0"]


def get_sg_from_event(event: dict) -> str | None:
    if "sg_id" in event:
        return event["sg_id"]
    detail = event.get("detail", {})
    findings = detail.get("findings", [])
    if findings:
        resources = findings[0].get("Resources", [])
        for r in resources:
            if r.get("Type") == "AwsEc2SecurityGroup":
                return r.get("Id", "").split("/")[-1]
    return None


def find_violating_rules(sg_id: str) -> list[dict]:
    response = ec2.describe_security_groups(GroupIds=[sg_id])
    if not response["SecurityGroups"]:
        return []

    sg = response["SecurityGroups"][0]
    violations = []

    for rule in sg.get("IpPermissions", []):
        from_port = rule.get("FromPort", 0)
        to_port   = rule.get("ToPort", 65535)

        for blocked_port, service in BLOCKED_PORTS.items():
            if from_port <= blocked_port <= to_port:
                for cidr in rule.get("IpRanges", []):
                    if cidr.get("CidrIp") in PUBLIC_CIDRS:
                        violations.append({
                            "rule": rule,
                            "port": blocked_port,
                            "service": service,
                            "cidr": cidr.get("CidrIp"),
                        })
                for cidr6 in rule.get("Ipv6Ranges", []):
                    if cidr6.get("CidrIpv6") in PUBLIC_CIDRS:
                        violations.append({
                            "rule": rule,
                            "port": blocked_port,
                            "service": service,
                            "cidr": cidr6.get("CidrIpv6"),
                        })

    return violations


def remediate_sg(sg_id: str) -> dict:
    violations = find_violating_rules(sg_id)

    if not violations:
        return {"status": "COMPLIANT", "sg_id": sg_id, "revoked": []}

    revoked = []
    for v in violations:
        log.warning(f"Violating rule in {sg_id}: port {v['port']} ({v['service']}) open to {v['cidr']}")

        if DRY_RUN:
            log.info(f"[DRY RUN] Would revoke port {v['port']} from {v['cidr']} in {sg_id}")
            revoked.append({"port": v["port"], "service": v["service"], "cidr": v["cidr"], "action": "DRY_RUN"})
            continue

        try:
            ec2.revoke_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[v["rule"]],
            )
            log.info(f"✅ Revoked port {v['port']} ({v['service']}) from {v['cidr']} in {sg_id}")
            revoked.append({"port": v["port"], "service": v["service"], "cidr": v["cidr"], "action": "REVOKED"})
        except Exception as e:
            log.error(f"Failed to revoke rule in {sg_id}: {e}")
            revoked.append({"port": v["port"], "service": v["service"], "cidr": v["cidr"], "action": "FAILED", "error": str(e)})

    return {"status": "REMEDIATED" if not DRY_RUN else "DRY_RUN", "sg_id": sg_id, "revoked": revoked}


def lambda_handler(event, context):
    log.info(f"Event: {json.dumps(event)}")

    sg_id = get_sg_from_event(event)
    if not sg_id:
        # Scan all SGs if no specific one provided
        response = ec2.describe_security_groups()
        results = [remediate_sg(sg["GroupId"]) for sg in response["SecurityGroups"]]
    else:
        results = [remediate_sg(sg_id)]

    summary = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "dry_run": DRY_RUN,
        "results": results,
        "remediated": sum(1 for r in results if r["status"] == "REMEDIATED"),
    }

    if SNS_TOPIC_ARN and summary["remediated"] > 0:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[Security] SG Auto-Remediation: {summary['remediated']} groups fixed",
            Message=json.dumps(summary, indent=2),
        )

    return {"statusCode": 200, "body": json.dumps(summary)}
