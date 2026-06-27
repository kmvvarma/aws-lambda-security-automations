"""
Lambda: IAM Access Key Rotation Enforcer
Scans all IAM users daily. Keys unused or older than the configured threshold
are deactivated (warning at 80 days, deactivate at 90 days).
Sends a summary report via SNS.
"""

import json
import logging
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

iam = boto3.client("iam")
sns = boto3.client("sns")

WARNING_DAYS  = int(os.environ.get("WARNING_DAYS",  "80"))
DEACTIVATE_DAYS = int(os.environ.get("DEACTIVATE_DAYS", "90"))
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"


@dataclass
class KeyAction:
    username: str
    key_id: str
    age_days: int
    last_used_days: int
    action: str   # WARNING | DEACTIVATED | COMPLIANT
    reason: str


def get_key_age_days(create_date) -> int:
    return (datetime.now(timezone.utc) - create_date).days


def get_key_last_used_days(key_id: str) -> int:
    resp = iam.get_access_key_last_used(AccessKeyId=key_id)
    last_used = resp["AccessKeyLastUsed"].get("LastUsedDate")
    if not last_used:
        return 9999   # Never used
    return (datetime.now(timezone.utc) - last_used).days


def process_key(username: str, key: dict) -> KeyAction:
    key_id = key["AccessKeyId"]
    if key["Status"] != "Active":
        return None

    age_days = get_key_age_days(key["CreateDate"])
    last_used_days = get_key_last_used_days(key_id)

    if age_days >= DEACTIVATE_DAYS or last_used_days >= DEACTIVATE_DAYS:
        reason = (
            f"Key age {age_days}d >= {DEACTIVATE_DAYS}d threshold"
            if age_days >= DEACTIVATE_DAYS
            else f"Unused for {last_used_days}d >= {DEACTIVATE_DAYS}d threshold"
        )
        if not DRY_RUN:
            iam.update_access_key(
                UserName=username,
                AccessKeyId=key_id,
                Status="Inactive",
            )
            log.info(f"Deactivated key {key_id} for {username}: {reason}")
        else:
            log.info(f"[DRY RUN] Would deactivate {key_id} for {username}: {reason}")

        return KeyAction(
            username=username, key_id=key_id,
            age_days=age_days, last_used_days=last_used_days,
            action="DRY_RUN_DEACTIVATE" if DRY_RUN else "DEACTIVATED",
            reason=reason,
        )

    elif age_days >= WARNING_DAYS:
        reason = f"Key age {age_days}d >= warning threshold {WARNING_DAYS}d"
        log.warning(f"Key {key_id} for {username} approaching threshold: {reason}")
        return KeyAction(
            username=username, key_id=key_id,
            age_days=age_days, last_used_days=last_used_days,
            action="WARNING", reason=reason,
        )

    return KeyAction(
        username=username, key_id=key_id,
        age_days=age_days, last_used_days=last_used_days,
        action="COMPLIANT", reason="Within policy",
    )


def lambda_handler(event, context):
    log.info("Starting IAM key rotation enforcement...")
    actions: list[KeyAction] = []

    paginator = iam.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page["Users"]:
            username = user["UserName"]
            keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
            for key in keys:
                result = process_key(username, key)
                if result:
                    actions.append(result)

    deactivated = [a for a in actions if "DEACTIVATE" in a.action]
    warnings    = [a for a in actions if a.action == "WARNING"]
    compliant   = [a for a in actions if a.action == "COMPLIANT"]

    summary = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "dry_run": DRY_RUN,
        "thresholds": {"warning_days": WARNING_DAYS, "deactivate_days": DEACTIVATE_DAYS},
        "totals": {
            "deactivated": len(deactivated),
            "warnings":    len(warnings),
            "compliant":   len(compliant),
        },
        "deactivated_keys": [asdict(a) for a in deactivated],
        "warning_keys":     [asdict(a) for a in warnings],
    }

    log.info(f"Summary: {json.dumps(summary['totals'])}")

    if SNS_TOPIC_ARN and (deactivated or warnings):
        lines = [
            f"IAM Key Rotation Report - {datetime.now(timezone.utc).date()}",
            f"Deactivated: {len(deactivated)} | Warnings: {len(warnings)} | Compliant: {len(compliant)}",
            "",
        ]
        if deactivated:
            lines.append("DEACTIVATED:")
            for a in deactivated:
                lines.append(f"  - {a.username} / {a.key_id}: {a.reason}")
        if warnings:
            lines.append("\nWARNINGS (approaching threshold):")
            for a in warnings:
                lines.append(f"  - {a.username} / {a.key_id}: {a.reason}")

        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[Security] IAM Key Rotation: {len(deactivated)} deactivated",
            Message="\n".join(lines),
        )

    return {"statusCode": 200, "body": json.dumps(summary)}
