"""
Lambda: S3 Public Access Auto-Remediation
Triggered by Security Hub findings or EventBridge when a bucket
loses its public access block. Automatically re-enables all 4 settings
and notifies via SNS.
"""

import json
import logging
import os
import boto3
from datetime import datetime, timezone

log = logging.getLogger()
log.setLevel(logging.INFO)

s3 = boto3.client("s3")
sns = boto3.client("sns")
securityhub = boto3.client("securityhub")

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"


def get_bucket_from_event(event: dict) -> str | None:
    """Extract bucket name from Security Hub finding or direct invocation."""
    # Direct invocation
    if "bucket_name" in event:
        return event["bucket_name"]

    # Security Hub finding via EventBridge
    detail = event.get("detail", {})
    findings = detail.get("findings", [])
    if findings:
        resources = findings[0].get("Resources", [])
        for r in resources:
            if r.get("Type") == "AwsS3Bucket":
                arn = r.get("Id", "")
                return arn.split(":::")[-1] if ":::" in arn else None

    # Config rule invocation
    invoking_event = event.get("invokingEvent")
    if invoking_event:
        config_event = json.loads(invoking_event)
        item = config_event.get("configurationItem", {})
        if item.get("resourceType") == "AWS::S3::Bucket":
            return item.get("resourceName")

    return None


def get_current_config(bucket_name: str) -> dict:
    try:
        response = s3.get_public_access_block(Bucket=bucket_name)
        return response["PublicAccessBlockConfiguration"]
    except s3.exceptions.NoSuchPublicAccessBlockConfiguration:
        return {}
    except Exception as e:
        log.error(f"Could not get public access block for {bucket_name}: {e}")
        return {}


def remediate_bucket(bucket_name: str) -> dict:
    current = get_current_config(bucket_name)
    log.info(f"Current config for {bucket_name}: {current}")

    desired = {
        "BlockPublicAcls":       True,
        "IgnorePublicAcls":      True,
        "BlockPublicPolicy":     True,
        "RestrictPublicBuckets": True,
    }

    needs_remediation = any(not current.get(k, False) for k in desired)

    if not needs_remediation:
        log.info(f"Bucket {bucket_name} already compliant, no action needed.")
        return {"status": "ALREADY_COMPLIANT", "bucket": bucket_name}

    if DRY_RUN:
        log.info(f"[DRY RUN] Would apply public access block to {bucket_name}")
        return {"status": "DRY_RUN", "bucket": bucket_name, "would_apply": desired}

    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration=desired,
    )
    log.info(f"✅ Applied public access block to {bucket_name}")

    # Tag bucket to indicate auto-remediation
    try:
        existing = s3.get_bucket_tagging(Bucket=bucket_name).get("TagSet", [])
        existing_map = {t["Key"]: t["Value"] for t in existing}
        existing_map["AutoRemediated"] = "true"
        existing_map["RemediatedAt"] = datetime.now(timezone.utc).isoformat()
        s3.put_bucket_tagging(
            Bucket=bucket_name,
            Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in existing_map.items()]}
        )
    except Exception as e:
        log.warning(f"Could not tag bucket {bucket_name}: {e}")

    return {"status": "REMEDIATED", "bucket": bucket_name, "applied": desired}


def notify(result: dict):
    if not SNS_TOPIC_ARN:
        return
    message = {
        "subject": f"S3 Auto-Remediation: {result['bucket']}",
        "status": result["status"],
        "bucket": result["bucket"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dry_run": DRY_RUN,
    }
    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=f"[Security] S3 Public Access Remediated: {result['bucket']}",
        Message=json.dumps(message, indent=2),
    )


def lambda_handler(event, context):
    log.info(f"Event: {json.dumps(event)}")

    bucket_name = get_bucket_from_event(event)
    if not bucket_name:
        log.error("Could not determine bucket name from event")
        return {"statusCode": 400, "body": "Could not determine bucket name"}

    try:
        result = remediate_bucket(bucket_name)
        notify(result)
        log.info(f"Result: {result}")
        return {"statusCode": 200, "body": json.dumps(result)}
    except Exception as e:
        log.error(f"Remediation failed for {bucket_name}: {e}")
        raise
