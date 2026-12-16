"""
Bootstrap (or tear down) a small, cheap AI-SPM test environment in YOUR OWN AWS account.

    python scripts/aws_bootstrap_test_account.py --profile truvan-aws            # create
    python scripts/aws_bootstrap_test_account.py --profile truvan-aws --teardown # remove everything it created

Creates (all tagged project=aispm-test, region us-east-1 unless --region):
  - Budget `aispm-monthly-10usd` ($10/month; alerts only, AWS Budgets cannot hard-stop spend)
  - Read-only role `AISPMReader` (trusts only the calling IAM principal, REQUIRES ExternalId; no s3:GetObject, no secrets access)
  - CloudTrail trail + private S3 bucket (first management-event trail is free)
  - Bedrock invocation logging -> CloudWatch log group (no model access or invocations needed; metadata/text only)
  - A test Lambda with LLM-style env var NAMES and dummy values (never calls out), plus its execution role
No SageMaker endpoints, no GuardDuty, no NAT gateways, nothing that bills by the hour. Writes AWS_ROLE_ARN / AWS_EXTERNAL_ID to .env.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import secrets
import time
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

TAGS = [{"Key": "project", "Value": "aispm-test"}]
ROOT = Path(__file__).resolve().parents[1]
READER_INLINE = {"Version": "2012-10-17", "Statement": [{"Sid": "AIReadOnly", "Effect": "Allow", "Action": [
    "bedrock:Get*", "bedrock:List*", "bedrock-agentcore:Get*", "bedrock-agentcore:List*", "sagemaker:List*", "sagemaker:Describe*", "sagemaker:Search", "sagemaker:QueryLineage",
    "cloudwatch:GetMetricData", "cloudwatch:ListMetrics", "logs:Describe*", "logs:FilterLogEvents", "logs:StartQuery", "logs:GetQueryResults", "logs:StopQuery", "logs:ListTagsForResource",
    "cloudtrail:LookupEvents", "cloudtrail:Describe*", "cloudtrail:GetTrailStatus", "organizations:ListAccounts", "organizations:DescribeOrganization",
    "qbusiness:List*", "qbusiness:Get*", "sso:ListInstances", "aws-marketplace:SearchAgreements", "agreement:SearchAgreements",
    "route53resolver:List*", "route53resolver:Get*", "network-firewall:List*", "network-firewall:Describe*", "wafv2:List*", "wafv2:GetWebACL",
    "guardduty:List*", "guardduty:Get*", "ec2:Describe*", "lambda:List*", "lambda:GetFunctionConfiguration", "lambda:GetFunction", "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
    "comprehend:List*", "comprehend:Describe*", "rekognition:Describe*", "rekognition:List*", "textract:List*", "textract:Get*", "transcribe:List*", "translate:List*", "polly:List*", "lex:List*", "lex:Describe*", "kendra:List*", "kendra:Describe*", "personalize:List*", "personalize:Describe*", "frauddetector:Get*", "frauddetector:Describe*"],
    "Resource": "*"}]}
READER_MANAGED = ["arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"]


def _ok(fn, *a, **k):
    try:
        return fn(*a, **k)
    except ClientError as e:
        if e.response["Error"]["Code"] in ("EntityAlreadyExists", "BucketAlreadyOwnedByYou", "TrailAlreadyExistsException", "ResourceConflictException", "ResourceAlreadyExistsException", "DuplicateRecordException"):
            return None
        raise


def set_env(updates: dict[str, str]) -> None:
    p = ROOT / ".env"
    text = p.read_text(encoding="utf-8") if p.exists() else ""
    for k, v in updates.items():
        if re.search(rf"^{k}=.*$", text, re.M):
            text = re.sub(rf"^{k}=.*$", f"{k}={v}", text, flags=re.M)
        else:
            text += f"\n{k}={v}"
    p.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")


def create(s: boto3.Session, region: str) -> None:
    acct = s.client("sts").get_caller_identity()
    me, a = acct["Arn"], acct["Account"]
    iam, lam, logs = s.client("iam"), s.client("lambda", region_name=region), s.client("logs", region_name=region)
    bucket, trail, lg = f"aispm-test-trail-{a}", "aispm-test-trail", "/aws/bedrock/aispm-invocations"

    _ok(s.client("budgets").create_budget, AccountId=a, Budget={"BudgetName": "aispm-monthly-10usd", "BudgetLimit": {"Amount": "10", "Unit": "USD"}, "TimeUnit": "MONTHLY", "BudgetType": "COST"})
    print("budget aispm-monthly-10usd: ok")

    ext = secrets.token_urlsafe(24)
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": me}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": ext}}}]}
    if _ok(iam.create_role, RoleName="AISPMReader", AssumeRolePolicyDocument=json.dumps(trust), Tags=TAGS, MaxSessionDuration=3600, Description="AI-SPM read-only discovery") is None:
        iam.update_assume_role_policy(RoleName="AISPMReader", PolicyDocument=json.dumps(trust))  # re-key on re-run
    for arn in READER_MANAGED:
        iam.attach_role_policy(RoleName="AISPMReader", PolicyArn=arn)
    iam.put_role_policy(RoleName="AISPMReader", PolicyName="aispm-ai-readonly", PolicyDocument=json.dumps(READER_INLINE))
    role_arn = f"arn:aws:iam::{a}:role/AISPMReader"
    set_env({"AWS_ROLE_ARN": role_arn, "AWS_EXTERNAL_ID": ext})
    print("role AISPMReader: ok (ExternalId written to .env, not printed)")

    s3 = s.client("s3", region_name=region)
    _ok(s3.create_bucket, Bucket=bucket)
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": TAGS})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "Acl", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Sid": "Write", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{a}/*", "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}}]}))
    ct = s.client("cloudtrail", region_name=region)
    _ok(ct.create_trail, Name=trail, S3BucketName=bucket, IsMultiRegionTrail=False, EnableLogFileValidation=True, TagsList=TAGS)
    ct.start_logging(Name=trail)
    print(f"cloudtrail {trail} + bucket: ok")

    _ok(logs.create_log_group, logGroupName=lg, tags={"project": "aispm-test"})
    logs.put_retention_policy(logGroupName=lg, retentionInDays=7)
    brole_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": a}}}]}
    _ok(iam.create_role, RoleName="aispm-bedrock-logging", AssumeRolePolicyDocument=json.dumps(brole_trust), Tags=TAGS)
    iam.put_role_policy(RoleName="aispm-bedrock-logging", PolicyName="logs", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": f"arn:aws:logs:{region}:{a}:log-group:{lg}:*"}]}))
    lrole_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    _ok(iam.create_role, RoleName="aispm-test-lambda-role", AssumeRolePolicyDocument=json.dumps(lrole_trust), Tags=TAGS)
    iam.attach_role_policy(RoleName="aispm-test-lambda-role", PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    time.sleep(12)  # IAM propagation

    for attempt in range(5):
        try:
            s.client("bedrock", region_name=region).put_model_invocation_logging_configuration(loggingConfig={"cloudWatchConfig": {"logGroupName": lg, "roleArn": f"arn:aws:iam::{a}:role/aispm-bedrock-logging"}, "textDataDeliveryEnabled": True, "imageDataDeliveryEnabled": False, "embeddingDataDeliveryEnabled": False})
            break
        except ClientError as e:
            if attempt == 4:
                raise
            time.sleep(6)
    print("bedrock invocation logging: ok")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", "def handler(event, context):\n    return {'ok': True}  # test fixture: never calls any LLM\n")
    fn = "aispm-test-llm-proxy"
    kw = dict(Runtime="python3.12", Role=f"arn:aws:iam::{a}:role/aispm-test-lambda-role", Handler="index.handler", Code={"ZipFile": buf.getvalue()}, Timeout=3, MemorySize=128,
              Environment={"Variables": {"OPENAI_API_KEY": "dummy-not-a-real-key", "LLM_ENDPOINT": "https://api.openai.com/v1", "MODEL_ID": "gpt-4o"}}, Tags={"project": "aispm-test"})
    for attempt in range(5):
        try:
            if _ok(lam.create_function, FunctionName=fn, **kw) is None:
                lam.update_function_configuration(FunctionName=fn, Environment=kw["Environment"])
            break
        except ClientError as e:
            if attempt == 4 or "cannot be assumed" not in str(e):
                raise
            time.sleep(6)
    print(f"lambda {fn}: ok")


def teardown(s: boto3.Session, region: str) -> None:
    a = s.client("sts").get_caller_identity()["Account"]
    iam, bucket = s.client("iam"), f"aispm-test-trail-{a}"
    def q(fn, *x, **k):
        try:
            fn(*x, **k)
        except ClientError as e:
            print("  skip:", e.response["Error"]["Code"])
    q(s.client("lambda", region_name=region).delete_function, FunctionName="aispm-test-llm-proxy")
    q(s.client("bedrock", region_name=region).delete_model_invocation_logging_configuration)
    q(s.client("logs", region_name=region).delete_log_group, logGroupName="/aws/bedrock/aispm-invocations")
    q(s.client("cloudtrail", region_name=region).delete_trail, Name="aispm-test-trail")
    s3 = s.resource("s3", region_name=region)
    try:
        s3.Bucket(bucket).objects.all().delete(); s3.Bucket(bucket).delete()
    except ClientError as e:
        print("  skip:", e.response["Error"]["Code"])
    for role, pols in (("AISPMReader", READER_MANAGED), ("aispm-bedrock-logging", []), ("aispm-test-lambda-role", ["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"])):
        try:
            for p in pols: iam.detach_role_policy(RoleName=role, PolicyArn=p)
            for n in iam.list_role_policies(RoleName=role)["PolicyNames"]: iam.delete_role_policy(RoleName=role, PolicyName=n)
            iam.delete_role(RoleName=role)
        except ClientError as e:
            print("  skip:", role, e.response["Error"]["Code"])
    q(s.client("budgets").delete_budget, AccountId=a, BudgetName="aispm-monthly-10usd")
    set_env({"AWS_ROLE_ARN": "", "AWS_EXTERNAL_ID": ""})
    print("teardown complete")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--teardown", action="store_true")
    ns = ap.parse_args()
    sess = boto3.Session(profile_name=ns.profile, region_name=ns.region)
    (teardown if ns.teardown else create)(sess, ns.region)
