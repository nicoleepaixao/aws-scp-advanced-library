"""What each SCP blocks and what it must keep working."""
from scp_eval import is_denied, load

ADMIN = "arn:aws:iam::111122223333:role/OrganizationAccountAccessRole"
DEV = "arn:aws:iam::111122223333:role/developer"
ROOT_USER = "arn:aws:iam::111122223333:root"
INSTANCE = "arn:aws:ec2:us-east-1:111122223333:instance/*"
VOLUME = "arn:aws:ec2:us-east-1:111122223333:volume/*"
GOOD_TAGS = {"aws:RequestTag/owner": "nicole", "aws:RequestTag/cost-center": "platform",
             "aws:RequestTag/environment": "prod"}


# region-restriction
REGION = load("region-restriction/deny-non-approved-regions.json")


def test_region_blocks_unapproved_region():
    assert is_denied(REGION, "ec2:RunInstances", context={
        "aws:RequestedRegion": "eu-west-1", "aws:PrincipalArn": DEV})


def test_region_allows_approved_regions():
    for region in ("us-east-1", "sa-east-1"):
        assert not is_denied(REGION, "ec2:RunInstances", context={
            "aws:RequestedRegion": region, "aws:PrincipalArn": DEV})


def test_region_keeps_global_services_working():
    for action in ("iam:CreateRole", "sts:AssumeRole", "route53:ChangeResourceRecordSets",
                   "cloudfront:CreateDistribution", "support:DescribeCases"):
        assert not is_denied(REGION, action, context={
            "aws:RequestedRegion": "us-east-1", "aws:PrincipalArn": DEV})
        assert not is_denied(REGION, action, context={
            "aws:RequestedRegion": "eu-west-1", "aws:PrincipalArn": DEV})


def test_region_admin_role_is_exempt():
    assert not is_denied(REGION, "ec2:RunInstances", context={
        "aws:RequestedRegion": "eu-west-1", "aws:PrincipalArn": ADMIN})


# iam-lockdown
IAM = load("iam-lockdown/iam-lockdown.json")


def test_iam_blocks_users_and_access_keys():
    for action in ("iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile"):
        assert is_denied(IAM, action, context={"aws:PrincipalArn": DEV})
        assert not is_denied(IAM, action, context={"aws:PrincipalArn": ADMIN})


def test_iam_protects_platform_roles_only():
    protected = "arn:aws:iam::111122223333:role/OrganizationAccountAccessRole"
    app_role = "arn:aws:iam::111122223333:role/my-app"
    assert is_denied(IAM, "iam:AttachRolePolicy", protected, {"aws:PrincipalArn": DEV})
    assert not is_denied(IAM, "iam:AttachRolePolicy", app_role, {"aws:PrincipalArn": DEV})


def test_iam_protects_security_baseline():
    for action in ("cloudtrail:StopLogging", "guardduty:DeleteDetector",
                   "config:StopConfigurationRecorder", "securityhub:DisableSecurityHub"):
        assert is_denied(IAM, action, context={"aws:PrincipalArn": DEV})
    assert not is_denied(IAM, "cloudtrail:LookupEvents", context={"aws:PrincipalArn": DEV})


def test_iam_no_one_leaves_the_organization():
    assert is_denied(IAM, "organizations:LeaveOrganization", context={"aws:PrincipalArn": ADMIN})


def test_iam_blocks_root_user_in_member_accounts():
    assert is_denied(IAM, "s3:ListAllMyBuckets", context={"aws:PrincipalArn": ROOT_USER})
    assert not is_denied(IAM, "s3:ListAllMyBuckets", context={"aws:PrincipalArn": DEV})


# require-encryption
ENC = load("require-encryption/require-encryption.json")


def test_encryption_blocks_s3_without_tls():
    assert is_denied(ENC, "s3:GetObject", context={"aws:SecureTransport": "false"})
    assert not is_denied(ENC, "s3:GetObject", context={"aws:SecureTransport": "true"})


def test_encryption_s3_put_object_headers():
    tls = {"aws:SecureTransport": "true"}
    assert not is_denied(ENC, "s3:PutObject", context=tls)  # bucket default encryption
    assert not is_denied(ENC, "s3:PutObject", context={**tls, "s3:x-amz-server-side-encryption": "aws:kms"})
    assert is_denied(ENC, "s3:PutObject", context={**tls, "s3:x-amz-server-side-encryption": "none"})


def test_encryption_blocks_unencrypted_storage():
    assert is_denied(ENC, "ec2:CreateVolume", context={"ec2:Encrypted": "false"})
    assert not is_denied(ENC, "ec2:CreateVolume", context={"ec2:Encrypted": "true"})
    assert is_denied(ENC, "rds:CreateDBInstance", context={"rds:StorageEncrypted": "false"})
    assert not is_denied(ENC, "rds:CreateDBCluster", context={"rds:StorageEncrypted": "true"})
    assert is_denied(ENC, "elasticfilesystem:CreateFileSystem",
                     context={"elasticfilesystem:Encrypted": "false"})


def test_encryption_default_ebs_encryption_is_protected():
    assert is_denied(ENC, "ec2:DisableEbsEncryptionByDefault", context={"aws:PrincipalArn": DEV})
    assert not is_denied(ENC, "ec2:DisableEbsEncryptionByDefault", context={"aws:PrincipalArn": ADMIN})


# tag-enforcement
TAGS = load("tag-enforcement/require-tags.json")


def test_tags_allow_create_with_all_tags():
    assert not is_denied(TAGS, "ec2:RunInstances", INSTANCE, GOOD_TAGS)
    assert not is_denied(TAGS, "ec2:RunInstances", VOLUME, GOOD_TAGS)


def test_tags_block_missing_or_invalid_tags():
    for missing in GOOD_TAGS:
        context = {k: v for k, v in GOOD_TAGS.items() if k != missing}
        assert is_denied(TAGS, "ec2:RunInstances", INSTANCE, context), missing
    assert is_denied(TAGS, "ec2:RunInstances", INSTANCE,
                     {**GOOD_TAGS, "aws:RequestTag/environment": "test"})


def test_tags_only_apply_to_tagged_resource_types():
    subnet = "arn:aws:ec2:us-east-1:111122223333:subnet/*"
    assert not is_denied(TAGS, "ec2:RunInstances", subnet, {})


def test_tags_cannot_be_removed():
    assert is_denied(TAGS, "ec2:DeleteTags", context={"aws:TagKeys": ["owner"], "aws:PrincipalArn": DEV})
    assert not is_denied(TAGS, "ec2:DeleteTags", context={"aws:TagKeys": ["team"], "aws:PrincipalArn": DEV})


# imdsv2-enforcement
IMDS = load("imdsv2-enforcement/enforce-imdsv2.json")


def test_imdsv2_required():
    ok = {"ec2:MetadataHttpTokens": "required", "ec2:MetadataHttpPutResponseHopLimit": "2"}
    assert not is_denied(IMDS, "ec2:RunInstances", INSTANCE, ok)
    assert is_denied(IMDS, "ec2:RunInstances", INSTANCE, {**ok, "ec2:MetadataHttpTokens": "optional"})
    assert is_denied(IMDS, "ec2:RunInstances", INSTANCE, {**ok, "ec2:MetadataHttpPutResponseHopLimit": "3"})


# geo-restriction
GEO = load("geo-restriction/deny-access-from-non-allowed-countries.json")
ALLOWED_IP = GEO["Statement"][0]["Condition"]["NotIpAddress"]["aws:SourceIp"][0].split("/")[0]


def test_geo_blocks_unknown_country_ip():
    assert is_denied(GEO, "s3:ListBucket", context={
        "aws:SourceIp": "203.0.113.10", "aws:ViaAWSService": "false"})


def test_geo_allows_listed_ip_service_calls_and_vpc_endpoints():
    assert not is_denied(GEO, "s3:ListBucket", context={"aws:SourceIp": ALLOWED_IP})
    assert not is_denied(GEO, "s3:ListBucket", context={
        "aws:SourceIp": "203.0.113.10", "aws:ViaAWSService": "true"})
    assert not is_denied(GEO, "s3:ListBucket", context={
        "aws:SourceIp": "203.0.113.10", "aws:SourceVpce": "vpce-0abc"})


# s3-public-access
S3PUB = load("s3-public-access/protect-s3-public-access.json")


def test_s3_account_block_public_access_is_protected():
    assert is_denied(S3PUB, "s3:PutAccountPublicAccessBlock", context={"aws:PrincipalArn": DEV})
    assert not is_denied(S3PUB, "s3:PutAccountPublicAccessBlock", context={"aws:PrincipalArn": ADMIN})


def test_s3_public_acl_is_denied_and_private_allowed():
    assert is_denied(S3PUB, "s3:PutObject", context={"aws:PrincipalArn": DEV, "s3:x-amz-acl": "public-read"})
    assert not is_denied(S3PUB, "s3:PutObject", context={"aws:PrincipalArn": DEV, "s3:x-amz-acl": "private"})
    assert not is_denied(S3PUB, "s3:PutObject", context={"aws:PrincipalArn": DEV})


# kms-key-protection
KMS = load("kms-key-protection/protect-kms-keys.json")


def test_kms_deletion_is_denied_but_use_is_allowed():
    assert is_denied(KMS, "kms:ScheduleKeyDeletion", context={"aws:PrincipalArn": DEV})
    assert not is_denied(KMS, "kms:Decrypt", context={"aws:PrincipalArn": DEV})
    assert not is_denied(KMS, "kms:ScheduleKeyDeletion", context={"aws:PrincipalArn": ADMIN})


# network-logging-protection
NET = load("network-logging-protection/protect-network-logging.json")


def test_flow_logs_protected_and_serial_console_off():
    assert is_denied(NET, "ec2:DeleteFlowLogs", context={"aws:PrincipalArn": DEV})
    assert is_denied(NET, "ec2:EnableSerialConsoleAccess", context={"aws:PrincipalArn": DEV})
    assert not is_denied(NET, "ec2:CreateFlowLogs", context={"aws:PrincipalArn": DEV})


# public-sharing
SHARE = load("public-sharing/deny-public-sharing.json")


def test_public_snapshot_denied_private_share_allowed():
    assert is_denied(SHARE, "ec2:ModifySnapshotAttribute", context={"aws:PrincipalArn": DEV, "ec2:Add/group": "all"})
    assert not is_denied(SHARE, "ec2:ModifySnapshotAttribute", context={"aws:PrincipalArn": DEV})
    assert is_denied(SHARE, "ec2:DisableImageBlockPublicAccess", context={"aws:PrincipalArn": DEV})


# external-sharing
RAM = load("external-sharing/deny-external-resource-sharing.json")


def test_ram_external_principals_denied():
    assert is_denied(RAM, "ram:CreateResourceShare", context={
        "aws:PrincipalArn": DEV, "ram:RequestedAllowsExternalPrincipals": "true"})
    assert not is_denied(RAM, "ram:CreateResourceShare", context={
        "aws:PrincipalArn": DEV, "ram:RequestedAllowsExternalPrincipals": "false"})


# lambda-url-auth
URL = load("lambda-url-auth/require-lambda-url-auth.json")


def test_lambda_url_without_iam_auth_is_denied():
    assert is_denied(URL, "lambda:CreateFunctionUrlConfig", context={
        "aws:PrincipalArn": DEV, "lambda:FunctionUrlAuthType": "NONE"})
    assert not is_denied(URL, "lambda:CreateFunctionUrlConfig", context={
        "aws:PrincipalArn": DEV, "lambda:FunctionUrlAuthType": "AWS_IAM"})



# security-services-protection
SECURITY_SERVICES_PROTECTION = load("security-services-protection/protect-security-services.json")


def test_security_services_protection_denies_every_listed_action_except_for_platform_roles():
    for statement in SECURITY_SERVICES_PROTECTION["Statement"]:
        for action in statement["Action"]:
            assert is_denied(SECURITY_SERVICES_PROTECTION, action, context={"aws:PrincipalArn": DEV}), action
            assert not is_denied(SECURITY_SERVICES_PROTECTION, action, context={"aws:PrincipalArn": ADMIN}), action


def test_security_services_protection_keeps_reading_allowed():
    assert not is_denied(SECURITY_SERVICES_PROTECTION, "ec2:DescribeInstances", context={"aws:PrincipalArn": DEV})


# account-settings-protection
ACCOUNT_SETTINGS_PROTECTION = load("account-settings-protection/protect-account-settings.json")


def test_account_settings_protection_denies_every_listed_action_except_for_platform_roles():
    for statement in ACCOUNT_SETTINGS_PROTECTION["Statement"]:
        for action in statement["Action"]:
            assert is_denied(ACCOUNT_SETTINGS_PROTECTION, action, context={"aws:PrincipalArn": DEV}), action
            assert not is_denied(ACCOUNT_SETTINGS_PROTECTION, action, context={"aws:PrincipalArn": ADMIN}), action


def test_account_settings_protection_keeps_reading_allowed():
    assert not is_denied(ACCOUNT_SETTINGS_PROTECTION, "ec2:DescribeInstances", context={"aws:PrincipalArn": DEV})


# backup-protection
BACKUP_PROTECTION = load("backup-protection/protect-backups.json")


def test_backup_protection_denies_every_listed_action_except_for_platform_roles():
    for statement in BACKUP_PROTECTION["Statement"]:
        for action in statement["Action"]:
            assert is_denied(BACKUP_PROTECTION, action, context={"aws:PrincipalArn": DEV}), action
            assert not is_denied(BACKUP_PROTECTION, action, context={"aws:PrincipalArn": ADMIN}), action


def test_backup_protection_keeps_reading_allowed():
    assert not is_denied(BACKUP_PROTECTION, "ec2:DescribeInstances", context={"aws:PrincipalArn": DEV})


# identity-provider-protection
IDENTITY_PROVIDER_PROTECTION = load("identity-provider-protection/protect-identity-providers.json")


def test_identity_provider_protection_denies_every_listed_action_except_for_platform_roles():
    for statement in IDENTITY_PROVIDER_PROTECTION["Statement"]:
        for action in statement["Action"]:
            assert is_denied(IDENTITY_PROVIDER_PROTECTION, action, context={"aws:PrincipalArn": DEV}), action
            assert not is_denied(IDENTITY_PROVIDER_PROTECTION, action, context={"aws:PrincipalArn": ADMIN}), action


def test_identity_provider_protection_keeps_reading_allowed():
    assert not is_denied(IDENTITY_PROVIDER_PROTECTION, "ec2:DescribeInstances", context={"aws:PrincipalArn": DEV})


# no-internet-access
NO_INTERNET_ACCESS = load("no-internet-access/deny-internet-access.json")


def test_no_internet_access_denies_every_listed_action_except_for_platform_roles():
    for statement in NO_INTERNET_ACCESS["Statement"]:
        for action in statement["Action"]:
            assert is_denied(NO_INTERNET_ACCESS, action, context={"aws:PrincipalArn": DEV}), action
            assert not is_denied(NO_INTERNET_ACCESS, action, context={"aws:PrincipalArn": ADMIN}), action


def test_no_internet_access_keeps_reading_allowed():
    assert not is_denied(NO_INTERNET_ACCESS, "ec2:DescribeInstances", context={"aws:PrincipalArn": DEV})


def test_require_gp3_0():
    policy = load("require-gp3/require-gp3.json")
    assert is_denied(policy, "ec2:CreateVolume", "arn:aws:ec2:us-east-1:111122223333:volume/*", context={"aws:PrincipalArn": DEV, **{'ec2:VolumeType': 'gp2'}})
    assert not is_denied(policy, "ec2:CreateVolume", "arn:aws:ec2:us-east-1:111122223333:volume/*", context={"aws:PrincipalArn": DEV, **{'ec2:VolumeType': 'gp3'}})
    assert not is_denied(policy, "ec2:CreateVolume", "arn:aws:ec2:us-east-1:111122223333:volume/*", context={"aws:PrincipalArn": ADMIN, **{'ec2:VolumeType': 'gp2'}})


def test_deny_public_database_1():
    policy = load("deny-public-database/deny-public-database.json")
    assert is_denied(policy, "rds:CreateDBInstance", "*", context={"aws:PrincipalArn": DEV, **{'rds:PubliclyAccessible': 'true'}})
    assert not is_denied(policy, "rds:CreateDBInstance", "*", context={"aws:PrincipalArn": DEV, **{'rds:PubliclyAccessible': 'false'}})
    assert not is_denied(policy, "rds:CreateDBInstance", "*", context={"aws:PrincipalArn": ADMIN, **{'rds:PubliclyAccessible': 'true'}})


def test_deny_public_ip_2():
    policy = load("deny-public-ip/deny-public-ip.json")
    assert is_denied(policy, "ec2:RunInstances", "arn:aws:ec2:us-east-1:111122223333:network-interface/*", context={"aws:PrincipalArn": DEV, **{'ec2:AssociatePublicIpAddress': 'true'}})
    assert not is_denied(policy, "ec2:RunInstances", "arn:aws:ec2:us-east-1:111122223333:network-interface/*", context={"aws:PrincipalArn": DEV, **{'ec2:AssociatePublicIpAddress': 'false'}})
    assert not is_denied(policy, "ec2:RunInstances", "arn:aws:ec2:us-east-1:111122223333:network-interface/*", context={"aws:PrincipalArn": ADMIN, **{'ec2:AssociatePublicIpAddress': 'true'}})


def test_require_kms_3():
    policy = load("require-kms/require-kms.json")
    assert is_denied(policy, "secretsmanager:CreateSecret", "*", context={"aws:PrincipalArn": DEV, **{}})
    assert not is_denied(policy, "secretsmanager:CreateSecret", "*", context={"aws:PrincipalArn": DEV, **{'secretsmanager:KmsKeyId': 'alias/app'}})
    assert not is_denied(policy, "secretsmanager:CreateSecret", "*", context={"aws:PrincipalArn": ADMIN, **{}})


def test_require_kms_4():
    policy = load("require-kms/require-kms.json")
    assert is_denied(policy, "s3:PutObject", "*", context={"aws:PrincipalArn": DEV, **{'s3:x-amz-server-side-encryption': 'AES256'}})
    assert not is_denied(policy, "s3:PutObject", "*", context={"aws:PrincipalArn": DEV, **{'s3:x-amz-server-side-encryption': 'aws:kms'}})
    assert not is_denied(policy, "s3:PutObject", "*", context={"aws:PrincipalArn": ADMIN, **{'s3:x-amz-server-side-encryption': 'AES256'}})


def test_private_eks_endpoint_5():
    policy = load("private-eks-endpoint/private-eks-endpoint.json")
    assert is_denied(policy, "eks:CreateCluster", "*", context={"aws:PrincipalArn": DEV, **{'eks:endpointPublicAccess': 'true'}})
    assert not is_denied(policy, "eks:CreateCluster", "*", context={"aws:PrincipalArn": DEV, **{'eks:endpointPublicAccess': 'false'}})
    assert not is_denied(policy, "eks:CreateCluster", "*", context={"aws:PrincipalArn": ADMIN, **{'eks:endpointPublicAccess': 'true'}})


def test_restrict_instance_types_6():
    policy = load("restrict-instance-types/restrict-instance-types.json")
    assert is_denied(policy, "ec2:RunInstances", "arn:aws:ec2:us-east-1:111122223333:instance/*", context={"aws:PrincipalArn": DEV, **{'ec2:InstanceType': 'p5.48xlarge'}})
    assert not is_denied(policy, "ec2:RunInstances", "arn:aws:ec2:us-east-1:111122223333:instance/*", context={"aws:PrincipalArn": DEV, **{'ec2:InstanceType': 't3.micro'}})
    assert not is_denied(policy, "ec2:RunInstances", "arn:aws:ec2:us-east-1:111122223333:instance/*", context={"aws:PrincipalArn": ADMIN, **{'ec2:InstanceType': 'p5.48xlarge'}})


def test_deny_bedrock_blocks_models_and_keeps_listing():
    policy = load("deny-bedrock/deny-bedrock.json")
    assert is_denied(policy, "bedrock:InvokeModelWithResponseStream", context={"aws:PrincipalArn": DEV})
    assert not is_denied(policy, "bedrock:ListFoundationModels", context={"aws:PrincipalArn": DEV})
