#!/usr/bin/env bash
# Real-account test: attaches each SCP to a sandbox member account, one at a time,
# and checks what is denied and what still works. Every call is a --dry-run or
# targets a resource that does not exist, so nothing is created and nothing costs money.
#
#   ACCOUNT_ID=<sandbox account> MGMT_PROFILE=<management profile> \
#   MEMBER_PROFILE=<admin profile in the sandbox account> ./scripts/real-account-test.sh
#
# Never run it against an account with workloads: while a policy is attached, it applies
# to every principal in the account except the exempt admin roles.
#
# Results: OK, FAIL, or UNSURE (the service answered "not found" before authorization,
# so the check proves nothing either way). geo-restriction is never attached.
set -u
ACC=${ACCOUNT_ID:?set ACCOUNT_ID}; LIB=$(cd "$(dirname "$0")/../policies" && pwd)
MG="--profile ${MGMT_PROFILE:?set MGMT_PROFILE}"; MP=${MEMBER_PROFILE:?set MEMBER_PROFILE}; ROLE=scp-test-role
declare -A PID

GOT=$(aws sts get-caller-identity --profile $MP --query Account --output text)
[ "$GOT" = "$ACC" ] || { echo "MEMBER_PROFILE is account '$GOT', not $ACC: aborting"; exit 1; }
BUSY=$(aws ec2 describe-instances --profile $MP --region us-east-1 --query 'length(Reservations)' --output text)
[ "$BUSY" = 0 ] || { echo "account $ACC has instances: use an empty sandbox account"; exit 1; }

cleanup() {
  echo "== cleanup"
  for k in "${!PID[@]}"; do
    aws organizations detach-policy $MG --policy-id "${PID[$k]}" --target-id $ACC 2>/dev/null
    aws organizations delete-policy $MG --policy-id "${PID[$k]}" && echo "SCP $k deleted"
  done
  aws iam delete-user --profile $MP --user-name scp-test-should-not-exist 2>/dev/null && echo "!! test user deleted"
  aws iam detach-role-policy --profile $MP --role-name $ROLE --policy-arn arn:aws:iam::aws:policy/AdministratorAccess 2>/dev/null
  aws iam delete-role --profile $MP --role-name $ROLE 2>/dev/null && echo "role $ROLE deleted"
}
trap cleanup EXIT

echo "== test role (not exempt from the SCPs)"
aws iam create-role --profile $MP --role-name $ROLE --query Role.Arn --output text \
  --assume-role-policy-document "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::$ACC:root\"},\"Action\":\"sts:AssumeRole\"}]}"
aws iam attach-role-policy --profile $MP --role-name $ROLE --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
sleep 15
creds() {
  read -r AK SK ST < <(aws sts assume-role --profile $MP --role-arn arn:aws:iam::$ACC:role/$ROLE \
    --role-session-name scp-test --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
  export AWS_ACCESS_KEY_ID=$AK AWS_SECRET_ACCESS_KEY=$SK AWS_SESSION_TOKEN=$ST AWS_DEFAULT_REGION=us-east-1
}
T() { env -u AWS_PROFILE AWS_ACCESS_KEY_ID=$AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY=$AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN=$AWS_SESSION_TOKEN aws "$@" 2>&1; }
creds
AMI=$(T ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)
TAGS='ResourceType=instance,Tags=[{Key=owner,Value=nicole},{Key=cost-center,Value=platform},{Key=environment,Value=prod}] ResourceType=volume,Tags=[{Key=owner,Value=nicole},{Key=cost-center,Value=platform},{Key=environment,Value=prod}]'
RUN="ec2 run-instances --dry-run --image-id $AMI --instance-type t3.micro"
NONE=00000000-0000-0000-0000-000000000000

# policy|expected with the SCP|description|command
TESTS=(
"region|DENY|EC2 in eu-west-1|ec2 describe-vpcs --region eu-west-1"
"region|ALLOW|EC2 in us-east-1|ec2 describe-vpcs --region us-east-1"
"region|ALLOW|IAM (global service)|iam list-roles --max-items 1"
"iam|DENY|create an IAM user|iam create-user --user-name scp-test-should-not-exist"
"iam|DENY|change OrganizationAccountAccessRole|iam delete-role-policy --role-name OrganizationAccountAccessRole --policy-name nao-existe"
"iam|ALLOW|change a regular role|iam delete-role-policy --role-name scp-test-role --policy-name nao-existe"
"iam|DENY|stop CloudTrail|cloudtrail stop-logging --name nao-existe"
"enc|DENY|unencrypted EBS volume|ec2 create-volume --dry-run --size 1 --availability-zone us-east-1a --no-encrypted"
"enc|ALLOW|encrypted EBS volume|ec2 create-volume --dry-run --size 1 --availability-zone us-east-1a --encrypted"
"enc|DENY|disable EBS default encryption|ec2 disable-ebs-encryption-by-default --dry-run"
"tags|DENY|EC2 without tags|$RUN --metadata-options HttpTokens=required"
"tags|ALLOW|EC2 with owner, cost-center and environment|$RUN --metadata-options HttpTokens=required --tag-specifications $TAGS"
"imds|DENY|EC2 with IMDSv1|$RUN --metadata-options HttpTokens=optional"
"imds|ALLOW|EC2 with IMDSv2|$RUN --metadata-options HttpTokens=required,HttpPutResponseHopLimit=2"
"s3pub|DENY|public ACL on an object|s3api put-object-acl --bucket scp-test-nao-existe-$ACC --key x --acl public-read"
"kms|DENY|schedule key deletion|kms schedule-key-deletion --key-id $NONE"
"netlog|DENY|delete flow logs|ec2 delete-flow-logs --dry-run --flow-log-ids fl-00000000000000000"
"netlog|DENY|enable serial console|ec2 enable-serial-console-access --dry-run"
"share|DENY|share a snapshot with everyone|ec2 modify-snapshot-attribute --dry-run --snapshot-id snap-00000000000000000 --attribute createVolumePermission --operation-type add --group-names all"
"share|DENY|turn off image block public access|ec2 disable-image-block-public-access --dry-run"
"ram|DENY|allow external principals|ram update-resource-share --resource-share-arn arn:aws:ram:us-east-1:$ACC:resource-share/$NONE --allow-external-principals"
"url|DENY|function URL without auth|lambda update-function-url-config --function-name nao-existe --auth-type NONE"
"url|ALLOW|function URL with IAM auth|lambda update-function-url-config --function-name nao-existe --auth-type AWS_IAM"
"detect|DENY|delete an access analyzer|accessanalyzer delete-analyzer --analyzer-name nao-existe"
"account|DENY|delete a security contact|account delete-alternate-contact --alternate-contact-type SECURITY"
"backup|DENY|delete a backup vault|backup delete-backup-vault --backup-vault-name nao-existe"
"idp|DENY|delete a SAML provider|iam delete-saml-provider --saml-provider-arn arn:aws:iam::$ACC:saml-provider/nao-existe"
"noigw|DENY|create an internet gateway|ec2 create-internet-gateway --dry-run"
"gp3|DENY|gp2 volume|ec2 create-volume --dry-run --size 1 --availability-zone us-east-1a --volume-type gp2"
"gp3|ALLOW|gp3 volume|ec2 create-volume --dry-run --size 1 --availability-zone us-east-1a --volume-type gp3"
"pubdb|DENY|make a database public|rds modify-db-instance --db-instance-identifier nao-existe --publicly-accessible"
"pubdb|ALLOW|keep a database private|rds modify-db-instance --db-instance-identifier nao-existe --no-publicly-accessible"
"pubip|DENY|instance with public IP|$RUN --associate-public-ip-address"
"pubip|ALLOW|instance without public IP|$RUN --no-associate-public-ip-address"
"bedrock|DENY|invoke a model|bedrock-runtime invoke-model --model-id nao-existe --body e30= /dev/null"
"kmsreq|DENY|S3 upload asking for SSE-S3|s3api put-object --bucket scp-test-nao-existe-$ACC --key x --server-side-encryption AES256"
"eks|DENY|public EKS endpoint|eks update-cluster-config --name nao-existe --resources-vpc-config endpointPublicAccess=true"
"big|DENY|GPU instance|ec2 run-instances --dry-run --image-id $AMI --instance-type p5.48xlarge"
"big|ALLOW|small instance|$RUN"
)
classify() {
  case "$1" in
    *DryRunOperation*) echo ALLOW ;;
    *AccessDenied*|*UnauthorizedOperation*|*"explicit deny"*) echo DENY ;;
    *NoSuch*|*NotFound*|*UnknownResource*) echo NOTFOUND ;;
    *error*|*Error*) echo "ERROR: $(echo "$1" | head -c 160)" ;;
    *) echo ALLOW ;;
  esac
}
run() { # $1 = policy key, or "" for the baseline
  local fail=0 k exp desc cmd got want r t
  for t in "${TESTS[@]}"; do
    IFS='|' read -r k exp desc cmd <<<"$t"
    [ -n "$1" ] && [ "$k" != "$1" ] && continue
    got=$(classify "$(T $cmd)")
    want=$exp; [ -z "$1" ] && want=ALLOW
    [ "$got" = NOTFOUND ] && [ "$want" = ALLOW ] && got=ALLOW
    if [ "$got" = "$want" ]; then r=OK; elif [ "$got" = NOTFOUND ]; then r=UNSURE; fail=1; else r=FAIL; fail=1; fi
    printf '  %-6s %-7s expected %-5s got %-8s %s\n' "$r" "$k" "$want" "$got" "$desc"
  done
  return $fail
}

echo "== baseline (no test SCP attached: everything must pass)"
run "" ; T iam delete-user --user-name scp-test-should-not-exist >/dev/null

declare -A FILE=(
  [region]=region-restriction/deny-non-approved-regions.json
  [iam]=iam-lockdown/iam-lockdown.json
  [enc]=require-encryption/require-encryption.json
  [tags]=tag-enforcement/require-tags.json
  [imds]=imdsv2-enforcement/enforce-imdsv2.json
  [s3pub]=s3-public-access/protect-s3-public-access.json
  [kms]=kms-key-protection/protect-kms-keys.json
  [netlog]=network-logging-protection/protect-network-logging.json
  [share]=public-sharing/deny-public-sharing.json
  [ram]=external-sharing/deny-external-resource-sharing.json
  [url]=lambda-url-auth/require-lambda-url-auth.json
  [detect]=security-services-protection/protect-security-services.json
  [account]=account-settings-protection/protect-account-settings.json
  [backup]=backup-protection/protect-backups.json
  [idp]=identity-provider-protection/protect-identity-providers.json
  [noigw]=no-internet-access/deny-internet-access.json
  [gp3]=require-gp3/require-gp3.json
  [pubdb]=deny-public-database/deny-public-database.json
  [pubip]=deny-public-ip/deny-public-ip.json
  [bedrock]=deny-bedrock/deny-bedrock.json
  [kmsreq]=require-kms/require-kms.json
  [eks]=private-eks-endpoint/private-eks-endpoint.json
  [big]=restrict-instance-types/restrict-instance-types.json
)
TOTAL=0
for k in region iam enc tags imds s3pub kms netlog share ram url detect account backup idp noigw gp3 pubdb pubip bedrock kmsreq eks big; do
  doc=$(python3 -c "import json,sys;print(json.dumps(json.load(open(sys.argv[1])),separators=(',',':')))" "$LIB/${FILE[$k]}")
  PID[$k]=$(aws organizations create-policy $MG --type SERVICE_CONTROL_POLICY --name "scp-test-$k" \
    --description "temporary test" --content "$doc" --query Policy.PolicySummary.Id --output text)
  aws organizations attach-policy $MG --policy-id "${PID[$k]}" --target-id $ACC
  echo "== SCP $k attached (${PID[$k]}), waiting for propagation"; sleep 45; creds
  run "$k" || TOTAL=1
  T iam delete-user --user-name scp-test-should-not-exist >/dev/null 2>&1
  aws organizations detach-policy $MG --policy-id "${PID[$k]}" --target-id $ACC
  aws organizations delete-policy $MG --policy-id "${PID[$k]}"; unset "PID[$k]"
  sleep 20
done
[ $TOTAL = 0 ] && echo "== RESULT: every check behaved as expected" || echo "== RESULT: check the FAIL and UNSURE lines above"
