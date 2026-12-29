# Deploy in the management account, or in a delegated administrator for SCPs.
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws     = { source = "hashicorp/aws", version = ">= 5.0" }
    archive = { source = "hashicorp/archive", version = ">= 2.4" }
  }
}

provider "aws" {
  region = "us-east-1"
}

variable "policy_id" {
  description = "Id of the geo-restriction SCP to keep up to date (p-xxxxxxxx)"
  type        = string
}

variable "alert_email" {
  description = "Who receives the result of each change"
  type        = string
}

variable "always_allow" {
  description = "CIDRs that must never be blocked, such as the corporate VPN"
  type        = list(string)
  default     = []
}

variable "dry_run" {
  description = "Report what would change without updating the SCP"
  type        = bool
  default     = true
}

data "aws_organizations_organization" "this" {}
data "aws_caller_identity" "this" {}

locals {
  name       = "scp-geo-updater"
  policy_arn = "arn:aws:organizations::${data.aws_organizations_organization.this.master_account_id}:policy/${data.aws_organizations_organization.this.id}/service_control_policy/${var.policy_id}"
}

data "archive_file" "code" {
  type        = "zip"
  source_file = "${path.module}/../src/geo_updater.py"
  output_path = "${path.module}/geo_updater.zip"
}

resource "aws_sns_topic" "alerts" {
  name              = local.name
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = 365
}

resource "aws_iam_role" "this" {
  name = local.name
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "this" {
  name = local.name
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["organizations:DescribePolicy", "organizations:UpdatePolicy"], Resource = local.policy_arn },
      { Effect = "Allow", Action = "sns:Publish", Resource = aws_sns_topic.alerts.arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.this.arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "this" {
  function_name    = local.name
  role             = aws_iam_role.this.arn
  runtime          = "python3.12"
  handler          = "geo_updater.handler"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  timeout          = 600
  memory_size      = 1024

  environment {
    variables = {
      POLICY_ID    = var.policy_id
      TOPIC_ARN    = aws_sns_topic.alerts.arn
      ALWAYS_ALLOW = join(",", var.always_allow)
      DRY_RUN      = tostring(var.dry_run)
    }
  }

  depends_on = [aws_cloudwatch_log_group.this]
}

resource "aws_cloudwatch_event_rule" "weekly" {
  name                = local.name
  schedule_expression = "cron(0 6 ? * MON *)"
}

resource "aws_cloudwatch_event_target" "this" {
  rule = aws_cloudwatch_event_rule.weekly.name
  arn  = aws_lambda_function.this.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.this.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.weekly.arn
}
