# ============================================================
# AWS Security Intelligence Pipeline - Terraform IaC
# Infraestructura para despliegue en AWS real
# ============================================================

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # Backend S3 para state remoto (descomentar en producción)
  # backend "s3" {
  #   bucket = "terraform-state-security-pipeline"
  #   key    = "security-pipeline/terraform.tfstate"
  #   region = "us-east-1"
  # }
}

# ============================================================
# Variables
# ============================================================
variable "aws_region" {
  description = "AWS Region"
  default     = "us-east-1"
}

variable "environment" {
  description = "Environment (dev, staging, prod)"
  default     = "dev"
}

variable "project_name" {
  description = "Project name for resource tagging"
  default     = "security-intelligence-pipeline"
}

# ============================================================
# Provider
# ============================================================
provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = var.project_name
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}

# ============================================================
# SQS Queue + Dead Letter Queue
# ============================================================
resource "aws_sqs_queue" "dead_letter_queue" {
  name                      = "${var.project_name}-dlq-${var.environment}"
  message_retention_seconds = 1209600 # 14 días
  tags = {
    Name = "Security Events DLQ"
  }
}

resource "aws_sqs_queue" "security_events_queue" {
  name                       = "security-events-queue"
  visibility_timeout_seconds = 60
  message_retention_seconds  = 86400 # 24 horas
  receive_wait_time_seconds  = 20    # Long polling

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dead_letter_queue.arn
    maxReceiveCount     = 3
  })

  tags = {
    Name = "Security Events Queue"
  }
}

resource "aws_sqs_queue_policy" "security_events_policy" {
  queue_url = aws_sqs_queue.security_events_queue.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowECSAccess"
        Effect    = "Allow"
        Principal = { Service = "ecs-tasks.amazonaws.com" }
        Action = [
          "sqs:SendMessage",
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes"
        ]
        Resource = aws_sqs_queue.security_events_queue.arn
      }
    ]
  })
}

# ============================================================
# IAM Role for ECS Tasks
# ============================================================
resource "aws_iam_role" "ecs_task_role" {
  name = "${var.project_name}-task-role-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = { Service = "ecs-tasks.amazonaws.com" }
      }
    ]
  })
}

resource "aws_iam_role_policy" "ecs_sqs_policy" {
  name = "sqs-access"
  role = aws_iam_role.ecs_task_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "sqs:SendMessage",
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes",
          "sqs:GetQueueUrl"
        ]
        Resource = [
          aws_sqs_queue.security_events_queue.arn,
          aws_sqs_queue.dead_letter_queue.arn
        ]
      }
    ]
  })
}

resource "aws_iam_role_policy" "ecs_bedrock_policy" {
  name = "bedrock-access"
  role = aws_iam_role.ecs_task_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "bedrock:InvokeModel",
          "bedrock:InvokeModelWithResponseStream"
        ]
        Resource = "arn:aws:bedrock:${var.aws_region}::foundation-model/*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "ecs_sagemaker_policy" {
  name = "sagemaker-access"
  role = aws_iam_role.ecs_task_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sagemaker:InvokeEndpoint"]
        Resource = "arn:aws:sagemaker:${var.aws_region}:*:endpoint/threat-classifier*"
      }
    ]
  })
}

# ============================================================
# CloudWatch Log Groups
# ============================================================
resource "aws_cloudwatch_log_group" "api_logs" {
  name              = "/ecs/${var.project_name}/api"
  retention_in_days = 30
}

resource "aws_cloudwatch_log_group" "worker_logs" {
  name              = "/ecs/${var.project_name}/worker"
  retention_in_days = 30
}

# ============================================================
# CloudWatch Alarms
# ============================================================
resource "aws_cloudwatch_metric_alarm" "dlq_messages" {
  alarm_name          = "${var.project_name}-dlq-messages"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "Alerta cuando hay mensajes en la DLQ (eventos que fallaron procesamiento)"

  dimensions = {
    QueueName = aws_sqs_queue.dead_letter_queue.name
  }
}

# ============================================================
# Outputs
# ============================================================
output "sqs_queue_url" {
  description = "URL de la cola SQS principal"
  value       = aws_sqs_queue.security_events_queue.url
}

output "sqs_queue_arn" {
  description = "ARN de la cola SQS principal"
  value       = aws_sqs_queue.security_events_queue.arn
}

output "dlq_url" {
  description = "URL de la Dead Letter Queue"
  value       = aws_sqs_queue.dead_letter_queue.url
}

output "ecs_task_role_arn" {
  description = "ARN del IAM Role para tareas ECS"
  value       = aws_iam_role.ecs_task_role.arn
}
