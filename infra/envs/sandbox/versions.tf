terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
  # Partial config: pass the state bucket at init, e.g.
  #   terraform init -backend-config="bucket=<state bucket>"
  # S3 native locking (use_lockfile) replaces the deprecated DynamoDB lock table.
  backend "s3" {
    key          = "sandbox/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1" # D4: one Region
  default_tags {
    tags = local.common_tags
  }
}
