terraform {
  required_version = ">= 1.11.0"
  required_providers {
    anthropic = {
      source  = "anthropics/anthropic"
      version = "= 0.1.0"
    }
  }
}

provider "anthropic" {
  # Offline example only. Real use must set the real organization_id.
  organization_id = "unchecked"
}

module "outer" {
  source = "./modules/outer"
}
