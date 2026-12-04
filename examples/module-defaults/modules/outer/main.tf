terraform {
  required_providers {
    anthropic = {
      source  = "anthropics/anthropic"
      version = "= 0.1.0"
    }
  }
}

module "inner" {
  source = "./modules/inner"
}
