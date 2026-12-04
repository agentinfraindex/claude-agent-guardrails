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

resource "anthropic_workspace" "demo" {
  name = "Example research workspace"
}

resource "anthropic_beta_spend_limit" "demo" {
  amount = "50000"
  period = "monthly"
  scope  = { workspace = { workspace_id = anthropic_workspace.demo.id } }
}

resource "anthropic_beta_environment" "demo" {
  name        = "Example research environment"
  description = "Limited network for example research."
  config = {
    cloud = {
      networking = {
        limited = {
          allowed_hosts          = ["docs.example.com"]
          allow_package_managers = false
          allow_mcp_servers      = false
        }
      }
    }
  }
}

# The session chooses an environment; there is no agent environment attribute.
# The agent lives in the workspace of the provider credentials.
resource "anthropic_beta_agent" "demo" {
  name   = "Example research agent"
  model  = { id = "claude-opus-5-5" }
  system = "Research the provided documentation. Ask before changing files or running commands."
  tools = [{
    agent_toolset_20260401 = {
      default_config = { enabled = true, permission_policy = "always_ask" }
      configs = [
        { bash = { permission_policy = "always_ask" } },
        { write = { permission_policy = "always_ask" } },
        { edit = { permission_policy = "always_ask" } },
        { web_fetch = { allowed_domains = ["docs.example.com"] } },
        { web_search = { enabled = false } }
      ]
    }
  }]
}
