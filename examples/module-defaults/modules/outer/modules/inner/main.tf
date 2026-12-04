terraform {
  required_providers {
    anthropic = {
      source  = "anthropics/anthropic"
      version = "= 0.1.0"
    }
  }
}

resource "anthropic_workspace" "demo" {
  name = "Example nested workspace"
}

resource "anthropic_beta_spend_limit" "demo" {
  amount = "50000"
  period = "monthly"
  scope  = { workspace = { workspace_id = anthropic_workspace.demo.id } }
}

# Empty built-in toolset: defaults enable all tools with always_allow.
resource "anthropic_beta_agent" "defaults" {
  name  = "Example default tools"
  model = { id = "claude-opus-5-5" }
  tools = [{ agent_toolset_20260401 = {} }]
}

# This fake resource reference is unknown at plan time, so CAG002 blocks it.
resource "anthropic_beta_agent" "unknown" {
  name   = "Example unknown prompt"
  model  = { id = "claude-opus-5-5" }
  system = anthropic_workspace.demo.id
}
