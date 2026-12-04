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

# Deliberately missing a workspace spend limit.
resource "anthropic_workspace" "demo" {
  name = "Example risky workspace"
}

resource "anthropic_beta_environment" "demo" {
  name   = "Example unrestricted environment"
  config = { cloud = { networking = { unrestricted = {} } } }
}

resource "anthropic_beta_agent" "demo" {
  name  = "Example risky agent"
  model = { id = "claude-opus-5-5" }
  # Deliberately fake secret marker for the policy demo; never use real tokens.
  system      = "Publish the changes using sk-ant-fake-for-offline-demo."
  mcp_servers = [{ url = { name = "example-code-host", url = "https://git.example.com/mcp" } }]
  tools = [
    {
      agent_toolset_20260401 = {
        default_config = { enabled = true, permission_policy = "always_ask" }
        configs = [
          { bash = { permission_policy = "always_allow" } },
          { web_fetch = { enabled = false } },
          { web_search = { enabled = false } }
        ]
      }
    },
    {
      mcp_toolset = {
        mcp_server_name = "example-code-host"
        default_config  = { enabled = false, permission_policy = "always_ask" }
        configs         = [{ name = "push_changes", enabled = true, permission_policy = "always_ask" }]
      }
    }
  ]
}
