package main

findings contains {"rule": "CAG005", "address": r.address, "detail": detail} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some t in r.change.after.tools
	ts := t.agent_toolset_20260401
	ts != null
	some name in {"bash", "write", "edit"}
	some c in builtin_options(ts, name)
	effective_enabled(ts, c)
	policy := effective_policy(ts, c, "always_allow")
	not policy in cfg.gated_policies
	detail := sprintf("tools.%s is enabled without a human gate; set permission_policy to a gated_policies value or disable it.", [name])
}

findings contains {"rule": "CAG005", "address": r.address, "detail": "tools.mcp_toolset defaults to always_allow; disable it by default or use always_ask."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some t in r.change.after.tools
	ts := t.mcp_toolset
	ts != null
	effective_enabled(ts, {})
	effective_policy(ts, {}, "always_ask") == "always_allow"
}

findings contains {"rule": "CAG005", "address": r.address, "detail": "tools.mcp_toolset enables a risky operation with always_allow; require always_ask, disable it, or review allowed_always_allow_tools."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some t in r.change.after.tools
	ts := t.mcp_toolset
	some c in ts.configs
	effective_enabled(ts, c)
	effective_policy(ts, c, "always_ask") == "always_allow"
	regex.match(cfg.risky_tool_pattern, c.name)
	not c.name in cfg.allowed_always_allow_tools
}

findings contains {"rule": "CAG005", "address": r.address, "detail": "tools.custom exposes a risky operation; permission policies do not apply to custom tools, so the app must gate them. Remove it or review allowed_custom_tools."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some t in r.change.after.tools
	regex.match(cfg.risky_tool_pattern, t.custom.name)
	not t.custom.name in cfg.allowed_custom_tools
}

findings contains {"rule": "CAG005", "address": r.address, "detail": "execution_identity.aws_role is not approved; use the service account or review allowed_aws_role_arns."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	role := r.change.after.execution_identity.aws_role
	role != null
	not object.get(role, "role_arn", null) in cfg.allowed_aws_role_arns
}
