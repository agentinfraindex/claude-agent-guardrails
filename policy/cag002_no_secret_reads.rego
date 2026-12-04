package main

secret_literal(v) if {
	is_string(v)
	some pattern in cfg.secret_patterns
	regex.match(pattern, v)
}

secret_url(v) if {
	is_string(v)
	regex.match(`(?i)^https?://[^/?#]*@`, v)
}

secret_url(v) if {
	is_string(v)
	regex.match(`(?i)[?&](token|key|secret|api_key|password|authorization)=`, v)
}

literal_fields[r.address] contains field if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some key in {"system", "description", "metadata"}
	field := {"path": key, "value": r.change.after[key]}
}

literal_fields[r.address] contains field if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some s in r.change.after.mcp_servers
	field := {"path": "mcp_servers.url.url", "value": s.url.url}
}

literal_fields[r.address] contains field if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some t in r.change.after.tools
	some key in {"description", "input_schema"}
	field := {"path": concat("", ["tools.custom.", key]), "value": t.custom[key]}
}

literal_fields[r.address] contains field if {
	some r in changed
	r.type == "anthropic_beta_environment"
	some key in {"name", "description"}
	field := {"path": key, "value": r.change.after[key]}
}

literal_fields[r.address] contains field if {
	some r in changed
	r.type == "anthropic_beta_vault_credential"
	some key in {"metadata", "display_name"}
	field := {"path": key, "value": r.change.after[key]}
}

findings contains {"rule": "CAG002", "address": r.address, "detail": detail} if {
	some r in changed
	some field in literal_fields[r.address]
	walk(field.value, [_, v])
	secret_literal(v)
	detail := sprintf("%s contains a secret-looking literal; remove it and use a scoped vault credential.", [field.path])
}

findings contains {"rule": "CAG002", "address": r.address, "detail": "mcp_servers.url.url contains userinfo or a secret query parameter; remove it and use a scoped vault credential."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some s in r.change.after.mcp_servers
	secret_url(s.url.url)
}

secret_tool(r) if {
	some t in r.change.after.tools
	regex.match(cfg.secret_tool_pattern, t.custom.name)
}

secret_tool(r) if {
	some t in r.change.after.tools
	some c in t.mcp_toolset.configs
	effective_enabled(t.mcp_toolset, c)
	regex.match(cfg.secret_tool_pattern, c.name)
}

secret_tool(r) if {
	some s in r.change.after.mcp_servers
	regex.match(cfg.secret_tool_pattern, s.url.name)
}

findings contains {"rule": "CAG002", "address": r.address, "detail": "tools or mcp_servers names indicate secret access; remove the secret-reading tool or server."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	secret_tool(r)
}

findings contains {"rule": "CAG002", "address": r.address, "detail": "auth.environment_variable.networking is unrestricted; use limited.allowed_hosts for credential substitution."} if {
	some r in changed
	r.type == "anthropic_beta_vault_credential"
	r.change.after.auth.environment_variable.networking.unrestricted != null
}
