package main

findings contains {"rule": "CAG004", "address": r.address, "detail": detail} if {
	some r in changed
	some t in network_targets[r.address]
	t.network.unrestricted != null
	detail := sprintf("%s is unrestricted; use limited.allowed_hosts from guardrails.allowed_sites.", [t.path])
}

network_host_allowed(t, h) if {
	t.credential
	allowed_credential_host(h)
}

network_host_allowed(t, h) if {
	not t.credential
	allowed_host(h)
}

findings contains {"rule": "CAG004", "address": r.address, "detail": detail} if {
	some r in changed
	some t in network_targets[r.address]
	some host in t.network.limited.allowed_hosts
	not network_host_allowed(t, host)
	detail := sprintf("%s.limited.allowed_hosts has a disallowed destination; use hostnames from guardrails.allowed_sites.", [t.path])
}

findings contains {"rule": "CAG004", "address": r.address, "detail": detail} if {
	some r in changed
	r.type == "anthropic_beta_environment"
	some flag in {"allow_package_managers", "allow_mcp_servers"}
	r.change.after.config.cloud.networking.limited[flag] == true
	cfg[flag] != true
	detail := sprintf("config.cloud.networking.limited.%s is not permitted; set it to false or review the guardrails setting.", [flag])
}

# Missing networking on a cloud environment cannot prove an egress boundary.
findings contains {"rule": "CAG004", "address": r.address, "detail": "config.cloud.networking could not be verified; explicitly configure limited.allowed_hosts."} if {
	some r in changed
	r.type == "anthropic_beta_environment"
	r.change.after.config.cloud != null
	value(r.change.after, ["config", "cloud", "networking"], {}) == {}
}

findings contains {"rule": "CAG004", "address": r.address, "detail": "auth.environment_variable.networking could not be verified; explicitly configure limited.allowed_hosts."} if {
	some r in changed
	r.type == "anthropic_beta_vault_credential"
	r.change.after.auth.environment_variable != null
	value(r.change.after, ["auth", "environment_variable", "networking"], {}) == {}
}

bounded_web(c) if {
	domains := c.allowed_domains
	is_array(domains)
	count(domains) > 0
	every host in domains { allowed_host(host) }
}

findings contains {"rule": "CAG004", "address": r.address, "detail": detail} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some t in r.change.after.tools
	ts := t.agent_toolset_20260401
	ts != null
	some name in {"web_fetch", "web_search"}
	some c in builtin_options(ts, name)
	effective_enabled(ts, c)
	not bounded_web(c)
	detail := sprintf("tools.%s is enabled without an approved non-empty allowed_domains list; set allowed_domains from guardrails.allowed_sites or disable the tool.", [name])
}

findings contains {"rule": "CAG004", "address": r.address, "detail": "mcp_servers.url.url is outside allowed_sites or could not be verified; use an approved HTTP(S) hostname."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some s in r.change.after.mcp_servers
	not approved_server(s)
}

approved_server(s) if allowed_host(url_host(s.url.url))
