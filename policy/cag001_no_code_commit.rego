package main

findings contains {"rule": "CAG001", "address": r.address, "detail": "tools.custom.name exposes a code write operation; remove the tool."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some t in r.change.after.tools
	regex.match(cfg.commit_tool_pattern, t.custom.name)
}

code_server(s) if code_host(s.url.name)
code_server(s) if code_host(url_host(s.url.url))

# Every matching toolset must default to disabled. Any enabled write override,
# including duplicate overrides, makes the read-only exception inapplicable.
readonly_mcp(t) if {
	t.default_config.enabled == false
	every c in value(t, ["configs"], []) {
		not unsafe_code_config(t, c)
	}
}

unsafe_code_config(t, c) if {
	effective_enabled(t, c)
	regex.match(cfg.code_write_pattern, c.name)
}

server_readonly(r, s) if {
	sets := [t.mcp_toolset | some t in r.change.after.tools; t.mcp_toolset.mcp_server_name == s.url.name]
	count(sets) > 0
	every t in sets { readonly_mcp(t) }
	not unknown_at(r, ["tools"])
}

findings contains {"rule": "CAG001", "address": r.address, "detail": "mcp_servers exposes a code host; remove it or disable its toolset by default and enable only read tools."} if {
	some r in changed
	r.type == "anthropic_beta_agent"
	some s in r.change.after.mcp_servers
	code_server(s)
	not server_readonly(r, s)
}

findings contains {"rule": "CAG001", "address": r.address, "detail": "auth targets a code host; remove the credential or restrict it to a non-code host."} if {
	some r in changed
	r.type == "anthropic_beta_vault_credential"
	some kind in {"mcp_oauth", "static_bearer"}
	code_host(url_host(r.change.after.auth[kind].mcp_server_url))
}

findings contains {"rule": "CAG001", "address": r.address, "detail": "auth.mcp_server_url could not be verified; set a known HTTP(S) endpoint with a hostname."} if {
	some r in changed
	r.type == "anthropic_beta_vault_credential"
	some kind in {"mcp_oauth", "static_bearer"}
	r.change.after.auth[kind] != null
	not valid_url(object.get(r.change.after.auth[kind], "mcp_server_url", null))
}

findings contains {"rule": "CAG001", "address": r.address, "detail": detail} if {
	some r in changed
	some target in network_targets[r.address]
	some host in target.network.limited.allowed_hosts
	code_host(host)
	detail := sprintf("%s.limited.allowed_hosts includes a code host; remove that destination.", [target.path])
}
