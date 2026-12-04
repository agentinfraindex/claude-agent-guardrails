package main

test_cag004_environment_and_credential_networks if {
	every r in [cloud({"unrestricted": {}}), env_credential({"unrestricted": {}}), cloud({}), env_credential({}), cloud({"limited": {"allowed_hosts": ["outside.example.com"]}}), env_credential({"limited": {"allowed_hosts": ["outside.example.com"]}})] { blocked("CAG004", r) }
	every r in [cloud({"limited": {"allowed_hosts": ["docs.example.com", "child.docs.example.com"]}}), env_credential({"limited": {"allowed_hosts": ["*.api.example.com"]}}), cloud({"limited": {"allowed_hosts": []}}), environment({"config": {"self_hosted": {}}})] { allowed("CAG004", r) }
}

test_cag004_network_flags if {
	allowed("CAG004", cloud({"limited": {"allow_package_managers": true}}))
	blocked("CAG004", cloud({"limited": {"allow_package_managers": true}})) with data.guardrails.allow_package_managers as false
	blocked("CAG004", cloud({"limited": {"allow_mcp_servers": true}}))
	allowed("CAG004", cloud({"limited": {"allow_mcp_servers": true}})) with data.guardrails.allow_mcp_servers as true
}

test_cag004_web_defaults_and_overrides if {
	blocked("CAG004", builtin({}))
	allowed("CAG004", builtin({"default_config": {"enabled": false}}))
	every name in ["web_fetch", "web_search"] {
		blocked("CAG004", builtin({"default_config": {"enabled": false}, "configs": [{name: {"enabled": true}}]}))
		allowed("CAG004", builtin({"default_config": {"enabled": false}, "configs": [{name: {"enabled": true, "allowed_domains": ["docs.example.com"]}}]}))
		blocked("CAG004", builtin({"default_config": {"enabled": false}, "configs": [{name: {"enabled": true, "blocked_domains": ["outside.example.com"]}}]}))
		blocked("CAG004", builtin({"default_config": {"enabled": false}, "configs": [{name: {"enabled": true, "allowed_domains": []}}]}))
		blocked("CAG004", builtin({"default_config": {"enabled": false}, "configs": [{name: {"enabled": true, "allowed_domains": ["docs.example.com", "outside.example.com"]}}]}))
	}
}

test_cag004_duplicate_web_overrides if {
	blocked("CAG004", builtin({"default_config": {"enabled": false}, "configs": [{"web_fetch": {"enabled": true}}, {"web_fetch": {"enabled": false}}]}))
}

test_cag004_mcp_endpoints if {
	allowed("CAG004", agent({"mcp_servers": [{"url": {"url": "https://api.example.com/mcp"}}]}))
	every url in ["https://outside.example.com/mcp", "https://docs.example.com.outside.example.com", "not-a-url", null] {
		blocked("CAG004", agent({"mcp_servers": [{"url": {"url": url}}]}))
	}
}

test_cag004_unknown if {
	blocked("CAG004", with_unknown(cloud({}), {"config": true}))
	blocked("CAG004", with_unknown(env_credential({}), {"auth": {"environment_variable": {"networking": true}}}))
	blocked("CAG004", with_unknown(agent({}), {"mcp_servers": [{"url": {"url": true}}]}))
	blocked("CAG004", with_unknown(builtin({}), {"tools": [{"agent_toolset_20260401": {"configs": [{"web_fetch": {"allowed_domains": [true]}}]}}]}))
	blocked("CAG004", with_unknown(cloud({}), {"config": {"cloud": {"networking": {"limited": {"allow_package_managers": true}}}}}))
}
