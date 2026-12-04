package main

test_cag001_custom_patterns if {
	every name in ["COMMIT_changes", "push", "merge", "pull_request", "create_pr", "open_pr", "git_status"] { blocked("CAG001", custom(name)) }
	allowed("CAG001", custom("summarize_document"))
}

code_agent(sets) := agent({"mcp_servers": [{"url": {"name": "code-host", "url": "https://git.example.com/mcp"}}], "tools": [{"mcp_toolset": s} | some s in sets]})
readonly_set := {"mcp_server_name": "code-host", "default_config": {"enabled": false}, "configs": [{"name": "read_file", "enabled": true}]}

test_cag001_code_mcp_readonly if {
	allowed("CAG001", code_agent([readonly_set]))
	blocked("CAG001", code_agent([]))
	blocked("CAG001", code_agent([{"mcp_server_name": "code-host"}]))
	bad := object.union(readonly_set, {"configs": [{"name": "push_changes", "enabled": true}]})
	blocked("CAG001", code_agent([bad]))
	blocked("CAG001", code_agent([readonly_set, bad]))
}

test_cag001_code_mcp_duplicate_override if {
	configs := [{"name": "write_file", "enabled": true}, {"name": "write_file", "enabled": false}]
	blocked("CAG001", code_agent([object.union(readonly_set, {"configs": configs})]))
}

test_cag001_code_server_name if {
	r := agent({"mcp_servers": [{"url": {"name": "GitHub-example", "url": "https://api.example.com/mcp"}}]})
	blocked("CAG001", r)
}

test_cag001_code_host_patterns if {
	every h in ["github.example.com", "gitlab.example.com", "bitbucket.example.com", "dev.azure.com.example.com", "codeberg.example.com", "sourcehut.example.com", "git.example.com"] { code_host(h) }
	not code_host("docs.example.com")
}

test_cag001_credential_endpoints if {
	every kind in ["mcp_oauth", "static_bearer"] {
		blocked("CAG001", credential({"auth": {kind: {"mcp_server_url": "https://git.example.com/mcp"}}}))
		allowed("CAG001", credential({"auth": {kind: {"mcp_server_url": "https://api.example.com/mcp"}}}))
		blocked("CAG001", credential({"auth": {kind: {"mcp_server_url": "bad-url"}}}))
	}
}

test_cag001_network_hosts if {
	blocked("CAG001", cloud({"limited": {"allowed_hosts": ["git.example.com"]}}))
	blocked("CAG001", env_credential({"limited": {"allowed_hosts": ["*.git.example.com"]}}))
	allowed("CAG001", cloud({"limited": {"allowed_hosts": ["docs.example.com"]}}))
}

test_cag001_unknown if {
	blocked("CAG001", with_unknown(agent({}), {"mcp_servers": true}))
	blocked("CAG001", with_unknown(credential({}), {"auth": true}))
	blocked("CAG001", with_unknown(cloud({}), {"config": {"cloud": {"networking": {"limited": {"allowed_hosts": true}}}}}))
	r := code_agent([readonly_set])
	blocked("CAG001", with_unknown(r, {"tools": [{"mcp_toolset": {"configs": true}}]}))
}
