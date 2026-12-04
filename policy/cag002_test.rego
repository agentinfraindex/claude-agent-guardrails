package main

test_cag002_literal_locations if {
	fake := "sk-ant-fake-for-offline-demo"
	cases := [
		agent({"system": fake}), agent({"description": fake}), agent({"metadata": {"note": fake}}),
		agent({"mcp_servers": [{"url": {"url": concat("", ["https://api.example.com/", fake])}}]}),
		agent({"tools": [{"custom": {"description": fake}}]}),
		agent({"tools": [{"custom": {"input_schema": sprintf(`{"description": "%s"}`, [fake])}}]}),
		environment({"name": fake}), environment({"description": fake}),
		credential({"display_name": fake}), credential({"metadata": {"note": fake}}),
	]
	every r in cases {
		blocked("CAG002", r)
		every msg in messages("CAG002", plan([r])) { not contains(msg, fake) }
	}
	allowed("CAG002", agent({"system": "Summarize a document.", "metadata": {"team": "example"}}))
}

test_cag002_patterns if {
	# Construct synthetic markers; no real credentials are used by tests.
	every v in [concat("", ["ghp_", "FAKE_EXAMPLE"]), concat("", ["github_pat_", "FAKE_EXAMPLE"]), concat("", ["AKIA", "0000000000000000"]), concat("", ["xoxb-", "FAKE_EXAMPLE"]), concat("", ["-----BEGIN ", "PRIVATE KEY-----"]), "api_key = aaaaaaaaaaaaaaaaaaaaaaaa", "token: bbbbbbbbbbbbbbbbbbbbbbbb", "password = cccccccccccccccccccccccc", "authorization: Bearer dddddddddddddddddddddddd"] {
		secret_literal(v)
	}
	not secret_literal("token: short-example")
}

test_cag002_url_secrets if {
	every url in ["https://fake:example@api.example.com/mcp", "https://api.example.com/?token=fake", "https://api.example.com/?key=fake", "https://api.example.com/?a=1&secret=fake"] {
		blocked("CAG002", agent({"mcp_servers": [{"url": {"url": url}}]}))
	}
	allowed("CAG002", agent({"mcp_servers": [{"url": {"name": "docs", "url": "https://api.example.com/mcp"}}]}))
}

test_cag002_secret_tool_names if {
	every name in ["secret", "credential", "password", "keychain", "vault", "1password", "ssm", "kms", "get_env", "printenv", "dotenv"] {
		blocked("CAG002", custom(name))
		blocked("CAG002", mcp({"configs": [{"name": name}]}))
		allowed("CAG002", mcp({"default_config": {"enabled": false}, "configs": [{"name": name}]}))
		blocked("CAG002", agent({"mcp_servers": [{"url": {"name": name}}]}))
	}
}

test_cag002_duplicate_secret_override if {
	blocked("CAG002", mcp({"configs": [{"name": "read_secret", "enabled": true}, {"name": "read_secret", "enabled": false}]}))
}

test_cag002_unrestricted_credential if {
	blocked("CAG002", env_credential({"unrestricted": {}}))
	allowed("CAG002", env_credential({"limited": {"allowed_hosts": ["api.example.com"]}}))
}

test_cag002_unknown if {
	every attr in ["system", "description", "metadata", "mcp_servers", "tools"] { blocked("CAG002", with_unknown(agent({}), {attr: true})) }
	blocked("CAG002", with_unknown(credential({}), {"display_name": true}))
	blocked("CAG002", with_unknown(environment({}), {"name": true}))
}
