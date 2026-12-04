package main

test_cag005_builtins_default_and_gates if {
	count(messages("CAG005", plan([builtin({})]))) == 3
	allowed("CAG005", builtin({"default_config": {"enabled": false}}))
	allowed("CAG005", builtin({"default_config": {"permission_policy": "always_ask"}}))
	blocked("CAG005", builtin({"default_config": {"permission_policy": "auto"}}))
	every name in ["bash", "write", "edit"] {
		blocked("CAG005", builtin({"default_config": {"enabled": false}, "configs": [{name: {"enabled": true, "permission_policy": "always_allow"}}]}))
		allowed("CAG005", builtin({"default_config": {"enabled": false}, "configs": [{name: {"enabled": true, "permission_policy": "always_ask"}}]}))
		blocked("CAG005", builtin({"default_config": {"permission_policy": "always_ask"}, "configs": [{name: {"permission_policy": "auto"}}]}))
	}
	allowed("CAG005", builtin({"default_config": {"permission_policy": "auto"}})) with data.guardrails.gated_policies as ["auto"]
}

test_cag005_duplicate_builtin_overrides if {
	blocked("CAG005", builtin({"default_config": {"enabled": false}, "configs": [{"bash": {"enabled": true}}, {"bash": {"enabled": false}}]}))
}

test_cag005_mcp_defaults if {
	allowed("CAG005", mcp({}))
	blocked("CAG005", mcp({"default_config": {"permission_policy": "always_allow"}}))
	allowed("CAG005", mcp({"default_config": {"permission_policy": "always_allow", "enabled": false}}))
	allowed("CAG005", mcp({"default_config": {"enabled": false}, "configs": [{"name": "read_file", "enabled": true, "permission_policy": "always_allow"}]}))
}

test_cag005_mcp_risky_overrides_and_allowlist if {
	r := mcp({"default_config": {"enabled": false}, "configs": [{"name": "deploy", "enabled": true, "permission_policy": "always_allow"}]})
	blocked("CAG005", r)
	allowed("CAG005", r) with data.guardrails.allowed_always_allow_tools as ["deploy"]
	allowed("CAG005", mcp({"configs": [{"name": "deploy", "enabled": false, "permission_policy": "always_allow"}]}))
	blocked("CAG005", mcp({"default_config": {"enabled": false, "permission_policy": "always_allow"}, "configs": [{"name": "deploy", "enabled": true}]}))
}

test_cag005_custom_risky_and_allowlist if {
	every name in ["create", "update", "delete", "write", "push", "merge", "send", "execute", "exec", "run", "drop", "remove", "deploy", "post", "put"] { blocked("CAG005", custom(name)) }
	allowed("CAG005", custom("summarize"))
	allowed("CAG005", custom("deploy")) with data.guardrails.allowed_custom_tools as ["deploy"]
	some msg in messages("CAG005", plan([custom("deploy")]))
	contains(msg, "permission policies do not apply to custom tools")
}

test_cag005_execution_identity if {
	arn := "arn:aws:iam::000000000000:role/example"
	r := agent({"execution_identity": {"aws_role": {"role_arn": arn}}})
	blocked("CAG005", r)
	allowed("CAG005", r) with data.guardrails.allowed_aws_role_arns as [arn]
	allowed("CAG005", agent({"execution_identity": {"service_account": {}}}))
	blocked("CAG005", agent({"execution_identity": {"aws_role": {}}}))
}

test_cag005_unknown if {
	blocked("CAG005", with_unknown(agent({}), {"execution_identity": true}))
	blocked("CAG005", with_unknown(agent({"execution_identity": {"aws_role": {}}}), {"execution_identity": {"aws_role": {"role_arn": true}}}))
	blocked("CAG005", with_unknown(builtin({"default_config": {"permission_policy": "always_ask"}}), {"tools": [{"agent_toolset_20260401": {"configs": [{"bash": {"permission_policy": true}}]}}]}))
}
