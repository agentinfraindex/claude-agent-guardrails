package main

# Inline plans keep tests independent from Terraform and network access.
make_resource(kind, after) := {
	"address": concat("", [kind, ".example"]), "type": kind,
	"change": {"actions": ["create"], "after": after, "after_unknown": {}},
}

agent(after) := make_resource("anthropic_beta_agent", after)
environment(after) := make_resource("anthropic_beta_environment", after)
credential(after) := make_resource("anthropic_beta_vault_credential", after)
plan(resources) := {"resource_changes": resources}
messages(rule, p) := {msg | some msg in deny with input as p; startswith(msg, rule)}
blocked(rule, r) if count(messages(rule, plan([r]))) > 0
allowed(rule, r) if count(messages(rule, plan([r]))) == 0
with_unknown(r, unknown) := object.union(r, {"change": object.union(r.change, {"after_unknown": unknown})})
with_actions(r, actions) := object.union(r, {"change": object.union(r.change, {"actions": actions})})
with_address(r, address) := object.union(r, {"address": address})

builtin(ts) := agent({"tools": [{"agent_toolset_20260401": ts}]})
mcp(ts) := agent({"tools": [{"mcp_toolset": ts}]})
custom(name) := agent({"tools": [{"custom": {"name": name}}]})
cloud(net) := environment({"config": {"cloud": {"networking": net}}})
env_credential(net) := credential({"auth": {"environment_variable": {"networking": net}}})

# Exceptions use the final resource address, require a reason, and never exempt
# another rule or an adjacent resource.
test_exceptions_all_five_rules if {
	resources := [custom("git_push"), agent({"system": "sk-ant-fake-for-offline-demo"}), make_resource("anthropic_workspace", {}), cloud({"unrestricted": {}}), custom("deploy")]
	rules := ["CAG001", "CAG002", "CAG003", "CAG004", "CAG005"]
	every i, r in resources {
		count(messages(rules[i], plan([r]))) > 0
		exemptions := [{"rule": rules[i], "address": r.address, "reason": "Reviewed example"}]
		count(messages(rules[i], plan([r]))) == 0 with data.guardrails.exceptions as exemptions
	}
}

test_exception_requires_reason if {
	r := custom("git_push")
	every reason in ["", "   ", null, 42] {
		blocked("CAG001", r) with data.guardrails.exceptions as [{"rule": "CAG001", "address": r.address, "reason": reason}]
	}
	blocked("CAG001", r) with data.guardrails.exceptions as [{"rule": "CAG001", "address": r.address}]
}

test_exception_exact_rule_address if {
	r := custom("git_push")
	blocked("CAG001", r) with data.guardrails.exceptions as [{"rule": "CAG005", "address": r.address, "reason": "Reviewed example"}]
	blocked("CAG001", r) with data.guardrails.exceptions as [{"rule": "CAG001", "address": "module.child.anthropic_beta_agent.example", "reason": "Reviewed example"}]
}

test_create_update_replacement_only if {
	r := custom("git_push")
	every actions in [["create"], ["update"], ["delete", "create"], ["create", "delete"]] {
		blocked("CAG001", with_actions(r, actions))
	}
	every actions in [["delete"], ["no-op"], ["read"], []] {
		allowed("CAG001", with_actions(r, actions))
	}
	allowed("CAG001", object.union(r, {"change": {"actions": ["update"], "after": null}}))
}

test_hostname_boundary_and_url_parsing if {
	allowed_host("DOCS.EXAMPLE.COM.")
	allowed_host("child.docs.example.com")
	every h in ["docs.example.com.evil.example.com", "notdocs.example.com", "https://docs.example.com", "docs.example.com/path", "*", "*.docs.example.com", "docs.example.com:443", "docs..example.com"] {
		not allowed_host(h)
	}
	url_host("https://user:fake@DOCS.EXAMPLE.COM:443/mcp?q=1") == "docs.example.com"
	not valid_url("not-a-url")
	not valid_url("https://docs.example.com:bad/mcp")
	allowed_credential_host("*.docs.example.com")
	not allowed_credential_host("*.example.com")
}

test_unknown_ancestors if {
	r := with_unknown(agent({}), {"tools": true})
	every rule in ["CAG001", "CAG002", "CAG004", "CAG005"] {
		blocked(rule, r)
		every msg in messages(rule, plan([r])) { contains(msg, "could not be verified") }
	}
}

test_unknown_computed_defaults if {
	r := with_unknown(builtin({}), {"tools": [{"agent_toolset_20260401": {"configs": true, "default_config": true}}], "execution_identity": true})
	p := {"resource_changes": [r], "configuration": {"root_module": {"resources": [{"address": r.address, "expressions": {"tools": {"constant_value": [{"agent_toolset_20260401": {}}]}}}]}}}
	count(messages("CAG001", p)) == 0
	count(messages("CAG002", p)) == 0
	count(messages("CAG004", p)) == 2
	count(messages("CAG005", p)) == 3
	every msg in messages("CAG005", p) { not contains(msg, "could not be verified") }
}

test_unknown_expression_is_not_a_default if {
	r := with_unknown(builtin({}), {"tools": [{"agent_toolset_20260401": {"configs": true}}]})
	p := {"resource_changes": [r], "configuration": {"root_module": {"resources": [{"address": r.address, "expressions": {"tools": {"references": ["var.tools"]}}}]}}}
	some msg in messages("CAG005", p)
	contains(msg, "could not be verified")
}
