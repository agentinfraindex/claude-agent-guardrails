package main

workspace := make_resource("anthropic_workspace", {"id": "wrk_example"})
limit := make_resource("anthropic_beta_spend_limit", {"amount": "50000", "period": "monthly", "scope": {"workspace": {"workspace_id": "wrk_example"}}})
cap_plan(l) := plan([workspace, l])

test_cag003_known_id_and_periods if {
	every period in ["daily", "weekly", "monthly"] {
		l := object.union(limit, {"change": object.union(limit.change, {"after": object.union(limit.change.after, {"period": period})})})
		count(messages("CAG003", cap_plan(l))) == 0
	}
}

test_cag003_missing_and_org_scope if {
	blocked("CAG003", workspace)
	org := make_resource("anthropic_beta_spend_limit", {"amount": "100", "period": "monthly", "scope": {"organization": {}}})
	count(messages("CAG003", cap_plan(org))) > 0
	count(messages("CAG003", cap_plan(with_actions(limit, ["delete"])))) > 0
	count(messages("CAG003", cap_plan(with_actions(limit, ["no-op"])))) > 0
	count(messages("CAG003", plan([limit]))) == 0
}

test_cag003_amount_validation if {
	every amount in [50000, "50001", "-1", "50.00", "5e4", "", " 100", null] {
		l := make_resource("anthropic_beta_spend_limit", object.union(limit.change.after, {"amount": amount}))
		count(messages("CAG003", cap_plan(l))) > 0
	}
	every amount in ["0", "1", "49999", "50000"] { valid_amount(amount) }
	not valid_amount("1001") with data.guardrails.max_workspace_spend_cents as 1000
}

test_cag003_unknown_amount_and_period if {
	every attr in ["amount", "period"] {
		count(messages("CAG003", cap_plan(with_unknown(limit, {attr: true})))) > 0
	}
	l := make_resource("anthropic_beta_spend_limit", object.union(limit.change.after, {"period": "yearly"}))
	count(messages("CAG003", cap_plan(l))) > 0
	count(messages("CAG003", cap_plan(l))) == 0 with data.guardrails.allowed_periods as ["yearly"]
}

test_cag003_unknown_scope_and_id if {
	count(messages("CAG003", cap_plan(with_unknown(limit, {"scope": true})))) > 0
	count(messages("CAG003", plan([with_unknown(workspace, {"id": true}), limit]))) > 0
}

reference_plan(prefix) := p if {
	w := with_address(make_resource("anthropic_workspace", {}), concat("", [prefix, "anthropic_workspace.example"]))
	l := with_address(make_resource("anthropic_beta_spend_limit", {"amount": "50000", "period": "monthly", "scope": {"workspace": {}}}), concat("", [prefix, "anthropic_beta_spend_limit.example"]))
	resources := [{"address": "anthropic_beta_spend_limit.example", "expressions": {"scope": {"references": ["anthropic_workspace.example.id", "anthropic_workspace.example"]}}}]
	p := {"resource_changes": [w, l], "configuration": {"root_module": {"resources": resources}}}
}

test_cag003_direct_reference if {
	count(messages("CAG003", reference_plan(""))) == 0
}

test_cag003_nested_module_reference if {
	p := reference_plan("module.outer.module.inner.")
	resources := p.configuration.root_module.resources
	nested := {"root_module": {"module_calls": {"outer": {"module": {"module_calls": {"inner": {"module": {"resources": resources}}}}}}}}
	count(messages("CAG003", object.union(p, {"configuration": nested}))) == 0
}

test_cag003_sibling_module_cannot_borrow_limit if {
	p := reference_plan("module.outer.")
	resources := p.configuration.root_module.resources
	nested := {"root_module": {"module_calls": {"other": {"module": {"resources": resources}}}}}
	count(messages("CAG003", object.union(p, {"configuration": nested}))) > 0
}

test_cag003_ambiguous_instances_fail_closed if {
	p := reference_plan("")
	w := with_address(p.resource_changes[0], "anthropic_workspace.example[0]")
	l := p.resource_changes[1]
	count(messages("CAG003", object.union(p, {"resource_changes": [w, l]}))) > 0
}

test_cag003_multiple_limits_fail_closed if {
	bad := with_address(make_resource("anthropic_beta_spend_limit", object.union(limit.change.after, {"amount": "90000"})), "anthropic_beta_spend_limit.bad")
	count(messages("CAG003", plan([workspace, limit, bad]))) > 0
}
