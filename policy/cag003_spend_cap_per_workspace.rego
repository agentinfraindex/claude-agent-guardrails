package main

# The cap must be created/updated in this plan, just like the workspace.
spend_limits contains limit if {
	some limit in changed
	limit.type == "anthropic_beta_spend_limit"
}

linked(limit, workspace) if {
	id := workspace.change.after.id
	is_string(id)
	id != ""
	limit.change.after.scope.workspace.workspace_id == id
	not unknown_at(limit, ["scope"])
	not unknown_at(workspace, ["id"])
}

linked(limit, workspace) if {
	is_object(limit.change.after.scope.workspace)
	entry := resource_config(limit)
	refs := entry.resource.expressions.scope.references

	# .id references are direct resource references; module outputs and
	# ambiguous instance expressions need a known id instead.
	ids := {ref | some ref in refs; regex.match(`^anthropic_workspace\.[^.]+\.id$`, ref)}
	count(ids) == 1
	some ref in ids
	relative := trim_suffix(ref, ".id")
	full := concat(".", [p | some p in [entry.prefix, relative]; p != ""])
	full == workspace.address

	# A counted module or resource must not reuse a single unindexed reference.
	limit.address == config_address(limit.address)
	workspace.address == config_address(workspace.address)
}

valid_amount(amount) if {
	is_string(amount)
	regex.match(`^[0-9]+$`, amount)
	to_number(amount) <= cfg.max_workspace_spend_cents
}

findings contains {"rule": "CAG003", "address": w.address, "detail": "workspace spend cap could not be verified; add a spend limit in this plan with scope.workspace.workspace_id referencing this workspace (or its known id)."} if {
	some w in changed
	w.type == "anthropic_workspace"
	matches := {l.address | some l in spend_limits; linked(l, w)}
	count(matches) == 0
}

findings contains {"rule": "CAG003", "address": w.address, "detail": detail} if {
	some w in changed
	w.type == "anthropic_workspace"
	some l in spend_limits
	linked(l, w)
	not valid_amount(object.get(l.change.after, "amount", null))
	detail := sprintf("spend limit %s amount is invalid or could not be verified; use a non-negative integer decimal string no greater than %v minor units.", [l.address, cfg.max_workspace_spend_cents])
}

findings contains {"rule": "CAG003", "address": w.address, "detail": detail} if {
	some w in changed
	w.type == "anthropic_workspace"
	some l in spend_limits
	linked(l, w)
	unknown_at(l, ["amount"])
	detail := sprintf("spend limit %s amount could not be verified; set a known integer decimal string within the configured cap.", [l.address])
}

findings contains {"rule": "CAG003", "address": w.address, "detail": detail} if {
	some w in changed
	w.type == "anthropic_workspace"
	some l in spend_limits
	linked(l, w)
	period := object.get(l.change.after, "period", null)
	not period in cfg.allowed_periods
	detail := sprintf("spend limit %s period is disallowed or could not be verified; set a period from guardrails.allowed_periods.", [l.address])
}

findings contains {"rule": "CAG003", "address": w.address, "detail": detail} if {
	some w in changed
	w.type == "anthropic_workspace"
	some l in spend_limits
	linked(l, w)
	unknown_at(l, ["period"])
	detail := sprintf("spend limit %s period could not be verified; set a known allowed period.", [l.address])
}
