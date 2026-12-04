package main

# All rule data lives under data.guardrails, loaded by --data config.
cfg := data.guardrails

changed contains r if {
	some r in object.get(input, "resource_changes", [])
	r.change.after != null
	some action in r.change.actions
	action in {"create", "update"}
}

value(obj, path, fallback) := result if {
	v := object.get(obj, path, null)
	v != null
	result := v
} else := fallback

exempt(rule, address) if {
	some e in cfg.exceptions
	e.rule == rule
	e.address == address
	is_string(e.reason)
	trim_space(e.reason) != ""
}

deny contains msg if {
	some f in findings
	not exempt(f.rule, f.address)
	msg := sprintf("%s %s: %s", [f.rule, f.address, f.detail])
}

# Configuration is a tree: walk every module_calls.<name>.module recursively.
# Strip instance indices only for finding the shared configuration, never for
# granting a spend cap or an exception to multiple resource instances.
config_address(address) := regex.replace(address, `\[[^\]]*\]`, "")

configuration_resources contains entry if {
	walk(object.get(input, ["configuration", "root_module"], {}), [path, node])
	is_object(node)
	resources := object.get(node, "resources", [])
	some resource in resources
	modules := [sprintf("module.%s", [path[i + 1]]) |
		some i
		path[i] == "module_calls"
	]
	prefix := concat(".", modules)
	address := concat(".", array.concat(modules, [resource.address]))
	entry := {"address": address, "prefix": prefix, "resource": resource}
}

resource_config(r) := entry if {
	some entry in configuration_resources
	entry.address == config_address(r.address)
}

# Only known omissions in configuration justify using an API default. A
# reference expression cannot prove that a nested unknown was omitted.
omitted(r, path) if {
	entry := resource_config(r)
	expressions := object.get(entry.resource, "expressions", {})
	object.get(expressions, path[0], null) == null
}

omitted(r, path) if {
	entry := resource_config(r)
	expression := entry.resource.expressions[path[0]]
	constant := expression.constant_value
	object.get({"root": constant}, array.concat(["root"], array.slice(path, 1, count(path))), null) == null
}

# Computed defaults: built-ins enabled/always_allow, MCP enabled/always_ask,
# and absent execution_identity uses the service account. Other unknowns fail.
default_path(r, path) if {
	r.type == "anthropic_beta_agent"
	path == ["execution_identity"]
}

default_path(r, path) if {
	r.type == "anthropic_beta_agent"
	path[0] == "tools"
	path[2] in {"agent_toolset_20260401", "mcp_toolset"}
	path[3] in {"configs", "default_config"}
	count(path) == 4
}

default_path(r, path) if {
	r.type == "anthropic_beta_agent"
	path[0] == "tools"
	path[2] in {"agent_toolset_20260401", "mcp_toolset"}
	path[count(path) - 1] in {"enabled", "permission_policy"}
}

default_unknown(r, path) if {
	default_path(r, path)
	omitted(r, path)
}

prefix(a, b) if {
	count(a) <= count(b)
	array.slice(b, 0, count(a)) == a
}

unknown_at(r, target) if {
	walk(object.get(r.change, "after_unknown", {}), [path, v])
	v == true
	prefix(path, target)
	not default_unknown(r, path)
}

unknown_at(r, target) if {
	walk(object.get(r.change, "after_unknown", {}), [path, v])
	v == true
	prefix(target, path)
	not default_unknown(r, path)
}

# A single generic unknown finding per relevant attribute avoids printing data.
findings contains {"rule": rule, "address": r.address, "detail": detail} if {
	some r in changed
	some rule, types in checked_paths
	some path in object.get(types, r.type, [])
	unknown_at(r, path)
	detail := sprintf("%s could not be verified at plan time; make the value known and rerun the plan.", [concat(".", path)])
}

checked_paths := {
	"CAG001": {
		"anthropic_beta_agent": [["tools"], ["mcp_servers"]],
		"anthropic_beta_environment": [["config", "cloud", "networking", "limited", "allowed_hosts"]],
		"anthropic_beta_vault_credential": [["auth", "mcp_oauth", "mcp_server_url"], ["auth", "static_bearer", "mcp_server_url"], ["auth", "environment_variable", "networking", "limited", "allowed_hosts"]],
	},
	"CAG002": {
		"anthropic_beta_agent": [["system"], ["description"], ["metadata"], ["mcp_servers"], ["tools"]],
		"anthropic_beta_environment": [["name"], ["description"]],
		"anthropic_beta_vault_credential": [["metadata"], ["display_name"], ["auth", "environment_variable", "networking"]],
	},
	"CAG004": {
		"anthropic_beta_agent": [["tools"], ["mcp_servers"]],
		"anthropic_beta_environment": [["config", "cloud", "networking"]],
		"anthropic_beta_vault_credential": [["auth", "environment_variable", "networking"]],
	},
	"CAG005": {"anthropic_beta_agent": [["tools"], ["execution_identity"]]},
}

# Inputs must be plain DNS hostnames; reject wildcards, paths, ports, and URLs
# rather than accidentally broadening the allowlist. Credential wildcards are
# handled explicitly below, and web_search path suffixes are conservative denies.
hostname(h) := lower(trim_suffix(h, "."))

valid_hostname(h) if {
	is_string(h)
	regex.match(`(?i)^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.?$`, h)
	not contains(h, "..")
}

allowed_host(h) if {
	valid_hostname(h)
	some site in cfg.allowed_sites
	valid_hostname(site)
	hostname(h) == hostname(site)
}

allowed_host(h) if {
	valid_hostname(h)
	some site in cfg.allowed_sites
	valid_hostname(site)
	endswith(hostname(h), concat("", [".", hostname(site)]))
}

allowed_credential_host(h) if allowed_host(h)

allowed_credential_host(h) if {
	startswith(h, "*.")
	allowed_host(trim_prefix(h, "*."))
}

url_host(url) := host if {
	is_string(url)
	matches := regex.find_all_string_submatch_n(`(?i)^https?://(?:[^/?#@]*@)?([^/:?#@]+)(?::[0-9]+)?(?:[/?#]|$)`, url, 1)
	host := lower(matches[0][1])
	valid_hostname(host)
}

valid_url(url) if url_host(url)
code_host(host) if regex.match(cfg.code_host_pattern, host)

# Enumerate ALL occurrences of a built-in configuration. No last-entry wins.
builtin_options(toolset, name) := options if {
	explicit := [v | some c in value(toolset, ["configs"], []); v := c[name]; v != null]
	count(explicit) > 0
	options := explicit
} else := [{}]

effective_enabled(toolset, tool) := value(tool, ["enabled"], value(toolset, ["default_config", "enabled"], true))
effective_policy(toolset, tool, fallback) := value(tool, ["permission_policy"], value(toolset, ["default_config", "permission_policy"], fallback))

network_targets[r.address] contains target if {
	some r in changed
	r.type == "anthropic_beta_environment"
	n := r.change.after.config.cloud.networking
	n != null
	target := {"path": "config.cloud.networking", "network": n, "credential": false}
}

network_targets[r.address] contains target if {
	some r in changed
	r.type == "anthropic_beta_vault_credential"
	n := r.change.after.auth.environment_variable.networking
	n != null
	target := {"path": "auth.environment_variable.networking", "network": n, "credential": true}
}
