# Rule coverage and boundaries

Tested against [`anthropics/anthropic` 0.1.0](https://registry.terraform.io/providers/anthropics/anthropic/0.1.0/docs),
a public beta provider. The [provider source and resource docs](https://github.com/anthropics/terraform-provider-anthropic/tree/v0.1.0/docs/resources)
are the schema reference. Changes in later versions need review.

Only `resource_changes` whose actions include `create` or `update`, and whose
`change.after` is non-null, are evaluated. This includes replacements and child
modules. Deletes, no-op resources, and existing unmanaged resources are outside
this kit's scope. Messages identify the actual resource address and a fix;
matched attribute values are never included.

| Rule | Resources and exact attributes | What it cannot see |
| --- | --- | --- |
| **CAG001 no-code-commit** | Agent `tools[].custom.name`, `mcp_servers[].url.{name,url}`, `tools[].mcp_toolset.{mcp_server_name,default_config.enabled,configs[].{name,enabled}}`; credential `auth.{mcp_oauth,static_bearer}.mcp_server_url` and `auth.environment_variable.networking.limited.allowed_hosts`; environment `config.cloud.networking.limited.allowed_hosts` | Git commands in built-in `bash`, code hosts reached through package-manager access, unrecognized code hosts or tool names, actual tool implementations. |
| **CAG002 no-secret-reads** | Agent `system`, `description`, `metadata` values, `mcp_servers[].url.{name,url}`, `tools[].custom.{name,description,input_schema}`, enabled `tools[].mcp_toolset.configs[].name`; environment `name`, `description`; credential `metadata`, `display_name`, `auth.environment_variable.networking.unrestricted` | Secrets on the container filesystem, runtime prompts or outputs, obfuscated secrets, tool behavior behind innocent names, write-only credential values. |
| **CAG003 spend-cap-per-workspace** | Workspace `id` and resource address; spend limit `scope.workspace.workspace_id`, `amount`, `period`; configuration expression references under `configuration.root_module` and nested `module_calls` | Per-agent spend, existing workspaces not changed by this plan, actual billing or early-access eligibility, links that require evaluating arbitrary expressions or module outputs. |
| **CAG004 allowed-sites** | Environment `config.cloud.networking.{unrestricted,limited.{allowed_hosts,allow_package_managers,allow_mcp_servers}}`; agent `tools[].agent_toolset_20260401.{default_config.enabled,configs[].{web_fetch,web_search}.{enabled,allowed_domains,blocked_domains}}`, `mcp_servers[].url.url`; credential `auth.environment_variable.networking.{unrestricted,limited.allowed_hosts}` | Runtime redirects, DNS changes, content behind approved hosts, self-hosted network policy, or which environment a session chooses. |
| **CAG005 risky-tool** | Agent `tools[].agent_toolset_20260401.{default_config,configs[].{bash,write,edit}}` enabled/policy settings; `tools[].mcp_toolset.{default_config,configs[].{name,enabled,permission_policy}}`; `tools[].custom.name`; `execution_identity.aws_role.role_arn` | Whether a person actually reviews a prompt, app-side custom-tool gates, permissions attached to an approved AWS role, or unrecognized risky tool names. |

## Defaults, unknown values, and duplicate entries

Built-in tools are enabled and use `always_allow` by default. MCP toolsets are
enabled and use `always_ask` by default. A per-tool setting overrides its toolset
setting. A missing per-tool setting inherits from the toolset, then the API
default. `auto` does not count as a human gate under the default configuration.
The [permission policy docs](https://platform.claude.com/docs/en/managed-agents/permission-policies)
explain the runtime policies; custom tools have no permission policy because
the application runs them.

Terraform marks several omitted, computed fields as unknown, including
`configs` and `default_config` for an empty built-in toolset, omitted tool
`enabled`/`permission_policy` fields, and omitted `execution_identity`. When the
plan's configuration proves the field was omitted, these checks use documented
defaults. Other unknown values in checked attributes fail closed with “could
not be verified.” If a composite expression contains references and does not
expose a constant value, the plan may not prove a nested field was omitted;
make the relevant settings explicit. Unknowns elsewhere, such as timestamps,
are ignored. Tool subtrees are checked conservatively for unknowns.

Repeated entries for the same tool do not cancel each other out. Each occurrence
is evaluated, and any risky occurrence blocks the plan. The same applies when
multiple MCP toolsets name one server or multiple limits link one workspace.

## Code hosts and secret access

CAG001 permits a code-host MCP server only when every matching toolset has
`default_config.enabled = false` and every enabled override has a non-write
name. Disabling all tools qualifies. A tool name is a heuristic, not proof
that a server is read-only. Restrict permissions on the server too.

Built-in `bash` can run git. `allow_package_managers = true` may reach code hosts
in addition to package registries; the plan cannot tell which destinations will
be used. Its guardrails default is true as a compatibility choice; set it to
false for tighter egress. CAG005 still requires a human gate for bash by default.

There are no path restrictions for built-in `read`, `grep`, `glob`, or `bash`.
**Secrets on the container filesystem are not covered.** Use scoped vault
credentials: their values are substituted into outbound requests and are not
shown to the agent. Write-only fields such as `secret_value_wo`, `token_wo`, and
`access_token_wo` are not stored in plan JSON; these checks do not inspect them.
CAG002 checks secret-looking text in the listed attributes and URL userinfo or
secret query parameters. It is not a general-purpose secret scanner.

## Spend limits

`amount` is a non-negative integer decimal **string**, in minor units of the
organization's billing currency. `"50000"` is $500.00 for USD. The default ceiling
is 50000 per selected period; daily, weekly, and monthly are allowed. This does
not normalize different periods into a monthly budget.

The workspace-scoped limit API is **early access**. The organization must have
access for an apply to succeed. An organization-scoped limit does not satisfy
CAG003. This kit requires a workspace and its cap to be created/updated in the
same plan. A no-op limit is not evidence under this change-only policy; use a
reviewed exception if an existing limit already provides the required coverage.

A known equal workspace ID or a direct configuration reference such as
`anthropic_workspace.demo.id` links the limit. Configuration lookup walks child
modules recursively. An unindexed reference cannot establish an unknown link
for counted/for-each instances; provide known equal IDs or review the plan with
an explicit exception. Unknown or ambiguous links fail closed. Reference
matching identifies dependencies, not the semantics of arbitrary Terraform
expressions; keep the workspace ID expression a direct resource reference.

## Host matching

`allowed_sites` contains plain hostnames. A site matches itself and its
subdomains, case-insensitively and with an optional trailing dot. Suffix lookalikes
such as `docs.example.com.outside.example.com` do not match `docs.example.com`.
Ports and URLs are not accepted as allowlist entries. Credential host wildcards
such as `*.api.example.com` are accepted only when their base hostname is allowed.
Web-search path suffixes are conservatively denied; use a plain hostname.
Enabled web tools need a non-empty `allowed_domains`; `blocked_domains` alone
cannot establish an allowlist. The MCP-server flag is false by default.

## What the provider does not offer

- No per-agent or per-workspace “can commit code” flag.
- No path-level restriction for built-in `read`, `grep`, `glob`, or `bash`.
- No per-agent spend setting; limits attach to workspace, organization, or user scopes.
- No agent workspace attribute. Agents live in the workspace of the provider credentials.
- No Terraform link from an agent to an environment. The environment is selected at session time.
- No workspace-level network setting.

These policies do not assert that the agent and workspace in an example belong
together. Control credentials and session creation outside this kit. Skills,
multiagent configuration, workspace membership, deletion protection, and
custom tool implementations are not covered by these five rules.

## Exceptions and plan handling

Exceptions match exactly on rule ID and resource address and need a nonblank
`reason`. They suppress all findings for that pair, including unknown-value
findings. Review configuration changes alongside policies. Narrow tool and
role allowlists are exact, case-sensitive names or ARNs.

Sensitive attributes, including MCP URLs, are plaintext in plan JSON.
`after_sensitive` is a marker, not encryption or redaction. **Do not upload plan
JSON as a public artifact.** Limit access to saved binary plans too, check the
same plan that will be applied, and delete temporary files after use. Fixtures
in this repository were generated only from fake example data.
