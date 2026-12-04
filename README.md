# claude-agent-guardrails

Check Terraform plan JSON for risky Claude Managed Agents configuration before
`terraform apply`, using OPA/Rego and Conftest.

Published by [Agent Infra Index](https://agentinfraindex.com).
**Not affiliated with or endorsed by Anthropic.**

Agents get tools, spend capacity, and network reach from infrastructure
configuration. These five checks block changes that exceed the configured
boundaries. Tested with the public beta provider `anthropics/anthropic` **0.1.0**,
Terraform **1.11+**, Conftest **0.71.1**, and OPA **1.21.1**. Beta attributes may change.

## Quick start

Install Terraform and jq. Vendor this kit's `policy/`, `config/`, and `scripts/`
into your infrastructure repository, then run:

```sh
scripts/install-tools.sh .tools
export PATH="$PWD/.tools:$PATH"
# Save the plan that you intend to apply:
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
conftest test --policy policy --data config plan.json
# Only after a successful check and your normal review: terraform apply tfplan
```

Set the real `organization_id` and use real credentials for your infrastructure.
The examples alone use `organization_id = "unchecked"` with a fake API key for
offline plans. Do not copy that opt-out into real provider configuration.

**Plan JSON can contain sensitive values in plaintext**, including MCP URLs.
`after_sensitive` only marks them. Do not upload plan JSON as public artifacts;
protect saved binary plans too.

## Checks

| ID | What it checks |
| --- | --- |
| CAG001 | Code-host MCP access, custom commit tools, credential destinations, environment hosts. |
| CAG002 | Secret-looking literals in prompts/metadata/URLs, secret-reading tool names, unrestricted credential networking. |
| CAG003 | Workspace `scope.workspace` spend limits, integer-string `amount`, and allowed `period`. |
| CAG004 | Environment `networking`, web-tool `allowed_domains`, MCP URL hosts, credential hosts. |
| CAG005 | Built-in `bash`/`write`/`edit` permission policies, risky MCP/custom tools, AWS execution roles. |

Only creates and updates (including replacements) are checked. Unknown checked
values fail closed; proven omitted computed fields use documented defaults.
Any risky duplicate tool entry blocks the plan. See the
[exact attribute coverage and limitations](docs/rule-coverage.md).

## Offline demo

```sh
scripts/demo.sh
```

Actual output from the committed real-plan fixtures:

```text
SAFE: passed (exit 0)
RISKY: blocked (exit 1)
CAG001 anthropic_beta_agent.demo: mcp_servers exposes a code host; remove it or disable its toolset by default and enable only read tools.
CAG002 anthropic_beta_agent.demo: system contains a secret-looking literal; remove it and use a scoped vault credential.
CAG003 anthropic_workspace.demo: workspace spend cap could not be verified; add a spend limit in this plan with scope.workspace.workspace_id referencing this workspace (or its known id).
CAG004 anthropic_beta_agent.demo: mcp_servers.url.url is outside allowed_sites or could not be verified; use an approved HTTP(S) hostname.
CAG004 anthropic_beta_environment.demo: config.cloud.networking is unrestricted; use limited.allowed_hosts from guardrails.allowed_sites.
CAG005 anthropic_beta_agent.demo: tools.bash is enabled without a human gate; set permission_policy to a gated_policies value or disable it.
DEMO: passed; all five rule IDs found.
```

Run the demo from this kit’s checkout; it runs offline. To reproduce fixtures with the pinned provider installed,
run `scripts/check-fixtures.sh`; it makes no Anthropic calls and never applies.
The extra module fixture exercises nested references, computed defaults, and an
unknown prompt. Run `scripts/check-edge-fixture.sh` to check its expected denials.

## Boundaries and configuration

This is a plan check, not a runtime sandbox. Built-in bash can run git, and
package-manager access may reach code hosts. There are no built-in file-path
restrictions: **secrets on the container filesystem are not covered**. Use scoped
vault credentials for outbound secret substitution. Tool and host names are
heuristics. Workspace spend limits require early-access API availability, and
agents are not linked to a workspace or environment by Terraform attributes.

Edit [config/guardrails.yaml](config/guardrails.yaml), loaded at
`data.guardrails` by `--data config`. Defaults cap each changed workspace at
50000 minor units per allowed period, permit example documentation/API hosts,
and require `always_ask` for risky built-ins. Review the host list before use.
Exact rule/address exceptions require a reason:

```yaml
exceptions:
  - rule: CAG005
    address: anthropic_beta_agent.ops
    reason: The application owner reviewed and gates these operations.
```

## CI and contributing

Copy the [Terraform policy workflow](examples/github-action/terraform-policy-check.yml)
into your infrastructure repository; it includes a saved-plan variant. Pin the
policy checkout to a reviewed commit, or vendor `policy/` and `config/`. The kit's
[CI](.github/workflows/ci.yml) tests policies, validates examples, reproduces
fixtures, and scans for secrets.

See [contributing](CONTRIBUTING.md), [writing a rule](docs/writing-your-own-rule.md),
[security reports](SECURITY.md), and the
[guide on Agent Infra Index](https://agentinfraindex.com/guides/claude-agent-guardrails/).
Licensed under [Apache-2.0](LICENSE). Copyright 2026 Agent Infra Index.
