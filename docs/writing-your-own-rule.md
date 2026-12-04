# Writing a rule

1. Confirm the attribute exists in the pinned provider's resource docs. Note
   which fields are optional, computed, sensitive, or write-only.
2. Add one `policy/cagNNN_name.rego` file in `package main`. Use Rego v1 syntax.
   Iterate `changed`, which includes creates, updates, and replacements with
   non-null `change.after`, including child-module addresses.
3. Emit a finding with `rule`, `address`, and `detail`. The shared `deny` rule
   adds the ID and address and applies exact-address exceptions with a reason.
   Describe a fix without printing any plan attribute value.
4. Add relevant paths to `checked_paths` for fail-closed unknown handling.
   Do not turn an unknown expression into a safe default. `default_unknown`
   permits only documented defaults whose omission the configuration proves.
5. Test with inline plans in a `*_test.rego` file, then a real provider plan
   where feasible. Update configuration, coverage notes, and README.

Example finding structure:

```rego
package main

findings contains {"rule": "CAG006", "address": r.address, "detail": "Set deletion_protection to true."} if {
    some r in changed
    r.type == "anthropic_beta_agent"
    r.change.after.deletion_protection == false
}
```

This is an extension example, not one of the shipped five checks. A finished
extension must also decide how missing and unknown deletion protection behave.
Run `opa test policy config` and `conftest verify --policy policy --data config`.

`data.guardrails` comes from the top-level `guardrails:` mapping in
`config/guardrails.yaml`. Tool defaults resolve from per-tool configuration to
toolset configuration to API defaults. Never merge duplicate configuration
entries into a single last-wins object: any risky entry must be denied.
