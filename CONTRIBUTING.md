# Contributing

Use plain language and fake values. Agent Infra Index maintains this project.
See [writing a rule](docs/writing-your-own-rule.md) before changing policies.

Install Terraform 1.11 or later and jq, then run:

```sh
scripts/install-tools.sh .tools
export PATH="$PWD/.tools:$PATH"
opa fmt -w policy
opa check --strict policy
opa test policy config
conftest verify --policy policy --data config
scripts/demo.sh
scripts/check-edge-fixture.sh
for example in safe risky module-defaults; do
  terraform -chdir="examples/$example" init -backend=false -input=false -lockfile=readonly
  terraform -chdir="examples/$example" validate
done
scripts/check-fixtures.sh
scripts/check-public.sh
gitleaks git --redact
```

`regen-fixtures.sh` installs the pinned provider if needed and runs real plans
with a fake key. It never applies resources. It normalizes only the top-level
timestamp and Terraform version. Review fixture diffs for unexpected changes.
The demo and Rego tests run offline after the tools are installed.

Add tests for allow, deny, unknown values, duplicate overrides, and exceptions.
Keep messages free of values from plan attributes. Changes to defaults or the
provider version need updated coverage notes and regenerated fixtures. PRs
should describe the changed behavior and the checks run.

Contributions are licensed under Apache-2.0. Report security issues using
[SECURITY.md](SECURITY.md).
