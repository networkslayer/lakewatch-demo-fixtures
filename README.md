# Lakewatch demo fixtures

Public, synthetic application and detection inputs for a disposable defensive sandbox. No real customer data, credentials or workspace endpoints belong here.

The committed Log4j manifest and SBOM are inert historical fixtures. Never build or run the vulnerable baseline. The Docker build guard requires a patched version before dependency resolution. See [app/README.md](app/README.md).

The initial Kubernetes manifest is a benign static document workload used to verify network containment. It does not represent a patched Java rollout. A checked Java artifact and immutable image digest must replace it before that claim is made.

Native Lakewatch YAML uses placeholder catalog/warehouse settings; render these for the target workspace before validation.
