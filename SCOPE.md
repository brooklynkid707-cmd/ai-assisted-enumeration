# Scope, authorization and responsible use

`aienum` is a reconnaissance **triage** tool. It is built to be run against
systems you own or systems whose owner has given you written permission to
test. Unauthorized port scanning, banner grabbing or enumeration of someone
else's infrastructure is illegal in most jurisdictions (for example under the
US Computer Fraud and Abuse Act and the UK Computer Misuse Act) and violates
the acceptable-use policies of every cloud provider.

## How the tool enforces scope

1. **Every run needs a scope file.** There is no `--no-scope` flag. The scope
   file is the machine-readable twin of your rules-of-engagement document.
2. **Artifacts are filtered, not trusted.** Nmap XML, DNS, HTTP, TLS and bucket
   files frequently contain hosts you did not intend to assess (a partner's
   portal, a CDN edge, a shared load balancer). Any asset that does not match
   the allowlist is discarded before triage, counted, and listed in the report
   so you can show reviewers what was excluded.
3. **Live scanning is off by default.** The `live` command refuses to open a
   socket unless the scope file says `allow_live: true` **and** the target
   matches the allowlist. Both checks happen in the collector's constructor,
   before any packet is sent.
4. **Excludes win.** A host listed under `exclude` is refused even if a CIDR
   under `targets` would include it. Use this for carve-outs such as ISP
   equipment, third-party SaaS and out-of-scope production systems.
5. **One host per live run.** The live scanner takes a single `--target`; it
   will not sweep a range. That is deliberate.

## Scope file format

```yaml
engagement: "Example Corp external attack-surface review"
authorized_by: "security-lead@example.com (RoE v1.2, 2026-10-01)"
allow_live: false            # set true only for hosts you control

targets:
  - 203.0.113.0/24           # CIDR
  - 198.51.100.10            # single address
  - example.com              # exact hostname
  - "*.example.com"          # any subdomain
  - examplecorp-backups.s3.amazonaws.com   # cloud resources are assets too

exclude:
  - 203.0.113.250            # ISP-owned load balancer
```

Check what a scope file accepts without running anything:

```bash
python -m aienum check-scope --scope samples/scope.yaml 203.0.113.10 198.51.100.5 evil.example.net
```

## Before you run against anything real

- Obtain written authorization that names the IP ranges, domains and cloud
  resources, the testing window, and an emergency contact.
- Put that authorization reference in `authorized_by` so it appears in every
  report.
- Prefer artifact mode. Run the scanners you are already authorized to run
  (Nmap, your DNS tooling, your TLS scanner) and feed their output to `aienum`.
  The live collector exists for lab validation and small confirmations, not as
  a replacement for a proper scanner.
- If you use the LLM backend, remember that finding evidence (banners, titles,
  bucket keys) leaves your machine and goes to the model provider. Do not send
  data you are not permitted to share with a third party.

## Responsible use of the AI backend

The `llm` backend is optional and disabled unless two environment variables
are set. It only ever *re-scores* findings that the deterministic rules
engine already produced; it cannot add findings, cannot invent assets, and
cannot trigger any scanning. Its output is validated against a strict JSON
contract and any malformed result falls back to the rules verdict. See the
README section "Responsible use of AI in security operations" for the
limits (hallucination, prompt injection, non-determinism) and how the tool
mitigates them.
