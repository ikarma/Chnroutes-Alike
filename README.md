# chnroutes-alike

Personal collection of IP ranges not in China but work good enough

## Table of contents

- [Overview](#overview)
- [Installation](#installation)
- [Usage](#usage)
- [Contributing](#contributing)
- [License](#license)

## Overview

This is a personal collection of IP ranges not in China but work good enough. The script `verify.rb` verifies routes for those ranges by running MTR traces and classifying the backbone each trace passes through.

## Installation

`verify.rb` requires Ruby and an MTR build with JSON and ASN lookup support. MTR must have the permissions or capabilities needed to send probes.

For remote checks, Ruby runs locally. Only MTR and noninteractive SSH access are needed on the probing host. SSH aliases, users, ports, and keys use your usual SSH config.

## Usage

```sh
ruby verify.rb -n 209.209.58.0/23
ruby verify.rb --ssh probe-host --interface eth0 -n 209.209.58.0/23 -v
ruby verify.rb --file chnroutes-alike.txt --count 2
ruby verify.rb --all --ssh probe-host
ruby verify.rb -n 192.0.2.1 --expect 9929
```

### Choosing what to check

Without `--network`, the default is to check sections labelled CN2, CN2 GIA, 9929/CUVIP, CMIN2, or CTGNET. `--all` includes every section. Expected routes come from the section heading; alternatives such as `CN2 GIA / CUVIP` accept either family. `--expect` overrides the expected profile. A direct network check without `--expect` reports whatever recognized backbone it finds.

### Tracing options

The default trace covers TTLs 1–30 with three MTR cycles and four concurrent commands. Use `--ttlrange`, `--cycles`, and `--jobs` to change those limits.

- `--count` samples multiple addresses per network, reporting every sample separately so conflicting routes remain visible.
- Inconclusive traces retry up to two more targets (`--retries`).
- Every MTR/SSH command has a 60-second deadline (`--timeout`).
- `/31` and `/32` networks are supported.
- `--interface` selects the outgoing interface on the host running MTR.
- `--ignore IP,CIDR` excludes specified responders from classification and may be repeated.
- `--verbose` shows every hop and retry; otherwise the output includes only recognized backbone evidence.

### Detection

Detection combines MTR's ASN lookups with router-prefix fallbacks for CN2 (`59.43.0.0/16`), Telecom 163 (`202.97.0.0/16`), Unicom 9929 (`218.105.0.0/16`, `210.51.0.0/16`), Unicom 4837 (`219.158.0.0/16`), and Mobile CMNET. ASN results also identify CUG (AS10099), CMIN2 (AS58807), CMI (AS58453), and CTGNET (AS23764). Unknown ASNs do not prevent prefix-based detection. CUG alone is not evidence of 9929, and the destination itself is excluded from transit classification.

CN2 GIA is reported only as a **candidate** when at least two distinct CN2 routers respond, no conflicting backbone segment is observed, and probing starts at TTL 1. One AS4134 interface outside `202.97.0.0/16` after the last CN2 hop is treated as a possible handoff, not proof of 163 transit. It remains visible in the evidence and output; multiple such hops or an AS4134 hop within the CN2 segment still produce a mixed-route warning.

`--allow-one-20297` optionally tolerates one `202.97.0.0/16` access hop before the first CN2 hop, independently of that possible handoff. The allowed hop stays visible in the evidence. Additional `202.97.*` transit hops still produce a mixed-route warning for a GIA expectation. Such a warning does not establish CN2 GT, since interface ownership alone does not determine the service tier.

### Limits

Ignoring hops or using a shorter TTL window removes evidence. Silent routers, ASN registration differences, and MTR's single reported responder per TTL limit classification. These are forward paths from the probing host to the target; they cannot establish the reverse path or a commercial service tier. A target need not answer for its visible transit path to be classified.

### Exit status

- `0`: every sample matches an expected profile (or has a recognized backbone if none was specified).
- `1`: mismatches or inconclusive results.
- `2`: invalid input, SSH/MTR failures, or malformed reports.

Operational failures stop queued work and retain the original diagnostic. `MATCH` for `cn2-gia` means a candidate matching the heuristic, not confirmed GIA.

### Background

The detection rules were informed by [zhanghanyun/backtrace's router signatures](https://github.com/zhanghanyun/backtrace/blob/55956a8447c0ce3c49c403d61d9837f71d3c2e00/asn.go) and [oneclickvirt/backtrace's route evidence rules](https://github.com/oneclickvirt/backtrace/blob/e29587df0ef461331724f388e439cb6aa47762b9/bk/route_classification.go). Unlike a return-route checker aimed at Chinese destinations, this verifier does not infer GIA/GT solely from the order of AS4134 and AS4809 hops.

## Contributing

Run the regression suite with `ruby -Itest test/verify_test.rb` (requires the `minitest` gem). The tests use synthetic MTR reports and fake MTR/SSH commands; they do not send network probes.

## License

Unlicense. See [LICENSE](LICENSE).
