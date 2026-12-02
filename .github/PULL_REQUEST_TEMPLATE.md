## What changed and why

<!-- One or two sentences: what did you change, and what problem does it solve? -->

## Type of change

<!-- Check the box that applies. -->
- [ ] New device support
- [ ] Bug fix
- [ ] Feature / improvement
- [ ] Documentation
- [ ] Test / coverage
- [ ] CI / tooling
- [ ] Other (describe below)

## Checklist

- [ ] I ran `make check` and it passes (formatting, vet, build, tests under `-race`, coverage floors)
- [ ] If I touched the collector, parsers, or HTTP layer: I ran `make acceptance`
- [ ] If I touched dependencies: I ran `make vuln`
- [ ] I did **not** rename any metrics, config keys, or the `-c` flag (these are the public contract — see AGENTS.md "Backward compatibility")
- [ ] If I added device support: I added a test fixture (`internal/switchclient/testdata/`) and, ideally, a `fakeswitch` profile
- [ ] If the change is user-facing: I updated `README.md` and/or `COMPATIBILITY.md`

## Device support (only if adding a new device)

- **Model:** 
- **Firmware version:** 
- **Firmware family:** `html` / `json` / `reasy`
- **PoE tested:** yes / no / not applicable
- **Link to the issue / captured page:** 

## Related issue

<!-- Link the issue this PR addresses, e.g. "Fixes #123" or "Closes #456". -->
