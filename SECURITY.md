# Security Policy

## Supported versions

The latest tagged release is supported. Unreleased or `main`-branch builds are
not covered by this policy.

## Reporting a vulnerability

**Please do not file a public issue for a security problem.**

- **Preferred:** use GitHub's private vulnerability reporting. On this
  repository's **Security** tab, click **Report a vulnerability** to open a
  private disclosure with the maintainer.
- **Alternative:** email the maintainer directly.

Report the following: a description of the issue, the version it affects, and
the steps to reproduce it if you have them.

## What we consider a vulnerability

- **Parsing of untrusted device output.** The exporter reads HTML, JSON and
  `goform` responses from a device that an attacker may control. A crafted
  response that causes a crash, an out-of-bounds read, or a hang is in scope.
- **Credential handling.** A way to extract a username, password or auth token
  from logs, the `/metrics` endpoint, or the process's memory/environment is in
  scope.
- **Endpoint hardening bypass.** A way to reach `/metrics` without the
  configured TLS or basic-auth protection is in scope.

## What is out of scope

- **The switch's own web interface.** The devices this exporter talks to are
  out of scope. This project does not audit third-party firmware.
- **MD5 authentication over plain HTTP.** The credential schemes used by these
  budget switches (an MD5 token, separate MD5 hashes, or a base64 variant) are
  dictated by the devices, not by this exporter. We do not consider the
  inherent weakness of the device's authentication scheme a vulnerability in
  this code.
- **Attacker already on the management LAN.** This exporter assumes a trusted
  management network. An attacker who can already reach the switch's web
  interface directly is out of scope.
- **Missing TLS / basic auth on `/metrics`.** These are opt-in hardening
  features and are documented. Not enabling them is a configuration choice, not
  a vulnerability.

## Response

- We aim to acknowledge a valid report within **7 days**.
- We will not assign blame for a responsibly reported vulnerability.

## Good-faith note

If you are researching these devices for a legitimate purpose and find a way the
exporter mishandles untrusted input, we would rather hear about it here than in
a public issue.
