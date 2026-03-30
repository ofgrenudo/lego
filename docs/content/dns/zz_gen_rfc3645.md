---
title: "RFC3645 (GSS-TSIG)"
date: 2019-03-03T16:39:46+01:00
draft: false
slug: rfc3645
dnsprovider:
  since:    "v4.XX.X"
  code:     "rfc3645"
  url:      "https://learn.microsoft.com/en-us/windows-server/networking/dns/dynamic-update"
---

<!-- THIS DOCUMENTATION IS AUTO-GENERATED. PLEASE DO NOT EDIT. -->
<!-- providers/dns/rfc3645/rfc3645.toml -->
<!-- THIS DOCUMENTATION IS AUTO-GENERATED. PLEASE DO NOT EDIT. -->

Microsoft Active Directory DNS provider using RFC2136 dynamic updates authenticated with Kerberos RFC3645 (GSS-TSIG).


<!--more-->

- Code: `rfc3645`
- Since: v4.XX.X


Here is an example bash command using the RFC3645 (GSS-TSIG) provider:

```bash
RFC3645_NAMESERVER="dc01.example.com" \
RFC3645_KEYTAB_FILE="/etc/krb5.keytab" \
RFC3645_USERNAME="svc_acme" \
RFC3645_REALM="EXAMPLE.COM" \
lego --dns rfc3645 -d '*.example.com' -d example.com run
```




## Credentials

| Environment Variable Name | Description |
|-----------------------|-------------|
| `RFC3645_KEYTAB_FILE` | Path to Kerberos keytab file (recommended) |
| `RFC3645_NAMESERVER` | DNS server (domain controller), e.g. dc01.example.com or dc01.example.com:53 |
| `RFC3645_PASSWORD` | Kerberos password (not recommended; use keytab instead) |
| `RFC3645_REALM` | Kerberos realm (e.g. EXAMPLE.COM) |
| `RFC3645_USERNAME` | Kerberos username (required if not using ambient credentials) |

The environment variable names can be suffixed by `_FILE` to reference a file instead of a value.
More information [here]({{% ref "dns#configuration-and-credentials" %}}).


## Additional Configuration

| Environment Variable Name | Description |
|--------------------------------|-------------|
| `RFC3645_DNS_TIMEOUT` | DNS request timeout in seconds (Default: 10) |
| `RFC3645_POLLING_INTERVAL` | Time between DNS propagation checks in seconds |
| `RFC3645_PROPAGATION_TIMEOUT` | Maximum wait time for DNS propagation in seconds |
| `RFC3645_SEQUENCE_INTERVAL` | Time between sequential requests in seconds |
| `RFC3645_TTL` | TTL of the TXT record in seconds (Default: 120) |

The environment variable names can be suffixed by `_FILE` to reference a file instead of a value.
More information [here]({{% ref "dns#configuration-and-credentials" %}}).




## More information



<!-- THIS DOCUMENTATION IS AUTO-GENERATED. PLEASE DO NOT EDIT. -->
<!-- providers/dns/rfc3645/rfc3645.toml -->
<!-- THIS DOCUMENTATION IS AUTO-GENERATED. PLEASE DO NOT EDIT. -->
