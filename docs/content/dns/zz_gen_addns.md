---
title: "Active Directory DNS (GSS-TSIG)"
date: 2019-03-03T16:39:46+01:00
draft: false
slug: addns
dnsprovider:
  since:    "v4.XX.X"
  code:     "addns"
  url:      "https://learn.microsoft.com/en-us/windows-server/networking/dns/dynamic-update"
---

<!-- THIS DOCUMENTATION IS AUTO-GENERATED. PLEASE DO NOT EDIT. -->
<!-- providers/dns/addns/addns.toml -->
<!-- THIS DOCUMENTATION IS AUTO-GENERATED. PLEASE DO NOT EDIT. -->

Microsoft Active Directory DNS provider using RFC2136 dynamic updates authenticated with Kerberos (GSS-TSIG).


<!--more-->

- Code: `addns`
- Since: v4.XX.X


Here is an example bash command using the Active Directory DNS (GSS-TSIG) provider:

```bash
ADDNS_NAMESERVER="dc01.example.com" \
ADDNS_KEYTAB_FILE="/etc/krb5.keytab" \
ADDNS_USERNAME="svc_acme" \
ADDNS_REALM="EXAMPLE.COM" \
lego --dns addns -d '*.example.com' -d example.com run
```




## Credentials

| Environment Variable Name | Description |
|-----------------------|-------------|
| `ADDNS_KEYTAB_FILE` | Path to Kerberos keytab file (recommended) |
| `ADDNS_NAMESERVER` | DNS server (domain controller), e.g. dc01.example.com or dc01.example.com:53 |
| `ADDNS_PASSWORD` | Kerberos password (not recommended; use keytab instead) |
| `ADDNS_REALM` | Kerberos realm (e.g. EXAMPLE.COM) |
| `ADDNS_USERNAME` | Kerberos username (required if not using ambient credentials) |

The environment variable names can be suffixed by `_FILE` to reference a file instead of a value.
More information [here]({{% ref "dns#configuration-and-credentials" %}}).


## Additional Configuration

| Environment Variable Name | Description |
|--------------------------------|-------------|
| `ADDNS_DNS_TIMEOUT` | DNS request timeout in seconds (Default: 10) |
| `ADDNS_POLLING_INTERVAL` | Time between DNS propagation checks in seconds |
| `ADDNS_PROPAGATION_TIMEOUT` | Maximum wait time for DNS propagation in seconds |
| `ADDNS_SEQUENCE_INTERVAL` | Time between sequential requests in seconds |
| `ADDNS_TTL` | TTL of the TXT record in seconds (Default: 120) |

The environment variable names can be suffixed by `_FILE` to reference a file instead of a value.
More information [here]({{% ref "dns#configuration-and-credentials" %}}).




## More information



<!-- THIS DOCUMENTATION IS AUTO-GENERATED. PLEASE DO NOT EDIT. -->
<!-- providers/dns/addns/addns.toml -->
<!-- THIS DOCUMENTATION IS AUTO-GENERATED. PLEASE DO NOT EDIT. -->
