---
myst:
  html_meta:
    description: "Overview of ADSys features including dconf, privileges, scripts, AppArmor, network shares, proxy, and certificates."
---

# Feature availability

<!--
TODO: Add the first ADSys version and Ubuntu releases that include this
change once confirmed (for example, if it is not backported to older LTS
releases). Proposed wording:
"Since ADSys 0.18.0 (Ubuntu 26.04 LTS and newer), all features are available
without an Ubuntu Pro subscription."
-->

ADSys applies all policies without requiring an Ubuntu Pro subscription.

```{admonition} Upgrading from older ADSys versions
:class: important

In older versions, ADSys did not apply policies for privileges, scripts,
network shares, AppArmor, network proxy, or certificates on clients without an
Ubuntu Pro subscription. Before upgrading such a client, review the Group
Policy Objects (GPOs) that target it. After the upgrade, these policies can
take effect on the next refresh, even when the client is offline and uses
cached policies.
```

| Features                           | Documentation                                  |
|------------------------------------|------------------------------------------------|
| Join AD from Desktop installer     | {ref}`howto::join-installer`                   |
| Join AD from the command line      | {ref}`howto::join-manually`                    |
| Manage desktop settings with dconf | {ref}`howto::use-gpo`                          |
| Privileges management              | {ref}`exp::privileges`                         |
| Script execution through ADSys     | [Scripts execution](/explanation/scripts)      |
| AppArmor profiles                  | {ref}`exp::apparmor`                           |
| Network shares                     | {ref}`exp::network-shares`                     |
| Network proxy                      | {ref}`exp::network-proxy`                      |
| Certificate auto-enrollment        | {ref}`howto::certificates-index`               |
