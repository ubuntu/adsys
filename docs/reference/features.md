---
myst:
  html_meta:
    description: "Overview of ADSys features including dconf, privileges, scripts, AppArmor, network shares, proxy, and certificates."
---

# Feature availability

ADSys applies all policies without an Ubuntu Pro subscription.

Before upgrading clients without a subscription, review the Group Policy
Objects (GPOs) that target them. Previously skipped policies can take effect
on the next refresh, including when the client uses cached policies offline.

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
