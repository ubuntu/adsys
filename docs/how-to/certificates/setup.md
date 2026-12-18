---
myst:
  html_meta:
    description: "Steps to set up certificate auto-enrollment for ADSys."
---

(howto::certificates-setup)=
# Set up certificate auto-enrollment

```{include} ../../pro_content_notice.txt
    :start-after: <!-- Include start pro -->
    :end-before: <!-- Include end pro -->
```

Certificate auto-enrollment is a key component of Ubuntu’s Active Directory GPO support.
This feature enables clients to seamlessly enroll for certificates from Active Directory Certificate Services.

The certificate policy manager allows clients to enroll for machine certificates from **Active Directory Certificate Services**. The native LDAP method writes certificates and private keys directly to disk; the legacy CEPCES method delegates tracking and refreshes to [`certmonger`](https://www.freeipa.org/page/Certmonger).

Unlike the other ADSys policy managers which are configured in the special Ubuntu section provided by the ADMX files (Administrative Templates), settings for certificate auto-enrollment are configured in the Microsoft GPO tree:

* `Computer Configuration > Policies > Windows Settings > Security Settings > Public Key Policies > Certificate Services Client - Auto-Enrollment`

![Certificate GPO tree view](../../images/explanation/certificates/certificate-settings.png)

## Prerequisites

### Active directory

You will need an installation of ADSys on a client Ubuntu Machine and the client should be joined to an {term}`Active Directory` (AD) domain.
Please refer to our how-to guides on setting up the Ubuntu client machine:

- [Join machine to AD during installation](../../how-to/join-ad-installation.md)
- [Join machine to AD manually](../../how-to/join-ad-manually.md)
- [Install ADSys](../../how-to/set-up-adsys.md)

For the Windows {term}`domain controller`, refer to:

- [Set up AD](../../how-to/set-up-ad.md)

### Required packages

The required packages depend on the certificate enrollment method configured in `/etc/adsys.yaml`.

#### LDAP enrollment

No additional client package is required beyond ADSys.

On the Windows side, the `Certification Authority` role is required, and domain controllers must accept LDAP StartTLS. The domain controller's StartTLS certificate does not need to be trusted by the Ubuntu client in advance: on the first enrollment ADSys bootstraps trust through the mutually authenticated Kerberos channel and then installs the discovered CA, so subsequent refreshes verify the certificate chain normally.

The client must be able to reach, through any intermediate firewall:

* the domain controllers on TCP port 389 (LDAP with StartTLS), in addition to the Kerberos ports already required for domain membership,
* the certificate authority on TCP port 135 and its dynamic RPC ports (MS-ICPR enrollment endpoint).

#### CEPCES enrollment

The following packages must be installed on the client:

* [`certmonger`](https://www.freeipa.org/page/Certmonger) — daemon that monitors and updates certificates
* `python3-samba` — Samba Python bindings
* `python3-cepces` — CEPCES helper for certmonger

```bash
sudo apt install certmonger python3-samba python3-cepces
```

On the Windows side, the following roles must be installed and configured:

* `Certification Authority`
* `Certificate Enrollment Policy Web Service`
* `Certificate Enrollment Web Service`

Network Device Enrollment Service (NDES) is not required. ADSys retrieves the
issuing CA's chain from Active Directory before contacting CEP/CES. Publish the
root CA certificate in the forest's `Certification Authorities` container and
any intermediate CA certificates in its `AIA` container, under
`CN=Public Key Services,CN=Services,CN=Configuration,<forest DN>`.
ADSys adds only the root of the discovered chain to the system trust store.
Configure the CEP/CES HTTPS servers to send the intermediate certificates
required to validate their server certificates.

If the chain is not published in AD, ADSys retains the NDES fallback. You can
instead provision the required CA certificates in Ubuntu's system trust store
before enrollment. This also applies when using an explicit HTTPS policy server
that has no issuing CA certificate discovered through LDAP.
