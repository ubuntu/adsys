---
myst:
  html_meta:
    description: "Learn how to set up Active Directory on Windows Server, configure Ubuntu clients, and manage them with ADSys Group Policy Objects."
---

(tutorial::getting-started)=
# Getting started with ADSys

{term}`ADSys` bridges between {term}`Active Directory` (AD) on a centralized Windows server and
Ubuntu {term}`clients` on the same network.

```{admonition} This is a multi-part tutorial
:class: important
In [Part 1](tutorial::active-directory), you will set up an AD environment
on Windows Server.

In [Part 2](tutorial::ubuntu-client), you will configure an Ubuntu client to
integrate with AD.

In [Part 3](tutorial::adsys-integration), you will use ADSys to manage an Ubuntu
machine from AD.
```

To learn how ADSys can be used for {term}`on-premises` management of Ubuntu
machines from AD, you need a {term}`Windows Server` configured for AD, and at
least one Ubuntu client machine configured to join to the AD domain.

If you use a different domain, replace `example.test` with its name in the
commands and paths below.

```{dropdown} (Optional) Using virtual machines for this tutorial
This tutorial can be followed using virtual machines for both Windows Server
and Ubuntu Desktop, using your preferred virtualization software. While a full
virtualization guide is outside the scope of this tutorial, the general steps
are described below. Connect both VMs to the same network and reserve the
Windows Server's IP address.

## Windows

* Make sure you have 40 GB of storage available for installation
* Download an image for Windows Server from [Microsoft Evaluation Center](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2022)
* Create the VM, selecting {guilabel}`Standard Evaluation (Desktop Experience)` and {guilabel}`Custom: Install Windows only` when prompted

## Ubuntu

* Check that you have 20 GB of storage available for installation
* Download an image for Ubuntu Desktop from [Ubuntu releases](https://releases.ubuntu.com/)
* Create the VM and ensure that the Ubuntu VM has internet access
```

(tutorial::active-directory)=
## Part 1. Windows Server configuration

If you already have a Windows Server with an AD environment configured, skip to
[Part 2](tutorial::ubuntu-client).

### Prerequisites

* A physical or virtual machine running Windows Server 2019 or 2022 (Desktop Experience)
* A {term}`static IP` address configured on Windows Server
* Administrative access to the server

```{tip}
For convenience, we recommend that you set a simple name for the server.
```

### Install Active Directory Domain Services

Before promotion to a {term}`domain controller`, certain features must be
installed on the server.

In Server Manager, go to {menuselection}`Manage --> Add Roles and Features`,
then complete the following steps:

* For **Installation type**, select {guilabel}`Role-based or feature-based
installation`
* In **Server selection**, ensure that your server is selected
* In **Server roles**, check {guilabel}`Active Directory Domain Services` and
add required features
* Continue to **Confirmation** and {guilabel}`Install` the roles, services, and
features on the server

When installation is finished, close the wizard.

### Promote server to domain controller

The server must now be promoted to a domain controller to enable centralized
management of {term}`group policies`, authentication and network resources through AD.

After installing AD domain services, a notification ({octicon}`alert;1em;sd-text-warning`) appears in {term}`Server Manager`.

Click on the notification icon, and select {guilabel}`Promote this server to a
domain controller`, then complete the following steps:

* In **Deployment Configuration**, select {guilabel}`Add a new forest` and
enter a domain name, such as `example.test`
* For **Domain Controller Options**, confirm the selection of {guilabel}`Domain
Name System (DNS) server` and {guilabel}`Global Catalog (GC)`, and enter a
Directory Services Restore Mode (DSRM) password
* Skip the **DNS Options** page, as DNS will be automatically configured
* In **Additional Options** and **Paths**, verify that the default settings are
correct
* Finally, confirm your selections in **Review Options** and after
**Prerequisites Check**, click {guilabel}`Install`

Wait for Windows Server to restart, then sign in as the domain administrator.

(tutorial::ubuntu-client)=
## Part 2. Ubuntu client configuration

In this part of the tutorial, you will configure an Ubuntu machine to join the AD domain.

If you already have an Ubuntu Desktop machine joined to an AD domain, skip to
[Part 3](tutorial::adsys-integration).

### Prerequisites

* An Ubuntu Desktop machine with network connectivity to the Windows Server
* Availability of {term}`sudo` privileges on the Ubuntu machine
* The Windows Server's IPv4 address and domain name
* A domain DNS server that can also resolve names outside the domain, so the
  Ubuntu client can reach the package archive

```{note}
In this tutorial, you will use ADSys with Ubuntu Desktop.

ADSys can also be used to manage Ubuntu Server with AD.
```

### Update and install required packages on Ubuntu

Open a terminal and update the package list with {term}`apt`, using {term}`sudo` for elevated privileges:

```{code-block} text
:caption: Ubuntu client
sudo apt update
```

Install required packages, including tools for joining the domain ({term}`realmd`)
and authentication ({term}`SSSD`, {term}`kerberos`):

```{code-block} text
:caption: Ubuntu client
sudo apt install realmd sssd sssd-tools adcli samba-common samba-common-bin krb5-user -y
```

If prompted for a default Kerberos realm, enter the domain name in uppercase,
such as `EXAMPLE.TEST`.

### Configure DNS

On Ubuntu Desktop, NetworkManager manages the network connection. List the
active connections:

```{code-block} text
:caption: Ubuntu client
nmcli -f NAME,UUID,DEVICE connection show --active
```

Set the DNS server and search domain. Replace the placeholders with the UUID
of the connection that reaches the domain controller, the controller's IPv4
address, and your domain name:

```{code-block} text
:caption: Ubuntu client
sudo nmcli connection modify uuid "<Connection_UUID>" \
  ipv4.dns "<Windows_Server_IP>" \
  ipv4.dns-search "<Domain_Name>" \
  ipv4.ignore-auto-dns yes \
  ipv6.ignore-auto-dns yes
sudo nmcli connection up uuid "<Connection_UUID>"
```

Verify domain discovery. The output should show `server-software: active-directory`.

```{terminal}
:user: <ubuntu-user>
:host: <ubuntu-host>
:dir:

realm discover example.test

example.test
  type: kerberos
  realm-name: EXAMPLE.TEST
  domain-name: example.test
  configured: no
  server-software: active-directory
  client-software: sssd
```

### Check the clocks

Compare the UTC time on the domain controller and the Ubuntu client.
Kerberos rejects authentication if the clocks differ by more than the
domain's tolerance, which is five minutes by default.

```{code-block} powershell
:caption: Windows Server
(Get-Date).ToUniversalTime().ToString('u')
```

```{code-block} text
:caption: Ubuntu client
date -u
```

If the clocks differ by several minutes, synchronize them before joining the
domain. They can use different time sources.
See the [Windows Time service settings](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings)
or [Ubuntu time synchronization](https://documentation.ubuntu.com/server/explanation/networking/about-time-synchronisation/)
if you need to configure a time source.

### Join Ubuntu to the Active Directory domain

Join the Ubuntu client to the domain as the administrator user (default):

```{code-block} text
:caption: Ubuntu client
sudo realm join example.test
```

Check that the output lists the domain and shows `configured: kerberos-member`.

```{code-block} text
:caption: Ubuntu client
realm list
```

### Enable home directory creation

By default, SSSD does not create home directories for domain users. Enable the
`pam_mkhomedir` module:

```{code-block} text
:caption: Ubuntu client
sudo pam-auth-update --enable mkhomedir
```

```{admonition} ADSys and SSSD
:class: note
You can find an explanation of the relationship between ADSys and SSSD in our
[reference architecture](ref::adsys-arch) documentation.
```

(tutorial::adsys-integration)=
## Part 3. Using ADSys to manage Ubuntu clients with Active Directory

In this part, you will create a test user for your domain, link a Group
Policy Object (GPO) to the user's organizational unit, and sign in to verify
that ADSys applies the policy.

### Prerequisites

* An Ubuntu Desktop client that is joined to an AD domain
* SSSD configured for user authentication, with automatic home directory creation
* An account on Windows Server that can manage users, policies, and templates

### Install ADSys on Ubuntu

ADSys can be installed directly from the Ubuntu archive. The `scp` step below
also requires an SSH server on the Ubuntu client:

```{code-block} text
:caption: Ubuntu client
sudo apt install adsys openssh-server
```

On Windows Server, run `Get-Command scp` in PowerShell. If it cannot find
`scp`, open PowerShell as administrator and install the OpenSSH Client:

```{code-block} powershell
:caption: Windows Server
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

### Generate and deploy admin templates

Generate the {term}`policy templates` on the Ubuntu client using the
[`adsysctl`](ref::adsysctl) command:

```{code-block} text
:caption: Ubuntu client
cd ~
adsysctl policy admx lts-only
```

This writes `Ubuntu.admx` and `Ubuntu.adml` into the current directory. Use
`adsysctl policy admx all` instead if the client runs a non-LTS release and
you need release-specific overrides.

To copy the templates to your Windows home directory, run the following in
PowerShell on the server. Replace `<Ubuntu_User>` with the account that
exported the files and `<Ubuntu_IP>` with the client's IP address:

```{code-block} powershell
:caption: Windows Server
Set-Location $HOME
scp "<Ubuntu_User>@<Ubuntu_IP>:Ubuntu.admx" .
scp "<Ubuntu_User>@<Ubuntu_IP>:Ubuntu.adml" .
```

In File Explorer, open the domain's `Policies` directory:

```{code-block} text
:caption: Windows Server
\\example.test\SYSVOL\example.test\Policies
```

Create the `PolicyDefinitions` directory if it does not exist.

```{note}
When the Central Store exists, Group Policy Management uses it instead of the
local `C:\Windows\PolicyDefinitions`. If you are creating the Central Store,
copy the contents of `C:\Windows\PolicyDefinitions` into it first to keep the
Windows templates available. If the store already exists, leave its other
templates in place.
```

Copy `Ubuntu.admx` to `PolicyDefinitions` and `Ubuntu.adml` to
`PolicyDefinitions\en-US`. Create the `en-US` directory if needed.

### Create an organizational unit and test user

You can apply GPOs to groups of users using organizational units (OUs).

In Server Manager, open {menuselection}`Tools --> Active Directory Users and Computers`.
Right-click the domain, choose {menuselection}`New --> Organizational Unit`,
and name it `MainOffice`.

Right-click `MainOffice` and choose {menuselection}`New --> User`. Fill in
{guilabel}`Full name` and enter `testuser` in {guilabel}`User logon name`.
Select {guilabel}`Next` and set a password. Clear
{guilabel}`User must change password at next logon` for this test user, then
select {guilabel}`Next` and {guilabel}`Finish`.

### Create and link a GPO for the test user

Open {menuselection}`Tools --> Group Policy Management`.

Expand the forest, {menuselection}`Domains`, and your domain. Right-click the
`MainOffice` OU and choose
{guilabel}`Create a GPO in this domain, and Link it here...`.

Name the GPO `GeneralUbuntuDesktopPolicy`, then right-click it and choose
{guilabel}`Edit`.

In this tutorial, use the user setting:

{menuselection}`User Configuration --> Policies --> Administrative Templates --> Ubuntu --> Desktop --> Shell --> List of desktop file IDs for favorite applications`.

Enable the policy setting and enter a list of valid desktop file IDs. Use a
list that differs from the current dock. For example, to pin only Files:

```text
org.gnome.Nautilus.desktop
```

````{tip}
You can check the files available on the Ubuntu client with:

```{code-block} text
:caption: Ubuntu client
ls /usr/share/applications
```
````

### Apply the GPOs with ADSys

On the Ubuntu client, sign out. At the sign-in screen,
select {guilabel}`Not listed?` and sign in as `testuser@example.test` with the
test user's password. ADSys applies the policy at sign-in. The dock shows the
apps you set in the policy and the user cannot change the list while the policy
applies.

To confirm which GPO applied, open a terminal in the test user's desktop
session and run:

```{code-block} text
:caption: Ubuntu client
adsysctl policy applied
```

The output should include `GeneralUbuntuDesktopPolicy`. If you change the
policy again while signed in, run `adsysctl update` as the test user, without
`sudo`, to apply the change.

### Additional information

You can find more detail on topics covered in this tutorial in the rest of the documentation:

* [Joining machine to AD during installation](howto::join-installer)
* [Using GPO with Ubuntu](howto::use-gpo)
* [The `adsysctl` command](ref::adsysctl)
