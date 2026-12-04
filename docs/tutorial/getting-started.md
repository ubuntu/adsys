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

### Configure SSSD for user authentication

By default, SSSD does not create home directories for domain users,
which requires enabling the `pam_mkhomedir` module:

```{code-block} text
:caption: Ubuntu client
sudo pam-auth-update --enable mkhomedir
```

Restart SSSD after making these changes:

```{code-block} text
:caption: Ubuntu client
sudo systemctl restart sssd
```

```{admonition} ADSys and SSSD
:class: note
You can find an explanation of the relationship between ADSys and SSSD in our
[reference architecture](ref::adsys-arch) documentation.
```

(tutorial::adsys-integration)=
## Part 3. Using ADSys to manage Ubuntu clients with Active Directory

In this part, you will create a test user for your domain, log in to the domain
with that user, and enforce policies on the user's organizational unit using ADSys.

### Prerequisites

* An Ubuntu client that is joined to an AD domain
* SSSD configured for user authentication

### Create a test user on Windows server

In Server Manager on Windows Server:

* Open {menuselection}`Tools --> Active Directory Users and Computers`
* To see a list of users, go to {menuselection}`Domain_Name --> Users`
* From the top menu, select {menuselection}`Action --> New --> User`
* Fill in the details for your new user
* Leave the {guilabel}`user must change password at next logon` checked and
click {guilabel}`Finish`

The user should now appear in the list of users.

### Log in with the test user from the Ubuntu client

Using the test user that you created, log in to the domain:

```{code-block} text
:caption: Ubuntu client
sudo login <AD_User_Login_Name>
```

A successful login should be indicated by a change in the terminal prompt, for example, for example:

```{code-block} text
:caption: Ubuntu client
<test-user>@example.test@<ubuntu-host>:~$
```

Confirm that a home directory has been created for your test user:

```{code-block} text
:caption: Ubuntu client
pwd
```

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

Back in the {term}`Server Manager`, go to {menuselection}`Tools --> Group Policy Management`.
Find your domain and select {menuselection}`Group Policy Objects`.

Add a new policy called `GeneralUbuntuDesktopPolicy`.
Now right click on that policy and click `Edit`.

This opens the Group Policy Management Editor.
You can find Ubuntu policies here in two places:

* {menuselection}`GeneralUbuntuDesktopPolicy --> Computer Configuration --> Policies --> Administrative Templates`
* {menuselection}`GeneralUbuntuDesktopPolicy --> User Configuration --> Policies --> Administrative Templates`

In this tutorial, you will modify a user setting using the second.

### Create an organizational unit for the test user

You can apply GPOs to groups of users using organizational units (OUs).

On the server, go to {menuselection}`Manage --> Active Directory Users and Computers`.
Right click on your domain, choose {menuselection}`New --> Organizational Unit` and call it `MainOffice`.

Next, navigate to {menuselection}`Tools --> Active Directory Users and Computers`.
Find the test user that you created earlier in {menuselection}`Users`.
Right click the user, choose {guilabel}`move` to put them in `MainOffice`.

### Create a GPO for users in an organizational unit

In the Group Policy Management tool, create a new group policy object (GPO)
for the `MainOffice` OU. Call it `DefaultSoftware` then right click it and {guilabel}`edit`.

Navigate to {menuselection}`User Configuration --> Policies --> Administrative
Templates --> Ubuntu  --> Desktop --> Shell --> List of desktop file IDs for
favorite applications`.

Enable the GPO and then enter a list of valid `.desktop` files, like below:

```text
org.gnome.Nautilus.desktop
org.gnome.TextEditor.desktop
```

````{tip}
You can check the files available in the Ubuntu client with:

```text
ls /usr/share/applications
```

````

This sets the software applications that are pinned on the Ubuntu desktop be
default.

## Apply the GPOs with ADSys

If you log out and log back in as the test user on the Ubuntu client, ADSys will
automatically refresh the GPO rules and apply the latest changes.

You can also refresh the GPO rules directly by running the following command on
the Ubuntu client:

```text
adsysctl update
```

## Additional information

You have created an AD environment, joined an Ubuntu client to the domain, and enforced user policies using ADSys.

You can find more detail on topics covered in this tutorial in the rest of the documentation:

* [Joining machine to AD during installation](howto::join-installer)
* [Using GPO with Ubuntu](howto::use-gpo)
* [The `adsysctl` command](ref::adsysctl)
