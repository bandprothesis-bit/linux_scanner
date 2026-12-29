# Devices without an agent: OpenVAS

Printers, switches, firewalls, cameras and other devices can't run the vulnagent agent. This add-on scans them over the network with [OpenVAS](https://greenbone.github.io/docs/latest/) (Greenbone Community Edition) every week and puts the results into your DefectDojo:

- **One asset per device,** in the group you choose, named by its address, for example `192.0.2.17 (HQ)`. Its page shows the device's name, system and open ports, as far as OpenVAS recognizes them.
- **Same handling as the agents' findings:** what is fixed closes by itself, and history and notes stay. The [CVE data job](../server/enrich/README.md) adds the priorities.
- **Only networks that you enter.** After the installation it scans nothing, and it never looks for networks by itself. For each network you enter who authorized the scan, and until when if there is an end date. After that day the network is no longer scanned.

## What it finds, and what it doesn't

**The free tests hardly cover new vulnerabilities any more.** Since February 2026 Greenbone adds almost no new network tests to the free feed, [on purpose](https://forum.greenbone.net/t/new-vt-creation-dropped-sharply-in-2026-01-intended-change/22417/7), and [leaves out much enterprise network gear](https://www.greenbone.net/en/feed-comparison/) such as Cisco and Palo Alto Networks. In the feed of December 29, 2026, 26 network tests are from February 2026 or later, against 1,997 from the year 2025.

| Good at | Weak at |
|---|---|
| Default and missing passwords | Vulnerabilities published since February 2026 |
| Services that shouldn't be reachable: Telnet, open shares, old SNMP | Current firmware flaws of Cisco, Fortinet, Palo Alto and similar |
| Weak encryption and expired certificates | |
| Known vulnerabilities up to January 2026 | |

So an empty result doesn't mean that a firewall is up to date. Say that in customer reports. For current tests, Greenbone sells subscriptions with the full feed.

## Before you use it for customers

- **Get written permission first,** with the address ranges, the time and a contact person. A network scan looks like an attack, and the customer's security software or provider may react to it.
- **It is not passive.** OpenVAS connects to every open port, tries well-known default passwords, and for some vulnerabilities sends harmless test requests to see how the device reacts. The settings here are gentle (safe checks only, 10 devices at once, 3 tests per device), but old devices can still hang or restart. The password attempts can also lock an account on a device that counts failed logins. Try one device of each kind first.
- **License.** The software is open source (GPL and AGPL), and the vulnerability tests come from the *OPENVAS COMMUNITY FEED*, under the [Open Database License and the GPL](https://www.greenbone.net/en/license-information/). Neither forbids paid services. What follows from them:
  - If you hand the feed itself, or a changed copy of it, to somebody else, the same licenses apply to it. Say in your customer reports where the data comes from: *Contains information from OPENVAS COMMUNITY FEED (https://www.greenbone.net/en/gcf-odbl-license/), made available under the Open Database License.*
  - "Greenbone" and "OPENVAS" are trademarks of Greenbone AG. Don't put them in the name of your service.
  - There is no support or warranty, and Greenbone says that this container edition [isn't intended for production](https://greenbone.github.io/docs/latest/22.4/container/). The paid feed needs a subscription for each installation.

  This is a reading of the published terms, not legal advice. Have it checked before you sell the service.

## What you need

- **A VM of its own,** with Ubuntu Server 24.04 LTS or Debian 13: 4 vCPU, 8 GB RAM, 60 GB disk. The minimum is 2 vCPU, 6 GB RAM and 25 GB of free disk space; scans are slower then. In a test in December 2026, OpenVAS used up to 4.4 GB of memory and 14 GB of disk, and an update of the tests needs 4 GB more for a while.
- **Not the DefectDojo server.** During a scan and after each update of the tests, OpenVAS takes all the CPU and several GB of memory. A scanner also has to reach every device of a network, and the server with everybody's findings shouldn't. If you still want both on one server: 8 vCPU, 16 GB RAM and 100 GB disk, and `setup.sh --shared`.
- **A place inside the customer's network,** or a route or VPN into it. One scanner can scan several networks. For a customer whose network you can't reach, put a scanner VM there: it only needs to reach your DefectDojo.
- **Firewall:** from the scanner to the devices, everything. From the scanner to DefectDojo, TCP 8443. To the internet, HTTPS to `registry.community.greenbone.net`, and to Ubuntu's or Debian's package servers for the installation. Nothing needs to reach the scanner.

## Install

On the **DefectDojo server**, create the group for the devices and print the agents' key:

```bash
cd /opt/defectdojo && sudo ./setup.sh --organization "Network devices"
```

```bash
sudo ./setup.sh --agent-token
```

On the **new VM**, get these files:

```bash
sudo mkdir -p /opt/openvas && curl -fsSL https://github.com/bandprothesis-bit/linux_scanner/archive/refs/heads/defectdojo.tar.gz | sudo tar xz -C /opt/openvas --strip-components=3 --no-same-owner linux_scanner-defectdojo/defectdojo/openvas
```

Copy the CA certificate of DefectDojo to it:

```bash
scp <user>@dojo.example.local:/opt/defectdojo/defectdojo-ca.crt .
```

Then install. It asks for the key:

```bash
sudo /opt/openvas/setup.sh --install-docker --url https://dojo.example.local:8443 --ca defectdojo-ca.crt
```

The download takes a while. OpenVAS then loads its tests, which takes about 10 minutes the first time. This says when it is ready, and whether DefectDojo accepts the key:

```bash
sudo openvas-dojo check
```

## Enter a network

```bash
sudo openvas-dojo add --name "HQ" --range 192.0.2.0/24 --group "Network devices" --authorized-by "Jane Doe, IT manager, e-mail of 2026-12-29"
```

This scans nothing yet. The weekly timer does (Saturday, 20:00), or you start it now:

```bash
sudo openvas-dojo scan "HQ"
```

| Option | Meaning |
|---|---|
| `--range` | `192.0.2.0/24`, `192.0.2.10-192.0.2.20` or one address. Several: repeat it, or separate them with commas. At most 4095 addresses per entry. |
| `--exclude` | Addresses in the range that must not be scanned. Leave out the machines that have an agent, otherwise they appear a second time under their address. |
| `--group` | The DefectDojo group. One per customer keeps them apart. Each new one needs `sudo ./setup.sh --organization "<name>"` on the DefectDojo server once. |
| `--authorized-by` | Who gave the permission, and where it is written down. |
| `--until` | The last day of the permission, for example `2027-06-30`. |
| `--public` | Needed for public internet addresses. Private ranges don't need it. |

To change a network, enter it again with the same name.

## Daily use

| To do this | Run (with `sudo`) |
|---|---|
| See the networks and their last scan | `openvas-dojo list` |
| Follow a scan of the timer | `journalctl -u openvas-dojo -f` |
| Scan everything now, with the newest tests | `systemctl start --no-block openvas-dojo` |
| Stop the running scan | `openvas-dojo stop` |
| Never scan a network again | `openvas-dojo remove "HQ"` |
| Upload the last results again, for example after DefectDojo was off | `openvas-dojo upload "HQ"` |
| Scan at another time | `/opt/openvas/setup.sh --schedule "Sun 22:00"` |
| Update OpenVAS itself (once a month) | download the files again as above, then `/opt/openvas/setup.sh` |
| Remove it all | `/opt/openvas/setup.sh --uninstall` |

In DefectDojo you can rename a device, for example to `Printer 2nd floor`, or move it to another group that the key may use. Later scans still find it. A device is recognized by its address, so give printers a fixed address or a DHCP reservation.

To see only these findings, open *Findings → Open findings* with the tag `openvas`. The findings are also in the reports and on *Vulnerable Endpoints*.

## Good to know

- **A device that doesn't answer keeps its findings.** Switched off isn't fixed. If it is gone for good, delete its asset in DefectDojo.
- **Not every port is tested,** only the about 5,800 TCP ports that have an official use (IANA) and 11 UDP ports. A web page on an unusual port such as 8089 is missed.
- **Printers are scanned, but not on ports 9100 to 9107:** many printers print whatever arrives there. OpenVAS's own standard settings skip printers completely.
- **Without a password for the device,** a scan sees what an attacker in the network sees: services, versions, weak encryption and default passwords. It can't see every missing firmware update.
- **Severities** follow the CVSS score: Critical from 9.0, High from 7.0, Medium from 4.0. Results that OpenVAS isn't sure about (quality of detection below 70%) and pure information are left out.
- **Missed scans don't catch up.** If the server was off at the scheduled time, the next scan is a week later, so that it doesn't start in working hours by surprise.
- **There is no web interface and no open port.** Scans start only through `openvas-dojo`, as root, so nothing gets around the list of networks.

Settings, in `/etc/openvas-dojo/config.json` (it holds the key; only root can read it):

| Key | Default | Meaning |
|---|---|---|
| `devices_at_once`, `tests_per_device` | 10, 3 | Speed and load |
| `max_hours` | 24 | A longer scan is stopped, and the devices that are finished are uploaded |
| `min_qod` | 70 | Least quality of detection, in percent |
| `exclude_tcp_ports` | `9100-9107` | Ports that are never touched |
| `udp_ports` | DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, IPsec, IPMI, UPnP, SIP, mDNS | UDP is slow to scan, so only these |

## When something doesn't work

| Message | Cause and fix |
|---|---|
| `OpenVAS is still loading ...` | Normal after an installation or update. `scan` waits up to 3 hours for it. |
| `OpenVAS doesn't answer yet` | `cd /opt/openvas && sudo docker compose ps`, then `sudo docker compose logs --tail 50 gvmd ospd-openvas`. A full disk or too little memory are the usual causes. |
| `DefectDojo has no group ...` | Run the command that the message shows on the DefectDojo server. |
| `CERTIFICATE_VERIFY_FAILED` | `sudo /opt/openvas/setup.sh --no-pull --ca defectdojo-ca.crt`, and use an address in `--url` that is in the certificate. |
| `Nothing answered ...` | The scanner can't reach the network. Check with `ping` and `ip route` on the scanner. The results of the scan before are kept. |
| `OpenVAS ended the scan early ...` | The command in the message shows why. Devices that were finished are uploaded, the others keep their findings. |
| `... MB free, and 20000 MB are needed` | On Ubuntu with its default disk layout: `sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv` gives the rest of the disk to the system. |
| `this server's kernel runs without IPv6` | OpenVAS needs IPv6 in the kernel to find devices, in an IPv4 network too. It needs no IPv6 address. |
