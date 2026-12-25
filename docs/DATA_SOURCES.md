# Data Sources and Licenses

Source code in this repository is licensed under Apache-2.0. Upstream vulnerability data remains under each provider's license.

| Source | Endpoint / Repo | License | Date source |
| --- | --- | --- | --- |
| CISA KEV | `www.cisa.gov/.../known_exploited_vulnerabilities.json` | CC0 | Disclosure / KEV added |
| CVEProject cvelistV5 | `github.com/CVEProject/cvelistV5` | CVE Terms of Use | `datePublished`; CNA title, English description, CVSS |
| Debian Security Tracker | `security-tracker.debian.org/tracker/data/json` | DFSG / public | `repo` (via `snapshot.debian.org`) |
| Ubuntu CVE Tracker + Launchpad | `git.launchpad.net/ubuntu-cve-tracker`, `api.launchpad.net` | GPL-2.0 | `repo` (Security / Updates) |
| Red Hat Security Data API | `access.redhat.com/hydra/rest/securitydata` | CC-BY-4.0 | `advisory` |
| CentOS Stream repodata | `mirror.stream.centos.org` | CC-BY-4.0 (RHEL proxy) | `mirror` / `compose` |
| AlmaLinux OVAL | `security.almalinux.org/oval/org.almalinux.alsa-*.xml.bz2` | Public / RHEL proxy | `alsa` |
| AlmaLinux repo changelog | `repo.almalinux.org/almalinux/{8,9,10}/{BaseOS,AppStream}/x86_64/os/repodata/*-other.xml.gz` | Public / RHEL proxy | `changelog` |
| Rocky Linux OVAL | `errata.rockylinux.org/api/v3/oval/rocky-linux/*` | CC-BY-4.0 (RHEL proxy) | `rlsa` |
| SUSE / openSUSE CSAF VEX | `ftp.suse.com/pub/projects/security/csaf-vex/{year}/{cve}.json` | CC-BY-4.0 | `csaf` |
| SUSE / openSUSE CSAF advisories | `ftp.suse.com/pub/projects/security/csaf/{year}/{id}.json` | CC-BY-4.0 | `csaf` (SUSE fix day) |
| Gentoo GLSA | `security.gentoo.org/glsa/{id}.xml` | CC-BY-SA-4.0 | `glsa` |
| Google Container-Optimized OS release notes | `docs.cloud.google.com/container-optimized-os/docs/release-notes/m{milestone}` | CC-BY-4.0 | `advisory` |
| Google Container-Optimized OS OVAL | `storage.googleapis.com/cos-oval-vulnerability-feed/cos-{milestone}.oval.xml.tar.gz` | Public feed | Package confirmation for kernel fixes |
| Arch Linux Security Tracker | `security.archlinux.org` | Public | `asa` |
| Arch Linux package archive | `archive.archlinux.org/packages` | Public | `repo`, used when a tracker group is `Fixed` and no ASA exists |
| Oracle Linux OVAL | `linux.oracle.com/security/oval` | Oracle ELSA (RHEL proxy) | `elsa` |
| Amazon Linux 2023 | `alas.aws.amazon.com` / `cdn.amazonlinux.com` | AWS ALAS | `advisory` |
| Azure Linux 3.0 OVAL | `github.com/microsoft/AzureLinuxVulnerabilityData` | MIT | `advisory` |
| Azure Linux 4.0 CSAF VEX | `msrc.microsoft.com/csaf/vex` | Public MSRC CSAF | `csaf` |
| Alpine Linux secdb / APKINDEX | `secdb.alpinelinux.org`, `dl-cdn.alpinelinux.org` | CC-BY-SA-4.0 | `repo` (prospective) |
| Fedora Bodhi | `bodhi.fedoraproject.org/updates` | CC-BY-SA | `repo` |
| Openwall `linux-distros` | `oss-security.openwall.org/wiki/mailing-lists/distros` | Public wiki | Membership / embargo stats |

## Not tracked separately

Some widely deployed Linux distributions are intentionally omitted from the tracker because they either inherit an upstream security repository directly or lack a public machine-readable per-CVE feed:

- **CentOS Linux (7 / 8)**: End of life (CentOS 8 in December 2021, CentOS 7 in June 2024). CentOS Stream 9 and 10 are tracked instead.
- **Ubuntu desktop derivatives (Linux Mint, Pop!_OS, Zorin OS)**: Core server/library security updates come directly from Ubuntu repositories unchanged (only their desktop shells and a handful of bundled apps differ). Tracking them separately would duplicate Ubuntu's curve.
- **Manjaro, SteamOS, Kali Linux**: Manjaro stages Arch packages without a machine-readable per-CVE tracker; SteamOS ships immutable Arch snapshots without a public per-CVE feed; Kali tracks Debian Testing without an independent core-package security team.
- **Raspberry Pi OS**: Pulls Debian security repository updates directly except for the Raspberry Pi kernel and firmware.
- **Android**: Shares the Linux kernel, but ships AOSP rather than a standard Linux package set.
- **Yocto and Buildroot**: Build systems for custom embedded images rather than single binary distributions with a unified patch date.
- **OpenWrt**: Publishes its own security advisories, making it a feasible future embedded addition, though its package set overlaps only partially with the 40-package server baseline.
