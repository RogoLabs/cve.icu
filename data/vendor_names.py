"""Display names for CPE vendor slugs.

CPE vendor fields are lowercase slugs (``ibm``, ``redhat``, ``d-link``).
Title-casing them gives names like "Ibm" and "Redhat", so the vendors that
reach the site's rankings get their real spelling here. Anything not listed
falls back to title case with underscores turned into spaces.
"""

from __future__ import annotations


VENDOR_NAMES: dict[str, str] = {
    "3com": "3Com",
    "apache": "Apache",
    "asus": "ASUS",
    "atlassian": "Atlassian",
    "avaya": "Avaya",
    "bea": "BEA",
    "checkpoint": "Check Point",
    "citrix": "Citrix",
    "cpanel": "cPanel",
    "d-link": "D-Link",
    "dlink": "D-Link",
    "emc": "EMC",
    "ethereal_group": "Ethereal Group",
    "f5": "F5",
    "fedoraproject": "Fedora Project",
    "ffmpeg": "FFmpeg",
    "foxitsoftware": "Foxit Software",
    "freebsd": "FreeBSD",
    "freerdp": "FreeRDP",
    "gitlab": "GitLab",
    "gnu": "GNU",
    "hp": "HP",
    "hpe": "HPE",
    "ibm": "IBM",
    "imagemagick": "ImageMagick",
    "isc": "ISC",
    "jetbrains": "JetBrains",
    "lenovo": "Lenovo",
    "mediatek": "MediaTek",
    "mongodb": "MongoDB",
    "mybulletinboard": "MyBB",
    "netapp": "NetApp",
    "netbsd": "NetBSD",
    "netgear": "NETGEAR",
    "nvidia": "NVIDIA",
    "open-emr": "OpenEMR",
    "openbsd": "OpenBSD",
    "opensuse": "openSUSE",
    "openssl": "OpenSSL",
    "owncloud": "ownCloud",
    "paloaltonetworks": "Palo Alto Networks",
    "php": "PHP",
    "phpbb_group": "phpBB Group",
    "phpgurukul": "PHPGurukul",
    "phpmyadmin": "phpMyAdmin",
    "qnap": "QNAP",
    "realnetworks": "RealNetworks",
    "redhat": "Red Hat",
    "sap": "SAP",
    "sco": "SCO",
    "sgi": "SGI",
    "solarwinds": "SolarWinds",
    "sonicwall": "SonicWall",
    "suse": "SUSE",
    "totolink": "TOTOLINK",
    "tp-link": "TP-Link",
    "trendmicro": "Trend Micro",
    "trend_micro": "Trend Micro",
    "typo3": "TYPO3",
    "vmware": "VMware",
    "wordpress": "WordPress",
    "zyxel": "Zyxel",
}


def vendor_display_name(slug: str) -> str:
    """Return a readable vendor name for a CPE vendor slug."""
    key = slug.strip().lower()
    if key in VENDOR_NAMES:
        return VENDOR_NAMES[key]
    return key.replace("_", " ").title()
