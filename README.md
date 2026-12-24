<img alt="Impacket_light" src="https://github.com/user-attachments/assets/14aed700-0c6e-4865-ac53-686b91874f50" />

Impacket
========

[![Latest Version](https://img.shields.io/pypi/v/impacket.svg)](https://pypi.python.org/pypi/impacket/)
[![Build and test Impacket](https://github.com/fortra/impacket/actions/workflows/build_and_test.yml/badge.svg)](https://github.com/fortra/impacket/actions/workflows/build_and_test.yml)

Copyright Fortra, LLC and its affiliated companies. All rights reserved.

Impacket was originally created by [SecureAuth](https://www.secureauth.com/labs/open-source-tools/impacket), and now maintained by Fortra's Core Security.

Impacket is a collection of Python classes for working with network
protocols. Impacket is focused on providing low-level
programmatic access to the packets and for some protocols (e.g.
SMB1-3 and MSRPC) the protocol implementation itself.
Packets can be constructed from scratch, as well as parsed from 
raw data, and the object-oriented API makes it simple to work with 
deep hierarchies of protocols. The library provides a set of tools
as examples of what can be done within the context of this library.

About This Fork
---------------

This is a fork of [Fortra's Impacket](https://github.com/fortra/impacket), maintained at [`dptsec/impacket`](https://github.com/dptsec/impacket). It follows upstream closely and adds bug fixes, most of them for problems left over from the move to Python 3. Every fix comes with an automated test.

### What's different

* **Safer relaying with `ntlmrelayx`.** Anonymous (no-credential) logins are rejected again instead of being relayed by accident. The HTTP server now asks those clients to authenticate properly, and the LDAP attack checks that it really has a logged-in identity before it does anything.
* **Relay-user allowlist for `ntlmrelayx`.** New `--relay-user` / `--relay-users-file` options restrict relaying to named accounts (`username`, `DOMAIN/username`, `DOMAIN\username` or `username@domain`; a bare username matches in any domain). Any other authenticating user is quietly dropped across every relay server, so scoped engagements don't touch out-of-scope identities. Without the options, every user is relayed as before.
* **More stable relay servers.** The HTTP and WinRM listeners no longer crash on malformed requests, TLS probes or oversized headers. RPC-over-HTTP relays no longer hang, and connections that are kept open no longer get out of sync when a request has a body.
* **SOCKS proxy fixes.** SOCKS4a hostname lookups work again, and the HTTP, IMAP and SMTP proxy plugins handle traffic correctly under Python 3.
* **Pass-the-hash works more reliably.** Many tools could take the wrong path when only one half of a hash was given, or when a hash was empty. This is fixed across NTLM, SMB, LDAP, MSSQL, SAMR password changes, Kerberos fallback and the PAC examples.
* **Kerberos DES keys.** Weak DES keys are now detected and corrected as the RFC requires, instead of being silently ignored.
* **`secretsdump` and registry parsing.** The internal `NL$Control` entry is no longer reported as a secret, empty secret values no longer cause crashes, and some registry layouts that used to fail now parse correctly.
* **Better test coverage.** New offline tests cover all of the above, so these bugs are caught without needing a lab domain.

What protocols are featured?
----------------------------

 * Ethernet, Linux "Cooked" capture.
 * IP, TCP, UDP, ICMP, IGMP, ARP.
 * IPv4 and IPv6 Support.
 * NMB and SMB1, SMB2 and SMB3 (high-level implementations).
 * MSRPC version 5, over different transports: TCP, SMB/TCP, SMB/NetBIOS and HTTP.
 * Plain, NTLM and Kerberos authentications, using password/hashes/tickets/keys.
 * Portions/full implementation of the following MSRPC interfaces: EPM, DTYPES, LSAD, LSAT, NRPC, RRP, SAMR, SRVS, WKST, SCMR, BKRP, DHCPM, EVEN6, MGMT, SASEC, TSCH, DCOM, WMI, OXABREF, NSPI, OXNSPI.
 * Portions of TDS (MSSQL) and LDAP protocol implementations.
 
Maintainer
==========

[Core Security](https://www.coresecurity.com/)


Table of Contents
=================

* [About This Fork](#about-this-fork)
* [Getting Impacket](#getting-impacket)
* [Setup](#setup)
* [Testing](#testing)
* [Licensing](#licensing)
* [Disclaimer](#disclaimer)
* [Contact Us](#contact-us)

Getting Impacket
================

### Latest version

* Impacket v0.13.1

  [![Python versions](https://img.shields.io/pypi/pyversions/impacket.svg)](https://pypi.python.org/pypi/impacket/)

[Current and past releases](https://github.com/fortra/impacket/releases)

### Development version

* Impacket v0.14.0-dev (**[master branch](https://github.com/fortra/impacket/tree/master)**)

  [![Python versions](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12%20|%203.13%20|%203.14|%203.15-blue.svg)](https://github.com/fortra/impacket/tree/master)


Setup
=====

### Quick start

> :information_source: We recommend using `pipx` over `pip` for system-wide installations.

In order to grab the latest stable release run:

    python3 -m pipx install impacket

If you want to play with the unreleased changes, download the development 
version from the [master branch](https://github.com/fortra/impacket/tree/master),
extract the package, and execute the following command from the
directory where Impacket has been unpacked:

    python3 -m pipx install .

### Docker Support

Build Impacket's image:

      $ docker build -t "impacket:latest" .

Using Impacket's image:

      $ docker run -it --rm "impacket:latest"

Testing
=======

The library leverages the [pytest](https://docs.pytest.org/) framework for organizing
and marking test cases, [tox](https://tox.readthedocs.io/) to automate the process of
running them across supported Python versions, and [coverage](https://coverage.readthedocs.io/)
to obtain coverage statistics.

A [comprehensive testing guide](TESTING.md) is available.


Licensing
=========

This software is provided under a slightly modified version of
the Apache Software License. See the accompanying [LICENSE](LICENSE) file for
more information.

SMBv1 and NetBIOS support based on Pysmb by Michael Teo.

Disclaimer
==========

The spirit of this Open Source initiative is to help security researchers,
and the community, speed up research and educational activities related to
the implementation of networking protocols and stacks.

The information in this repository is for research and educational purposes
and not meant to be used in production environments and/or as part
of commercial products.

If you desire to use this code or some part of it for your own uses, we
recommend applying proper security development life cycle and secure coding
practices, as well as generate and track the respective indicators of
compromise according to your needs.


## Contact Us

For general questions, bug reports, or feature requests, please use GitHub issues.

Contributions are welcome. If you would like to contribute a fix, improvement, or new feature, please open a GitHub pull request with a clear description of the proposed change.

If you believe you have discovered a security vulnerability in Impacket, or if you believe Impacket is being abused or misused, please do **not** report it through a public GitHub issue, discussion, or pull request. Instead, follow the instructions in our [Security Policy](SECURITY.md).
