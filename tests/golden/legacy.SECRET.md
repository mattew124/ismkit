# ISM cryptography assessment: SECRET

- **Subject:** fixture
- **ISM release:** 2026.12.18
- **Assessed as at:** 2026-12-21
- **Tool:** ismkit 0.1.0; rule pack ism-crypto 0.1.0

## Summary

| Not satisfied | Manual review | Risk accepted | Satisfied | Not applicable |
|---:|---:|---:|---:|---:|
| 10 | 28 | 0 | 2 | 31 |

> This is an automated aid, not an accreditation or IRAP assessment. It assesses only what is declared in the supplied CBOM; completeness of the CBOM is the user's responsibility. Systems handling SECRET and above need ASD-evaluated HACE and a real IRAP assessment.

## Not satisfied (10)

### ISM-0469

> An AACP or high assurance cryptographic protocol is used when encrypting data in transit.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.0 | not-satisfied | TLS 1.0: SSL and TLS 1.2 and earlier are no longer suitable as an AACP; only TLS 1.3 is. |

### ISM-0471

> Only AACAs or high assurance cryptographic algorithms are used by cryptographic equipment, applications and libraries.

| Asset | Result | Finding |
|---|---|---|
| MD5 | not-satisfied | MD5 (md5) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| SHA-1 | not-satisfied | SHA-1 (sha1) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| 3DES-CBC | not-satisfied | 3DES-CBC (3des) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| RC4 | not-satisfied | RC4 (rc4) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| FrobnicateX-9000 | manual-review | FrobnicateX-9000 is not recognised; classify it manually (unknown algorithms are never passed silently). |

2 other asset(s) satisfied this control.

### ISM-0479

> Symmetric cryptographic algorithms are not used in Electronic Codebook Mode.

| Asset | Result | Finding |
|---|---|---|
| AES-128-ECB | not-satisfied | AES-128-ECB uses Electronic Codebook mode. |

1 other asset(s) satisfied this control.

### ISM-0481

> Only AACPs or high assurance cryptographic protocols are used by cryptographic equipment, applications and libraries.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.0 | not-satisfied | TLS 1.0: SSL and TLS 1.2 and earlier are no longer suitable as an AACP; only TLS 1.3 is. |

### ISM-1139

> Only the latest version of TLS is used for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.0 | not-satisfied | TLS 1.0: TLS version 1.0 is in use; only the latest version (TLS 1.3) is permitted. |

### ISM-1369

> AES-GCM is used for encryption of TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS_RSA_WITH_3DES_EDE_CBC_SHA | not-satisfied | TLS_RSA_WITH_3DES_EDE_CBC_SHA: 3des (cbc) is not AES-GCM. |

### ISM-1372

> The ephemeral variant of DH or ECDH is used for key establishment of TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS_RSA_WITH_3DES_EDE_CBC_SHA | not-satisfied | TLS_RSA_WITH_3DES_EDE_CBC_SHA: static (rsa) key exchange; an ephemeral DHE/ECDHE exchange is required. |

### ISM-1375

> SHA-2 is used for the Hash-based Message Authentication Code (HMAC) and pseudorandom function (PRF) for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS_RSA_WITH_3DES_EDE_CBC_SHA | not-satisfied | TLS_RSA_WITH_3DES_EDE_CBC_SHA: sha1 used for the MAC/PRF; SHA-2 is required. |

### ISM-1453

> Perfect Forward Secrecy (PFS) is used for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS_RSA_WITH_3DES_EDE_CBC_SHA | not-satisfied | TLS_RSA_WITH_3DES_EDE_CBC_SHA: static (rsa) key exchange; an ephemeral DHE/ECDHE exchange is required. |

### ISM-1765

> When using RSA for digital signatures, and transporting encryption session keys (and similar keys), a modulus of at least 3072 bits is used, preferably 3072 bits.

| Asset | Result | Finding |
|---|---|---|
| RSA-1024 | not-satisfied | RSA-1024: 1024-bit RSA modulus is below the 3072-bit minimum for SECRET and TOP SECRET. |

## Manual review required (28)

### ISM-0142

> The compromise or suspected compromise of cryptographic equipment or associated keying material is reported to the chief information security officer, or one of their delegates, as soon as possible after it occurs.

Incident reporting is a procedure.

### ISM-0455

> Where practical, cryptographic equipment, applications and libraries provide a means of data recovery to allow for circumstances where the encryption key is unavailable due to loss, damage or failure.

Data recovery capability is an operational property.

### ISM-0460

> HACE is used when encrypting media that contains SECRET or TOP SECRET data.

Whether media holding SECRET/TOP SECRET data is encrypted by HACE needs an at-rest annotation (ismkit:use or cbom:use) on an encryption algorithm, and ismkit:hace, or manual review.

### ISM-0462

> When a user authenticates to the encryption functionality of IT equipment or media, it is treated in accordance with its original sensitivity or classification until the user deauthenticates from the encryption functionality.

Handling of authenticated encrypted media is an operational property.

### ISM-0467

> HACE is used to protect SECRET and TOP SECRET data when communicated over insufficiently secure networks, outside of appropriately secure areas or via public network infrastructure.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.0 | manual-review | TLS 1.0: network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |

### ISM-0477

> When using RSA for digital signatures, and for transporting encryption session keys (and similar keys), a different key pair is used for digital signatures and transporting encryption session keys.

| Asset | Result | Finding |
|---|---|---|
| RSA-1024 | manual-review | RSA-1024: the intended use of this RSA asset is not stated (cryptoFunctions), so separation of signing and key transport cannot be checked. |

### ISM-0484

> The SSH daemon is configured to: - only listen on the required interfaces (ListenAddress xxx.xxx.xxx.xxx) - have a suitable login banner (Banner x) - have a login authentication timeout of no more than 60 seconds (LoginGraceTime 60) - disable host-based authentication (HostbasedAuthentication no) - disable rhosts-based authentication (IgnoreRhosts yes) - disable the ability to log in directly as root (PermitRootLogin no) - disable empty passwords (PermitEmptyPasswords no) - disable connection forwarding (AllowTCPForwarding no) - disable gateway ports (GatewayPorts no) - disable X11 forwardi...

sshd_config is not part of a CBOM (a future configuration module will check it).

### ISM-0485

> Public key-based authentication is used for SSH connections.

SSH authentication method configuration is not part of a CBOM.

### ISM-0487

> When using logins without a password for SSH connections, the following are disabled: - access from IP addresses that do not require access - port forwarding - agent credential forwarding - X11 forwarding - console access.

Passwordless SSH restrictions are configuration, not part of a CBOM.

### ISM-0488

> If using remote access without the use of a password for SSH connections, the ‘forced command’ option is used to specify what command is executed and parameter checking is enabled.

SSH forced-command configuration is not part of a CBOM.

### ISM-0489

> When SSH-agent or similar key caching applications are used, cached private keys have a maximum lifetime of four hours and, where applicable, screen locks are used on workstations and servers.

SSH-agent key lifetime is configuration, not part of a CBOM.

### ISM-0490

> Versions of S/MIME earlier than S/MIME version 3.0 are not used for S/MIME connections.

S/MIME version in use is not stated by the CBOM assets supplied.

### ISM-0499

> Communications security doctrine and policy produced by ASD for the management and operation of HACE is complied with.

Compliance with ASD communications security doctrine for HACE is a procedural matter.

### ISM-0501

> Keyed cryptographic equipment is transported based on the sensitivity or classification of its keying material.

Transport of keyed equipment is a physical procedure.

### ISM-0507

> Cryptographic key management processes, and supporting cryptographic key management procedures, are developed, implemented and maintained.

Key management processes and procedures are documents, not cryptographic assets.

### ISM-1080

> An AACA or high assurance cryptographic algorithm is used when encrypting data at rest.

Which algorithms encrypt data at rest needs an at-rest annotation (ismkit:use or cbom:use) on the encryption algorithms.

### ISM-1091

> Keying material is changed when compromised or suspected of being compromised.

Rekeying after compromise is a procedure.

### ISM-1312

> All default SNMP community strings on network devices are changed and write access is disabled.

SNMP community strings are configuration, not part of a CBOM.

### ISM-1370

> Only server-initiated secure renegotiation is used for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.0 | manual-review | TLS 1.0: renegotiation behaviour is configuration, not in a CBOM. |

### ISM-1449

> SSH private keys are protected with a password or a key encryption key.

SSH private key protection is not part of a CBOM.

### ISM-1553

> TLS compression is disabled for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.0 | manual-review | TLS 1.0: TLS compression setting is configuration, not in a CBOM. |

### ISM-1802

> HACE is issued an Approval for Use by ASD and operated in accordance with the latest version of their associated Australian Communications Security Instructions.

ASD's Approval for Use and operation per the ACSI cannot be shown by a CBOM; verify with ASD.

### ISM-1917

> The development and procurement of new cryptographic equipment, applications and libraries ensures support for the use of ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by no later than 2030.

| Asset | Result | Finding |
|---|---|---|
| fixture | manual-review | The CBOM does not list support for: ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512, AES-256. New development and procurement must support ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by 2030. 1 quantum-vulnerable asset(s) (RSA/ECDSA/ECDH/DH) are in use. |

### ISM-2073

> A post-quantum cryptography transition plan is developed, implemented and maintained.

A post-quantum transition plan is a document; the CBOM only informs it.

### ISM-2164

> A connectivity association lifetime of less than 24 hours (86400 seconds) is used for MACsec connections.

MACsec connectivity association lifetime is configuration.

### ISM-2165

> When using EAP-TLS, each device performs a fresh EAP-TLS authentication each time a new Connectivity Association Key is required.

EAP-TLS re-authentication per CAK is configuration.

### ISM-2166

> A secure association lifetime of less than four hours (14400 seconds) is used for MACsec connections.

MACsec secure association lifetime is configuration.

### ISM-2167

> The use of a Pre-Shared Key as a fallback authentication method for MACsec is disabled.

MACsec PSK fallback is configuration.

## Satisfied (2)

### ISM-1373

> Anonymous DH is not used for TLS connections.

1 asset(s) checked, all satisfied.

### ISM-1769

> When using AES for encryption, AES-128, AES-192 or AES-256 is used, preferably AES-256.

1 asset(s) checked, all satisfied.

*Advisory:* The ISM states this will not be approved beyond 2030; plan the transition (ISM-1917, ISM-2073).

## Not applicable (no matching assets in the CBOM) (31)

### ISM-0494

> Tunnel mode is used for IPsec connections; however, if using transport mode, an IP tunnel is used.

No assets governed by this control were found in the CBOM.

### ISM-0496

> The ESP protocol is used for authentication and encryption of IPsec connections.

No assets governed by this control were found in the CBOM.

### ISM-0498

> A security association lifetime of less than four hours (14400 seconds) is used for IPsec connections.

No assets governed by this control were found in the CBOM.

### ISM-0994

> ECDH is used in preference to DH.

No assets governed by this control were found in the CBOM.

### ISM-0998

> AUTH_HMAC_SHA2_256_128, AUTH_HMAC_SHA2_384_192, AUTH_HMAC_SHA2_512_256 or NONE (only with AES-GCM) is used for authenticating IPsec connections, preferably NONE.

No assets governed by this control were found in the CBOM.

### ISM-0999

> DH or ECDH is used for key establishment of IPsec connections, preferably 384-bit random ECP group, 3072-bit MODP Group or 4096-bit MODP Group.

No assets governed by this control were found in the CBOM.

### ISM-1000

> PFS is used for IPsec connections.

No assets governed by this control were found in the CBOM.

### ISM-1233

> IKE version 2 is used for key exchange when establishing IPsec connections.

No assets governed by this control were found in the CBOM.

### ISM-1311

> SNMP version 1 and SNMP version 2 are not used on networks.

No assets governed by this control were found in the CBOM.

### ISM-1321

> 802.1X with EAP-TLS is used for mutual authentication and key exchange, with all other EAP methods disabled on supplicants and authentication servers.

No assets governed by this control were found in the CBOM.

### ISM-1332

> WPA3-Enterprise 192-bit mode is used to protect the confidentiality and integrity of all wireless network traffic.

No assets governed by this control were found in the CBOM.

### ISM-1335

> Wireless access points enable the use of the 802.11w amendment to protect management frames.

No assets governed by this control were found in the CBOM.

### ISM-1374

> SHA-2-based certificates are used for TLS connections.

No assets governed by this control were found in the CBOM.

### ISM-1446

> When using elliptic curve cryptography, a suitable curve from NIST SP 800-186 is used.

No assets governed by this control were found in the CBOM.

### ISM-1506

> The use of SSH version 1 is disabled for SSH connections.

No assets governed by this control were found in the CBOM.

### ISM-1629

> When using DH for agreeing on encryption session keys, a modulus and associated parameters are selected according to NIST SP 800-56A Rev. 3.

No assets governed by this control were found in the CBOM.

### ISM-1759

> When using DH for agreeing on encryption session keys, a modulus of at least 3072 bits is used, preferably 3072 bits.

No assets governed by this control were found in the CBOM.

### ISM-1761

> When using ECDH for agreeing on encryption session keys, NIST P-256, P-384 or P-521 curves are used, preferably the NIST P-384 curve.

No assets governed by this control were found in the CBOM.

### ISM-1763

> When using ECDSA for digital signatures, NIST P-256, P-384 or P-521 curves are used, preferably the NIST P-384 curve.

No assets governed by this control were found in the CBOM.

### ISM-1767

> When using SHA-2 for hashing, an output size of at least 256 bits is used, preferably SHA-384 or SHA-512.

No assets governed by this control were found in the CBOM.

### ISM-1771

> AES is used for encrypting IPsec connections, preferably ENCR_AES_GCM_16.

No assets governed by this control were found in the CBOM.

### ISM-1772

> PRF_HMAC_SHA2_256, PRF_HMAC_SHA2_384 or PRF_HMAC_SHA2_512 is used for IPsec connections, preferably PRF_HMAC_SHA2_512.

No assets governed by this control were found in the CBOM.

### ISM-1781

> All data communicated over network infrastructure is encrypted using ASD-approved cryptography.

No assets governed by this control were found in the CBOM.

### ISM-1990

> When using ML-DSA and ML-KEM, as per FIPS 204 and FIPS 203 respectively, adherence to pre-requisite FIPS 140-3 validation is preferred.

No assets governed by this control were found in the CBOM.

### ISM-1991

> When using ML-DSA for digital signatures, ML-DSA-65 or ML-DSA-87 is used, preferably ML-DSA-87.

No assets governed by this control were found in the CBOM.

### ISM-1992

> When using ML-DSA for digital signatures, the hedged variant is used whenever possible.

No assets governed by this control were found in the CBOM.

### ISM-1993

> Pre-hashed variants of ML-DSA-65 and ML-DSA-87 are only used when the performance of default variants is unacceptable.

No assets governed by this control were found in the CBOM.

### ISM-1994

> When the pre-hashed variants of ML-DSA-65 and ML-DSA-87 are used, at least SHA-384 and SHA-512 respectively are used for pre-hashing.

No assets governed by this control were found in the CBOM.

### ISM-1995

> When using ML-KEM for encapsulating encryption session keys (and similar keys), ML-KEM-768 or ML-KEM-1024 is used, preferably ML-KEM-1024.

No assets governed by this control were found in the CBOM.

### ISM-1996

> When a post-quantum traditional hybrid scheme is used, either the post-quantum cryptographic algorithm, the traditional cryptographic algorithm or both are AACAs.

No assets governed by this control were found in the CBOM.

### ISM-2163

> When using MACsec, confidentiality protection mode is enabled using GCM-AES-128, GCM-AES-256, GCM-AES-XPN-128 or GCM-AES-XPN-256, preferably GCM-AES-256 or GCM-AES-XPN-256.

No assets governed by this control were found in the CBOM.
