# ISM cryptography assessment: SECRET

- **Subject:** small-office-network
- **ISM release:** 2026.12.18
- **Assessed as at:** 2026-12-21
- **Tool:** ismkit 0.1.0; rule pack ism-crypto 0.1.0

## Summary

| Not satisfied | Manual review | Risk accepted | Satisfied | Not applicable |
|---:|---:|---:|---:|---:|
| 14 | 35 | 0 | 19 | 3 |

> This is an automated aid, not an accreditation or IRAP assessment. It assesses only what is declared in the supplied CBOM; completeness of the CBOM is the user's responsibility. Systems handling SECRET and above need ASD-evaluated HACE and a real IRAP assessment.

## Not satisfied (14)

### ISM-0469

> An AACP or high assurance cryptographic protocol is used when encrypting data in transit.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.2 | not-satisfied | TLS 1.2: SSL and TLS 1.2 and earlier are no longer suitable as an AACP; only TLS 1.3 is. |
| SNMPv3 USM (authPriv) | not-satisfied | SNMPv3 USM (authPriv) is not an ASD-Approved Cryptographic Protocol. Disable it or forbid it by usage policy. |
| WireGuard | not-satisfied | WireGuard is not an ASD-Approved Cryptographic Protocol. Disable it or forbid it by usage policy. |

8 other asset(s) satisfied this control.

### ISM-0471

> Only AACAs or high assurance cryptographic algorithms are used by cryptographic equipment, applications and libraries.

| Asset | Result | Finding |
|---|---|---|
| chacha20-poly1305@openssh.com | not-satisfied | chacha20-poly1305@openssh.com (chacha20-poly1305) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| umac-64-etm@openssh.com | not-satisfied | umac-64-etm@openssh.com (umac) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| umac-128-etm@openssh.com | not-satisfied | umac-128-etm@openssh.com (umac) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| hmac-sha1-etm@openssh.com | not-satisfied | hmac-sha1-etm@openssh.com depends on sha1, which is not an ASD-Approved Cryptographic Algorithm (only SHA-2 is approved for general use). Disable it or forbid it by usage policy. |
| hmac-sha1 | not-satisfied | hmac-sha1 depends on sha1, which is not an ASD-Approved Cryptographic Algorithm (only SHA-2 is approved for general use). Disable it or forbid it by usage policy. |
| ssh-ed25519 | not-satisfied | ssh-ed25519 (eddsa) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| ssh-rsa | not-satisfied | ssh-rsa depends on sha1, which is not an ASD-Approved Cryptographic Algorithm (only SHA-2 is approved for general use). Disable it or forbid it by usage policy. |
| diffie-hellman-group1-sha1 | not-satisfied | diffie-hellman-group1-sha1 depends on sha1, which is not an ASD-Approved Cryptographic Algorithm (only SHA-2 is approved for general use). Disable it or forbid it by usage policy. |
| 3des-cbc | not-satisfied | 3des-cbc (3des) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| hmac-sha1 | not-satisfied | hmac-sha1 depends on sha1, which is not an ASD-Approved Cryptographic Algorithm (only SHA-2 is approved for general use). Disable it or forbid it by usage policy. |
| ssh-rsa | not-satisfied | ssh-rsa depends on sha1, which is not an ASD-Approved Cryptographic Algorithm (only SHA-2 is approved for general use). Disable it or forbid it by usage policy. |
| ChaCha20-Poly1305 | not-satisfied | ChaCha20-Poly1305 (chacha20-poly1305) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| HMAC-SHA-1-96 | not-satisfied | HMAC-SHA-1-96 depends on sha1, which is not an ASD-Approved Cryptographic Algorithm (only SHA-2 is approved for general use). Disable it or forbid it by usage policy. |
| ChaCha20-Poly1305 | not-satisfied | ChaCha20-Poly1305 (chacha20-poly1305) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| BLAKE2s | not-satisfied | BLAKE2s (blake2) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| SHA-1 | not-satisfied | SHA-1 (sha1) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |
| MD5 | not-satisfied | MD5 (md5) is not an ASD-Approved Cryptographic Algorithm. Disable it or forbid it by usage policy. |

43 other asset(s) satisfied this control.

### ISM-0481

> Only AACPs or high assurance cryptographic protocols are used by cryptographic equipment, applications and libraries.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.2 | not-satisfied | TLS 1.2: SSL and TLS 1.2 and earlier are no longer suitable as an AACP; only TLS 1.3 is. |
| SNMPv3 USM (authPriv) | not-satisfied | SNMPv3 USM (authPriv) is not an ASD-Approved Cryptographic Protocol. Disable it or forbid it by usage policy. |
| WireGuard | not-satisfied | WireGuard is not an ASD-Approved Cryptographic Protocol. Disable it or forbid it by usage policy. |

8 other asset(s) satisfied this control.

### ISM-1139

> Only the latest version of TLS is used for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.2 | not-satisfied | TLS 1.2: TLS version 1.2 is in use; only the latest version (TLS 1.3) is permitted. |

1 other asset(s) satisfied this control.

### ISM-1321

> 802.1X with EAP-TLS is used for mutual authentication and key exchange, with all other EAP methods disabled on supplicants and authentication servers.

| Asset | Result | Finding |
|---|---|---|
| WPA2-PSK (IoT SSID) | not-satisfied | WPA2-PSK (IoT SSID): pre-shared key / SAE authentication is not 802.1X with EAP-TLS. |
| WPA3-SAE (staff SSID) | not-satisfied | WPA3-SAE (staff SSID): pre-shared key / SAE authentication is not 802.1X with EAP-TLS. |
| WPA3-Enterprise 192-bit (secure SSID) | manual-review | WPA3-Enterprise 192-bit (secure SSID): confirm EAP-TLS is the only EAP method enabled. |

### ISM-1332

> WPA3-Enterprise 192-bit mode is used to protect the confidentiality and integrity of all wireless network traffic.

| Asset | Result | Finding |
|---|---|---|
| WPA2-PSK (IoT SSID) | not-satisfied | WPA2-PSK (IoT SSID): WPA2 is not WPA3-Enterprise 192-bit mode, which this control requires for all wireless traffic. |
| WPA3-SAE (staff SSID) | not-satisfied | WPA3-SAE (staff SSID): WPA3 is not WPA3-Enterprise 192-bit mode, which this control requires for all wireless traffic. |

1 other asset(s) satisfied this control.

### ISM-1369

> AES-GCM is used for encryption of TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS_CHACHA20_POLY1305_SHA256 | not-satisfied | TLS_CHACHA20_POLY1305_SHA256: chacha20-poly1305 (aead) is not AES-GCM. |
| TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 | not-satisfied | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: chacha20-poly1305 (aead) is not AES-GCM. |
| TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA | not-satisfied | TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: aes (cbc) is not AES-GCM. |

3 other asset(s) satisfied this control.

### ISM-1375

> SHA-2 is used for the Hash-based Message Authentication Code (HMAC) and pseudorandom function (PRF) for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA | not-satisfied | TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: sha1 used for the MAC/PRF; SHA-2 is required. |

5 other asset(s) satisfied this control.

### ISM-1629

> When using DH for agreeing on encryption session keys, a modulus and associated parameters are selected according to NIST SP 800-56A Rev. 3.

| Asset | Result | Finding |
|---|---|---|
| diffie-hellman-group-exchange-sha256 | manual-review | diffie-hellman-group-exchange-sha256: the DH group is not a recognised standard group; confirm parameters follow SP 800-56A Rev. 3. |
| diffie-hellman-group1-sha1 | not-satisfied | diffie-hellman-group1-sha1: 1024-bit groups are not in NIST SP 800-56A Rev. 3. |

4 other asset(s) satisfied this control.

### ISM-1759

> When using DH for agreeing on encryption session keys, a modulus of at least 3072 bits is used, preferably 3072 bits.

| Asset | Result | Finding |
|---|---|---|
| diffie-hellman-group-exchange-sha256 | manual-review | diffie-hellman-group-exchange-sha256: DH modulus size is not stated or is negotiated at run time; verify the minimum configured size is 3072 bits. |
| diffie-hellman-group14-sha256 | not-satisfied | diffie-hellman-group14-sha256: 2048-bit DH modulus is below the 3072-bit minimum for SECRET and TOP SECRET. |
| diffie-hellman-group1-sha1 | not-satisfied | diffie-hellman-group1-sha1: 1024-bit DH modulus is below the 3072-bit minimum for SECRET and TOP SECRET. |
| IKEv2 group 14 | not-satisfied | IKEv2 group 14: 2048-bit DH modulus is below the 3072-bit minimum for SECRET and TOP SECRET. |

2 other asset(s) satisfied this control.

### ISM-1761

> When using ECDH for agreeing on encryption session keys, NIST P-256, P-384 or P-521 curves are used, preferably the NIST P-384 curve.

| Asset | Result | Finding |
|---|---|---|
| curve25519-sha256 | not-satisfied | curve25519-sha256: x25519 is not one of NIST P-256, P-384 or P-521, required for ECDH at SECRET. |
| X25519 | not-satisfied | X25519: x25519 is not one of NIST P-256, P-384 or P-521, required for ECDH at SECRET. |
| Curve25519 | not-satisfied | Curve25519: x25519 is not one of NIST P-256, P-384 or P-521, required for ECDH at SECRET. |

6 other asset(s) satisfied this control.

### ISM-1765

> When using RSA for digital signatures, and transporting encryption session keys (and similar keys), a modulus of at least 3072 bits is used, preferably 3072 bits.

| Asset | Result | Finding |
|---|---|---|
| rsa-sha2-512 | manual-review | rsa-sha2-512: RSA modulus size is not stated in the CBOM. |
| rsa-sha2-256 | manual-review | rsa-sha2-256: RSA modulus size is not stated in the CBOM. |
| ssh-rsa | manual-review | ssh-rsa: RSA modulus size is not stated in the CBOM. |
| ssh-rsa | manual-review | ssh-rsa: RSA modulus size is not stated in the CBOM. |
| RSA-2048 | not-satisfied | RSA-2048: 2048-bit RSA modulus is below the 3072-bit minimum for SECRET and TOP SECRET. |

1 other asset(s) satisfied this control.

### ISM-1772

> PRF_HMAC_SHA2_256, PRF_HMAC_SHA2_384 or PRF_HMAC_SHA2_512 is used for IPsec connections, preferably PRF_HMAC_SHA2_512.

| Asset | Result | Finding |
|---|---|---|
| PRF_HMAC_SHA1 | not-satisfied | PRF_HMAC_SHA1: only PRF_HMAC_SHA2_256, _384 or _512 are approved. |

1 other asset(s) satisfied this control.

### ISM-1996

> When a post-quantum traditional hybrid scheme is used, either the post-quantum cryptographic algorithm, the traditional cryptographic algorithm or both are AACAs.

| Asset | Result | Finding |
|---|---|---|
| sntrup761x25519-sha512@openssh.com | not-satisfied | sntrup761x25519-sha512@openssh.com: neither component is an AACA (sntrup761 and Kyber drafts are not ASD-approved; X25519 is not one of the ISM's named ECDH curves). |

1 other asset(s) satisfied this control.

## Manual review required (35)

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
| SSH-2 (OpenSSH defaults) | manual-review | SSH-2 (OpenSSH defaults): network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| SSH-2 (hardened jump host) | manual-review | SSH-2 (hardened jump host): network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| SSH-2 (legacy appliance) | manual-review | SSH-2 (legacy appliance): network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| TLS 1.3 | manual-review | TLS 1.3: network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| TLS 1.2 | manual-review | TLS 1.2: network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| WPA2-PSK (IoT SSID) | manual-review | WPA2-PSK (IoT SSID): network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| WPA3-SAE (staff SSID) | manual-review | WPA3-SAE (staff SSID): network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| WPA3-Enterprise 192-bit (secure SSID) | manual-review | WPA3-Enterprise 192-bit (secure SSID): network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| SNMPv3 USM (authPriv) | manual-review | SNMPv3 USM (authPriv): network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| WireGuard | manual-review | WireGuard: network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |
| IPsec ESP / IKEv2 site-to-site | manual-review | IPsec ESP / IKEv2 site-to-site: network context is not stated. If this traffic leaves appropriately secure areas or crosses insufficiently secure networks, HACE is required at SECRET/TOP SECRET (annotate with ismkit:network). |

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

### ISM-0494

> Tunnel mode is used for IPsec connections; however, if using transport mode, an IP tunnel is used.

| Asset | Result | Finding |
|---|---|---|
| IPsec ESP / IKEv2 site-to-site | manual-review | IPsec ESP / IKEv2 site-to-site: IPsec mode (tunnel or transport) is not represented in a CBOM. |

### ISM-0496

> The ESP protocol is used for authentication and encryption of IPsec connections.

| Asset | Result | Finding |
|---|---|---|
| IPsec ESP / IKEv2 site-to-site | manual-review | IPsec ESP / IKEv2 site-to-site: use of ESP rather than AH is not represented in a CBOM. |

### ISM-0498

> A security association lifetime of less than four hours (14400 seconds) is used for IPsec connections.

| Asset | Result | Finding |
|---|---|---|
| IPsec ESP / IKEv2 site-to-site | manual-review | IPsec ESP / IKEv2 site-to-site: security association lifetime is configuration, not in a CBOM. |

### ISM-0499

> Communications security doctrine and policy produced by ASD for the management and operation of HACE is complied with.

Compliance with ASD communications security doctrine for HACE is a procedural matter.

### ISM-0501

> Keyed cryptographic equipment is transported based on the sensitivity or classification of its keying material.

Transport of keyed equipment is a physical procedure.

### ISM-0507

> Cryptographic key management processes, and supporting cryptographic key management procedures, are developed, implemented and maintained.

Key management processes and procedures are documents, not cryptographic assets.

### ISM-0994

> ECDH is used in preference to DH.

| Asset | Result | Finding |
|---|---|---|
| diffie-hellman-group-exchange-sha256 | manual-review | diffie-hellman-group-exchange-sha256: finite-field DH is in use; ECDH is preferred. Record why DH is required. |
| diffie-hellman-group16-sha512 | manual-review | diffie-hellman-group16-sha512: finite-field DH is in use; ECDH is preferred. Record why DH is required. |
| diffie-hellman-group18-sha512 | manual-review | diffie-hellman-group18-sha512: finite-field DH is in use; ECDH is preferred. Record why DH is required. |
| diffie-hellman-group14-sha256 | manual-review | diffie-hellman-group14-sha256: finite-field DH is in use; ECDH is preferred. Record why DH is required. |
| diffie-hellman-group1-sha1 | manual-review | diffie-hellman-group1-sha1: finite-field DH is in use; ECDH is preferred. Record why DH is required. |
| IKEv2 group 14 | manual-review | IKEv2 group 14: finite-field DH is in use; ECDH is preferred. Record why DH is required. |

### ISM-0998

> AUTH_HMAC_SHA2_256_128, AUTH_HMAC_SHA2_384_192, AUTH_HMAC_SHA2_512_256 or NONE (only with AES-GCM) is used for authenticating IPsec connections, preferably NONE.

| Asset | Result | Finding |
|---|---|---|
| NONE | manual-review | Conditional: NONE: NONE is acceptable only with AES-GCM; confirm the encryption transform is AES-GCM. |

1 other asset(s) satisfied this control.

### ISM-1000

> PFS is used for IPsec connections.

| Asset | Result | Finding |
|---|---|---|
| IPsec ESP / IKEv2 site-to-site | manual-review | IPsec ESP / IKEv2 site-to-site: PFS for child security associations is not represented in a CBOM. |

### ISM-1080

> An AACA or high assurance cryptographic algorithm is used when encrypting data at rest.

Which algorithms encrypt data at rest needs an at-rest annotation (ismkit:use or cbom:use) on the encryption algorithms.

### ISM-1091

> Keying material is changed when compromised or suspected of being compromised.

Rekeying after compromise is a procedure.

### ISM-1312

> All default SNMP community strings on network devices are changed and write access is disabled.

SNMP community strings are configuration, not part of a CBOM.

### ISM-1335

> Wireless access points enable the use of the 802.11w amendment to protect management frames.

| Asset | Result | Finding |
|---|---|---|
| WPA2-PSK (IoT SSID) | manual-review | WPA2-PSK (IoT SSID): confirm 802.11w (protected management frames) is enabled for WPA2. |

2 other asset(s) satisfied this control.

### ISM-1370

> Only server-initiated secure renegotiation is used for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.2 | manual-review | TLS 1.2: renegotiation behaviour is configuration, not in a CBOM. |

1 other asset(s) satisfied this control.

### ISM-1449

> SSH private keys are protected with a password or a key encryption key.

SSH private key protection is not part of a CBOM.

### ISM-1553

> TLS compression is disabled for TLS connections.

| Asset | Result | Finding |
|---|---|---|
| TLS 1.2 | manual-review | TLS 1.2: TLS compression setting is configuration, not in a CBOM. |

1 other asset(s) satisfied this control.

### ISM-1802

> HACE is issued an Approval for Use by ASD and operated in accordance with the latest version of their associated Australian Communications Security Instructions.

ASD's Approval for Use and operation per the ACSI cannot be shown by a CBOM; verify with ASD.

### ISM-1917

> The development and procurement of new cryptographic equipment, applications and libraries ensures support for the use of ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by no later than 2030.

| Asset | Result | Finding |
|---|---|---|
| small-office-network | manual-review | The CBOM does not list support for: ML-DSA-87, ML-KEM-1024. New development and procurement must support ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by 2030. 26 quantum-vulnerable asset(s) (RSA/ECDSA/ECDH/DH) are in use. |

### ISM-1992

> When using ML-DSA for digital signatures, the hedged variant is used whenever possible.

| Asset | Result | Finding |
|---|---|---|
| ML-DSA-65 | manual-review | ML-DSA-65: hedged or deterministic variant is not stated. |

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

## Satisfied (19)

### ISM-0477

> When using RSA for digital signatures, and for transporting encryption session keys (and similar keys), a different key pair is used for digital signatures and transporting encryption session keys.

6 asset(s) checked, all satisfied.

### ISM-0479

> Symmetric cryptographic algorithms are not used in Electronic Codebook Mode.

13 asset(s) checked, all satisfied.

### ISM-0999

> DH or ECDH is used for key establishment of IPsec connections, preferably 384-bit random ECP group, 3072-bit MODP Group or 4096-bit MODP Group.

2 asset(s) checked, all satisfied.

*Advisory:* ISM-0999 prefers group 20 (384-bit random ECP), 15 (3072-bit MODP) or 16 (4096-bit MODP); DH and ECDH are not approved beyond 2030.
*Advisory:* The ISM states this will not be approved beyond 2030; plan the transition (ISM-1917, ISM-2073).

### ISM-1233

> IKE version 2 is used for key exchange when establishing IPsec connections.

1 asset(s) checked, all satisfied.

### ISM-1311

> SNMP version 1 and SNMP version 2 are not used on networks.

1 asset(s) checked, all satisfied.

### ISM-1372

> The ephemeral variant of DH or ECDH is used for key establishment of TLS connections.

6 asset(s) checked, all satisfied.

### ISM-1373

> Anonymous DH is not used for TLS connections.

6 asset(s) checked, all satisfied.

### ISM-1374

> SHA-2-based certificates are used for TLS connections.

1 asset(s) checked, all satisfied.

### ISM-1446

> When using elliptic curve cryptography, a suitable curve from NIST SP 800-186 is used.

14 asset(s) checked, all satisfied.

### ISM-1453

> Perfect Forward Secrecy (PFS) is used for TLS connections.

6 asset(s) checked, all satisfied.

### ISM-1506

> The use of SSH version 1 is disabled for SSH connections.

3 asset(s) checked, all satisfied.

### ISM-1763

> When using ECDSA for digital signatures, NIST P-256, P-384 or P-521 curves are used, preferably the NIST P-384 curve.

4 asset(s) checked, all satisfied.

*Advisory:* The ISM states this will not be approved beyond 2030; plan the transition (ISM-1917, ISM-2073).

### ISM-1767

> When using SHA-2 for hashing, an output size of at least 256 bits is used, preferably SHA-384 or SHA-512.

17 asset(s) checked, all satisfied.

*Advisory:* The ISM states this will not be approved beyond 2030; plan the transition (ISM-1917, ISM-2073).

### ISM-1769

> When using AES for encryption, AES-128, AES-192 or AES-256 is used, preferably AES-256.

12 asset(s) checked, all satisfied.

*Advisory:* The ISM states this will not be approved beyond 2030; plan the transition (ISM-1917, ISM-2073).

### ISM-1771

> AES is used for encrypting IPsec connections, preferably ENCR_AES_GCM_16.

2 asset(s) checked, all satisfied.

*Advisory:* ENCR_AES_GCM_16 is preferred.

### ISM-1990

> When using ML-DSA and ML-KEM, as per FIPS 204 and FIPS 203 respectively, adherence to pre-requisite FIPS 140-3 validation is preferred.

2 asset(s) checked, all satisfied.

*Advisory:* FIPS 140-3 validation is preferred (not required) and the CBOM does not declare it.

### ISM-1991

> When using ML-DSA for digital signatures, ML-DSA-65 or ML-DSA-87 is used, preferably ML-DSA-87.

1 asset(s) checked, all satisfied.

*Advisory:* The ISM states this will not be approved beyond 2030; plan the transition (ISM-1917, ISM-2073).

### ISM-1993

> Pre-hashed variants of ML-DSA-65 and ML-DSA-87 are only used when the performance of default variants is unacceptable.

1 asset(s) checked, all satisfied.

### ISM-1995

> When using ML-KEM for encapsulating encryption session keys (and similar keys), ML-KEM-768 or ML-KEM-1024 is used, preferably ML-KEM-1024.

1 asset(s) checked, all satisfied.

*Advisory:* The ISM states this will not be approved beyond 2030; plan the transition (ISM-1917, ISM-2073).

## Not applicable (no matching assets in the CBOM) (3)

### ISM-1781

> All data communicated over network infrastructure is encrypted using ASD-approved cryptography.

No assets governed by this control were found in the CBOM.

### ISM-1994

> When the pre-hashed variants of ML-DSA-65 and ML-DSA-87 are used, at least SHA-384 and SHA-512 respectively are used for pre-hashing.

No assets governed by this control were found in the CBOM.

### ISM-2163

> When using MACsec, confidentiality protection mode is enabled using GCM-AES-128, GCM-AES-256, GCM-AES-XPN-128 or GCM-AES-XPN-256, preferably GCM-AES-256 or GCM-AES-XPN-256.

No assets governed by this control were found in the CBOM.
