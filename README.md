# nsa-weak-crypto-checker

Checks whether your encryption is on the NSA's weak list. It rates the certificates and TLS key exchange of your servers, and your local certificate files, against the algorithms the NSA flagged after AI researchers at Anthropic and OpenAI found weaknesses in "some of the cryptography that protects the internet". It also shows where post-quantum algorithms are already in use.

Inspired by the original [jy92357/check_weak_p256_chain_certs](https://github.com/jy92357/check_weak_p256_chain_certs), which checks certificate chains for P-256 CA keys. This version rates every key against the NSA's list, covers local certificate files and TLS key exchange, and says what to do about each finding.

This tool is informational only, for screening and educational purposes. It looks for public keys and TLS key exchange settings that may be exposed to the cryptographic weaknesses disclosed in December 2026. No warranties implied or expressed. Usage is 100% your responsibility.

What was disclosed:

- On 2 December 2026 the NSA advised operators to accelerate the move to post-quantum cryptography immediately.
- On 5 December 2026 Anthropic and OpenAI confirmed that their researchers had each found weaknesses in "some of the cryptography that protects the internet", in the underlying mathematics, and that these were the discoveries the NSA referred to.
- Anthropic, OpenAI and NIST all state that the NIST post-quantum standards are not affected.

**Nobody has said publicly which algorithms are weak.** The script therefore follows the one concrete list that exists. The NSA advisory tells operators to record the algorithms they use for key establishment, signatures and certificates, and to look for anything outside CNSA 1.0 and CNSA 2.0. Its examples include DSA, EdDSA and any elliptic curve other than P-384 or P-521. For TLS it says to enable post-quantum key exchange and to remove the weaker elliptic-curve and Diffie-Hellman options. A WEAK result means "on that list", not "proven broken". P-256 is the curve most widely reported to be affected, but that is unconfirmed.

Remember to `chmod u+x checker.sh` so it's executable. Runs on any Linux that has openssl (should be preinstalled with Ubuntu), and on macOS. The LibreSSL that ships with macOS checks files fully, but for hosts it cannot offer post-quantum key exchange or ask a server for its other certificates, so a host never comes out better than REVIEW REQUIRED with it. For a complete host check use OpenSSL 3.5 or later (for example from Homebrew). Defaults to checking youtube.com if you don't pass anything to the script.

Why can't I just run openssl myself like this `openssl s_client -connect gmail.com:443 -servername gmail.com`?
Because that only identifies a 256-bit key was used. In order to positively identify a P-256 elliptic curve is used, you must inspect and verify the **ASN1 OID** field contains **prime256v1**.

## Usage

```
./checker.sh [-c] [TARGET ...]
```

Each target is either a host or a local file, and you can pass several at once:

| Target | What is checked |
| --- | --- |
| `gmail.com` or `gmail.com:8443` | Every certificate chain the server sends and the key exchange it accepts (port 443 unless given) |
| `chain.pem` | Every certificate and public key in a local PEM file |
| `ca.der` | A single DER-encoded certificate or public key |

A target that names an existing file is read as a file; anything else is treated as a host. Use `-f FILE` or `-H HOST` to force one or the other, `-c` to check only the certificates of a host, and `-h` for help.

A PEM file may hold a full chain, a bundle of CA certificates, bare public keys (`BEGIN PUBLIC KEY` or `BEGIN RSA PUBLIC KEY`), or a mix. Private keys and other PEM blocks in the file are ignored.

A file has no key exchange to check. The key exchange is agreed between a server and each client and is not written in any certificate. To cover both, name the file and the host that serves it:

```
./checker.sh fullchain.pem www.example.com
```

Each target gets its own report, and the exit status is the worse of the two.

## What the result means

Every certificate key and every key exchange option is rated WEAK, REVIEW REQUIRED or STRONG. The worst rating found becomes the final result, and the two lines under `FINAL RESULT` say which part it came from. Everything rated REVIEW REQUIRED is listed again at the end, each with its reason and a recommendation.

### Certificates and public keys

For every certificate the script prints the key algorithm exactly as the certificate encodes it (the name in square brackets), the curve or key size, and the algorithm the issuer signed it with. Every key is rated the same way wherever it sits in the chain.

| Key | Result | Why |
| --- | --- | --- |
| ECDSA P-256 (`prime256v1`) | WEAK | On the NSA's list, and the curve most widely reported (not confirmed) to be affected. |
| Any other elliptic curve below 384 bits (`secp256k1`, `brainpoolP256r1`, P-224, ...) | WEAK | On the NSA's list: every curve other than P-384 and P-521. |
| Ed25519 | WEAK | The NSA flags EdDSA, and Ed25519 uses a 255-bit curve. |
| DSA | WEAK | On the NSA's list. |
| RSA below 2048 bits | WEAK | Already obsolete before these disclosures. |
| Other curves of 384 bits or more (`brainpoolP384r1`, ...), Ed448 | REVIEW REQUIRED | On the NSA's list, but as large as P-384. |
| RSA from 2048 to 3071 bits | REVIEW REQUIRED | Below the 3072-bit minimum of CNSA 1.0. RSA is not among the NSA's examples. |
| Curves given as explicit parameters, anything unrecognised | REVIEW REQUIRED | Cannot be identified. |
| ECDSA P-384, P-521 | STRONG (interim) | Not flagged by the NSA. Not post-quantum, so still due for replacement. |
| RSA or RSA-PSS, 3072 bits or more | STRONG (interim) | Approved under CNSA 1.0 and not flagged by the NSA. Not post-quantum. |
| ML-DSA, SLH-DSA | STRONG (post-quantum) | The standards Anthropic, OpenAI and NIST say are not affected. |

Under a WEAK result, the summary names the finding that matters most. A weak CA key is listed ahead of a weak website key, because a CA key vouches for many sites and can only be fixed by changing CA, while a website key can be replaced by its owner.

**A server can hold more than one chain.** Many servers keep an ECDSA certificate for current clients and an RSA certificate for older ones, each with its own chain, and pick one by the signatures the client accepts. Which one you get by default depends on the server and on your openssl. So after rating the default chain, the script connects three more times, as a client that accepts only ECDSA, only RSA and only EdDSA signatures, and rates every chain it has not already seen. gmail.com, for example, sends a P-256 chain by default and an RSA 2048 chain to RSA-only clients; both are rated, as six certificates in two chains.

### Key exchange (hosts only)

The key exchange produces the session keys, so a weak one exposes the traffic itself, including traffic that is recorded now and attacked later. A server settles it on every connection from what the client offers, so the script asks the server. The first row comes from the connection that fetched the certificates, made with OpenSSL's default offer. Nine more connections each offer one option alone, to see whether the server accepts it from a client that has nothing better. Together with the certificate requests that is 13 short connections per host, each limited to 10 seconds; gmail.com takes about a second.

| Row | What the client offers | Rating if the server accepts |
| --- | --- | --- |
| `its default list` | What your OpenSSL offers by default. From OpenSSL 3.5 that includes the hybrid X25519MLKEM768. | By what the server chose |
| `only post-quantum` | ML-KEM, alone or as a hybrid (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) | STRONG (post-quantum) |
| `only P-384`, `only P-521` | The two curves the NSA accepts | STRONG (interim) |
| `only P-256`, `only X25519` | The two curves nearly all servers use today | WEAK |
| `only X448` | A 448-bit curve | REVIEW REQUIRED |
| `only DH 2048 (TLS 1.3)` | Finite-field Diffie-Hellman, the 2048-bit group `ffdhe2048` | REVIEW REQUIRED |
| `only DH (TLS 1.2)` | Finite-field Diffie-Hellman with the group the server keeps for older clients | WEAK below 2048 bits, REVIEW REQUIRED below 3072, otherwise STRONG (interim) |
| `only RSA (TLS 1.2)` | RSA key transport: the session key is encrypted with the RSA key in the certificate | The same, by the size of that RSA key |

In the answer column, `refused` means the server turned the offer down, and `not tested` means your openssl could not make the offer or the connection failed.

**A server is rated WEAK if it accepts a flagged option at all**, even when it chooses post-quantum for the clients that offer it. That follows the NSA advisory, which says to remove those options, not only to add better ones. It also means that almost every public web server is WEAK on key exchange today, because they keep P-256 and X25519 for older clients. The `NOTE` under the table tells you which situation you are in: the server chooses post-quantum when offered (only older clients are exposed), supports it without choosing it (check the server's group order), or refuses it (every session is exposed). Use `-c` if you want the result to reflect the certificates alone.

A hybrid such as X25519MLKEM768 is rated STRONG (post-quantum) although it contains X25519, because the session stays protected as long as either half holds. CNSA 2.0 itself asks for ML-KEM-1024 and ML-DSA-87; the smaller parameter sets are NIST standards outside it, which matters mainly for US national security systems.

### What REVIEW REQUIRED means

REVIEW REQUIRED means the script found something it can neither clear nor call weak, because the answer depends on a fact it cannot see or on a decision that is yours. It is not a pass. Wherever it appears, it comes with a `REASON:` line saying why the script could not decide and a `RECOMMENDATION:` line saying what to do next. The end of the report repeats every such point in one numbered list. These are all the cases:

| What was found | Reason | Recommendation |
| --- | --- | --- |
| RSA key of 2048 to 3071 bits | RSA is not among the NSA's examples, but CNSA 1.0 requires 3072 bits. | Replace it with P-384 or RSA of 3072 bits or more. Keep the smaller size only where something that uses the key cannot handle more; the advisory says 2048 "may be required for legacy support in certain instances". |
| A curve of 384 bits or more that is not P-384 or P-521 (`brainpoolP384r1`, `brainpoolP512r1`), or Ed448 | The NSA flags every curve other than P-384 and P-521, and EdDSA as a whole, yet these are as large as the curves it accepts. It is not public whether the size of a curve protects it. | Replace it to be safe, with less urgency than a key rated WEAK. |
| A curve written as explicit parameters, or one your openssl does not recognise | The script cannot tell which curve it is, or how large. | Find out which curve it is. Unless it turns out to be P-384 or P-521, replace it. |
| An unrecognised key algorithm | The script has no rule for it. | Look up the identifier printed in square brackets. If it is not part of CNSA 1.0 or CNSA 2.0, the NSA advisory flags it and the key should be replaced. |
| A certificate or key that cannot be parsed, or an RSA key whose size cannot be read | It was not rated. | Export it again and rerun, or inspect it with another tool. |
| Certificates the server may hold but that were not seen | Your openssl cannot ask for a certificate by signature type (LibreSSL cannot), or a request got no answer. | Run the script again with OpenSSL 3.5 or later. |
| Key exchange: X448, or another curve of 384 bits or more that is not P-384 or P-521 | The same as for certificate keys on such curves. | Remove it from the server's key exchange groups, and keep P-384, P-521 and the post-quantum groups. |
| Key exchange: a finite-field Diffie-Hellman group of 2048 to 3071 bits | Below the 3072-bit minimum of CNSA 1.0, but not small enough to call broken. | Turn finite-field Diffie-Hellman off on the server. If a client still needs it, use a group of 3072 bits or more. |
| Key exchange: RSA key transport with a key of 2048 to 3071 bits | The same threshold applies to the certificate's RSA key. RSA key transport also has no forward secrecy. | Turn off the cipher suites that use it (TLS 1.2 suites without ECDHE or DHE). If a client still needs them, give the server an RSA certificate of 3072 bits or more. |
| Key exchange: X448 or the TLS 1.3 Diffie-Hellman group marked `not tested` | Your openssl could not offer it (LibreSSL cannot), or the connection failed, so the server may accept something that was never tried. | Run the script again with OpenSSL 3.5 or later. |

For a certificate key, the recommendation also says who can act: the owner reissues a website certificate, but only the CA can replace a CA key, so there the advice is to move to a different chain.

When only the post-quantum row is `not tested`, the result is not changed, because accepting post-quantum cannot make a server weaker. The `NOTE` says that it was not tested.

### Exit status

The exit status follows the final result, so the script can be used in other scripts: `0` STRONG, `1` REVIEW REQUIRED, `2` WEAK, `3` error (host unreachable, file unreadable, nothing to check). With several targets, the highest one applies.

## What it does not tell you

- **Whether a key is actually breakable.** The affected algorithms and the attacks are not public. The ratings may change when they are.
- **The complete trust path.** Only the certificates a server sends, or the ones in the file, are checked. Servers usually leave out the root.
- **Certificates the script did not think to ask for.** It asks as a default client and as an ECDSA-only, RSA-only and EdDSA-only client. A server can still hold others, for example a different certificate for each host name it serves.
- **Every key exchange option.** Only the options in the table above are tried, not rarer groups such as Brainpool or SM2. The TLS version is shown but not rated, although the NSA advisory says to move to TLS 1.3.
- **Anything beyond TLS on the port you name.** The NSA's inventory also covers IPsec, SSH, code signing, Wi-Fi and identity credentials. Services that start in plain text and upgrade to TLS (STARTTLS, as mail servers use) are not supported.

## Sources

- Anthropic and OpenAI, joint statement on recent advances in cryptography, 5 December 2026: https://www.anthropic.com/news/joint-statement-cryptography and https://openai.com/index/joint-statement-recent-advances-cryptography/
- NIST, statement on implications of recent research on cryptographic security, 3 December 2026: https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security
- NSA, "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956), December 2026: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- Related: Chrome will stop trusting CA keys that use ECDSA P-256 on 15 March 2027: https://blog.google/security/keeping-https-connections-safe-in-chrome

## Sample Usage:

Checking a website (with OpenSSL 4.1):
```
me@somePC:~/code/nsa-weak-crypto-checker$ ./checker.sh gmail.com
Checking host: gmail.com

Certificate 1
  subject=CN=gmail.com
  issuer=C=US, O=Google Trust Services, CN=WE2
  TYPE: Website / Leaf certificate
  SIGNED WITH: ecdsa-with-SHA256
  KEY: ECDSA, curve prime256v1 (NIST P-256), 256-bit [id-ecPublicKey]
  RESULT: WEAK - the NSA advisory flags every curve other than P-384 and P-521
  NOTE: P-256 is widely reported, but not confirmed, to be what the undisclosed weaknesses concern.

Certificate 2
  subject=C=US, O=Google Trust Services, CN=WE2
  issuer=C=US, O=Google Trust Services LLC, CN=GTS Root R4
  TYPE: CA certificate
  SIGNED WITH: ecdsa-with-SHA384
  KEY: ECDSA, curve prime256v1 (NIST P-256), 256-bit [id-ecPublicKey]
  RESULT: WEAK - the NSA advisory flags every curve other than P-384 and P-521
  NOTE: P-256 is widely reported, but not confirmed, to be what the undisclosed weaknesses concern.

Certificate 3
  subject=C=US, O=Google Trust Services LLC, CN=GTS Root R4
  issuer=C=BE, O=GlobalSign nv-sa, OU=Root CA, CN=GlobalSign Root CA
  TYPE: CA certificate
  SIGNED WITH: sha256WithRSAEncryption
  KEY: ECDSA, curve secp384r1 (NIST P-384), 384-bit [id-ecPublicKey]
  RESULT: STRONG (interim) - P-384 is approved under CNSA 1.0 and not flagged by the NSA advisory; not post-quantum

Offered only ECDSA signatures: the server sent a chain already rated above.

Offered only RSA signatures: the server sent another chain.

Certificate 4
  subject=CN=gmail.com
  issuer=C=US, O=Google Trust Services, CN=WR2
  TYPE: Website / Leaf certificate
  SIGNED WITH: sha256WithRSAEncryption
  KEY: RSA, 2048-bit [rsaEncryption]
  RESULT: REVIEW REQUIRED
  REASON: RSA is not on the NSA's list, but 2048 bits is below the 3072-bit minimum of CNSA 1.0.
  RECOMMENDATION: Reissue this certificate with P-384 or RSA of 3072 bits or more. Keep 2048 bits only where something that uses the key cannot handle more: the NSA advisory accepts 2048-bit RSA for legacy support.

Certificate 5
  subject=C=US, O=Google Trust Services, CN=WR2
  issuer=C=US, O=Google Trust Services LLC, CN=GTS Root R1
  TYPE: CA certificate
  SIGNED WITH: sha256WithRSAEncryption
  KEY: RSA, 2048-bit [rsaEncryption]
  RESULT: REVIEW REQUIRED
  REASON: RSA is not on the NSA's list, but 2048 bits is below the 3072-bit minimum of CNSA 1.0.
  RECOMMENDATION: Only the CA can replace this key: move to a chain that uses P-384 or RSA of 3072 bits or more, from this CA or another. Keep 2048 bits only where something that uses the key cannot handle more: the NSA advisory accepts 2048-bit RSA for legacy support.

Certificate 6
  subject=C=US, O=Google Trust Services LLC, CN=GTS Root R1
  issuer=C=BE, O=GlobalSign nv-sa, OU=Root CA, CN=GlobalSign Root CA
  TYPE: CA certificate
  SIGNED WITH: sha256WithRSAEncryption
  KEY: RSA, 4096-bit [rsaEncryption]
  RESULT: STRONG (interim) - RSA of 3072 bits or more is approved under CNSA 1.0 and not flagged by the NSA advisory; not post-quantum

Offered only EdDSA signatures: the server refused.

Key exchange
  Client offers            Server's answer                   Rating
  its default list         X25519MLKEM768, TLSv1.3           STRONG (post-quantum)
  only post-quantum        accepted: X25519MLKEM768          STRONG (post-quantum)
  only P-384               refused
  only P-521               refused
  only P-256               accepted                          WEAK
  only X25519              accepted                          WEAK
  only X448                refused
  only DH 2048 (TLS 1.3)   refused
  only DH (TLS 1.2)        refused
  only RSA (TLS 1.2)       accepted: 2048-bit key            REVIEW REQUIRED
  RESULT: WEAK - the server accepts P-256, X25519; the NSA advisory says to remove such options from key exchange
  REVIEW: RSA key transport with a 2048-bit key
  REASON: Session keys are encrypted with the server's 2048-bit RSA key, below the 3072-bit minimum of CNSA 1.0. RSA key transport also has no forward secrecy.
  RECOMMENDATION: Turn off the cipher suites that use RSA key transport (TLS 1.2 suites without ECDHE or DHE). If a client still needs them, give the server an RSA certificate of 3072 bits or more.
  NOTE: The server chooses post-quantum key exchange (X25519MLKEM768) when the client offers it. The other options it accepts serve clients that do not.

FINAL RESULT: gmail.com WEAK
Certificates: WEAK - P-256 CA public key detected.
Key exchange: WEAK - the server accepts P-256, X25519. Post-quantum (X25519MLKEM768) is chosen when the client offers it.

REVIEW REQUIRED - each point with its reason and what to do next:
  1. Certificate 4: RSA, 2048-bit [rsaEncryption]
     REASON: RSA is not on the NSA's list, but 2048 bits is below the 3072-bit minimum of CNSA 1.0.
     RECOMMENDATION: Reissue this certificate with P-384 or RSA of 3072 bits or more. Keep 2048 bits only where something that uses the key cannot handle more: the NSA advisory accepts 2048-bit RSA for legacy support.
  2. Certificate 5: RSA, 2048-bit [rsaEncryption]
     REASON: RSA is not on the NSA's list, but 2048 bits is below the 3072-bit minimum of CNSA 1.0.
     RECOMMENDATION: Only the CA can replace this key: move to a chain that uses P-384 or RSA of 3072 bits or more, from this CA or another. Keep 2048 bits only where something that uses the key cannot handle more: the NSA advisory accepts 2048-bit RSA for legacy support.
  3. Key exchange: RSA key transport with a 2048-bit key
     REASON: Session keys are encrypted with the server's 2048-bit RSA key, below the 3072-bit minimum of CNSA 1.0. RSA key transport also has no forward secrecy.
     RECOMMENDATION: Turn off the cipher suites that use RSA key transport (TLS 1.2 suites without ECDHE or DHE). If a client still needs them, give the server an RSA certificate of 3072 bits or more.

Certificates received: 6, in 2 chains
NOTE: Ratings follow the NSA advisory of 2026-12-02; the weak algorithms have not been named publicly.
NOTE: Only the certificates the server sent are checked, not the complete trust path.
```

Checking a local file that holds a CA certificate and a public key:
```
me@somePC:~/code/nsa-weak-crypto-checker$ ./checker.sh private-ca.pem
Checking file: private-ca.pem

Certificate 1
  subject=O=Test, CN=secp256k1 CA
  issuer=O=Test, CN=secp256k1 CA
  TYPE: CA certificate
  SIGNED WITH: ecdsa-with-SHA256
  KEY: ECDSA, curve secp256k1, 256-bit [id-ecPublicKey]
  RESULT: WEAK - the NSA advisory flags every curve other than P-384 and P-521
  NOTE: Curves of 256 bits or less are widely suspected, but not confirmed, to be affected along with P-256.

Public key 1
  TYPE: Standalone public key
  KEY: RSA, 2048-bit [rsaEncryption]
  RESULT: REVIEW REQUIRED
  REASON: RSA is not on the NSA's list, but 2048 bits is below the 3072-bit minimum of CNSA 1.0.
  RECOMMENDATION: Generate a new key using P-384 or RSA of 3072 bits or more. Keep 2048 bits only where something that uses the key cannot handle more: the NSA advisory accepts 2048-bit RSA for legacy support.

FINAL RESULT: private-ca.pem WEAK
Keys in the file: WEAK - Weak CA public key detected.
Key exchange: not checked. A file does not show how a server agrees session keys; name the host as well to check that.

REVIEW REQUIRED - each point with its reason and what to do next:
  1. Public key 1: RSA, 2048-bit [rsaEncryption]
     REASON: RSA is not on the NSA's list, but 2048 bits is below the 3072-bit minimum of CNSA 1.0.
     RECOMMENDATION: Generate a new key using P-384 or RSA of 3072 bits or more. Keep 2048 bits only where something that uses the key cannot handle more: the NSA advisory accepts 2048-bit RSA for legacy support.

Certificates read: 1
Public keys read: 1
NOTE: Ratings follow the NSA advisory of 2026-12-02; the weak algorithms have not been named publicly.
NOTE: Only the keys in the file are checked, not the complete trust path.
```
