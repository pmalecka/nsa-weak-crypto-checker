#!/usr/bin/env bash
#
# Screens TLS servers and certificate files for public-key algorithms exposed
# to the cryptographic weaknesses disclosed in December 2026 (NSA advisory of
# 2 Dec, Anthropic / OpenAI joint statement of 5 Dec). For a host it checks the
# keys in every certificate chain the server sends and the key exchange the
# server accepts; for a local file, the certificates and public keys in it.
# Informational only - see README.md.

set -u

DEFAULT_HOST="www.youtube.com"
CONNECT_TIMEOUT=10      # seconds allowed for each connection to a host

# Exit codes. With several targets the highest one wins.
EXIT_STRONG=0
EXIT_REVIEW=1
EXIT_WEAK=2
EXIT_ERROR=3

usage() {
    cat <<EOF
Usage: ${0##*/} [-c] [TARGET ...]

Each TARGET is one of:
  HOST[:PORT]   Check the certificate chains the server sends and the key
                exchange it accepts (default port 443).
  FILE          Check a local PEM file holding one or more certificates and/or
                public keys. A single DER certificate or public key also works.
                A file says nothing about key exchange: name the host that
                uses the certificate as well to check that.

A TARGET that names an existing file is read as a file; anything else is
treated as a host. To force one or the other:
  -f, --file FILE
  -H, --host HOST[:PORT]

Other options:
  -c, --certs-only   For hosts, check the certificates only and skip the key
                     exchange (4 connections instead of 13).
  -h, --help

With no TARGET, checks $DEFAULT_HOST.

Exit status: 0 STRONG, 1 REVIEW REQUIRED, 2 WEAK, 3 error. With several
targets, the highest one applies.
EOF
}

usage_error() {
    echo "ERROR: $1" >&2
    echo "Try '${0##*/} --help'." >&2
    exit "$EXIT_ERROR"
}

# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------

KINDS=()    # file | host | auto
VALUES=()
CERTS_ONLY=0

add_target() {
    KINDS+=("$1")
    VALUES+=("$2")
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        -c|--certs-only)
            CERTS_ONLY=1
            shift
            ;;
        -f|--file)
            [ $# -ge 2 ] || usage_error "$1 needs a FILE."
            add_target file "$2"
            shift 2
            ;;
        -H|--host)
            [ $# -ge 2 ] || usage_error "$1 needs a HOST."
            add_target host "$2"
            shift 2
            ;;
        --)
            shift
            while [ $# -gt 0 ]; do
                add_target auto "$1"
                shift
            done
            ;;
        -*)
            usage_error "Unknown option: $1"
            ;;
        *)
            add_target auto "$1"
            shift
            ;;
    esac
done

[ "${#KINDS[@]}" -gt 0 ] || add_target host "$DEFAULT_HOST"

command -v openssl >/dev/null 2>&1 || {
    echo "ERROR: openssl not found in PATH." >&2
    exit "$EXIT_ERROR"
}

# ---------------------------------------------------------------------------
# Temporary files
# ---------------------------------------------------------------------------

TMP=""

# Delete only the files created by this script
clear_tmp() {
    find "$TMP" -mindepth 1 -maxdepth 1 -type f \
        \( -name 'block*.pem' -o -name 'chain.txt' -o -name 'probe.txt' \
           -o -name 'spki.der' \) -delete
}

# Make room for the next chain
clear_blocks() {
    find "$TMP" -mindepth 1 -maxdepth 1 -type f -name 'block*.pem' -delete
}

# Called only through the EXIT trap below, which bash runs however the script
# ends: normally, on an error, or on Ctrl-C, kill or hangup (not kill -9).
# shellcheck disable=SC2329
cleanup() {
    if [[ -n "${TMP:-}" && -d "$TMP" && ! -L "$TMP" ]]; then
        clear_tmp

        # Remove the directory only if it is now empty
        rmdir -- "$TMP" 2>/dev/null || {
            echo "WARNING: Temporary directory not empty; left in place: $TMP" >&2
        }
    fi
}

# Set before the directory exists, so it can never be left behind
trap cleanup EXIT

# Create a uniquely named temporary directory
TMP=$(mktemp -d "${TMPDIR:-/tmp}/p256-check.XXXXXX") || {
    echo "ERROR: Unable to create temporary directory." >&2
    exit "$EXIT_ERROR"
}

# ---------------------------------------------------------------------------
# Talking to a host
# ---------------------------------------------------------------------------

HOST="" PORT=""

# Stop a connection that the server leaves hanging. --foreground keeps Ctrl-C
# working; perl covers systems without a timeout command (older macOS).
if timeout --foreground 1 true >/dev/null 2>&1; then
    limit() { timeout --foreground "$CONNECT_TIMEOUT" "$@"; }
elif command -v perl >/dev/null 2>&1; then
    limit() { perl -e 'alarm shift; exec @ARGV' "$CONNECT_TIMEOUT" "$@"; }
else
    limit() { "$@"; }
fi

# Named in the report when this build cannot run a test
OPENSSL_NAME=$(openssl version 2>/dev/null | awk '{ print $1, $2 }')

# Without this, OpenSSL abandons a handshake that uses a small Diffie-Hellman
# group, and the weak group would be reported as refused. LibreSSL has no
# security levels and completes such handshakes anyway.
SECLEVEL0=""
! openssl ciphers 'DEFAULT:@SECLEVEL=0' >/dev/null 2>&1 || SECLEVEL0=":@SECLEVEL=0"

# One TLS handshake with $HOST:$PORT. The transcript goes to the file $1.
tls_connect() {   # $1 = transcript file, rest = extra s_client options
    local out=$1
    shift

    limit openssl s_client -connect "$HOST:$PORT" -servername "$HOST" "$@" \
        </dev/null >"$out" 2>/dev/null
}

# Read the transcript of a handshake. Sets H_STATE to "ok" (a session was
# negotiated), "refused" (the server turned the offer down) or "none" (nothing
# was exchanged: this OpenSSL build cannot make the offer, or the connection
# failed), plus H_PROTO, H_CIPHER, H_GROUP (key exchange group), H_BITS (size
# of the temporary key) and H_CERTBITS (size of the server certificate's key).
# The names differ between OpenSSL versions and LibreSSL; all are accepted.
read_handshake() {   # $1 = transcript file
    IFS='|' read -r H_STATE H_PROTO H_CIPHER H_GROUP H_BITS H_CERTBITS <<EOF
$(LC_ALL=C awk '
    /^CONNECTED/ { connected = 1 }
    /^New, / {
        cipher = $0; sub(/.*Cipher is /, "", cipher)
        proto = $2; sub(/,$/, "", proto)
    }
    /^ *Protocol *: / { shown = $NF }
    /Negotiated TLS1\.3 group: / && $NF !~ /^</ { group = $NF }
    /^(Server|Peer) Temp Key: / {
        n = split($0, part, /, |: /)
        bits = part[n]; sub(/ bits.*/, "", bits)
        if (group == "") group = part[n - 1]
    }
    /^Server public key is / { certbits = $5 }
    END {
        if (!connected) state = "none"
        else if (cipher == "" || cipher == "(NONE)") state = "refused"
        else state = "ok"
        if (shown != "") proto = shown
        if (bits !~ /^[0-9]+$/) bits = ""
        if (certbits !~ /^[0-9]+$/) certbits = ""
        print state "|" proto "|" cipher "|" group "|" bits "|" certbits
    }' "$1" 2>/dev/null)
EOF
    [ -n "$H_STATE" ] || H_STATE=none
}

# ---------------------------------------------------------------------------
# Loading input
# ---------------------------------------------------------------------------

# Write every PEM block found on stdin to $TMP/blockNNN.pem. Text around the
# blocks (such as the s_client transcript) is dropped, as are CRLF line
# endings and indentation. The C locale lets awk read binary (DER) input.
split_pem() {
    LC_ALL=C awk -v dir="$TMP" '
        { gsub(/^[ \t]+|[ \t\r]+$/, "") }
        /^-----BEGIN [A-Z0-9 ]+-----$/ { file = sprintf("%s/block%03d.pem", dir, ++n) }
        file { print > file }
        /^-----END [A-Z0-9 ]+-----$/ && file { close(file); file = "" }
    '
}

# Connect with this OpenSSL's default offer and keep the chain the server sends.
# The transcript is kept as well: it is the first row of the key exchange report.
load_host() {
    tls_connect "$TMP/chain.txt" -showcerts

    split_pem <"$TMP/chain.txt"
    [ -s "$TMP/block001.pem" ]
}

load_file() {   # $1 = path
    split_pem <"$1"
    [ -s "$TMP/block001.pem" ] && return 0

    # No PEM blocks: perhaps a DER-encoded certificate or public key.
    if openssl x509 -inform DER -in "$1" >"$TMP/block001.pem" 2>/dev/null ||
       openssl pkey -pubin -inform DER -in "$1" -pubout >"$TMP/block001.pem" 2>/dev/null; then
        return 0
    fi

    clear_tmp
    return 1
}

# ---------------------------------------------------------------------------
# Reading a public key
#
# Everything is reduced to a DER SubjectPublicKeyInfo ($TMP/spki.der) and read
# with asn1parse, so the algorithm and curve come from the identifiers actually
# encoded in the certificate, even when this OpenSSL build cannot load the key.
# ---------------------------------------------------------------------------

# The SubjectPublicKeyInfo is the fifth SEQUENCE inside tbsCertificate, after
# signature, issuer, validity and subject.
spki_from_cert() {   # $1 = certificate PEM
    local offset

    rm -f -- "$TMP/spki.der"
    offset=$(openssl asn1parse -in "$1" 2>/dev/null |
        awk '/:d=2 / && /cons: SEQUENCE/ && ++n == 5 { sub(/:.*/, ""); print $1; exit }')

    [ -n "$offset" ] &&
        openssl asn1parse -in "$1" -strparse "$offset" -noout \
            -out "$TMP/spki.der" >/dev/null 2>&1
}

spki_from_pubkey() {   # $1 = public key PEM, $2 = PEM block type
    rm -f -- "$TMP/spki.der"

    if [ "$2" = "RSA PUBLIC KEY" ]; then
        # PKCS#1: wrap the bare RSA key in a SubjectPublicKeyInfo
        openssl rsa -RSAPublicKey_in -in "$1" -pubout -outform DER \
            -out "$TMP/spki.der" >/dev/null 2>&1
    else
        openssl asn1parse -in "$1" -noout -out "$TMP/spki.der" >/dev/null 2>&1
    fi
}

# Sets K_ALG (algorithm identifier), K_PARAMS (named | explicit | empty),
# K_CURVE (curve identifier), K_BITS and K_NIST (NIST curve name), the last two
# only when this OpenSSL build can load the key.
read_spki() {
    local text
    K_ALG="" K_PARAMS="" K_CURVE="" K_BITS="" K_NIST=""

    # AlgorithmIdentifier: the algorithm OID, then its optional parameters.
    IFS='|' read -r K_ALG K_PARAMS K_CURVE <<EOF
$(openssl asn1parse -inform DER -in "$TMP/spki.der" 2>/dev/null | awk '
    /:d=2 / && ++n <= 2 {
        oid = ""
        if ($0 ~ /prim: OBJECT/) { oid = $0; sub(/.*prim: OBJECT *:/, "", oid) }
        if (n == 1) alg = oid
        else if (oid != "") { params = "named"; curve = oid }
        else if ($0 ~ /cons: SEQUENCE/) params = "explicit"
    }
    END { print alg "|" params "|" curve }')
EOF
    [ -n "$K_ALG" ] || return 1

    text=$(openssl pkey -pubin -inform DER -in "$TMP/spki.der" -text -noout 2>/dev/null)
    K_BITS=$(printf '%s\n' "$text" |
        sed -n 's/.*Public-Key: (\([0-9][0-9]*\) bit.*/\1/p' | head -n 1)
    K_NIST=$(printf '%s\n' "$text" | sed -n 's/^NIST CURVE: //p' | head -n 1)
    return 0
}

# ---------------------------------------------------------------------------
# Rating
#
# The weak algorithms have not been named publicly, so the rating follows the
# one concrete list there is: the NSA advisory tells operators to look for
# algorithms outside CNSA 1.0 / 2.0, giving as examples DSA, EdDSA and any
# elliptic curve other than P-384 or P-521. Anthropic, OpenAI and NIST state
# that the post-quantum standards are not affected.
#
# WEAK:   on the NSA's list and no larger than the curves under suspicion:
#         elliptic curves below 384 bits (P-256 above all), Ed25519, DSA.
#         Also RSA and Diffie-Hellman below 2048 bits, obsolete already.
# REVIEW: the script can neither clear the algorithm nor call it weak: on the
#         NSA's list but as large as P-384 (other 384-bit+ curves, Ed448,
#         X448), RSA and Diffie-Hellman below CNSA 1.0's 3072 bits, anything
#         unidentified, and anything that could not be tested. Every REVIEW
#         carries a reason and a recommendation for what to do next.
# STRONG: P-384, P-521, and RSA and Diffie-Hellman from 3072 bits (interim:
#         not flagged, but not post-quantum either), and the post-quantum
#         algorithms.
#
# The same rules rate certificate keys and key exchange. A rating is held in
# K_DESC, K_RATING (WEAK | STRONG | REVIEW), K_LABEL, K_REASON, K_NEXT (the
# recommendation, REVIEW only), K_NOTE and K_IS_P256.
# ---------------------------------------------------------------------------

WHY_CURVE="the NSA advisory flags every curve other than P-384 and P-521"
WHY_PQ="Anthropic, OpenAI and NIST state that the post-quantum standards are not affected"
WHY_RSA_SMALL="RSA keys below 2048 bits are no longer considered secure"
SIZE_UNPROVEN="It is not public whether the size of a curve protects it."

NOTE_P256="P-256 is widely reported, but not confirmed, to be what the undisclosed weaknesses concern."
NOTE_SMALL="Curves of 256 bits or less are widely suspected, but not confirmed, to be affected along with P-256."

reset_rating() {
    K_DESC="" K_RATING="" K_LABEL="" K_REASON="" K_NEXT="" K_NOTE="" K_IS_P256=0
}

rate() {   # $1 = rating, $2 = reason, $3 = optional qualifier for the label
    K_RATING=$1
    K_REASON=$2
    case "$1" in
        REVIEW) K_LABEL="REVIEW REQUIRED" ;;
        *)      K_LABEL="$1${3:+ ($3)}" ;;
    esac
}

review() {   # $1 = why the script cannot decide, $2 = what to do next
    rate REVIEW "$1"
    K_NEXT=$2
}

# Who can replace a certificate key depends on whose key it is. Sets HOW to
# the sentence that says so. K_ROLE is ca, leaf or key (a bare public key).
how_to_replace() {   # $1 = what to move to
    case "$K_ROLE" in
        leaf) HOW="Reissue this certificate with $1." ;;
        key)  HOW="Generate a new key using $1." ;;
        *)    HOW="Only the CA can replace this key: move to a chain that uses $1, from this CA or another." ;;
    esac
}

rate_ec_key() {
    local size="${K_BITS:+, $K_BITS-bit}"

    how_to_replace "P-384, RSA of 3072 bits or more, or a post-quantum algorithm"

    if [ "$K_PARAMS" != named ]; then
        K_DESC="ECDSA, unnamed curve$size"
        review "The curve is written out as raw parameters instead of a name, so the script cannot tell which curve it is." \
            "Find out which curve this is, from the issuer or by comparing the parameters with the standard curves. Unless it turns out to be P-384 or P-521, replace it. $HOW"
        return
    fi

    case "$K_CURVE" in
        prime256v1|1.2.840.10045.3.1.7)
            K_DESC="ECDSA, curve $K_CURVE (NIST P-256), 256-bit"
            K_IS_P256=1
            K_NOTE=$NOTE_P256
            rate WEAK "$WHY_CURVE"
            return
            ;;
        secp384r1|1.3.132.0.34)
            K_DESC="ECDSA, curve $K_CURVE (NIST P-384), 384-bit"
            rate STRONG "P-384 is approved under CNSA 1.0 and not flagged by the NSA advisory; not post-quantum" interim
            return
            ;;
        secp521r1|1.3.132.0.35)
            K_DESC="ECDSA, curve $K_CURVE (NIST P-521), 521-bit"
            rate STRONG "P-521 is not flagged by the NSA advisory; not post-quantum" interim
            return
            ;;
    esac

    K_DESC="ECDSA, curve $K_CURVE${K_NIST:+ (NIST $K_NIST)}$size"

    if [ -z "$K_BITS" ]; then
        review "This openssl does not recognise curve $K_CURVE, so the script cannot tell its size." \
            "Look the curve up. Unless it turns out to be P-384 or P-521, replace it. $HOW"
    elif [ "$K_BITS" -lt 384 ]; then
        rate WEAK "$WHY_CURVE"
        [ "$K_BITS" -gt 256 ] || K_NOTE=$NOTE_SMALL
    else
        review "The NSA advisory flags every curve other than P-384 and P-521, but at $K_BITS bits this one is no smaller than those two. $SIZE_UNPROVEN" \
            "Replace it to be safe, with less urgency than a key rated WEAK. $HOW"
    fi
}

rate_rsa_key() {   # $1 = display name
    K_DESC="$1${K_BITS:+, $K_BITS-bit}"

    if [ -z "$K_BITS" ]; then
        review "The size of this RSA key could not be read." \
            "Read the size with another tool. Below 2048 bits the key is WEAK and should be replaced; from 3072 bits it is acceptable for now."
    elif [ "$K_BITS" -lt 2048 ]; then
        rate WEAK "$WHY_RSA_SMALL"
    elif [ "$K_BITS" -lt 3072 ]; then
        how_to_replace "P-384 or RSA of 3072 bits or more"
        review "RSA is not on the NSA's list, but $K_BITS bits is below the 3072-bit minimum of CNSA 1.0." \
            "$HOW Keep $K_BITS bits only where something that uses the key cannot handle more: the NSA advisory accepts 2048-bit RSA for legacy support."
    else
        rate STRONG "RSA of 3072 bits or more is approved under CNSA 1.0 and not flagged by the NSA advisory; not post-quantum" interim
    fi
}

# Rate the public key described by K_ALG, K_PARAMS, K_CURVE and K_BITS.
rate_key() {
    reset_rating

    case "$K_ALG" in
        id-ecPublicKey|1.2.840.10045.2.1)
            rate_ec_key
            ;;
        rsaEncryption|1.2.840.113549.1.1.1)
            rate_rsa_key "RSA"
            ;;
        rsassaPss|RSASSA-PSS|1.2.840.113549.1.1.10)
            rate_rsa_key "RSA-PSS"
            ;;
        ED25519|Ed25519|1.3.101.112)
            K_DESC="Ed25519 (EdDSA), 255-bit curve"
            K_NOTE=$NOTE_SMALL
            rate WEAK "the NSA advisory flags EdDSA"
            ;;
        ED448|Ed448|1.3.101.113)
            K_DESC="Ed448 (EdDSA), 448-bit curve"
            how_to_replace "P-384, RSA of 3072 bits or more, or a post-quantum algorithm"
            review "The NSA advisory flags EdDSA as a whole, but Ed448 uses a 448-bit curve, larger than P-384. $SIZE_UNPROVEN" \
                "Replace it to be safe, with less urgency than a key rated WEAK. $HOW"
            ;;
        dsaEncryption|DSA|1.2.840.10040.4.1)
            K_DESC="DSA${K_BITS:+, $K_BITS-bit}"
            rate WEAK "the NSA advisory flags DSA"
            ;;
        ML-DSA-*|2.16.840.1.101.3.4.3.1[789])
            case "$K_ALG" in
                *.17) K_DESC="ML-DSA-44" ;;
                *.18) K_DESC="ML-DSA-65" ;;
                *.19) K_DESC="ML-DSA-87" ;;
                *)    K_DESC=$K_ALG ;;
            esac
            rate STRONG "$WHY_PQ" post-quantum
            ;;
        SLH-DSA-*|2.16.840.1.101.3.4.3.2[0-9]|2.16.840.1.101.3.4.3.3[01])
            K_DESC="SLH-DSA"
            rate STRONG "$WHY_PQ" post-quantum
            ;;
        *)
            K_DESC="Unrecognised algorithm"
            review "This script has no rule for the key algorithm shown in square brackets." \
                "Look the identifier up. If the algorithm is not part of CNSA 1.0 or CNSA 2.0, the NSA advisory flags it and the key should be replaced."
            ;;
    esac

    # Append the algorithm identifier exactly as the certificate encodes it
    K_DESC="$K_DESC [$K_ALG]"
}

# Rate a key exchange by the group name s_client reports.
rate_kex() {   # $1 = group, $2 = size of the temporary key in bits
    reset_rating

    case "$1" in
        *MLKEM*|*mlkem*)
            # Alone or as a hybrid: ML-KEM protects the session either way
            K_DESC=$1
            rate STRONG "$WHY_PQ" post-quantum
            ;;
        secp384r1|P-384)
            K_DESC="P-384"
            rate STRONG "P-384 is approved under CNSA 1.0; not post-quantum" interim
            ;;
        secp521r1|P-521)
            K_DESC="P-521"
            rate STRONG "P-521 is not flagged by the NSA advisory; not post-quantum" interim
            ;;
        prime256v1|secp256r1|P-256)
            K_DESC="P-256"
            rate WEAK "$WHY_CURVE"
            ;;
        X25519|x25519)
            K_DESC="X25519"
            rate WEAK "$WHY_CURVE"
            ;;
        X448|x448)
            K_DESC="X448"
            review "The NSA advisory flags every curve other than P-384 and P-521, but at 448 bits X448 is larger than both. $SIZE_UNPROVEN" \
                "Remove X448 from the server's key exchange groups to be safe, and keep P-384, P-521 and the post-quantum groups."
            ;;
        DH|ffdhe*)
            K_DESC="${2:+$2-bit }Diffie-Hellman"
            if [ -z "$2" ]; then
                review "The size of the server's Diffie-Hellman group could not be read." \
                    "Read the group size from the server's configuration. Below 3072 bits, turn finite-field Diffie-Hellman off or move to a larger group."
            elif [ "$2" -lt 2048 ]; then
                rate WEAK "Diffie-Hellman groups below 2048 bits are no longer considered secure"
            elif [ "$2" -lt 3072 ]; then
                review "A $2-bit Diffie-Hellman group is below the 3072-bit minimum of CNSA 1.0." \
                    "Turn finite-field Diffie-Hellman off on the server. If a client still needs it, use a group of 3072 bits or more."
            else
                rate STRONG "Diffie-Hellman of 3072 bits or more is approved under CNSA 1.0; not post-quantum" interim
            fi
            ;;
        *)
            # A curve this script does not know by name
            K_DESC=$1
            if [ -z "$2" ]; then
                review "This script has no rule for the key exchange group $1." \
                    "Look the group up. Unless it is P-384, P-521 or post-quantum, remove it from the server's key exchange groups."
            elif [ "$2" -lt 384 ]; then
                rate WEAK "$WHY_CURVE"
            else
                review "The NSA advisory flags every curve other than P-384 and P-521, but at $2 bits $1 is no smaller than those two. $SIZE_UNPROVEN" \
                    "Remove $1 from the server's key exchange groups to be safe, and keep P-384, P-521 and the post-quantum groups."
            fi
            ;;
    esac
}

# RSA key transport (TLS 1.2 and older): the client encrypts the session key
# with the RSA key in the server's certificate, so that key is the key exchange.
rate_kex_rsa() {   # $1 = size of the certificate's RSA key in bits
    local off="Turn off the cipher suites that use RSA key transport (TLS 1.2 suites without ECDHE or DHE)."

    reset_rating
    K_DESC="RSA key transport${1:+ with a $1-bit key}"

    if [ -z "$1" ]; then
        review "The server accepts RSA key transport, but the size of its RSA key could not be read." \
            "$off If a client still needs them, check that the server's RSA certificate has a key of 3072 bits or more."
    elif [ "$1" -lt 2048 ]; then
        rate WEAK "$WHY_RSA_SMALL"
    elif [ "$1" -lt 3072 ]; then
        review "Session keys are encrypted with the server's $1-bit RSA key, below the 3072-bit minimum of CNSA 1.0. RSA key transport also has no forward secrecy." \
            "$off If a client still needs them, give the server an RSA certificate of 3072 bits or more."
    else
        rate STRONG "RSA of 3072 bits or more is approved under CNSA 1.0; not post-quantum" interim
    fi
}

# ---------------------------------------------------------------------------
# Review list
#
# Everything rated REVIEW REQUIRED is also collected here, so that the end of
# the report can repeat each reason and recommendation in one place. Items
# with the same finding (two certificates with the same kind of key, say) are
# listed together.
# ---------------------------------------------------------------------------

REV_N=0
REV_WHERE=() REV_WHAT=() REV_REASON=() REV_NEXT=()

add_review() {   # $1 = where it was found, $2 = what, $3 = reason, $4 = recommendation
    local j=0

    while [ "$j" -lt "$REV_N" ]; do
        if [ "${REV_WHAT[$j]}" = "$2" ] && [ "${REV_REASON[$j]}" = "$3" ] &&
           [ "${REV_NEXT[$j]}" = "$4" ]; then
            case ", ${REV_WHERE[$j]}, " in
                *", $1, "*) ;;
                *) REV_WHERE[$j]="${REV_WHERE[$j]}, $1" ;;
            esac
            return
        fi
        j=$((j + 1))
    done

    REV_WHERE[$REV_N]=$1
    REV_WHAT[$REV_N]=$2
    REV_REASON[$REV_N]=$3
    REV_NEXT[$REV_N]=$4
    REV_N=$((REV_N + 1))
}

print_reviews() {
    local j=0

    [ "$REV_N" -gt 0 ] || return 0

    echo
    echo "REVIEW REQUIRED - each point with its reason and what to do next:"
    while [ "$j" -lt "$REV_N" ]; do
        echo "  $((j + 1)). ${REV_WHERE[$j]}: ${REV_WHAT[$j]}"
        echo "     REASON: ${REV_REASON[$j]}"
        echo "     RECOMMENDATION: ${REV_NEXT[$j]}"
        j=$((j + 1))
    done
}

# ---------------------------------------------------------------------------
# Reporting on certificates and public keys
# ---------------------------------------------------------------------------

# Fold one rated key into the verdict for the current target. When several
# keys are weak, the summary names the one that matters most: a P-256 CA key,
# then any other weak CA key (either can vouch for many sites), then a website
# key. K_ROLE (ca | leaf | key) says where the key sits; it does not change
# the rating. K_ITEM names the certificate or key in the report.
record() {
    local what rank=2

    case "$K_RATING" in
        WEAK)
            VERDICT=WEAK
            case "$K_ROLE" in
                leaf) what="website key"; rank=1 ;;
                key)  what="public key" ;;
                *)    what="CA public key" ;;
            esac

            if [ "$K_IS_P256" -eq 1 ]; then
                [ "$rank" -eq 1 ] || rank=3
                what="P-256 $what"
            else
                what="Weak $what"
            fi

            if [ "$rank" -gt "$REASON_RANK" ]; then
                REASON_RANK=$rank
                REASON="$what detected."
                [ "$rank" -gt 1 ] ||
                    REASON="$REASON No weak CA key was found in what was supplied."
            fi
            ;;
        REVIEW)
            [ "$VERDICT" = WEAK ] || VERDICT=REVIEW
            add_review "$K_ITEM" "$K_DESC" "$K_REASON" "$K_NEXT"
            ;;
    esac
}

# Print the RESULT of the current rating. A REVIEW REQUIRED always comes with
# its reason and a recommendation.
print_result() {
    if [ "$K_RATING" = REVIEW ]; then
        echo "  RESULT: $K_LABEL"
        echo "  REASON: $K_REASON"
        echo "  RECOMMENDATION: $K_NEXT"
    else
        echo "  RESULT: $K_LABEL - $K_REASON"
    fi
}

# Print the KEY / RESULT lines for the key in $TMP/spki.der and count it.
report_key() {
    if read_spki; then
        rate_key
    else
        reset_rating
        K_DESC="could not be read"
        review "The public key could not be parsed, so it was not rated." \
            "Inspect the key with another tool, or export it again and rerun."
    fi

    echo "  KEY: $K_DESC"
    print_result
    [ -z "$K_NOTE" ] || echo "  NOTE: $K_NOTE"
    record
}

check_cert() {   # $1 = certificate PEM
    local names text sigalg

    CERTS=$((CERTS + 1))
    K_ROLE=ca
    K_ITEM="Certificate $CERTS"
    echo
    echo "$K_ITEM"

    # Validate certificate before inspecting it
    if ! names=$(openssl x509 -in "$1" -noout -subject -issuer 2>/dev/null); then
        reset_rating
        K_DESC="not a valid certificate"
        review "This block is damaged or is not a certificate, so its key was not rated." \
            "Export the certificate again and rerun."
        print_result
        record
        return
    fi
    printf '%s\n' "$names" | sed 's/^/  /'

    text=$(openssl x509 -in "$1" -noout -text 2>/dev/null)

    if printf '%s\n' "$text" |
        awk '/X509v3 Basic Constraints/ { getline; if ($0 ~ /CA:TRUE/) ca = 1 } END { exit !ca }'; then
        echo "  TYPE: CA certificate"
    elif [ "$(printf '%s\n' "$names" | sed -n 's/^subject= *//p')" = \
           "$(printf '%s\n' "$names" | sed -n 's/^issuer= *//p')" ]; then
        # No CA flag, but it signs itself, so its key is the trust anchor
        echo "  TYPE: Self-signed certificate (rated as a CA)"
    else
        echo "  TYPE: Website / Leaf certificate"
        K_ROLE=leaf
    fi

    sigalg=$(printf '%s\n' "$text" |
        sed -n 's/^ *Signature Algorithm: *\(.*[^ ]\) *$/\1/p' | head -n 1)
    [ -z "$sigalg" ] || echo "  SIGNED WITH: $sigalg"

    spki_from_cert "$1"
    report_key
}

check_pubkey() {   # $1 = public key PEM, $2 = PEM block type
    PUBKEYS=$((PUBKEYS + 1))
    K_ROLE=key
    K_ITEM="Public key $PUBKEYS"
    echo
    echo "$K_ITEM"
    echo "  TYPE: Standalone public key"

    spki_from_pubkey "$1" "$2"
    report_key
}

# Rate every certificate and public key in $TMP/block*.pem.
rate_blocks() {
    local block type

    for block in "$TMP"/block*.pem; do
        type=$(sed -n '1s/^-----BEGIN \(.*\)-----$/\1/p' "$block")
        case "$type" in
            CERTIFICATE|"X509 CERTIFICATE"|"TRUSTED CERTIFICATE")
                check_cert "$block"
                ;;
            "PUBLIC KEY"|"RSA PUBLIC KEY")
                check_pubkey "$block" "$type"
                ;;
            *)
                IGNORED="$IGNORED${IGNORED:+, }$type"
                ;;
        esac
    done
}

# ---------------------------------------------------------------------------
# Other certificate chains (hosts only)
#
# A server can hold several certificates for one name and pick one for each
# client by the signatures that client accepts: commonly an ECDSA chain for
# current clients and an RSA chain for older ones. Which one this openssl gets
# by default is not the server's whole story, so the server is asked again as
# a client that accepts only ECDSA, only RSA and only EdDSA signatures, and
# any chain not seen before is rated like the first.
# ---------------------------------------------------------------------------

SIGS_ECDSA='ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512'
SIGS_RSA='rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512'
SIGS_EDDSA='ed25519:ed448'

# Identifies a chain by its first certificate, the server's own.
chain_id() {
    cksum <"$TMP/block001.pem" 2>/dev/null | tr -d ' \t'
}

other_chain() {   # $1 = kind of signature, $2 = signature algorithms, $3 = TLS 1.2 cipher list, if it can stand in
    local kind=$1 id

    tls_connect "$TMP/probe.txt" -showcerts -sigalgs "$2" -cipher "${3:-aECDSA}$SECLEVEL0"
    read_handshake "$TMP/probe.txt"

    if [ "$H_STATE" = none ]; then
        # No -sigalgs in this openssl (LibreSSL). The TLS 1.2 cipher suites
        # still tell ECDSA from RSA, which is less than was asked for.
        CHAINS_LIMITED=1
        if [ -n "$3" ]; then
            tls_connect "$TMP/probe.txt" -showcerts -tls1_2 -cipher "$3"
            read_handshake "$TMP/probe.txt"
        fi
    fi

    echo
    case "$H_STATE" in
        ok)
            clear_blocks
            split_pem <"$TMP/probe.txt"
            id=$(chain_id)

            if [ -z "$id" ]; then
                echo "Offered only $kind signatures: the server's certificate could not be read."
                CHAINS_UNTESTED="$CHAINS_UNTESTED${CHAINS_UNTESTED:+, }$kind"
            else
                case "$CHAIN_IDS" in
                    *"|$id|"*)
                        echo "Offered only $kind signatures: the server sent a chain already rated above."
                        ;;
                    *)
                        CHAIN_IDS="$CHAIN_IDS$id|"
                        CHAINS=$((CHAINS + 1))
                        echo "Offered only $kind signatures: the server sent another chain."
                        rate_blocks
                        ;;
                esac
            fi
            ;;
        refused)
            echo "Offered only $kind signatures: the server refused."
            ;;
        *)
            echo "Offered only $kind signatures: not tested."
            CHAINS_UNTESTED="$CHAINS_UNTESTED${CHAINS_UNTESTED:+, }$kind"
            ;;
    esac
}

# Fetch and rate the chains the server keeps for other clients.
check_other_chains() {
    CHAINS_LIMITED=0 CHAINS_UNTESTED=""

    other_chain ECDSA "$SIGS_ECDSA" aECDSA
    other_chain RSA   "$SIGS_RSA"   aRSA
    other_chain EdDSA "$SIGS_EDDSA" ""

    # A certificate that could not be asked for is one that was not rated
    if [ "$CHAINS_LIMITED" -eq 1 ]; then
        [ "$VERDICT" = WEAK ] || VERDICT=REVIEW
        add_review "Certificates" "the server may hold certificates that were not seen" \
            "This openssl ($OPENSSL_NAME) cannot ask a server for a certificate by signature type. ECDSA and RSA certificates were requested over TLS 1.2 only, and EdDSA certificates not at all." \
            "Run the script again with OpenSSL 3.5 or later, which can ask for each kind."
    elif [ -n "$CHAINS_UNTESTED" ]; then
        [ "$VERDICT" = WEAK ] || VERDICT=REVIEW
        add_review "Certificates" "the server may hold certificates that were not seen" \
            "The request for $CHAINS_UNTESTED certificates got no usable answer, so such a certificate was not rated if the server has one." \
            "Run the script again. If the result is the same, the server or a firewall is dropping these connections; check the server's certificates directly."
    fi
}

# ---------------------------------------------------------------------------
# Key exchange (hosts only)
#
# A certificate does not say how session keys are agreed: the server settles
# that anew on every connection, from what the client offers. So the server is
# asked. The first row of the report is the handshake that fetched the chain,
# made with this OpenSSL's default offer. The other rows each offer a single
# option, to see whether the server accepts it from a client that has nothing
# better. The NSA advisory says to enable post-quantum key exchange and to
# remove "all weaker elliptic-curve and deprecated DH options", so every
# accepted option is rated and the worst one decides the result.
# ---------------------------------------------------------------------------

# Hybrids first, as browsers offer them. The "?" lets OpenSSL skip names it
# does not know; builds without ML-KEM (before OpenSSL 3.5, LibreSSL) reject
# the whole list, and the row is reported as not tested.
PQ_GROUPS='?X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:?MLKEM1024:?MLKEM768:?MLKEM512'

KX_COLUMNS='  %-24s %-33s %s\n'

# Print one row of the report. When the row holds an accepted option (a rating
# is set), fold it into the key exchange verdict.
kex_row() {   # $1 = what the client offered, $2 = the server's answer
    if [ -n "$K_LABEL" ]; then
        # shellcheck disable=SC2059
        printf "$KX_COLUMNS" "$1" "$2" "$K_LABEL"
    else
        printf '  %-24s %s\n' "$1" "$2"
    fi

    case "$K_RATING" in
        WEAK)
            KX_VERDICT=WEAK
            case ", $KX_WEAK, " in
                *", $K_DESC, "*) ;;
                *) KX_WEAK="$KX_WEAK${KX_WEAK:+, }$K_DESC" ;;
            esac
            ;;
        REVIEW)
            kex_review "$K_DESC" "$K_REASON" "$K_NEXT"
            ;;
    esac

    # Anything accepted that is not post-quantum serves clients without it
    [ -z "$K_RATING" ] || [ "$K_LABEL" = "STRONG (post-quantum)" ] || KX_OTHER=1
}

# Note a key exchange finding that needs review: for the lines under the
# table, and for the list at the end of the report.
kex_review() {   # $1 = what, $2 = reason, $3 = recommendation
    [ "$KX_VERDICT" = WEAK ] || KX_VERDICT=REVIEW

    case "$KX_REVIEW" in
        *"  REVIEW: $1
"*) return ;;
    esac

    KX_REVIEW="$KX_REVIEW  REVIEW: $1
  REASON: $2
  RECOMMENDATION: $3
"
    add_review "Key exchange" "$1" "$2" "$3"
}

# First row: what the server chose from this OpenSSL's default offer.
kex_default_row() {
    local answer

    read_handshake "$TMP/chain.txt"
    reset_rating

    if [ -n "$H_GROUP" ]; then
        rate_kex "$H_GROUP" "$H_BITS"
        answer=$K_DESC
        KX_DEFAULT=$K_DESC
        case "$H_GROUP" in
            *MLKEM*|*mlkem*) KX_PQ=$H_GROUP; KX_PQ_DEFAULT=1 ;;
        esac
    else
        case "$H_PROTO:$H_CIPHER" in
            TLSv1.3:*|*:|*:*DHE*|*:*ECDH*|*:TLS_*|*:AEAD-*)
                # Not shown by this OpenSSL; the rows below settle the rating
                answer=${H_CIPHER:-unknown}
                ;;
            *)
                rate_kex_rsa "$H_CERTBITS"
                answer="RSA key transport"
                KX_DEFAULT=$answer
                ;;
        esac
    fi

    kex_row "its default list" "$answer${H_PROTO:+, $H_PROTO}"
}

# Offer the server a single key exchange option and print its answer.
probe() {   # $1 = row label, $2 = pq | dh[BITS] | rsa | name of the group, rest = s_client options
    local label=$1 what=$2 answer
    shift 2

    tls_connect "$TMP/probe.txt" "$@"
    read_handshake "$TMP/probe.txt"
    reset_rating

    case "$H_STATE" in
        ok)
            case "$what" in
                pq)
                    rate_kex "${H_GROUP:-MLKEM}" ""
                    KX_PQ=${H_GROUP:-yes}
                    answer="accepted${H_GROUP:+: $H_GROUP}"
                    ;;
                dh*)
                    rate_kex DH "${H_BITS:-${what#dh}}"
                    answer="accepted${H_BITS:+: $H_BITS-bit group}"
                    ;;
                rsa)
                    rate_kex_rsa "$H_CERTBITS"
                    answer="accepted${H_CERTBITS:+: $H_CERTBITS-bit key}"
                    ;;
                *)
                    rate_kex "$what" "$H_BITS"
                    answer="accepted"
                    ;;
            esac
            ;;
        refused)
            answer="refused"
            [ "$what" != pq ] || [ -n "$KX_PQ" ] || KX_PQ=no
            ;;
        *)
            answer="not tested"
            if [ "$what" = pq ]; then
                [ -n "$KX_PQ" ] || KX_PQ=untested
            else
                KX_UNTESTED="$KX_UNTESTED${KX_UNTESTED:+, }${label#only }"
            fi
            ;;
    esac

    kex_row "$label" "$answer"
}

# Print the key exchange report for $HOST:$PORT. Sets KX_VERDICT and KX_SUMMARY.
check_key_exchange() {
    local ecdhe="ECDHE$SECLEVEL0" pq

    KX_VERDICT=STRONG KX_WEAK="" KX_REVIEW="" KX_UNTESTED="" KX_OTHER=0
    KX_PQ="" KX_PQ_DEFAULT=0 KX_DEFAULT=""

    echo
    echo "Key exchange"
    # shellcheck disable=SC2059
    printf "$KX_COLUMNS" "Client offers" "Server's answer" "Rating"

    kex_default_row
    probe "only post-quantum"      pq     -tls1_3 -groups "$PQ_GROUPS"
    probe "only P-384"             P-384  -groups P-384 -cipher "$ecdhe"
    probe "only P-521"             P-521  -groups P-521 -cipher "$ecdhe"
    probe "only P-256"             P-256  -groups P-256 -cipher "$ecdhe"
    probe "only X25519"            X25519 -groups X25519 -cipher "$ecdhe"
    probe "only X448"              X448   -groups X448 -cipher "$ecdhe"
    probe "only DH 2048 (TLS 1.3)" dh2048 -tls1_3 -groups ffdhe2048
    # Offering no finite-field group makes the server show the one it keeps
    # for older clients, which is the weakest it will use.
    probe "only DH (TLS 1.2)"      dh     -tls1_2 -groups P-256 -cipher "DHE$SECLEVEL0"
    probe "only RSA (TLS 1.2)"     rsa    -tls1_2 -cipher "kRSA$SECLEVEL0"

    # An option that could not be offered may be one the server accepts
    [ -z "$KX_UNTESTED" ] ||
        kex_review "not tested: $KX_UNTESTED" \
            "This openssl ($OPENSSL_NAME) cannot make the offer, or the connection failed. The server may accept an option that was never tried." \
            "Run the script again with OpenSSL 3.5 or later, which can make every offer."

    case "$KX_PQ" in
        no)       pq="No post-quantum key exchange." ;;
        untested) pq="Post-quantum key exchange was not tested." ;;
        *)
            if [ "$KX_PQ_DEFAULT" -eq 1 ]; then
                pq="Post-quantum ($KX_PQ) is chosen when the client offers it."
            else
                pq="Post-quantum ($KX_PQ) is available but was not chosen from the default offer."
            fi
            ;;
    esac

    case "$KX_VERDICT" in
        WEAK)
            echo "  RESULT: WEAK - the server accepts $KX_WEAK; the NSA advisory says to remove such options from key exchange"
            KX_SUMMARY="WEAK - the server accepts $KX_WEAK. $pq"
            ;;
        REVIEW)
            echo "  RESULT: REVIEW REQUIRED - no option rated WEAK is accepted, but the following needs review"
            KX_SUMMARY="REVIEW REQUIRED - no option rated WEAK is accepted; what needs review is listed below. $pq"
            ;;
        *)
            if [ "$KX_OTHER" -eq 1 ]; then
                echo "  RESULT: STRONG (interim) - the server accepts nothing that the NSA advisory flags; not every option is post-quantum"
            else
                echo "  RESULT: STRONG (post-quantum) - the server accepts post-quantum key exchange only"
            fi
            KX_SUMMARY="STRONG - no flagged option is accepted. $pq"
            ;;
    esac

    printf '%s' "$KX_REVIEW"

    case "$KX_PQ" in
        no)
            echo "  NOTE: The server refused post-quantum key exchange, so every session relies on a classical option."
            ;;
        untested)
            echo "  NOTE: Post-quantum key exchange was not tested, because this openssl ($OPENSSL_NAME) cannot offer it. Use OpenSSL 3.5 or later."
            ;;
        *)
            if [ "$KX_PQ_DEFAULT" -eq 1 ]; then
                pq="The server chooses post-quantum key exchange ($KX_PQ) when the client offers it."
                [ "$KX_OTHER" -eq 0 ] || pq="$pq The other options it accepts serve clients that do not."
                echo "  NOTE: $pq"
            else
                echo "  NOTE: The server supports post-quantum key exchange ($KX_PQ), but this client's default offer ended in ${KX_DEFAULT:-something else}. Check the order of the server's groups."
            fi
            ;;
    esac
}

# ---------------------------------------------------------------------------
# Checking one target
# ---------------------------------------------------------------------------

# Check one target and print its report. Returns one of the EXIT_ codes.
check_target() {   # $1 = file | host | auto, $2 = value
    local kind=$1 value=$2 name area final

    CERTS=0 PUBKEYS=0 IGNORED="" CHAINS=1 CHAIN_IDS="|"
    VERDICT=STRONG REASON="" REASON_RANK=0
    KX_VERDICT=STRONG KX_SUMMARY=""
    REV_N=0
    REV_WHERE=() REV_WHAT=() REV_REASON=() REV_NEXT=()
    clear_tmp

    if [ "$kind" = auto ]; then
        if [ -f "$value" ]; then
            kind="file"
        else
            case "$value" in
                *://*)                       kind="host" ;;
                */*|*.pem|*.crt|*.cer|*.der) kind="file" ;;   # a path, so report it missing
                *)                           kind="host" ;;
            esac
        fi
    fi

    if [ "$kind" = file ]; then
        name=$value
        area="Keys in the file"
        echo "Checking file: $name"

        if [ ! -f "$value" ] || [ ! -r "$value" ]; then
            echo "ERROR: Cannot read file: $value" >&2
            return "$EXIT_ERROR"
        fi
        if ! load_file "$value"; then
            echo "ERROR: No certificate or public key found in: $value" >&2
            return "$EXIT_ERROR"
        fi
    else
        value=${value#*://}     # tolerate a pasted URL
        value=${value%%/*}
        HOST=${value%:*}
        PORT=443
        case "$value" in
            *:*) PORT=${value##*:} ;;
        esac
        case "$PORT" in
            ''|*[!0-9]*) echo "ERROR: Invalid port in: $value" >&2; return "$EXIT_ERROR" ;;
        esac

        name=$HOST
        [ "$PORT" = 443 ] || name="$HOST:$PORT"
        area="Certificates"
        echo "Checking host: $name"

        if ! load_host; then
            echo "ERROR: No certificate received from $name: the connection or the TLS handshake failed, or there was no answer within $CONNECT_TIMEOUT seconds." >&2
            return "$EXIT_ERROR"
        fi
        CHAIN_IDS="|$(chain_id)|"
    fi

    rate_blocks

    if [ $((CERTS + PUBKEYS)) -eq 0 ]; then
        echo "ERROR: No certificate or public key found in: $name (only $IGNORED)" >&2
        return "$EXIT_ERROR"
    fi

    if [ "$kind" = file ]; then
        KX_SUMMARY="not checked. A file does not show how a server agrees session keys; name the host as well to check that."
    else
        check_other_chains
        if [ "$CERTS_ONLY" -eq 1 ]; then
            KX_SUMMARY="not checked (--certs-only)."
        else
            check_key_exchange
        fi
    fi

    # The worse of the two parts decides
    final=$VERDICT
    case "$KX_VERDICT" in
        WEAK)   final=WEAK ;;
        REVIEW) [ "$final" = WEAK ] || final=REVIEW ;;
    esac

    echo
    case "$final" in
        REVIEW) echo "FINAL RESULT: $name REVIEW REQUIRED" ;;
        *)      echo "FINAL RESULT: $name $final" ;;
    esac

    case "$VERDICT" in
        WEAK)   echo "$area: WEAK - $REASON" ;;
        REVIEW) echo "$area: REVIEW REQUIRED - no key is rated WEAK; what needs review is listed below." ;;
        *)      echo "$area: STRONG - no flagged key in what was supplied." ;;
    esac
    echo "Key exchange: $KX_SUMMARY"

    print_reviews

    echo
    if [ "$kind" = file ]; then
        echo "Certificates read: $CERTS"
        echo "Public keys read: $PUBKEYS"
        [ -z "$IGNORED" ] || echo "Ignored PEM blocks: $IGNORED"
    elif [ "$CHAINS" -gt 1 ]; then
        echo "Certificates received: $CERTS, in $CHAINS chains"
    else
        echo "Certificates received: $CERTS"
    fi
    echo "NOTE: Ratings follow the NSA advisory of 2026-12-02; the weak algorithms have not been named publicly."
    if [ "$kind" = file ]; then
        echo "NOTE: Only the keys in the file are checked, not the complete trust path."
    else
        echo "NOTE: Only the certificates the server sent are checked, not the complete trust path."
    fi
    echo

    case "$final" in
        WEAK)   return "$EXIT_WEAK" ;;
        REVIEW) return "$EXIT_REVIEW" ;;
        *)      return "$EXIT_STRONG" ;;
    esac
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

worst=$EXIT_STRONG
i=0
while [ "$i" -lt "${#KINDS[@]}" ]; do
    check_target "${KINDS[$i]}" "${VALUES[$i]}"
    rc=$?
    [ "$rc" -le "$worst" ] || worst=$rc
    i=$((i + 1))
done

exit "$worst"
