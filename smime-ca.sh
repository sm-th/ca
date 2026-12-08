#!/usr/bin/env bash
# Personal S/MIME CA: EC P-256 keys (RSA 3072 on request for encryption),
# PKCS#8 and PKCS#12 protected with
# AES-256-CBC + PBKDF2-HMAC-SHA256. Requires OpenSSL 3 or newer (macOS
# /usr/bin/openssl is LibreSSL and will not work).
set -euo pipefail

OPENSSL=${OPENSSL:-openssl}
SMIME_DIR=${SMIME_DIR:-.}
SMIME_NAME=${SMIME_NAME:-}
SMIME_EMAIL=${SMIME_EMAIL:-}
KDF_ITER=${KDF_ITER:-600000}
CA_DAYS=${CA_DAYS:-3650}
CERT_DAYS=${CERT_DAYS:-365}

PROG=${0##*/}

usage() {
	cat <<EOF
Usage:
  $PROG init [--subject /C=CC/O=ORG/CN=NAME | --name NAME] [--days N]
  $PROG renew-root [--days N]
  $PROG sign-intermediate CSR --domain DOMAIN [--days N]
  $PROG issue signing|encryption [--rsa] [--device DEVICE] [--email EMAIL] [--name NAME] [--days N]
  $PROG export-p12 CERT [--legacy]
  $PROG export-key CERT | COMMAND
  $PROG cert-mail CERT [--encryption-cert CERT] [--to EMAIL] [--subject TEXT] > mail.eml
  $PROG list

CERT is a certificate's path without extension, as printed by issue,
e.g. bot@example.com/signing.20261029 (tab completion works).

init        creates an S/MIME root CA (pathlen:1): ca.key.pem, ca.crt.pem,
            ca.cer (DER, for import), ca.cnf, ca-db/. Subject: --subject as
            given (e.g. /C=TH/O=Example Org/CN=Example Org Mail Root CA R1),
            otherwise CN="NAME Mail Root CA".
renew-root  re-issues the root with pathlen:1 using the same key and subject.
            Archives the old .crt.pem and .cer with the UTC date. Existing
            leaf certificates stay valid; replace the root on devices once.
sign-intermediate
            signs a CSR for one bot mail domain (e.g. example.org).
            Confirms the subject, key and domain before signing. Writes
            intermediates/DOMAIN.YYYYMMDD.crt.pem; defaults to 365 days
            and refuses to sign past the root's expiry.
issue       creates EMAIL/KIND[-DEVICE].YYYYMMDD.{key.pem,csr.pem,crt.pem,p12}, signed by the CA.
            KIND: signing (EC P-256, digitalSignature), encryption (EC P-256,
            keyAgreement) or, with --rsa, encryption-rsa (RSA 3072, keyEncipherment),
            for iOS Mail, which does not decrypt EC-encrypted mail from Thunderbird.
            EMAIL is --email or SMIME_EMAIL. Existing files are never overwritten.
            Signing and encryption use separate keys, also for a bot.
            --device names the device the key is for (e.g. iphone); it goes into
            the file names and the .p12 friendly name, not into the certificate.
export-p12  writes CERT.p12 again, e.g. after a failed issue; with --legacy writes
            CERT-legacy.p12 with SHA-1/3DES for importers that reject AES.
export-key  prints the private key as unencrypted PKCS#8 PEM to stdout, for
            services that cannot enter a passphrase. Refuses to print to a terminal:
            pipe it into the service that needs it.
cert-mail   prints a message signed with CERT to stdout (From: the address in CERT,
            To: --to or SMIME_EMAIL). With --encryption-cert, the signature also
            carries that certificate and points to it with SMIMEEncryptionKeyPreference,
            so mail clients, Apple Mail included, encrypt to it. Signed with NSS
            cmsutil; asks for both keys' passphrases.
list        shows each *.crt.pem in the directory, EMAIL/ and intermediates/.

Environment:
  SMIME_DIR    working directory (default: current directory)
  SMIME_NAME   CN of the certificates; CA gets "NAME Mail Root CA"
  SMIME_EMAIL  your address: subjectAltName for issue, recipient for cert-mail
  OPENSSL      openssl binary (default: openssl; OpenSSL 3 or newer)
  KDF_ITER     PBKDF2 iterations for keys and .p12 (default: 600000)
  CA_DAYS      CA validity (default: 3650)
  CERT_DAYS    certificate validity (default: 365)
EOF
}

die() {
	printf '%s: %s\n' "$PROG" "$*" >&2
	exit 1
}

check_openssl() {
	local v
	v=$("$OPENSSL" version 2>/dev/null) || v=
	case $v in
	"OpenSSL "[3-9].* | "OpenSSL "[1-9][0-9].*) ;;
	*) die "need OpenSSL 3 or newer, got '${v:-nothing}'; set OPENSSL=/path/to/openssl" ;;
	esac
}

# read_secret VAR PROMPT [confirm]
read_secret() {
	local a b
	IFS= read -r -s -p "$2: " a || die "no input"
	[ -t 0 ] && echo >&2
	if [ -n "${3:-}" ]; then
		IFS= read -r -s -p "$2 (again): " b || die "no input"
		[ -t 0 ] && echo >&2
		[ "$a" = "$b" ] || die "passphrases do not match"
	fi
	printf -v "$1" '%s' "$a"
}

check_name() {
	[ -n "$1" ] || die "name is empty: set SMIME_NAME or pass --name"
	case $1 in *[/+=\\]*) die "name must not contain / + = or \\: $1" ;; esac
}

# check_email ADDRESS HINT -- the address is written into an OpenSSL config
# file, so only plain ASCII address characters are accepted.
check_email() {
	local re='^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$'
	[[ $1 =~ $re ]] || die "bad email '$1': $2"
}

check_domain() {
	local label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
	local re="^$label(\.$label)+$"
	[ "${#1}" -le 253 ] && [[ $1 =~ $re ]] ||
		die "bad --domain '$1': use a DNS domain such as example.org"
}

check_base() {
	[[ $1 =~ ^([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/)?[A-Za-z0-9._%+@-]+$ ]] ||
		die "bad certificate name '$1': use the path without extension, as printed by issue"
	[ "$1" != ca ] || die "refusing to use the CA key here"
}

# encode_subject TEXT -- mail header text; non-ASCII becomes an RFC 2047 word
encode_subject() {
	local LC_ALL=C
	case $1 in
	*[[:cntrl:]]*) die "subject must not contain control characters" ;;
	*[![:print:]]*) printf '=?UTF-8?B?%s?=' "$(printf '%s' "$1" | "$OPENSSL" base64 -A)" ;;
	*) printf '%s' "$1" ;;
	esac
}

need_files() {
	local f
	for f; do
		[ -e "$f" ] || die "$SMIME_DIR/$f not found"
	done
}

check_days() {
	[[ $1 =~ ^[1-9][0-9]*$ ]] || die "bad --days: $1"
}

# new_key OUT PASSPHRASE [rsa] -- EC P-256 or RSA 3072 key, encrypted PKCS#8
new_key() {
	local -a algorithm=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve)
	[ -z "${3:-}" ] || algorithm=(-algorithm RSA -pkeyopt rsa_keygen_bits:3072)
	"$OPENSSL" genpkey "${algorithm[@]}" |
		"$OPENSSL" pkcs8 \
			-topk8 \
			-v2 aes-256-cbc \
			-v2prf hmacWithSHA256 \
			-iter "$KDF_ITER" \
			-passout fd:3 \
			-out "$1" \
			3< <(printf '%s\n' "$2")
}

check_key_pass() {
	"$OPENSSL" pkey -in "$1" -passin fd:3 -noout 3< <(printf '%s\n' "$2") 2>/dev/null ||
		die "wrong passphrase for $1"
}

# read_p12_pass VAR FILE KEY_PASSPHRASE
read_p12_pass() {
	local p
	read_secret p "$2 export passphrase (Enter = same as key)" confirm
	printf -v "$1" '%s' "${p:-$3}"
}

# cert_email CERT -- first email address of the certificate
cert_email() {
	local line=''
	"$OPENSSL" x509 -in "$1" -noout -email | { IFS= read -r line || true; printf '%s' "$line"; }
}

# verify_cert CERT EMAIL [PURPOSE]
verify_cert() {
	local -a purpose=()
	[ -z "${3:-}" ] || purpose=(-purpose "$3")
	"$OPENSSL" verify \
		-x509_strict \
		-CAfile ca.crt.pem \
		-no-CApath \
		-no-CAstore \
		${purpose[@]+"${purpose[@]}"} \
		-verify_email "$2" \
		"$1" >/dev/null
}

# make_p12 CERT KEY_PASSPHRASE P12_PASSPHRASE OUT [legacy]
make_p12() {
	local email
	local -a pbe=(-keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256)
	# Older importers (e.g. Apple Keychain/iOS, Windows) may only understand
	# the PKCS#12 SHA-1/3DES scheme and report AES files as a wrong password.
	[ -z "${5:-}" ] || pbe=(-keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1)
	email=$(cert_email "$1.crt.pem")
	"$OPENSSL" pkcs12 \
		-export \
		-inkey "$1.key.pem" \
		-in "$1.crt.pem" \
		-certfile ca.crt.pem \
		-name "$email ${1##*/}" \
		"${pbe[@]}" \
		-iter "$KDF_ITER" \
		-passin fd:3 \
		-passout fd:4 \
		-out "$4" \
		3< <(printf '%s\n' "$2") \
		4< <(printf '%s\n' "$3")
}

# New files are created in a private staging directory and moved into place
# once they are complete, so a failure does not leave half-made files behind.
# Exception: after "openssl ca" has signed, the CA database already records the
# certificate, so issue keeps the key and certificate from that point on.
make_stage() {
	umask 077
	STAGE=$(mktemp -d "./.smime-ca.XXXXXX")
	trap 'rm -rf "$STAGE"' EXIT
}

write_root_ext() {
	cat >"$STAGE/root.cnf" <<'EOF'
[root]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = emailProtection
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
}

cmd_init() {
	local name=$SMIME_NAME subject='' days=$CA_DAYS ca_pass f
	while [ $# -gt 0 ]; do
		case $1 in
		--name) [ $# -ge 2 ] || die "--name needs a value"; name=$2; shift 2 ;;
		--subject) [ $# -ge 2 ] || die "--subject needs a value"; subject=$2; shift 2 ;;
		--days) [ $# -ge 2 ] || die "--days needs a value"; days=$2; shift 2 ;;
		*) die "unknown argument: $1" ;;
		esac
	done
	if [ -n "$subject" ]; then
		[[ $subject =~ ^(/[A-Za-z]+=[^/+=\\]+)+$ && $subject == */CN=* ]] ||
			die "bad --subject '$subject': use /C=CC/O=ORG/CN=NAME, with a CN and no / + = or \\ in values"
	else
		check_name "$name"
		subject="/CN=$name Mail Root CA"
	fi
	check_days "$days"
	for f in ca.key.pem ca.crt.pem ca.cer ca.cnf ca-db; do
		[ ! -e "$f" ] || die "$SMIME_DIR/$f already exists"
	done

	read_secret ca_pass "New CA key passphrase" confirm
	[ -n "$ca_pass" ] || die "empty passphrase"

	make_stage
	new_key "$STAGE/ca.key.pem" "$ca_pass"
	write_root_ext
	"$OPENSSL" req \
		-new -x509 \
		-config "$STAGE/root.cnf" \
		-extensions root \
		-key "$STAGE/ca.key.pem" \
		-passin fd:3 \
		-sha256 \
		-days "$days" \
		-utf8 \
		-subj "$subject" \
		-out "$STAGE/ca.crt.pem" \
		3< <(printf '%s\n' "$ca_pass")
	"$OPENSSL" x509 -in "$STAGE/ca.crt.pem" -outform DER -out "$STAGE/ca.cer"

	mkdir -p "$STAGE/ca-db/newcerts"
	: >"$STAGE/ca-db/index.txt"
	"$OPENSSL" rand -hex 16 >"$STAGE/ca-db/serial"
	cat >"$STAGE/ca.cnf" <<'EOF'
[ca]
default_ca = local_ca

[local_ca]
dir = .
database = $dir/ca-db/index.txt
new_certs_dir = $dir/ca-db/newcerts
certificate = $dir/ca.crt.pem
private_key = $dir/ca.key.pem
serial = $dir/ca-db/serial

default_md = sha256
default_days = 365
policy = policy_local
unique_subject = no
copy_extensions = none

[policy_local]
commonName = supplied
EOF

	for f in ca.key.pem ca.crt.pem ca.cer ca.cnf ca-db; do
		mv "$STAGE/$f" "$f"
	done
	"$OPENSSL" x509 -in ca.crt.pem -noout -subject -dates -fingerprint -sha256
}

cmd_renew_root() {
	local days=$CA_DAYS ca_pass old cert_pubkey key_pubkey serial f
	while [ $# -gt 0 ]; do
		case $1 in
		--days) [ $# -ge 2 ] || die "--days needs a value"; days=$2; shift 2 ;;
		*) die "unknown argument: $1" ;;
		esac
	done
	check_days "$days"
	need_files ca.key.pem ca.crt.pem ca.cer
	old=ca.$(date -u '+%Y%m%d')
	for f in "$old.crt.pem" "$old.cer"; do
		[ ! -e "$f" ] && [ ! -L "$f" ] || die "$SMIME_DIR/$f already exists"
	done

	read_secret ca_pass "CA key passphrase"
	cert_pubkey=$("$OPENSSL" x509 -in ca.crt.pem -noout -pubkey)
	key_pubkey=$("$OPENSSL" pkey -in ca.key.pem -passin fd:3 -pubout \
		3< <(printf '%s\n' "$ca_pass") 2>/dev/null) || die "wrong passphrase for ca.key.pem"
	[ "$cert_pubkey" = "$key_pubkey" ] || die "ca.key.pem does not match ca.crt.pem"

	make_stage
	write_root_ext
	serial=$("$OPENSSL" rand -hex 16)
	# Re-sign the certificate rather than reconstructing its distinguished name.
	"$OPENSSL" x509 \
		-in ca.crt.pem \
		-signkey ca.key.pem \
		-passin fd:3 \
		-sha256 \
		-set_serial "0x$serial" \
		-days "$days" \
		-clrext \
		-extfile "$STAGE/root.cnf" \
		-extensions root \
		-out "$STAGE/ca.crt.pem" \
		3< <(printf '%s\n' "$ca_pass")
	"$OPENSSL" x509 -in "$STAGE/ca.crt.pem" -outform DER -out "$STAGE/ca.cer"

	# Archive both originals before replacing either live file. Hard links
	# preserve the originals without leaving a gap or overwriting an archive.
	ln ca.crt.pem "$old.crt.pem"
	ln ca.cer "$old.cer"
	mv "$STAGE/ca.crt.pem" ca.crt.pem
	mv "$STAGE/ca.cer" ca.cer
	"$OPENSSL" x509 -in ca.crt.pem -noout -subject -dates -fingerprint -sha256
	printf '%s\n' 'Replace the old root on each device with the new ca.cer.'
}

cmd_sign_intermediate() {
	local csr='' domain='' days=365 subject key answer out ca_pass constraints
	while [ $# -gt 0 ]; do
		case $1 in
		--domain) [ $# -ge 2 ] || die "--domain needs a value"; domain=$2; shift 2 ;;
		--days) [ $# -ge 2 ] || die "--days needs a value"; days=$2; shift 2 ;;
		-*) die "unknown option: $1" ;;
		*) [ -z "$csr" ] || die "unexpected argument: $1"; csr=$1; shift ;;
		esac
	done
	[ -n "$csr" ] || die "usage: $PROG sign-intermediate CSR --domain DOMAIN [--days N]"
	check_domain "$domain"
	domain=$(printf '%s' "$domain" | LC_ALL=C tr '[:upper:]' '[:lower:]')
	check_days "$days"
	need_files "$csr" ca.key.pem ca.crt.pem ca.cnf ca-db/index.txt ca-db/serial
	constraints=$("$OPENSSL" x509 -in ca.crt.pem -noout -ext basicConstraints)
	case $constraints in
	*"pathlen:0"*) die "the root has pathlen:0: run '$PROG renew-root' first" ;;
	esac
	out=intermediates/$domain.$(date -u '+%Y%m%d').crt.pem
	[ ! -e "$out" ] && [ ! -L "$out" ] || die "$SMIME_DIR/$out already exists"

	# Sign the same request that was displayed, even if the input file changes.
	make_stage
	cp -- "$csr" "$STAGE/intermediate.csr.pem"
	subject=$("$OPENSSL" req -in "$STAGE/intermediate.csr.pem" -noout -subject -nameopt RFC2253)
	[ "$subject" != "$("$OPENSSL" x509 -in ca.crt.pem -noout -subject -nameopt RFC2253)" ] ||
		die "$csr: the subject equals the root's"
	# Same key type as the root and the signing certificates, known to work with iOS Mail.
	key=$("$OPENSSL" req -in "$STAGE/intermediate.csr.pem" -noout -pubkey |
		"$OPENSSL" pkey -pubin -noout -text_pub)
	[[ $key == *"ASN1 OID: prime256v1"* ]] || die "$csr: the intermediate key must be EC P-256"
	printf 'CSR %s\nKey: EC P-256\nPermitted email domain: %s\n' "$subject" "$domain" >&2
	IFS= read -r -p 'Sign this intermediate? [y/N] ' answer || die "not signing"
	case $answer in y | Y) ;; *) die "not signing" ;; esac
	read_secret ca_pass "CA key passphrase"
	check_key_pass ca.key.pem "$ca_pass"

	cat >"$STAGE/intermediate.cnf" <<EOF
[intermediate]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = emailProtection
nameConstraints = critical,permitted;email:$domain
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
	mkdir -p intermediates
	"$OPENSSL" x509 -in ca.crt.pem -noout -checkend $((days * 86400)) >/dev/null ||
		die "the CA expires within $days days: lower --days or run '$PROG renew-root'"
	"$OPENSSL" ca \
		-config ca.cnf \
		-extfile "$STAGE/intermediate.cnf" \
		-extensions intermediate \
		-days "$days" \
		-in "$STAGE/intermediate.csr.pem" \
		-out "$STAGE/intermediate.crt.pem" \
		-passin fd:3 \
		-preserveDN \
		-notext \
		-batch \
		3< <(printf '%s\n' "$ca_pass")
	mv -n "$STAGE/intermediate.crt.pem" "$out"
	[ ! -e "$STAGE/intermediate.crt.pem" ] || die "$SMIME_DIR/$out already exists"
	printf 'Created %s\n' "$out"
}

cmd_issue() {
	local profile='' name=$SMIME_NAME email=$SMIME_EMAIL days=$CERT_DAYS rsa='' device=''
	local key_usage purpose kind base f ca_pass key_pass p12_pass
	local -a outputs
	while [ $# -gt 0 ]; do
		case $1 in
		--name) [ $# -ge 2 ] || die "--name needs a value"; name=$2; shift 2 ;;
		--email) [ $# -ge 2 ] || die "--email needs a value"; email=$2; shift 2 ;;
		--rsa) rsa=1; shift ;;
		--device) [ $# -ge 2 ] || die "--device needs a value"; device=$2; shift 2 ;;
		--days) [ $# -ge 2 ] || die "--days needs a value"; days=$2; shift 2 ;;
		-*) die "unknown option: $1" ;;
		*) [ -z "$profile" ] || die "unexpected argument: $1"; profile=$1; shift ;;
		esac
	done

	case $profile in
	encryption)
		if [ -n "$rsa" ]; then
			# iOS Mail decrypts RSA (PKCS#1 v1.5) but not the EC key agreement
			# Thunderbird uses. Key management only, per the CA/B S/MIME BR.
			key_usage=keyEncipherment
			purpose=smimeencrypt
			kind='encryption-rsa'
		else
			# Verified without a purpose: OpenSSL's smimeencrypt purpose demands
			# keyEncipherment, which EC keys cannot have (they use keyAgreement).
			key_usage=keyAgreement
			purpose=''
			kind=encryption
		fi
		;;
	signing)
		[ -z "$rsa" ] || die "--rsa is only for encryption"
		key_usage=digitalSignature
		purpose=smimesign
		kind=signing
		;;
	"") die "profile required: signing or encryption" ;;
	*) die "unknown profile '$profile': signing or encryption" ;;
	esac
	check_name "$name"
	check_email "$email" "set SMIME_EMAIL or pass --email"
	check_days "$days"
	[ -z "$device" ] || [[ $device =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "--device may contain only a-z 0-9 -"
	kind=$kind${device:+-$device}

	for f in ca.key.pem ca.crt.pem ca.cnf ca-db/index.txt ca-db/serial; do
		[ -e "$f" ] || die "$SMIME_DIR/$f not found: run '$PROG init' first or set SMIME_DIR"
	done
	base=$email/$kind.$(date -u '+%Y%m%d')
	outputs=("$base.key.pem" "$base.csr.pem" "$base.crt.pem" "$base.p12")
	for f in "${outputs[@]}"; do
		[ ! -e "$f" ] || die "$SMIME_DIR/$f already exists: the $kind certificate for $email was already issued today"
	done
	"$OPENSSL" x509 -in ca.crt.pem -noout -checkend $((days * 86400)) >/dev/null ||
		die "the CA expires within $days days: lower --days or create a new CA"

	read_secret ca_pass "CA key passphrase"
	check_key_pass ca.key.pem "$ca_pass"
	read_secret key_pass "New $base key passphrase" confirm
	[ -n "$key_pass" ] || die "empty passphrase"
	read_p12_pass p12_pass "$base.p12" "$key_pass"

	make_stage
	mkdir -p "$STAGE/$email"
	new_key "$STAGE/$base.key.pem" "$key_pass" "$rsa"
	"$OPENSSL" req \
		-new \
		-config /dev/null \
		-key "$STAGE/$base.key.pem" \
		-passin fd:3 \
		-sha256 \
		-utf8 \
		-subj "/CN=$name" \
		-out "$STAGE/$base.csr.pem" \
		3< <(printf '%s\n' "$key_pass")

	cat >"$STAGE/ext.cnf" <<EOF
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,$key_usage
extendedKeyUsage = emailProtection
subjectAltName = email:$email
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
	# SMIME_EMAIL in the environment: hand-made ca.cnf files may reference
	# $ENV::SMIME_EMAIL, and OpenSSL refuses to load them when it is unset.
	SMIME_EMAIL=$email "$OPENSSL" ca \
		-config ca.cnf \
		-extfile "$STAGE/ext.cnf" \
		-extensions leaf \
		-days "$days" \
		-in "$STAGE/$base.csr.pem" \
		-out "$STAGE/$base.crt.pem" \
		-passin fd:3 \
		-notext \
		-batch \
		3< <(printf '%s\n' "$ca_pass")

	# The CA database now records the certificate: keep key and certificate.
	mkdir -p "$email"
	for f in "$base.key.pem" "$base.csr.pem" "$base.crt.pem"; do
		mv "$STAGE/$f" "$f"
	done
	verify_cert "$base.crt.pem" "$email" "$purpose"
	make_p12 "$base" "$key_pass" "$p12_pass" "$STAGE/$base.p12" ||
		die "certificate issued, but $base.p12 failed; retry with: $PROG export-p12 $base"
	mv "$STAGE/$base.p12" "$base.p12"
	"$OPENSSL" x509 -in "$base.crt.pem" -noout -serial -subject -dates -ext subjectAltName,keyUsage
	printf 'Created %s\n' "${outputs[*]}"
}

cmd_export_p12() {
	local base='' legacy='' out key_pass p12_pass
	while [ $# -gt 0 ]; do
		case $1 in
		--legacy) legacy=1; shift ;;
		-*) die "unknown option: $1" ;;
		*) [ -z "$base" ] || die "unexpected argument: $1"; base=$1; shift ;;
		esac
	done
	[ -n "$base" ] || die "certificate name required, e.g. $PROG export-p12 you@example.com/encryption-rsa.20261029"
	check_base "$base"
	need_files "$base.key.pem" "$base.crt.pem" ca.crt.pem
	out=$base${legacy:+-legacy}.p12
	[ ! -e "$out" ] || die "$SMIME_DIR/$out already exists"

	read_secret key_pass "$base key passphrase"
	check_key_pass "$base.key.pem" "$key_pass"
	read_p12_pass p12_pass "$out" "$key_pass"

	make_stage
	mkdir -p "$STAGE/$(dirname "$out")"
	make_p12 "$base" "$key_pass" "$p12_pass" "$STAGE/$out" "$legacy"
	mv "$STAGE/$out" "$out"
	printf 'Created %s\n' "$out"
}

cmd_export_key() {
	local key_pass
	[ $# -eq 1 ] || die "usage: $PROG export-key CERT | COMMAND"
	check_base "$1"
	need_files "$1.key.pem"
	[ ! -t 1 ] || die "refusing to print an unencrypted private key to the terminal; pipe it into the service that needs it"
	read_secret key_pass "$1 key passphrase"
	check_key_pass "$1.key.pem" "$key_pass"
	"$OPENSSL" pkey -in "$1.key.pem" -passin fd:3 3< <(printf '%s\n' "$key_pass")
}

# nss_import NICKNAME CERT KEY_PASSPHRASE -- puts key and certificate into the
# cert-mail NSS database ($STAGE/db, password $db_pass) via a throwaway .p12.
nss_import() {
	"$OPENSSL" pkcs12 -export -inkey "$2.key.pem" -in "$2.crt.pem" -name "$1" \
		-passin fd:3 -passout fd:4 -out "$STAGE/$1.p12" \
		3< <(printf '%s\n' "$3") 4< <(printf '%s\n' "$db_pass")
	pk12util -i "$STAGE/$1.p12" -d "sql:$STAGE/db" \
		-k <(printf '%s\n' "$db_pass") -w <(printf '%s\n' "$db_pass") >/dev/null
}

cmd_cert_mail() {
	local base='' encryption='' to=$SMIME_EMAIL subject='' from key_pass enc_pass db_pass pref boundary line want got
	while [ $# -gt 0 ]; do
		case $1 in
		--encryption-cert) [ $# -ge 2 ] || die "--encryption-cert needs a value"; encryption=$2; shift 2 ;;
		--to) [ $# -ge 2 ] || die "--to needs a value"; to=$2; shift 2 ;;
		--subject) [ $# -ge 2 ] || die "--subject needs a value"; subject=$2; shift 2 ;;
		-*) die "unknown option: $1" ;;
		*) [ -z "$base" ] || die "unexpected argument: $1"; base=$1; shift ;;
		esac
	done
	[ -n "$base" ] || die "certificate name required, e.g. $PROG cert-mail bot@example.com/signing.20261029"
	check_base "$base"
	need_files "$base.key.pem" "$base.crt.pem" ca.crt.pem
	from=$(cert_email "$base.crt.pem")
	[ -n "$from" ] || die "$base.crt.pem has no email address"
	check_email "$from" "unusable address in $base.crt.pem"
	check_email "$to" "set SMIME_EMAIL or pass --to"
	verify_cert "$base.crt.pem" "$from" smimesign 2>/dev/null ||
		die "$base.crt.pem is not a valid signing certificate"
	if [ -n "$encryption" ]; then
		check_base "$encryption"
		need_files "$encryption.crt.pem"
		verify_cert "$encryption.crt.pem" "$from" 2>/dev/null ||
			die "$encryption.crt.pem is not a valid certificate for $from"
		case $("$OPENSSL" x509 -in "$encryption.crt.pem" -noout -ext keyUsage) in
		*"Key Encipherment"* | *"Key Agreement"*) ;;
		*) die "$encryption.crt.pem is not an encryption certificate" ;;
		esac
	fi
	subject=$(encode_subject "${subject:-S/MIME certificate of $from}")
	for line in certutil pk12util cmsutil; do
		command -v "$line" >/dev/null || die "cert-mail needs the NSS tools certutil, pk12util and cmsutil"
	done

	read_secret key_pass "$base key passphrase"
	check_key_pass "$base.key.pem" "$key_pass"
	if [ -n "$encryption" ]; then
		# NSS points the attribute only at a certificate whose key it holds.
		need_files "$encryption.key.pem"
		read_secret enc_pass "$encryption key passphrase (Enter = same as $base)"
		enc_pass=${enc_pass:-$key_pass}
		check_key_pass "$encryption.key.pem" "$enc_pass"
	fi

	# NSS cmsutil signs, because only it adds SMIMEEncryptionKeyPreference
	# (RFC 8551 2.5.3): without it Apple Mail encrypts to the signing
	# certificate. The throwaway NSS database lives in the stage directory and
	# is locked with a random password.
	make_stage
	db_pass=$("$OPENSSL" rand -hex 32)
	mkdir "$STAGE/db"
	certutil -N -d "sql:$STAGE/db" -f <(printf '%s\n' "$db_pass") >/dev/null
	nss_import signer "$base" "$key_pass"
	certutil -A -d "sql:$STAGE/db" -n ca -t ',C,' -i ca.crt.pem -f <(printf '%s\n' "$db_pass") >/dev/null
	pref=NONE
	if [ -n "$encryption" ]; then
		nss_import encryption "$encryption" "$enc_pass"
		# Certificates with the signer's subject share its nickname; NSS then
		# picks the one fit for encryption.
		pref=signer
		certutil -L -d "sql:$STAGE/db" -n encryption >/dev/null 2>&1 && pref=encryption
	fi

	printf 'Content-Type: text/plain; charset=us-ascii\r\n\r\n%s\r\n%s\r\n' \
		"This message is signed with the S/MIME certificate of $from." \
		"Install the certificate from the signature details to send encrypted mail to $from." \
		>"$STAGE/entity"
	cmsutil -S -T -G -P -H SHA256 -N signer -Y "$pref" -d "sql:$STAGE/db" \
		-f <(printf '%s\n' "$db_pass") -i "$STAGE/entity" -o "$STAGE/smime.p7s" >/dev/null
	if [ -n "$encryption" ]; then
		want=$("$OPENSSL" x509 -in "$encryption.crt.pem" -noout -serial)
		want=${want#serial=}
		got=$("$OPENSSL" cms -cmsout -print -inform DER -in "$STAGE/smime.p7s" |
			awk '/encrypKeyPref/ { f = 1 } f && /INTEGER/ { sub(/^.*:/, ""); print; exit }')
		while [ "${want#0}" != "$want" ]; do want=${want#0}; done
		while [ "${got#0}" != "$got" ]; do got=${got#0}; done
		[ -n "$got" ] && [ "$got" = "$want" ] ||
			die "the signature does not point to $encryption.crt.pem as encryption certificate"
	fi

	# Built in the stage first, so a failure prints nothing.
	boundary=smime-$("$OPENSSL" rand -hex 16)
	{
		printf 'Date: %s\r\n' "$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S +0000')"
		printf 'Message-ID: <%s@%s>\r\n' "$("$OPENSSL" rand -hex 16)" "${from#*@}"
		printf 'From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n' "$from" "$to" "$subject"
		printf 'Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="%s"\r\n\r\n' "$boundary"
		printf 'This is an S/MIME signed message\r\n\r\n--%s\r\n' "$boundary"
		cat "$STAGE/entity"
		printf '\r\n--%s\r\n' "$boundary"
		printf 'Content-Type: application/pkcs7-signature; name="smime.p7s"\r\n'
		printf 'Content-Transfer-Encoding: base64\r\n'
		printf 'Content-Disposition: attachment; filename="smime.p7s"\r\n\r\n'
		"$OPENSSL" base64 -in "$STAGE/smime.p7s" | while IFS= read -r line; do printf '%s\r\n' "$line"; done
		printf -- '--%s--\r\n' "$boundary"
	} >"$STAGE/mail.eml"
	cat "$STAGE/mail.eml"
}

cmd_list() {
	local f state
	# The one-level glob covers mailbox directories and intermediates/.
	for f in *.crt.pem */*.crt.pem; do
		[ -e "$f" ] || continue
		if "$OPENSSL" x509 -in "$f" -noout -checkend 0 >/dev/null; then state=valid; else state=EXPIRED; fi
		printf '== %s (%s)\n' "$f" "$state"
		"$OPENSSL" x509 -in "$f" -noout -serial -subject -enddate -ext subjectAltName,keyUsage
	done
}

main() {
	[ $# -gt 0 ] || { usage >&2; exit 2; }
	case $1 in -h | --help | help) usage; exit 0 ;; esac
	check_openssl
	cd "$SMIME_DIR" || die "cannot cd to $SMIME_DIR"
	local cmd=$1
	shift
	case $cmd in
	init) cmd_init "$@" ;;
	renew-root) cmd_renew_root "$@" ;;
	sign-intermediate) cmd_sign_intermediate "$@" ;;
	issue) cmd_issue "$@" ;;
	export-p12) cmd_export_p12 "$@" ;;
	export-key) cmd_export_key "$@" ;;
	cert-mail) cmd_cert_mail "$@" ;;
	list) [ $# -eq 0 ] || die "list takes no arguments"; cmd_list ;;
	*) die "unknown command: $cmd (see $PROG --help)" ;;
	esac
}

main "$@"
