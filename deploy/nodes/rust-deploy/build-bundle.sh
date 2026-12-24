#!/bin/bash
# Package an already built static Linux amd64 executable; never execute it.
set +x
set -Eeuo pipefail
set -o noclobber
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
unset TAR_OPTIONS GZIP
export -n configured_template assignments
exec 3>&2
exec 2>/dev/null

fail() { builtin printf '%s\n' "$1" >&3; exit 1; }
usage() {
    builtin printf '%s\n' \
        'Usage: build-bundle.sh --binary ABS_FILE --ca-bundle ABS_FILE --output ABS_NEW_DIR' \
        'Linux/root only. The output directory must not exist. No downloads or binary execution.'
}
present() { [[ -e $1 || -L $1 ]]; }
absolute_path() {
    [[ $1 == /* && $1 != / && $1 != */ && $1 != *//* &&
       $1 != *$'\n'* && $1 != *$'\r'* && $1 != *$'\t'* ]]
}

# Check every directory before use. Do not resolve a symlink into a trusted path.
safe_chain() {
    local path=$1 part cursor= uid mode
    local -a parts=()
    [[ $path == /* && ! -L / ]] || return 1
    read -r uid mode < <(stat -c '%u %a' -- /)
    [[ $uid == 0 && $mode =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
    IFS=/ read -r -a parts <<< "$path"
    for part in "${parts[@]}"; do
        [[ -n $part ]] || continue
        [[ $part != . && $part != .. ]] || return 1
        cursor+=/$part
        [[ -d $cursor && ! -L $cursor ]] || return 1
        read -r uid mode < <(stat -c '%u %a' -- "$cursor")
        [[ $uid == 0 && $mode =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$mode & 0022) == 0 )) || return 1
    done
}
safe_file() {
    local path=$1 uid mode links
    absolute_path "$path" && safe_chain "$(dirname -- "$path")" || return 1
    [[ -f $path && ! -L $path ]] || return 1
    read -r uid mode links < <(stat -c '%u %a %h' -- "$path")
    [[ $uid == 0 && $mode =~ ^[0-7]{3,4}$ && $links == 1 ]] || return 1
    (( (8#$mode & 0022) == 0 ))
}

if [[ $# == 1 && $1 == --help ]]; then usage; exit 0; fi
[[ $BASH_VERSINFO -ge 4 ]] || fail 'Bash 4 or newer is required.'
binary= ca_bundle= output=
while (( $# )); do
    case $1 in
        --binary)
            [[ -z $binary && $# -ge 2 && -n $2 ]] || fail 'Invalid arguments.'
            binary=$2; shift 2 ;;
        --ca-bundle)
            [[ -z $ca_bundle && $# -ge 2 && -n $2 ]] || fail 'Invalid arguments.'
            ca_bundle=$2; shift 2 ;;
        --output)
            [[ -z $output && $# -ge 2 && -n $2 ]] || fail 'Invalid arguments.'
            output=$2; shift 2 ;;
        *) fail 'Invalid arguments; use --help.' ;;
    esac
done
[[ -n $binary && -n $ca_bundle && -n $output ]] || fail 'All three arguments are required.'
[[ $EUID == 0 ]] || fail 'Run the bundle builder as root.'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail 'Linux amd64 is required.'
for utility in stat dirname cat sed grep awk readelf openssl sha256sum mkdir chmod tar gzip; do
    command -v "$utility" >/dev/null || fail 'A required packaging utility is unavailable.'
done
trap 'fail "Packaging failed; retain any private partial output and retry with a new directory."' ERR
trap 'fail "Packaging interrupted; no completed release is declared."' INT TERM

safe_file "$binary" || fail 'The executable input or its directory is unsafe.'
safe_file "$ca_bundle" || fail 'The CA input or its directory is unsafe.'
absolute_path "$output" || fail 'The output must be a new absolute directory path.'
output_parent=$(dirname -- "$output")
[[ $output_parent != / && ${output##*/} != . && ${output##*/} != .. ]] || fail 'The output location is not allowed.'
safe_chain "$output_parent" || fail 'The output parent directory is unsafe or missing.'
! present "$output" || fail 'Refusing to overwrite an existing output path.'

# Require an absolute invocation path, so no lexical normalization can hide a
# symlink or a parent traversal. Read only these explicit source files.
source_path=${BASH_SOURCE[0]}
safe_file "$source_path" || fail 'Invoke this root-owned script by its safe absolute path.'
source_dir=$(dirname -- "$source_path")
source_files=(install.sh configured-install.sh Dockerfile .dockerignore README.md BUILD.md)
for file in "${source_files[@]}"; do
    safe_file "$source_dir/$file" || fail 'A required deployment source file is unsafe or missing.'
done

# Validate before creating any output, and copy this exact checked snapshot.
# Never source or execute the configurable installer. Reject additional shell
# assignments as well as a non-empty/changed spelling of the three source lines.
configured_template=$(sed 's/\r$//' -- "$source_dir/configured-install.sh")
[[ $configured_template != *$'\r'* ]] || fail 'Deployment source contains an embedded carriage return.'
for field in SITE_URL WEBAPI_TOKEN NODE_ID; do
    assignments=$(grep -E "(^|[[:space:];])${field}=" <<< "$configured_template") \
        || fail 'The configurable installer is not the empty source template.'
    [[ $assignments == "$field=''" ]] \
        || fail 'Refusing to package a filled or altered configurable installer.'
done
unset assignments field

mkdir -m 700 -- "$output" || fail 'Could not exclusively create the output directory.'
bundle_name=jznode-rust-bundle
bundle=$output/$bundle_name
mkdir -m 700 -- "$bundle"
cat -- "$binary" > "$bundle/jz-node"
cat -- "$ca_bundle" > "$bundle/ca-certificates.crt"
chmod 700 -- "$bundle/jz-node"
for file in "${source_files[@]}"; do
    if [[ $file == configured-install.sh ]]; then
        builtin printf '%s\n' "$configured_template" > "$bundle/$file"
    else
        sed 's/\r$//' -- "$source_dir/$file" > "$bundle/$file"
    fi
    awk 'index($0, "\r") { exit 1 }' "$bundle/$file" \
        || fail 'Deployment source contains an embedded carriage return.'
done
unset configured_template

# Parse the copied artifact, not a different input snapshot. LC_ALL=C keeps the
# readelf fields identical to the recorded GNU readelf 2.44 release evidence.
elf_header=$(readelf -hW -- "$bundle/jz-node") || fail 'The executable is not a readable ELF file.'
awk '
    /^[[:space:]]*Class:/ { classes++; if ($2 != "ELF64") bad=1 }
    /^[[:space:]]*Data:/ {
        data++; sub(/^[[:space:]]*Data:[[:space:]]*/, "")
        if ($0 != "2\047s complement, little endian") bad=1
    }
    /^[[:space:]]*Type:/ { types++; if ($2 != "EXEC" && $2 != "DYN") bad=1 }
    /^[[:space:]]*Machine:/ {
        machines++; sub(/^[[:space:]]*Machine:[[:space:]]*/, "")
        if ($0 != "Advanced Micro Devices X86-64") bad=1
    }
    END { exit (bad || classes != 1 || data != 1 || types != 1 || machines != 1) }
' <<< "$elf_header" || fail 'Only little-endian ELF64 amd64 executables are accepted.'
elf_program_headers=$(readelf -lW -- "$bundle/jz-node") || fail 'ELF program headers are invalid.'
awk '
    $1 == "INTERP" { bad=1 }
    $1 == "LOAD" { loads++ }
    END { exit (bad || loads < 1) }
' <<< "$elf_program_headers" || fail 'ELF must contain loadable segments and no INTERP segment.'
elf_dynamic=$(readelf -dW -- "$bundle/jz-node") || fail 'ELF dynamic entries are invalid.'
awk '/(^|[[:space:]])\(NEEDED\)([[:space:]]|$)/ { bad=1 } END { exit bad }' \
    <<< "$elf_dynamic" || fail 'ELF must not depend on shared libraries.'
unset elf_header elf_program_headers elf_dynamic

# A maintained bundle is supplied by the release operator. Check that it is a
# non-empty certificate-only PEM bundle, then parse every certificate with the
# installed OpenSSL. This does not establish the input publisher or freshness.
awk '
    { sub(/\r$/, "") }
    $0 == "-----BEGIN CERTIFICATE-----" {
        if (inside) exit 1
        inside=1; certificates++; encoded=0; next
    }
    $0 == "-----END CERTIFICATE-----" {
        if (!inside || encoded == 0) exit 1
        inside=0; next
    }
    inside {
        if ($0 !~ /^[A-Za-z0-9+\/=]+$/) exit 1
        encoded+=length($0); next
    }
    $0 !~ /^[[:space:]]*$/ && $0 !~ /^[[:space:]]*#/ { exit 1 }
    END { if (inside || certificates == 0) exit 1 }
' "$bundle/ca-certificates.crt" || fail 'The CA input must contain certificates only.'
openssl crl2pkcs7 -nocrl -certfile "$bundle/ca-certificates.crt" -outform DER >/dev/null \
    || fail 'The CA bundle contains an invalid certificate.'

immutable_files=(jz-node ca-certificates.crt install.sh Dockerfile .dockerignore)
(
    cd -- "$bundle"
    sha256sum -- "${immutable_files[@]}" > SHA256SUMS
    sha256sum --check --strict SHA256SUMS >/dev/null
)

archive_name=jz-node-linux-amd64.tar.gz
archive_members=("$bundle_name" "$bundle_name/jz-node" "$bundle_name/ca-certificates.crt" "$bundle_name/SHA256SUMS")
for file in "${source_files[@]}"; do archive_members+=("$bundle_name/$file"); done
(
    cd -- "$output"
    tar --format=ustar --numeric-owner --owner=0 --group=0 --no-recursion \
        -cf - -- "${archive_members[@]}" | gzip -n > "$archive_name"
    sha256sum -- "$archive_name" > "$archive_name.sha256"
    sha256sum --check --strict "$archive_name.sha256" >/dev/null
)
builtin printf '%s\n' 'Bundle complete: jz-node-linux-amd64.tar.gz and jz-node-linux-amd64.tar.gz.sha256'
