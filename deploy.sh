#!/bin/bash
# Download a verified release into a private directory, then use its installer.
set +x
set -Eeuo pipefail
set -o noclobber
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
unset TAR_OPTIONS GZIP
exec 3>&2
exec 2>/dev/null

fail() { builtin printf '%s\n' "$1" >&3; exit 1; }
usage() {
    builtin printf '%s\n' \
        'Usage: bash deploy.sh (no arguments defaults to program deployment)' \
        '       bash deploy.sh program|docker [--version v0.1.1] [--node-id ID]' \
        '       [--replace-legacy] [--bind-ipv4 IP] [--bind-ipv6 IP|off]' \
        '       [--proxy-protocol off|required]' \
        'Initial installation reads three private stdin lines, or prompts on a terminal.' \
        'Requires root, Linux amd64 and curl 7.61+; GitHub login is not required.'
}
safe_directory() {
    local path=$1 part cursor= uid mode
    local -a parts=()
    [[ $path == /* && ! -L / ]] || return 1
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
valid_id() { [[ $1 =~ ^[1-9][0-9]{0,9}$ ]] && (( 10#$1 <= 2147483647 )); }

if [[ $# == 1 && $1 == --help ]]; then usage; exit 0; fi
[[ ${BASH_VERSINFO[0]} -gt 4 || ( ${BASH_VERSINFO[0]} == 4 && ${BASH_VERSINFO[1]} -ge 3 ) ]] || fail 'Bash 4.3 or newer is required.'
mode=${1-program}
[[ $mode == program || $mode == docker ]] || fail 'Invalid deployment mode; use --help.'
if (( $# > 0 )); then shift; fi
version=v0.1.1
requested_id= version_seen=0 replace_seen=0
settings_count=0
declare -A setting_seen=()
install_args=("$mode")
while (( $# )); do
    case $1 in
        --version)
            [[ $# -ge 2 && $version_seen == 0 && $2 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Invalid deployment arguments.'
            version=$2; version_seen=1; shift 2 ;;
        --node-id)
            [[ $# -ge 2 && -z $requested_id ]] && valid_id "$2" || fail 'Invalid deployment arguments.'
            requested_id=$2; install_args+=("$1" "$2"); shift 2 ;;
        --replace-legacy)
            [[ $mode == docker && $replace_seen == 0 ]] || fail 'Invalid deployment arguments.'
            replace_seen=1; install_args+=("$1"); shift ;;
        --bind-ipv4|--bind-ipv6|--proxy-protocol)
            [[ $# -ge 2 && -n $2 && ! -v setting_seen[$1] ]] || fail 'Invalid deployment arguments.'
            setting_seen[$1]=1; settings_count=$((settings_count + 1)); install_args+=("$1" "$2"); shift 2 ;;
        *) fail 'Invalid deployment arguments; use --help.' ;;
    esac
done
[[ -z $requested_id || $settings_count == 0 ]] || fail '--node-id reuses existing configuration and cannot change listener or PROXY protocol settings.'
[[ $EUID == 0 ]] || fail 'Run as root.'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail 'Linux amd64 is required.'
for utility in curl stat mktemp mkdir chmod sha256sum tar awk; do
    command -v "$utility" >/dev/null || fail "Missing deployment dependency: $utility."
done
safe_directory /root || fail 'The root private directory is unsafe.'
cache=/root/srnodes-releases
if [[ ! -e $cache && ! -L $cache ]]; then mkdir -m 700 -- "$cache" || fail 'Could not create the private release directory.'; fi
safe_directory "$cache" && [[ $(stat -c '%a' -- "$cache") == 700 ]] || fail 'The private release directory is unsafe.'
stage=$(mktemp -d "$cache/release-$version.XXXXXXXX") || fail 'Could not create a private release directory.'
trap 'unset input_site input_key input_node; fail "Deployment interrupted or failed; private release files have been retained."' ERR INT TERM

archive=jz-node-linux-amd64.tar.gz
release_url=https://github.com/ydali950-design/SRnodes/releases/download/$version
# Disable curlrc before all other options. No netrc, authentication option or
# GitHub token is used; redirects remain HTTPS and cannot contain a username.
for file in "$archive" "$archive.sha256"; do
    download_limit=134217728
    if [[ $file == "$archive.sha256" ]]; then download_limit=256; fi
    curl --disable --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --disallow-username-in-url \
        --max-redirs 5 --connect-timeout 15 --max-time 180 \
        --max-filesize "$download_limit" \
        --output "$stage/$file" --url "$release_url/$file" </dev/null >/dev/null \
        || fail 'Release download failed. Verify HTTPS access and the exact release version; nothing was installed.'
done
for file in "$archive" "$archive.sha256"; do
    [[ -f $stage/$file && ! -L $stage/$file && $(stat -c '%u:%h' -- "$stage/$file") == 0:1 ]] || fail 'Downloaded release file is unsafe.'
    chmod 600 -- "$stage/$file"
done
[[ $(stat -c '%s' -- "$stage/$archive") -le 134217728 && $(stat -c '%s' -- "$stage/$archive.sha256") -le 256 ]] || fail 'Downloaded release size is invalid.'
mapfile -t checksums < "$stage/$archive.sha256"
[[ ${#checksums[@]} == 1 && ${checksums[0]} =~ ^[0-9a-f]{64}\ \ jz-node-linux-amd64\.tar\.gz$ ]] || fail 'The release checksum manifest is invalid.'
(cd -- "$stage"; sha256sum --check --strict "$archive.sha256" >/dev/null) || fail 'The release checksum does not match; nothing was installed.'

# Validate exact names and regular-file types, then stream each fixed member.
# No archive path, owner, symlink, hardlink or mode is applied to the filesystem.
bundle_name=jznode-rust-bundle
files=(jz-node ca-certificates.crt SHA256SUMS install.sh configured-install.sh Dockerfile .dockerignore README.md BUILD.md)
declare -A expected=(["$bundle_name/"]=1)
for file in "${files[@]}"; do expected["$bundle_name/$file"]=1; done
tar -tzf "$stage/$archive" > "$stage/members.txt" || fail 'Could not read the release archive.'
member_count=0
while IFS= read -r member || [[ -n $member ]]; do
    case $member in
        "$bundle_name/"|"$bundle_name/jz-node"|"$bundle_name/ca-certificates.crt"|"$bundle_name/SHA256SUMS"|"$bundle_name/install.sh"|"$bundle_name/configured-install.sh"|"$bundle_name/Dockerfile"|"$bundle_name/.dockerignore"|"$bundle_name/README.md"|"$bundle_name/BUILD.md") ;;
        *) fail 'The release archive contains an unexpected member.' ;;
    esac
    [[ -v expected[$member] && ${expected[$member]} == 1 ]] || fail 'The release archive contains unexpected or repeated members.'
    expected[$member]=0
    ((member_count+=1))
done < "$stage/members.txt"
[[ $member_count == 10 ]] || fail 'The release archive is incomplete.'
tar --numeric-owner -tvzf "$stage/$archive" > "$stage/member-types.txt" || fail 'Could not inspect the release archive.'
awk '
    substr($1,1,1)=="d" { directories++; if ($NF!="jznode-rust-bundle/") bad=1; next }
    substr($1,1,1)!="-" { bad=1 }
    $3 !~ /^[0-9]+$/ || $3 > 134217728 { bad=1 }
    { files++; total+=$3 }
    END { exit (bad || directories!=1 || files!=9 || total>268435456) }
' "$stage/member-types.txt" || fail 'The archive contains unsupported members or sizes.'
bundle=$stage/$bundle_name
mkdir -m 700 -- "$bundle"
for file in "${files[@]}"; do
    tar -xOzf "$stage/$archive" -- "$bundle_name/$file" > "$bundle/$file" || fail 'Could not extract a required release file.'
    chmod 600 -- "$bundle/$file"
done
chmod 700 -- "$bundle/jz-node"

if [[ -z $requested_id && -t 0 ]]; then
    exec {tty_fd}<> /dev/tty || fail 'No controlling terminal is available; supply three private stdin lines.'
    input_site= input_key= input_node=
    export -n input_site input_key input_node
    builtin printf '%s' 'HTTPS site URL: ' >&"$tty_fd"
    IFS= read -r input_site <&"$tty_fd" || fail 'Input was cancelled.'
    builtin printf '%s' 'API key (hidden): ' >&"$tty_fd"
    IFS= read -r -s input_key <&"$tty_fd" || fail 'Input was cancelled.'
    builtin printf '\n%s' 'Node ID: ' >&"$tty_fd"
    IFS= read -r input_node <&"$tty_fd" || fail 'Input was cancelled.'
    exec {tty_fd}>&-
    builtin printf '%s\n' "$input_site" "$input_key" "$input_node" | /bin/bash "$bundle/install.sh" "${install_args[@]}" 2>&3
    unset input_site input_key input_node
else
    /bin/bash "$bundle/install.sh" "${install_args[@]}" 2>&3
fi
trap - ERR INT TERM
builtin printf 'Release files retained at: %s\n' "$stage" >&3
