#!/bin/bash
# Linux amd64; run from a root-owned, non-writable-by-others bundle.
set +x
set -Eeuo pipefail
if [[ $# == 1 && $1 == --supports-update-existing ]]; then
    builtin printf '%s\n' srnodes-update-existing-v1
    exit 0
fi
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
exec 3>&2
exec 2>/dev/null

fail() { builtin printf '%s\n' "$1" >&3; exit 1; }
note() { builtin printf '%s\n' "$1" >&3; }
valid_id() { [[ $1 =~ ^[1-9][0-9]{0,9}$ ]] && (( 10#$1 <= 2147483647 )); }
present() { [[ -e $1 || -L $1 ]]; }
inode() { stat -c '%d:%i' -- "$1"; }

# These checks intentionally reject symlinks and writable ancestors, including /tmp.
safe_chain() {
    local path=$1 part cursor= uid mode
    local -a parts=()
    [[ $path == /* ]] || return 1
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
private_dir() {
    safe_chain "$1" && [[ $(stat -c '%a' -- "$1") == 700 ]]
}
make_private() {
    if ! present "$1"; then mkdir -m 700 -- "$1" || return 1; fi
    private_dir "$1"
}
safe_file() {
    local uid mode links
    [[ -f $1 && ! -L $1 ]] || return 1
    read -r uid mode links < <(stat -c '%u %a %h' -- "$1")
    [[ $uid == 0 && $mode =~ ^[0-7]{3,4}$ && $links == 1 ]] || return 1
    (( (8#$mode & 0022) == 0 ))
}
private_file() { safe_file "$1" && [[ $(stat -c '%a' -- "$1") == 600 ]]; }

mode=${1-}
[[ $mode == program || $mode == docker ]] || fail '用法错误：install.sh program|docker [--node-id ID] [--create-only] [--replace-legacy] [--bind-ipv4 IP] [--bind-ipv6 IP|off] [--proxy-protocol off|auto|required]（省略时默认 auto）[--outbound-preference ipv4|ipv6]（省略时默认 ipv4）'
shift
requested_id= replace_legacy=0 create_only=0 creation_skipped=0 update_existing=
declare -A setting_seen=()
configure_args=()
configure_count=0
while (( $# )); do
    case $1 in
        --update-existing)
            [[ -z $update_existing && $# -ge 2 && $2 =~ ^[0-9a-f]{64}$ ]] || fail '参数无效。'
            update_existing=$2; shift 2 ;;
        --create-only)
            [[ $create_only == 0 ]] || fail '参数无效。'
            create_only=1; shift ;;
        --node-id)
            [[ -z $requested_id && $# -ge 2 ]] || fail '参数无效。'
            valid_id "$2" || fail '参数无效。'
            requested_id=$2; shift 2 ;;
        --replace-legacy)
            [[ $replace_legacy == 0 && $mode == docker ]] || fail '参数无效。'
            replace_legacy=1; shift ;;
        --bind-ipv4|--bind-ipv6|--proxy-protocol|--outbound-preference)
            [[ $# -ge 2 && -n $2 && ! -v setting_seen[$1] ]] || fail '参数无效。'
            [[ $1 != --outbound-preference || $2 == ipv4 || $2 == ipv6 ]] || fail '出站首选项仅接受 ipv4 或 ipv6。'
            setting_seen[$1]=1
            configure_args+=("$1" "$2"); configure_count=$((configure_count + 2)); shift 2 ;;
        *) fail '参数无效。' ;;
    esac
done
[[ -z $update_existing || ( -n $requested_id && $create_only == 0 && $replace_legacy == 0 && $configure_count == 0 ) ]] || fail '--update-existing 必须绑定节点 ID，且不能修改配置或迁移旧实例。'
[[ -z $requested_id || $configure_count == 0 ]] || fail '--node-id 仅复用已确认配置，不能同时修改监听、PROXY protocol 或出站首选设置。'
[[ $create_only == 0 || ( -z $requested_id && $replace_legacy == 0 ) ]] || fail '--create-only 仅用于首次配置，不能更新或替换已有节点。'
[[ $EUID == 0 ]] || fail '必须以 root 运行。'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail '仅支持 Linux amd64。'
for utility in stat realpath dirname readlink sha256sum cmp ln mv mkdir chmod cp rm mktemp flock timeout sleep; do
    command -v "$utility" >/dev/null || fail '缺少安装依赖。'
done
source_path=${BASH_SOURCE[0]}
[[ $source_path == /* ]] || source_path=$PWD/$source_path
bundle=$(dirname -- "$(realpath -s -- "$source_path")")
safe_chain "$bundle" || fail '安装包目录权限不安全。'
for file in jz-node ca-certificates.crt SHA256SUMS install.sh Dockerfile .dockerignore; do
    safe_file "$bundle/$file" || fail '安装包文件不安全或缺失。'
done
[[ -x $bundle/jz-node ]] || fail '程序文件不可执行。'
declare -A expected=()
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^([0-9a-f]{64})\ \ (jz-node|ca-certificates.crt|install.sh|Dockerfile|\.dockerignore)$ ]] || fail '校验清单无效。'
    file=${BASH_REMATCH[2]}
    [[ ! -v expected[$file] ]] || fail '校验清单无效。'
    expected[$file]=${BASH_REMATCH[1]}
done < "$bundle/SHA256SUMS"
[[ ${#expected[@]} == 5 ]] || fail '校验清单不完整。'
for file in "${!expected[@]}"; do
    actual=$(sha256sum -- "$bundle/$file")
    [[ ${actual%% *} == "${expected[$file]}" ]] || fail '安装包校验失败。'
done
binary_sha=${expected[jz-node]}
safe_chain /etc && safe_chain /opt && safe_chain /run || fail '系统目录权限不安全。'
base=/etc/jznode-rust
if [[ -n $update_existing ]]; then
    private_dir "$base" && private_file "$base/deploy.lock" || fail '已有节点管理目录或安装锁缺失、不安全。'
fi
make_private "$base" || fail '配置根目录权限不安全。'
if ! present "$base/deploy.lock"; then (set -o noclobber; : > "$base/deploy.lock") || fail '安装锁创建失败。'; fi
private_file "$base/deploy.lock" || fail '安装锁不安全。'
lock_inode=$(inode "$base/deploy.lock")
exec {lock_fd}>> "$base/deploy.lock" || fail '安装锁打开失败。'
flock -n "$lock_fd" || fail '已有安装正在进行。'
[[ $(inode "$base/deploy.lock") == "$lock_inode" ]] || fail '安装锁发生变化。'

transaction=$(mktemp -d "$base/.install.XXXXXXXX") || fail '临时目录创建失败。'
transaction_inode=$(inode "$transaction")
release_stage= release_stage_inode=
committed=0 rollback_needed=0 rollback_failed=0
new_container= old_container= old_name= old_policy= old_running=0 backup_name=
old_policy_changed=0
old_container_identity= old_install_id= existing_unit_inode= existing_current_inode=
existing_state= existing_enabled= existing_container= existing_policy=
unit_created=0 unit_enabled=0 old_enabled=0 old_active=0 current_changed=0 old_target= program_started=0
backup_record= backup_record_inode=
managed_published=0 managed_inode=
current_stage= current_stage_inode=
node_dir= unit= unit_path= config= node_id= site_sha=
docker_cmd=(docker --host unix:///var/run/docker.sock)

container_exists() {
    local listing listed_id listed_name
    listing=$("${docker_cmd[@]}" container ls --all --no-trunc --format '{{.ID}}|{{.Names}}') || fail 'Docker 状态读取失败；事务现场已保留，请人工检查。'
    while IFS='|' read -r listed_id listed_name; do
        if [[ $1 == "$listed_id" || $1 == "$listed_name" ]]; then return 0; fi
    done <<< "$listing"
    return 1
}
container_identity() {
    "${docker_cmd[@]}" container inspect --format '{{.Id}}|{{index .Config.Labels "io.jznode.site-sha256"}}|{{index .Config.Labels "io.jznode.node-id"}}|{{if index .Config.Labels "io.jznode.runtime"}}{{index .Config.Labels "io.jznode.runtime"}}{{else}}absent{{end}}|{{if index .Config.Labels "io.jznode.traffic-mode"}}{{index .Config.Labels "io.jznode.traffic-mode"}}{{else}}absent{{end}}' "$1"
}
ours() {
    local actual install_id
    actual=$(container_identity "$1") || return 1
    install_id=$("${docker_cmd[@]}" container inspect --format '{{index .Config.Labels "io.jznode.install-id"}}' "$1") || return 1
    [[ $actual == "$1|$site_sha|$node_id|rust-v1|absent" && $install_id == "${transaction##*/}" ]]
}
expected_unit() {
    builtin printf '%s\n' \
        '[Unit]' 'Description=JZ Rust node' 'After=network-online.target' 'Wants=network-online.target' \
        '[Service]' 'Type=simple' 'User=root' 'Group=root' 'UMask=0077' \
        "ExecStart=$node_dir/current/jz-node run --config $config" \
        "Environment=SSL_CERT_FILE=$node_dir/current/ca-certificates.crt" \
        'Restart=on-failure' 'RestartSec=3' 'KillSignal=SIGTERM' 'TimeoutStopSec=45' \
        'NoNewPrivileges=yes' 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' \
        'ProtectSystem=strict' 'ProtectHome=yes' 'PrivateTmp=yes' \
        'RuntimeDirectory=jznode-rust' 'RuntimeDirectoryMode=0700' 'RuntimeDirectoryPreserve=yes' \
        'ReadWritePaths=/run/jznode-rust' 'StandardOutput=journal' 'StandardError=journal' \
        '[Install]' 'WantedBy=multi-user.target'
}
unit_definition_matches() {
    local fragment drop_ins
    fragment=$(systemctl show --property=FragmentPath --value "$unit") || return 1
    drop_ins=$(systemctl show --property=DropInPaths --value "$unit") || return 1
    [[ $fragment == "$unit_path" && -z $drop_ins ]]
}
program_identity_matches() {
    local actual_inode
    safe_file "$unit_path" || return 1
    actual_inode=$(inode "$unit_path") || return 1
    [[ $actual_inode == "$existing_unit_inode" ]] && cmp -s "$unit_path" <(expected_unit) &&
        unit_definition_matches
}
program_backend_absent() {
    local fragment drop_ins state pid
    fragment=$(systemctl show --property=FragmentPath --value "$unit") || return 1
    drop_ins=$(systemctl show --property=DropInPaths --value "$unit") || return 1
    state=$(systemctl show --property=ActiveState --value "$unit") || return 1
    pid=$(systemctl show --property=MainPID --value "$unit") || return 1
    [[ -z $fragment && -z $drop_ins && $state == inactive && $pid == 0 ]]
}
old_container_matches() {
    local actual install_id
    actual=$(container_identity "$old_container") || return 1
    install_id=$("${docker_cmd[@]}" container inspect --format '{{index .Config.Labels "io.jznode.install-id"}}' "$old_container") || return 1
    [[ $actual == "$old_container_identity" && $install_id == "$old_install_id" ]]
}
read_program_state() {
    local state pid sub_state enabled_code=0
    state=$(systemctl show --property=ActiveState --value "$unit") || return 1
    pid=$(systemctl show --property=MainPID --value "$unit") || return 1
    case $state in
        active)
            sub_state=$(systemctl show --property=SubState --value "$unit") || return 1
            [[ $pid =~ ^[1-9][0-9]*$ && $sub_state == running ]] || return 1 ;;
        inactive|failed) [[ $pid == 0 ]] || return 1 ;;
        *) return 1 ;;
    esac
    existing_state=$state
    if systemctl is-enabled --quiet "$unit"; then existing_enabled=1
    else enabled_code=$?; [[ $enabled_code == 1 ]] || return 1; existing_enabled=0; fi
}
restore_current() {
    [[ $current_changed == 1 ]] || return 0
    if [[ -n $old_target && -L $node_dir/current && $(readlink -- "$node_dir/current") == "$old_target" && $(inode "$node_dir/current") != "$current_stage_inode" ]]; then return 0; fi
    if [[ -z $old_target ]] && ! present "$node_dir/current"; then return 0; fi
    [[ -L $node_dir/current && $(readlink -- "$node_dir/current") == "releases/$binary_sha" ]] || return 1
    [[ $(inode "$node_dir/current") == "$current_stage_inode" ]] || return 1
    if [[ -n $old_target ]]; then
        ln -s -- "$old_target" "$node_dir/.rollback-${transaction##*/}" || return 1
        mv -Tf -- "$node_dir/.rollback-${transaction##*/}" "$node_dir/current" || return 1
    else
        rm -- "$node_dir/current" || return 1
    fi
}
rollback() {
    [[ $rollback_needed == 1 ]] || return 0
    if [[ $mode == docker ]]; then
        # A failed create may still have allocated a container. Adopt only this
        # transaction's label and immutable ID, never an unrelated name match.
        if [[ -z $new_container ]] && container_exists "$old_name"; then
            local created_id
            created_id=$("${docker_cmd[@]}" container inspect --format '{{.Id}}' "$old_name") || return 1
            if ours "$created_id"; then new_container=$created_id; fi
        fi
        if [[ -n $new_container ]] && container_exists "$new_container"; then
            ours "$new_container" || return 1
            "${docker_cmd[@]}" update --restart=no "$new_container" >/dev/null || return 1
            "${docker_cmd[@]}" stop --time 45 "$new_container" >/dev/null || return 1
            "${docker_cmd[@]}" rm "$new_container" >/dev/null || return 1
        fi
        if [[ -n $old_container && $old_policy_changed == 1 ]]; then
            [[ -z $update_existing ]] || old_container_matches || return 1
            local current_name
            current_name=$("${docker_cmd[@]}" container inspect --format '{{.Name}}' "$old_container") || return 1
            if [[ $current_name == "/$backup_name" ]]; then
                container_exists "$old_name" && return 1
                "${docker_cmd[@]}" rename "$old_container" "$old_name" >/dev/null || return 1
            elif [[ $current_name != "/$old_name" ]]; then
                return 1
            fi
            "${docker_cmd[@]}" update --restart="$old_policy" "$old_container" >/dev/null || return 1
            if [[ $old_running == 1 ]]; then "${docker_cmd[@]}" start "$old_container" >/dev/null || return 1; fi
        fi
    else
        if [[ $unit_created == 0 && -f $unit_path && ! -L $unit_path && $unit_path -ef $transaction/unit ]]; then unit_created=1; fi
        [[ -z $update_existing ]] || program_identity_matches || return 1
        if [[ -n $update_existing && $current_changed == 1 ]]; then
            [[ -L $node_dir/current ]] || return 1
            [[ ( $(inode "$node_dir/current") == "$current_stage_inode" &&
                 $(readlink -- "$node_dir/current") == "releases/$binary_sha" ) ||
               ( $(inode "$node_dir/current") == "$existing_current_inode" &&
                 $(readlink -- "$node_dir/current") == "$old_target" ) ]] || return 1
        fi
        if [[ $program_started == 1 ]]; then systemctl stop "$unit" >/dev/null || return 1; fi
        restore_current || return 1
        if [[ $unit_enabled == 1 && $old_enabled == 0 ]]; then systemctl disable "$unit" >/dev/null || return 1; fi
        if [[ $unit_created == 1 ]]; then
            [[ -f $unit_path && ! -L $unit_path && $unit_path -ef $transaction/unit ]] || return 1
            rm -- "$unit_path" || return 1
            systemctl daemon-reload >/dev/null || return 1
        elif [[ $program_started == 1 && $old_active == 1 ]]; then
            systemctl start "$unit" >/dev/null || return 1
        fi
    fi
    if [[ -n $backup_record ]] && present "$backup_record"; then
        [[ -f $backup_record && ! -L $backup_record && $(inode "$backup_record") == "$backup_record_inode" ]] || return 1
        rm -- "$backup_record" || return 1
    fi
    if [[ $managed_published == 1 ]] && present "$managed"; then
        [[ -f $managed && ! -L $managed && $(inode "$managed") == "$managed_inode" ]] || return 1
        rm -- "$managed" || return 1
    fi
}
finish() {
    local code=$?
    trap - EXIT
    trap '' INT TERM
    set +e
    if [[ $committed == 0 ]]; then
        rollback || rollback_failed=1
        if [[ $rollback_failed == 1 ]]; then note '自动回滚未完成；已保留原实例及事务记录，请人工检查。'; code=1; fi
    fi
    if [[ $rollback_failed == 0 ]]; then
        if [[ -n $current_stage && -L $current_stage && $(inode "$current_stage") == "$current_stage_inode" ]]; then rm -- "$current_stage"; fi
        if [[ -n $release_stage && -d $release_stage && ! -L $release_stage && $(inode "$release_stage") == "$release_stage_inode" ]]; then
            rm -rf --one-file-system -- "$release_stage"
        fi
        if [[ -d $transaction && ! -L $transaction && $(inode "$transaction") == "$transaction_inode" ]]; then
            rm -rf --one-file-system -- "$transaction"
        fi
    fi
    if [[ $code != 0 && $rollback_failed == 0 && $creation_skipped == 0 ]]; then note '安装失败；已有配置和原实例已保留。'; fi
    exit "$code"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

read_identity() {
    "$bundle/jz-node" identity --config "$1" > "$transaction/identity" || fail '配置身份验证失败。'
    mapfile -t identity_lines < "$transaction/identity"
    [[ ${#identity_lines[@]} == 2 ]] || fail '身份输出无效。'
    valid_id "${identity_lines[0]}" && [[ ${identity_lines[1]} =~ ^[0-9a-f]{64}$ ]] || fail '身份输出无效。'
    node_id=${identity_lines[0]}; site_sha=${identity_lines[1]}
}
if [[ -n $update_existing ]]; then
    private_dir "$base/$requested_id" && private_file "$base/$requested_id/managed" || fail '已有管理身份不安全或缺失。'
    managed_digest=$(sha256sum -- "$base/$requested_id/managed")
    [[ ${managed_digest%% *} == "$update_existing" ]] || fail '节点管理身份自列举后已变化，拒绝更新。'
fi
if [[ -z $requested_id ]]; then
    make_private "$transaction/input" || fail '临时配置目录创建失败。'
    "$bundle/jz-node" configure --config "$transaction/input/config.json" ${configure_args[@]+"${configure_args[@]}"} >/dev/null || fail '配置输入无效。'
    read_identity "$transaction/input/config.json"
else
    private_dir "$base/$requested_id" && private_file "$base/$requested_id/config.json" || fail '已有配置不安全或缺失。'
    read_identity "$base/$requested_id/config.json"
    [[ $node_id == "$requested_id" ]] || fail '配置节点身份不匹配。'
fi
config_dir=$base/$node_id
# This decision is made while holding deploy.lock, after decoding the real
# configuration identity and before touching the node directory or remote API.
if [[ $create_only == 1 ]] && present "$config_dir"; then
    creation_skipped=1
    note '节点配置目录已存在，已跳过；未修改已有节点。'
    exit 20
fi
make_private "$config_dir" || fail '节点配置目录权限不安全。'
config=$config_dir/config.json
managed=$config_dir/managed
managed_exists=0
if present "$managed"; then
    private_file "$managed" || fail '管理身份文件不安全。'
    mapfile -t managed_lines < "$managed"
    [[ ${#managed_lines[@]} == 5 && ${managed_lines[0]} == jznode-rust-managed-v1 && ${managed_lines[1]} == "$node_id" && ${managed_lines[2]} == "$site_sha" && ${managed_lines[4]} =~ ^[0-9a-f]{64}$ ]] || fail '已有节点身份不匹配。'
    if [[ -n $update_existing ]]; then
        cmp -s "$managed" <(builtin printf '%s\n' "${managed_lines[@]}") || fail '管理身份文件格式无效。'
    fi
    [[ ${managed_lines[3]} == "$mode" ]] || fail '节点已由另一种部署模式管理。'
    private_file "$config" || fail '已有配置文件不安全。'
    config_digest=$(sha256sum -- "$config")
    [[ ${config_digest%% *} == "${managed_lines[4]}" ]] || fail '已有配置内容已变更，拒绝复用运行实例。'
    managed_exists=1
elif [[ -n $requested_id ]]; then
    fail '节点缺少已确认的管理身份；请使用首次配置入口核对。'
fi
if present "$config"; then
    private_file "$config" || fail '已有配置文件不安全。'
    if [[ -z $requested_id ]]; then cmp -s "$transaction/input/config.json" "$config" || fail '已有配置与输入不同，已保留。'; fi
else
    [[ -z $requested_id ]] || fail '已有配置缺失。'
    ln -T -- "$transaction/input/config.json" "$config" || fail '配置发布失败。'
    [[ $config -ef $transaction/input/config.json ]] || fail '配置发布身份不匹配。'
    rm -- "$transaction/input/config.json"
    private_file "$config" || fail '配置权限验证失败。'
fi
config_inode=$(inode "$config")
config_digest=$(sha256sum -- "$config")
config_sha=${config_digest%% *}
verify_managed_snapshot() {
    [[ -n $update_existing ]] || return 0
    local current_digest
    private_file "$managed" || fail '管理身份文件发生变化。'
    current_digest=$(sha256sum -- "$managed")
    [[ ${current_digest%% *} == "$update_existing" ]] || fail '管理身份文件发生变化。'
    private_file "$config" && [[ $(inode "$config") == "$config_inode" ]] || fail '配置文件发生变化。'
    current_digest=$(sha256sum -- "$config")
    [[ ${current_digest%% *} == "$config_sha" ]] || fail '配置文件发生变化。'
}
verify_managed_snapshot
docker_available=0
if command -v docker >/dev/null; then
    unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER
    [[ -S /var/run/docker.sock && ! -L /var/run/docker.sock && $(stat -c '%u' /var/run/docker.sock) == 0 ]] || fail '本地 Docker socket 不安全或不可用。'
    "${docker_cmd[@]}" info --format '{{.ServerVersion}}' >/dev/null || fail 'Docker 服务不可达，无法排除节点冲突。'
    docker_available=1
elif [[ $mode == docker || -S /var/run/docker.sock ]]; then
    fail '缺少可用的 Docker 客户端。'
fi
old_name=jznode-$node_id
if [[ $docker_available == 1 ]] && container_exists "$old_name"; then
    [[ $mode == docker ]] || fail '同节点已有 Docker 容器，拒绝切换部署模式。'
fi
if [[ $docker_available == 1 ]]; then
    for conflicting_name in jznode "JZ$node_id"; do
        if container_exists "$conflicting_name"; then fail '检测到旧部署名称；需人工核验并迁移，未停止任何容器。'; fi
    done
    # Also reject a matching identity under another name if it could run.
    # Stopped backups with restart=no are retained and are safe to leave alone.
    matching_ids=$("${docker_cmd[@]}" container ls --all --quiet --no-trunc --filter "label=io.jznode.site-sha256=$site_sha" --filter "label=io.jznode.node-id=$node_id") || fail 'Docker 节点身份列表读取失败。'
    while IFS= read -r matching_id; do
        [[ -n $matching_id ]] || continue
        [[ $matching_id =~ ^[0-9a-f]{64}$ ]] || fail 'Docker 节点身份列表无效。'
        matching_value=$("${docker_cmd[@]}" container inspect --format '{{.Name}}|{{.State.Status}}|{{.HostConfig.RestartPolicy.Name}}|{{index .Config.Labels "io.jznode.site-sha256"}}|{{index .Config.Labels "io.jznode.node-id"}}' "$matching_id") || fail 'Docker 节点状态读取失败。'
        IFS='|' read -r matching_name matching_state matching_policy matching_site matching_node <<< "$matching_value" || fail 'Docker 节点状态读取失败。'
        [[ $matching_site == "$site_sha" && $matching_node == "$node_id" ]] || continue
        [[ $matching_name != "/$old_name" ]] || continue
        [[ ( $matching_state == exited || $matching_state == created ) && $matching_policy == no ]] || fail '同节点存在其他可运行容器，未停止任何容器。'
    done <<< "$matching_ids"
fi
unit=jznode-rust-$node_id.service
unit_path=/etc/systemd/system/$unit
if [[ $mode == docker ]] && { present "$unit_path" || { command -v systemctl >/dev/null && systemctl cat "$unit" >/dev/null 2>&1; }; }; then
    fail '同节点已有程序服务，拒绝切换部署模式。'
fi
# The default host runtime lock also covers directly started programs. Container
# tmpfs locks are separate, so Docker must reject a running host instance first.
if present /run/jznode-rust; then
    private_dir /run/jznode-rust || fail '宿主运行目录不安全。'
    if present "/run/jznode-rust/$node_id"; then
        private_dir "/run/jznode-rust/$node_id" || fail '宿主节点运行目录不安全。'
        host_lock=/run/jznode-rust/$node_id/control.lock
        if present "$host_lock"; then
            private_file "$host_lock" || fail '宿主节点运行锁不安全。'
            exec {host_probe_fd}< "$host_lock" || fail '宿主节点运行锁读取失败。'
            if ! flock -n "$host_probe_fd"; then
                [[ $mode == program && $managed_exists == 1 ]] && systemctl is-active --quiet "$unit" || fail '同节点已有宿主运行实例，未停止。'
            fi
            exec {host_probe_fd}<&-
        fi
    fi
fi

if [[ -n $update_existing ]]; then
    marked_uninstalled=0
    if present "$config_dir/uninstalled"; then
        private_file "$config_dir/uninstalled" || fail '卸载记录不安全。'
        mapfile -t uninstalled_lines < "$config_dir/uninstalled"
        [[ ${#uninstalled_lines[@]} == 4 && ${uninstalled_lines[0]} == srnodes-uninstalled-v1 &&
           ${uninstalled_lines[1]} == "$node_id" && ${uninstalled_lines[2]} == "$mode" &&
           ${uninstalled_lines[3]} == "$config_sha" ]] || fail '卸载记录身份不匹配。'
        cmp -s "$config_dir/uninstalled" <(builtin printf '%s\n' "${uninstalled_lines[@]}") || fail '卸载记录格式无效。'
        marked_uninstalled=1
    fi
    if [[ $mode == program ]]; then
        command -v systemctl >/dev/null || fail '程序部署需要 systemd。'
        node_dir=/opt/jznode-rust/nodes/$node_id
        if ! present "$unit_path" && ! present "$node_dir/current"; then
            [[ $marked_uninstalled == 1 ]] || fail '已有程序后台缺失，拒绝重新安装。'
            systemctl cat "$unit" >/dev/null 2>&1 && fail '同名服务仍然存在，拒绝跳过。'
            program_backend_absent || fail '服务后台未确认消失，拒绝跳过。'
            creation_skipped=1
            note '节点已卸载，已跳过批量更新。'
            exit 20
        fi
        private_dir "$node_dir" && private_dir "$node_dir/releases" && safe_file "$unit_path" || fail '已有程序后台不安全或缺失。'
        [[ -L $node_dir/current && $(stat -c '%u' -- "$node_dir/current") == 0 ]] || fail '已有程序链接不受管理。'
        old_target=$(readlink -- "$node_dir/current")
        [[ $old_target =~ ^releases/([0-9a-f]{64})$ ]] || fail '已有程序链接无效。'
        old_binary_sha=${BASH_REMATCH[1]}
        private_dir "$node_dir/$old_target" && safe_file "$node_dir/$old_target/jz-node" &&
            [[ -x $node_dir/$old_target/jz-node ]] && private_file "$node_dir/$old_target/ca-certificates.crt" || fail '已有程序版本不安全。'
        old_binary_digest=$(sha256sum -- "$node_dir/$old_target/jz-node")
        [[ ${old_binary_digest%% *} == "$old_binary_sha" ]] || fail '已有程序摘要不匹配。'
        existing_unit_inode=$(inode "$unit_path")
        existing_current_inode=$(inode "$node_dir/current")
        program_identity_matches || fail '已有服务定义不受管理或已修改。'
        read_program_state || fail '已有服务状态不允许安全更新。'
        [[ $existing_state != active ]] || old_active=1
        old_enabled=$existing_enabled
    else
        if ! container_exists "$old_name"; then
            [[ $marked_uninstalled == 1 ]] || fail '已有容器后台缺失，拒绝重新安装。'
            creation_skipped=1
            note '节点已卸载，已跳过批量更新。'
            exit 20
        fi
        identity_value=$(container_identity "$old_name") || fail '已有容器身份读取失败。'
        IFS='|' read -r existing_container existing_site existing_node existing_runtime existing_traffic extra <<< "$identity_value"
        [[ $existing_container =~ ^[0-9a-f]{64}$ &&
           $identity_value == "$existing_container|$site_sha|$node_id|rust-v1|absent" && -z $extra ]] || fail '已有容器身份不匹配，未停止。'
        existing_name=$("${docker_cmd[@]}" container inspect --format '{{.Name}}' "$existing_container") || fail '已有容器名称读取失败。'
        [[ $existing_name == "/$old_name" ]] || fail '已有容器名称不匹配，未停止。'
        existing_state=$("${docker_cmd[@]}" container inspect --format '{{.State.Status}}' "$existing_container") || fail '已有容器状态读取失败。'
        [[ $existing_state == running || $existing_state == exited || $existing_state == created ]] || fail '已有容器状态不允许安全更新。'
        existing_policy=$("${docker_cmd[@]}" container inspect --format '{{.HostConfig.RestartPolicy.Name}}|{{.HostConfig.RestartPolicy.MaximumRetryCount}}|{{.HostConfig.AutoRemove}}' "$existing_container") || fail '已有容器重启策略读取失败。'
        IFS='|' read -r policy_name policy_count auto_remove extra <<< "$existing_policy"
        [[ $existing_policy == "$policy_name|$policy_count|false" && $policy_count =~ ^[0-9]+$ && -z $extra ]] || fail '已有容器重启策略不受支持。'
        case $policy_name in
            no|always|unless-stopped) [[ $policy_count == 0 ]] || fail '已有容器重启策略不受支持。' ;;
            on-failure) ;;
            *) fail '已有容器重启策略不受支持。' ;;
        esac
        old_container_identity=$identity_value
        old_install_id=$("${docker_cmd[@]}" container inspect --format '{{index .Config.Labels "io.jznode.install-id"}}' "$existing_container") || fail '已有容器安装身份读取失败。'
        [[ $old_install_id == .install.* && $old_install_id != *$'\n'* && $old_install_id != *'|'* ]] || fail '已有容器安装身份无效。'
    fi
fi

dns_config=$config_dir/DNS.toml
if present "$dns_config"; then
    private_file "$dns_config" || fail 'DNS 配置文件权限不安全。'
fi
timeout --kill-after=1s 5s "$bundle/jz-node" dns-init --config "$config" </dev/null >/dev/null || fail 'DNS 配置初始化或校验失败，未切换实例。'
private_file "$dns_config" || fail 'DNS 配置文件权限不安全。'
dns_inode=$(inode "$dns_config")
dns_digest=$(sha256sum -- "$dns_config")
dns_sha=${dns_digest%% *}
verify_dns_snapshot() {
    local current_digest
    private_file "$dns_config" && [[ $(inode "$dns_config") == "$dns_inode" ]] || fail 'DNS 配置文件发生变化，未提交安装。'
    current_digest=$(sha256sum -- "$dns_config")
    [[ ${current_digest%% *} == "$dns_sha" ]] || fail 'DNS 配置文件发生变化，未提交安装。'
}
SSL_CERT_FILE="$bundle/ca-certificates.crt" timeout --kill-after=2s 20s "$bundle/jz-node" check --config "$config" </dev/null >/dev/null || fail '远端只读预检失败，未切换实例。'
[[ $(inode "$config") == "$config_inode" ]] || fail '配置文件发生变化。'
config_digest=$(sha256sum -- "$config")
[[ ${config_digest%% *} == "$config_sha" ]] || fail '配置文件发生变化。'
verify_dns_snapshot

wait_healthy() {
    local deadline=$((SECONDS + 35)) remaining budget
    while (( SECONDS < deadline )); do
        remaining=$((deadline - SECONDS)); budget=$remaining
        (( budget <= 3 )) || budget=3
        if [[ $mode == docker ]]; then
            if timeout --kill-after=1s "${budget}s" "${docker_cmd[@]}" exec "$new_container" /usr/local/bin/jz-node health --config /etc/jznode-rust/config.json </dev/null >/dev/null; then return 0; fi
        elif systemctl is-active --quiet "$unit" && timeout --kill-after=1s "${budget}s" "$node_dir/current/jz-node" health --config "$config" </dev/null >/dev/null; then
            return 0
        fi
        (( SECONDS < deadline )) && sleep 1
    done
    return 1
}

docker_dns_mount_matches() {
    local mounted
    mounted=$("${docker_cmd[@]}" container inspect --format '{{range .Mounts}}{{if eq .Destination "/etc/jznode-rust/DNS.toml"}}{{.Type}}|{{.Source}}|{{.RW}}{{println}}{{end}}{{end}}' "$1") || return 1
    [[ $mounted == "bind|$dns_config|false" ]]
}

if [[ $mode == program ]]; then
    command -v systemctl >/dev/null || fail '程序部署需要 systemd。'
    safe_chain /etc/systemd/system || fail 'systemd 目录不安全。'
    make_private /run/jznode-rust || fail '运行目录权限不安全。'
    make_private /opt/jznode-rust && make_private /opt/jznode-rust/nodes || fail '程序根目录权限不安全。'
    node_dir=/opt/jznode-rust/nodes/$node_id
    make_private "$node_dir" && make_private "$node_dir/releases" || fail '节点程序目录权限不安全。'
    release=$node_dir/releases/$binary_sha
    if ! present "$release"; then
        release_stage=$(mktemp -d "$node_dir/releases/.install.XXXXXXXX") || fail '程序暂存目录创建失败。'
        release_stage_inode=$(inode "$release_stage")
        cp -- "$bundle/jz-node" "$release_stage/jz-node"
        cp -- "$bundle/ca-certificates.crt" "$release_stage/ca-certificates.crt"
        chmod 700 "$release_stage/jz-node"
        chmod 600 "$release_stage/ca-certificates.crt"
        mv -T -- "$release_stage" "$release" || fail '程序发布失败。'
        release_stage=
    fi
    private_dir "$release" && safe_file "$release/jz-node" && private_file "$release/ca-certificates.crt" || fail '已有程序版本不安全。'
    cmp -s "$bundle/jz-node" "$release/jz-node" && cmp -s "$bundle/ca-certificates.crt" "$release/ca-certificates.crt" || fail '版本目录内容不一致。'
    if present "$node_dir/current"; then
        [[ -L $node_dir/current && $(stat -c '%u' -- "$node_dir/current") == 0 && $managed_exists == 1 ]] || fail '已有程序链接不受管理。'
        old_target=$(readlink -- "$node_dir/current")
        [[ $old_target =~ ^releases/[0-9a-f]{64}$ ]] && private_dir "$node_dir/$old_target" && safe_file "$node_dir/$old_target/jz-node" && private_file "$node_dir/$old_target/ca-certificates.crt" || fail '已有程序链接无效。'
    fi
    expected_unit > "$transaction/unit"
    if present "$unit_path"; then
        [[ $managed_exists == 1 && -n $old_target ]] && safe_file "$unit_path" && cmp -s "$unit_path" "$transaction/unit" || fail '已有服务定义不受管理或已修改。'
        unit_definition_matches || fail '服务包含未管理的覆盖定义。'
        if [[ -n $update_existing ]]; then
            program_identity_matches && [[ $(inode "$node_dir/current") == "$existing_current_inode" ]] || fail '已有程序身份在预检期间变化。'
            initial_state=$existing_state
            read_program_state && [[ $existing_state == "$initial_state" && $existing_enabled == "$old_enabled" ]] || fail '已有服务状态在预检期间变化。'
        else
            if systemctl is-enabled --quiet "$unit"; then old_enabled=1; fi
            if systemctl is-active --quiet "$unit"; then old_active=1; fi
        fi
        if [[ $old_target == "releases/$binary_sha" ]] &&
            { [[ -n $update_existing && $old_active == 0 ]] ||
              { [[ $old_active == 1 && ( $old_enabled == 1 || -n $update_existing ) ]] &&
                timeout --kill-after=1s 3s "$node_dir/current/jz-node" health --config "$config" </dev/null >/dev/null; }; }; then
            verify_managed_snapshot
            verify_dns_snapshot
            committed=1
            if [[ -n $update_existing && $old_active == 0 ]]; then note '相同版本已安装，节点保持停止状态。'
            else note '相同版本已安装，节点健康检查已通过。'; fi
            exit 0
        fi
    else
        [[ -z $update_existing ]] || fail '已有服务定义缺失，拒绝重新安装。'
        systemctl cat "$unit" >/dev/null 2>&1 && fail '已有同名服务不受管理。'
        [[ -z $old_target ]] || fail '已有程序缺少服务定义。'
        rollback_needed=1
        ln -T -- "$transaction/unit" "$unit_path" || fail '服务定义发布失败。'
        unit_created=1
    fi
    verify_managed_snapshot
    verify_dns_snapshot
    rollback_needed=1
    current_stage=$node_dir/.current-${transaction##*/}
    ln -s -- "releases/$binary_sha" "$current_stage"
    current_stage_inode=$(inode "$current_stage")
    current_changed=1
    mv -Tf -- "$current_stage" "$node_dir/current"
    systemctl daemon-reload >/dev/null
    unit_definition_matches || fail '服务包含未管理的覆盖定义。'
    if [[ -z $update_existing || $old_active == 1 ]]; then
        [[ -z $update_existing ]] || program_identity_matches || fail '服务身份发生变化，拒绝启动。'
        program_started=1
        systemctl restart "$unit" >/dev/null || fail '程序启动失败。'
        wait_healthy || fail '程序健康检查超时。'
    fi
    if [[ -z $update_existing ]]; then
        unit_enabled=1
        systemctl enable "$unit" >/dev/null || fail '服务自启动设置失败。'
    else
        program_identity_matches && read_program_state && [[ $existing_enabled == "$old_enabled" ]] || fail '服务状态复核失败。'
        if [[ $old_active == 1 ]]; then [[ $existing_state == active ]] || fail '服务未保持运行状态。'
        else [[ $existing_state == inactive || $existing_state == failed ]] || fail '服务未保持停止状态。'; fi
    fi
else
    make_private "$transaction/context" || fail '构建目录创建失败。'
    cp -- "$bundle/jz-node" "$bundle/ca-certificates.crt" "$bundle/Dockerfile" "$transaction/context/"
    "${docker_cmd[@]}" build --network=none --pull=false --iidfile "$transaction/image-id" "$transaction/context" >/dev/null || fail '本地镜像构建失败。'
    image_id=$(< "$transaction/image-id")
    [[ $image_id =~ ^sha256:[0-9a-f]{64}$ ]] || fail '镜像身份无效。'
    if container_exists "$old_name"; then
        identity_value=$(container_identity "$old_name") || fail '已有容器身份读取失败。'
        IFS='|' read -r old_container old_site old_node old_runtime old_traffic <<< "$identity_value"
        [[ $old_container =~ ^[0-9a-f]{64}$ && $old_site == "$site_sha" && $old_node == "$node_id" ]] || fail '已有容器身份不匹配，未停止。'
        old_state=$("${docker_cmd[@]}" container inspect --format '{{.State.Status}}' "$old_container") || fail '已有容器状态读取失败。'
        [[ $old_state == running || $old_state == exited || $old_state == created ]] || fail '已有容器状态不允许安全迁移。'
        policy_value=$("${docker_cmd[@]}" container inspect --format '{{.HostConfig.RestartPolicy.Name}}|{{.HostConfig.RestartPolicy.MaximumRetryCount}}|{{.HostConfig.AutoRemove}}' "$old_container") || fail '已有容器重启策略读取失败。'
        IFS='|' read -r policy_name policy_count auto_remove <<< "$policy_value"
        [[ $auto_remove == false && $policy_count =~ ^[0-9]+$ ]] || fail '已有容器重启策略不受支持。'
        if [[ -n $update_existing ]]; then
            existing_name=$("${docker_cmd[@]}" container inspect --format '{{.Name}}' "$old_container") || fail '已有容器名称读取失败。'
            [[ $old_container == "$existing_container" && $old_state == "$existing_state" &&
               "$policy_name|$policy_count|$auto_remove" == "$existing_policy" &&
               $existing_name == "/$old_name" ]] &&
                old_container_matches || fail '已有容器身份或状态在预检期间变化。'
        fi
        if [[ $old_runtime == rust-v1 && $old_traffic == absent ]]; then
            [[ $managed_exists == 1 ]] || fail '已有 Rust 容器缺少管理身份。'
            installed_binary_sha=$("${docker_cmd[@]}" container inspect --format '{{index .Config.Labels "io.jznode.binary-sha256"}}' "$old_container") || fail '已有容器程序摘要读取失败。'
            installed_ca_sha=$("${docker_cmd[@]}" container inspect --format '{{index .Config.Labels "io.jznode.ca-sha256"}}' "$old_container") || fail '已有容器证书摘要读取失败。'
            if [[ ( -n $update_existing || ( $old_state == running && $policy_name == unless-stopped ) ) && $installed_binary_sha == "$binary_sha" &&
                $installed_ca_sha == "${expected[ca-certificates.crt]}" ]] &&
                docker_dns_mount_matches "$old_container" &&
                { [[ -n $update_existing && $old_state != running ]] ||
                  timeout --kill-after=1s 3s "${docker_cmd[@]}" exec "$old_container" /usr/local/bin/jz-node health --config /etc/jznode-rust/config.json </dev/null >/dev/null; }; then
                verify_managed_snapshot
                verify_dns_snapshot
                committed=1
                if [[ $old_state != running ]]; then note '相同版本已安装，节点保持停止状态。'
                else note '相同版本已安装，节点健康检查已通过。'; fi
                exit 0
            fi
        elif [[ $old_runtime == absent && $old_traffic == plain-v1 ]]; then
            [[ $replace_legacy == 1 ]] || fail '旧容器迁移需要显式 --replace-legacy。'
        else
            fail '已有容器类型不受支持，未停止。'
        fi
        [[ $old_state != running ]] || old_running=1
        case $policy_name in
            no|always|unless-stopped) old_policy=$policy_name ;;
            on-failure) old_policy=on-failure:$policy_count ;;
            *) fail '已有容器重启策略不受支持。' ;;
        esac
        backup_name=$old_name-backup-${transaction##*.}
        container_exists "$backup_name" && fail '备份容器名称已存在。'
        builtin printf '%s\n' jznode-rust-backup-v1 "$node_id" "$site_sha" "$old_container" "$old_name" "$backup_name" "$old_policy" "$old_running" > "$transaction/backup"
        verify_managed_snapshot
        verify_dns_snapshot
        rollback_needed=1
        old_policy_changed=1
        "${docker_cmd[@]}" update --restart=no "$old_container" >/dev/null || fail '旧容器重启策略更新失败。'
        if [[ -z $update_existing || $old_running == 1 ]]; then
            "${docker_cmd[@]}" stop --time 45 "$old_container" >/dev/null || fail '旧容器停止失败。'
        fi
        "${docker_cmd[@]}" rename "$old_container" "$backup_name" >/dev/null || fail '旧容器备份失败。'
    else
        [[ -z $update_existing ]] || fail '已有容器后台缺失，拒绝重新安装。'
        verify_dns_snapshot
        rollback_needed=1
    fi
    new_policy=unless-stopped
    [[ -z $update_existing ]] || new_policy=$old_policy
    "${docker_cmd[@]}" create --cidfile "$transaction/new-container" --name "$old_name" \
        --network host --read-only --cap-drop ALL --cap-add NET_BIND_SERVICE \
        --security-opt no-new-privileges=true \
        --tmpfs /run/jznode-rust:rw,noexec,nosuid,nodev,mode=0700 \
        --mount "type=bind,source=$config,target=/etc/jznode-rust/config.json,readonly" \
        --mount "type=bind,source=$dns_config,target=/etc/jznode-rust/DNS.toml,readonly" \
        --log-driver json-file --log-opt max-size=10m --log-opt max-file=1 \
        --restart "$new_policy" --stop-timeout 45 \
        --label "io.jznode.site-sha256=$site_sha" --label "io.jznode.node-id=$node_id" \
        --label io.jznode.runtime=rust-v1 --label "io.jznode.binary-sha256=$binary_sha" \
        --label "io.jznode.ca-sha256=${expected[ca-certificates.crt]}" \
        --label "io.jznode.install-id=${transaction##*/}" \
        "$image_id" >/dev/null || fail 'Rust 容器创建失败。'
    new_container=$(< "$transaction/new-container")
    [[ $new_container =~ ^[0-9a-f]{64}$ ]] && ours "$new_container" || fail '新容器身份验证失败。'
    docker_dns_mount_matches "$new_container" || fail '新容器 DNS 配置挂载验证失败。'
    verify_dns_snapshot
    if [[ -z $update_existing || $old_running == 1 ]]; then
        "${docker_cmd[@]}" start "$new_container" >/dev/null || fail 'Rust 容器启动失败。'
        wait_healthy || fail 'Rust 容器健康检查超时。'
    fi
    if [[ -n $update_existing ]]; then
        policy_value=$("${docker_cmd[@]}" container inspect --format '{{.HostConfig.RestartPolicy.Name}}|{{.HostConfig.RestartPolicy.MaximumRetryCount}}|{{.HostConfig.AutoRemove}}' "$new_container") || fail '新容器重启策略读取失败。'
        ours "$new_container" && [[ $policy_value == "$existing_policy" ]] || fail '新容器重启策略复核失败。'
        new_state=$("${docker_cmd[@]}" container inspect --format '{{.State.Status}}' "$new_container") || fail '新容器状态读取失败。'
        if [[ $old_running == 1 ]]; then [[ $new_state == running ]] || fail '容器未保持运行状态。'
        else [[ $new_state == created ]] || fail '容器未保持停止状态。'; fi
    fi
    if [[ -n $old_container ]]; then
        make_private "$config_dir/backups" || fail '备份记录目录不安全。'
        backup_record=$config_dir/backups/$backup_name
        backup_record_inode=$(inode "$transaction/backup")
        ln -T -- "$transaction/backup" "$backup_record" || fail '备份记录发布失败。'
        rm -- "$transaction/backup"
    fi
fi
verify_managed_snapshot
verify_dns_snapshot
if [[ $managed_exists == 0 ]]; then
    builtin printf '%s\n' jznode-rust-managed-v1 "$node_id" "$site_sha" "$mode" "$config_sha" > "$transaction/managed"
    managed_inode=$(inode "$transaction/managed")
    managed_published=1
    ln -T -- "$transaction/managed" "$managed" || fail '管理身份发布失败。'
    rm -- "$transaction/managed"
fi
committed=1
if [[ -n $update_existing && ( ( $mode == program && $old_active == 0 ) || ( $mode == docker && $old_running == 0 ) ) ]]; then
    note '更新完成，节点保持停止状态。'
else note '安装完成，节点健康检查已通过。'; fi
