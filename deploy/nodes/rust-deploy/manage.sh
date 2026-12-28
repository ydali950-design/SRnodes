#!/bin/bash
# SRnodes Chinese management entry; node identity is verified before every action.
set +x
set -Eeuo pipefail
umask 077
readonly_query=0
if [[ $# == 2 && ( $1 == --menu-snapshot || $1 == --node-details ) ]]; then
    # Keep the complete read-only subtree within the outer timeout/KILL group,
    # even when a metadata or digest process refuses graceful termination.
    readonly_query=1
    trap '' INT TERM
fi
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_BUILDER
exec 3>&2
exec 2>/dev/null

fail() { builtin printf '%s\n' "$1" >&3; exit 1; }
note() { builtin printf '%s\n' "$1"; }
present() { [[ -e $1 || -L $1 ]]; }
valid_id() { [[ $1 =~ ^[1-9][0-9]{0,9}$ ]] && (( 10#$1 <= 2147483647 )); }
inode() { stat -c '%d:%i' -- "$1"; }
digest() { local value; value=$(sha256sum -- "$1") || return 1; builtin printf '%s' "${value%% *}"; }
safe_chain() {
    local path=$1 part cursor= uid mode
    local -a parts=()
    [[ $path == /* && ! -L / ]] || return 1
    read -r uid mode < <(stat -c '%u %a' -- /)
    [[ $uid == 0 && $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 0022) == 0 )) || return 1
    IFS=/ read -r -a parts <<< "$path"
    for part in "${parts[@]}"; do
        [[ -n $part ]] || continue
        [[ $part != . && $part != .. ]] || return 1
        cursor+=/$part
        [[ -d $cursor && ! -L $cursor ]] || return 1
        read -r uid mode < <(stat -c '%u %a' -- "$cursor")
        [[ $uid == 0 && $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 0022) == 0 )) || return 1
    done
}
safe_file() {
    local uid mode links
    [[ -f $1 && ! -L $1 ]] || return 1
    read -r uid mode links < <(stat -c '%u %a %h' -- "$1")
    [[ $uid == 0 && $mode =~ ^[0-7]{3,4}$ && $links == 1 ]] && (( (8#$mode & 0022) == 0 ))
}
private_file() { safe_file "$1" && [[ $(stat -c '%a' -- "$1") == 600 ]]; }
private_dir() { safe_chain "$1" && [[ $(stat -c '%a' -- "$1") == 700 ]]; }
bounded() {
    local budget=$1 remaining
    local -a timeout_options=()
    shift
    if [[ -n ${query_deadline-} ]]; then
        remaining=$((query_deadline - SECONDS))
        (( remaining > 0 )) || return 124
        if (( ${budget%s} > remaining )); then budget=${remaining}s; fi
    fi
    # The outer read-only deadline owns the process group and its final KILL.
    # A nested timeout must not move backend queries into another group.
    if [[ $readonly_query == 1 ]]; then timeout_options+=(--foreground); fi
    timeout "${timeout_options[@]}" --kill-after=2s "$budget" "$@" </dev/null
}
manager_version=v0.1.7
paint() {
    if [[ -t 1 && -n ${TERM-} && ${TERM-} != dumb && ! -v NO_COLOR ]]; then
        builtin printf '\033[%sm%s\033[0m\n' "$1" "$2"
    else note "$2"; fi
}
usage() {
    note "SR 节点管理 | 管理脚本 $manager_version"
    note '  SR                 打开中文交互菜单'
    note '  SR 列表            查看已安装节点'
    note '  SR 状态 节点ID     查看运行和健康状态'
    note '  SR 详情 节点ID     查看模式、状态、自启动、版本和配置位置'
    note '  SR 启动 节点ID     启动并检查健康状态'
    note '  SR 停止 节点ID     优雅停止指定节点'
    note '  SR 重启 节点ID     重启并检查健康状态'
    note '  SR 日志 节点ID     查看最近100行程序日志'
    note '  SR 卸载节点 节点ID 确认   卸载指定节点，保留配置、版本和日志'
    note '  SR 卸载管理命令 确认     仅移除 SR 命令，保留所有节点'
    note '  SR 完整卸载 确认         停止并删除全部受管节点、配置、版本和 SR 命令'
    note '  SR --help          显示帮助'
    note '菜单10更新程序：已选择节点时更新该节点，未选择节点时更新全部已安装节点；成功后更新管理程序。'
}
[[ $# == 1 && $1 == --help ]] && { usage; exit 0; }
[[ ${BASH_VERSINFO[0]} -gt 4 || ( ${BASH_VERSINFO[0]} == 4 && ${BASH_VERSINFO[1]} -ge 3 ) ]] || fail '需要 Bash 4.3 或更新版本。'
[[ $EUID == 0 ]] || fail '请使用 root 运行 SR。'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail '仅支持 Linux x86_64。'
for utility in stat realpath dirname readlink sha256sum cmp mv mkdir chmod cp rm mktemp flock timeout sleep cat ln; do
    command -v "$utility" >/dev/null || fail "缺少管理依赖：$utility。"
done

registry=/usr/local/lib/srnodes-manager
target=/usr/local/bin/SR
source_path=${BASH_SOURCE[0]}
[[ $source_path == /* ]] || source_path=$PWD/$source_path
source_path=$(realpath -s -- "$source_path") || fail '管理脚本路径无效。'
registration_check() {
    local existing_sha value matched=0
    local -a lines=()
    safe_chain /usr/local/bin && safe_chain /usr/local/lib || fail '管理命令目录权限不安全。'
    safe_chain "$(dirname -- "$source_path")" && safe_file "$source_path" || fail '管理脚本来源文件权限不安全。'
    if present "$registry"; then
        private_dir "$registry" || fail '管理凭据目录权限不安全。'
        if present "$registry/register.lock"; then private_file "$registry/register.lock" || fail '管理命令注册锁不安全。'; fi
    fi
    if present "$target"; then
        safe_file "$target" && [[ $(stat -c '%a' -- "$target") == 700 ]] || fail '已有 SR 命令不受管理，拒绝覆盖。'
        private_dir "$registry" && private_file "$registry/managed" || fail '已有 SR 命令缺少管理凭据，拒绝覆盖。'
        mapfile -t lines < "$registry/managed"
        [[ ${#lines[@]} -ge 2 && ${#lines[@]} -le 3 && ${lines[0]} == srnodes-manager-v1 ]] || fail 'SR 管理凭据无效。'
        existing_sha=$(digest "$target") || fail 'SR 命令摘要读取失败。'
        for value in "${lines[@]:1}"; do
            [[ $value =~ ^[0-9a-f]{64}$ ]] || fail 'SR 管理凭据无效。'
            if [[ $value == "$existing_sha" ]]; then matched=1; fi
        done
        [[ $matched == 1 ]] || fail '已有 SR 命令已被修改，拒绝覆盖。'
    elif present "$registry/managed"; then
        # A first registration interrupted before publication may be resumed
        # only with one of the exact digests already recorded by that operation.
        private_file "$registry/managed" || fail 'SR 管理凭据不安全。'
        mapfile -t lines < "$registry/managed"
        [[ ${#lines[@]} -ge 2 && ${#lines[@]} -le 3 && ${lines[0]} == srnodes-manager-v1 ]] || fail 'SR 管理凭据无效。'
        existing_sha=$(digest "$source_path") || fail '管理脚本摘要读取失败。'
        for value in "${lines[@]:1}"; do
            [[ $value =~ ^[0-9a-f]{64}$ ]] || fail 'SR 管理凭据无效。'
            if [[ $value == "$existing_sha" ]]; then matched=1; fi
        done
        [[ $matched == 1 ]] || fail '存在未完成的其他版本注册，请先检查管理凭据。'
    fi
}
register_command() {
    registration_check
    if ! present "$registry"; then mkdir -m 700 -- "$registry" || fail '管理凭据目录创建失败。'; fi
    if ! present "$registry/register.lock"; then
        (set -o noclobber; : > "$registry/register.lock") || fail '管理命令注册锁创建失败。'
    fi
    private_file "$registry/register.lock" || fail '管理命令注册锁不安全。'
    lock_inode=$(inode "$registry/register.lock")
    exec {register_fd}>> "$registry/register.lock" || fail '管理命令注册锁打开失败。'
    flock -n "$register_fd" || fail '另一个 SR 注册任务正在进行。'
    [[ $(inode "$registry/register.lock") == "$lock_inode" ]] || fail '管理命令注册锁发生变化。'
    registration_check
    old_sha=
    if present "$target"; then old_sha=$(digest "$target") || fail '旧管理命令摘要读取失败。'; fi
    new_sha=$(digest "$source_path") || fail '管理脚本摘要读取失败。'
    staged= staged_inode= record= record_inode=
    cleanup_registration() {
        if [[ -n $staged && -f $staged && ! -L $staged && $(inode "$staged") == "$staged_inode" ]]; then rm -- "$staged"; fi
        if [[ -n $record && -f $record && ! -L $record && $(inode "$record") == "$record_inode" ]]; then rm -- "$record"; fi
    }
    trap cleanup_registration EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    staged=$(mktemp /usr/local/bin/.srnodes-manager.XXXXXXXX) || fail '管理命令暂存文件创建失败。'
    staged_inode=$(inode "$staged")
    cp -- "$source_path" "$staged" && chmod 700 -- "$staged" || fail '管理命令暂存失败。'
    [[ $(digest "$staged") == "$new_sha" ]] || fail '管理命令暂存校验失败。'
    write_record() {
        record=$(mktemp "$registry/.managed.XXXXXXXX") || fail '管理凭据暂存失败。'
        record_inode=$(inode "$record")
        builtin printf '%s\n' srnodes-manager-v1 "$@" > "$record" || fail '管理凭据写入失败。'
        mv -Tf -- "$record" "$registry/managed" || fail '管理凭据发布失败。'
        record=
    }
    if [[ -n $old_sha && $old_sha != "$new_sha" ]]; then write_record "$old_sha" "$new_sha"; else write_record "$new_sha"; fi
    mv -Tf -- "$staged" "$target" || fail '管理命令发布失败；原节点未受影响。'
    staged=
    write_record "$new_sha"
    note 'SR 中文管理命令已安装，输入 SR 即可打开菜单。'
}
if [[ $# == 1 && $1 == --check-register ]]; then registration_check; exit 0; fi
if [[ $# == 1 && $1 == --register ]]; then register_command; exit $?; fi

base=/etc/jznode-rust
docker_cmd=(docker --host unix:///var/run/docker.sock)
lock_node() {
    private_dir "$base" && private_file "$base/deploy.lock" || fail '节点管理目录或安装锁缺失、不安全。'
    lock_inode=$(inode "$base/deploy.lock")
    exec {node_lock_fd}>> "$base/deploy.lock" || fail '节点管理锁打开失败。'
    flock -n "$node_lock_fd" || fail '已有安装或管理操作正在进行，请稍后重试。'
    [[ $(inode "$base/deploy.lock") == "$lock_inode" ]] || fail '节点管理锁发生变化。'
}
read_node() {
    node_id=$1
    valid_id "$node_id" || fail '节点 ID 无效。'
    private_dir "$base/$node_id" || fail '节点配置目录缺失或权限不安全。'
    config=$base/$node_id/config.json
    private_file "$config" && private_file "$base/$node_id/managed" || fail '节点配置或管理凭据缺失、不安全。'
    local -a lines=()
    mapfile -t lines < "$base/$node_id/managed"
    [[ ${#lines[@]} == 5 && ${lines[0]} == jznode-rust-managed-v1 && ${lines[1]} == "$node_id" &&
       ${lines[2]} =~ ^[0-9a-f]{64}$ && ( ${lines[3]} == program || ${lines[3]} == docker ) &&
       ${lines[4]} =~ ^[0-9a-f]{64}$ ]] || fail '节点管理身份无效。'
    [[ $(digest "$config") == "${lines[4]}" ]] || fail '节点配置已变化，拒绝操作。'
    site_sha=${lines[2]}; mode=${lines[3]}; config_sha=${lines[4]}
}
marked_uninstalled() {
    private_file "$base/$node_id/uninstalled" || return 1
    local -a lines=()
    mapfile -t lines < "$base/$node_id/uninstalled"
    [[ ${#lines[@]} == 4 && ${lines[0]} == srnodes-uninstalled-v1 && ${lines[1]} == "$node_id" &&
       ${lines[2]} == "$mode" && ${lines[3]} == "$config_sha" ]]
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
verify_backend() {
    uninstalled=0
    if [[ $mode == program ]]; then
        command -v systemctl >/dev/null || fail '缺少 systemd 管理命令。'
        node_dir=/opt/jznode-rust/nodes/$node_id
        unit=jznode-rust-$node_id.service
        unit_path=/etc/systemd/system/$unit
        if ! present "$unit_path" && ! present "$node_dir/current" && marked_uninstalled; then
            uninstalled=1
            return 0
        fi
        private_dir "$node_dir" && private_dir "$node_dir/releases" || fail '节点程序目录不安全。'
        [[ -L $node_dir/current && $(stat -c '%u' -- "$node_dir/current") == 0 ]] || fail '节点程序链接不受管理。'
        local link binary_sha
        link=$(readlink -- "$node_dir/current") || fail '节点程序链接读取失败。'
        [[ $link =~ ^releases/([0-9a-f]{64})$ ]] || fail '节点程序链接无效。'
        binary_sha=${BASH_REMATCH[1]}
        private_dir "$node_dir/$link" && safe_file "$node_dir/$link/jz-node" &&
            private_file "$node_dir/$link/ca-certificates.crt" || fail '节点程序文件不安全。'
        [[ -x $node_dir/$link/jz-node && $(digest "$node_dir/$link/jz-node") == "$binary_sha" ]] || fail '节点程序摘要不匹配。'
        safe_chain /etc/systemd/system && safe_file "$unit_path" && cmp -s "$unit_path" <(expected_unit) || fail '节点服务定义已修改或不受管理。'
        local fragment drop_ins
        fragment=$(bounded 5s systemctl show --property=FragmentPath --value "$unit") || fail '节点服务路径读取失败。'
        drop_ins=$(bounded 5s systemctl show --property=DropInPaths --value "$unit") || fail '节点服务覆盖定义读取失败。'
        [[ $fragment == "$unit_path" && -z $drop_ins ]] || fail '节点服务含其他覆盖定义或不受管理。'
    else
        command -v docker >/dev/null || fail '缺少 Docker 管理命令。'
        [[ -S /var/run/docker.sock && ! -L /var/run/docker.sock && $(stat -c '%u' -- /var/run/docker.sock) == 0 ]] || fail '本地 Docker 服务不可用或不安全。'
        local identity actual_name actual_site actual_node actual_runtime actual_traffic extra
        if marked_uninstalled; then
            local listing listed_id listed_name found=0
            listing=$(bounded 5s "${docker_cmd[@]}" container ls --all --no-trunc --format '{{.ID}}|{{.Names}}') || fail '容器列表读取失败。'
            while IFS='|' read -r listed_id listed_name; do
                if [[ $listed_name == "jznode-$node_id" ]]; then found=1; fi
            done <<< "$listing"
            if [[ $found == 0 ]]; then uninstalled=1; return 0; fi
        fi
        identity=$(bounded 5s "${docker_cmd[@]}" container inspect --format '{{.Id}}|{{.Name}}|{{index .Config.Labels "io.jznode.site-sha256"}}|{{index .Config.Labels "io.jznode.node-id"}}|{{if index .Config.Labels "io.jznode.runtime"}}{{index .Config.Labels "io.jznode.runtime"}}{{else}}absent{{end}}|{{if index .Config.Labels "io.jznode.traffic-mode"}}{{index .Config.Labels "io.jznode.traffic-mode"}}{{else}}absent{{end}}' "jznode-$node_id") || fail '节点容器状态读取失败。'
        IFS='|' read -r container actual_name actual_site actual_node actual_runtime actual_traffic extra <<< "$identity"
        [[ $container =~ ^[0-9a-f]{64}$ && $actual_name == "/jznode-$node_id" && $actual_site == "$site_sha" &&
           $actual_node == "$node_id" && $actual_runtime == rust-v1 && $actual_traffic == absent && -z $extra && $identity != *$'\n'* ]] || fail '同名容器身份不匹配，拒绝操作。'
    fi
}
read_state() {
    local budget=${1-5}
    if [[ $mode == program ]]; then
        state=$(bounded "${budget}s" systemctl show --property=ActiveState --value "$unit") || fail '节点运行状态读取失败。'
        case $state in active|inactive|failed|activating|deactivating|reloading|maintenance|refreshing) ;; *) fail '节点运行状态无效。' ;; esac
    else
        state=$(bounded "${budget}s" "${docker_cmd[@]}" container inspect --format '{{.State.Status}}' "$container") || fail '容器运行状态读取失败。'
        case $state in running|exited|created|restarting|paused|removing|dead) ;; *) fail '容器运行状态无效。' ;; esac
    fi
}
healthy() {
    local budget=${1-3}
    if [[ $mode == program ]]; then
        bounded "${budget}s" "$node_dir/current/jz-node" health --config "$config" >/dev/null
    else
        bounded "${budget}s" "${docker_cmd[@]}" exec "$container" /usr/local/bin/jz-node health --config /etc/jznode-rust/config.json >/dev/null
    fi
}
wait_healthy() {
    local deadline=$((SECONDS + 35)) remaining budget
    while (( SECONDS < deadline )); do
        remaining=$((deadline - SECONDS)); budget=$remaining
        if (( budget > 5 )); then budget=5; fi
        read_state "$budget"
        remaining=$((deadline - SECONDS))
        (( remaining > 0 )) || return 1
        budget=$remaining
        if (( budget > 3 )); then budget=3; fi
        if [[ $state == active || $state == running ]] && healthy "$budget"; then return 0; fi
        (( SECONDS < deadline )) || return 1
        sleep 1
    done
    return 1
}
node_action() (
    local action=$1
    lock_node
    read_node "$2"
    verify_backend
    if [[ $uninstalled == 1 ]]; then
        if [[ $action == 状态 ]]; then note "节点 $node_id：已卸载，配置已保留。可在菜单中更新当前节点以重新安装。"; return 0; fi
        fail '该节点已卸载，配置和历史日志已保留；请先在菜单中更新当前节点以重新安装。'
    fi
    case $action in
        状态)
            read_state
            if [[ $state == active || $state == running ]]; then
                if healthy; then note "节点 $node_id：运行中，健康检查通过。"; else note "节点 $node_id：运行中，健康检查未通过。"; return 1; fi
            else note "节点 $node_id：未处于运行状态。"; fi ;;
        日志)
            note "节点 $node_id 最近100行程序日志（保留程序原始语言）："
            if [[ $mode == program ]]; then
                bounded 10s journalctl --unit "$unit" --lines 100 --no-pager --output cat 2>&3 || fail '日志读取失败。'
            else
                bounded 10s "${docker_cmd[@]}" logs --tail 100 "$container" 2>&3 || fail '日志读取失败。'
            fi ;;
        启动|停止|重启)
            local operation
            case $action in 启动) operation=start ;; 停止) operation=stop ;; 重启) operation=restart ;; esac
            if [[ $mode == program ]]; then
                bounded 60s systemctl "$operation" "$unit" >/dev/null || fail '节点操作失败或等待超时，请查看节点状态。'
            elif [[ $action == 启动 ]]; then
                bounded 60s "${docker_cmd[@]}" start "$container" >/dev/null || fail '节点启动失败或等待超时。'
            else
                bounded 60s "${docker_cmd[@]}" "$operation" --time 45 "$container" >/dev/null || fail '节点操作失败或等待超时，请查看节点状态。'
            fi
            if [[ $action == 停止 ]]; then
                read_state
                [[ ( $mode == program && ( $state == inactive || $state == failed ) ) ||
                   ( $mode == docker && ( $state == exited || $state == created ) ) ]] || fail '停止命令已返回，但尚未确认节点停止。'
                note "节点 $node_id 已停止。"
            else
                wait_healthy || fail '节点操作已执行，但健康检查未通过，请查看状态和日志。'
                note "节点 $node_id 已${action}，健康检查通过。"
            fi ;;
        *) fail '不支持的节点操作。' ;;
    esac
)
uninstall_node() (
    lock_node
    read_node "$1"
    verify_backend
    if [[ $uninstalled == 1 ]]; then note "节点 $node_id 已卸载，配置已保留。"; return 0; fi
    local backups=$base/$node_id/backups backup backup_inode
    if ! present "$backups"; then mkdir -m 700 -- "$backups" || fail '卸载备份目录创建失败。'; fi
    private_dir "$backups" || fail '卸载备份目录不安全。'
    backup=$(mktemp -d "$backups/uninstall.XXXXXXXX") || fail '卸载备份创建失败。'
    backup_inode=$(inode "$backup")
    local committed=0 old_active=0 old_enabled=0 unit_removed=0 link_removed=0 changed=0
    local old_link= unit_inode= link_inode= old_policy= old_name= backup_name= marker_created=0 marker_inode=
    if present "$base/$node_id/uninstalled"; then
        marked_uninstalled || fail '旧卸载记录不安全。'
        cp -- "$base/$node_id/uninstalled" "$backup/previous-uninstalled" || fail '旧卸载记录备份失败。'
    fi
    read_state
    if [[ $mode == program ]]; then
        [[ $state == active || $state == inactive || $state == failed ]] || fail '节点正处于状态切换中，请稍后再卸载。'
    else
        [[ $state == running || $state == exited || $state == created ]] || fail '容器正处于特殊或切换状态，请先检查后再卸载。'
    fi
    if [[ $state == active || $state == running ]]; then old_active=1; fi
    if [[ $mode == program ]]; then
        old_link=$(readlink -- "$node_dir/current") || fail '当前程序链接读取失败。'
        unit_inode=$(inode "$unit_path"); link_inode=$(inode "$node_dir/current")
        if bounded 5s systemctl is-enabled --quiet "$unit"; then old_enabled=1
        else local enabled_code=$?; [[ $enabled_code == 1 ]] || fail '服务自启动状态读取失败。'; fi
        cp -- "$unit_path" "$backup/unit" && chmod 600 -- "$backup/unit" || fail '服务备份失败。'
        builtin printf '%s\n' "$old_link" > "$backup/current-target" || fail '程序链接备份失败。'
    else
        old_name=jznode-$node_id
        old_policy=$(bounded 5s "${docker_cmd[@]}" container inspect --format '{{.HostConfig.RestartPolicy.Name}}' "$container") || fail '容器重启策略读取失败。'
        [[ $old_policy == unless-stopped ]] || fail '容器重启策略已修改，拒绝自动卸载。'
        backup_name=jznode-$node_id-backup-${backup##*/}
        builtin printf '%s\n' "$container" "$old_name" "$backup_name" "$old_policy" > "$backup/container" || fail '容器备份记录写入失败。'
    fi
    builtin printf '%s\n' srnodes-uninstall-v1 "$node_id" "$mode" "$old_active" "$old_enabled" > "$backup/state" || fail '卸载状态记录写入失败。'
    rollback_uninstall() {
        local code=$? restored=1
        trap - EXIT INT TERM
        if [[ $committed == 0 && $changed == 1 ]]; then
            if [[ $mode == program ]]; then
                if [[ $unit_removed == 1 ]]; then
                    if ! present "$unit_path"; then (set -o noclobber; cat "$backup/unit" > "$unit_path") || restored=0
                    elif [[ $(inode "$unit_path") != "$unit_inode" ]]; then restored=0; fi
                fi
                if [[ $link_removed == 1 ]]; then
                    if ! present "$node_dir/current"; then ln -s -- "$old_link" "$node_dir/current" || restored=0
                    elif [[ $(inode "$node_dir/current") != "$link_inode" ]]; then restored=0; fi
                fi
                safe_chain /etc/systemd/system && safe_file "$unit_path" &&
                    cmp -s "$unit_path" "$backup/unit" && cmp -s "$unit_path" <(expected_unit) &&
                    [[ -L $node_dir/current && $(readlink -- "$node_dir/current") == "$old_link" ]] || restored=0
                if [[ $restored == 1 ]]; then bounded 10s systemctl daemon-reload >/dev/null || restored=0; fi
                if [[ $restored == 1 ]]; then (read_node "$node_id"; verify_backend; [[ $uninstalled == 0 ]]) || restored=0; fi
                if [[ $old_enabled == 1 && $restored == 1 ]]; then bounded 10s systemctl enable "$unit" >/dev/null || restored=0; fi
                if [[ $old_active == 1 && $restored == 1 ]]; then bounded 60s systemctl start "$unit" >/dev/null || restored=0; fi
            else
                local actual_name
                actual_name=$(bounded 5s "${docker_cmd[@]}" container inspect --format '{{.Name}}' "$container") || restored=0
                if [[ $actual_name == "/$backup_name" ]]; then bounded 10s "${docker_cmd[@]}" rename "$container" "$old_name" >/dev/null || restored=0
                elif [[ $actual_name != "/$old_name" ]]; then restored=0; fi
                if [[ $restored == 1 ]]; then (read_node "$node_id"; verify_backend; [[ $uninstalled == 0 ]]) || restored=0; fi
                if [[ $restored == 1 ]]; then bounded 10s "${docker_cmd[@]}" update --restart="$old_policy" "$container" >/dev/null || restored=0; fi
                if [[ $old_active == 1 && $restored == 1 ]]; then bounded 60s "${docker_cmd[@]}" start "$container" >/dev/null || restored=0; fi
            fi
            if [[ $marker_created == 1 ]]; then
                if [[ -f $base/$node_id/uninstalled && ! -L $base/$node_id/uninstalled && $(inode "$base/$node_id/uninstalled") == "$marker_inode" ]]; then
                    rm -- "$base/$node_id/uninstalled" || restored=0
                    if [[ -f $backup/previous-uninstalled ]]; then cp -- "$backup/previous-uninstalled" "$base/$node_id/uninstalled" || restored=0; fi
                else restored=0; fi
            fi
            if [[ $restored == 1 ]]; then
                (read_node "$node_id"; verify_backend; [[ $uninstalled == 0 ]]; read_state
                 if [[ $mode == program ]]; then
                     if [[ $old_enabled == 1 ]]; then bounded 5s systemctl is-enabled --quiet "$unit" || exit 1
                     else if bounded 5s systemctl is-enabled --quiet "$unit"; then exit 1; else [[ $? == 1 ]] || exit 1; fi; fi
                     if [[ $old_active == 1 ]]; then [[ $state == active ]]; else [[ $state == inactive || $state == failed ]]; fi
                 else
                     [[ $(bounded 5s "${docker_cmd[@]}" container inspect --format '{{.HostConfig.RestartPolicy.Name}}' "$container") == "$old_policy" ]] || exit 1
                     if [[ $old_active == 1 ]]; then [[ $state == running ]]; else [[ $state == exited || $state == created ]]; fi
                 fi) || restored=0
            fi
            if [[ $restored == 1 ]]; then note '卸载未完成，原节点注册和运行/停止状态已复核恢复。'; else note '卸载未完成，自动恢复失败；已保留配置和备份，请人工检查。'; fi
            code=1
        fi
        if [[ $code != 0 ]]; then note "本次备份位置：$backup"; fi
        exit "$code"
    }
    trap rollback_uninstall EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    changed=1
    if [[ $mode == program ]]; then
        bounded 60s systemctl stop "$unit" >/dev/null || fail '节点停止失败，取消卸载。'
        read_state
        [[ $state == inactive || $state == failed ]] || fail '尚未确认节点停止，取消卸载。'
        bounded 10s systemctl disable "$unit" >/dev/null || fail '服务自启动关闭失败，取消卸载。'
        [[ $(inode "$unit_path") == "$unit_inode" && $(inode "$node_dir/current") == "$link_inode" &&
           $(readlink -- "$node_dir/current") == "$old_link" ]] && cmp -s "$unit_path" "$backup/unit" || fail '节点运行注册发生变化，取消卸载。'
        unit_removed=1
        rm -- "$unit_path" || fail '服务定义移除失败。'
        link_removed=1
        rm -- "$node_dir/current" || fail '当前程序链接移除失败。'
        bounded 10s systemctl daemon-reload >/dev/null || fail '服务定义刷新失败。'
        ! present "$unit_path" && ! present "$node_dir/current" || fail '节点运行注册仍存在，卸载未完成。'
    else
        bounded 10s "${docker_cmd[@]}" update --restart=no "$container" >/dev/null || fail '容器自启动关闭失败。'
        bounded 60s "${docker_cmd[@]}" stop --time 45 "$container" >/dev/null || fail '节点容器停止失败。'
        read_state
        [[ $state == exited || $state == created ]] || fail '尚未确认容器停止，取消卸载。'
        bounded 10s "${docker_cmd[@]}" rename "$container" "$backup_name" >/dev/null || fail '容器备份改名失败。'
        [[ $(bounded 5s "${docker_cmd[@]}" container inspect --format '{{.Name}}' "$container") == "/$backup_name" &&
           $(bounded 5s "${docker_cmd[@]}" container inspect --format '{{.HostConfig.RestartPolicy.Name}}' "$container") == no ]] || fail '容器备份名称或自启动状态复核失败。'
        read_state
        [[ $state == exited || $state == created ]] || fail '备份容器未保持停止状态。'
    fi
    builtin printf '%s\n' srnodes-uninstalled-v1 "$node_id" "$mode" "$config_sha" > "$backup/uninstalled" || fail '卸载结果写入失败。'
    marker_inode=$(inode "$backup/uninstalled")
    mv -Tf -- "$backup/uninstalled" "$base/$node_id/uninstalled" || fail '卸载结果发布失败。'
    marker_created=1
    committed=1
    note "节点 $node_id 已卸载，配置、程序版本和历史日志已保留。"
    note "备份位置：$backup"
    if [[ $mode == docker ]]; then note "日志保留在已停止的备份容器：$backup_name"; fi
    note '需要恢复时，在 SR 菜单选择该节点，再选择更新当前节点。'
)
uninstall_manager() (
    registration_check
    private_file "$registry/register.lock" || fail '管理命令注册锁缺失或不安全。'
    local expected_lock expected_target expected_record
    expected_lock=$(inode "$registry/register.lock")
    exec {register_fd}>> "$registry/register.lock" || fail '管理命令注册锁打开失败。'
    flock -n "$register_fd" || fail '另一个管理命令操作正在进行。'
    [[ $(inode "$registry/register.lock") == "$expected_lock" ]] || fail '注册锁发生变化。'
    registration_check
    safe_file "$target" && private_file "$registry/managed" || fail 'SR 命令尚未安装。'
    expected_target=$(inode "$target"); expected_record=$(inode "$registry/managed")
    [[ $(inode "$target") == "$expected_target" && $(inode "$registry/managed") == "$expected_record" ]] || fail '管理命令身份发生变化。'
    rm -- "$target" || fail 'SR 管理命令移除失败。'
    rm -- "$registry/managed" || fail 'SR 命令已移除，但管理凭据清理失败。'
    note 'SR 管理命令已卸载，所有节点和配置保持不变。注册锁保留供以后安全重装。'
)

# The inventory is a root-private, resumable deletion receipt. No configuration
# contents or credentials are copied into it. Missing objects are accepted only
# when resuming this exact receipt; replaced objects are never deleted.
purge_files() {
    purge_execute 60s python3 -I - "$1" "$2" <<'PY'
import hashlib, json, os, re, stat, sys
from pathlib import Path

action, state = sys.argv[1:]
state = Path(state)
base = Path('/etc/jznode-rust')
program = Path('/opt/jznode-rust/nodes')
def reject():
    raise ValueError('unsafe purge inventory')
def pairs(items):
    result = {}
    for key, value in items:
        if key in result: reject()
        result[key] = value
    return result
def read_json(path):
    with path.open('r', encoding='utf-8') as stream:
        return json.load(stream, object_pairs_hook=pairs)
def sha(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b''): result.update(data)
    return result.hexdigest()
def identity(path):
    value = path.lstat()
    if value.st_uid != 0: reject()
    return value
def ancestry(path):
    for part in (path, *path.parents):
        try: value = identity(part)
        except FileNotFoundError: continue
        if not stat.S_ISDIR(value.st_mode) or value.st_mode & 0o022: reject()
def text_lines(path):
    data = path.read_text(encoding='ascii')
    if not data: return []
    if not data.endswith('\n') or '\r' in data or '\0' in data: reject()
    return data.splitlines()
try:
    nodes = []
    for row in text_lines(state / 'nodes'):
        fields = row.split('|')
        if len(fields) != 5: reject()
        number, mode, site, config, has_unit = fields
        if (not re.fullmatch(r'[1-9][0-9]{0,9}', number) or int(number) > 2147483647
                or mode not in ('program', 'docker') or has_unit not in ('0', '1')
                or not re.fullmatch('[0-9a-f]{64}', site)
                or not re.fullmatch('[0-9a-f]{64}', config)): reject()
        if number in [item[0] for item in nodes]: reject()
        nodes.append(fields)
    roots = [base / row[0] for row in nodes]
    roots += [program / row[0] for row in nodes if row[1] == 'program']
    units = [Path('/etc/systemd/system') / ('jznode-rust-' + row[0] + '.service')
             for row in nodes if row[4] == '1']
    mounts = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        raw = line.split()[4]
        mounts.append(Path(re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), raw)))
    for root in roots:
        if any(mount == root or root in mount.parents for mount in mounts): reject()
        ancestry(root.parent)
    ancestry(Path('/etc/systemd/system'))
    if set(child.name for child in base.iterdir()) - ({row[0] for row in nodes} | {'deploy.lock'}): reject()
    receipt = state / 'files.json'
    if action == 'plan':
        entries = []
        def collect(path):
            value = identity(path)
            item = {'path': str(path), 'device': value.st_dev, 'inode': value.st_ino}
            if stat.S_ISDIR(value.st_mode):
                if stat.S_IMODE(value.st_mode) != 0o700: reject()
                item['kind'] = 'directory'
                for child in sorted(path.iterdir()): collect(child)
            elif stat.S_ISREG(value.st_mode):
                if value.st_nlink != 1 or value.st_mode & 0o022: reject()
                item.update(kind='file', digest=sha(path))
            elif stat.S_ISLNK(value.st_mode):
                if path.parent not in roots or path.parent.parent != program or path.name != 'current': reject()
                target = os.readlink(path)
                if not re.fullmatch(r'releases/[0-9a-f]{64}', target): reject()
                item.update(kind='link', target=target)
            else: reject()
            entries.append(item)
        for number, mode, site, config_hash, has_unit in nodes:
            config_dir = base / number
            if set(child.name for child in config_dir.iterdir()) - {'config.json', 'DNS.toml', 'managed', 'uninstalled', 'backups'}: reject()
            config = read_json(config_dir / 'config.json')
            if not isinstance(config, dict) or config.get('RUNTIME_DIR', '/run/jznode-rust') != '/run/jznode-rust': reject()
            if sha(config_dir / 'config.json') != config_hash: reject()
            collect(config_dir)
            node_dir = program / number
            if mode == 'program' and os.path.lexists(node_dir):
                if not stat.S_ISDIR(identity(node_dir).st_mode): reject()
                if set(child.name for child in node_dir.iterdir()) - {'current', 'releases'}: reject()
                releases = node_dir / 'releases'
                if os.path.lexists(releases):
                    if not stat.S_ISDIR(identity(releases).st_mode): reject()
                    for release in releases.iterdir():
                        if not re.fullmatch('[0-9a-f]{64}', release.name): reject()
                        if not stat.S_ISDIR(identity(release).st_mode): reject()
                        if set(child.name for child in release.iterdir()) != {'jz-node', 'ca-certificates.crt'}: reject()
                        if not stat.S_ISREG(identity(release / 'jz-node').st_mode): reject()
                        if sha(release / 'jz-node') != release.name: reject()
                collect(node_dir)
            runtime = Path('/run/jznode-rust') / number
            if os.path.lexists(runtime):
                ancestry(runtime)
                if stat.S_IMODE(identity(runtime).st_mode) != 0o700: reject()
                lock = runtime / 'control.lock'
                if not lock.is_file() or lock.is_symlink(): reject()
                value = identity(lock)
                if value.st_nlink != 1 or stat.S_IMODE(value.st_mode) != 0o600: reject()
            if has_unit == '1': collect(Path('/etc/systemd/system') / ('jznode-rust-' + number + '.service'))
        with receipt.open('x', encoding='utf-8') as stream:
            json.dump({'version': 1, 'entries': entries}, stream, separators=(',', ':'))
            stream.flush(); os.fsync(stream.fileno())
    elif action in ('check', 'delete'):
        data = read_json(receipt)
        if not isinstance(data, dict) or set(data) != {'version', 'entries'} or data['version'] != 1: reject()
        if not isinstance(data['entries'], list): reject()
        seen = set()
        for entry in data['entries']:
            if not isinstance(entry, dict): reject()
            path = Path(entry.get('path', ''))
            kind = entry.get('kind')
            required = {'path', 'kind', 'device', 'inode'}
            if kind == 'file': required.add('digest')
            elif kind == 'link': required.add('target')
            elif kind != 'directory': reject()
            if set(entry) != required or str(path) != entry['path'] or '..' in path.parts: reject()
            if path in seen or not (path in units or any(path == root or root in path.parents for root in roots)): reject()
            seen.add(path)
            if kind == 'file' and not re.fullmatch('[0-9a-f]{64}', entry['digest']): reject()
            if kind == 'link' and (path.name != 'current' or path.parent.parent != program
                                  or not re.fullmatch(r'releases/[0-9a-f]{64}', entry['target'])): reject()
            if not isinstance(entry['device'], int) or not isinstance(entry['inode'], int): reject()
            if not os.path.lexists(path): continue
            ancestry(path.parent)
            value = identity(path)
            if (value.st_dev, value.st_ino) != (entry['device'], entry['inode']): reject()
            if kind == 'directory':
                if not stat.S_ISDIR(value.st_mode) or stat.S_IMODE(value.st_mode) != 0o700: reject()
            elif kind == 'file':
                if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1 or value.st_mode & 0o022 or sha(path) != entry['digest']: reject()
            elif not stat.S_ISLNK(value.st_mode) or os.readlink(path) != entry['target']: reject()
        # The inventory order is children before their parents. Each operation
        # is rechecked and non-recursive; unexpected files prevent rmdir.
        if action == 'delete':
            for entry in data['entries']:
                path = Path(entry['path'])
                if not os.path.lexists(path): continue
                ancestry(path.parent)
                value = identity(path)
                if (value.st_dev, value.st_ino) != (entry['device'], entry['inode']): reject()
                if entry['kind'] == 'directory': path.rmdir()
                elif entry['kind'] == 'file':
                    if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1 or sha(path) != entry['digest']: reject()
                    path.unlink()
                else:
                    if not stat.S_ISLNK(value.st_mode) or os.readlink(path) != entry['target']: reject()
                    path.unlink()
    else: reject()
except (OSError, ValueError, TypeError, KeyError, UnicodeError):
    sys.exit(1)
PY
}

purge_all() {
    command -v python3 >/dev/null || fail '完整卸载需要 python3，用于严格读取配置和核验文件边界。'
    set +m
    registration_check
    private_file "$registry/register.lock" || fail '管理注册锁缺失或不安全。'
    local register_inode expected_target expected_record saved_record
    register_inode=$(inode "$registry/register.lock") || fail '注册锁身份读取失败。'
    exec {register_fd}>> "$registry/register.lock" || fail '注册锁打开失败。'
    flock -n "$register_fd" || fail '另一个管理注册操作正在进行。'
    [[ $(inode "$registry/register.lock") == "$register_inode" ]] || fail '注册锁已变化。'
    registration_check
    safe_file "$target" && private_file "$registry/managed" || fail 'SR 管理命令尚未安装。'
    expected_target=$(inode "$target") || fail 'SR 命令身份读取失败。'
    expected_record=$(inode "$registry/managed") || fail 'SR 凭据身份读取失败。'
    [[ $expected_target =~ ^[0-9]+:[0-9]+$ && $expected_record =~ ^[0-9]+:[0-9]+$ ]] || fail 'SR 管理身份无效。'
    saved_record=$(cat -- "$registry/managed") || fail '管理凭据读取失败。'
    if ! present "$base"; then mkdir -m 700 -- "$base" || fail '节点锁目录创建失败。'; fi
    private_dir "$base" || fail '节点管理目录不安全。'
    if ! present "$base/deploy.lock"; then (set -o noclobber; : > "$base/deploy.lock") || fail '节点锁创建失败。'; fi
    lock_node
    local receipt=$registry/purge retired=$registry/purge-complete stage= stage_inode= started=0 completed=0 docker_available=0 purge_cancelled=0 purge_launching=0
    local directory id item name value full_id extra node_mode node_site node_config has_unit
    local current_id current_name current_site current_node current_runtime current_traffic current_image
    local -a records=() backup_lines=() node_ids=() runtime_fds=()
    local -A collected=() known_sites=() known_modes=() known_containers=()
    finish_purge() {
        local code=$?
        trap - EXIT INT TERM
        if [[ -n $stage && -d $stage && ! -L $stage && $(inode "$stage") == "$stage_inode" ]]; then
            # A failed preflight contains only fixed-name inventory files.
            for item in nodes containers images files.json; do
                if private_file "$stage/$item"; then rm -- "$stage/$item" || :; fi
            done
            rmdir -- "$stage" 2>/dev/null || :
        fi
        if [[ $completed == 0 && $started == 1 ]]; then
            note '完整卸载未完成，SR 管理入口和卸载记录已保留；部分节点可能已经停止或删除。' >&3
            note '修复上述错误后，重新执行 SR 完整卸载 确认 继续；不会自动恢复已删除内容。' >&3
        fi
        exit "$code"
    }
    trap finish_purge EXIT
    local purge_active=$registry/purge-active command_complete=$registry/purge-command-complete purge_owner_pid=$BASHPID purge_owner_start
    local -a owner_fields=()
    IFS= read -r value < "/proc/$purge_owner_pid/stat" || fail '无法读取卸载进程身份。'
    value=${value##*) }
    read -r -a owner_fields <<< "$value"
    [[ ${#owner_fields[@]} -gt 19 && ${owner_fields[19]} =~ ^[0-9]+$ ]] || fail '卸载进程身份格式无效。'
    purge_owner_start=${owner_fields[19]}
    command_directory() {
        local -a command_record=()
        private_file "$purge_active" || return 1
        mapfile -t command_record < "$purge_active" || return 1
        [[ ${#command_record[@]} == 2 && ${command_record[0]} =~ ^\.purge-command\.[a-zA-Z0-9]{8}$ &&
           ${command_record[1]} =~ ^[0-9]+:[0-9]+$ ]] || return 1
        command_dir=$registry/${command_record[0]}
        private_dir "$command_dir" && [[ $(inode "$command_dir") == "${command_record[1]}" ]]
    }
    mark_command_cancelled() {
        local command_dir
        local -a command_record=()
        present "$purge_active" || return 0
        if ! command_directory; then
            # Renaming a proven-complete control directory is atomic. A signal
            # in the short index-cleanup window does not need to cancel it again.
            private_dir "$command_complete" && private_file "$purge_active" || return 1
            mapfile -t command_record < "$purge_active" || return 1
            [[ ${#command_record[@]} == 2 && ${command_record[0]} =~ ^\.purge-command\.[a-zA-Z0-9]{8}$ &&
               ${command_record[1]} == "$(inode "$command_complete")" ]] || return 1
            return 0
        fi
        if ! present "$command_dir/cancel"; then
            (set -o noclobber; : > "$command_dir/cancel") || return 1
        fi
        private_file "$command_dir/cancel"
    }
    cleanup_finished_command() {
        local path
        local -a command_record=()
        private_dir "$command_complete" || return 1
        shopt -s nullglob dotglob
        for path in "$command_complete"/*; do
            case ${path##*/} in ready|go|cancel|done) private_file "$path" || return 1 ;; *) return 1 ;; esac
        done
        if present "$purge_active"; then
            private_file "$purge_active" || return 1
            mapfile -t command_record < "$purge_active" || return 1
            [[ ${#command_record[@]} == 2 && ${command_record[0]} =~ ^\.purge-command\.[a-zA-Z0-9]{8}$ &&
               ${command_record[1]} == "$(inode "$command_complete")" ]] || return 1
            rm -- "$purge_active" || return 1
        fi
        for path in ready go cancel done; do
            if present "$command_complete/$path"; then rm -- "$command_complete/$path" || return 1; fi
        done
        rmdir -- "$command_complete"
    }
    cleanup_command() {
        local command_dir
        if present "$command_complete"; then cleanup_finished_command || return 1; fi
        present "$purge_active" || return 0
        command_directory || return 1
        private_file "$command_dir/done" || return 1
        mv -T -- "$command_dir" "$command_complete" || return 1
        cleanup_finished_command
    }
    cancel_purge() {
        local result=$1 command_dir deadline
        purge_cancelled=$result
        mark_command_cancelled || fail '无法确认本次子进程取消通道，已保留卸载记录。'
        # Before publication the worker cannot run a command. The launch path
        # observes this flag and cancels its handshake instead of starting work.
        [[ $purge_launching == 0 ]] || return 0
        trap '' INT TERM
        if present "$command_complete"; then cleanup_command || :; exit "$result"; fi
        if present "$purge_active"; then
            command_directory || fail '本次取消通道身份已变化。'
            deadline=$((SECONDS + 7))
            while ! private_file "$command_dir/done"; do
                (( SECONDS < deadline )) || fail '子进程取消未在期限内确认，已保留记录，请检查。'
                sleep 0.02
            done
            cleanup_command || :
        fi
        exit "$result"
    }
    trap 'cancel_purge 130' INT
    trap 'cancel_purge 143' TERM
    if present "$purge_active" || present "$command_complete"; then
        cleanup_command || fail '存在尚未完成的卸载子进程记录，未开始新操作。'
    fi
    purge_execute() {
        local command_dir command_inode command_pid result command_deadline command_stat command_budget=$1 cancel_deadline=0
        local -a ready=() command_fields=()
        purge_launching=1
        command_dir=$(mktemp -d "$registry/.purge-command.XXXXXXXX") || fail '卸载子进程目录创建失败。'
        command_inode=$(inode "$command_dir") || fail '卸载子进程目录身份读取失败。'
        builtin printf '%s\n' "${command_dir##*/}" "$command_inode" > "$command_dir/active" || fail '卸载子进程记录写入失败。'
        ! present "$purge_active" || fail '已有卸载子进程记录。'
        mv -T -- "$command_dir/active" "$purge_active" || fail '卸载子进程记录发布失败。'
        if (( purge_cancelled != 0 )); then mark_command_cancelled || fail '取消记录写入失败。'; fi
        # FD4 preserves a Python file-operation script supplied on stdin. The
        # supervisor code itself uses stdin; ordinary backend calls use /dev/null.
        python3 -I - "$command_dir" "$purge_owner_pid" "$purge_owner_start" "$@" 4<&0 <<'SUPERVISOR' &
import json, os, re, signal, subprocess, sys, time
from pathlib import Path

root = Path(sys.argv[1])
owner_pid, owner_start = int(sys.argv[2]), sys.argv[3]
budget, *command = sys.argv[4:]
cancelled = 0
child = None
group_cleaned = False
status = None
code = 1

def stat_fields(pid):
    return (Path('/proc') / str(pid) / 'stat').read_text().rpartition(') ')[2].split()
def owner_alive():
    try:
        fields = stat_fields(owner_pid)
        return fields[19] == owner_start and fields[0] != 'Z'
    except (OSError, IndexError):
        return False

def cancelled_now():
    return cancelled or (root / 'cancel').exists() or not owner_alive()
def request_cancel(signum, frame):
    global cancelled
    cancelled = 128 + signum

def publish(name, value):
    temporary = root / (name + '.tmp')
    with temporary.open('x') as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.rename(root / name)

def session_alive():
    # The unreaped session leader reserves its identity until group cleanup
    # finishes. Ignore zombies: they cannot execute or retain listening sockets.
    for path in Path('/proc').iterdir():
        if not path.name.isdecimal(): continue
        try:
            fields = stat_fields(path.name)
            if int(fields[3]) == child.pid and fields[0] != 'Z': return True
        except (OSError, ValueError, IndexError):
            continue
    return False

def terminate_group():
    global group_cleaned
    if child is None or group_cleaned: return
    try: os.killpg(child.pid, signal.SIGTERM)
    except ProcessLookupError: pass
    deadline = time.monotonic() + 1.5
    while session_alive() and time.monotonic() < deadline: time.sleep(0.01)
    if session_alive():
        try: os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError: pass
    deadline = time.monotonic() + 2
    while session_alive() and time.monotonic() < deadline: time.sleep(0.01)
    if session_alive(): raise RuntimeError('command group still alive')
    # waitid(WNOWAIT) above deliberately did not reap the leader early.
    child.wait(timeout=1)
    group_cleaned = True

try:
    if not re.fullmatch(r'[1-9][0-9]*s', budget) or not command:
        raise ValueError('invalid command budget')
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, request_cancel)
    publish('ready', str(os.getpid()) + '\n' + stat_fields(os.getpid())[19] + '\n')
    while not (root / 'go').exists() and not cancelled_now(): time.sleep(0.01)
    if cancelled_now():
        code = cancelled or 143
    else:
        child = subprocess.Popen(['/bin/bash', '-c',
            'timeout --foreground --kill-after=2s "$@"', 'srnodes-purge', budget, *command],
            stdin=4, start_new_session=True, close_fds=True)
        deadline = time.monotonic() + int(budget[:-1]) + 3
        while True:
            if cancelled_now():
                code = cancelled or 143
                break
            status = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if status is not None:
                code = status.si_status if status.si_code == os.CLD_EXITED else 128 + status.si_status
                break
            if time.monotonic() >= deadline:
                code = 124
                break
            time.sleep(0.01)
        terminate_group()
    publish('done', str(code) + '\n')
except BaseException:
    try: terminate_group()
    except BaseException: pass
    if child is None or group_cleaned:
        try: publish('done', '1\n')
        except BaseException: pass
    # A missing done receipt means cleanup was not proven. The parent keeps
    # the active record rather than claiming cancellation succeeded.
    sys.exit(1)
sys.exit(code)
SUPERVISOR
        command_pid=$!
        command_deadline=$((SECONDS + 7))
        while ! private_file "$command_dir/ready"; do
            (( SECONDS < command_deadline )) || fail '卸载子进程握手超时，已保留记录。'
            sleep 0.01
        done
        mapfile -t ready < "$command_dir/ready" || fail '卸载子进程握手读取失败。'
        [[ ${#ready[@]} == 2 && ${ready[0]} == "$command_pid" && ${ready[1]} =~ ^[0-9]+$ ]] || fail '卸载子进程握手身份无效。'
        if (( purge_cancelled != 0 )); then mark_command_cancelled || fail '取消记录写入失败。'
        else (set -o noclobber; : > "$command_dir/go") || fail '卸载子进程放行失败。'; fi
        [[ $command_budget =~ ^[1-9][0-9]*s$ ]] || fail '卸载命令超时配置无效。'
        command_deadline=$((SECONDS + ${command_budget%s} + 8))
        while ! private_file "$command_dir/done"; do
            if (( purge_cancelled != 0 && cancel_deadline == 0 )); then cancel_deadline=$((SECONDS + 7)); fi
            if (( cancel_deadline != 0 )); then (( SECONDS < cancel_deadline )) || fail '卸载子进程取消未在期限内确认。'; fi
            (( SECONDS < command_deadline )) || fail '卸载子进程未在期限内提供清理证明。'
            if ! IFS= read -r command_stat < "/proc/$command_pid/stat"; then
                if private_file "$command_dir/done"; then break; fi
                fail '卸载子进程已退出，但清理状态未确认。'
            fi
            command_stat=${command_stat##*) }
            read -r -a command_fields <<< "$command_stat"
            if [[ ${#command_fields[@]} -le 19 || ${command_fields[19]} != "${ready[1]}" || ${command_fields[0]} == Z ]]; then
                if private_file "$command_dir/done"; then break; fi
                fail '卸载子进程已结束，但清理状态未确认。'
            fi
            sleep 0.02
        done
        result=$(cat -- "$command_dir/done") || fail '卸载子进程结果读取失败。'
        [[ $result =~ ^[0-9]{1,3}$ ]] && (( 10#$result <= 255 )) || fail '卸载子进程结果无效。'
        # Completion is published only after process-group cleanup. Also wait
        # for the exact supervisor identity to exit before reaping the child.
        command_deadline=$((SECONDS + 2))
        while IFS= read -r command_stat < "/proc/$command_pid/stat"; do
            command_stat=${command_stat##*) }
            read -r -a command_fields <<< "$command_stat"
            [[ ${#command_fields[@]} -gt 19 && ${command_fields[19]} == "${ready[1]}" && ${command_fields[0]} != Z ]] || break
            (( SECONDS < command_deadline )) || fail '卸载监督进程尚未退出。'
            sleep 0.01
        done
        wait "$command_pid" 2>/dev/null || :
        if (( purge_cancelled != 0 )); then result=$purge_cancelled; fi
        cleanup_command || fail '卸载子进程清理未确认，已保留记录。'
        purge_launching=0
        (( purge_cancelled == 0 )) || exit "$purge_cancelled"
        return "$result"
    }
    purge_bounded() { purge_execute "$@" </dev/null; }
    cleanup_completed() {
        local path
        private_dir "$retired" || fail '已完成卸载记录目录不安全。'
        shopt -s nullglob dotglob
        for path in "$retired"/*; do
            case ${path##*/} in nodes|containers|images|files.json) private_file "$path" || fail '已完成卸载记录不安全。' ;; *) fail '已完成卸载记录存在未知文件。' ;; esac
        done
        for path in nodes containers images files.json; do
            if present "$retired/$path"; then rm -- "$retired/$path" || fail '已完成卸载记录清理失败，请重试。'; fi
        done
        rmdir -- "$retired" || fail '已完成卸载记录目录清理失败，请重试。'
    }
    if present "$retired"; then
        ! present "$receipt" || fail '同时存在两个卸载阶段记录，请先人工检查。'
        cleanup_completed
    fi
    if command -v docker >/dev/null; then
        [[ -S /var/run/docker.sock && ! -L /var/run/docker.sock && $(stat -c '%u' /var/run/docker.sock) == 0 ]] || fail 'Docker socket 不安全，未执行卸载。'
        purge_bounded 5s "${docker_cmd[@]}" info --format '{{.ServerVersion}}' >/dev/null || fail 'Docker 不可达，无法排除残留节点。'
        docker_available=1
    elif present /var/run/docker.sock; then fail 'Docker 客户端缺失，无法核验残留容器。'; fi
    container_snapshot() {
        purge_bounded 5s "${docker_cmd[@]}" container inspect --format '{{.Id}}|{{index .Config.Labels "io.jznode.node-id"}}|{{index .Config.Labels "io.jznode.site-sha256"}}|{{.Name}}|{{if index .Config.Labels "io.jznode.runtime"}}{{index .Config.Labels "io.jznode.runtime"}}{{else}}absent{{end}}|{{if index .Config.Labels "io.jznode.traffic-mode"}}{{index .Config.Labels "io.jznode.traffic-mode"}}{{else}}absent{{end}}|{{.Image}}' "$1"
    }
    collect_container() {
        local wanted=$1 expected_name=$2 allow_legacy=$3 actual state_value
        [[ $docker_available == 1 && $wanted =~ ^[0-9a-f]{64}$ ]] || fail '容器备份身份无效。'
        actual=$(container_snapshot "$wanted") || fail '容器身份读取失败。'
        IFS='|' read -r current_id current_node current_site current_name current_runtime current_traffic current_image extra <<< "$actual"
        [[ -z $extra && $actual != *$'\n'* && $current_id == "$wanted" && $current_node == "$node_id" &&
           $current_site == "$site_sha" && $current_image =~ ^sha256:[0-9a-f]{64}$ ]] || fail '容器备份归属不匹配。'
        [[ ( $current_runtime == rust-v1 && $current_traffic == absent ) ||
           ( $allow_legacy == 1 && $current_runtime == absent && $current_traffic == plain-v1 ) ]] || fail '容器类型不受本次卸载管理。'
        if [[ -v collected[$wanted] ]]; then
            # A failed menu11 uninstall retains its receipt after restoring the
            # same immutable container to the already verified current name.
            [[ ${collected[$wanted]} == "$actual" ]] || fail '重复备份记录的容器身份不一致。'
            return 0
        fi
        [[ $current_name == "/$expected_name" ]] || fail '容器备份名称与记录不匹配。'
        state_value=$(purge_bounded 5s "${docker_cmd[@]}" container inspect --format '{{.State.Status}}' "$wanted") || fail '容器状态读取失败。'
        [[ $state_value == running || $state_value == exited || $state_value == created ]] || fail '容器处于特殊状态，未执行卸载。'
        builtin printf '%s\n' "$actual" >> "$stage/containers" || fail '容器卸载记录写入失败。'
        collected[$wanted]=$actual
        if [[ $current_runtime == rust-v1 ]]; then
            value=$(purge_bounded 5s "${docker_cmd[@]}" image inspect --format '{{index .Config.Labels "io.jznode.runtime"}}' "$current_image") || fail '镜像归属读取失败。'
            [[ $value == rust-v1 ]] || fail 'Rust 容器镜像标签不匹配。'
            builtin printf '%s\n' "$current_image" >> "$stage/images" || fail '镜像卸载记录写入失败。'
        fi
    }
    if ! present "$receipt"; then
        stage=$(mktemp -d "$registry/.purge.XXXXXXXX") || fail '卸载预检目录创建失败。'
        stage_inode=$(inode "$stage") || fail '卸载预检目录身份读取失败。'
        for item in nodes containers images; do (set -o noclobber; : > "$stage/$item") || fail '卸载清单创建失败。'; done
        shopt -s nullglob dotglob
        for directory in "$base"/*; do
            [[ $directory == "$base/deploy.lock" ]] && continue
            id=${directory##*/}
            valid_id "$id" || fail '节点目录存在未知文件或未完成安装，未执行卸载。'
            read_node "$id"
            verify_backend
            node_ids+=("$id")
            has_unit=0
            if [[ $mode == program && $uninstalled == 0 ]]; then has_unit=1; fi
            if [[ $mode == program && $uninstalled == 1 ]]; then
                value=$(purge_bounded 5s systemctl show --property=ActiveState --value "jznode-rust-$id.service") || fail '已卸载节点状态读取失败。'
                [[ $value == inactive || $value == failed ]] || fail '已卸载节点仍有活动服务。'
                purge_bounded 5s systemctl cat "jznode-rust-$id.service" >/dev/null && fail '已卸载节点存在其他服务定义。'
            fi
            builtin printf '%s|%s|%s|%s|%s\n' "$id" "$mode" "$site_sha" "$config_sha" "$has_unit" >> "$stage/nodes" || fail '节点卸载记录写入失败。'
            if [[ $mode == docker && $uninstalled == 0 ]]; then collect_container "$container" "jznode-$id" 0; fi
            if present "$base/$id/backups"; then
                private_dir "$base/$id/backups" || fail '节点备份目录不安全。'
                for item in "$base/$id/backups"/*; do
                    name=${item##*/}
                    if [[ $name =~ ^jznode-$id-backup-[a-zA-Z0-9]{8}$ ]]; then
                        [[ $mode == docker ]] && private_file "$item" || fail '升级备份记录不安全。'
                        mapfile -t backup_lines < "$item" || fail '升级备份读取失败。'
                        [[ ${#backup_lines[@]} == 8 && ${backup_lines[0]} == jznode-rust-backup-v1 && ${backup_lines[1]} == "$id" &&
                           ${backup_lines[2]} == "$site_sha" && ${backup_lines[4]} == "jznode-$id" && ${backup_lines[5]} == "$name" &&
                           ( ${backup_lines[7]} == 0 || ${backup_lines[7]} == 1 ) ]] || fail '升级备份记录无效。'
                        collect_container "${backup_lines[3]}" "$name" 1
                    elif [[ $name =~ ^uninstall\.[a-zA-Z0-9]{8}$ ]]; then
                        private_dir "$item" && private_file "$item/state" || fail '卸载备份记录不安全。'
                        mapfile -t backup_lines < "$item/state" || fail '卸载备份读取失败。'
                        [[ ${#backup_lines[@]} == 5 && ${backup_lines[0]} == srnodes-uninstall-v1 && ${backup_lines[1]} == "$id" &&
                           ${backup_lines[2]} == "$mode" && ( ${backup_lines[3]} == 0 || ${backup_lines[3]} == 1 ) &&
                           ( ${backup_lines[4]} == 0 || ${backup_lines[4]} == 1 ) ]] || fail '卸载备份状态无效。'
                        for directory in "$item"/*; do
                            private_file "$directory" || fail '卸载备份文件不安全。'
                            case ${directory##*/} in state|previous-uninstalled|uninstalled) ;; unit|current-target) [[ $mode == program ]] || fail '卸载备份类型不匹配。' ;; container) [[ $mode == docker ]] || fail '卸载备份类型不匹配。' ;; *) fail '卸载备份存在未知文件。' ;; esac
                        done
                        if [[ $mode == docker ]]; then
                            private_file "$item/container" || fail '卸载容器记录缺失。'
                            mapfile -t backup_lines < "$item/container" || fail '卸载容器记录读取失败。'
                            [[ ${#backup_lines[@]} == 4 && ${backup_lines[1]} == "jznode-$id" && ${backup_lines[2]} == "jznode-$id-backup-$name" && ${backup_lines[3]} == unless-stopped ]] || fail '卸载容器记录无效。'
                            collect_container "${backup_lines[0]}" "${backup_lines[2]}" 0
                        else
                            private_file "$item/unit" && private_file "$item/current-target" || fail '卸载服务备份缺失。'
                            cmp -s "$item/unit" <(expected_unit) || fail '卸载服务备份已修改。'
                        fi
                    else fail '节点备份中存在未知资源，未执行卸载。'; fi
                done
            fi
            if [[ $docker_available == 1 ]]; then
                value=$(purge_bounded 5s "${docker_cmd[@]}" container ls --all --quiet --no-trunc --filter "label=io.jznode.site-sha256=$site_sha" --filter "label=io.jznode.node-id=$id") || fail '节点关联容器查询失败。'
                while IFS= read -r full_id; do
                    [[ -n $full_id ]] || continue
                    [[ $full_id =~ ^[0-9a-f]{64}$ && -v collected[$full_id] ]] || fail '存在无受管备份记录的关联容器，未执行卸载。'
                done <<< "$value"
            fi
        done
        purge_files plan "$stage" || fail '文件预检失败：配置或目录身份异常、存在未知文件/挂载，或 RUNTIME_DIR 不是默认目录。未执行卸载。'
        mv -T -- "$stage" "$receipt" || fail '卸载记录发布失败。'
        stage=
    fi
    started=1
    private_dir "$receipt" || fail '卸载记录目录不安全。'
    for item in nodes containers images files.json; do private_file "$receipt/$item" || fail '卸载记录文件缺失或不安全。'; done
    for item in "$receipt"/*; do
        case ${item##*/} in nodes|containers|images|files.json) ;; *) fail '卸载记录目录存在未知文件。' ;; esac
    done
    purge_files check "$receipt" || fail '卸载清单与现有文件不匹配，停止继续删除。'
    # Validate every persisted backend row before any mutation on a resumed run.
    while IFS='|' read -r id node_mode node_site node_config has_unit extra; do
        valid_id "$id" && [[ -z $extra && ( $node_mode == program || $node_mode == docker ) &&
           $node_site =~ ^[0-9a-f]{64}$ && $node_config =~ ^[0-9a-f]{64}$ && ( $has_unit == 0 || $has_unit == 1 ) ]] || fail '节点卸载记录无效。'
        known_sites[$id]=$node_site; known_modes[$id]=$node_mode
    done < "$receipt/nodes"
    while IFS='|' read -r full_id id node_site name current_runtime current_traffic current_image extra; do
        [[ $full_id =~ ^[0-9a-f]{64}$ && -z $extra && $node_site =~ ^[0-9a-f]{64}$ && $current_image =~ ^sha256:[0-9a-f]{64}$ ]] && valid_id "$id" || fail '容器卸载记录无效。'
        [[ $name == "/jznode-$id" || $name =~ ^/jznode-$id-backup-([a-zA-Z0-9]{8}|uninstall\.[a-zA-Z0-9]{8})$ ]] || fail '容器卸载名称无效。'
        [[ ( $current_runtime == rust-v1 && $current_traffic == absent ) || ( $current_runtime == absent && $current_traffic == plain-v1 ) ]] || fail '容器卸载类型无效。'
        [[ ${known_sites[$id]-} == "$node_site" && ${known_modes[$id]-} == docker && ! -v known_containers[$full_id] ]] || fail '容器卸载记录不属于受管节点。'
        known_containers[$full_id]=1
    done < "$receipt/containers"
    check_container_set() {
        local listing found_id found_name require_empty=${1:-0}
        if [[ $docker_available == 0 ]]; then
            [[ ! -s $receipt/containers ]] || fail '清理容器需要本地 Docker。'
            return 0
        fi
        listing=$(purge_bounded 5s "${docker_cmd[@]}" container ls --all --no-trunc --format '{{.ID}}|{{.Names}}') || fail '容器集合读取失败。'
        while IFS='|' read -r found_id found_name; do
            [[ -n $found_id ]] || continue
            [[ $found_id =~ ^[0-9a-f]{64}$ ]] || fail '容器列表身份无效。'
            for id in "${!known_sites[@]}"; do
                if [[ $found_name == "jznode-$id" || $found_name == "jznode-$id-backup-"* ]]; then
                    [[ $require_empty == 0 ]] || fail '节点容器仍存在或被重新创建，卸载未完成。'
                    [[ -v known_containers[$found_id] ]] || fail '出现新的同名节点容器，拒绝继续卸载。'
                fi
            done
        done <<< "$listing"
        for id in "${!known_sites[@]}"; do
            listing=$(purge_bounded 5s "${docker_cmd[@]}" container ls --all --quiet --no-trunc --filter "label=io.jznode.site-sha256=${known_sites[$id]}" --filter "label=io.jznode.node-id=$id") || fail '关联容器集合读取失败。'
            while IFS= read -r found_id; do
                [[ -n $found_id ]] || continue
                [[ $require_empty == 0 ]] || fail '关联容器仍存在或被重新创建，卸载未完成。'
                [[ $found_id =~ ^[0-9a-f]{64}$ && -v known_containers[$found_id] ]] || fail '出现未登记的关联容器，拒绝继续卸载。'
            done <<< "$listing"
        done
    }
    check_container_set
    # No backend is restarted on failure: this operation intentionally deletes
    # everything. Its receipt remains until all cleanup has succeeded.
    while IFS='|' read -r id node_mode node_site node_config has_unit; do
        if [[ $node_mode == program && $has_unit == 0 ]]; then
            ! present "/etc/systemd/system/jznode-rust-$id.service" || fail '原已卸载节点出现新服务定义，拒绝删除其文件。'
            if purge_bounded 5s systemctl cat "jznode-rust-$id.service" >/dev/null; then fail '原已卸载节点出现同名服务。'
            else [[ $? == 1 ]] || fail '原已卸载节点的服务状态核验失败。'; fi
            value=$(purge_bounded 5s systemctl show --property=ActiveState --value "jznode-rust-$id.service") || fail '原已卸载节点状态读取失败。'
            [[ $value == inactive || $value == failed ]] || fail '原已卸载节点存在活动服务。'
        fi
        if [[ $has_unit == 1 ]]; then
            if present "/etc/systemd/system/jznode-rust-$id.service"; then
                value=$(purge_bounded 5s systemctl show --property=FragmentPath --value "jznode-rust-$id.service") || fail '服务定义路径读取失败。'
                [[ $value == "/etc/systemd/system/jznode-rust-$id.service" ]] || fail '服务定义路径发生变化。'
                value=$(purge_bounded 5s systemctl show --property=DropInPaths --value "jznode-rust-$id.service") || fail '服务覆盖定义读取失败。'
                [[ -z $value ]] || fail '服务新增了未受管覆盖定义。'
                purge_bounded 60s systemctl stop "jznode-rust-$id.service" >/dev/null || fail '节点服务停止失败。'
            else
                if purge_bounded 5s systemctl cat "jznode-rust-$id.service" >/dev/null; then fail '原服务已删除，但存在其他同名定义。'
                else [[ $? == 1 ]] || fail '同名服务核验失败。'; fi
            fi
            value=$(purge_bounded 5s systemctl show --property=ActiveState --value "jznode-rust-$id.service") || fail '节点停止状态读取失败。'
            [[ $value == inactive || $value == failed ]] || fail '节点尚未停止。'
            if present "/etc/systemd/system/jznode-rust-$id.service"; then
                value=$(purge_bounded 5s systemctl show --property=MainPID --value "jznode-rust-$id.service") || fail '节点进程状态读取失败。'
                [[ $value == 0 ]] || fail '节点主进程仍存在。'
                purge_bounded 10s systemctl disable "jznode-rust-$id.service" >/dev/null || fail '节点自启动关闭失败。'
            fi
        fi
        if present "/run/jznode-rust/$id"; then
            private_dir "/run/jznode-rust/$id" && private_file "/run/jznode-rust/$id/control.lock" || fail '节点运行锁不安全。'
            local runtime_inode runtime_fd
            runtime_inode=$(inode "/run/jznode-rust/$id/control.lock") || fail '节点运行锁身份读取失败。'
            exec {runtime_fd}< "/run/jznode-rust/$id/control.lock" || fail '节点运行锁打开失败。'
            flock -n "$runtime_fd" || fail '仍有节点进程持有运行锁，未删除其文件。'
            [[ $(inode "/run/jznode-rust/$id/control.lock") == "$runtime_inode" ]] || fail '节点运行锁发生变化。'
            runtime_fds+=("$runtime_fd")
        fi
    done < "$receipt/nodes"
    container_present() {
        local listing found_id found_name
        listing=$(purge_bounded 5s "${docker_cmd[@]}" container ls --all --no-trunc --format '{{.ID}}|{{.Names}}') || fail '容器列表读取失败。'
        while IFS='|' read -r found_id found_name; do [[ $found_id != "$1" ]] || return 0; done <<< "$listing"
        return 1
    }
    while IFS= read -r value; do
        [[ -n $value ]] || continue
        [[ $docker_available == 1 ]] || fail '清理容器需要本地 Docker。'
        full_id=${value%%|*}
        if container_present "$full_id"; then
            [[ $(container_snapshot "$full_id") == "$value" ]] || fail '容器身份发生变化，拒绝删除。'
            purge_bounded 10s "${docker_cmd[@]}" update --restart=no "$full_id" >/dev/null || fail '容器自启动关闭失败。'
            purge_bounded 60s "${docker_cmd[@]}" stop --time 45 "$full_id" >/dev/null || fail '容器停止失败。'
            item=$(purge_bounded 5s "${docker_cmd[@]}" container inspect --format '{{.State.Status}}' "$full_id") || fail '容器停止状态读取失败。'
            [[ $item == exited || $item == created ]] || fail '容器尚未停止。'
            [[ $(container_snapshot "$full_id") == "$value" ]] || fail '容器删除前身份发生变化。'
            purge_bounded 15s "${docker_cmd[@]}" container rm "$full_id" >/dev/null || fail '容器删除失败。'
            if container_present "$full_id"; then fail '容器仍存在，清理未完成。'; fi
        fi
    done < "$receipt/containers"
    check_container_set 1
    while IFS= read -r current_image; do
        [[ $current_image =~ ^sha256:[0-9a-f]{64}$ ]] || fail '镜像卸载记录无效。'
        value=$(purge_bounded 5s "${docker_cmd[@]}" image ls --quiet --no-trunc) || fail '镜像列表读取失败。'
        local image_found=0 image_used=0
        while IFS= read -r item; do [[ $item != "$current_image" ]] || image_found=1; done <<< "$value"
        [[ $image_found == 1 ]] || continue
        [[ $(purge_bounded 5s "${docker_cmd[@]}" image inspect --format '{{index .Config.Labels "io.jznode.runtime"}}' "$current_image") == rust-v1 ]] || fail '镜像归属发生变化。'
        value=$(purge_bounded 5s "${docker_cmd[@]}" container ls --all --quiet --no-trunc) || fail '镜像引用列表读取失败。'
        while IFS= read -r full_id; do
            [[ -n $full_id ]] || continue
            [[ $full_id =~ ^[0-9a-f]{64}$ ]] || fail '镜像引用容器身份无效。'
            item=$(purge_bounded 5s "${docker_cmd[@]}" container inspect --format '{{.Image}}' "$full_id") || fail '镜像引用读取失败。'
            [[ $item != "$current_image" ]] || image_used=1
        done <<< "$value"
        if [[ $image_used == 1 ]]; then note '共享镜像仍被其他容器使用，已保留。'
        else purge_bounded 15s "${docker_cmd[@]}" image rm "$current_image" >/dev/null || fail '专用镜像删除失败。'; fi
    done < "$receipt/images"
    purge_files delete "$receipt" || fail '节点文件清理失败；已完成部分不会回滚，剩余文件保留供重试。'
    if command -v systemctl >/dev/null; then purge_bounded 10s systemctl daemon-reload >/dev/null || fail '服务定义刷新失败。'; fi
    check_container_set 1
    # Empty shared roots contain no business data; never recurse through them.
    for directory in /opt/jznode-rust/nodes /opt/jznode-rust; do
        if present "$directory"; then private_dir "$directory" || fail '程序根目录权限发生变化。'; rmdir -- "$directory" 2>/dev/null || :; fi
    done
    value=$(inode "$target") || fail 'SR 命令身份复核失败。'
    item=$(inode "$registry/managed") || fail 'SR 凭据身份复核失败。'
    [[ $value == "$expected_target" && $item == "$expected_record" ]] || fail 'SR 管理身份发生变化，保留命令。'
    mv -T -- "$receipt" "$retired" || fail '已完成卸载记录归档失败，SR 命令已保留。'
    cleanup_completed
    started=0
    # Finish the two-file registration commit without a catchable signal
    # leaving the command present but its ownership receipt missing.
    trap '' INT TERM
    rm -- "$registry/managed" || fail '管理凭据删除失败，SR 命令已保留。'
    if ! rm -- "$target"; then
        (set -o noclobber; builtin printf '%s\n' "$saved_record" > "$registry/managed") || fail 'SR 命令移除失败且凭据恢复失败，请使用官方部署入口重新安装管理脚本。'
        fail 'SR 命令移除失败，管理凭据已恢复。'
    fi
    completed=1
    note '完整卸载完成：全部受管节点已停止，节点程序、配置、备份及 SR 管理命令已删除。'
    note '保留并发安全锁及运行目录、系统共享 journal、共享或旧后端镜像，以及无清单的历史下载包。'
    exit 0
}
list_nodes() (
    if ! present "$base"; then note '尚未安装受管节点。'; return 0; fi
    lock_node
    local directory id found=0
    for directory in "$base"/*; do
        id=${directory##*/}
        valid_id "$id" || continue
        found=1
        (
            read_node "$id"
            if marked_uninstalled; then
                verify_backend
                if [[ $uninstalled == 1 ]]; then note "节点 $node_id  已卸载，配置已保留"; return 0; fi
            fi
            if [[ $mode == program ]]; then note "节点 $node_id  独立程序"; else note "节点 $node_id  Docker 容器"; fi
        ) || note "节点 $id：配置或管理身份校验失败。"
    done
    [[ $found == 1 ]] || note '尚未安装受管节点。'
)
display_state() {
    case $state in
        active|running) builtin printf '%s' '运行中' ;;
        inactive|exited|created) builtin printf '%s' '已停止' ;;
        failed|dead) builtin printf '%s' '运行失败' ;;
        activating) builtin printf '%s' '启动中' ;;
        deactivating|removing) builtin printf '%s' '停止中' ;;
        restarting) builtin printf '%s' '重启中' ;;
        reloading|refreshing) builtin printf '%s' '刷新中' ;;
        paused) builtin printf '%s' '已暂停' ;;
        maintenance) builtin printf '%s' '维护中' ;;
        *) builtin printf '%s' '未知' ;;
    esac
}
display_enabled() {
    local policy code
    if [[ $mode == program ]]; then
        if bounded 2s systemctl is-enabled --quiet "$unit"; then builtin printf '%s' '是'
        else code=$?; if [[ $code == 1 ]]; then builtin printf '%s' '否'; else builtin printf '%s' '未知'; fi; fi
    else
        policy=$(bounded 2s "${docker_cmd[@]}" container inspect --format '{{.HostConfig.RestartPolicy.Name}}' "$container") || { builtin printf '%s' '未知'; return; }
        case $policy in unless-stopped|always) builtin printf '%s' '是' ;; no|on-failure) builtin printf '%s' '否' ;; *) builtin printf '%s' '未知' ;; esac
    fi
}
runtime_version() {
    local value
    [[ $uninstalled == 0 ]] || { builtin printf '%s' '已卸载'; return; }
    if [[ $mode == program ]]; then
        value=$(bounded 2s "$node_dir/current/jz-node" --version) || return 1
    else
        read_state 2
        [[ $state == running ]] || { builtin printf '%s' '未运行，暂不可读取'; return; }
        value=$(bounded 2s "${docker_cmd[@]}" exec "$container" /usr/local/bin/jz-node --version) || return 1
    fi
    # Exact output protocol from rust-runtime/src/main.rs; unexpected output is
    # never echoed to the terminal, including control bytes or private content.
    [[ $value =~ ^JZ-Speed-Cloud-Node/([0-9]+\.[0-9]+\.[0-9]+)$ ]] || return 1
    builtin printf '%s' "${BASH_REMATCH[1]}"
}
node_version() (
    lock_node
    read_node "$1"
    verify_backend
    runtime_version
)
node_details() (
    local query_deadline=$((SECONDS + 5)) mode_name version enabled label
    lock_node
    read_node "$1"
    verify_backend
    if [[ $mode == program ]]; then mode_name=独立程序; else mode_name='Docker 容器'; fi
    if [[ $uninstalled == 1 ]]; then label='已卸载，配置已保留'; enabled=否
    else read_state 2; label=$(display_state); enabled=$(display_enabled); fi
    version=$(runtime_version) || version=未知
    note "节点 $node_id | $mode_name | $label | 自启动：$enabled"
    note "当前已安装程序版本：$version"
    note "配置位置：$config"
)
node_overview() (
    local directory id count=0 mode_name label enabled state=
    if ! present "$base"; then note '  尚未安装节点，可选择7、8或9添加。'; return; fi
    lock_node
    for directory in "$base"/*; do
        id=${directory##*/}
        valid_id "$id" || continue
        if (( count >= 8 || SECONDS >= query_deadline )); then
            note '  其余节点或状态尚未读取，请用1查看完整列表、用2查看所选节点。'
            break
        fi
        count=$((count + 1))
        (
            read_node "$id"
            verify_backend
            if [[ $mode == program ]]; then mode_name=独立程序; else mode_name=Docker; fi
            if [[ $uninstalled == 1 ]]; then label='已卸载'; enabled=否
            else read_state 2; label=$(display_state); enabled=$(display_enabled); fi
            if [[ $state == active || $state == running ]] && [[ $uninstalled == 0 ]]; then
                paint '32' "  $node_id  [$mode_name]  [$label]  [自启：$enabled]"
            else paint '33' "  $node_id  [$mode_name]  [$label]  [自启：$enabled]"; fi
            note "       $config"
        ) 3>/dev/null || paint '33' "  $id  [状态未知：身份校验或状态读取失败]"
    done
    (( count > 0 )) || note '  暂无可显示的节点；选择1查看列表。'
)
render_menu() {
    local snapshot= snapshot_code=0 version=未知 overview=
    # The real GNU timeout bounds the entire read-only subprocess, including
    # filesystem metadata, hashing and lock lifetime, not just backend calls.
    if snapshot=$(command timeout --kill-after=1s 3s /bin/bash "$source_path" --menu-snapshot "$selected" </dev/null 2>/dev/null 3>/dev/null); then
        snapshot_code=0
    else snapshot_code=$?; fi
    if [[ $snapshot == *$'\n'* ]]; then
        version=${snapshot%%$'\n'*}
        overview=${snapshot#*$'\n'}
    elif [[ -n $snapshot ]]; then version=$snapshot; fi
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || $version == 未知 || $version == 已卸载 ||
       $version == '未运行，暂不可读取' || $version == 尚未选择 ]] || version=未知
    note ''
    paint '1;36' "SRnodes 节点管理  [管理脚本 $manager_version]"
    note '------------------------------------------------'
    if [[ -n $selected ]]; then
        note "当前节点：$selected  |  已安装程序：$version"
    else note '当前节点：尚未选择'; fi
    note ''
    paint '36' '节点管理'
    note '  1. 查看节点列表 / 选择节点'
    note '  2. 查看节点状态与详情'
    note '  3. 启动节点'
    note '  4. 停止节点'
    note '  5. 重启节点'
    note '  6. 查看最近日志'
    note ''
    paint '36' '安装与更新'
    note '  7. 新增独立程序节点'
    note '  8. 新增 Docker 节点'
    note '  9. 批量添加节点'
    note '  10. 更新程序'
    note ''
    paint '36' '卸载与退出'
    note '  11. 卸载当前节点（保留配置和日志）'
    note '  12. 完整卸载所有节点和 SR'
    note '  0. 退出'
    note ''
    paint '36' '节点概览'
    if [[ -n $overview ]]; then note "$overview"; fi
    if [[ $snapshot_code != 0 ]]; then
        paint '33' '  部分状态未知：查询超时或失败，未完成的节点请稍后查看详情。'
    elif [[ -z $overview ]]; then paint '33' '  状态暂不可读取，请稍后查看节点详情。'; fi
    note '------------------------------------------------'
}
details_with_timeout() {
    local code
    if command timeout --kill-after=1s 5s /bin/bash "$source_path" --node-details "$1" </dev/null; then return 0
    else code=$?; fi
    if [[ $code == 124 || $code == 137 ]]; then note '节点详情读取超时，状态未知。'; fi
    return "$code"
}

download_deploy_worker() {
    local requested_mode=$1 requested_node=${2-} requested_action=${3-} stage stage_inode script code
    local deploy_pid= cancelled=0
    [[ $requested_mode == program || $requested_mode == docker ]] || fail '部署模式无效。'
    [[ -z $requested_action || ( ( $requested_action == batch || $requested_action == all ) && -z $requested_node ) ]] || fail '部署操作无效。'
    [[ -z $requested_node ]] || valid_id "$requested_node" || fail '节点 ID 无效。'
    command -v curl >/dev/null || fail '缺少 curl，无法下载部署入口。'
    safe_chain /root || fail 'root 私有目录权限不安全。'
    stage=$(mktemp -d /root/srnodes-manager.XXXXXXXX) || fail '下载临时目录创建失败。'
    stage_inode=$(inode "$stage")
    cleanup_download() {
        if [[ -d $stage && ! -L $stage && $(inode "$stage") == "$stage_inode" ]]; then rm -rf --one-file-system -- "$stage"; fi
    }
    trap cleanup_download EXIT
    trap 'cancelled=130; [[ -z $deploy_pid ]] || kill -TERM "$deploy_pid" 2>/dev/null || :' INT
    trap 'cancelled=143; [[ -z $deploy_pid ]] || kill -TERM "$deploy_pid" 2>/dev/null || :' TERM
    run_deploy_child() {
        "$@" <&0 &
        deploy_pid=$!
        if (( cancelled != 0 )); then kill -TERM "$deploy_pid" 2>/dev/null || :; fi
        if wait "$deploy_pid"; then code=0; else code=$?; fi
        if (( cancelled != 0 )); then
            trap '' INT TERM
            wait "$deploy_pid" 2>/dev/null || :
            exit "$cancelled"
        fi
        deploy_pid=
        return "$code"
    }
    script=$stage/deploy.sh
    local -a options=(--disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https'
        --disallow-username-in-url --max-redirs 5 --connect-timeout 15 --max-time 60 --max-filesize 131072 --output "$script")
    note '正在下载官方部署入口……'
    if ! run_deploy_child curl "${options[@]}" --url https://raw.githubusercontent.com/ydali950-design/SRnodes/refs/heads/main/deploy.sh </dev/null; then
        (( cancelled == 0 )) || exit "$cancelled"
        note '主下载入口不可用，正在尝试官方备用入口……'
        run_deploy_child curl "${options[@]}" --header 'Accept: application/vnd.github.raw+json' --url 'https://api.github.com/repos/ydali950-design/SRnodes/contents/deploy.sh?ref=main' </dev/null || fail '两个下载入口均失败，未执行安装。'
    fi
    private_file "$script" && [[ -s $script ]] && /bin/bash -n "$script" || fail '下载的部署脚本无效，未执行安装。'
    (( cancelled == 0 )) || exit "$cancelled"
    local -a arguments=("$requested_mode")
    if [[ -n $requested_node ]]; then
        # This subshell closes the validation lock before invoking the installer.
        (lock_node; read_node "$requested_node"; [[ $mode == "$requested_mode" ]] || fail '节点部署模式已变化。'; verify_backend) || fail '更新前节点身份复核失败。'
        arguments+=(--node-id "$requested_node")
    elif [[ $requested_action == batch ]]; then
        arguments+=(--batch-add)
    elif [[ $requested_action == all ]]; then
        registration_check
        arguments=(--update-all)
    fi
    (( cancelled == 0 )) || exit "$cancelled"
    if run_deploy_child /bin/bash "$script" "${arguments[@]}" 2>&3; then code=0; else code=$?; fi
    [[ $code != 130 && $code != 143 ]] || exit "$code"
    if [[ $code != 0 ]]; then
        case $requested_action in
            batch) fail '批量添加未全部完成，请查看上方结果。' ;;
            all) fail '全部节点与管理脚本更新未完成，请查看上方结果。' ;;
            *) fail '节点安装或更新未完成，请查看上方原因。' ;;
        esac
    fi
    if [[ $requested_action == all || -n $requested_node ]]; then registration_check; fi
    # Exit inside the function so EXIT cleanup can still read its local state.
    exit 0
}

menu_deploy() {
    local child= code=0 cancelled=0
    trap 'cancelled=130; [[ -z $child ]] || kill -TERM "$child" 2>/dev/null || :' INT
    trap 'cancelled=143; [[ -z $child ]] || kill -TERM "$child" 2>/dev/null || :' TERM
    # Background the brace-bodied worker itself: an extra subshell function body
    # would put another shell between $! and the traps that forward cancellation.
    download_deploy_worker "$@" <&0 &
    child=$!
    if (( cancelled != 0 )); then kill -TERM "$child" 2>/dev/null || :; fi
    if wait "$child"; then code=0; else code=$?; fi
    if (( cancelled != 0 )); then
        trap '' INT TERM
        wait "$child" 2>/dev/null || :
        exit "$cancelled"
    fi
    trap - INT TERM
    [[ $code != 130 && $code != 143 ]] || exit "$code"
    return "$code"
}

update_all_bundle() {
    local bundle=$1 file actual capability record directory id index code=0
    local child= cancelled=0 summary_enabled=0
    local -a update_ids=() update_modes=() update_digests=() succeeded=() failed=() skipped=() pending=()
    local -A checksums=() completed=()
    # Only the checked bootstrap's sibling bundle can be consumed. Reject
    # symlinks, hardlinks and writable ancestors before executing any file.
    [[ $bundle == "$(dirname -- "$source_path")/jznode-rust-bundle" ]] &&
        private_dir "$(dirname -- "$source_path")" && safe_file "$source_path" && private_dir "$bundle" \
        || fail '批量更新安装包路径或权限不安全。'
    for file in jz-node ca-certificates.crt SHA256SUMS install.sh configured-install.sh Dockerfile .dockerignore README.md BUILD.md; do
        safe_file "$bundle/$file" || fail '批量更新安装包文件不安全或缺失。'
    done
    while IFS= read -r record || [[ -n $record ]]; do
        [[ $record =~ ^([0-9a-f]{64})\ \ (jz-node|ca-certificates.crt|install.sh|Dockerfile|\.dockerignore)$ ]] \
            || fail '批量更新安装包校验清单无效。'
        file=${BASH_REMATCH[2]}
        [[ ! -v checksums[$file] ]] || fail '批量更新安装包校验清单重复。'
        checksums[$file]=${BASH_REMATCH[1]}
    done < "$bundle/SHA256SUMS"
    [[ ${#checksums[@]} == 5 ]] || fail '批量更新安装包校验清单不完整。'
    for file in "${!checksums[@]}"; do
        actual=$(digest "$bundle/$file") || fail '批量更新安装包摘要读取失败。'
        [[ $actual == "${checksums[$file]}" ]] || fail '批量更新安装包校验失败。'
    done
    update_summary() {
        local label item
        local -a values=()
        pending=()
        for item in "${update_ids[@]}"; do [[ -v completed[$item] ]] || pending+=("$item"); done
        note '========== 批量更新结果 =========='
        for label in 成功 失败 跳过 未执行; do
            case $label in
                成功) values=("${succeeded[@]}") ;; 失败) values=("${failed[@]}") ;;
                跳过) values=("${skipped[@]}") ;; 未执行) values=("${pending[@]}") ;;
            esac
            builtin printf '%s（%s）：' "$label" "${#values[@]}"
            if (( ${#values[@]} )); then builtin printf ' %s' "${values[@]}"; note ''; else note '无'; fi
        done
    }
    finish_update() {
        local result=$?
        trap - EXIT
        if [[ $summary_enabled == 1 ]]; then update_summary; fi
        exit "$result"
    }
    trap finish_update EXIT
    trap 'cancelled=130; [[ -z $child ]] || kill -TERM "$child" 2>/dev/null || :' INT
    trap 'cancelled=143; [[ -z $child ]] || kill -TERM "$child" 2>/dev/null || :' TERM
    run_update_child() {
        (( cancelled == 0 )) || exit "$cancelled"
        "$@" </dev/null &
        child=$!
        if (( cancelled != 0 )); then kill -TERM "$child" 2>/dev/null || :; fi
        if wait "$child"; then code=0; else code=$?; fi
        if (( cancelled != 0 )); then
            trap '' INT TERM
            wait "$child" 2>/dev/null || :
            code=$cancelled
        fi
        child=
        return "$code"
    }
    if present "$base"; then
        lock_node
        for directory in "$base"/*; do
            present "$directory/managed" || continue
            id=${directory##*/}
            valid_id "$id" || fail '受管节点目录 ID 无效，未执行更新。'
            update_ids+=("$id")
        done
        summary_enabled=1
        for id in "${update_ids[@]}"; do
            if record=$(read_node "$id"; actual=$(digest "$base/$id/managed") || fail '节点管理摘要读取失败。'; builtin printf '%s|%s' "$mode" "$actual") &&
                [[ $record =~ ^(program|docker)\|[0-9a-f]{64}$ ]]; then
                update_modes+=("${record%%|*}"); update_digests+=("${record#*|}")
            else
                failed+=("$id"); completed[$id]=1
                fail "节点 $id 的配置或管理身份校验失败，未执行任何节点更新。"
            fi
        done
        # The installer acquires this same lock and checks the exact snapshot.
        exec {node_lock_fd}>&-
    fi
    summary_enabled=1
    (( cancelled == 0 )) || exit "$cancelled"
    if (( ${#update_ids[@]} == 0 )); then note '没有已安装的受管节点，本次仅更新 SR 管理程序。'; exit 0; fi
    # Query before changing any node. Old release installers must never receive
    # the new update flag or silently reinstall stopped nodes.
    capability=$(mktemp "$(dirname -- "$source_path")/.update-capability.XXXXXXXX") || fail '更新能力检查暂存失败。'
    if run_update_child /bin/bash "$bundle/install.sh" --supports-update-existing > "$capability" 2>&3; then code=0; else code=$?; fi
    if ! cmp -s "$capability" <(builtin printf '%s\n' srnodes-update-existing-v1); then code=1; fi
    rm -- "$capability" || fail '更新能力检查清理失败。'
    (( cancelled == 0 )) || exit "$cancelled"
    [[ $code == 0 ]] \
        || fail '安装包不支持保留节点状态的批量更新，尚未修改节点；请等待支持此功能的官方发布版。'
    for index in "${!update_ids[@]}"; do
        id=${update_ids[index]}
        (( cancelled == 0 )) || exit "$cancelled"
        note "正在更新节点 $id（$((index + 1))/${#update_ids[@]}）……"
        if run_update_child /bin/bash "$bundle/install.sh" "${update_modes[index]}" --node-id "$id" \
            --update-existing "${update_digests[index]}" 2>&3; then code=0; else code=$?; fi
        completed[$id]=1
        case $code in
            0) succeeded+=("$id") ;;
            20) skipped+=("$id") ;;
            *) failed+=("$id"); note '更新已停止，后续节点未执行；已成功节点保留更新结果。'; exit "$code" ;;
        esac
        (( cancelled == 0 )) || exit "$cancelled"
    done
    exit 0
}

if [[ $# == 2 && $1 == --update-all-bundle ]]; then update_all_bundle "$2"; fi
if [[ $# == 2 && ( $1 == --menu-snapshot || $1 == --node-details ) ]]; then
    # These internal branches only read managed state. Ignoring TERM keeps the
    # whole query subtree alive until GNU timeout's final KILL if any descendant
    # refuses termination; it cannot outlive the bounded query while holding a
    # lock. Installation and other mutating actions never use this signal rule.
    if [[ $1 == --node-details ]]; then node_details "$2"; exit $?; fi
    [[ -z $2 ]] || valid_id "$2" || fail '节点 ID 无效。'
    query_deadline=$((SECONDS + 3))
    snapshot_version=尚未选择
    if [[ -n $2 ]]; then snapshot_version=$(node_version "$2" 3>/dev/null) || snapshot_version=未知; fi
    note "$snapshot_version"
    node_overview 3>/dev/null || note '  状态暂不可读取，请稍后查看节点详情。'
    exit 0
fi
if (( $# > 0 )); then
    if [[ $# == 3 && $1 == 卸载节点 && $3 == 确认 ]]; then uninstall_node "$2"; exit $?; fi
    if [[ $# == 2 && $1 == 卸载管理命令 && $2 == 确认 ]]; then uninstall_manager; exit $?; fi
    if [[ $# == 2 && $1 == 完整卸载 && $2 == 确认 ]]; then purge_all; exit $?; fi
    if [[ $# == 1 && $1 == 列表 ]]; then list_nodes; exit $?; fi
    if [[ $# == 2 ]]; then
        if [[ $1 == 详情 ]]; then details_with_timeout "$2"; exit $?; fi
        case $1 in 状态|启动|停止|重启|日志) node_action "$1" "$2"; exit $? ;; esac
    fi
    fail '命令无效，请输入 SR --help 查看中文帮助。'
fi
[[ -t 0 && -t 1 ]] || fail '交互菜单需要终端；自动化操作请使用 SR --help 中的中文子命令。'
menu_cancel_reader() {
    # Kill only the named, live Bash job. Never signal a saved PID after reuse.
    builtin kill -KILL -- '%coproc SRNODES_INPUT_READER ' >/dev/null 2>&1 || :
}
menu_field_reader() {
    local start= value= ack=
    export -n start value ack
    trap - EXIT ERR INT TERM
    IFS= read -r start && [[ $start == start ]] || return 1
    # Preserve UTF-8 and Tab under LC_ALL=C instead of silently turning an
    # invalid confirmation into the empty answer that selects the default.
    bind 'set input-meta on' && bind 'set convert-meta off' &&
        bind 'set output-meta on' && bind '"\C-i": self-insert' || return 1
    builtin printf '%s\n' "$input_prompt" >&"$input_tty_fd"
    IFS= read -e -r -n "$((input_limit + 1))" -p '> ' value \
        <&"$input_tty_fd" 2>&"$input_tty_fd" || return 1
    builtin printf '%s\0' "$value" || return 1
    IFS= read -r ack && [[ $ack == ack ]] || return 1
}
menu_read() {
    local input_prompt=$1 input_limit=${3:-4096} input_tty_fd= input_state= old_traps=
    local input_cancel=0 input_pid= input_read_fd= input_write_fd=
    local value= read_ok=0 wait_code=1 restore_code=0
    export -n value "$2"
    command -v stty >/dev/null || fail '缺少终端管理命令 stty。'
    exec {input_tty_fd}<> /dev/tty || fail '无法打开交互终端。'
    if ! input_state=$(stty -g <&"$input_tty_fd") || [[ -z $input_state ]]; then
        exec {input_tty_fd}>&-
        fail '无法读取终端设置。'
    fi
    old_traps=$(trap -p INT TERM PIPE)
    trap 'input_cancel=130; menu_cancel_reader' INT
    trap 'input_cancel=143; menu_cancel_reader' TERM
    # A cancelled helper can close its pipe before the acknowledgement write.
    trap '' PIPE
    # Readline runs in a read-only child. The parent's signal trap immediately
    # cancels that job, closing the pipe and releasing the parent's plain read.
    coproc SRNODES_INPUT_READER { menu_field_reader; }
    input_pid=$!
    if (( input_cancel == 0 )) && exec {input_read_fd}<&"${SRNODES_INPUT_READER[0]-}" &&
       (( input_cancel == 0 )) && exec {input_write_fd}>&"${SRNODES_INPUT_READER[1]-}"; then
        if (( input_cancel == 0 )); then
            builtin printf 'start\n' >&"$input_write_fd" || { (( input_cancel != 0 )) || input_cancel=1; }
        fi
        if (( input_cancel == 0 )) && IFS= read -r -d '' value <&"$input_read_fd"; then read_ok=1; fi
        if (( input_cancel == 0 && read_ok == 1 )); then
            builtin printf 'ack\n' >&"$input_write_fd" || { (( input_cancel != 0 )) || input_cancel=1; }
        fi
    else (( input_cancel != 0 )) || input_cancel=1; fi
    if (( input_cancel != 0 || read_ok == 0 )); then menu_cancel_reader; fi
    if [[ -n $input_write_fd ]]; then exec {input_write_fd}>&-; input_write_fd=; fi
    if [[ -n $input_read_fd ]]; then exec {input_read_fd}<&-; input_read_fd=; fi
    if wait "$input_pid"; then wait_code=0; else wait_code=$?; fi
    if (( input_cancel != 0 )); then menu_cancel_reader; wait "$input_pid" 2>/dev/null || :; fi
    stty "$input_state" <&"$input_tty_fd" || restore_code=1
    exec {input_tty_fd}>&-
    trap - INT TERM PIPE
    [[ -z $old_traps ]] || builtin eval "$old_traps"
    (( input_cancel == 0 )) || exit "$input_cancel"
    (( restore_code == 0 )) || fail '终端设置恢复失败，操作未执行。'
    (( read_ok == 1 && wait_code == 0 )) || return 1
    (( ${#value} <= input_limit )) || fail '输入过长，操作未执行。'
    builtin printf -v "$2" '%s' "$value"
}
menu_confirm() {
    local answer
    while true; do
        menu_read "$1 [Y/n]（回车执行）：" answer 64 || { note ''; exit 0; }
        case $answer in
            ''|[Yy]|[Yy][Ee][Ss]) return 0 ;;
            [Nn]|[Nn][Oo]) return 1 ;;
            *) note '请输入 Y 或 N；直接回车执行。' ;;
        esac
    done
}
selected=
while true; do
    render_menu
    menu_read '请输入选项：' choice || { note ''; note '已退出 SR 管理菜单。'; exit 0; }
    case $choice in
        0) note '已退出 SR 管理菜单。'; exit 0 ;;
        1)
            if ! list_nodes; then continue; fi
            menu_read '请输入节点 ID（直接回车取消）：' input || { note ''; exit 0; }
            [[ -n $input ]] || continue
            if (lock_node; read_node "$input"; verify_backend); then selected=$input; note "已选择节点 $selected。"; fi ;;
        2|3|4|5|6|11)
            [[ -n $selected ]] || { note '请先选择节点。'; continue; }
            case $choice in 2) action=状态 ;; 3) action=启动 ;; 4) action=停止 ;; 5) action=重启 ;; 6) action=日志 ;; 11) action=卸载 ;; esac
            if [[ $choice == 4 || $choice == 5 || $choice == 11 ]]; then
                menu_confirm "是否${action}节点 $selected？" || { note '操作已取消。'; continue; }
            fi
            if [[ $choice == 11 ]]; then uninstall_node "$selected" || :
            elif [[ $choice == 2 ]]; then
                details_with_timeout "$selected" || :
                node_action "$action" "$selected" || :
            else node_action "$action" "$selected" || :; fi ;;
        7) menu_deploy program || : ;;
        8) menu_deploy docker || : ;;
        10)
            paint '36' '更新程序'
            note "当前管理脚本：$manager_version"
            update_action=
            if [[ -n $selected ]]; then
                selected_mode=$(lock_node; read_node "$selected"; verify_backend; builtin printf '%s' "$mode") || continue
                details_with_timeout "$selected" || note '当前详情暂不可读取，实际状态请稍后复核。'
                note "本次更新节点 $selected 和 SR 管理程序。"
                note '更新后会启动当前节点并启用自启动；配置保留，其他节点不变。'
            else
                selected_mode=program; update_action=all
                note '当前未选择节点，本次更新全部已安装的受管节点，最后更新 SR 管理程序。'
                note '保留各节点的运行/停止、自启动或重启策略以及配置；已卸载节点跳过。'
                note '任何节点失败或取消立即停止后续更新；已成功节点不回滚。'
            fi
            note '目标版本：官方当前发布版（由官方部署入口提供）。'
            menu_confirm '是否开始更新？' || { note '操作已取消。'; continue; }
            if menu_deploy "$selected_mode" "$selected" "$update_action"; then
                note '程序更新完成。请重新输入 SR 打开新版本菜单。'
                exit 0
            fi ;;
        9)
            menu_read '请选择部署模式：1. 独立程序  2. Docker（直接回车取消）：' input || { note ''; exit 0; }
            case $input in
                1) menu_deploy program '' batch || : ;;
                2) menu_deploy docker '' batch || : ;;
                '') note '操作已取消。' ;;
                *) note '部署模式无效，未执行安装。' ;;
            esac ;;
        12)
            note '将停止所有受管节点，并删除节点程序、配置、备份和 SR 管理命令，无法恢复。'
            note '并发安全锁及运行目录、系统共享日志、共享或旧后端镜像、无清单的历史下载包不会删除。'
            menu_confirm '是否完整卸载所有节点和 SR？' || { note '操作已取消。'; continue; }
            if purge_all; then exit 0; fi ;;
        *) note '选项无效，请输入菜单中的数字。' ;;
    esac
done
