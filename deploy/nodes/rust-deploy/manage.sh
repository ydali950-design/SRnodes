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
manager_version=v0.1.6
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
    note '  12. 卸载 SR 管理命令（保留运行中的节点）'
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
            note '仅卸载 SR 管理命令，运行中的节点保持不变。'
            menu_confirm '是否卸载 SR 管理命令？' || { note '操作已取消。'; continue; }
            if uninstall_manager; then exit 0; fi ;;
        *) note '选项无效，请输入菜单中的数字。' ;;
    esac
done
