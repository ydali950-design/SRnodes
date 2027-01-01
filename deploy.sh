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
        '用法：bash deploy.sh（无参数默认独立程序/systemd 部署）' \
        '       bash deploy.sh --install-manager（只安装 SR 中文管理命令）' \
        '       bash deploy.sh --update-all（更新全部已安装节点，保留状态，最后更新 SR）' \
        '       bash deploy.sh --save-profile /root/srnodes-deploy-profile（保存固定站点和密钥）' \
        '       bash deploy.sh program|docker [--version v0.1.8] [--node-id ID]' \
        '       bash deploy.sh program|docker --profile /root/srnodes-deploy-profile' \
        '       bash deploy.sh program|docker --api-url HTTPS地址 --api-key API密钥 [--batch-add]' \
        '       bash deploy.sh program|docker --batch-add（交互批量添加，最多100个节点）' \
        '       [--replace-legacy] [--bind-ipv4 IP] [--bind-ipv6 IP|off]' \
        '       [--proxy-protocol off|auto|required]（省略时默认 auto）' \
        '       [--outbound-preference ipv4|ipv6]（省略时默认 ipv4，另一族顺序备用）' \
        '首次安装会依次询问站点地址、API 密钥（输入可见）和节点 ID，也支持三行私有标准输入。' \
        '指定 --profile 后复用 root 私有凭据文件，只询问节点 ID；--batch-add 只询问节点列表。' \
        '直接传入 --api-url 和 --api-key 时，只询问节点 ID 或列表；密钥会出现在本次命令参数中。' \
        '需要 root、Linux amd64 和 curl 7.61+，无需登录 GitHub。'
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
safe_private_file() {
    local uid mode links
    [[ -f $1 && ! -L $1 ]] || return 1
    read -r uid mode links < <(stat -c '%u %a %h' -- "$1")
    [[ $uid == 0 && $mode == 600 && $links == 1 ]] || return 1
    safe_directory "$(dirname -- "$1")"
}
valid_profile_path() {
    [[ $1 == /* && $1 != *[[:cntrl:]]* && $1 != */ && $1 != */. && $1 != */.. ]]
}

if [[ $# == 1 && $1 == --help ]]; then usage; exit 0; fi
[[ ${BASH_VERSINFO[0]} -gt 4 || ( ${BASH_VERSINFO[0]} == 4 && ${BASH_VERSINFO[1]} -ge 3 ) ]] || fail '需要 Bash 4.3 或更新版本。'
manager_only=0 update_all=0 save_profile=0 profile_path=
if [[ $# -ge 1 && $1 == --save-profile ]]; then
    [[ $# == 2 ]] || fail '保存凭据用法：bash deploy.sh --save-profile 绝对路径'
    valid_profile_path "$2" || fail '凭据文件路径必须是无控制字符的绝对路径。'
    save_profile=1 profile_path=$2
    shift 2
fi
if [[ $# == 1 && $1 == --install-manager ]]; then manager_only=1; shift; fi
if [[ $# == 1 && $1 == --update-all ]]; then update_all=1; shift; fi
mode=${1-program}
if (( save_profile == 1 )); then
    [[ $# == 0 ]] || fail '保存凭据时不能附加部署参数。'
    mode=profile
else
    [[ $mode == program || $mode == docker ]] || fail '部署模式无效，请用 --help 查看中文说明。'
fi
if (( $# > 0 )); then shift; fi
version=v0.1.8
requested_id= version_seen=0 replace_seen=0 batch_add=0
api_url_seen=0 api_key_seen=0
input_site= input_key=
export -n input_site input_key
settings_count=0
declare -A setting_seen=()
install_args=("$mode")
while (( $# )); do
    case $1 in
        --api-url)
            [[ $# -ge 2 && $api_url_seen == 0 ]] || fail 'API地址参数缺少值或重复。'
            input_site=$2; api_url_seen=1; shift 2 ;;
        --api-key)
            [[ $# -ge 2 && $api_key_seen == 0 ]] || fail 'API密钥参数缺少值或重复。'
            input_key=$2; api_key_seen=1; shift 2 ;;
        --profile)
            [[ $save_profile == 0 && $# -ge 2 && -z $profile_path ]] || fail '部署参数无效。'
            valid_profile_path "$2" || fail '凭据文件路径必须是无控制字符的绝对路径。'
            profile_path=$2; shift 2 ;;
        --batch-add)
            [[ $batch_add == 0 ]] || fail '部署参数无效。'
            batch_add=1; shift ;;
        --version)
            [[ $# -ge 2 && $version_seen == 0 && $2 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail '部署参数无效。'
            version=$2; version_seen=1; shift 2 ;;
        --node-id)
            [[ $# -ge 2 && -z $requested_id ]] && valid_id "$2" || fail '部署参数无效。'
            requested_id=$2; install_args+=("$1" "$2"); shift 2 ;;
        --replace-legacy)
            [[ $mode == docker && $replace_seen == 0 ]] || fail '部署参数无效。'
            replace_seen=1; install_args+=("$1"); shift ;;
        --bind-ipv4|--bind-ipv6|--proxy-protocol|--outbound-preference)
            [[ $# -ge 2 && -n $2 && ! -v setting_seen[$1] ]] || fail '部署参数无效。'
            [[ $1 != --outbound-preference || $2 == ipv4 || $2 == ipv6 ]] || fail '出站首选项仅接受 ipv4 或 ipv6。'
            setting_seen[$1]=1; settings_count=$((settings_count + 1)); install_args+=("$1" "$2"); shift 2 ;;
        *) fail '部署参数无效，请用 --help 查看中文说明。' ;;
    esac
done
[[ $api_url_seen == "$api_key_seen" ]] || fail '--api-url 和 --api-key 必须同时提供。'
[[ $api_url_seen == 0 || ( -z $profile_path && -z $requested_id && $manager_only == 0 && $update_all == 0 && $save_profile == 0 ) ]] || fail '直接API参数不能与凭据文件、已有节点更新或管理操作组合。'
[[ $api_url_seen == 0 || ( -t 0 && -t 1 ) ]] || fail '直接API参数需要交互终端输入节点编号；非交互部署请使用三行私有标准输入。'
[[ -z $requested_id || $settings_count == 0 ]] || fail '--node-id 仅复用已有配置，不能同时修改监听、PROXY protocol 或出站首选设置。'
[[ $batch_add == 0 || ( -z $requested_id && $version_seen == 0 && $replace_seen == 0 && $settings_count == 0 ) ]] || fail '--batch-add 使用当前发布的默认设置，不能与版本、更新、替换、监听或出站首选参数组合。'
[[ $save_profile == 1 || -z $profile_path || ( $manager_only == 0 && $update_all == 0 ) ]] || fail '--profile 只用于新增节点，不能与管理命令或批量更新组合。'
[[ $save_profile == 1 || -z $profile_path || $batch_add == 1 || -z $requested_id ]] || fail '--profile 不能与已有节点的 --node-id 更新组合。'
[[ -z $profile_path || $batch_add == 1 || ( -t 0 && -t 1 ) ]] || fail '--profile 单节点流程需要交互终端；非交互部署请继续使用三行私有标准输入。'
[[ $EUID == 0 ]] || fail '请使用 root 运行。'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail '仅支持 Linux amd64。'
[[ $save_profile == 1 || $batch_add == 0 || ( -t 0 && -t 1 ) ]] || fail '批量添加需要交互终端。'
for utility in stat dirname; do
    command -v "$utility" >/dev/null || fail "缺少部署依赖：$utility。"
done
if (( save_profile == 0 )); then
for utility in curl mktemp mkdir chmod sha256sum tar awk; do
    command -v "$utility" >/dev/null || fail "缺少部署依赖：$utility。"
done
fi
if [[ $batch_add == 1 || ( $manager_only == 0 && $update_all == 0 && -z $requested_id && -t 0 ) ]]; then
    command -v stty >/dev/null || fail '缺少部署依赖：stty。'
fi
safe_directory /root || fail 'root 私有目录权限不安全。'

update_child= update_cancelled=0
forward_update_signal() {
    update_cancelled=$1
    [[ -z $update_child ]] || kill -TERM "$update_child" 2>/dev/null || :
}
bootstrap_step() {
    if [[ $update_all == 0 ]]; then "$@"; return $?; fi
    local code
    (( update_cancelled == 0 )) || exit "$update_cancelled"
    "$@" <&0 &
    update_child=$!
    if (( update_cancelled != 0 )); then kill -TERM "$update_child" 2>/dev/null || :; fi
    if wait "$update_child"; then code=0; else code=$?; fi
    if (( update_cancelled != 0 )); then
        trap '' INT TERM
        wait "$update_child" 2>/dev/null || :
        exit "$update_cancelled"
    fi
    update_child=
    return "$code"
}
if [[ $update_all == 1 ]]; then
    trap 'forward_update_signal 130' INT
    trap 'forward_update_signal 143' TERM
fi

# Batch state contains only node IDs and status. Credentials remain unexported
# shell variables and are sent to the existing installer exclusively on stdin.
batch_ids=() batch_success=() batch_failed=() batch_skipped=()
batch_next=0 batch_cancelled=0 batch_summary_enabled=0
input_tty_state= profile_tmp_dir=
input_node= input_nodes=
export -n input_site input_key input_node input_nodes
batch_summary() {
    local label item
    local -a values=()
    builtin printf '\n%s\n' '========== 批量添加结果 ==========' >&3
    for label in 成功 失败 跳过 未执行; do
        case $label in
            成功) values=("${batch_success[@]}") ;;
            失败) values=("${batch_failed[@]}") ;;
            跳过) values=("${batch_skipped[@]}") ;;
            未执行) values=("${batch_ids[@]:batch_next}") ;;
        esac
        builtin printf '%s（%s）：' "$label" "${#values[@]}" >&3
        if (( ${#values[@]} )); then
            for item in "${values[@]}"; do builtin printf ' %s' "$item" >&3; done
            builtin printf '\n' >&3
        else builtin printf '%s\n' '无' >&3; fi
    done
}
restore_input_terminal() {
    [[ -n $input_tty_state ]] || return 0
    stty "$input_tty_state" <&"$tty_fd" || return 1
}
deployment_finish() {
    local code=$?
    trap - EXIT
    unset input_site input_key input_node input_nodes
    if [[ -n $profile_tmp_dir ]]; then
        rm -f -- "$profile_tmp_dir/profile" || code=1
        rmdir -- "$profile_tmp_dir" || code=1
    fi
    if ! restore_input_terminal; then
        builtin printf '%s\n' '终端设置恢复失败，请重新打开终端。' >&3
        [[ $code != 0 ]] || code=1
    fi
    if [[ $batch_summary_enabled == 1 ]]; then batch_summary; fi
    exit "$code"
}
trap deployment_finish EXIT
prepare_terminal_input() {
    # Preserve UTF-8 bytes under LC_ALL=C and keep literal tabs in credentials
    # or invalid node lists instead of invoking Readline filename completion.
    bind 'set input-meta on' && bind 'set convert-meta off' &&
        bind 'set output-meta on' && bind '"\C-i": self-insert' \
        || fail '无法设置终端行编辑，未执行安装。'
}
cancel_terminal_reader() {
    # Address this Bash job, never a raw PID that may have been reused.
    builtin kill -KILL -- '%coproc SRNODES_INPUT_READER ' >/dev/null 2>&1 || :
}
terminal_read() {
    local prompt=$2 limit=${3-4096}
    local reader_value= reader_pid= reader_read_fd= reader_write_fd=
    local reader_cancel=0 reader_read_ok=0 reader_wait_code=1 reader_restore_ok=1
    local saved_int= saved_term= saved_pipe=
    local -n input_value=$1
    export -n input_value reader_value
    input_value=
    saved_int=$(trap -p INT); saved_term=$(trap -p TERM); saved_pipe=$(trap -p PIPE)
    # Readline can defer a signal received just after displaying its prompt.
    # Keep it in a read-only helper; cancellation closes the parent's pipe read.
    trap 'reader_cancel=130; cancel_terminal_reader' INT
    trap 'reader_cancel=143; cancel_terminal_reader' TERM
    trap '' PIPE
    coproc SRNODES_INPUT_READER {
        local reader_start= reader_text= reader_ack=
        export -n reader_start reader_text reader_ack
        trap - EXIT ERR INT TERM
        IFS= read -r reader_start && [[ $reader_start == start ]] || exit 1
        prepare_terminal_input
        # Keep Chinese text outside the horizontally scrolled Readline prompt.
        builtin printf '%s\n' "$prompt" >&"$tty_fd"
        IFS= read -e -r -n "$((limit + 1))" -p '> ' reader_text <&"$tty_fd" 2>&"$tty_fd" || exit 1
        builtin printf '%s\0' "$reader_text" || exit 1
        IFS= read -r reader_ack && [[ $reader_ack == ack ]] || exit 1
    }
    reader_pid=$!
    # The start/ack handshake keeps the descriptors and job identity available
    # until the parent has captured the input or cancelled it.
    if (( reader_cancel == 0 )) && exec {reader_read_fd}<&"${SRNODES_INPUT_READER[0]-}" &&
       (( reader_cancel == 0 )) && exec {reader_write_fd}>&"${SRNODES_INPUT_READER[1]-}"; then
        if (( reader_cancel == 0 )); then
            builtin printf 'start\n' >&"$reader_write_fd" || { (( reader_cancel != 0 )) || reader_cancel=1; }
        fi
        if (( reader_cancel == 0 )) && IFS= read -r -d '' reader_value <&"$reader_read_fd"; then reader_read_ok=1; fi
        if (( reader_cancel == 0 && reader_read_ok == 1 )); then
            builtin printf 'ack\n' >&"$reader_write_fd" || { (( reader_cancel != 0 )) || reader_cancel=1; }
        fi
    else (( reader_cancel != 0 )) || reader_cancel=1; fi
    if (( reader_cancel != 0 || reader_read_ok == 0 )); then cancel_terminal_reader; fi
    if [[ -n $reader_write_fd ]]; then exec {reader_write_fd}>&-; reader_write_fd=; fi
    if [[ -n $reader_read_fd ]]; then exec {reader_read_fd}<&-; reader_read_fd=; fi
    if wait "$reader_pid"; then reader_wait_code=0; else reader_wait_code=$?; fi
    if (( reader_cancel != 0 )); then cancel_terminal_reader; wait "$reader_pid" 2>/dev/null || :; fi
    restore_input_terminal || reader_restore_ok=0
    if [[ -n $saved_pipe ]]; then builtin eval "$saved_pipe"; else trap - PIPE; fi
    if [[ -n $saved_int ]]; then builtin eval "$saved_int"; else trap - INT; fi
    if [[ -n $saved_term ]]; then builtin eval "$saved_term"; else trap - TERM; fi
    (( reader_restore_ok == 1 )) || fail '无法恢复终端设置，未执行安装。'
    (( reader_cancel == 0 )) || exit "$reader_cancel"
    (( reader_read_ok == 1 && reader_wait_code == 0 )) || fail '输入已取消，未执行安装。'
    [[ ${#reader_value} -le $limit ]] || fail "单项输入不得超过${limit}字节，未执行安装。"
    input_value=$reader_value
}
load_profile() {
    local line name value profile_data= profile_size profile_identity seen_url=0 seen_token=0
    export -n line name value profile_data
    [[ -n $profile_path && -f $profile_path ]] || fail '固定凭据文件不存在。'
    safe_private_file "$profile_path" || fail '固定凭据文件必须是 root 所有、权限0600的普通文件。'
    profile_size=$(stat -c '%s' -- "$profile_path")
    profile_identity=$(stat -c '%d:%i:%s:%y:%z' -- "$profile_path")
    [[ $profile_size -le 16384 ]] || fail '固定凭据文件过大。'
    # A NUL or the read bound is invalid; only EOF terminates a valid profile.
    if IFS= read -r -d '' -n 16385 profile_data < "$profile_path"; then
        fail '固定凭据文件格式无效或过大。'
    fi
    [[ -n $profile_data ]] || fail '固定凭据文件为空。'
    [[ ${#profile_data} == "$profile_size" && $(stat -c '%d:%i:%s:%y:%z' -- "$profile_path") == "$profile_identity" ]] || fail '固定凭据文件读取不完整或发生变化。'
    profile_data=${profile_data%$'\n'}
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line == *=* ]] || fail '固定凭据文件格式无效。'
        name=${line%%=*}; value=${line#*=}
        [[ -n $value && ${#value} -le 4096 && $value != *[[:cntrl:]]* ]] || fail '固定凭据值为空、过长或含控制字符。'
        case $name in
            WEBAPI_URL)
                (( seen_url == 0 )) || fail '固定凭据文件包含重复的 WEBAPI_URL。'
                input_site=$value; seen_url=1 ;;
            WEBAPI_TOKEN)
                (( seen_token == 0 )) || fail '固定凭据文件包含重复的 WEBAPI_TOKEN。'
                input_key=$value; seen_token=1 ;;
            *) fail '固定凭据文件包含不允许的字段。' ;;
        esac
    done <<< "$profile_data"
    (( seen_url == 1 && seen_token == 1 )) || fail '固定凭据文件必须同时包含 WEBAPI_URL 和 WEBAPI_TOKEN。'
    validate_profile_values
}
validate_profile_values() {
    [[ -n $input_key && ${#input_key} -le 4096 && $input_key != *[[:cntrl:]]* &&
       $input_site == https://?* && ${#input_site} -le 4096 && $input_site != *[[:space:][:cntrl:]]* ]] \
        || fail '站点地址必须是非空HTTPS地址，凭据不能为空、超过4096字节或含控制字符。'
}
save_profile_interactive() {
    local profile_dir profile_before=absent
    [[ -t 0 && -t 1 ]] || fail '保存固定凭据需要交互终端。'
    profile_dir=$(dirname -- "$profile_path")
    [[ -d $profile_dir && ! -L $profile_dir ]] || fail '凭据文件所在目录必须预先创建且不能是软链接。'
    safe_directory "$profile_dir" || fail '凭据文件所在目录必须由 root 拥有且不可被其他用户写入。'
    if [[ -e $profile_path || -L $profile_path ]]; then
        safe_private_file "$profile_path" || fail '已有凭据文件不是 root 所有、0600普通文件，拒绝覆盖。'
        # Never replace an unrelated private file such as a node config or key.
        load_profile
        input_site= input_key=
        profile_before=$(stat -c '%d:%i:%s:%y:%z' -- "$profile_path")
    fi
    exec {tty_fd}<> /dev/tty || fail '无法打开交互终端。'
    input_tty_state=$(stty -g <&"$tty_fd") || fail '无法读取终端设置。'
    terminal_read input_site '请输入固定站点 HTTPS 地址：'
    [[ -n $input_site ]] || fail '站点地址不能为空。'
    stty echo <&"$tty_fd" || fail '无法开启终端回显。'
    terminal_read input_key '请输入固定 API 密钥（输入可见）：'
    restore_input_terminal || fail '无法恢复终端设置。'
    input_tty_state=
    exec {tty_fd}>&-
    validate_profile_values
    trap 'exit 130' INT
    trap 'exit 143' TERM
    profile_tmp_dir=$(mktemp -d "$profile_dir/.srnodes-profile.XXXXXXXX") || fail '无法创建固定凭据临时目录。'
    builtin printf 'WEBAPI_URL=%s\nWEBAPI_TOKEN=%s\n' "$input_site" "$input_key" > "$profile_tmp_dir/profile" || fail '固定凭据写入失败。'
    safe_private_file "$profile_tmp_dir/profile" || fail '固定凭据临时文件权限不安全。'
    safe_directory "$profile_dir" || fail '凭据目录权限发生变化。'
    if [[ $profile_before == absent ]]; then
        # Atomic no-replace publication avoids overwriting a concurrent save.
        ln -T -- "$profile_tmp_dir/profile" "$profile_path" || fail '凭据文件已存在或发布失败，未覆盖。'
        rm -- "$profile_tmp_dir/profile"
    else
        safe_private_file "$profile_path" && [[ $(stat -c '%d:%i:%s:%y:%z' -- "$profile_path") == "$profile_before" ]] || fail '原凭据文件发生变化，未覆盖。'
        mv -T -- "$profile_tmp_dir/profile" "$profile_path" || fail '固定凭据替换失败。'
    fi
    unset input_site input_key
    builtin printf '%s\n' '固定部署凭据已保存。文件仅供 root 读取，执行时不会写入命令参数或环境变量。' >&3
}
if (( save_profile == 1 )); then
    safe_directory /root || fail 'root 私有目录权限不安全。'
    for utility in stat dirname mktemp mkdir chmod mv rm rmdir ln stty; do
        command -v "$utility" >/dev/null || fail "缺少保存凭据依赖：$utility。"
    done
    save_profile_interactive
    exit 0
fi
if [[ -n $profile_path ]]; then
    load_profile
elif [[ $api_url_seen == 1 ]]; then
    validate_profile_values
fi
if [[ $batch_add == 1 ]]; then
    trap 'exit 130' INT
    trap 'exit 143' TERM
    exec {tty_fd}<> /dev/tty || fail '无法打开交互终端。'
    input_tty_state=$(stty -g <&"$tty_fd") || fail '无法读取终端设置，未执行安装。'
    [[ -n $input_tty_state ]] || fail '终端设置为空，未执行安装。'
    if [[ -z $profile_path && $api_url_seen == 0 ]]; then
        terminal_read input_site '请输入站点 HTTPS 地址：'
        [[ -n $input_site ]] || { builtin printf '%s\n' '操作已取消。' >&3; exit 0; }
        stty echo <&"$tty_fd" || fail '无法开启终端回显，未执行安装。'
        terminal_read input_key '请输入 API 密钥（输入可见）：'
        restore_input_terminal || fail '无法恢复终端设置，未执行安装。'
        [[ -n $input_key ]] || { builtin printf '%s\n' '操作已取消。' >&3; exit 0; }
    fi
    terminal_read input_nodes '请输入节点 ID 列表（空格或英文逗号分隔，最多100个）：'
    [[ -n $input_nodes ]] || { builtin printf '%s\n' '操作已取消。' >&3; exit 0; }
    declare -A batch_seen=()
    IFS=' ' read -r -a batch_parts <<< "${input_nodes//,/ }"
    for input_node in "${batch_parts[@]}"; do
        valid_id "$input_node" || fail '节点 ID 列表无效：请填写1至2147483647之间的整数，不使用前导零或区间。'
        if [[ ! -v batch_seen[$input_node] ]]; then
            (( ${#batch_ids[@]} < 100 )) || fail '每批最多100个不同节点，未执行安装。'
            batch_seen[$input_node]=1; batch_ids+=("$input_node")
        fi
    done
    (( ${#batch_ids[@]} )) || fail '节点 ID 列表不能为空，未执行安装。'
    unset input_nodes input_node batch_parts batch_seen
    batch_summary_enabled=1
    builtin printf '将按 %s 模式依次添加 %s 个节点，已有节点跳过。\n节点 ID：' "$mode" "${#batch_ids[@]}" >&"$tty_fd"
    builtin printf ' %s' "${batch_ids[@]}" >&"$tty_fd"
    builtin printf '\n' >&"$tty_fd"
    while true; do
        terminal_read confirmation '是否开始添加节点？[Y/n]（回车执行）：' 64
        case $confirmation in
            ''|[Yy]|[Yy][Ee][Ss]) break ;;
            [Nn]|[Nn][Oo]) builtin printf '%s\n' '操作已取消。' >&3; exit 0 ;;
            *) builtin printf '%s\n' '请输入 y 或 n，直接回车执行。' >&"$tty_fd" ;;
        esac
    done
    restore_input_terminal || fail '无法恢复终端设置，未执行安装。'
    input_tty_state=
    exec {tty_fd}>&-
fi
cache=/root/srnodes-releases
if [[ ! -e $cache && ! -L $cache ]]; then mkdir -m 700 -- "$cache" || fail '无法创建私有下载目录。'; fi
safe_directory "$cache" && [[ $(stat -c '%a' -- "$cache") == 700 ]] || fail '私有下载目录权限不安全。'
stage=$(mktemp -d "$cache/release-$version.XXXXXXXX") || fail '无法创建私有下载目录。'
trap 'unset input_site input_key input_node input_nodes; fail "部署失败，私有下载文件已保留。"' ERR
if [[ $batch_add == 0 && $update_all == 0 ]]; then
    trap 'unset input_site input_key input_node; fail "部署中断，私有下载文件已保留。"' INT TERM
fi

# Pin the management script independently of the unchanged runtime release.
manager_commit=3d9d8595e6e33a0003ec3acbc452ea60d0fe4435
manager_sha256=4ab2933242a388b9e384b0eb4548cdb48c0c3351fc0675ffbf4f225c9cbbb37c
manager_raw=https://raw.githubusercontent.com/ydali950-design/SRnodes/$manager_commit/deploy/nodes/rust-deploy/manage.sh
manager_api=https://api.github.com/repos/ydali950-design/SRnodes/contents/deploy/nodes/rust-deploy/manage.sh?ref=$manager_commit
manager_curl=(curl --disable --fail --silent --show-error --location
    --proto '=https' --proto-redir '=https' --disallow-username-in-url
    --max-redirs 5 --connect-timeout 15 --max-time 60 --max-filesize 131072)
builtin printf '%s\n' '正在下载并校验 SR 中文管理命令……' >&3
if ! bootstrap_step "${manager_curl[@]}" --output "$stage/manage.sh" --url "$manager_raw" </dev/null >/dev/null; then
    builtin printf '%s\n' '主下载入口不可用，正在尝试 GitHub 官方备用入口……' >&3
    bootstrap_step "${manager_curl[@]}" --header 'Accept: application/vnd.github.raw+json' \
        --output "$stage/manage.sh" --url "$manager_api" </dev/null >/dev/null \
        || fail 'SR 管理命令下载失败，尚未安装节点。'
fi
[[ -f $stage/manage.sh && ! -L $stage/manage.sh && $(stat -c '%u:%h' -- "$stage/manage.sh") == 0:1 && $(stat -c '%s' -- "$stage/manage.sh") -le 131072 ]] || fail 'SR 管理脚本文件不安全。'
chmod 600 -- "$stage/manage.sh"
manager_actual=$(sha256sum -- "$stage/manage.sh")
[[ ${manager_actual%% *} == "$manager_sha256" ]] || fail 'SR 管理脚本校验失败，尚未安装节点。'
/bin/bash -n "$stage/manage.sh" || fail 'SR 管理脚本语法校验失败。'
bootstrap_step /bin/bash "$stage/manage.sh" --check-register 2>&3 || fail 'SR 注册路径检查失败，尚未安装节点。'
if [[ $manager_only == 1 ]]; then
    /bin/bash "$stage/manage.sh" --register 2>&3 || fail 'SR 管理命令注册失败，节点配置未修改。'
    trap - ERR INT TERM
    builtin printf '%s\n' '中文管理命令已就绪，请输入 SR 打开菜单。' >&3
    exit 0
fi

builtin printf '安装包版本：%s\n' "$version" >&3
archive=jz-node-linux-amd64.tar.gz
release_url=https://github.com/ydali950-design/SRnodes/releases/download/$version
# Disable curlrc before all other options. No netrc, authentication option or
# GitHub token is used; redirects remain HTTPS and cannot contain a username.
for file in "$archive" "$archive.sha256"; do
    download_limit=134217728
    if [[ $file == "$archive.sha256" ]]; then download_limit=256; fi
    bootstrap_step curl --disable --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --disallow-username-in-url \
        --max-redirs 5 --connect-timeout 15 --max-time 180 \
        --max-filesize "$download_limit" \
        --output "$stage/$file" --url "$release_url/$file" </dev/null >/dev/null \
        || fail '安装包下载失败，请检查 HTTPS 网络和发布版本；尚未安装节点。'
done
for file in "$archive" "$archive.sha256"; do
    [[ -f $stage/$file && ! -L $stage/$file && $(stat -c '%u:%h' -- "$stage/$file") == 0:1 ]] || fail '下载的安装包文件不安全。'
    chmod 600 -- "$stage/$file"
done
[[ $(stat -c '%s' -- "$stage/$archive") -le 134217728 && $(stat -c '%s' -- "$stage/$archive.sha256") -le 256 ]] || fail '下载文件大小超出限制。'
mapfile -t checksums < "$stage/$archive.sha256"
[[ ${#checksums[@]} == 1 && ${checksums[0]} =~ ^[0-9a-f]{64}\ \ jz-node-linux-amd64\.tar\.gz$ ]] || fail '安装包摘要清单无效。'
(cd -- "$stage"; sha256sum --check --strict "$archive.sha256" >/dev/null) || fail '安装包摘要不匹配，尚未安装节点。'

# Validate exact names and regular-file types, then stream each fixed member.
# No archive path, owner, symlink, hardlink or mode is applied to the filesystem.
bundle_name=jznode-rust-bundle
files=(jz-node ca-certificates.crt SHA256SUMS install.sh configured-install.sh Dockerfile .dockerignore README.md BUILD.md)
declare -A expected=(["$bundle_name/"]=1)
for file in "${files[@]}"; do expected["$bundle_name/$file"]=1; done
tar -tzf "$stage/$archive" > "$stage/members.txt" || fail '无法读取安装归档。'
member_count=0
while IFS= read -r member || [[ -n $member ]]; do
    case $member in
        "$bundle_name/"|"$bundle_name/jz-node"|"$bundle_name/ca-certificates.crt"|"$bundle_name/SHA256SUMS"|"$bundle_name/install.sh"|"$bundle_name/configured-install.sh"|"$bundle_name/Dockerfile"|"$bundle_name/.dockerignore"|"$bundle_name/README.md"|"$bundle_name/BUILD.md") ;;
        *) fail '安装归档包含未允许的文件。' ;;
    esac
    [[ -v expected[$member] && ${expected[$member]} == 1 ]] || fail '安装归档包含未允许或重复的文件。'
    expected[$member]=0
    ((member_count+=1))
done < "$stage/members.txt"
[[ $member_count == 10 ]] || fail '安装归档不完整。'
tar --numeric-owner -tvzf "$stage/$archive" > "$stage/member-types.txt" || fail '无法检查安装归档。'
awk '
    substr($1,1,1)=="d" { directories++; if ($NF!="jznode-rust-bundle/") bad=1; next }
    substr($1,1,1)!="-" { bad=1 }
    $3 !~ /^[0-9]+$/ || $3 > 134217728 { bad=1 }
    { files++; total+=$3 }
    END { exit (bad || directories!=1 || files!=9 || total>268435456) }
' "$stage/member-types.txt" || fail '安装归档中的文件类型或大小不受支持。'
bundle=$stage/$bundle_name
mkdir -m 700 -- "$bundle"
for file in "${files[@]}"; do
    tar -xOzf "$stage/$archive" -- "$bundle_name/$file" > "$bundle/$file" || fail '无法解出必需的安装文件。'
    chmod 600 -- "$bundle/$file"
done
chmod 700 -- "$bundle/jz-node"

run_batch() {
    local code=0 result=0 node
    trap 'batch_cancelled=130' INT
    trap 'batch_cancelled=143' TERM
    for node in "${batch_ids[@]}"; do
        (( batch_cancelled == 0 )) || break
        builtin printf '\n正在添加节点 %s（%s/%s）……\n' "$node" "$((batch_next + 1))" "${#batch_ids[@]}" >&3
        if builtin printf '%s\n' "$input_site" "$input_key" "$node" | /bin/bash "$bundle/install.sh" "$mode" --create-only 2>&3; then code=0
        else code=$?; fi
        batch_next=$((batch_next + 1))
        case $code in
            0) batch_success+=("$node") ;;
            20) batch_skipped+=("$node") ;;
            130|143) batch_failed+=("$node"); batch_cancelled=$code ;;
            *) batch_failed+=("$node"); result=1 ;;
        esac
        (( batch_cancelled == 0 )) || break
    done
    unset input_site input_key
    if (( batch_cancelled != 0 )); then
        builtin printf '%s\n' '批量添加已中断，后续节点未执行。' >&3
        return "$batch_cancelled"
    fi
    if /bin/bash "$stage/manage.sh" --register 2>&3; then code=0; else code=$?; fi
    (( batch_cancelled == 0 )) || return "$batch_cancelled"
    [[ $code != 130 && $code != 143 ]] || return "$code"
    [[ $code == 0 ]] || { builtin printf '%s\n' '节点处理结束，但 SR 管理命令注册失败；请用 --install-manager 重试。' >&3; return 1; }
    builtin printf '%s\n' '批量添加结束。输入 SR 可打开中文管理菜单。' >&3
    return "$result"
}
if [[ $update_all == 1 ]]; then
    if bootstrap_step /bin/bash "$stage/manage.sh" --update-all-bundle "$bundle" 2>&3; then update_result=0
    else update_result=$?; fi
    (( update_cancelled == 0 )) || exit "$update_cancelled"
    [[ $update_result == 0 ]] || exit "$update_result"
    bootstrap_step /bin/bash "$stage/manage.sh" --register 2>&3 \
        || fail '节点处理结束，但 SR 管理命令注册失败；请用 --install-manager 单独重试。'
    (( update_cancelled == 0 )) || exit "$update_cancelled"
    trap - ERR INT TERM
    builtin printf '%s\n' '全部节点处理及 SR 管理程序更新完成。请重新输入 SR。' >&3
    builtin printf '安装文件保留于：%s\n' "$stage" >&3
    exit 0
fi
if [[ $batch_add == 1 ]]; then
    if run_batch; then batch_result=0; else batch_result=$?; fi
    exit "$batch_result"
fi

if [[ -z $requested_id && -t 0 ]]; then
    exec {tty_fd}<> /dev/tty || fail '无法打开交互终端，请通过私有标准输入提供三行配置。'
    input_tty_state=$(stty -g <&"$tty_fd") || fail '无法读取终端设置，未执行安装。'
    [[ -n $input_tty_state ]] || fail '终端设置为空，未执行安装。'
    input_node=
    export -n input_site input_key input_node
    if [[ -z $profile_path && $api_url_seen == 0 ]]; then
        terminal_read input_site '请输入站点 HTTPS 地址：'
        stty echo <&"$tty_fd" || fail '无法开启终端回显，未执行安装。'
        terminal_read input_key '请输入 API 密钥（输入可见）：'
        restore_input_terminal || fail '无法恢复终端设置，未执行安装。'
    fi
    terminal_read input_node '请输入节点 ID：'
    restore_input_terminal || fail '无法恢复终端设置，未执行安装。'
    input_tty_state=
    exec {tty_fd}>&-
    builtin printf '%s\n' "$input_site" "$input_key" "$input_node" | /bin/bash "$bundle/install.sh" "${install_args[@]}" 2>&3
    unset input_site input_key input_node
else
    /bin/bash "$bundle/install.sh" "${install_args[@]}" 2>&3
fi
trap - ERR INT TERM
/bin/bash "$stage/manage.sh" --register 2>&3 || fail '节点安装成功，但 SR 管理命令注册失败；请用 --install-manager 单独重试。'
builtin printf '%s\n' '安装完成。输入 SR 可打开中文管理菜单。' >&3
builtin printf '安装文件保留于：%s\n' "$stage" >&3
