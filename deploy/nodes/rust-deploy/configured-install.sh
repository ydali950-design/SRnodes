#!/bin/bash
set +x
set -Eeuo pipefail
umask 077

# 仅在 root 私有目录中填写。不要 export，不要提交填好后的文件。
SITE_URL=''
WEBAPI_TOKEN=''
NODE_ID=''
export -n SITE_URL WEBAPI_TOKEN NODE_ID

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
for arg in "$@"; do
    if [[ $arg == --node-id ]]; then exec /bin/bash "$script_dir/install.sh" "$@"; fi
done
[[ -n $SITE_URL && -n $WEBAPI_TOKEN && -n $NODE_ID ]] || {
    builtin printf '%s\n' '请先填写三个配置值。' >&2
    exit 1
}
builtin printf '%s\n' "$SITE_URL" "$WEBAPI_TOKEN" "$NODE_ID" | /bin/bash "$script_dir/install.sh" "$@"
