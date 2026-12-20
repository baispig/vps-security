#!/usr/bin/env bash
# Run on the administrator's computer only. No connection to the server.
set -euo pipefail
[[ -t 0 && -t 1 ]] || { echo '请在本机交互终端运行' >&2; exit 1; }
umask 077
mkdir -p "$HOME/.ssh"
dir=$(mktemp -d "$HOME/.ssh/vps_device.XXXXXXXX")
key=$dir/id_ed25519
echo '请为新密钥设置口令。旧密钥文件将保留。'
ssh-keygen -q -t ed25519 -a 64 -f "$key" -C vps-device
echo "本机私钥文件 $key"
ssh-keygen -lf "$key.pub"
echo '公钥（仅复制这行到服务器）'
cat "$key.pub"
printf '独立登录命令  ssh -o ControlPath=none -o IdentitiesOnly=yes -i %q USER@HOST\n' "$key"
copy_local(){
  if command -v pbcopy >/dev/null; then pbcopy
  elif command -v wl-copy >/dev/null; then wl-copy
  elif command -v xclip >/dev/null; then xclip -selection clipboard
  else echo '无本地剪贴板工具，请在屏幕上手动选中复制。' >&2; return 1; fi
}
while read -r -p 'P 复制公钥  S 显示私钥  C 复制私钥  X 清空剪贴板  回车退出 > ' choice;do
  case "$choice" in
    p|P) if copy_local <"$key.pub";then echo '公钥已复制';fi ;;
    x|X) copy_local </dev/null || true ;;
    s|S|c|C)
      read -r -p '私钥不能发给服务器。终端、剪贴板历史或云同步可能留存副本。输入 PRIVATE 继续 > ' confirm
      [[ $confirm == PRIVATE ]] || continue
      if [[ $choice == [sS] ]];then cat "$key"
      elif copy_local <"$key";then echo '私钥已复制，请尽快清除剪贴板和历史记录';fi ;;
    '') break ;;
  esac
done
