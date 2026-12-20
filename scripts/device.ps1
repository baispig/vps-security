# Run locally in an interactive PowerShell console. Only the .pub line goes to the server.
$ErrorActionPreference = 'Stop'
if ([Console]::IsOutputRedirected -or [Console]::IsInputRedirected) { throw '请在本机交互式 PowerShell 运行' }
$directory = Join-Path $HOME '.ssh'
[void][IO.Directory]::CreateDirectory($directory)
$key = Join-Path $directory ('vps_device_' + [Guid]::NewGuid().ToString('N').Substring(0,10))
Write-Host '请为新密钥设置口令。旧密钥文件将保留。'
& ssh-keygen -q -t ed25519 -a 64 -f $key -C 'vps-device'
if ($LASTEXITCODE -ne 0) { throw '生成密钥失败' }
$public = [IO.File]::ReadAllText("$key.pub").Trim()
Write-Host "本机私钥文件 $key"
& ssh-keygen -lf "$key.pub"
Write-Host "公钥（仅复制这行到服务器）"
Write-Host $public
Write-Host ('独立登录命令  ssh -o ControlPath=none -o IdentitiesOnly=yes -i "' + $key + '" USER@HOST')
do {
    $choice = Read-Host 'P 复制公钥  S 显示私钥  C 复制私钥  X 清空剪贴板  回车退出'
    switch ($choice) {
        'P' { Set-Clipboard -Value $public; Write-Host '公钥已复制' }
        'X' { Set-Clipboard -Value ''; Write-Host '已清空当前剪贴板，请另行清除历史记录' }
        { $_ -in 'S','C' } {
            $confirm = Read-Host '私钥不能发给服务器。终端、剪贴板历史或云同步可能留存副本。输入 PRIVATE 继续'
            if ($confirm -ceq 'PRIVATE') {
                if ($choice -eq 'S') { [Console]::WriteLine([IO.File]::ReadAllText($key)) }
                else { Set-Clipboard -Value ([IO.File]::ReadAllText($key)); Write-Host '私钥已复制，请尽快清除剪贴板和历史记录' }
            }
        }
    }
} while ($choice)
