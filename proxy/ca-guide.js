// CA 证书跨平台安装指引：只生成文本说明，不执行任何系统命令，不自动改系统证书库
// Node 工具无需装系统库，用 NODE_EXTRA_CA_CERTS 指向 ca.pem 即可

import { platform } from 'node:os'

export function caInstallGuide(caCertPath) {
  const p = platform()
  const lines = []
  lines.push('=== WireWatch 自签 CA 证书安装指引 ===')
  lines.push(`CA 证书路径: ${caCertPath}`)
  lines.push('')
  lines.push('【方案 A · 推荐：仅给 Node 工具用，不动系统证书库】')
  lines.push('  设置环境变量（启动目标工具前）：')
  lines.push(`    NODE_EXTRA_CA_CERTS=${caCertPath}`)
  lines.push('    HTTPS_PROXY=http://localhost:18888')
  lines.push('    HTTP_PROXY=http://localhost:18888')
  lines.push('  见根目录 run-target.sh / run-target.ps1 示例脚本。')
  lines.push('')
  lines.push('【方案 B · 装进系统受信任根（非 Node 工具 / 浏览器用，需管理员权限）】')

  if (p === 'win32') {
    lines.push('  Windows（管理员 PowerShell）：')
    lines.push(`    certutil -addstore -f ROOT "${caCertPath}"`)
    lines.push('  移除：certutil -delstore ROOT "WireWatch CA"')
  } else if (p === 'darwin') {
    lines.push('  macOS：')
    lines.push(`    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "${caCertPath}"`)
    lines.push('  移除：在“钥匙串访问”中找到并删除该证书')
  } else {
    lines.push('  Linux（Debian/Ubuntu 系）：')
    lines.push(`    sudo cp "${caCertPath}" /usr/local/share/ca-certificates/wirewatch-ca.crt`)
    lines.push('    sudo update-ca-certificates')
    lines.push('  移除：删除该文件后 sudo update-ca-certificates --fresh')
  }
  lines.push('')
  lines.push('⚠️ .mitm-ca/ca.key 是 CA 私钥，被窃等于可伪造任意 HTTPS，请勿外传或提交 git。')
  return lines.join('\n')
}