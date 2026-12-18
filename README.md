# 日韩公开节点更新

本仓库计划每三小时从 VPN Gate 官方 HTTPS 清单更新日韩 TCP 候选节点。
GitHub 定时任务可能延迟。一次更新失败时，已发布文件继续可用。

节点名称由国家、主机名、地址和端口确定。已发布节点会保留，以便手机手动选择在刷新后继续指向原端点。
历史节点可能已经离线。端口可达只表示候选节点，完整机场链路及真实出口需要在手机上验证。

公开输出位于 providers/jp.yaml 和 providers/kr.yaml。
手机专用配置在本地另行生成，包含机场连接信息。

来源及参考项目

- https://www.vpngate.net/
- https://github.com/erick-hj010/vpngate-auto-sub

更新器仅提取公开 OpenVPN 参数与证书材料。
连接使用 VPN Gate 公开的 vpn/vpn 用户认证，并验证服务端 CA。
公开文件省略旧式共享客户端证书，以适配 FlClash v0.9.6 的 Concord 内核。
