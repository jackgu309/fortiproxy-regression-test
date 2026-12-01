# FortiProxy 回归测试

一次 pytest 调用覆盖全部 13 个场景及其节点/端口矩阵。默认只跑离线用例（fake evidence，不联网），live 用例由 `live` marker 排除。

## 依赖安装

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## 本地运行（离线）

```powershell
.venv\Scripts\python.exe -m pytest
```

默认配置相当于 `-m "not live"`，并生成自包含 HTML 报告 `report.html`。激活 venv 后也可直接 `python -m pytest`。报告包含每个 case 的结果、观察到的证书 issuer、Blocked Response 证据和跳过的 Policy ID 原因；顶部还包含「需求覆盖映射」和「字段含义」两张表。可用 `-k <case-id>` 只跑单个 case。

## 内网 Windows 主机运行（live）

在能访问八个 FortiProxy 节点、且已配置 Windows 域身份的 Windows 主机上：

```powershell
set FORTIPROXY_AUTH_MODE=negotiate
set FORTIPROXY_PROXY_DOMAIN=<domain>
set FORTIPROXY_PROXY_USERNAME=<user>
set FORTIPROXY_PROXY_PASSWORD=<password>
set FRT_SPLUNK_ENABLED=1
set FRT_RUN_ID=<unique-run-id>
.venv\Scripts\python.exe -m pytest -o addopts="" -m live --html=report-live.html --self-contained-html --css=report-theme.css
```

- 凭据也可以通过 Windows 凭据管理器提供（`FORTIPROXY_CREDENTIAL_TARGET`）；仓库不保存密码。Negotiate/Kerberos 会按 `407 Proxy-Authenticate: Negotiate <token>` 多步生成后续 token，仍可在代理要求 Basic 时回退。
- Bypass 断言读取完整 peer chain；无法取得完整链时显式失败，不会按叶证书静默通过。
- 未设置 `FRT_SPLUNK_ENABLED` 时 Policy ID 断言跳过，报告列出手工查询所需的时间窗、URL 和期望 Policy ID。
- 启用 Splunk 时通过 `FRT_SPLUNK_ADAPTER=module:callable` 绑定内部查询函数，签名为 `callable(marker, policyid, time_window)`；也可在代码中调用 `register_policyid_adapter()`。未绑定且启用时会报清晰错误，不会猜测内部包 API。
- 默认顺序执行（`FRT_CONCURRENCY=1`）。Splunk 验证开启时设置 `FRT_CONCURRENCY>1` 会在收集用例前报错拒绝；只有关闭 Splunk 验证才允许并发。
- live 报告通过 `--css=report-theme.css` 使用美化主题；离线默认报告不套用该主题，避免改变原有离线基线。
- 下载内容只在内存中校验 magic bytes，不会执行。
