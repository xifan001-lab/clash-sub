# clash-sub

自动生成并实测可用的 Clash/Mihomo 免费节点订阅。

## 订阅链接

```
https://raw.githubusercontent.com/xifan001-lab/clash-sub/main/clash.yaml
```

镜像（国内直连不稳时使用）：

```
https://gh-proxy.com/https://raw.githubusercontent.com/xifan001-lab/clash-sub/main/clash.yaml
```

## 节点构成（2026-12-08）

| 分组 | 数量 | 说明 |
| --- | --- | --- |
| 个人节点 | 48 | 住宅 IP（ip-api hosting=false、proxy=false），其中 TW 4 个 |
| 机房节点 | 52 | 数据中心 IP |

- 节点总数：100（全部带真实纯净度评分，无缺失）
- 低风险（纯净度 ≤25）：48 个，独立组成 `低风险IP` 组
- 纯净度范围：8 ~ 78（越低越干净）
- 延迟范围：244 ~ 4790 ms（3 轮实测，≥2 轮通过方可入选）
- 协议：http×75, vless×14, anytls×4, socks5×4, hysteria2×2, ss×1

## 内置策略组

- `低风险IP`：纯净度 ≤25 的节点自动选最快
- `TW个人节点`：台湾节点（住宅 IP）
- `个人节点`：仅住宅 IP 节点
- `机房节点`：仅数据中心 IP 节点
- `AUTO-FASTEST` / `PROXY` / `GLOBAL`：通用自动选择

## 判定方式

- 延迟：本机 mihomo 内核 3 轮延迟实测，低并发（10 worker）逐批跑，≥2 轮通过才入选
- 纯净度：`clash-node-purity-test` 口径（IPPure / IPing web risk 加权，阈值同工具）+ ip-api 出口 IP 风险评分
  - proxy=true → 78（高风险）
  - hosting=true → 42（机房）
  - mobile=true → 16
  - 其余 → 8（住宅干净出口）
- IP 类型：由 ip-api 的 hosting / proxy 字段判定

> 公开免费节点不可信，请勿用于网银/支付/公司系统等敏感场景。
