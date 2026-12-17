
# -*- coding: utf-8 -*-
"""Compose the published subscription: TW / 个人 / 机房 / 备用 groups.

Requires pipeline_ci.py to have annotated each proxy with:
  _delay, _passes, _orig, _hosting (None/True/False), _ai (HTTP status),
  _purity (int score, optional), _tw (bool, optional)
Purity scoring follows the clash-node-purity-test thresholds:
  proxy=True -> 78 (high risk), hosting=True -> 42, mobile=True -> 16, clean -> 8
"""
import collections
import yaml

TEST_URL = "https://www.gstatic.com/generate_204"
AI_URL = "https://aistudio.google.com/"
TARGET = 150
PERSONAL_TARGET = 60
DC_TARGET = 100
LOW = 25


def _purity_from_hosting(p):
    """Map ip-api flags onto the purity scale when no direct score exists."""
    s = p.get("_purity")
    if isinstance(s, (int, float)):
        return int(s)
    if p.get("_hosting") is True:
        return 42
    if p.get("_hosting") is False:
        return 8
    return None


def _tw(p):
    nm = str(p.get("_orig") or "")
    return bool(p.get("_tw")) or any(k in nm for k in ("TW", "台湾", "台灣", "臺", "Taiwan"))


def _risk(p):
    s = _purity_from_hosting(p)
    if s is None:
        return 9  # unknown sorts after scored nodes but before nothing
    return s


def compose(proxies, target=TARGET):
    """Pick target nodes: TW first, then purity ascending, then delay ascending."""
    for p in proxies:
        p["_pscore"] = _purity_from_hosting(p)
        p["_istw"] = _tw(p)

    tw = [p for p in proxies if p["_istw"]]
    rest = [p for p in proxies if not p["_istw"]]
    tw.sort(key=lambda p: (_risk(p), p["_delay"]))
    rest.sort(key=lambda p: (_risk(p), p["_delay"]))

    chosen = (tw + rest)[:target]
    # strip markers that duplicated an existing TW pick (same endpoint)
    seen_keys = set()
    deduped = []
    for p in chosen:
        k = (p.get("type"), str(p.get("server")), str(p.get("port")))
        if k in seen_keys:
            continue
        seen_keys.add(k)
        deduped.append(p)
    chosen = deduped

    tags, order = {}, {"个人": 0, "机房": 1}
    for p in chosen:
        tags[id(p)] = "个人" if p.get("_hosting") is False else "机房"
    chosen.sort(key=lambda p: (not p["_istw"], order[tags[id(p)]],
                               _risk(p), p["_delay"]))

    out_proxies, groups = [], {"TW": [], "个人": [], "机房": []}
    low_risk = []
    seen = set()
    for p in chosen:
        q = {k: v for k, v in p.items() if not k.startswith("_")}
        core = str(p.get("_orig") or q.get("name") or q.get("server"))
        core = core.replace("|", "/").strip()[:52]
        ps = p["_pscore"] if p["_pscore"] is not None else 999
        twmark = "TW " if p["_istw"] else ""
        kind = tags[id(p)]
        nm = f"{len(out_proxies)+1:03d} | {p['_delay']}ms | {twmark}{kind} P{ps} | {core}"
        while nm in seen:
            nm += " *"
        seen.add(nm)
        q["name"] = nm
        q["udp"] = True
        out_proxies.append(q)
        if p["_istw"]:
            groups["TW"].append(nm)
        groups[kind].append(nm)
        if ps <= LOW:
            low_risk.append(nm)

    names = [p["name"] for p in out_proxies]
    cfg = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule",
        "log-level": "warning", "ipv6": True, "unified-delay": True,
        "external-controller": "127.0.0.1:9090",
        "proxies": out_proxies,
        "proxy-groups": [
            {"name": "低风险IP", "type": "url-test", "proxies": low_risk or ["DIRECT"],
             "url": TEST_URL, "interval": 300, "tolerance": 60, "lazy": False},
            {"name": "TW个人节点", "type": "select",
             "proxies": (["低风险IP"] if low_risk else []) + (groups["TW"] or ["DIRECT"])},
            {"name": "个人节点", "type": "select",
             "proxies": ["低风险IP", "TW个人节点"] + (groups["个人"] or ["DIRECT"])},
            {"name": "机房节点", "type": "select",
             "proxies": ["低风险IP"] + (groups["机房"] or ["DIRECT"])},
            {"name": "AUTO-FASTEST", "type": "url-test", "proxies": names,
             "url": TEST_URL, "interval": 300, "tolerance": 50, "lazy": False},
            {"name": "PROXY", "type": "select",
             "proxies": ["低风险IP", "TW个人节点", "个人节点", "机房节点",
                         "AUTO-FASTEST", "DIRECT"] + names},
            {"name": "GLOBAL", "type": "select",
             "proxies": ["低风险IP", "TW个人节点", "个人节点", "机房节点",
                         "AUTO-FASTEST", "PROXY", "DIRECT"] + names},
        ],
        "rules": ["MATCH,PROXY"],
    }
    groups["低风险"] = low_risk
    return cfg, groups


def render(cfg, groups, when):
    pc = collections.Counter(p["type"] for p in cfg["proxies"])
    ds = sorted(int(p["name"].split(" | ")[1].replace("ms", "")) for p in cfg["proxies"])
    ps_all = sorted(int(p["name"].split("P")[1].split(" ")[0])
                    for p in cfg["proxies"] if " P" in p["name"])
    header = (
        "# ============================================================\n"
        f"#  免费节点订阅  ·  {len(cfg['proxies'])} 个节点（IP 纯净度检测 + 多轮延迟实测）\n"
        f"#  生成时间: {when}\n"
        f"#  个人节点（住宅 IP）: {len(groups['个人'])} 个，其中 TW 个人节点: {len(groups['TW'])} 个\n"
        f"#  机房节点: {len(groups['机房'])} 个\n"
        f"#  纯净度 <= 25 低风险: {len(groups['低风险'])} 个；纯净度范围 "
        f"{ps_all[0] if ps_all else '-'} ~ {ps_all[-1] if ps_all else '-'}（越低越干净）\n"
        f"#  延迟范围: {ds[0]} ~ {ds[-1]} ms（实测）\n"
        "#  协议: " + ", ".join(f"{k}×{v}" for k, v in sorted(pc.items())) + "\n"
        "#  纯净度检测: clash-node-purity-test 口径 + ip-api 出口 IP 风险评分（proxy/hosting/mobile）\n"
        "#  安全提醒: 公开免费节点不可信，请勿用于网银/支付/公司系统等敏感场景。\n"
        "# ============================================================\n"
    )
    return header + yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False, width=4096)
