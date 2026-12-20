use crate::*;
pub(crate) fn local<'a>(s: &'a str, lang: &str) -> &'a str {
    if lang == "en" {
        return s;
    }
    match s {
        "minimum_level" => "最低通知级别",
        "incidents" => "安全事件",
        "source_stats" => "来源状态",
        "bindings" => "发布端口",
        "findings" => "风险与建议",
        "authorized_keys" => "登录公钥",
        "verbose" => "详细公钥日志",
        "loglevel" => "日志级别",
        "fingerprinthash" => "指纹摘要",
        "new_key" => "首次使用的公钥",
        "key_mismatch" => "公钥与基线不符",
        "ssh_auth" => "SSH登录配置",
        "ssh_allow" => "SSH允许来源",
        "ssh-allow" => "SSH来源限制",
        "defense" => "行为防御",
        "defaults" => "SSH全局设置",
        "connection" => "当前会话设置",
        "managed" => "本工具托管",
        "backup" => "上一次配置",
        "open_24h" => "24小时未审阅（信息/提醒/高危/紧急）",
        "watch_sources" => "仅观察的来源",
        "disabled_drop" => "停用的DROP来源",
        "fast" => "快速失败",
        "slow" => "低频失败",
        "distributed" => "多来源失败",
        "after_failure" => "失败后成功",
        "new_login" => "新登录来源",
        "identity" => "账号与权限",
        "listener" => "监听变化",
        "attempts" => "失败门槛",
        "window" => "快速窗口（秒）",
        "slow_attempts" => "低频门槛",
        "slow_window" => "低频窗口（秒）",
        "distinct" => "不同来源数",
        "distributed_window" => "多来源窗口（秒）",
        "ladder" => "封禁期限（秒）",
        "permanent_after" => "永久封禁门槛",
        "source_hits" => "来源命中",
        "baseline_digest" => "基线确认摘要",
        "no_root" => "禁止Root登录",
        "keys" => "仅公钥",
        "idle_minutes" => "会话空闲分钟",
        "info" => "信息",
        "warning" => "提醒",
        "high" => "高危",
        "critical" => "紧急",
        "alert" => "告警",
        "local" => "本机",
        "wildcard" => "全接口",
        "private" => "内网",
        "external" => "外部",
        "coverage" => "覆盖范围",
        "unavailable" => "无法读取",
        "global_observe" => "全局观察",
        "off" => "停用",
        "skip" => "跳过来源",
        "entry" => "入口",
        "management" => "当前 SSH 连接",
        "action" => "动作",
        "reason" => "原因",
        "sysctl" => "拟设置的内核参数",
        "no-match" => "未命中",
        "outside-scope" => "未覆盖",
        "exempt" => "已豁免",
        "rate-observed" => "仅记录 SSH 超速",
        "rate-limited" => "受 SSH 限速约束",
        "ssh-admin" => "管理地址",
        "global-allow" => "全局白名单",
        "global-block" => "全局黑名单",
        "service-allow" => "入口白名单",
        "service-block" => "入口黑名单",
        "conditional" => "按实际速率判断",
        "none" => "无",
        "unmanaged" => "未纳入防护",
        "drop" => "丢包",
        "profile" => "防护等级",
        "mode" => "主机类型",
        "pending_until" => "待确认截止时间",
        "firewall" => "防火墙",
        "ssh" => "SSH 端口",
        "guard" => "SSH 自动封禁",
        "configured" => "已配置",
        "active_entries" => "当前限时条目",
        "feed_count" => "名单来源数",
        "generation" => "策略版本",
        "stale_count" => "过期来源数",
        "drops_since_reload" => "重载后丢包",
        "observed_since_reload" => "重载后观察命中",
        "issues" => "异常",
        "sources" => "名单",
        "assessed" => "已检查",
        "changes" => "变更",
        "score" => "评分",
        "checks" => "检查明细",
        "ports" => "监听端口",
        "dropped" => "丢包",
        "observed" => "观察命中",
        "enforce" => "执行拦截",
        "observe" => "仅观察",
        "light" => "轻量",
        "standard" => "标准",
        "strict" => "严格",
        "host" => "普通主机",
        "true" => "是",
        "false" => "否",
        "null" => "—",
        "verified" => "核验通过",
        "unchecked" => "待核验",
        "expired" => "状态过期",
        "fault" => "防护异常",
        "pending" => "待确认",
        "drift" => "规则有偏差",
        "static drift" => "静态名单有偏差",
        "missing" => "规则缺失",
        "conflict" => "归属冲突",
        "unknown" => "未知",
        "custom" => "自定义",
        "ok" => "检查通过",
        "manual" => "限时封禁",
        "auto" => "SSH 自动封禁",
        "trust" => "SSH 信任",
        "updated" => "已更新",
        "current" => "本机版本",
        "latest" => "可用版本",
        "update_available" => "有更新",
        "previous_version" => "上一版本",
        "unchanged" => "无变更",
        "cached_sources" => "沿用缓存",
        "committed" => "已确认",
        "policy_digest" => "策略摘要",
        "remote_confirmation" => "需独立 SSH 确认",
        "apply" => "已执行",
        "base_generation" => "原策略版本",
        "rolled_back" => "已回滚",
        "removed" => "已卸载",
        "data_retained" => "保留历史",
        "seconds" => "有效秒数",
        "address" => "地址",
        "dry_run" => "仅预览",
        "unconfigured" => "未初始化",
        "services" => "主机服务",
        "assessment" => "主机检查",
        "permissions" => "权限复核",
        "baseline_recorded" => "已记录基线",
        "uid_zero" => "管理员账号",
        "unreadable" => "未读取项",
        "ssh_recent" => "近期登录",
        "journal" => "日志用量",
        "disk" => "磁盘用量",
        "free" => "内存用量",
        "load" => "负载",
        "backend" => "防火墙后端",
        "cached_updates" => "软件更新缓存",
        "utc" => "日期 UTC",
        "failed" => "登录失败",
        "accepted" => "登录成功",
        "total" => "检查项总数",
        "queued" => "通知队列",
        "enabled" => "已开启",
        "enforcement" => "规则执行",
        "sensitive_ports" => "敏感端口",
        "permitrootlogin" => "禁用 root 登录",
        "passwordauthentication" => "禁用密码认证",
        "kbdinteractiveauthentication" => "禁用键盘交互认证",
        "block" => "黑名单",
        "allow" => "白名单",
        "heal" => "自动修复",
        "rate" => "SSH 限速",
        "harden" => "内核加固",
        "asns" => "ASN 名单",
        "drop_feed" => "启用 DROP",
        "ssh_port" => "SSH 端口",
        "admin" => "管理地址",
        "timed set drift or recovery pending" => "限时规则不一致或等待恢复",
        "rule mismatch" => "规则不一致",
        _ => s,
    }
}
pub(crate) fn strval(v: &Value) -> &str {
    v.as_str().unwrap_or("—")
}
pub(crate) fn series(v: &Value) -> String {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| match x.as_str() {
                    Some(s) => s.to_owned(),
                    None => x.to_string(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "—".into())
}
fn action(v: &Value, en: bool) {
    if let Some(code) = v["confirmation_code"].as_str() {
        if v["key_only_trial"] == true {
            println!(
                "  {}",
                if en {
                    "New key verified. Key-only trial started. Sign in again using that key."
                } else {
                    "新密钥验证成功。已试用仅公钥登录，请再次用这把密钥独立登录并确认。超时会撤销整个迁移。"
                }
            );
        } else if v["ssh_auth"]["device_change"].is_object() {
            println!(
                "  {}",
                if en {
                    "Use the new key (or a retained key for revocation). Disable SSH connection sharing."
                } else {
                    "请使用新密钥独立登录，撤销时用另一把保留的密钥。禁用连接复用。"
                }
            );
            println!(
                "  ssh -o ControlPath=none -o IdentitiesOnly=yes -i PRIVATE_KEY_PATH USER@HOST"
            );
        }
        if let Some(port) = v["ssh_move"]["to"].as_u64() {
            println!(
                "  {}  ssh -p {port} user@host",
                if en {
                    "Use the NEW port"
                } else {
                    "请从新端口登录后再确认"
                }
            );
        }
        let remain = (v["pending_until"]
            .as_i64()
            .or_else(|| v["until"].as_i64())
            .unwrap_or(0)
            - now())
        .max(0);
        if en {
            println!("  Pending · {remain}s left · confirm from a new SSH connection")
        } else {
            println!("  待确认 · 剩余 {remain} 秒 · 保留当前窗口，新建独立 SSH 连接执行")
        }
        println!(
            "  sudo /usr/local/sbin/vps-security confirm {code} && sudo /usr/local/sbin/vps-security health"
        );
    }
}
fn feed_errors(v: &Value, en: bool) {
    if let Some(errors) = v["source_errors"].as_object() {
        for (name, e) in errors {
            let retry = if en { "next retry" } else { "下次重试" };
            println!(
                "  ! {name} · {} · {retry} {}",
                strval(&e["reason"]),
                stamp(&e["due"])
            );
        }
    }
}
pub(crate) fn dashboard(v: &Value, en: bool) {
    let lang = if en { "en" } else { "zh" };
    feed_errors(v, en);
    if let Some(rows) = v["entry_counters"].as_object().filter(|m| !m.is_empty()) {
        println!(
            "  {}",
            if en {
                "Per entry since reload"
            } else {
                "入口命中 · 自上次重载起"
            }
        );
        for (key, val) in rows {
            println!(
                "    {key:20} {}  {}",
                local(strval(&val["action"]), lang),
                val["packets"]
            );
        }
    }
    let tr = |k: &str| local(strval(&v[k]), lang);
    let flag = |k: &str| match (v[k] == true, en) {
        (true, true) => "on",
        (false, true) => "off",
        (true, false) => "开",
        _ => "关",
    };
    if v["configured"] == true {
        if v["today_failed_utc"].is_number() {
            if en {
                println!(
                    "  SSH failures today (UTC) {} · active auto-bans {} · permanent {}",
                    v["today_failed_utc"], v["auto_bans"], v["permanent_auto"]
                );
            } else {
                println!(
                    "  今日 SSH 失败 (UTC) {}  │  当前自动封禁 {}  │  其中永久 {}",
                    v["today_failed_utc"], v["auto_bans"], v["permanent_auto"]
                );
            }
        }
        let last = &v["last_deep_check"];
        let age = last["at"]
            .as_i64()
            .map(|t| format!("{}s", (now() - t).max(0)))
            .unwrap_or_else(|| "—".into());
        let mut sources = series(&v["sources"]);
        if sources.len() > 43 {
            sources = format!("{}…", sources.chars().take(38).collect::<String>())
        }
        let ports = series(&v["ports"]);
        let ports = if ports.len() > 30 {
            format!("{}…", &ports[..28])
        } else {
            ports
        };
        if en {
            println!(
                "  {} · {} · {} · generation {} · last check {age}",
                tr("verification"),
                tr("firewall"),
                tr("profile"),
                v["generation"]
            );
            println!(
                "  {} · TCP DNAT {ports} · SSH {} · guard {} · rate {}",
                tr("mode"),
                v["ssh"],
                defense_label(v, en),
                flag("rate")
            );
            println!(
                "  hardening {} · repair {} · Telegram {} · Dynamic {}",
                flag("harden"),
                flag("heal"),
                flag("telegram"),
                v["active_entries"]
            );
            println!(
                "  Feeds {} · stale {} · {sources}",
                v["feed_count"], v["stale_count"]
            );
            println!(
                "  Since reload · drops {} · observed {}",
                v["drops_since_reload"], v["observed_since_reload"]
            );
        } else {
            println!(
                "  {}  │  {} · {}  │  策略 #{}  │  上次深检 {age}",
                tr("verification"),
                tr("firewall"),
                tr("profile"),
                v["generation"]
            );
            println!(
                "  {}  │  TCP 转发 {ports}  │  SSH {} · 自动封禁 {} · 限速 {}",
                tr("mode"),
                v["ssh"],
                defense_label(v, en),
                flag("rate")
            );
            println!(
                "  内核加固 {}  │  自动修复 {}  │  Telegram {}  │  动态条目 {}",
                flag("harden"),
                flag("heal"),
                flag("telegram"),
                v["active_entries"]
            );
            println!(
                "  名单 {} · 异常 {}  │  {sources}",
                v["feed_count"], v["stale_count"]
            );
            println!(
                "  重载以来     丢包 {}  ·  观察命中 {}",
                v["drops_since_reload"], v["observed_since_reload"]
            );
        }
        if v["verification"] == "fault" {
            println!(
                "  ! {} · {} → sudo vps-security health",
                tr("firewall"),
                series(&last["issues"])
            );
        }
        if v["feed_count"] == 0 {
            println!(
                "  {}",
                if en {
                    "No online feeds · use online --commit"
                } else {
                    "未启用 AS31898 和 DROP · 运行 vps-security online 预览启用"
                }
            );
        }
        action(v, en);
    } else {
        println!(
            "  {}",
            match (en, v["prefetched"] == true) {
                (true, true) => "Feeds cached. Re-run installer to activate.",
                (false, true) => "名单已缓存，尚未启用防护。重跑安装命令继续。",
                (true, false) => "Not initialized. Re-run installer.",
                _ => "尚未启用防护。请重跑安装命令继续初始化。",
            }
        );
    }
    if let Some(t) = v["retry"]["due"].as_i64() {
        let minutes = ((t - now()).max(0) + 59) / 60;
        println!(
            "  {} · {} {minutes} min",
            strval(&v["retry"]["source"]),
            if en {
                "retry in ~"
            } else {
                "预计重试等待"
            }
        );
    }
}
fn brief(v: &Value, lang: &str) -> String {
    match v {
        Value::Array(a) if a.is_empty() => "—".into(),
        Value::Array(a) => a
            .iter()
            .map(|i| brief(i, lang))
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| format!("{} {}", local(k, lang), brief(v, lang)))
            .collect::<Vec<_>>()
            .join(" · "),
        Value::String(text) => local(text, lang)
            .chars()
            .filter(|c| !c.is_control())
            .collect(),
        _ => local(&v.to_string(), lang).into(),
    }
}
fn stamp(ts: &Value) -> String {
    ts.as_i64()
        .and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
        .map(|d| {
            format!(
                "{} {:02}:{:02}:{:02} UTC",
                d.date(),
                d.hour(),
                d.minute(),
                d.second()
            )
        })
        .unwrap_or_else(|| "—".into())
}
fn entries(rows: &[Value], lang: &str) {
    if rows.is_empty() {
        println!(
            "  {}",
            if lang == "en" {
                "No entries"
            } else {
                "暂无记录"
            }
        );
    }
    for r in rows {
        if r["revision"].is_number() {
            println!("  #{:<5}   {}", r["revision"], stamp(&r["time"]));
        } else if r["event"].is_string() {
            println!(
                "  {}  {}  {}  {}s",
                stamp(&r["time"]),
                brief(&r["event"], lang),
                brief(&r["source"], lang),
                r["seconds"]
            );
        } else if r["network"].is_string() {
            println!(
                "  {}  {}  {} {}",
                brief(&r["kind"], lang),
                brief(&r["network"], lang),
                if lang == "en" { "Until" } else { "到期" },
                if r["until"].as_i64() == Some(i64::MAX) {
                    if lang == "en" {
                        "permanent".into()
                    } else {
                        "永久".into()
                    }
                } else {
                    stamp(&r["until"])
                }
            );
        } else {
            println!("  {}", brief(r, lang));
        }
    }
}
pub(crate) fn defense_label(v: &Value, en: bool) -> &'static str {
    let pair = if v["pending_defense"] == true || v["pending_until"].is_number() {
        ("待确认", "Pending")
    } else {
        match strval(&v["ssh_defense"]) {
            "enabled" if v["journal_active"] == false || v["verification"] == "fault" => {
                ("待检查", "Check")
            }
            "enabled" => ("启用", "On"),
            "observe" => ("仅观察", "Observe"),
            "paused" => ("暂停", "Paused"),
            "passive" => ("无封禁场景", "Passive"),
            _ => ("未知", "Unknown"),
        }
    };
    if en { pair.1 } else { pair.0 }
}
fn defense_card(v: &Value, lang: &str) {
    let en = lang == "en";
    let tr = |zh: &'static str, eng: &'static str| if en { eng } else { zh };
    let d = &v["defense"];
    let span = |seconds: &Value| {
        let n = seconds.as_u64().unwrap_or(0);
        for (base, unit) in [
            (86400, tr("天", "d")),
            (3600, tr("小时", "h")),
            (60, tr("分钟", "m")),
        ] {
            if n.is_multiple_of(base) {
                return format!("{}{unit}", n / base);
            }
        }
        format!("{n}{}", tr("秒", "s"))
    };
    let flag = |name: &str| {
        if v[name] == true {
            tr("开", "on")
        } else {
            tr("关", "off")
        }
    };
    println!(
        "  SSH TCP {}  ·  {} {}  ·  {} {}",
        v["ssh"],
        tr("自动封禁", "Auto-ban"),
        defense_label(v, en),
        tr("限速配置", "Rate limit"),
        flag("rate")
    );
    if v["journal_active"] != true {
        println!(
            "  ! {}",
            tr(
                "SSH 日志监听未运行或不可用，检查 01 和 vps-security-v6-journal.service",
                "Check 01 and vps-security-v6-journal.service. Listener not active or unavailable."
            )
        );
    }
    if v["pending_defense"] == true {
        println!(
            "  ! {}",
            tr(
                "待确认期间暂缓处理新日志，以下为待确认策略。",
                "Processing paused. Showing pending policy."
            )
        );
    }
    if v["ssh_observe"] == true {
        println!(
            "  ! {}",
            if v["global_observe"] == true {
                tr(
                    "全局仅观察。请先核对入口，再用 20 开启拦截。",
                    "Global observe mode. Review scope before switching with 20.",
                )
            } else {
                tr(
                    "SSH 入口仅观察，17 查看端口规则。",
                    "SSH observe-only. See 17 for port rules.",
                )
            }
        );
    }
    for (key, hits, window) in [
        ("fast", "attempts", "window"),
        ("slow", "slow_attempts", "slow_window"),
    ] {
        let action = if d[key] == "block" {
            tr("自动封禁", "ban")
        } else {
            local(strval(&d[key]), lang)
        };
        println!(
            "  {}  {} / {}  →  {action}",
            local(key, lang),
            d[hits],
            span(&d[window])
        );
    }
    println!(
        "  {}  {}  ·  {}  {}",
        local("distributed", lang),
        local(strval(&d["distributed"]), lang),
        local("new_login", lang),
        local(strval(&d["new_login"]), lang)
    );
    let ladder = d["ladder"]
        .as_array()
        .into_iter()
        .flatten()
        .map(span)
        .collect::<Vec<_>>()
        .join(" → ");
    println!("  {}  {ladder}", tr("期限", "Escalation"));
    if let Some(n) = d["permanent_after"].as_u64() {
        if en {
            println!("  Permanent for single IPs from strike {n} in 90 days. Prefix bans expire.");
        } else {
            println!("  90 天内第 {n} 次处罚起永久封单 IP，聚合网段仍限时。");
        }
    } else {
        println!(
            "  {}",
            tr(
                "达到最后一级后，继续使用该期限。",
                "Further strikes repeat the last duration."
            )
        );
    }
    println!(
        "  {} {}  ·  {} {}  ·  {} {}",
        tr("今日失败 UTC", "Failures today UTC"),
        v["today_failed_utc"],
        tr("当前自动封禁", "Active auto-bans"),
        v["auto_bans"],
        tr("其中永久", "Permanent"),
        v["permanent_auto"]
    );
}
pub(crate) fn coverage(v: &Value, en: bool) -> &'static str {
    let pair = match strval(&v["ssh_logging"]["publickey"]) {
        "partial" => ("部分", "partial"),
        "detailed" => ("详细", "detailed"),
        "disabled" => ("认证关闭", "disabled"),
        "minimal" => ("不足", "minimal"),
        _ => ("未知", "unknown"),
    };
    if en { pair.1 } else { pair.0 }
}

fn ssh_activity(v: &Value, en: bool) {
    let tr = |zh: &'static str, eng: &'static str| if en { eng } else { zh };
    let log = &v["ssh_logging"];
    if log.is_object() {
        let level = log["level"].as_str().unwrap_or("?");
        println!(
            "  {}  {level} · {} {}",
            tr("全局 SSH 日志", "Global SSH log"),
            tr("公钥记录", "Key logs"),
            coverage(v, en)
        );
        println!(
            "  {}",
            match strval(&log["publickey"]) {
                "partial" => tr(
                    "部分公钥失败会漏记。12 → 6 可增强日志，不改变登录方式。",
                    "May miss rejected keys. 12 → 6 enables detailed logs without changing authentication."
                ),
                "detailed" => tr(
                    "按连接合并被拒公钥。最终登录成功则不计公钥失败。",
                    "Rejected keys on one connection count once. Success cancels the key failure."
                ),
                "minimal" => tr(
                    "日志级别过低，可能同时缺少成功和失败记录，请检查 12。",
                    "Login records may be missing. Check log level in 12."
                ),
                "disabled" => tr(
                    "全局已关闭公钥认证。检查 12 中的当前会话设置。",
                    "Public keys disabled globally. Check session settings in 12."
                ),
                _ => tr(
                    "无法读取 sshd 全局配置，请检查 sshd -T。",
                    "Unable to read global SSH settings. Check sshd -T."
                ),
            }
        );
        if v["journal_active"] == false {
            println!(
                "  ! {}",
                tr(
                    "监听未运行，新增记录和自动封禁可能中断 · 01",
                    "Listener unavailable. Check 01."
                )
            );
        }
    }
    let s = if v["ssh_today"].is_object() {
        &v["ssh_today"]
    } else {
        &v["ssh_signals"]
    };
    if s.is_object() {
        let date = v["utc"].as_str().unwrap_or(tr("今日", "Today"));
        println!(
            "  {date} UTC · {} {}  {} {}  {} {}  {} {}",
            tr("密码失败", "Password failures"),
            s["password_failed"],
            tr("公钥失败", "Key failures"),
            s["publickey_failed"],
            tr("其他失败", "Other failures"),
            s["other_failed"],
            tr("其中无效用户", "Incl. invalid users"),
            s["invalid_user"]
        );
        println!(
            "  {} {}  {} {}  ·  {} {}  {} {}",
            tr("公钥成功", "Key logins"),
            s["publickey_accepted"],
            tr("其他成功", "Other logins"),
            s["other_accepted"],
            tr("拒绝的公钥提议", "Key offers rejected"),
            s["key_rejections"],
            tr("认证前断开", "Pre-auth closes"),
            s["preauth_closed"]
        );
    }
}

pub fn display(v: &Value, lang: &str) {
    let en = lang == "en";
    if let Some(devices) = v["devices"].as_array() {
        let pw = &v["password_status"];
        let word = |zh: &'static str, en_word: &'static str| if en { en_word } else { zh };
        println!(
            "  {} {} · {} {}",
            word("账号", "Account"),
            v["account"].as_str().unwrap_or_default(),
            word("已登记公钥", "Keys"),
            devices.len()
        );
        for (i, d) in devices.iter().enumerate() {
            println!(
                "  {:02}  {}   {}",
                i + 1,
                d["device"].as_str().unwrap_or_default(),
                d["fingerprint"].as_str().unwrap_or_default()
            );
        }
        let state = match pw["password_active"].as_bool() {
            Some(true) => word("可用", "set"),
            Some(false) => word("未设置或已锁定", "locked/unset"),
            None => word("未知", "unknown"),
        };
        println!(
            "  {} {state} · {} {} · {} {}",
            word("系统密码", "System password"),
            word("提醒周期（天）", "Reminder days"),
            pw["reminder_days"]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| word("未启用", "off").into()),
            word("剩余天数", "Days left"),
            pw["remaining_days"]
                .as_i64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| "—".into())
        );
        return;
    }
    if v["ssh_logging"].is_object() || v["ssh_signals"].is_object() {
        ssh_activity(v, en);
    }
    if let Some(rows) = v["logins"].as_array() {
        if rows.is_empty() {
            println!(
                "  {}",
                if en {
                    "No recent authentication records."
                } else {
                    "暂无分类认证记录。"
                }
            );
        }
        for r in rows {
            let result = match (en, r["result"] == "accepted") {
                (true, true) => "OK",
                (true, false) => "FAIL",
                (false, true) => "成功",
                (false, false) => "失败",
            };
            let account = if r["invalid_user"] == true {
                if en { "invalid user" } else { "无效用户" }
            } else {
                r["account"].as_str().unwrap_or("")
            };
            println!(
                "  {}  {result}  {}  {}  {account}",
                stamp(&r["time"]),
                strval(&r["method"]),
                strval(&r["source"])
            );
            if let Some(fp) = r["fingerprint"].as_str() {
                println!("    {fp}");
            }
        }
        return;
    }
    if v["defense"].is_object() && v["ssh_defense"].is_string() {
        defense_card(v, lang);
        return;
    }
    if v["changes"].is_object()
        && let Some(port) = v["ssh_move"]["to"].as_u64()
    {
        println!(
            "  {} TCP {port}",
            if en {
                "Keep the current SSH session. Allow inbound"
            } else {
                "保留当前 SSH 会话，先在云安全组和其他防火墙放行"
            }
        );
        println!(
            "  {}  ssh -p {port} user@host",
            if en {
                "Confirm via the new port within 120s"
            } else {
                "切换后 120 秒内从新端口确认"
            }
        );
    }
    if v.get("verification").is_some() {
        dashboard(v, en);
        return;
    }
    if v["skipped"].is_string() {
        if v["skipped"] == "offline" {
            println!(
                "{}",
                if en {
                    "No online sources. Preview with vps-security online"
                } else {
                    "当前未启用在线名单。运行 sudo vps-security online 预览恢复默认来源。"
                }
            );
        } else {
            dashboard(v, en);
        }
        return;
    }
    if !en && v["services"].is_array() && v.get("sources").is_some() && v.get("mode").is_some() {
        println!(
            "  {} · 转发 TCP {} · 全局仅观察 {}\n  可选来源  {}",
            local(strval(&v["mode"]), lang),
            series(&v["ports"]),
            brief(&v["observe"], lang),
            series(&v["sources"])
        );
        if let Some(rows) = v["services"].as_array() {
            if rows.is_empty() {
                println!("  暂无独立入口，当前使用全局规则。");
            }
            for rule in rows {
                println!(
                    "  {}  ·  跳过 {}  ·  {}  ·  白名单 {}  黑名单 {}",
                    strval(&rule["entry"]),
                    series(&rule["skip"]),
                    if rule["observe"] == true || v["observe"] == true {
                        "仅观察"
                    } else {
                        "执行拦截"
                    },
                    series(&rule["allow"]),
                    series(&rule["block"])
                );
            }
        }
        return;
    }
    if v["policy_action"].is_string() && !en {
        if let Some(kind) = v["removed"].as_str() {
            println!(
                "  已移除{}，以下为剩余规则判断",
                if kind == "auto" {
                    "SSH 自动封禁"
                } else {
                    "手动临时封禁"
                }
            );
        }
        if v.get("ssh_exception").is_some() {
            println!("  SSH 信任已调整，仅影响自动封禁。")
        }
        println!(
            "  {}  {} {}  ·  {}  ·  {}",
            strval(&v["source"]),
            strval(&v["protocol"]).to_ascii_uppercase(),
            v["port"],
            if v["forward"] == true {
                "容器转发"
            } else {
                "本机入站"
            },
            if v["verified"] == true {
                "规则与策略一致"
            } else {
                "实际规则未核实，请运行 health"
            }
        );
        println!(
            "  策略判断    {}",
            match strval(&v["policy_action"]) {
                "block" => "拦截",
                "observe" => "命中，仅记录，不拦截",
                "exempt" => "已豁免",
                "outside-scope" => "未覆盖此转发端口",
                "rate-limited" => "受 SSH 连接速率限制",
                "rate-observed" => "仅记录 SSH 超速，不拦截",
                _ => "未命中本工具的拦截规则",
            }
        );
        for (k, l) in [
            ("matching_block", "永久黑名单"),
            ("matching_allow", "白名单"),
            ("matching_feeds", "在线来源"),
            ("observed_feeds", "其中仅观察"),
            ("service_allow", "入口白名单"),
            ("service_block", "入口黑名单"),
            ("excluded_feeds", "此入口已跳过"),
        ] {
            if v[k].as_array().is_some_and(|a| !a.is_empty()) {
                println!("  {l}    {}", series(&v[k]))
            }
        }
        if let Some(rows) = v["comparison"].as_array() {
            println!("  入口对比              动作  ·  决定原因");
            for row in rows {
                let action = strval(&row["policy_action"]);
                println!(
                    "  {:20} {}  ·  {}",
                    strval(&row["entry"]),
                    if action == "block" {
                        "拦截"
                    } else {
                        local(action, lang)
                    },
                    local(strval(&row["reason"]), lang)
                );
            }
        }
        println!(
            "  {} · 仅判断本机可见来源的新连接，其他防火墙仍可能拦截。",
            stamp(&v["checked_at"])
        );
        if v["management_exemption"] == true {
            println!("  当前管理地址享有 SSH 豁免");
        }
        if let Some(entries) = v["active_entries"].as_array() {
            for b in entries {
                println!(
                    "  {}  {} · 剩余 {} 秒",
                    local(strval(&b["kind"]), lang),
                    strval(&b["network"]),
                    (b["until"].as_i64().unwrap_or(0) - now()).max(0)
                )
            }
        }
        return;
    }
    if v["changes"]["observe"]["before"] == true && v["changes"]["observe"]["after"] == false {
        println!(
            "{}",
            if en {
                "Warning: applying will enable blocking."
            } else {
                "注意 · 应用后将从仅观察切换到实际拦截。"
            }
        );
    }
    if v["ok"].is_boolean() && v["sources"].as_array().is_some_and(|a| a.is_empty()) {
        println!(
            "{}",
            if en {
                "No online feeds enabled."
            } else {
                "  在线名单未启用，AS31898 和 DROP 均未加载。"
            }
        );
    }
    if !en && v.get("pending").is_some() {
        if v["unchanged"] == true {
            println!("  当前配置已一致，无需更改。");
            return;
        }
        if v["pending"] == true {
            println!("  策略 #{} 暂时生效，超时将自动回滚。", v["generation"]);
            action(v, false);
        } else {
            println!("  策略 #{} 已保存并生效。", v["generation"]);
        }
        if v["cached_sources"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            println!("  仍在使用缓存的来源  {}", series(&v["cached_sources"]));
        }
        return;
    }
    if !en && v.get("ok").is_some() && v.get("firewall").is_some() {
        println!(
            "  {}  ·  {}  ·  策略 #{}",
            if v["ok"] == true {
                "核验通过"
            } else {
                "发现异常"
            },
            brief(&v["firewall"], lang),
            v["generation"]
        );
        feed_errors(v, en);
        if let Some(list) = v["issues"].as_array() {
            for issue in list {
                println!("  ! {}", brief(issue, lang));
            }
        }
        if let Some(list) = v["sources"].as_array() {
            for f in list {
                println!(
                    "  {}   {} 个网段   {} 秒前获取",
                    strval(&f["name"]),
                    f["count"],
                    (now() - f["fetched"].as_i64().unwrap_or(0)).max(0)
                );
            }
        }
        return;
    }
    if let Some(rows) = v.as_array() {
        entries(rows, lang);
        return;
    }
    if let Some(obj) = v.as_object() {
        for (k, x) in obj {
            if matches!(k.as_str(), "ssh_logging" | "ssh_signals") {
                continue;
            }
            if !en
                && matches!(k.as_str(), "next" | "confirmation_code" | "until")
                && v.get("pending").is_some()
            {
                continue;
            }
            if k == "sources"
                && x.as_array()
                    .is_some_and(|a| a.first().is_some_and(|f| f.is_object()))
            {
                for f in x.as_array().unwrap() {
                    println!(
                        "  {}  {} · {} · {}s",
                        local(k, lang),
                        strval(&f["name"]),
                        f["count"],
                        (now() - f["fetched"].as_i64().unwrap_or(0)).max(0)
                    )
                }
                continue;
            }
            if k == "changes"
                && let Some(changes) = x.as_object()
            {
                for (name, change) in changes {
                    if let Some(c) = change.get("device_change").filter(|d| d.is_object()) {
                        if let Some(id) = c["new_fingerprint"].as_str() {
                            println!(
                                "  {}  {}  {id}",
                                if en { "New key" } else { "新公钥" },
                                c["device"]
                            );
                        }
                        if let Some(id) = c["remove_after_login"].as_str() {
                            println!(
                                "  {}  {id}",
                                if en {
                                    "Revoke after verification"
                                } else {
                                    "验证后自动吊销"
                                }
                            );
                        }
                        if c["key_only_after_login"] == true {
                            println!(
                                "  {}",
                                if en {
                                    "All users will require public key authentication. Two separate SSH confirmations required."
                                } else {
                                    "整台主机将仅允许公钥登录，需两次独立 SSH 验证。"
                                }
                            );
                        }
                        continue;
                    }
                    if name == "ssh_auth"
                        && (change["after"]["verbose"] == true)
                            != (change["before"]["verbose"] == true)
                    {
                        println!(
                            "  {}",
                            match (en, change["after"]["verbose"] == true) {
                                (false, true) =>
                                    "全局 LogLevel → VERBOSE。日志量将增加，系统日志会包含来源与指纹。请在新连接中确认。",
                                (false, false) =>
                                    "移除托管 LogLevel，恢复系统日志设置。公钥失败可能漏记。",
                                (true, true) =>
                                    "Global LogLevel → VERBOSE. More logs, including sources and fingerprints. Confirm in a fresh connection.",
                                (true, false) =>
                                    "Remove managed LogLevel. System settings may omit key failures.",
                            }
                        );
                    }
                    if name == "defense"
                        && let Some(next) = change["after"].as_object()
                    {
                        for (field, value) in next {
                            let old = &change["before"][field];
                            if old != value {
                                println!(
                                    "  {}  {} → {}",
                                    local(field, lang),
                                    brief(old, lang),
                                    brief(value, lang)
                                );
                            }
                        }
                        continue;
                    }
                    let name = if !en && name == "ports" {
                        "转发端口"
                    } else {
                        local(name, lang)
                    };
                    if !en && change.get("covered").is_some() {
                        println!(
                            "  {name}  ·  {}  ·  仍生效的来源 {}",
                            if change["covered"] == false {
                                "未覆盖"
                            } else if change["observe"] == true {
                                "仅观察"
                            } else {
                                "执行拦截"
                            },
                            series(&change["sources"])
                        );
                        for (key, desc) in [("before", "原规则"), ("after", "新规则")] {
                            if change[key].is_null() {
                                println!("    {desc}  无独立规则");
                            } else {
                                println!(
                                    "    {desc}  跳过 {} · 白名单 {} · 黑名单 {} · 仅观察 {}",
                                    series(&change[key]["skip"]),
                                    series(&change[key]["allow"]),
                                    series(&change[key]["block"]),
                                    brief(&change[key]["observe"], lang)
                                );
                            }
                        }
                    } else if change.get("added").is_some() {
                        for (sign, op) in [("+", "added"), ("-", "removed")] {
                            if let Some(items) = change[op].as_array() {
                                for item in items {
                                    println!("  {sign} {name}  {}", brief(item, lang));
                                }
                            }
                        }
                    } else {
                        println!(
                            "  {name}    {} → {}",
                            brief(&change["before"], lang),
                            brief(&change["after"], lang)
                        );
                    }
                }
                continue;
            }
            if k == "discovery" {
                display(x, lang);
                continue;
            }
            if let Some(rows) = x.as_array()
                && matches!(
                    k.as_str(),
                    "incidents"
                        | "source_stats"
                        | "bindings"
                        | "findings"
                        | "authorized_keys"
                        | "changes"
                )
            {
                println!("\n  {}   {} ", local(k, lang), rows.len());
                for row in rows {
                    let f = |key: &str| brief(&row[key], lang);
                    match k.as_str() {
                        "incidents" => println!(
                            "  #{}  {}  {}  {}  ×{}  {}\n    {}  {}",
                            f("id"),
                            stamp(&row["time"]),
                            f("level"),
                            f("kind"),
                            f("count"),
                            if row["resolved"].is_null() {
                                ""
                            } else if en {
                                "[reviewed]"
                            } else {
                                "[已审阅]"
                            },
                            f("subject"),
                            f("detail")
                        ),
                        "bindings" => println!(
                            "  {} {}  {}  {} → {}  {}  {}",
                            f("engine"),
                            f("id"),
                            f("addr"),
                            f("entry"),
                            f("inside"),
                            f("scope"),
                            f("coverage")
                        ),
                        "source_stats" => println!(
                            "  {:<10} {}  {} {}  {} {}  {} {}s\n    {}   {}  {}",
                            f("name"),
                            f("mode"),
                            if en { "entries" } else { "条目" },
                            f("entries"),
                            if en { "hits" } else { "命中" },
                            f("hits"),
                            if en { "age" } else { "缓存" },
                            f("age_seconds"),
                            f("provider"),
                            if row["stale"] == true {
                                "⚠ stale"
                            } else {
                                ""
                            },
                            f("change")
                        ),
                        "findings" => println!(
                            "  [{}] {} / {}   {}\n    {}  ·  {}",
                            f("level"),
                            f("group"),
                            f("check"),
                            f("evidence"),
                            f("action"),
                            f("recovery")
                        ),
                        "changes" => {
                            println!("  {}  {}  {}", f("change"), f("type"), f("target"));
                            if row["type"] == "ssh_key" {
                                for (field, mark) in [("keys_added", "+"), ("keys_removed", "−")]
                                {
                                    if let Some(list) = row[field].as_array() {
                                        for key in list {
                                            println!("    {mark} {}", brief(key, lang));
                                        }
                                    }
                                }
                            }
                        }
                        _ => println!("  {}", brief(row, lang)),
                    }
                }
                continue;
            }
            if matches!(
                k.as_str(),
                "defense" | "defaults" | "connection" | "managed" | "backup"
            ) && let Some(map) = x.as_object()
            {
                println!("  {}", local(k, lang));
                for (key, y) in map {
                    println!("    {:24}  {}", local(key, lang), brief(y, lang));
                }
                continue;
            }
            if k == "assessment" {
                println!("\n  {}", local(k, lang));
                display(x, lang);
                continue;
            }
            if k == "checks"
                && let Some(checks) = x.as_object()
            {
                for (name, val) in checks {
                    let result = match (val.as_bool(), en) {
                        (Some(true), true) => "OK",
                        (Some(true), false) => "通过",
                        (Some(false), true) => "Review",
                        (Some(false), false) => "需复核",
                        (None, true) => "Unknown",
                        _ => "未知",
                    };
                    println!("  {result}    {}", local(name, lang));
                }
                continue;
            }
            if matches!(k.as_str(), "free" | "disk" | "ssh_recent")
                && let Some(text) = x.as_str()
            {
                println!("  {}", local(k, lang));
                for line in text.lines() {
                    println!(
                        "    {}",
                        line.chars().filter(|c| !c.is_control()).collect::<String>()
                    );
                }
                continue;
            }
            if k == "ssh_move" || (k == "policy_digest" && v.get("pending").is_some()) {
                continue;
            }
            println!("  {:<14}  {}", local(k, lang), brief(x, lang));
        }
        action(v, en);
    } else {
        println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
    }
}
