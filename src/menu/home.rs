//! The grid and search use the same absolute IDs on every terminal size.
use super::*;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    terminal,
};
use std::time::Duration;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

fn clip(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.into();
    }
    let mut n = 1;
    let mut s: String = text
        .chars()
        .take_while(|c| {
            n += c.width().unwrap_or(0);
            n <= width
        })
        .collect();
    s.push('…');
    s
}
fn dimensions() -> (usize, usize) {
    let (w, h) = terminal::size().unwrap_or((80, 24));
    (
        if w == 0 { 80 } else { w as usize },
        if h == 0 { 24 } else { h as usize },
    )
}
struct Raw;
impl Drop for Raw {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}
struct View {
    data: Value,
    services: String,
    trend: String,
    fallback: String,
}
impl View {
    fn read(db: &Db) -> Self {
        let (data, fallback) = match summary(db) {
            Ok(v) => (v, String::new()),
            Err(e) => (json!({"verification":"fault"}), e.to_string()),
        };
        // A failed fast status read must not hide the recovery controls.
        let mut data = data;
        if data["configured"] == true {
            data["journal_active"] = json!(defense::journal_active());
            data["ssh_logging"] = ssh_auth::logging();
        }
        if !fallback.is_empty()
            && let Ok(Some(p)) = db.get::<policy::Pending>("pending")
        {
            data["pending_until"] = json!(p.deadline);
        }
        let trend = (|| -> Result<String> {
            let mut q =
                db.0.prepare("SELECT drops FROM days ORDER BY day DESC LIMIT 14")?;
            let values = q
                .query_map([], |r| r.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let max = values.iter().max().copied().unwrap_or(1).max(1);
            Ok(values
                .iter()
                .rev()
                .map(|v| {
                    ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█']
                        [(*v as f64 / max as f64 * 7.).clamp(0., 7.) as usize]
                })
                .collect())
        })()
        .unwrap_or_default();
        let services = host::services().join(", ");
        Self {
            data,
            trend,
            services,
            fallback,
        }
    }
    fn pending(&self) -> Option<i64> {
        self.data["pending_until"].as_i64()
    }
}
#[derive(Default)]
struct Nav {
    query: String,
    page: usize,
    focus: Option<usize>,
    message: String,
}
struct Layout {
    width: usize,
    cols: usize,
    per_page: usize,
    pages: usize,
    filter: bool,
    ids: Vec<usize>,
}
fn address_input(s: &str) -> bool {
    (s.contains(':') || s.contains('.'))
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
}
impl Layout {
    fn new(nav: &Nav, width: usize, height: usize) -> Self {
        let cols = if width >= 80 {
            4
        } else if width >= 48 {
            2
        } else {
            1
        };
        let raw = nav.query.trim().trim_start_matches('/').trim();
        let filter = !raw.is_empty()
            && !address_input(raw)
            && !raw.bytes().all(|b| b.is_ascii_digit())
            && !matches!(
                raw.to_ascii_lowercase().as_str(),
                "?" | "q" | "c" | "x" | "n" | "p"
            );
        let ids = items()
            .enumerate()
            .filter(|(_, entry)| !filter || entry.matches(raw))
            .map(|(n, _)| n + 1)
            .collect::<Vec<_>>();
        let per_page = if filter {
            height.saturating_sub(11).clamp(1, 18)
        } else {
            5 * cols * if height >= 23 { 2 } else { 1 }
        };
        let pages = ids.len().div_ceil(per_page).max(1);
        Self {
            width: width.saturating_sub(1).max(1),
            cols,
            per_page,
            pages,
            filter,
            ids,
        }
    }
    fn move_page(&self, nav: &mut Nav, delta: isize) {
        nav.page = nav.page.saturating_add_signed(delta).min(self.pages - 1);
        nav.focus = None;
    }
    fn step(&self, nav: &mut Nav, code: KeyCode) {
        if self.ids.is_empty() {
            return;
        }
        let first = nav.page * self.per_page;
        let i = match nav.focus {
            None if code == KeyCode::Up => (first + self.per_page).min(self.ids.len()) - 1,
            None => first,
            Some(i) => {
                let change = match code {
                    KeyCode::Left if !self.filter => -5,
                    KeyCode::Right if !self.filter => 5,
                    KeyCode::Up | KeyCode::Left => -1,
                    _ => 1,
                };
                i.saturating_add_signed(change).min(self.ids.len() - 1)
            }
        };
        nav.focus = Some(i);
        nav.page = i / self.per_page;
    }
}
impl Console<'_> {
    fn status_lines(&self, view: &View, width: usize) -> Vec<String> {
        let v = &view.data;
        let tr = |k: &str| local(strval(&v[k]), self.lang);
        let en = self.lang == "en";
        let compact = width < 68;
        let flag = |k: &str| {
            if v[k] == true {
                self.tr("开", "on")
            } else {
                self.tr("关", "off")
            }
        };
        let brand = format!("VPS Security {}", env!("CARGO_PKG_VERSION"));
        let title = if v["configured"] == true {
            format!(
                "{brand}   {}  ·  {}  ·  {}   #{}",
                tr("firewall"),
                tr("verification"),
                tr("profile"),
                v["generation"]
            )
        } else {
            format!("{brand}   {}", tr("verification"))
        };
        let high = v["open_24h"][2].as_i64().unwrap_or(0) + v["open_24h"][3].as_i64().unwrap_or(0);
        let mut lines = vec![if !compact {
            format!("{title}   {} {high}", self.tr("24h 待审高危", "24h High+"))
        } else {
            title
        }];
        if v["configured"] == true {
            let age = v["last_deep_check"]["at"]
                .as_i64()
                .map(|t| format!("{}s", (now() - t).max(0)))
                .unwrap_or_else(|| "—".into());
            let ports = series(&v["ports"]);
            let count = v["entry_count"].as_u64().unwrap_or(0);
            let fails = v["source_errors"]
                .as_object()
                .map_or(0, |m| m.len())
                .max(v["stale_count"].as_u64().unwrap_or(0) as usize);
            let trend = if view.trend.is_empty() {
                "—"
            } else {
                &view.trend
            };
            let ssh = &v["ssh"];
            let feeds = &v["feed_count"];
            let failed = &v["today_failed_utc"];
            let automatic = &v["auto_bans"];
            let permanent = &v["permanent_auto"];
            let guard = ui::defense_label(v, en);
            let journal = if v["journal_active"] == true {
                self.tr("运行", "on")
            } else {
                self.tr("异常", "off")
            };
            let coverage = ui::coverage(v, en);
            let drops = &v["drops_since_reload"];
            let logs = &v["observed_since_reload"];
            if compact {
                lines[0] = format!("VPS Security   {} · {}", tr("firewall"), tr("verification"));
                lines.push(format!(
                    "{}  SSH {ssh}  {} {count}  #{}",
                    tr("mode"),
                    self.tr("入口", "Rules"),
                    v["generation"]
                ));
                lines.push(if en {
                    format!("Auto {guard} · Log {journal} · Key {coverage}")
                } else {
                    format!("自动封禁 {guard} 日志{journal} 公钥{coverage}")
                });
                lines.push(if en {
                    format!("Fail UTC {failed} · Auto {automatic} · Perm {permanent}")
                } else {
                    format!("今日失败UTC {failed} 自动 {automatic} 永久 {permanent}")
                });
            } else {
                let services = if view.services.is_empty() {
                    "—"
                } else {
                    &view.services
                };
                lines.push(format!(
                    "{}   SSH {ssh}   {} {}   {} {count}   {} {age}",
                    tr("mode"),
                    self.tr("转发", "DNAT"),
                    clip(&ports, 14),
                    self.tr("独立入口", "Rules"),
                    self.tr("上次深检", "Last check")
                ));
                lines.push(if en {
                    format!("Auto-ban {guard} · Journal {journal} · Key {coverage} · Rate {} · Harden {} · Heal {} · Notify {}",flag("rate"),flag("harden"),flag("heal"),flag("telegram"))
                } else {
                    format!("自动封禁 {guard}  日志监听 {journal}  公钥日志{coverage}  限速 {}  加固 {}  自愈 {}  通知 {}",flag("rate"),flag("harden"),flag("heal"),flag("telegram"))
                });
                lines.push(if en {
                    format!("Fail today UTC {failed} · Auto {automatic} incl. {permanent} permanent · Feeds {feeds} err {fails} · {services}")
                } else {
                    format!("今日失败(UTC) {failed}  自动封禁 {automatic} (永久 {permanent})  来源 {feeds} 异常 {fails}  {services}")
                });
                lines.push(if en {
                    format!("Since reload   Drops {drops}   Observed {logs}   Daily {trend}")
                } else {
                    format!("重载后丢包 {drops}   观察命中 {logs}   每日丢包 {trend}")
                });
            }
        }
        let hint = if let Some(t) = view.pending() {
            let s = (t - now()).max(0);
            if let Some(to) = v["ssh_move"]["to"].as_u64() {
                let from = &v["ssh_move"]["from"];
                match (en, compact) {
                    (true, true) => format!("{s}s  SSH {to} C Keep  X Undo"),
                    (false, true) => format!("{s}s  新端口 {to}  C 确认 X 撤销"),
                    (true, false) => {
                        format!("SSH {from} → {to}   {s}s   C Confirm from {to}   X Undo")
                    }
                    (false, false) => {
                        format!("SSH {from} → {to} · 剩 {s} 秒   C 从新端口 {to} 确认   X 撤销")
                    }
                }
            } else {
                match (en, compact) {
                    (true, true) => format!("{s}s  C Confirm · X Cancel"),
                    (true, false) => format!("Pending · {s}s   C Confirm in fresh SSH   X Undo"),
                    (false, true) => format!("待确认 {s}s   C 确认   X 撤销"),
                    (false, false) => {
                        format!("待确认 · 剩 {s} 秒    C 在新 SSH 连接确认    X 撤销本次变更")
                    }
                }
            }
        } else if !view.fallback.is_empty() || v["verification"] == "fault" {
            format!(
                "{} {}",
                self.tr("状态异常，请先打开 01 健康检查", "Check failed · 01 Health"),
                view.fallback
            )
        } else if v["configured"] != true {
            if v["prefetched"] == true {
                self.tr(
                    "名单已缓存 · 重跑安装命令启用防护",
                    "Feeds ready · Re-run installer",
                )
            } else {
                self.tr(
                    "防护未启用 · 重跑安装命令完成初始化",
                    "Not active · Re-run installer",
                )
            }
            .into()
        } else if v["journal_active"] == false && v["guard"] == true {
            self.tr(
                "SSH 日志监听异常 · 01 检查服务",
                "SSH journal inactive · 01 Health",
            )
            .into()
        } else if v["firewall"] == "observe" {
            self.tr(
                "全局仅观察 · 20 查看拦截开关",
                "Observe only · 20 Review mode",
            )
            .into()
        } else if v["ssh_defense"] == "observe" {
            self.tr(
                "SSH 入口仅观察 · 17 查看端口规则",
                "SSH observe only · 17 Port rules",
            )
            .into()
        } else if let Some(t) = v["retry"]["due"].as_i64() {
            format!(
                "{}  {}s  ·  21 {}",
                strval(&v["retry"]["source"]),
                (t - now()).max(0),
                self.tr("查看重试原因", "Retry details")
            )
        } else if high > 0 {
            format!(
                "! {} {high}  ·  05 {}",
                self.tr("待审高危", "Open high+"),
                self.tr("查看事件中心", "Open incidents")
            )
        } else if v["ssh_logging"]["publickey"] == "partial" {
            self.tr(
                "公钥失败可能漏记 · 12 增强日志",
                "Missed key failures possible · 12 Logging",
            )
            .into()
        } else if v["feed_count"] == 0 {
            self.tr("离线策略 · 24 启用默认来源", "Offline · 24 Enable feeds")
                .into()
        } else if v["mode"] == "host" && detect_mode("auto") != "host" {
            self.tr("容器转发未覆盖 · 18 查看范围", "18 Check forwarded ports")
                .into()
        } else {
            self.tr("输入 IP 可直接查询拦截原因", "Enter an IP to diagnose")
                .into()
        };
        lines.push(hint);
        lines
    }
    fn render(&self, view: &View, nav: &Nav, l: &Layout, height: usize) -> String {
        let w = l.width;
        let style = |s: &str, code: &str| self.paint(code, &clip(s, w));
        let mut lines = vec![];
        let header = self.status_lines(view, w);
        let header_len = header.len();
        let compact = height < 17;
        for (i, line) in header.iter().enumerate() {
            if compact && i > 0 && i + 1 != header_len {
                continue;
            }
            let tone = if i == 0 {
                "1;36"
            } else if i + 1 == header_len {
                "1;33"
            } else {
                "0"
            };
            lines.push(style(&format!("  {line}"), tone));
        }
        if height >= 17 {
            lines.push(self.paint("2", &"─".repeat(w)));
        }
        let start = l.per_page * nav.page;
        let visible = &l.ids[start..(start + l.per_page).min(l.ids.len())];
        if l.filter {
            lines.push(style(
                &format!("  {}  {}", self.tr("搜索结果", "Results"), l.ids.len()),
                "1;36",
            ));
            if visible.is_empty() {
                lines.push(style(
                    self.tr(
                        "  无匹配，试试 IP、端口或名单",
                        "  No matches. Try IP or port.",
                    ),
                    "0",
                ));
            }
            for (index, &id) in visible.iter().enumerate() {
                let g = &GROUPS[(id - 1) / 5];
                let selected = nav.focus == Some(start + index);
                let line = format!(
                    "{} {id:02}  {}    /  {}",
                    if selected { "›" } else { " " },
                    self.label(item(id).unwrap().0),
                    self.tr(g.0, g.1)
                );
                lines.push(style(&line, if selected { "7" } else { "0" }));
            }
        } else {
            let cell = w / l.cols;
            for (block, ids) in visible.chunks(5 * l.cols).enumerate() {
                if block != 0 {
                    lines.push(String::new());
                }
                for row in 0..=5 {
                    let mut line = String::new();
                    for col in ids.chunks(5) {
                        let g = &GROUPS[(col[0] - 1) / 5];
                        let (s, tone) = if row == 0 {
                            (format!("  {}", self.tr(g.0, g.1)), "1;36")
                        } else {
                            let n = col[row - 1];
                            let selected = nav.focus == Some(n - 1);
                            let t = item(n).unwrap().0;
                            let code = if selected {
                                "7"
                            } else if t == Uninstall {
                                "31"
                            } else {
                                "0"
                            };
                            (
                                format!(
                                    "{} {n:02}  {}",
                                    if selected { "›" } else { " " },
                                    self.label(t)
                                ),
                                code,
                            )
                        };
                        let label = clip(&s, cell);
                        line.push_str(&self.paint(tone, &label));
                        line.push_str(&" ".repeat(cell.saturating_sub(label.width())));
                    }
                    lines.push(line.trim_end().into());
                }
            }
        }
        let pages = if l.pages > 1 {
            format!(" {}/{}  P/N  ", nav.page + 1, l.pages)
        } else {
            "  ".into()
        };
        let help = if address_input(nav.query.trim()) {
            if nav.query.trim().parse::<IpAddr>().is_ok() {
                self.tr("回车查询该 IP 的拦截原因", "Enter to check this IP")
            } else {
                self.tr(
                    "请输入完整的 IPv4 或 IPv6 地址",
                    "Complete the IPv4 or IPv6 address",
                )
            }
        } else if !self.ansi {
            self.tr(
                "编号 / 关键词   ? 帮助   0 退出",
                "ID / keyword   ? Help   0 Exit",
            )
        } else if l.filter {
            self.tr(
                "方向键选择  回车打开  Esc 清空",
                "Arrows select  Enter open  Esc clear",
            )
        } else if w < 52 {
            self.tr(
                "编号/搜索 K 凭据 W Web ? 帮助 0 退出",
                "ID/Search K Keys W Web ? Help 0 Exit",
            )
        } else if nav.focus.is_some() {
            self.tr(
                "方向键移动   回车打开   Esc 取消   ? 帮助   0 退出",
                "Arrows move   Enter open   Esc clear   ? Help   0 Exit",
            )
        } else {
            self.tr(
                "编号 / 搜索 / IP   方向键选择   K 凭据   W Web   ? 帮助   0 退出",
                "Number / search / IP   Arrows   K Credentials   W Web   ? Help   0 Exit",
            )
        };
        lines.push(style(
            &format!(
                "{pages}{}",
                if nav.message.is_empty() {
                    help
                } else {
                    &nav.message
                }
            ),
            if nav.message.is_empty() { "2" } else { "33" },
        ));
        lines.push(style(
            &format!("  {} > {}", self.tr("选择", "Select"), nav.query),
            "1",
        ));
        lines.join(if self.ansi { "\x1b[K\r\n" } else { "\n" })
    }
    fn choose(
        &self,
        nav: &mut Nav,
        l: &Layout,
        view: &View,
        seed: &mut Option<IpAddr>,
    ) -> Option<Choice> {
        if let Some(i) = nav.focus.and_then(|i| l.ids.get(i)) {
            return Some(Choice::Run(item(*i)?.0));
        }
        let text = nav.query.trim().to_owned();
        if text.is_empty() {
            return Some(Choice::Refresh);
        }
        if let Ok(ip) = text.parse::<IpAddr>() {
            *seed = Some(ip.to_canonical());
            return Some(Choice::Run(Explain));
        }
        if address_input(&text) {
            nav.message = self
                .tr("IP 格式无效，请修正地址", "Invalid IP. Check the address.")
                .into();
            return None;
        }
        match text.to_ascii_lowercase().as_str() {
            "q" | "0" => return Some(Choice::Exit),
            "?" => return Some(Choice::Help),
            "w" | "web" => return Some(Choice::Web),
            "k" | "credentials" | "凭据" | "修改密码" | "轮换" => {
                return Some(Choice::Credentials);
            }
            "c" | "x" if view.pending().is_some() => {
                return Some(Choice::Pending(text.eq_ignore_ascii_case("c")));
            }
            "n" | "p" => {
                nav.query.clear();
                l.move_page(
                    nav,
                    if text.eq_ignore_ascii_case("n") {
                        1
                    } else {
                        -1
                    },
                );
                return None;
            }
            _ => {}
        }
        if let Ok(n) = text.parse::<usize>()
            && let Some(task) = item(n)
        {
            return Some(Choice::Run(task.0));
        }
        if l.filter && !l.ids.is_empty() {
            if l.ids.len() == 1 {
                return Some(Choice::Run(item(l.ids[0])?.0));
            }
            nav.message = self
                .tr("输入结果编号或用方向键选择", "Number or arrows to select")
                .into();
            nav.focus = Some(nav.page * l.per_page);
        } else {
            nav.message = self
                .tr(
                    "无匹配 · 输入 01–40、IP 或关键词",
                    "Try 01–40, an IP or a keyword",
                )
                .into();
            nav.query.clear();
        }
        None
    }
    pub(super) fn navigate(&self, page: &mut usize, seed: &mut Option<IpAddr>) -> Result<Choice> {
        let mut view = View::read(self.db);
        let mut nav = Nav {
            page: *page,
            ..Nav::default()
        };
        let raw = self.ansi && terminal::enable_raw_mode().is_ok();
        let _guard = raw.then_some(()).map(|_| Raw);
        let mut first = true;
        let mut dirty = true;
        let mut prior_width = 0;
        let mut last_tick = now();
        loop {
            let (w, h) = dimensions();
            let layout = Layout::new(&nav, w, h);
            if let Some(idx) = nav.focus {
                nav.page = idx / layout.per_page
            }
            nav.page = nav.page.min(layout.pages - 1);
            if dirty || prior_width != w {
                if self.ansi {
                    if first {
                        print!("\x1b[2J");
                    }
                    print!("\x1b[H");
                }
                print!("{}", self.render(&view, &nav, &layout, h));
                if self.ansi {
                    print!("\x1b[J");
                }
                io::stdout().flush()?;
                prior_width = w;
                first = false;
                dirty = false;
            }
            if !raw {
                let mut line = String::new();
                if io::stdin().read_line(&mut line)? == 0 {
                    return Ok(Choice::Exit);
                }
                nav.query = line.trim().to_string();
                nav.focus = None;
                let layout = Layout::new(&nav, w, h);
                nav.page = nav.page.min(layout.pages - 1);
                if let Some(c) = self.choose(&mut nav, &layout, &view, seed) {
                    *page = nav.page;
                    return Ok(c);
                }
                println!();
                dirty = true;
                continue;
            }
            if !event::poll(Duration::from_millis(250))? {
                if now() - last_tick >= if view.pending().is_some() { 1 } else { 5 } {
                    view = View::read(self.db);
                    last_tick = now();
                    dirty = true;
                }
                continue;
            }
            dirty = true;
            let k = match event::read()? {
                Event::Key(k) if k.kind != KeyEventKind::Release => k,
                _ => continue,
            };
            nav.message.clear();
            match k.code {
                KeyCode::Enter => {
                    if let Some(c) = self.choose(&mut nav, &layout, &view, seed) {
                        *page = if layout.filter { *page } else { nav.page };
                        return Ok(c);
                    }
                }
                KeyCode::Esc => {
                    nav.query.clear();
                    nav.focus = None;
                    nav.page = *page;
                }
                KeyCode::Char('c' | 'd') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(Choice::Exit);
                }
                KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    nav.query.clear();
                    nav.focus = None;
                    nav.page = 0;
                }
                KeyCode::Char(c)
                    if !c.is_control()
                        && !k
                            .modifiers
                            .intersects(KeyModifiers::ALT | KeyModifiers::CONTROL) =>
                {
                    if nav.focus.is_some() {
                        nav.query.clear();
                    }
                    if nav.query.len() < 128 {
                        nav.query.push(c);
                    }
                    nav.page = if layout.filter
                        || (!matches!(c, 'n' | 'p' | 'N' | 'P') && !c.is_ascii_digit())
                    {
                        0
                    } else {
                        nav.page
                    };
                    nav.focus = None;
                }
                KeyCode::Backspace => {
                    nav.query.pop();
                    nav.focus = None;
                    nav.page = 0;
                }
                KeyCode::Up | KeyCode::Down | KeyCode::Left | KeyCode::Right => {
                    layout.step(&mut nav, k.code)
                }
                KeyCode::PageUp => layout.move_page(&mut nav, -1),
                KeyCode::PageDown => layout.move_page(&mut nav, 1),
                _ => {}
            }
        }
    }
}
#[test]
fn layout_fits_ssh_sizes() {
    for (width, height, cols, pages) in [
        (80, 24, 4, 1),
        (48, 24, 2, 2),
        (40, 24, 1, 4),
        (40, 16, 1, 8),
    ] {
        let layout = Layout::new(&Nav::default(), width, height);
        assert_eq!((layout.cols, layout.pages), (cols, pages));
        let mut nav = Nav::default();
        for i in 0..40 {
            layout.step(&mut nav, KeyCode::Down);
            assert_eq!(nav.focus, Some(i));
            assert_eq!(nav.page, i / layout.per_page);
        }
    }
    assert_eq!(clip("中文ABC", 5), "中文…");
}
