//! Gmail in a piece of glass: inbox, one message and a composer. All strings here stay plain
//! English for now, like the service's own name.
use crate::state::*;
use crate::ui::*;
use smooth_core::config::Clock;
use smooth_core::date::{clock, minutes, Date};
use smooth_core::mail as core_mail;
use smooth_core::{rect, Rect};
use smooth_platform::util;

pub const SIZE: (f32, f32) = (790.0, 620.0);
const PAD: f32 = 18.0;
const ROW: f32 = 78.0;
const BODY_SIZE: f32 = 13.5;
const BODY_LINE: f32 = 20.0;

pub fn size(ctx: Ctx) -> (f32, f32) {
    (SIZE.0, SIZE.1.min(ctx.h - 90.0))
}

fn shorten(sh: &smooth_compose::painter::Shared, s: &str, width: f32, size: f32, weight: u16) -> String {
    let s = s.replace(['\r', '\n'], " ");
    if sh.measure(&s, size, weight, None).0 <= width {
        return s;
    }
    let mut out = String::new();
    for c in s.chars() {
        let next = format!("{out}{c}…");
        if sh.measure(&next, size, weight, None).0 > width {
            break;
        }
        out.push(c);
    }
    if out.is_empty() {
        out.push('…');
    } else {
        out.push('…');
    }
    out
}

fn month(m: u8) -> &'static str {
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(m as usize).clamp(1, 12) - 1]
}

fn short_date(secs: i64) -> String {
    if secs <= 0 {
        return String::new();
    }
    let local = util::to_local(secs);
    let now = util::local_now();
    let (d, today) = (Date::of(local), Date::of(now));
    if d == today {
        clock(minutes(local), true)
    } else if d == today.add(-1) {
        "Yesterday".into()
    } else if d.y == today.y {
        format!("{} {}", month(d.m), d.d)
    } else {
        format!("{} {}, {}", month(d.m), d.d, d.y)
    }
}

fn long_date(secs: i64, h24: bool) -> String {
    if secs <= 0 {
        return String::new();
    }
    let local = util::to_local(secs);
    let d = Date::of(local);
    format!("{} {}, {} · {}", month(d.m), d.d, d.y, clock(minutes(local), h24))
}

fn wrapped(ui: &Ui, s: &str, r: Rect, size: f32, weight: u16, color: smooth_core::color::Color) -> f32 {
    let h = ui.p.shared().measure(s, size, weight, Some(r.w)).1;
    ui.p.text(s, rect(r.x, r.y, r.w, h + 1.0), smooth_compose::TextStyle { size, weight, align: smooth_compose::Align::Left, color, wrap: true });
    h
}

fn footer(ui: &mut Ui, foot: Rect) {
    let m = &ui.st.mail;
    let c = ui.c;
    if let Some(e) = &m.error {
        ui.text(&shorten(ui.p.shared(), e, foot.w, 12.0, 400), rect(foot.x, foot.y, foot.w, foot.h), 12.0, 400, c.bad);
    } else if let Some(n) = &m.notice {
        ui.text(&shorten(ui.p.shared(), n, foot.w, 12.0, 400), rect(foot.x, foot.y, foot.w, foot.h), 12.0, 400, c.good);
    } else if m.signed_in {
        let text = match m.unread {
            0 => "Inbox is up to date".to_string(),
            1 => "1 unread in Inbox".to_string(),
            n => format!("{n} unread in Inbox"),
        };
        let text = if m.loading_list && !m.items.is_empty() { format!("{text} · Refreshing…") } else { text };
        ui.text(&text, rect(foot.x, foot.y, foot.w, foot.h), 12.0, 400, c.faint);
    }
}

pub fn draw(ui: &mut Ui, _: &What) {
    let st = ui.st;
    let a = ui.p.area().inset(PAD, PAD);
    let m = &st.mail;
    if !m.loaded {
        ui.empty(a, g::MAIL, "Checking Gmail…", "Reading the encrypted account vault");
        return;
    }
    if !m.signed_in {
        auth(ui, a);
        return;
    }
    match m.mode {
        MailMode::List => list_frame(ui, a),
        MailMode::Read => read_frame(ui, a),
        MailMode::Compose => compose_frame(ui, a),
    }
}

fn auth(ui: &mut Ui, mut a: Rect) {
    let (st, c) = (ui.st, ui.c);
    let m = &st.mail;
    let mut head = a.cut_top(32.0);
    a.cut_top(8.0);
    ui.p.icon(g::MAIL, head.cut_left(26.0), 18.0, c.accent);
    head.cut_left(6.0);
    ui.text("Gmail", head, 16.0, 600, c.text);
    let foot = a.cut_bottom(24.0);
    a.cut_bottom(6.0);
    footer(ui, foot);
    if m.auth_waiting {
        let r = a;
        ui.empty(rect(r.x, r.y + 40.0, r.w, 110.0), g::LINK, "Waiting for Google sign-in", "Finish in your browser. This panel continues by itself.");
        let mid = rect(r.cx() - 70.0, r.y + 190.0, 140.0, 36.0);
        ui.button(mid, None, "Cancel", Kind::Normal, Act::MailCancelAuth);
        ui.center("The browser tab can stay open if you cancel.", rect(r.x, r.y + 236.0, r.w, 18.0), 12.0, 400, c.faint);
        return;
    }
    ui.text("Connect Gmail", a.cut_top(26.0), 17.0, 600, c.text);
    a.cut_top(4.0);
    if m.configured {
        wrapped(ui, "Your Google OAuth client is saved and encrypted for this Windows account. Sign in to load your Gmail inbox.", rect(a.x, a.y, a.w - 20.0, 46.0), 13.0, 400, c.dim);
        a.cut_top(52.0);
        let card = a.cut_top(58.0);
        ui.card(card);
        let mut q = card.inset(14.0, 0.0);
        ui.p.icon(g::CHECK, q.cut_left(24.0), 16.0, c.good);
        q.cut_left(6.0);
        ui.text("OAuth desktop client saved", q, 13.5, 600, c.text);
        a.cut_top(14.0);
        let mut buttons = a.cut_top(38.0);
        let open = buttons.cut_right(164.0);
        buttons.cut_right(8.0);
        let sign = buttons.cut_left(210.0);
        ui.button(sign, Some(g::PERSON), "Sign in with Google", Kind::Primary, Act::MailSignIn);
        ui.button(open, Some(g::GLOBE), "Open Google Cloud", Kind::Normal, Act::Url(core_mail::CONSOLE_URL.into()));
        a.cut_top(12.0);
        let mut row = a.cut_top(32.0);
        ui.button(row.cut_left(150.0), Some(g::DELETE), "Forget client", Kind::Quiet, Act::MailForget);
        ui.center("You can close this panel while the browser is open.", rect(a.x, a.bottom() - 44.0, a.w, 18.0), 12.0, 400, c.faint);
        return;
    }
    wrapped(
        ui,
        "Gmail uses your own Google OAuth desktop client. In Google Cloud, enable the Gmail API, then create an OAuth client of type Desktop app. Smooth signs in with Google's loopback flow and PKCE, and encrypts the client secret and tokens with Windows DPAPI.",
        rect(a.x, a.y, a.w - 24.0, 76.0),
        12.5,
        400,
        c.dim,
    );
    a.cut_top(82.0);
    let mut links = a.cut_top(32.0);
    ui.button(links.cut_left(160.0), Some(g::GLOBE), "Open Google Cloud", Kind::Normal, Act::Url(core_mail::CONSOLE_URL.into()));
    links.cut_left(8.0);
    ui.button(links.cut_left(132.0), Some(g::GLOBE), "Gmail API", Kind::Normal, Act::Url(core_mail::GMAIL_API_URL.into()));
    a.cut_top(12.0);
    let id = a.cut_top(38.0);
    ui.field(id, Field::MailClientId, "OAuth client ID", Some(g::KEY), 13.5);
    a.cut_top(8.0);
    let secret = a.cut_top(38.0);
    ui.field(secret, Field::MailClientSecret, "OAuth client secret", Some(g::KEY), 13.5);
    a.cut_top(14.0);
    ui.button(a.cut_top(40.0), Some(g::PERSON), "Sign in with Google", Kind::Primary, Act::MailSignIn);
    a.cut_top(12.0);
    wrapped(
        ui,
        "Keep this panel open while the browser starts; you can close it after the Google page opens. If the Google Cloud app is still in Testing mode, Google expires the sign-in after 7 days and Smooth will ask you to sign in again.",
        rect(a.x, a.y, a.w - 24.0, 52.0),
        11.5,
        400,
        c.faint,
    );
}

/// A verification code from unread mail, above everything else in Gmail.
fn code_banner(ui: &mut Ui, b: Rect, item: &smooth_core::mail::MailCode, copied: bool, more: usize) {
    let c = ui.c;
    let sh = ui.p.shared();
    ui.p.fill(b, 16.0, c.accent.alpha(0.16));
    let q = b.inset(16.0, 0.0);
    let button = rect(q.right() - 112.0, q.cy() - 18.0, 112.0, 36.0);
    let w = button.x - 12.0 - (q.x + 24.0);
    let sender = if item.from.is_empty() { item.subject.as_str() } else { item.from.as_str() };
    let mut label = format!("Verification code · {sender}");
    if more > 0 {
        label.push_str(&format!(" · +{more} more"));
    }
    ui.p.icon(g::KEY, rect(q.x, b.y + 12.0, 18.0, 18.0), 14.0, c.accent);
    ui.text(&shorten(sh, &label, w.max(40.0), 11.5, 600), rect(q.x + 24.0, b.y + 9.0, w.max(40.0), 18.0), 11.5, 600, c.accent);
    ui.text(&shorten(sh, &item.code, w.max(40.0), 24.0, 600), rect(q.x + 24.0, b.y + 28.0, w.max(40.0), 30.0), 24.0, 600, c.text);
    let act = Act::MailCopy(item.code.clone());
    if copied {
        ui.button(button, Some(g::CHECK), "Copied", Kind::Normal, act);
    } else {
        ui.button(button, Some(g::COPY), "Copy code", Kind::Primary, act);
    }
}

fn list_frame(ui: &mut Ui, mut a: Rect) {
    let (st, c) = (ui.st, ui.c);
    let m = &st.mail;
    let sh = ui.p.shared();
    let mut head = a.cut_top(36.0);
    a.cut_top(8.0);
    ui.p.icon(g::MAIL, head.cut_left(24.0), 18.0, c.accent);
    head.cut_left(7.0);
    ui.text("Gmail", head.cut_left(52.0), 16.0, 600, c.text);
    let compose = head.cut_right(110.0);
    head.cut_right(6.0);
    let logout = head.cut_right(30.0).center(30.0, 30.0);
    ui.icon_button(logout, g::SIGN_OUT, "Sign out of Gmail", Act::MailLogout);
    head.cut_right(1.0);
    let mark_read = head.cut_right(32.0).center(32.0, 32.0);
    let mark_label = if m.marking_read { "Marking all as read" } else { "Mark all as read" };
    ui.icon_button(mark_read, g::CHECK, mark_label, Act::MailMarkAllRead);
    head.cut_right(1.0);
    let refresh = head.cut_right(32.0).center(32.0, 32.0);
    ui.icon_button(refresh, g::REFRESH, "Refresh inbox", Act::MailRefresh);
    head.cut_right(8.0);
    let email = shorten(sh, &m.email, head.w, 12.0, 400);
    ui.text(&email, head, 12.0, 400, c.dim);
    ui.button(compose, Some(g::EDIT), "Compose", Kind::Primary, Act::MailCompose);
    if let Some(item) = m.codes.first() {
        let banner = a.cut_top(68.0);
        a.cut_top(10.0);
        let copied = m.copied.as_deref() == Some(item.code.as_str());
        code_banner(ui, banner, item, copied, m.codes.len().saturating_sub(1));
    }
    let segments: Vec<(String, bool, Act)> = core_mail::MailFilter::ALL.iter().map(|f| (f.label().to_string(), m.filter == *f, Act::MailFilter(*f))).collect();
    ui.segments(a.cut_top(34.0), &segments);
    a.cut_top(8.0);
    let mut search = a.cut_top(38.0);
    a.cut_top(10.0);
    let go = search.cut_right(40.0);
    search.cut_right(6.0);
    ui.field(search, Field::MailSearch, "Search all mail — press Enter", Some(g::SEARCH), 13.5);
    ui.button(go, Some(g::SEARCH), "", Kind::Normal, Act::Submit(Field::MailSearch));
    let foot = a.cut_bottom(24.0);
    a.cut_bottom(4.0);
    footer(ui, foot);
    if m.items.is_empty() {
        if m.loading_list {
            ui.empty(a, g::MAIL, "Loading mail…", "Talking to Gmail");
        } else if !m.query.trim().is_empty() {
            ui.empty(a, g::SEARCH, "No matches", &format!("Nothing found for “{}”", shorten(sh, m.query.trim(), a.w - 80.0, 12.0, 400)));
        } else if m.filter == core_mail::MailFilter::All {
            ui.empty(a, g::MAIL, "No messages", "Your inbox is empty");
        } else {
            ui.empty(a, g::MAIL, "No messages", &format!("Nothing in {}", m.filter.label()));
        }
        return;
    }
    ui.out.body = Some((a, m.items.len() as f32 * ROW));
}

fn list_body(ui: &mut Ui) {
    let (st, c) = (ui.st, ui.c);
    let sh = ui.p.shared();
    let mail = &st.mail;
    let mut a = ui.p.area();
    for item in &mail.items {
        let r = a.cut_top(ROW);
        let card = rect(r.x, r.y, r.w, r.h - 8.0);
        ui.card(card);
        if item.unread {
            ui.p.fill(rect(card.x + 12.0, card.y + 15.5, 7.0, 7.0), 3.5, c.accent);
        }
        let left = card.x + 27.0;
        let w = card.w - 27.0 - 88.0;
        let from = shorten(sh, if item.from.is_empty() { &item.email } else { &item.from }, w, 13.5, if item.unread { 600 } else { 400 });
        ui.text(&from, rect(left, card.y + 9.0, w, 20.0), 13.5, if item.unread { 600 } else { 400 }, if item.unread { c.text } else { c.dim });
        let date = short_date(item.date);
        ui.right(&date, rect(card.right() - 80.0, card.y + 10.0, 68.0, 18.0), 11.5, 400, c.faint);
        let subject = shorten(sh, &item.subject, card.w - 40.0, 13.0, if item.unread { 600 } else { 400 });
        ui.text(&subject, rect(left, card.y + 29.0, card.w - 40.0, 19.0), 13.0, if item.unread { 600 } else { 400 }, c.text);
        let snippet = shorten(sh, &item.snippet, card.w - 40.0, 12.0, 400);
        ui.text(&snippet, rect(left, card.y + 48.0, card.w - 40.0, 18.0), 12.0, 400, c.dim);
        let label = format!("{}: {}", if item.from.is_empty() { &item.email } else { &item.from }, item.subject);
        let s = ui.spot(card, &label, 16.0, Act::MailOpen(item.id.clone()));
        s.detail = format!("{}{}", if item.unread { "Unread · " } else { "" }, item.snippet);
    }
}

fn read_frame(ui: &mut Ui, mut a: Rect) {
    let (st, c) = (ui.st, ui.c);
    let m = &st.mail;
    let code = m.opened.as_ref().and_then(|msg| m.codes.iter().find(|x| x.message_id == msg.id).map(|x| x.code.clone()).or_else(|| core_mail::extract_code(&msg.subject, &msg.body)));
    let mut head = a.cut_top(36.0);
    a.cut_top(4.0);
    let reply = head.cut_right(96.0);
    head.cut_right(6.0);
    if let Some(code) = &code {
        let copy = head.cut_right(124.0);
        head.cut_right(6.0);
        let copied = m.copied.as_deref() == Some(code.as_str());
        if copied {
            ui.button(copy, Some(g::CHECK), "Copied", Kind::Primary, Act::MailCopy(code.clone()));
        } else {
            ui.button(copy, Some(g::COPY), "Copy code", Kind::Primary, Act::MailCopy(code.clone()));
        }
    }
    let back = head.cut_right(32.0).center(32.0, 32.0);
    ui.icon_button(back, g::BACK, "Back to inbox", Act::MailBack);
    head.cut_right(8.0);
    ui.text("Message", head, 15.0, 600, c.text);
    if code.is_some() {
        ui.button(reply, Some(g::REPLY), "Reply", Kind::Normal, Act::MailReply);
    } else {
        ui.button(reply, Some(g::REPLY), "Reply", Kind::Primary, Act::MailReply);
    }
    let foot = a.cut_bottom(24.0);
    a.cut_bottom(4.0);
    footer(ui, foot);
    let Some(msg) = &m.opened else {
        if m.loading_msg {
            ui.empty(a, g::MAIL, "Opening message…", "Talking to Gmail");
        } else {
            ui.empty(a, g::MAIL, "Nothing to show", "Go back and choose a message");
        }
        return;
    };
    let sh = ui.p.shared();
    let text_w = (a.w - 12.0).max(100.0);
    let subject_h = sh.measure(&msg.subject, 18.5, 600, Some(text_w)).1;
    let blocks = msg.html.as_deref().map(core_mail::parse_html).unwrap_or_default();
    let rich = blocks.iter().any(|b| !b.spans.is_empty() || matches!(b.kind, core_mail::HtmlKind::Rule));
    let body_h = if rich { super::mail_rich::height(ui, &blocks, text_w) } else { sh.measure(&msg.body, BODY_SIZE, 400, Some(text_w)).1 };
    ui.out.body = Some((a, subject_h + 66.0 + body_h + 20.0));
}

fn read_body(ui: &mut Ui) {
    let (st, c) = (ui.st, ui.c);
    let Some(msg) = st.mail.opened.clone() else { return };
    let sh = ui.p.shared();
    let a = ui.p.area();
    let text_w = (a.w - 12.0).max(100.0);
    let mut q = rect(a.x + 6.0, a.y + 4.0, text_w, a.h);
    let subject_h = wrapped(ui, &msg.subject, rect(q.x, q.y, q.w, 100.0), 18.5, 600, c.text);
    q.cut_top(subject_h + 9.0);
    let from = if msg.from.is_empty() { msg.from_email.clone() } else { format!("{}  <{}>", msg.from, msg.from_email) };
    ui.text(&shorten(sh, &from, q.w, 13.0, 600), rect(q.x, q.y, q.w, 19.0), 13.0, 600, c.text);
    q.cut_top(21.0);
    let to = shorten(sh, &format!("to {}", msg.to), q.w, 12.0, 400);
    ui.text(&to, rect(q.x, q.y, q.w, 17.0), 12.0, 400, c.dim);
    q.cut_top(18.0);
    let date_line = long_date(
        msg.date,
        match st.cfg.general.clock {
            Clock::Auto => st.look.h24,
            Clock::H24 => true,
            Clock::H12 => false,
        },
    );
    ui.text(&date_line, rect(q.x, q.y, q.w, 17.0), 12.0, 400, c.faint);
    q.cut_top(24.0);
    let b = rect(q.x, q.y + 4.0, q.w, 100_000.0);
    let blocks = msg.html.as_deref().map(core_mail::parse_html).unwrap_or_default();
    let rich = blocks.iter().any(|x| !x.spans.is_empty() || matches!(x.kind, core_mail::HtmlKind::Rule));
    if rich {
        super::mail_rich::draw(ui, &blocks, b);
    } else {
        wrapped(ui, &msg.body, b, BODY_SIZE, 400, c.text);
    }
}

fn compose_frame(ui: &mut Ui, mut a: Rect) {
    let (st, c) = (ui.st, ui.c);
    let m = &st.mail;
    let mut head = a.cut_top(36.0);
    a.cut_top(8.0);
    let send_w = if m.sending { 116.0 } else { 92.0 };
    let send = head.cut_right(send_w);
    head.cut_right(6.0);
    let back = head.cut_right(32.0).center(32.0, 32.0);
    ui.icon_button(back, g::BACK, "Back to inbox", Act::MailBack);
    head.cut_right(8.0);
    let replying = m.in_reply_to.is_some();
    ui.text(if replying { "Reply" } else { "New message" }, head, 15.0, 600, c.text);
    if m.sending {
        ui.button(send, None, "Sending…", Kind::Normal, Act::None);
    } else {
        ui.button(send, Some(g::SEND), "Send", Kind::Primary, Act::MailSend);
    }
    let to = a.cut_top(38.0);
    a.cut_top(7.0);
    ui.field(to, Field::MailTo, "To", Some(g::PERSON), 13.5);
    let subject = a.cut_top(38.0);
    a.cut_top(8.0);
    ui.field(subject, Field::MailSubject, "Subject", None, 13.5);
    let foot = a.cut_bottom(24.0);
    a.cut_bottom(2.0);
    if let Some(e) = &m.error {
        ui.text(&shorten(ui.p.shared(), e, foot.w, 12.0, 400), foot, 12.0, 400, c.bad);
    } else if let Some(n) = &m.notice {
        ui.text(&shorten(ui.p.shared(), n, foot.w, 12.0, 400), foot, 12.0, 400, c.good);
    } else {
        ui.text("Enter for a new line · Ctrl+Enter to send", foot, 12.0, 400, c.faint);
    }
    let sh = ui.p.shared();
    let text = st.draft(Field::MailBody);
    let inner_w = (a.w - 20.0).max(80.0);
    let text_h = sh.measure(text, BODY_SIZE, 400, Some(inner_w)).1;
    let field_h = (text_h + 26.0).max(220.0).min(2000.0);
    ui.out.body = Some((a, field_h));
}

fn compose_body(ui: &mut Ui) {
    let (st, c) = (ui.st, ui.c);
    let f = Field::MailBody;
    let on = st.field == Some(f);
    let size = BODY_SIZE;
    let line_h = BODY_LINE;
    let a = ui.p.area();
    let sh = ui.p.shared();
    let text_src = st.draft(f);
    let text_h = sh.measure(text_src, size, 400, Some((a.w - 20.0).max(80.0))).1;
    let field_h = (text_h + 26.0).max(220.0);
    let outer = rect(a.x, a.y, a.w, field_h);
    ui.p.fill(outer, 14.0, if on { c.raised } else { c.well });
    let r = outer.inset(10.0, 10.0);
    let empty = Default::default();
    let t = st.drafts.get(&f).unwrap_or(&empty);
    let s = ui.spot(r, "Message", 14.0, Act::Field(f));
    s.role = Role::Field;
    s.glow = None;
    ui.out.edits.push((f, r, size));
    let shown = if on { t.display_text() } else { t.text.clone() };
    let width = r.w.max(40.0);
    let lines = body_lines(sh, &shown, width, size);
    let sel = t.selection();
    ui.p.clip(rect(r.x, r.y, r.w, r.h));
    if on && sel.0 != sel.1 {
        for (i, (start, end, line)) in lines.iter().enumerate() {
            let l = sel.0.max(*start).saturating_sub(*start).min(end.saturating_sub(*start));
            let rr = sel.1.min(*end).saturating_sub(*start).min(end.saturating_sub(*start));
            if rr > l {
                let chars: Vec<char> = line.chars().collect();
                let x0 = sh.measure(&chars[..l.min(chars.len())].iter().collect::<String>(), size, 400, None).0;
                let x1 = sh.measure(&chars[..rr.min(chars.len())].iter().collect::<String>(), size, 400, None).0;
                ui.p.fill(rect(r.x + x0, r.y + i as f32 * line_h + (line_h - size * 1.35) / 2.0, (x1 - x0).max(1.0), size * 1.35), 3.0, c.accent.alpha(0.35));
            }
        }
    }
    for (i, (_, _, line)) in lines.iter().enumerate() {
        let y = r.y + i as f32 * line_h;
        if y > outer.bottom() - 4.0 {
            break;
        }
        if !line.is_empty() {
            ui.text(line, rect(r.x, y + (line_h - size * 1.35) / 2.0, r.w + 200.0, line_h), size, 400, c.text);
        }
    }
    if shown.is_empty() {
        ui.text("Write a message…", rect(r.x, r.y + (line_h - size * 1.35) / 2.0, r.w, line_h), size, 400, c.faint);
    }
    ui.p.unclip();
    if on {
        let (cx, cy) = body_caret(sh, &shown, width, size, t.display_caret(), line_h);
        ui.out.caret = Some(rect(r.x + cx, r.y + cy + (line_h - size * 1.35) / 2.0, 1.6, size * 1.35));
    }
}

pub fn body(ui: &mut Ui) {
    match ui.st.mail.mode {
        MailMode::List => list_body(ui),
        MailMode::Read => read_body(ui),
        MailMode::Compose => compose_body(ui),
    }
}
