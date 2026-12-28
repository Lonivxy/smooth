//! Now playing: a wide frosted glass player. The album sleeve with a record slipping out of it
//! takes the left side; the right holds the title, scrubber and transport, so the controls keep
//! their places from one song to the next.
use super::bar::music_color;
use super::home::player_target;
use crate::state::*;
use crate::ui::*;
use smooth_compose::Painter;
use smooth_core::color::{rgb, Color};
use smooth_core::date::countdown;
use smooth_core::i18n::tr;
use smooth_core::{rect, Rect};
use smooth_platform::media::Cmd;

const W: f32 = 780.0;
const H: f32 = 400.0;
const PAD: f32 = 28.0;
const ART: f32 = 300.0;
const ART_RADIUS: f32 = 28.0;

pub fn size(_st: &State, ctx: Ctx) -> (f32, f32) {
    (W.min(ctx.w - 24.0), H.min(ctx.h - 24.0))
}

/// Black or white, whichever reads better on the album colour.
fn ink_on(bg: Color) -> Color {
    let dark = rgb(0x101014);
    if bg.contrast(dark) >= bg.contrast(Color::WHITE) {
        dark
    } else {
        Color::WHITE
    }
}

fn equalizer(p: &mut Painter, r: Rect, tint: Color, playing: bool) {
    let heights = if playing { [6.0, 12.0, 9.0, 5.0] } else { [3.0, 7.0, 5.0, 3.0] };
    let base = r.cy() + 6.0;
    for (i, h) in heights.into_iter().enumerate() {
        let x = r.x + i as f32 * 5.5;
        p.fill(rect(x, base - h, 3.0, h), 1.5, tint);
    }
}

/// The record behind the sleeve. Its label takes the album colour.
fn vinyl(p: &mut Painter, vx: f32, vy: f32, radius: f32, tint: Color, playing: bool, label_icon: Option<char>) {
    p.circle(vx + 3.0, vy + 7.0, radius + 5.0, Color::BLACK.alpha(0.07));
    p.circle(vx + 2.0, vy + 4.0, radius + 2.0, Color::BLACK.alpha(0.10));
    p.circle(vx, vy, radius, rgb(0x11131a));
    p.arc(vx, vy, radius - 1.2, 1.4, 0.0, 1.0, Color::WHITE.alpha(0.11));
    p.arc(vx, vy, radius - 2.6, 2.2, 0.03, 0.23, tint.alpha(if playing { 0.55 } else { 0.20 }));
    for (frac, alpha) in [(0.90, 0.055), (0.83, 0.04), (0.76, 0.05), (0.69, 0.035), (0.62, 0.05), (0.55, 0.035), (0.48, 0.045)] {
        p.arc(vx, vy, radius * frac, 1.0, 0.0, 1.0, Color::WHITE.alpha(alpha));
    }
    // A soft band of light across the upper-left of the record.
    p.arc(vx, vy, radius * 0.78, radius * 0.085, 0.62, 0.78, Color::WHITE.alpha(0.032));
    p.arc(vx, vy, radius * 0.62, radius * 0.055, 0.65, 0.80, Color::WHITE.alpha(0.026));
    p.arc(vx, vy, radius * 0.44, 1.1, 0.0, 1.0, Color::WHITE.alpha(0.055));

    let lr = radius * 0.385;
    let ink = ink_on(tint);
    let top = tint.mix(Color::WHITE, if ink == Color::WHITE { 0.05 } else { 0.16 });
    let bottom = tint.mix(Color::BLACK, if ink == Color::WHITE { 0.16 } else { 0.04 });
    p.fill_gradient(rect(vx - lr, vy - lr, lr * 2.0, lr * 2.0), lr, &[(0.0, top.alpha(0.97)), (1.0, bottom.alpha(0.97))], false);
    p.arc(vx, vy, lr - 1.0, 1.2, 0.0, 1.0, Color::WHITE.alpha(0.24));
    if let Some(icon) = label_icon {
        p.icon(icon, rect(vx - lr * 0.42, vy - lr * 0.42, lr * 0.84, lr * 0.84), lr * 0.62, ink);
    } else {
        p.arc(vx, vy, lr * 0.56, 1.0, 0.0, 1.0, ink.alpha(0.20));
        p.circle(vx, vy, lr * 0.12, rgb(0x11131a));
        p.circle(vx, vy, lr * 0.055, Color::WHITE.alpha(0.88));
    }
}

fn sleeve(ui: &mut Ui, art: Rect, tint: Color, playing: bool) {
    let c = ui.c;
    let mut n = 2.0;
    while n <= 16.0 {
        ui.p.fill(rect(art.x - n + 2.0, art.y - n + 5.0, art.w + n * 2.0, art.h + n * 2.0), ART_RADIUS + n, Color::BLACK.alpha(0.030));
        n += 2.0;
    }
    match &ui.st.cover {
        Some(k) => {
            ui.p.image(&k.1, art, ART_RADIUS, 1.0);
            ui.p.stroke(art, ART_RADIUS, 1.2, Color::WHITE.alpha(if c.dark { 0.20 } else { 0.60 }));
            ui.p.fill_gradient(rect(art.x, art.y, art.w, art.h * 0.40), ART_RADIUS, &[(0.0, Color::WHITE.alpha(0.12)), (1.0, Color::WHITE.alpha(0.0))], false);
            ui.p.fill_gradient(rect(art.x, art.bottom() - art.h * 0.18, art.w, art.h * 0.18), ART_RADIUS, &[(0.0, Color::BLACK.alpha(0.0)), (1.0, Color::BLACK.alpha(0.16))], false);
        }
        None => {
            ui.p.fill_gradient(art, ART_RADIUS, &[(0.0, tint.alpha(0.55)), (1.0, c.raised)], false);
            let icon = art.center(art.w * 0.3, art.h * 0.3);
            if ui.st.track.as_ref().is_some_and(|t| !t.app.is_empty()) {
                ui.picture(&IconRef::App(ui.st.track.as_ref().unwrap().app.clone()), icon);
            } else {
                ui.p.icon(g::HEADPHONES, icon, art.w * 0.16, Color::WHITE.alpha(0.86));
            }
        }
    }
    if !playing {
        ui.p.fill(art, ART_RADIUS, Color::BLACK.alpha(0.10));
    }
}

pub fn draw(ui: &mut Ui) {
    let (st, c) = (ui.st, ui.c);
    let full = ui.p.area();
    let tint = music_color(st);
    let dark = c.dark;
    // Ambient colour drawn from the sleeve, washing in from the left, and a soft top light.
    ui.p.fill_gradient(
        full,
        28.0,
        &[(0.0, tint.alpha(if dark { 0.25 } else { 0.18 })), (0.38, tint.alpha(if dark { 0.075 } else { 0.06 })), (0.76, tint.alpha(0.0)), (1.0, Color::BLACK.alpha(0.0))],
        true,
    );
    ui.p.fill_gradient(full, 28.0, &[(0.0, Color::WHITE.alpha(if dark { 0.045 } else { 0.15 })), (0.34, Color::WHITE.alpha(0.0)), (1.0, Color::BLACK.alpha(if dark { 0.06 } else { 0.0 }))], false);

    let inner = full.inset(PAD, PAD);
    let side = ART.min(inner.h - 2.0).max(160.0);
    let k = side / ART;
    let art = rect(inner.x, inner.y + (inner.h - side) / 2.0, side, side);
    // The record slips out from behind the sleeve far enough for its label to show.
    let vx = art.right() + 4.0 * k;
    let vy = art.cy();
    let vr = 126.0 * k;
    let col_x = (vx + vr + 26.0 * k).min(inner.right() - 160.0);
    let mut col = rect(col_x, inner.y, (inner.right() - col_x).max(0.0), inner.h);

    let Some(t) = &st.track else {
        // Waiting: an empty sleeve outline and the record with headphones on its label.
        ui.p.circle(art.cx() + 50.0 * k, inner.cy(), 196.0 * k, tint.alpha(0.035));
        ui.p.circle(art.cx() + 50.0 * k, inner.cy(), 166.0 * k, tint.alpha(0.05));
        ui.p.fill_gradient(art, ART_RADIUS, &[(0.0, tint.alpha(0.12)), (1.0, c.card)], false);
        ui.p.stroke(art, ART_RADIUS, 1.0, c.line);
        vinyl(ui.p, vx, vy, vr, tint, false, Some(g::HEADPHONES));
        let mut head = col.cut_top(28.0);
        let close = head.cut_right(28.0);
        ui.icon_button(close.center(28.0, 28.0), g::CLOSE, tr("Close"), Act::Close);
        let mark = head.cut_left(23.0);
        equalizer(ui.p, mark, tint.mix(c.text, 0.28), false);
        head.cut_left(8.0);
        ui.text("NOW PLAYING", head, 10.5, 700, c.dim);
        col.cut_top(76.0);
        ui.text("Nothing playing", col.cut_top(42.0), 30.0, 700, c.text);
        col.cut_top(8.0);
        ui.para("Start something in your music app and it will show up here.", rect(col.x, col.y, col.w - 6.0, 56.0), 14.0, c.dim);
        return;
    };

    let playing = t.playing;
    let lift = if playing { 1.0 } else { 0.55 };
    ui.p.circle(art.cx() + 50.0 * k, inner.cy(), 198.0 * k, tint.alpha(0.035 * lift));
    ui.p.circle(art.cx() + 50.0 * k, inner.cy(), 168.0 * k, tint.alpha(0.05 * lift));
    vinyl(ui.p, vx, vy, vr, tint, playing, None);
    sleeve(ui, art, tint, playing);
    let open = player_target(st, &t.app);
    if let Some(act) = open.clone() {
        let s = ui.spot(art, tr("Open"), ART_RADIUS, act);
        s.detail = t.title.clone();
        s.tip = Some(format!("{} {}", tr("Open"), st.app_name(&t.app)));
    }

    // Right column: header, title, scrubber, transport and source footer.
    let mut head = col.cut_top(28.0);
    let close = head.cut_right(28.0);
    let cs = ui.icon_button(close.center(28.0, 28.0), g::CLOSE, tr("Close"), Act::Close);
    cs.tip = Some(tr("Close").into());
    let mark = head.cut_left(23.0);
    equalizer(ui.p, mark, tint.mix(c.text, 0.28), playing);
    head.cut_left(8.0);
    ui.text(if playing { "NOW PLAYING" } else { "PAUSED" }, head, 10.5, 700, c.dim);
    col.cut_top(24.0);

    let title_rect = col.cut_top(40.0);
    col.cut_top(2.0);
    let artist_rect = col.cut_top(24.0);
    col.cut_top(24.0);
    let timeline = col.cut_top(46.0);
    col.cut_top(18.0);
    let keys = col.cut_top(72.0);
    col.cut_top(16.0);
    let footer = col.cut_top(44.0);

    let title = if t.title.is_empty() { "Unknown title" } else { t.title.as_str() };
    ui.text(title, title_rect, 30.0, 700, c.text);
    let artist = if t.artist.is_empty() { tr("Unknown artist") } else { t.artist.as_str() };
    ui.text(artist, artist_rect, 15.5, 400, c.dim);

    // Scrubber.
    let line = rect(timeline.x + 2.0, timeline.y + 10.0, (timeline.w - 4.0).max(20.0), 5.0);
    ui.p.fill(line, 2.5, c.track);
    let now = t.now();
    let dur = t.duration.max(0.0);
    let v = if dur > 0.0 { (now / dur).clamp(0.0, 1.0) as f32 } else { 0.0 };
    if v > 0.0 {
        let played = (line.w * v).max(5.0).min(line.w);
        ui.p.fill_gradient(rect(line.x, line.y, played, line.h), 2.5, &[(0.0, tint.mix(c.text, 0.10).alpha(0.90)), (1.0, tint.mix(c.text, 0.30))], true);
    }
    let hx = line.x + line.w * v;
    ui.p.circle(hx, line.cy(), 9.0, c.text.alpha(0.16));
    ui.p.circle(hx, line.cy(), 6.5, c.text);
    if t.can_seek && dur > 0.0 {
        let s = ui.spot(rect(timeline.x, timeline.y, timeline.w, 24.0), tr("Position"), 0.0, Act::Slide(Slide::Seek));
        s.role = Role::Slider;
        s.glow = None;
        s.value = v;
    }
    let times = rect(timeline.x, timeline.y + 28.0, timeline.w, 18.0);
    ui.text(&countdown(now.max(0.0) as i64), rect(times.x + 1.0, times.y, 80.0, times.h), 12.0, 500, c.dim);
    if dur > 0.0 {
        ui.right(&format!("-{}", countdown((dur - now).max(0.0) as i64)), rect(times.right() - 81.0, times.y, 80.0, times.h), 12.0, 500, c.faint);
    }

    // Transport: plain skip glyphs around one album-coloured play button.
    let (cx, cy) = (keys.cx(), keys.cy());
    for (offset, cmd, glyph, label, ok) in [(-84.0, Cmd::Prev, g::PREV, tr("Previous"), t.can_prev), (84.0, Cmd::Next, g::NEXT, tr("Next"), t.can_next)] {
        let r = rect(cx + offset - 24.0, cy - 24.0, 48.0, 48.0);
        ui.p.icon(glyph, r, 22.0, if ok { c.text } else { c.faint });
        if ok {
            let s = ui.spot(r, label, 24.0, Act::Media(cmd));
            s.tip = Some(label.into());
        }
    }
    let ink = ink_on(tint);
    let top = tint.mix(Color::WHITE, if ink == Color::WHITE { 0.07 } else { 0.20 });
    let bottom = tint.mix(Color::BLACK, if ink == Color::WHITE { 0.18 } else { 0.06 });
    ui.p.circle(cx, cy, 42.0, tint.alpha(if playing { 0.16 } else { 0.08 }));
    ui.p.circle(cx, cy + 3.0, 36.0, Color::BLACK.alpha(0.14));
    let play = rect(cx - 36.0, cy - 36.0, 72.0, 72.0);
    ui.p.fill_gradient(play, 36.0, &[(0.0, top), (1.0, bottom)], false);
    ui.p.arc(cx, cy, 34.5, 1.4, 0.66, 0.91, Color::WHITE.alpha(0.30));
    ui.p.icon(if playing { g::PAUSE } else { g::PLAY }, play, 26.0, ink);
    ui.spot(play, if playing { tr("Pause") } else { tr("Play") }, 36.0, Act::Media(Cmd::Toggle));

    // Footer: a hairline, where the music comes from, and the way out to the app.
    ui.p.fill(rect(footer.x, footer.y - 9.0, footer.w, 1.0), 0.5, c.line);
    let mut f = footer;
    if let Some(act) = open {
        let label = tr("Open");
        let bw = (ui.p.measure(label, 13.0, 600) + 46.0).clamp(84.0, 112.0);
        let b = f.cut_right(bw).center(bw, 30.0);
        let s = ui.button(b, Some(g::WINDOW), label, Kind::Normal, act);
        s.tip = Some(format!("{} {}", label, st.app_name(&t.app)));
        f.cut_right(4.0);
    }
    if t.sources > 1 {
        let b = f.cut_right(30.0);
        let s = ui.icon_button(b.center(28.0, 28.0), g::CAST, tr("Another player"), Act::Media(Cmd::Other));
        s.tip = Some(format!("{} ({})", tr("Another player"), t.sources));
        f.cut_right(2.0);
    }
    let tile = rect(f.x, f.cy() - 16.0, 32.0, 32.0);
    ui.p.fill(tile, 10.0, tint.alpha(0.20));
    let icon = tile.center(20.0, 20.0);
    if t.app.is_empty() {
        ui.p.icon(g::HEADPHONES, icon, 16.0, c.text.alpha(0.86));
    } else {
        ui.picture(&IconRef::App(t.app.clone()), icon);
    }
    let info = rect(tile.right() + 9.0, f.y, (f.right() - tile.right() - 9.0).max(0.0), f.h);
    if info.w > 48.0 {
        ui.text("PLAYING FROM", rect(info.x, info.y + 8.0, info.w, 13.0), 9.5, 700, c.faint);
        let source = if t.app.is_empty() { "Media".to_string() } else { st.app_name(&t.app) };
        ui.text(&source, rect(info.x, info.y + 21.0, info.w, 18.0), 13.0, 600, c.text);
    }
}
