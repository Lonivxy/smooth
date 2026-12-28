//! Now playing: the full player behind the music pill. Album art is the hero, the controls keep
//! their places between tracks, and the only strong colour comes from the cover.
use super::bar::music_color;
use super::home::player_target;
use crate::state::*;
use crate::ui::*;
use smooth_core::color::{rgb, Color};
use smooth_core::date::countdown;
use smooth_core::i18n::tr;
use smooth_core::{rect, Rect};
use smooth_platform::media::Cmd;

const W: f32 = 468.0;
const H: f32 = 676.0;
const PAD: f32 = 24.0;

pub fn size(_st: &State, ctx: Ctx) -> (f32, f32) {
    (W.min(ctx.w - 24.0), H.min(ctx.h - 24.0))
}

fn equalizer(p: &mut smooth_compose::Painter, r: Rect, tint: Color, playing: bool) {
    let heights = if playing { [6.0, 12.0, 9.0, 5.0] } else { [3.0, 4.0, 3.0, 2.0] };
    let base = r.cy() + 6.0;
    for (i, h) in heights.into_iter().enumerate() {
        let x = r.x + i as f32 * 5.5;
        p.fill(rect(x, base - h, 3.0, h), 1.5, tint);
    }
}

pub fn draw(ui: &mut Ui) {
    let (st, c) = (ui.st, ui.c);
    let full = ui.p.area();
    let tint = music_color(st);
    // A quiet wash from the artwork colour, strong at the top and gone by the middle.
    ui.p.fill_gradient(full, 28.0, &[(0.0, tint.alpha(if c.dark { 0.16 } else { 0.12 })), (0.42, tint.alpha(0.025)), (1.0, Color::BLACK.alpha(0.0))], false);
    let mut inner = full.inset(PAD, PAD);
    let mut head = inner.cut_top(28.0);
    inner.cut_top(12.0);
    let close = head.cut_right(28.0);
    ui.icon_button(close.center(28.0, 28.0), g::CLOSE, tr("Close"), Act::Close);

    let Some(t) = &st.track else {
        let cy = inner.cy() - 26.0;
        let cx = inner.cx();
        ui.p.circle(cx, cy, 66.0, c.well);
        ui.p.stroke(rect(cx - 66.0, cy - 66.0, 132.0, 132.0), 66.0, 1.0, c.line);
        ui.p.icon(g::HEADPHONES, rect(cx - 24.0, cy - 24.0, 48.0, 48.0), 42.0, tint.alpha(0.8));
        ui.center("Nothing playing", rect(inner.x, cy + 92.0, inner.w, 28.0), 20.0, 600, c.text);
        ui.center("Start something in your music app and it will show up here.", rect(inner.x, cy + 122.0, inner.w, 20.0), 13.0, 400, c.dim);
        return;
    };

    let playing = t.playing;
    let mark = head.cut_left(23.0);
    equalizer(ui.p, mark, tint.mix(c.text, 0.28), playing);
    head.cut_left(8.0);
    ui.text(if playing { "NOW PLAYING" } else { "PAUSED" }, head, 10.5, 700, c.dim);

    // Footer: where it plays from, with the way to the app and to another player.
    let footer = inner.cut_bottom(46.0);
    inner.cut_bottom(16.0);
    // Main transport: fixed slots, so only the glyph changes between play and pause.
    let keys = inner.cut_bottom(68.0);
    inner.cut_bottom(18.0);
    let timeline = inner.cut_bottom(42.0);
    inner.cut_bottom(18.0);
    let artist_rect = inner.cut_bottom(20.0);
    inner.cut_bottom(4.0);
    let title_rect = inner.cut_bottom(34.0);
    inner.cut_bottom(20.0);

    // Artwork sits in whatever height is left, centred, with a soft colour bloom and shadow.
    let side = (inner.h.min(inner.w).min(304.0)).max(140.0);
    let art = rect(inner.cx() - side / 2.0, inner.y + (inner.h - side) / 2.0, side, side);
    let lift = if playing { 1.0 } else { 0.55 };
    ui.p.fill(art.inset(-28.0, -28.0), 52.0, tint.alpha(0.05 * lift));
    ui.p.fill(art.inset(-16.0, -16.0), 40.0, tint.alpha(0.12 * lift));
    ui.p.fill(art.inset(-8.0, -8.0), 32.0, tint.alpha(0.16 * lift));
    let mut n = 2.0;
    while n <= 12.0 {
        ui.p.fill(rect(art.x - n, art.y - n + 4.0, art.w + n * 2.0, art.h + n * 2.0), 24.0 + n, Color::BLACK.alpha(0.028));
        n += 2.0;
    }
    match &st.cover {
        Some(k) => {
            ui.p.image(&k.1, art, 24.0, 1.0);
            ui.p.stroke(art, 24.0, 1.0, Color::WHITE.alpha(if c.dark { 0.16 } else { 0.55 }));
            ui.p.fill_gradient(rect(art.x, art.y, art.w, art.h * 0.42), 24.0, &[(0.0, Color::WHITE.alpha(0.10)), (1.0, Color::WHITE.alpha(0.0))], false);
        }
        None => {
            ui.p.fill_gradient(art, 24.0, &[(0.0, tint.alpha(0.55)), (1.0, c.raised)], false);
            let icon = rect(art.cx() - 44.0, art.cy() - 44.0, 88.0, 88.0);
            if t.app.is_empty() {
                ui.p.icon(g::HEADPHONES, icon, 52.0, Color::WHITE.alpha(0.86));
            } else {
                ui.picture(&IconRef::App(t.app.clone()), icon);
            }
        }
    }
    if !playing {
        ui.p.fill(art, 24.0, Color::BLACK.alpha(0.10));
    }
    let open = player_target(st, &t.app);
    if let Some(act) = open.clone() {
        let s = ui.spot(art, tr("Open"), 24.0, act);
        s.detail = t.title.clone();
        s.tip = Some(format!("{} {}", tr("Open"), st.app_name(&t.app)));
    }

    let title = if t.title.is_empty() { "Unknown title" } else { t.title.as_str() };
    ui.center(title, title_rect, 24.0, 600, c.text);
    let artist = if t.artist.is_empty() { tr("Unknown artist") } else { t.artist.as_str() };
    ui.center(artist, artist_rect, 14.5, 400, c.dim);

    // Scrubber: played part in the album colour, a pale thumb, time on both ends.
    let line = rect(timeline.x + 6.0, timeline.y + 10.0, (timeline.w - 12.0).max(20.0), 5.0);
    ui.p.fill(line, 2.5, c.track);
    let now = t.now();
    let dur = t.duration.max(0.0);
    let v = if dur > 0.0 { (now / dur).clamp(0.0, 1.0) as f32 } else { 0.0 };
    if v > 0.0 {
        let played = (line.w * v).max(5.0).min(line.w);
        ui.p.fill_gradient(rect(line.x, line.y, played, line.h), 2.5, &[(0.0, tint.mix(c.text, 0.12).alpha(0.88)), (1.0, tint.mix(c.text, 0.34))], true);
    }
    let hx = line.x + line.w * v;
    ui.p.circle(hx, line.cy(), 7.5, c.text.alpha(0.20));
    ui.p.circle(hx, line.cy(), 5.5, c.text);
    if t.can_seek && dur > 0.0 {
        let s = ui.spot(rect(timeline.x, timeline.y, timeline.w, 24.0), tr("Position"), 0.0, Act::Slide(Slide::Seek));
        s.role = Role::Slider;
        s.glow = None;
        s.value = v;
    }
    let times = rect(timeline.x, timeline.y + 24.0, timeline.w, 18.0);
    ui.text(&countdown(now.max(0.0) as i64), rect(times.x + 2.0, times.y, 80.0, times.h), 12.0, 500, c.dim);
    if dur > 0.0 {
        ui.right(&format!("-{}", countdown((dur - now).max(0.0) as i64)), rect(times.right() - 82.0, times.y, 80.0, times.h), 12.0, 500, c.faint);
    }

    // Transport.
    let (cx, cy) = (keys.cx(), keys.cy());
    for (offset, cmd, glyph, label, ok) in [(-86.0, Cmd::Prev, g::PREV, tr("Previous"), t.can_prev), (86.0, Cmd::Next, g::NEXT, tr("Next"), t.can_next)] {
        let r = rect(cx + offset - 24.0, cy - 24.0, 48.0, 48.0);
        ui.p.circle(r.cx(), r.cy(), 24.0, if ok { c.well } else { c.card });
        ui.p.icon(glyph, r, 21.0, if ok { c.text } else { c.faint });
        if ok {
            let s = ui.spot(r, label, 24.0, Act::Media(cmd));
            s.tip = Some(label.into());
        }
    }
    ui.p.circle(cx, cy, 40.0, tint.alpha(if playing { 0.22 } else { 0.12 }));
    ui.p.circle(cx, cy, 34.0, c.text);
    let ink = if c.dark { rgb(0x111114) } else { Color::WHITE };
    let play = rect(cx - 34.0, cy - 34.0, 68.0, 68.0);
    ui.p.icon(if playing { g::PAUSE } else { g::PLAY }, play, 25.0, ink);
    ui.spot(play, if playing { tr("Pause") } else { tr("Play") }, 34.0, Act::Media(Cmd::Toggle));

    // Footer capsule.
    ui.p.fill(footer, 23.0, c.card);
    ui.p.stroke(footer, 23.0, 1.0, c.line);
    let mut f = footer.inset(10.0, 0.0);
    if let Some(act) = open {
        let label = tr("Open");
        let bw = (ui.p.measure(label, 13.0, 600) + 46.0).clamp(82.0, 116.0);
        let b = f.cut_right(bw).center(bw, 30.0);
        let s = ui.button(b, Some(g::WINDOW), label, Kind::Normal, act);
        s.tip = Some(format!("{} {}", label, st.app_name(&t.app)));
        f.cut_right(8.0);
    }
    if t.sources > 1 {
        let b = f.cut_right(30.0);
        let s = ui.icon_button(b.center(28.0, 28.0), g::CAST, tr("Another player"), Act::Media(Cmd::Other));
        s.tip = Some(format!("{} ({})", tr("Another player"), t.sources));
        f.cut_right(3.0);
    }
    let tile = rect(f.x, f.cy() - 15.0, 30.0, 30.0);
    ui.p.fill(tile, 9.0, tint.alpha(0.20));
    let icon = tile.center(19.0, 19.0);
    if t.app.is_empty() {
        ui.p.icon(g::HEADPHONES, icon, 15.0, c.text.alpha(0.86));
    } else {
        ui.picture(&IconRef::App(t.app.clone()), icon);
    }
    let info = rect(tile.right() + 9.0, f.y, (f.right() - tile.right() - 9.0).max(0.0), f.h);
    if info.w > 48.0 {
        ui.text("PLAYING FROM", rect(info.x, info.y + 7.0, info.w, 13.0), 9.5, 700, c.faint);
        let source = if t.app.is_empty() { "Media".to_string() } else { st.app_name(&t.app) };
        ui.text(&source, rect(info.x, info.y + 21.0, info.w, 18.0), 12.5, 600, c.text);
    }
}
