//! Draws the sanitised blocks of an HTML mail with Smooth's own typography: headings, wrapped
//! styled runs, inline links that can be clicked, lists, quotes, code blocks and rules.
use crate::state::Act;
use crate::ui::Ui;
use smooth_compose::painter::Shared;
use smooth_compose::TextStyle;
use smooth_core::mail::{HtmlBlock, HtmlKind, HtmlSpan};
use smooth_core::{rect, Rect};

#[derive(Clone, Copy)]
enum Tone {
    Text,
    Dim,
    Accent,
}

#[derive(Clone, Copy)]
enum Fill {
    Well,
    Bar,
}

enum Op {
    Text { x: f32, y: f32, w: f32, h: f32, text: String, size: f32, weight: u16, tone: Tone, underline: bool, link: Option<String> },
    Marker { x: f32, y: f32, w: f32, h: f32, text: String, size: f32, weight: u16, tone: Tone },
    Rule { x: f32, y: f32, w: f32 },
    Rect { x: f32, y: f32, w: f32, h: f32, radius: f32, fill: Fill },
}

struct Token {
    text: String,
    bold: bool,
    italic: bool,
    underline: bool,
    code: bool,
    link: Option<String>,
    space_before: bool,
}

fn tokens(spans: &[HtmlSpan]) -> Vec<Token> {
    let mut out: Vec<Token> = vec![];
    let mut pending_space = false;
    for span in spans {
        let mut word = String::new();
        let flush = |word: &mut String, out: &mut Vec<Token>, space_before: &mut bool| {
            if word.is_empty() {
                return;
            }
            out.push(Token { text: std::mem::take(word), bold: span.bold, italic: span.italic, underline: span.underline, code: span.code, link: span.link.clone(), space_before: *space_before });
            *space_before = false;
        };
        for ch in span.text.chars() {
            if ch.is_whitespace() || ch == '\u{00a0}' {
                flush(&mut word, &mut out, &mut pending_space);
                pending_space = !out.is_empty();
            } else {
                word.push(ch);
            }
        }
        flush(&mut word, &mut out, &mut pending_space);
    }
    out
}

/// Widths used while laying out; mirrors the sizes used when drawing.
fn heading_size(level: u8) -> f32 {
    match level {
        1 => 21.0,
        2 => 17.5,
        3 => 15.5,
        _ => 14.5,
    }
}

fn line_height(size: f32) -> f32 {
    (size * 1.48).round()
}

fn wrap_long_word(sh: &Shared, word: &str, size: f32, weight: u16, avail: f32) -> Vec<String> {
    let mut chunks = vec![];
    let mut line = String::new();
    for ch in word.chars() {
        let mut candidate = line.clone();
        candidate.push(ch);
        if !line.is_empty() && sh.measure(&candidate, size, weight, None).0 > avail {
            chunks.push(std::mem::take(&mut line));
        }
        line.push(ch);
    }
    if !line.is_empty() {
        chunks.push(line);
    }
    chunks
}

fn layout(sh: &Shared, blocks: &[HtmlBlock], width: f32) -> (Vec<Op>, f32) {
    let mut ops = vec![];
    let mut y = 0.0f32;
    let mut any = false;
    for block in blocks {
        match block.kind {
            HtmlKind::Rule => {
                if any {
                    y += 3.0;
                }
                ops.push(Op::Rule { x: 0.0, y, w: width });
                any = true;
                y += 1.0 + 11.0;
                continue;
            }
            HtmlKind::Code => {
                let text = block.spans.first().map_or("", |s| s.text.as_str());
                let inner_x = block.indent as f32 * 16.0 + 12.0;
                let inner_w = (width - inner_x - 12.0).max(60.0);
                let size = 12.5;
                let lh = 19.0;
                let mut lines: Vec<String> = vec![];
                for para in text.split('\n') {
                    if para.is_empty() {
                        lines.push(String::new());
                        continue;
                    }
                    let mut line = String::new();
                    for ch in para.chars() {
                        let cand = format!("{line}{ch}");
                        if !line.is_empty() && sh.measure(&cand, size, 400, None).0 > inner_w {
                            lines.push(std::mem::take(&mut line));
                        }
                        line.push(ch);
                    }
                    lines.push(line);
                }
                if lines.is_empty() {
                    lines.push(String::new());
                }
                if any {
                    y += 4.0;
                }
                let h = lines.len() as f32 * lh + 18.0;
                ops.push(Op::Rect { x: inner_x - 10.0, y, w: inner_w + 20.0, h, radius: 10.0, fill: Fill::Well });
                for (i, line) in lines.iter().enumerate() {
                    if !line.is_empty() {
                        ops.push(Op::Text { x: inner_x, y: y + 9.0 + i as f32 * lh, w: inner_w, h: lh, text: line.clone(), size, weight: 400, tone: Tone::Text, underline: false, link: None });
                    }
                }
                any = true;
                y += h + 10.0;
                continue;
            }
            _ => {}
        }
        let heading = match block.kind {
            HtmlKind::Heading(level) => Some(level),
            _ => None,
        };
        let size = heading.map(heading_size).unwrap_or(13.5);
        let forced_bold = heading.is_some();
        let lh = line_height(size);
        let base_x = block.indent as f32 * 16.0;
        let quote_x = if block.quote { 13.0 } else { 0.0 };
        let list_x = if block.marker.is_some() { 22.0 } else { 0.0 };
        let text_x = base_x + quote_x + list_x;
        let avail = (width - text_x).max(80.0);
        let words = tokens(&block.spans);
        if words.is_empty() {
            continue;
        }
        let gap_before = if !any {
            0.0
        } else if heading.is_some() {
            11.0
        } else if block.marker.is_some() {
            1.0
        } else {
            0.0
        };
        y += gap_before;
        let top = y;
        // Break the inline runs into lines, keeping a style with every word. A space is folded
        // into the following word so punctuation after bold text does not gain a stray space.
        let mut lines: Vec<Vec<(f32, f32, Token)>> = vec![];
        let mut line: Vec<(f32, f32, Token)> = vec![];
        let mut line_w = 0.0f32;
        let push_line = |lines: &mut Vec<Vec<(f32, f32, Token)>>, line: &mut Vec<(f32, f32, Token)>, line_w: &mut f32| {
            if !line.is_empty() {
                lines.push(std::mem::take(line));
                *line_w = 0.0;
            }
        };
        let mut first_on_line = true;
        for tok in words {
            let weight = if tok.bold || forced_bold { 600 } else { 400 };
            let word_w = sh.measure(&tok.text, size, weight, None).0;
            let spaced = !first_on_line && tok.space_before;
            let space_w = if spaced {
                // Space has the weight of the surrounding text; punctuation attaches without one.
                sh.measure(" ", size, weight, None).0
            } else {
                0.0
            };
            if word_w > avail {
                push_line(&mut lines, &mut line, &mut line_w);
                for chunk in wrap_long_word(sh, &tok.text, size, weight, avail) {
                    let chunk_w = sh.measure(&chunk, size, weight, None).0;
                    let part = Token { text: chunk, bold: tok.bold, italic: tok.italic, underline: tok.underline, code: tok.code, link: tok.link.clone(), space_before: false };
                    if line_w + chunk_w > avail && !line.is_empty() {
                        push_line(&mut lines, &mut line, &mut line_w);
                    }
                    line.push((line_w, chunk_w, part));
                    line_w += chunk_w;
                }
                push_line(&mut lines, &mut line, &mut line_w);
                first_on_line = true;
                continue;
            }
            if !line.is_empty() && line_w + space_w + word_w > avail {
                push_line(&mut lines, &mut line, &mut line_w);
                first_on_line = true;
            }
            let (x, used_w, text) = if first_on_line {
                (0.0, word_w, tok.text.clone())
            } else if tok.space_before {
                let text = format!(" {}", tok.text);
                let w = sh.measure(&text, size, weight, None).0;
                (line_w, w, text)
            } else {
                (line_w, word_w, tok.text.clone())
            };
            first_on_line = false;
            line.push((x, used_w, Token { text, ..tok }));
            line_w = x + used_w;
        }
        push_line(&mut lines, &mut line, &mut line_w);
        if let Some(marker) = &block.marker {
            ops.push(Op::Marker { x: base_x + quote_x, y, w: 20.0, h: lh, text: marker.clone(), size: 13.5, weight: 600, tone: Tone::Dim });
        }
        for pieces in &lines {
            for (dx, w, tok) in pieces {
                let weight = if tok.bold || forced_bold { 600 } else { 400 };
                let (tone, underline) = if tok.link.is_some() {
                    (Tone::Accent, true)
                } else if tok.code {
                    (Tone::Accent, false)
                } else if block.quote {
                    (Tone::Dim, tok.underline)
                } else {
                    (Tone::Text, tok.underline)
                };
                let _ = tok.italic;
                ops.push(Op::Text { x: text_x + dx, y, w: *w, h: lh, text: tok.text.clone(), size, weight, tone, underline, link: tok.link.clone() });
            }
            y += lh;
        }
        if block.quote {
            let h = (y - top - 4.0).max(6.0);
            ops.push(Op::Rect { x: base_x, y: top + 2.0, w: 2.5, h, radius: 1.25, fill: Fill::Bar });
        }
        let gap_after = if heading.is_some() {
            7.0
        } else if block.marker.is_some() {
            5.0
        } else {
            9.0
        };
        y += gap_after;
        any = true;
    }
    (ops, y)
}

/// Total height of the rich body at `width`.
pub fn height(ui: &Ui, blocks: &[HtmlBlock], width: f32) -> f32 {
    layout(ui.p.shared(), blocks, width).1
}

/// Draws the rich body from the top-left of `area`.
pub fn draw(ui: &mut Ui, blocks: &[HtmlBlock], area: Rect) {
    let (ops, _) = layout(ui.p.shared(), blocks, area.w);
    let c = ui.c;
    let color = |tone: Tone| match tone {
        Tone::Text => c.text,
        Tone::Dim => c.dim,
        Tone::Accent => c.accent,
    };
    for op in ops {
        match op {
            Op::Text { x, y, w, h, text, size, weight, tone, underline, link } => {
                let r = rect(area.x + x, area.y + y, w + 4.0, h);
                let col = color(tone);
                ui.p.text(&text, r, TextStyle { size, weight, align: smooth_compose::Align::Left, color: col, wrap: false });
                if underline {
                    ui.p.fill(rect(r.x, r.y + h * 0.78, w.max(2.0), 1.0), 0.5, col.alpha(0.75));
                }
                if let Some(url) = link {
                    let label = format!("Open link: {text}");
                    ui.spot(rect(r.x - 1.0, r.y, w.max(4.0) + 2.0, h), label.trim(), 5.0, Act::Url(url));
                }
            }
            Op::Marker { x, y, w, h, text, size, weight, tone } => {
                ui.p.text(&text, rect(area.x + x, area.y + y, w + 2.0, h), TextStyle { size, weight, align: smooth_compose::Align::Left, color: color(tone), wrap: false });
            }
            Op::Rule { x, y, w } => {
                ui.p.fill(rect(area.x + x, area.y + y, w, 1.0), 0.5, c.track);
            }
            Op::Rect { x, y, w, h, radius, fill } => {
                let col = match fill {
                    Fill::Well => c.well,
                    Fill::Bar => c.accent.alpha(0.6),
                };
                ui.p.fill(rect(area.x + x, area.y + y, w, h), radius, col);
            }
        }
    }
}
