//! Small software renderer for the firmware framebuffer. No GPU probing,
//! memory mapping or modesetting. Unknown formats return to the console.
use fontdue::{Font, FontSettings, Metrics};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::FileExt,
    rc::Rc,
};

pub(super) type Color = u32;

#[derive(Clone, Copy)]
pub(super) struct Rect(pub i32, pub i32, pub i32, pub i32);
impl Rect {
    pub fn contains(self, (x, y): (i32, i32)) -> bool {
        x >= self.0 && y >= self.1 && x < self.0 + self.2 && y < self.1 + self.3
    }
    pub fn inset(self, d: i32) -> Self {
        Rect(self.0 + d, self.1 + d, self.2 - 2 * d, self.3 - 2 * d)
    }
}

struct Glyph(Metrics, Vec<u8>);

pub(super) struct Canvas {
    fb: File,
    frame: Vec<u8>,
    stride: usize,
    bytes: usize,
    pub width: i32,
    pub height: i32,
    pub w: i32,
    pub h: i32,
    scale: f32,
    fonts: [Font; 2],
    glyphs: HashMap<(char, u16, bool), Rc<Glyph>>,
    last_pointer: Option<(i32, i32)>,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn geometry(size: &str, depth: &str, pitch: &str) -> io::Result<(i32, i32, usize, usize)> {
    let (width, height) = size.trim().split_once(',').ok_or_else(invalid)?;
    let width: i32 = width.parse().map_err(|_| invalid())?;
    let height: i32 = height.parse().map_err(|_| invalid())?;
    let stride: usize = pitch.trim().parse().map_err(|_| invalid())?;
    let bytes = match depth.trim() {
        "24" => 3,
        "32" => 4,
        _ => return Err(invalid()),
    };
    if !(800..=4096).contains(&width)
        || !(540..=2400).contains(&height)
        || width < height
        || stride < width as usize * bytes
        || stride > 32768
        || stride * height as usize > 48 * 1024 * 1024
    {
        return Err(invalid());
    }
    Ok((width, height, bytes, stride))
}

pub(super) fn mix(a: Color, b: Color, t: u32) -> Color {
    let channel =
        |shift: u32| (((a >> shift) & 255) * (255 - t) + ((b >> shift) & 255) * t + 127) / 255;
    (channel(16) << 16) | (channel(8) << 8) | channel(0)
}

impl Canvas {
    pub fn open() -> io::Result<Self> {
        let attr = |name| fs::read_to_string(format!("/sys/class/graphics/fb0/{name}"));
        let (width, height, bytes, stride) = geometry(
            &attr("virtual_size")?,
            &attr("bits_per_pixel")?,
            &attr("stride")?,
        )?;
        if attr("pan")?.trim() != "0,0" || attr("rotate")?.trim() != "0" {
            return Err(invalid());
        }
        let fb = OpenOptions::new().write(true).open("/dev/fb0")?;
        let scale = (width as f32 / 1040.).min(height as f32 / 750.).max(1.);
        let load = |name| {
            let data = fs::read(format!("/usr/share/fonts/opentype/inter/Inter-{name}.otf"))?;
            Font::from_bytes(
                data,
                FontSettings {
                    load_substitutions: false,
                    ..Default::default()
                },
            )
            .map_err(|_| invalid())
        };
        Ok(Self {
            fb,
            width,
            height,
            stride,
            bytes,
            scale,
            w: (width as f32 / scale).ceil() as i32,
            h: (height as f32 / scale).ceil() as i32,
            frame: vec![0; stride * height as usize],
            fonts: [load("Regular")?, load("SemiBold")?],
            glyphs: HashMap::new(),
            last_pointer: None,
        })
    }

    pub fn px(&self, n: i32) -> i32 {
        (n as f32 * self.scale).round() as i32
    }
    pub fn logical(&self, x: i32, y: i32) -> (i32, i32) {
        (
            (x as f32 / self.scale) as i32,
            (y as f32 / self.scale) as i32,
        )
    }

    fn pixel(&mut self, x: i32, y: i32, color: Color, alpha: u8) {
        if x < 0 || y < 0 || x >= self.width || y >= self.height || alpha == 0 {
            return;
        }
        let offset = self.stride * y as usize + self.bytes * x as usize;
        let p = &mut self.frame[offset..offset + 3];
        let value = if alpha == 255 {
            color
        } else {
            mix(
                u32::from_le_bytes([p[0], p[1], p[2], 0]),
                color,
                u32::from(alpha),
            )
        };
        p.copy_from_slice(&value.to_le_bytes()[..3]);
    }

    pub fn rect(&mut self, r: Rect, radius: i32, color: Color) {
        let Rect(x, y, w, h) = r;
        if w <= 0 || h <= 0 {
            return;
        }
        let (x0, y0, x1, y1) = (self.px(x), self.px(y), self.px(x + w), self.px(y + h));
        let rad = self.px(radius.min(w / 2).min(h / 2));
        let rgb = color.to_le_bytes();
        for row in y0.max(0)..y1.min(self.height) {
            let d = rad - (row - y0).min(y1 - 1 - row);
            let inset = if d > 0 {
                let t = d as f32 - 0.5;
                let cut = rad as f32 - ((rad * rad) as f32 - t * t).sqrt();
                let n = cut.floor() as i32;
                let a = ((1. - cut.fract()) * 255.) as u8;
                self.pixel(x0 + n, row, color, a);
                self.pixel(x1 - n - 1, row, color, a);
                n + 1
            } else {
                0
            };
            let start = (x0 + inset).max(0);
            let end = (x1 - inset).min(self.width);
            if start >= end {
                continue;
            }
            let base = row as usize * self.stride;
            let data = &mut self.frame
                [base + start as usize * self.bytes..base + end as usize * self.bytes];
            if self.bytes == 4 {
                for pixel in data.chunks_exact_mut(4) {
                    pixel.copy_from_slice(&rgb);
                }
            } else {
                for pixel in data.chunks_exact_mut(3) {
                    pixel.copy_from_slice(&rgb[..3]);
                }
            }
        }
    }

    pub fn dot(&mut self, x: i32, y: i32, r: i32, color: Color) {
        self.rect(Rect(x - r, y - r, 2 * r, 2 * r), r, color);
    }

    pub fn line(&mut self, from: (i32, i32), to: (i32, i32), weight: f32, color: Color) {
        let (x0, y0, x1, y1) = (
            self.px(from.0),
            self.px(from.1),
            self.px(to.0),
            self.px(to.1),
        );
        let (dx, dy) = ((x1 - x0) as f32, (y1 - y0) as f32);
        let len = (dx * dx + dy * dy).max(1.);
        let radius = weight * self.scale * 0.5 + 0.5;
        let pad = radius.ceil() as i32;
        for y in y0.min(y1) - pad..=y0.max(y1) + pad {
            for x in x0.min(x1) - pad..=x0.max(x1) + pad {
                let (u, v) = ((x - x0) as f32, (y - y0) as f32);
                let f = ((u * dx + v * dy) / len).clamp(0., 1.);
                let (a, b) = (u - f * dx, v - f * dy);
                self.pixel(
                    x,
                    y,
                    color,
                    ((radius - (a * a + b * b).sqrt()) * 255.) as u8,
                );
            }
        }
    }

    pub fn path(&mut self, points: &[(i32, i32)], weight: f32, color: Color) {
        for pair in points.windows(2) {
            self.line(pair[0], pair[1], weight, color);
        }
    }

    fn glyph(&mut self, c: char, sz: i32, bold: bool) -> Rc<Glyph> {
        let size = self.px(sz) as u16;
        if self.glyphs.len() > 3000 {
            self.glyphs.clear();
        }
        self.glyphs
            .entry((c, size, bold))
            .or_insert_with(|| {
                let (m, p) = self.fonts[usize::from(bold)].rasterize(c, size as f32);
                Rc::new(Glyph(m, p))
            })
            .clone()
    }

    pub fn measure(&mut self, s: &str, sz: i32, bold: bool) -> i32 {
        (s.chars()
            .map(|ch| self.glyph(ch, sz, bold).0.advance_width)
            .sum::<f32>()
            / self.scale)
            .ceil() as i32
    }

    pub fn text(&mut self, x: i32, y: i32, sz: i32, bold: bool, color: Color, s: &str) {
        let mut pen = self.px(x) as f32;
        let base = self.px(y) + (self.px(sz) as f32 * 0.81).round() as i32;
        for ch in s.chars() {
            if pen >= self.width as f32 {
                break;
            }
            let g = self.glyph(ch, sz, bold);
            let m = g.0;
            let left = pen.round() as i32 + m.xmin;
            let top = base - m.ymin - m.height as i32;
            for row in 0..m.height {
                for col in 0..m.width {
                    self.pixel(
                        left + col as i32,
                        top + row as i32,
                        color,
                        g.1[row * m.width + col],
                    );
                }
            }
            pen += m.advance_width;
        }
    }

    pub fn fit(&mut self, s: &str, sz: i32, bold: bool, width: i32) -> String {
        if self.measure(s, sz, bold) <= width {
            return s.to_owned();
        }
        let mut out = String::new();
        let mut left = ((width - self.measure("…", sz, bold)) as f32) * self.scale;
        for c in s.chars() {
            left -= self.glyph(c, sz, bold).0.advance_width;
            if left < 0. {
                break;
            }
            out.push(c);
        }
        out.push('…');
        out
    }

    pub fn wrap(&mut self, text: &str, sz: i32, width: i32) -> Vec<String> {
        let mut rows = Vec::new();
        for line in text.split('\n') {
            let mut s = String::new();
            let mut used = 0.;
            let mut space = None;
            for c in line.chars() {
                let advance = self.glyph(c, sz, false).0.advance_width;
                if used + advance > width as f32 * self.scale && !s.is_empty() {
                    let remainder = space.map(|n| s.split_off(n)).unwrap_or_default();
                    rows.push(s);
                    s = remainder;
                    used = self.measure(&s, sz, false) as f32 * self.scale;
                    space = None;
                }
                s.push(c);
                used += advance;
                if c == ' ' {
                    space = Some(s.len());
                }
            }
            rows.push(s);
        }
        rows
    }

    fn cursor(&self, x: i32, y: i32, visible: bool) -> io::Result<()> {
        // The pointer is overlaid on the device only. Removing it never
        // requires a full-screen redraw or reading video memory.
        let size = self.px(24);
        let mut data = Vec::with_capacity(size as usize * self.bytes);
        let width = (self.width - x).min(size);
        for j in 0..size.min(self.height - y) {
            let offset = (j + y) as usize * self.stride + x as usize * self.bytes;
            let original = &self.frame[offset..offset + width as usize * self.bytes];
            if !visible {
                self.fb.write_all_at(original, offset as u64)?;
                continue;
            }
            data.clear();
            data.extend_from_slice(original);
            let v = j * 24 / size;
            for k in 0..width {
                let u = k * 24 / size;
                let arrow = |a: i32, b: i32| {
                    (0..=16).contains(&b)
                        && a >= 0
                        && a <= b
                        && (a <= (22 - b).max(0) / 2 || b <= 12)
                        || ((12..=21).contains(&b) && (0..=7).contains(&(2 * a - b + 3)))
                };
                if arrow(u, v) {
                    let inside =
                        arrow(u - 1, v) && arrow(u + 1, v) && arrow(u, v - 1) && arrow(u, v + 1);
                    let at = k as usize * self.bytes;
                    data[at..at + 3].fill(if inside { 255 } else { 22 });
                }
            }
            self.fb.write_all_at(&data, offset as u64)?;
        }
        Ok(())
    }

    pub fn present(&mut self, redraw: bool, mouse: Option<(i32, i32)>) -> io::Result<()> {
        if redraw {
            self.fb.write_all_at(&self.frame, 0)?;
        } else if let Some((x, y)) = self.last_pointer {
            self.cursor(x, y, false)?;
        }
        if let Some((x, y)) = mouse {
            self.cursor(x, y, true)?;
        }
        self.last_pointer = mouse;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_supported_firmware_buffers() {
        assert_eq!(
            geometry("1024,768\n", "24", "3072").ok(),
            Some((1024, 768, 3, 3072))
        );
        assert_eq!(
            geometry("1280,800", "32", "5248").ok(),
            Some((1280, 800, 4, 5248))
        );
        for (size, depth, pitch) in [
            ("1024,768", "16", "2048"),
            ("1,1", "32", "4"),
            ("900,600", "32", "3000"),
            ("3840,2160", "32", "32768"),
            ("800,600", "32", "bad"),
        ] {
            assert!(geometry(size, depth, pitch).is_err());
        }
    }
}
