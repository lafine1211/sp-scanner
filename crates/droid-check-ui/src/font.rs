//! 文字を描く。本体の Noto Sans CJK(JP)をメモリに写して読み、描いた字は覚えて使い回す。

use crate::fb::{Canvas, Color};
use ab_glyph::{Font as _, FontRef, PxScale, ScaleFont};
use std::collections::HashMap;

pub const REGULAR: &str = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc";
pub const BOLD: &str = "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc";

struct Glyph {
    w: i32,
    h: i32,
    left: i32,
    top: i32,
    advance: f32,
    cov: Vec<f32>,
}

pub struct Font {
    // FontRef は map の中を指すので、map より先に落とす(宣言の順に落ちる)
    font: FontRef<'static>,
    _map: memmap2::Mmap,
    cache: HashMap<(char, u32), Glyph>,
}

impl Font {
    pub fn open(path: &str) -> std::io::Result<Font> {
        let file = std::fs::File::open(path)?;
        let map = unsafe { memmap2::Mmap::map(&file)? };
        // map は Font と一緒に持ち、Font より長く生きる
        let bytes: &'static [u8] = unsafe { std::slice::from_raw_parts(map.as_ptr(), map.len()) };
        let font = FontRef::try_from_slice_and_index(bytes, 0).map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Font { font, _map: map, cache: HashMap::new() })
    }

    fn glyph(&mut self, c: char, size: u32) -> &Glyph {
        let font = &self.font;
        self.cache.entry((c, size)).or_insert_with(|| {
            let scaled = font.as_scaled(PxScale::from(size as f32));
            let id = font.glyph_id(c);
            let advance = scaled.h_advance(id);
            let g = id.with_scale_and_position(size as f32, ab_glyph::point(0.0, scaled.ascent()));
            match font.outline_glyph(g) {
                Some(o) => {
                    let b = o.px_bounds();
                    let (w, h) = (b.width() as i32, b.height() as i32);
                    let mut cov = vec![0.0; (w * h).max(0) as usize];
                    o.draw(|x, y, v| {
                        let i = (y as i32 * w + x as i32) as usize;
                        if i < cov.len() {
                            cov[i] = v;
                        }
                    });
                    Glyph { w, h, left: b.min.x as i32, top: b.min.y as i32, advance, cov }
                }
                None => Glyph { w: 0, h: 0, left: 0, top: 0, advance, cov: vec![] },
            }
        })
    }

    /// 文字列の幅(ピクセル)。
    pub fn width(&mut self, text: &str, size: u32) -> i32 {
        text.chars().map(|c| self.glyph(c, size).advance).sum::<f32>() as i32
    }

    /// (x, y) を左上として描く。`max_w` を超える分は「…」にする。描いた幅を返す。
    #[allow(clippy::too_many_arguments)]
    pub fn draw(&mut self, cv: &mut Canvas, x: i32, y: i32, text: &str, size: u32, color: Color, max_w: i32) -> i32 {
        let ell_w = self.glyph('…', size).advance;
        let total = self.width(text, size);
        let cut = total > max_w;
        let mut pen = x as f32;
        for c in text.chars() {
            let adv = self.glyph(c, size).advance;
            if cut && pen + adv + ell_w > (x + max_w) as f32 {
                self.put(cv, pen, y, '…', size, color);
                pen += ell_w;
                break;
            }
            self.put(cv, pen, y, c, size, color);
            pen += adv;
        }
        pen as i32 - x
    }

    fn put(&mut self, cv: &mut Canvas, pen: f32, y: i32, c: char, size: u32, color: Color) {
        let g = self.glyph(c, size);
        let ox = pen as i32 + g.left;
        let oy = y + g.top;
        for gy in 0..g.h {
            for gx in 0..g.w {
                let a = g.cov[(gy * g.w + gx) as usize];
                cv.blend(ox + gx, oy + gy, color, a);
            }
        }
    }
}
