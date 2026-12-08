//! アイコン(角の丸い緑の四角に、白いスマートフォンと、それを調べる虫めがね)を PNG で書く。
//! 外部のクレートを使わない(PNG は無圧縮の deflate で書く)。
//!
//!   cargo run -p droid-check-ui --example make_icon -- out.png:100 out_80.png:80

use std::f32::consts::FRAC_1_SQRT_2;

const BG: [u8; 3] = [46, 125, 50];
const WHITE: [u8; 3] = [255, 255, 255];
const SCREEN: [u8; 3] = [200, 230, 201];

fn seg_dist(x: f32, y: f32, (ax, ay): (f32, f32), (bx, by): (f32, f32)) -> f32 {
    let (vx, vy) = (bx - ax, by - ay);
    let u = (((x - ax) * vx + (y - ay) * vy) / (vx * vx + vy * vy)).clamp(0.0, 1.0);
    ((x - ax - u * vx).powi(2) + (y - ay - u * vy).powi(2)).sqrt()
}

/// 角の丸い四角の中か(左上 x0,y0、右下 x1,y1、丸み r)。
fn in_rrect(x: f32, y: f32, x0: f32, y0: f32, x1: f32, y1: f32, r: f32) -> bool {
    if x < x0 || x > x1 || y < y0 || y > y1 {
        return false;
    }
    let cx = x.clamp(x0 + r, x1 - r);
    let cy = y.clamp(y0 + r, y1 - r);
    (x - cx).powi(2) + (y - cy).powi(2) <= r * r
}

/// 1 辺 1.0 の座標で、その点の色(None は透明)。
fn color(x: f32, y: f32) -> Option<[u8; 3]> {
    if !in_rrect(x, y, 0.0, 0.0, 1.0, 1.0, 0.22) {
        return None;
    }
    // 虫めがね(右下)。輪の中は地の色で塗り、スマートフォンの線を隠してチェックの印を描く
    let (gx, gy, r, t) = (0.62, 0.62, 0.17, 0.06);
    let d = ((x - gx).powi(2) + (y - gy).powi(2)).sqrt();
    let a = (gx + (r + t / 2.0) * FRAC_1_SQRT_2, gy + (r + t / 2.0) * FRAC_1_SQRT_2);
    if seg_dist(x, y, a, (0.86, 0.86)) <= 0.055 {
        return Some(WHITE);
    }
    if d <= r + t / 2.0 {
        if d >= r - t / 2.0 {
            return Some(WHITE);
        }
        let check = seg_dist(x, y, (0.545, 0.62), (0.605, 0.68)) <= 0.03
            || seg_dist(x, y, (0.605, 0.68), (0.70, 0.555)) <= 0.03;
        return Some(if check { WHITE } else { BG });
    }
    // スマートフォン(左上。縦長、白い枠、薄い緑の画面、下にホームの印)
    let (px0, py0, px1, py1) = (0.20, 0.14, 0.56, 0.82);
    if in_rrect(x, y, px0, py0, px1, py1, 0.07) {
        if in_rrect(x, y, px0 + 0.045, py0 + 0.09, px1 - 0.045, py1 - 0.11, 0.015) {
            return Some(SCREEN);
        }
        let home = ((x - (px0 + px1) / 2.0).powi(2) + (y - (py1 - 0.055)).powi(2)).sqrt();
        if home <= 0.022 {
            return Some(BG);
        }
        return Some(WHITE);
    }
    Some(BG)
}

fn render(size: u32) -> Vec<u8> {
    let ss = 4u32;
    let mut raw = Vec::with_capacity((size * (size * 4 + 1)) as usize);
    for py in 0..size {
        raw.push(0); // 行の始めのフィルター(なし)
        for px in 0..size {
            let (mut r, mut g, mut b, mut n) = (0u32, 0u32, 0u32, 0u32);
            for sy in 0..ss {
                for sx in 0..ss {
                    let x = (px as f32 + (sx as f32 + 0.5) / ss as f32) / size as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / ss as f32) / size as f32;
                    if let Some(c) = color(x, y) {
                        r += c[0] as u32;
                        g += c[1] as u32;
                        b += c[2] as u32;
                        n += 1;
                    }
                }
            }
            match (r.checked_div(n), g.checked_div(n), b.checked_div(n)) {
                (Some(r), Some(g), Some(b)) => {
                    raw.extend_from_slice(&[r as u8, g as u8, b as u8, (255 * n / (ss * ss)) as u8])
                }
                _ => raw.extend_from_slice(&[0, 0, 0, 0]),
            }
        }
    }
    png(size, &raw)
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &d in data {
        a = (a + d as u32) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

/// zlib の無圧縮のブロックで包む。
fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let chunks: Vec<&[u8]> = data.chunks(65_535).collect();
    for (i, c) in chunks.iter().enumerate() {
        out.push(if i + 1 == chunks.len() { 1 } else { 0 });
        let len = c.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn png(size: u32, raw: &[u8]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], body: &[u8]| {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        let mut c = kind.to_vec();
        c.extend_from_slice(body);
        out.extend_from_slice(&c);
        out.extend_from_slice(&crc32(&c).to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &zlib_store(raw));
    chunk(b"IEND", &[]);
    out
}

fn main() {
    for spec in std::env::args().skip(1) {
        let (path, size) = spec.rsplit_once(':').expect("path:size");
        std::fs::write(path, render(size.parse().expect("size"))).expect("write");
    }
}
