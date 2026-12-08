//! フレームバッファ(/dev/fb0、RGB565)。メモリの上の画面に描き、`present` で 1 度に写す。

use std::fs::OpenOptions;
use std::os::fd::AsRawFd;

const FBIOGET_VSCREENINFO: libc::c_ulong = 0x4600;
const FBIOGET_FSCREENINFO: libc::c_ulong = 0x4602;

#[repr(C)]
#[derive(Default)]
struct Bitfield {
    offset: u32,
    length: u32,
    msb_right: u32,
}

#[repr(C)]
#[derive(Default)]
struct VarScreenInfo {
    xres: u32,
    yres: u32,
    xres_virtual: u32,
    yres_virtual: u32,
    xoffset: u32,
    yoffset: u32,
    bits_per_pixel: u32,
    grayscale: u32,
    red: Bitfield,
    green: Bitfield,
    blue: Bitfield,
    transp: Bitfield,
    nonstd: u32,
    activate: u32,
    height: u32,
    width: u32,
    accel_flags: u32,
    pixclock: u32,
    left_margin: u32,
    right_margin: u32,
    upper_margin: u32,
    lower_margin: u32,
    hsync_len: u32,
    vsync_len: u32,
    sync: u32,
    vmode: u32,
    rotate: u32,
    colorspace: u32,
    reserved: [u32; 4],
}

#[repr(C)]
struct FixScreenInfo {
    id: [u8; 16],
    smem_start: libc::c_ulong,
    smem_len: u32,
    type_: u32,
    type_aux: u32,
    visual: u32,
    xpanstep: u16,
    ypanstep: u16,
    ywrapstep: u16,
    line_length: u32,
    mmio_start: libc::c_ulong,
    mmio_len: u32,
    accel: u32,
    capabilities: u16,
    reserved: [u16; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color(pub u8, pub u8, pub u8);

impl Color {
    pub const fn hex(v: u32) -> Color {
        Color((v >> 16) as u8, (v >> 8) as u8, v as u8)
    }
}

pub struct Canvas {
    pub w: usize,
    pub h: usize,
    pub px: Vec<Color>,
}

impl Canvas {
    pub fn new(w: usize, h: usize) -> Canvas {
        Canvas { w, h, px: vec![Color(0, 0, 0); w * h] }
    }

    pub fn fill(&mut self, x: i32, y: i32, w: i32, h: i32, c: Color) {
        for yy in y.max(0)..(y + h).min(self.h as i32) {
            for xx in x.max(0)..(x + w).min(self.w as i32) {
                self.px[yy as usize * self.w + xx as usize] = c;
            }
        }
    }

    /// 覆う割合 a(0〜1)で色を重ねる(文字の縁を滑らかにするため)。
    pub fn blend(&mut self, x: i32, y: i32, c: Color, a: f32) {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 || a <= 0.0 {
            return;
        }
        let a = a.min(1.0);
        let p = &mut self.px[y as usize * self.w + x as usize];
        let mix = |b: u8, f: u8| (b as f32 + (f as f32 - b as f32) * a) as u8;
        *p = Color(mix(p.0, c.0), mix(p.1, c.1), mix(p.2, c.2));
    }

    /// 角の丸い四角を塗る。丸みは、幅と高さの半分までに抑える(細い帯でも描けるように)。
    pub fn round_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, c: Color) {
        if w <= 0 || h <= 0 {
            return;
        }
        let r = r.min((w - 1) / 2).min((h - 1) / 2).max(0);
        for yy in 0..h {
            for xx in 0..w {
                let cx = xx.clamp(r, w - 1 - r);
                let cy = yy.clamp(r, h - 1 - r);
                let d2 = (xx - cx).pow(2) + (yy - cy).pow(2);
                if d2 <= r * r {
                    self.blend(x + xx, y + yy, c, 1.0);
                }
            }
        }
    }
}

pub struct Framebuffer {
    map: *mut u8,
    len: usize,
    line: usize,
    pub w: usize,
    pub h: usize,
    _file: std::fs::File,
}

impl Framebuffer {
    pub fn open(path: &str) -> std::io::Result<Framebuffer> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let fd = file.as_raw_fd();
        let mut var = VarScreenInfo::default();
        let mut fix: FixScreenInfo = unsafe { std::mem::zeroed() };
        unsafe {
            if libc::ioctl(fd, FBIOGET_VSCREENINFO, &mut var) != 0 || libc::ioctl(fd, FBIOGET_FSCREENINFO, &mut fix) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if var.bits_per_pixel != 16 {
            return Err(std::io::Error::other(format!("{} bits per pixel is not supported", var.bits_per_pixel)));
        }
        let len = fix.smem_len as usize;
        let map = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0) };
        if map == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Framebuffer {
            map: map as *mut u8,
            len,
            line: fix.line_length as usize,
            w: var.xres as usize,
            h: var.yres as usize,
            _file: file,
        })
    }

    pub fn present(&mut self, c: &Canvas) {
        for y in 0..self.h.min(c.h) {
            for x in 0..self.w.min(c.w) {
                let p = c.px[y * c.w + x];
                let v: u16 = ((p.0 as u16 >> 3) << 11) | ((p.1 as u16 >> 2) << 5) | (p.2 as u16 >> 3);
                let off = y * self.line + x * 2;
                if off + 1 < self.len {
                    unsafe {
                        *self.map.add(off) = v as u8;
                        *self.map.add(off + 1) = (v >> 8) as u8;
                    }
                }
            }
        }
    }
}

impl Drop for Framebuffer {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.map as *mut libc::c_void, self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_rect_with_any_size() {
        let mut cv = Canvas::new(40, 20);
        for w in -2..12 {
            for h in -2..12 {
                cv.round_rect(1, 1, w, h, 4, Color(1, 2, 3));
            }
        }
        cv.round_rect(0, 0, 8, 14, 4, Color(9, 9, 9));
        assert_eq!(cv.px[7 * 40 + 3], Color(9, 9, 9));
    }
}
