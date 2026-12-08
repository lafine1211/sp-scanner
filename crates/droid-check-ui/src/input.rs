//! キーボードの入力の装置(evdev)を直接読む。ESC の長押しも見分ける。

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

const EV_KEY: u16 = 1;
const KEY_ESC: u16 = 1;
const KEY_BACKSPACE: u16 = 14;
const KEY_TAB: u16 = 15;
const KEY_ENTER: u16 = 28;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_RIGHTSHIFT: u16 = 54;
const KEY_UP: u16 = 103;
const KEY_LEFT: u16 = 105;
const KEY_RIGHT: u16 = 106;
const KEY_DOWN: u16 = 108;
const KEY_KPENTER: u16 = 96;
/// これだけ押し続けたら長押し。
const LONG_PRESS: Duration = Duration::from_millis(800);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Left,
    Right,
    Enter,
    Esc,
    LongEsc,
    Tab,
    Backspace,
    Char(char),
}

pub struct Keyboard {
    files: Vec<File>,
    shift: bool,
    esc_down: Option<Instant>,
    esc_long_sent: bool,
}

/// 文字のキー(US 配列。Shift で記号と大文字)。パスワードの入力に使う。
fn char_of(code: u16, shift: bool) -> Option<char> {
    const TABLE: &[(u16, char, char)] = &[
        (2, '1', '!'), (3, '2', '@'), (4, '3', '#'), (5, '4', '$'), (6, '5', '%'),
        (7, '6', '^'), (8, '7', '&'), (9, '8', '*'), (10, '9', '('), (11, '0', ')'),
        (12, '-', '_'), (13, '=', '+'), (26, '[', '{'), (27, ']', '}'), (43, '\\', '|'),
        (39, ';', ':'), (40, '\'', '"'), (41, '`', '~'), (51, ',', '<'), (52, '.', '>'),
        (53, '/', '?'), (57, ' ', ' '),
    ];
    const ROW_Q: &str = "qwertyuiop";
    const ROW_A: &str = "asdfghjkl";
    const ROW_Z: &str = "zxcvbnm";
    let letter = match code {
        16..=25 => ROW_Q.chars().nth((code - 16) as usize),
        30..=38 => ROW_A.chars().nth((code - 30) as usize),
        44..=50 => ROW_Z.chars().nth((code - 44) as usize),
        _ => None,
    };
    if let Some(c) = letter {
        return Some(if shift { c.to_ascii_uppercase() } else { c });
    }
    TABLE.iter().find(|(k, _, _)| *k == code).map(|(_, n, s)| if shift { *s } else { *n })
}

fn has_keys(f: &File) -> bool {
    // EVIOCGBIT(EV_KEY, len)
    let mut bits = [0u8; 96];
    let req = (2u64 << 30) | ((bits.len() as u64) << 16) | ((b'E' as u64) << 8) | (0x20 + EV_KEY as u64);
    let n = unsafe { libc::ioctl(f.as_raw_fd(), req as libc::c_ulong, bits.as_mut_ptr()) };
    let has = |code: u16| (bits[(code / 8) as usize] >> (code % 8)) & 1 == 1;
    const KEY_Q: u16 = 16;
    n > 0 && has(KEY_ESC) && has(KEY_ENTER) && has(KEY_Q)
}

impl Keyboard {
    /// 英字と ESC と Enter を持つ入力の装置をすべて開く(本体のキーボード)。
    pub fn open() -> Keyboard {
        let mut files = Vec::new();
        if let Ok(dir) = fs::read_dir("/dev/input") {
            for e in dir.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.starts_with("event") {
                    continue;
                }
                if let Ok(f) = File::open(e.path()) {
                    if has_keys(&f) {
                        unsafe {
                            let fd = f.as_raw_fd();
                            let fl = libc::fcntl(fd, libc::F_GETFL);
                            libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                        }
                        files.push(f);
                    }
                }
            }
        }
        Keyboard { files, shift: false, esc_down: None, esc_long_sent: false }
    }

    pub fn found(&self) -> bool {
        !self.files.is_empty()
    }

    /// たまったキーを読む。ESC は、放したとき(短く押した)か、押し続けて長押しになったときに出す。
    pub fn poll(&mut self) -> Vec<Key> {
        let mut keys = Vec::new();
        let mut buf = [0u8; 24 * 32];
        let mut events: Vec<(u16, i32)> = Vec::new();
        for f in &mut self.files {
            while let Ok(n) = f.read(&mut buf) {
                if n == 0 {
                    break;
                }
                for k in 0..n / 24 {
                    let ev = &buf[k * 24..k * 24 + 24];
                    let typ = u16::from_ne_bytes([ev[16], ev[17]]);
                    let code = u16::from_ne_bytes([ev[18], ev[19]]);
                    let value = i32::from_ne_bytes([ev[20], ev[21], ev[22], ev[23]]);
                    if typ == EV_KEY {
                        events.push((code, value));
                    }
                }
            }
        }
        for (code, value) in events {
            if code == KEY_LEFTSHIFT || code == KEY_RIGHTSHIFT {
                self.shift = value != 0;
                continue;
            }
            if code == KEY_ESC {
                match value {
                    1 => {
                        self.esc_down = Some(Instant::now());
                        self.esc_long_sent = false;
                    }
                    0 if self.esc_down.take().is_some() && !self.esc_long_sent => keys.push(Key::Esc),
                    _ => {}
                }
                continue;
            }
            if value == 0 {
                continue;
            }
            let k = match code {
                KEY_UP => Some(Key::Up),
                KEY_DOWN => Some(Key::Down),
                KEY_LEFT => Some(Key::Left),
                KEY_RIGHT => Some(Key::Right),
                KEY_ENTER | KEY_KPENTER => Some(Key::Enter),
                KEY_TAB => Some(Key::Tab),
                KEY_BACKSPACE => Some(Key::Backspace),
                _ => char_of(code, self.shift).map(Key::Char),
            };
            keys.extend(k);
        }
        if let Some(t) = self.esc_down {
            if !self.esc_long_sent && t.elapsed() >= LONG_PRESS {
                self.esc_long_sent = true;
                keys.push(Key::LongEsc);
            }
        }
        keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_digits_and_symbols() {
        assert_eq!(char_of(16, false), Some('q'));
        assert_eq!(char_of(16, true), Some('Q'));
        assert_eq!(char_of(45, false), Some('x'));
        assert_eq!(char_of(2, false), Some('1'));
        assert_eq!(char_of(2, true), Some('!'));
        assert_eq!(char_of(11, false), Some('0'));
        assert_eq!(char_of(53, true), Some('?'));
        assert_eq!(char_of(1, false), None);
    }
}
