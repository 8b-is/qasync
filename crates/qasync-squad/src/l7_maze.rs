//! Zero-allocation `#![no_std]` HTTP/L7 stateless `asciiQuantTernary` Maze Guardian responder.
//!
//! Strictly gated to `tarpit_enabled == true && tau == Trit::Neg`:
//! - Benign flows (`tau >= 0`) ALWAYS return `None` (zero latency, zero household collateral).
//! - Renders a complete 8x8 ASCII-ternary labyrinth HTML page (deep navy + cyan `#4ecdc4` +
//!   emerald `#2ecc71` + warm amber `#f39c12`, ZERO purple!) or decoy Markdown `llms.txt`
//!   directly into a fixed stack buffer (`<= 2,048 B`), with 3 deterministic recursive links
//!   `/maze/<next_room>/<step+1>` and a hard exit at `mala_step == 107` (`mod 108`).

use qasync_wire::wire_tarpit::{step_maze_guardian, TarpitAction, TarpitCursor, MALA_EXIT_MOD};
use qasync_wire::Trit;

pub const MAX_L7_MAZE_BYTES: usize = 2048;

#[derive(Copy, Clone, Debug)]
pub struct L7MazeResponse {
    pub buf: [u8; MAX_L7_MAZE_BYTES],
    pub len: usize,
    pub next_cursor: TarpitCursor,
    pub backoff_ticks: u32,
    pub hard_exit: bool,
}

impl L7MazeResponse {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

struct FixedWriter {
    buf: [u8; MAX_L7_MAZE_BYTES],
    len: usize,
}

impl FixedWriter {
    const fn new() -> Self {
        Self {
            buf: [0u8; MAX_L7_MAZE_BYTES],
            len: 0,
        }
    }

    fn push_bytes(&mut self, src: &[u8]) {
        let avail = MAX_L7_MAZE_BYTES.saturating_sub(self.len);
        let n = src.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&src[..n]);
        self.len += n;
    }

    fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    fn push_u32(&mut self, mut v: u32) {
        let mut tmp = [0u8; 10];
        let mut i = 0usize;
        if v == 0 {
            self.push_bytes(b"0");
            return;
        }
        while v > 0 {
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            i += 1;
        }
        while i > 0 {
            i -= 1;
            self.push_bytes(&[tmp[i]]);
        }
    }
}

/// Renders a stateless `asciiQuantTernary` HTML labyrinth page into a fixed 2 KiB stack buffer.
/// Returns `None` for benign (`tau >= 0`) traffic or when `tarpit_enabled == false`.
pub fn render_l7_maze_html(
    tarpit_enabled: bool,
    tau: Trit,
    flow_seed: u64,
    cursor: TarpitCursor,
    probe_byte: u8,
) -> Option<L7MazeResponse> {
    match step_maze_guardian(tarpit_enabled, tau, flow_seed, cursor, probe_byte) {
        TarpitAction::BypassBenign => None,
        TarpitAction::HardDropExitReached => Some(L7MazeResponse {
            buf: [0u8; MAX_L7_MAZE_BYTES],
            len: 0,
            next_cursor: TarpitCursor {
                room_id: cursor.room_id,
                mala_step: MALA_EXIT_MOD - 1,
            },
            backoff_ticks: 0,
            hard_exit: true,
        }),
        TarpitAction::ServeMazeTile {
            tile,
            next_cursor,
            backoff_ticks,
        } => {
            let r0 = next_cursor.room_id as u32;
            let r1 = ((next_cursor.room_id as u32) + 81) % 243;
            let r2 = ((next_cursor.room_id as u32) + 162) % 243;
            let step = next_cursor.mala_step as u32;

            let mut w = FixedWriter::new();
            w.push_str("<!doctype html><html><head><meta charset='utf-8'><title>TQMG Room ");
            w.push_u32(r0);
            w.push_str("</title><style>body{background:#050811;color:#4ecdc4;font-family:ui-monospace,monospace;padding:24px}pre{color:#2ecc71;font-size:18px;line-height:1.2}a{color:#f39c12;margin-right:16px}</style></head><body><h3>asciiQuantTernary Room #");
            w.push_u32(r0);
            w.push_str(" (step ");
            w.push_u32(step);
            w.push_str("/108)</h3><pre>");
            let mut row = 0usize;
            while row < 8 {
                w.push_bytes(&tile.ascii_grid[row * 8..(row + 1) * 8]);
                w.push_bytes(b"\n");
                row += 1;
            }
            w.push_str("</pre><nav>");
            for &(label, room) in &[("West (-1)", r0), ("Center (0)", r1), ("East (+1)", r2)] {
                w.push_str("<a href='/maze/");
                w.push_u32(room);
                w.push_str("/");
                w.push_u32(step);
                w.push_str("'>");
                w.push_str(label);
                w.push_str("</a>");
            }
            w.push_str("</nav></body></html>");

            Some(L7MazeResponse {
                buf: w.buf,
                len: w.len,
                next_cursor,
                backoff_ticks,
                hard_exit: false,
            })
        }
    }
}

/// Renders a stateless decoy `llms.txt` / Markdown maze tile for confirmed hostile scrapers (`tau = -1`).
pub fn render_l7_maze_markdown(
    tarpit_enabled: bool,
    tau: Trit,
    flow_seed: u64,
    cursor: TarpitCursor,
    probe_byte: u8,
) -> Option<L7MazeResponse> {
    match step_maze_guardian(tarpit_enabled, tau, flow_seed, cursor, probe_byte) {
        TarpitAction::BypassBenign => None,
        TarpitAction::HardDropExitReached => Some(L7MazeResponse {
            buf: [0u8; MAX_L7_MAZE_BYTES],
            len: 0,
            next_cursor: TarpitCursor {
                room_id: cursor.room_id,
                mala_step: MALA_EXIT_MOD - 1,
            },
            backoff_ticks: 0,
            hard_exit: true,
        }),
        TarpitAction::ServeMazeTile {
            tile,
            next_cursor,
            backoff_ticks,
        } => {
            let r0 = next_cursor.room_id as u32;
            let r1 = ((next_cursor.room_id as u32) + 81) % 243;
            let r2 = ((next_cursor.room_id as u32) + 162) % 243;
            let step = next_cursor.mala_step as u32;

            let mut w = FixedWriter::new();
            w.push_str("# TQMG Sector ");
            w.push_u32(r0);
            w.push_str(" (mala_step=");
            w.push_u32(step);
            w.push_str("/108)\n\n```text\n");
            let mut row = 0usize;
            while row < 8 {
                w.push_bytes(&tile.ascii_grid[row * 8..(row + 1) * 8]);
                w.push_bytes(b"\n");
                row += 1;
            }
            w.push_str("```\n\n- [Branch -1](/maze/");
            w.push_u32(r0);
            w.push_str("/");
            w.push_u32(step);
            w.push_str(")\n- [Branch 0](/maze/");
            w.push_u32(r1);
            w.push_str("/");
            w.push_u32(step);
            w.push_str(")\n- [Branch +1](/maze/");
            w.push_u32(r2);
            w.push_str("/");
            w.push_u32(step);
            w.push_str(")\n");

            Some(L7MazeResponse {
                buf: w.buf,
                len: w.len,
                next_cursor,
                backoff_ticks,
                hard_exit: false,
            })
        }
    }
}
