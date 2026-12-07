/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
//! Finding a QR code in a picture.
//!
//! This is the project's own code. It was written because the decoding library's own finder
//! misses most pictures of codes as dense as an invitation's. Its method, and the shape of
//! several routines, follow the QR detector of ZXing (<https://github.com/zxing/zxing>,
//! copyright ZXing authors, Apache License 2.0), the reader the Android app uses. The steps:
//!
//! 1. Turn the picture into dark and light, judging each pixel against its neighbourhood.
//! 2. Look along rows for the 1:1:3:1:1 run of a corner square, and check each find down,
//!    across and along its diagonal.
//! 3. Take three corner squares that make a right angle with equal arms.
//! 4. Work out how many squares a side the code has from the distance between them, and look
//!    for the small square near the fourth corner.
//! 5. Lay a grid over the code through those four points and read each square.
//!
//! A grid read wrongly fails the decoder's error correction, so each guess that is not certain
//! (which three corners, how many squares a side, which fourth point) is simply tried in turn
//! until one decodes. Beyond ZXing's method: several sizes and fourth points are tried, the
//! fourth corner is also placed by how much smaller the far corner squares are drawn (a code
//! seen at a slant), a square is read by the colour most of its middle pixels have, and a
//! corner of the code may be out of the picture.

/// A picture as dark and light.
pub(crate) struct Bits {
    width: usize,
    height: usize,
    dark: Vec<bool>,
}

impl Bits {
    fn at(&self, x: usize, y: usize) -> bool {
        self.dark[y * self.width + x]
    }
    /// Outside the picture is light.
    fn get(&self, x: i64, y: i64) -> bool {
        x >= 0
            && y >= 0
            && (x as usize) < self.width
            && (y as usize) < self.height
            && self.at(x as usize, y as usize)
    }
}

/// A code's squares as read from the picture, row by row; true is dark.
pub(crate) struct Squares {
    pub size: usize,
    pub dark: Vec<bool>,
}

const BLOCK: usize = 8;
/// A block whose brightest and darkest pixels are closer than this is all one colour.
const MIN_RANGE: u32 = 24;

/// Dark and light by neighbourhood: the picture is cut into 8-pixel blocks, each block gets a
/// level from its own pixels, and a pixel is dark if it is no brighter than the average level
/// of the 5×5 blocks around it. A block of one colour takes its level from its neighbours.
pub(crate) fn dark_and_light(picture: &[u8], width: usize, height: usize) -> Bits {
    let mut dark = vec![false; width * height];
    if width < BLOCK * 5 || height < BLOCK * 5 {
        // Too small for neighbourhoods: one level for the whole picture.
        let mean = picture.iter().map(|&v| v as u64).sum::<u64>() / picture.len().max(1) as u64;
        for (bit, &value) in dark.iter_mut().zip(picture) {
            *bit = (value as u64) < mean;
        }
        return Bits {
            width,
            height,
            dark,
        };
    }
    let across = width.div_ceil(BLOCK);
    let down = height.div_ceil(BLOCK);
    let mut levels = vec![0u32; across * down];
    for by in 0..down {
        let top = (by * BLOCK).min(height - BLOCK);
        for bx in 0..across {
            let left = (bx * BLOCK).min(width - BLOCK);
            let (mut sum, mut min, mut max) = (0u32, 255u32, 0u32);
            for y in top..top + BLOCK {
                for &value in &picture[y * width + left..y * width + left + BLOCK] {
                    let value = value as u32;
                    sum += value;
                    min = min.min(value);
                    max = max.max(value);
                }
            }
            let mut level = sum / (BLOCK * BLOCK) as u32;
            if max - min <= MIN_RANGE {
                // One colour. Assume light, unless the blocks before it say this is as dark as dark gets here.
                level = min / 2;
                if by > 0 && bx > 0 {
                    let before = (levels[(by - 1) * across + bx]
                        + 2 * levels[by * across + bx - 1]
                        + levels[(by - 1) * across + bx - 1])
                        / 4;
                    if min < before {
                        level = before;
                    }
                }
            }
            levels[by * across + bx] = level;
        }
    }
    for by in 0..down {
        let top = (by * BLOCK).min(height - BLOCK);
        let centre_y = by.clamp(2, down - 3);
        for bx in 0..across {
            let left = (bx * BLOCK).min(width - BLOCK);
            let centre_x = bx.clamp(2, across - 3);
            let mut sum = 0u32;
            for y in centre_y - 2..=centre_y + 2 {
                for x in centre_x - 2..=centre_x + 2 {
                    sum += levels[y * across + x];
                }
            }
            let level = sum / 25;
            for y in top..top + BLOCK {
                for x in left..left + BLOCK {
                    dark[y * width + x] = picture[y * width + x] as u32 <= level;
                }
            }
        }
    }
    Bits {
        width,
        height,
        dark,
    }
}

/// A corner square: its centre, how many pixels a square of the code is there, and how many
/// rows found it.
#[derive(Clone, Copy, Debug)]
struct Corner {
    x: f64,
    y: f64,
    module: f64,
    seen: u32,
}

/// Whether five runs are a corner square's dark-light-dark-light-dark, 1:1:3:1:1, each within
/// `slack` of a square's width (as a fraction of it).
fn corner_runs(runs: &[usize; 5], slack: f64) -> bool {
    let total: usize = runs.iter().sum();
    if total < 7 || runs.contains(&0) {
        return false;
    }
    let module = total as f64 / 7.0;
    let allowed = module * slack;
    (module - runs[0] as f64).abs() < allowed
        && (module - runs[1] as f64).abs() < allowed
        && (3.0 * module - runs[2] as f64).abs() < 3.0 * allowed
        && (module - runs[3] as f64).abs() < allowed
        && (module - runs[4] as f64).abs() < allowed
}

/// The middle of the third run, given where the fifth ended.
fn centre_from_end(runs: &[usize; 5], end: usize) -> f64 {
    (end - runs[4] - runs[3]) as f64 - runs[2] as f64 / 2.0
}

/// From a point inside a corner square's middle, count the five runs along one line (`step` is
/// one pixel of it) and give the middle's centre along that line, as a distance from the start.
fn cross_check(
    bits: &Bits,
    x: i64,
    y: i64,
    step: (i64, i64),
    longest: usize,
    slack: f64,
) -> Option<(f64, usize)> {
    let mut runs = [0usize; 5];
    let dark = |k: i64| bits.get(x + step.0 * k, y + step.1 * k);
    let inside = |k: i64| {
        let (px, py) = (x + step.0 * k, y + step.1 * k);
        px >= 0 && py >= 0 && (px as usize) < bits.width && (py as usize) < bits.height
    };
    // Back from the start: the rest of the middle, the light ring, the dark edge.
    let mut k = 0i64;
    while inside(k) && dark(k) {
        runs[2] += 1;
        k -= 1;
    }
    if !inside(k) {
        return None;
    }
    while inside(k) && !dark(k) && runs[1] <= longest {
        runs[1] += 1;
        k -= 1;
    }
    if !inside(k) || runs[1] > longest {
        return None;
    }
    while inside(k) && dark(k) && runs[0] <= longest {
        runs[0] += 1;
        k -= 1;
    }
    if runs[0] > longest {
        return None;
    }
    // Forward from the start.
    let mut k = 1i64;
    while inside(k) && dark(k) {
        runs[2] += 1;
        k += 1;
    }
    if !inside(k) {
        return None;
    }
    while inside(k) && !dark(k) && runs[3] < longest {
        runs[3] += 1;
        k += 1;
    }
    if !inside(k) || runs[3] >= longest {
        return None;
    }
    while inside(k) && dark(k) && runs[4] < longest {
        runs[4] += 1;
        k += 1;
    }
    if runs[4] >= longest {
        return None;
    }
    if !corner_runs(&runs, slack) {
        return None;
    }
    let total: usize = runs.iter().sum();
    // `k` is one past the fifth run.
    Some((
        k as f64 - runs[4] as f64 - runs[3] as f64 - runs[2] as f64 / 2.0,
        total,
    ))
}

/// Every corner square in the picture.
fn corners(bits: &Bits) -> Vec<Corner> {
    let mut found: Vec<Corner> = Vec::new();
    for y in (1..bits.height).step_by(2) {
        let mut runs = [0usize; 5];
        let mut state = 0usize;
        let consider = |runs: &[usize; 5], end: usize, found: &mut Vec<Corner>| -> bool {
            if !corner_runs(runs, 0.5) {
                return false;
            }
            let total: usize = runs.iter().sum();
            let across = centre_from_end(runs, end);
            // Down through the middle, then across again from the centre that gives, then the diagonal.
            let Some((down, down_total)) =
                cross_check(bits, across as i64, y as i64, (0, 1), runs[2], 0.5)
            else {
                return false;
            };
            if 5 * down_total.abs_diff(total) >= 2 * total {
                return false;
            }
            let centre_y = y as f64 + down;
            let Some((along, along_total)) =
                cross_check(bits, across as i64, centre_y as i64, (1, 0), runs[2], 0.5)
            else {
                return false;
            };
            if 5 * along_total.abs_diff(total) >= total {
                return false;
            }
            let centre_x = across.floor() + along;
            if cross_check(
                bits,
                centre_x as i64,
                centre_y as i64,
                (1, 1),
                2 * runs[2],
                0.75,
            )
            .is_none()
            {
                return false;
            }
            let module = (along_total + down_total) as f64 / 14.0;
            for corner in found.iter_mut() {
                if (centre_x - corner.x).abs() <= corner.module
                    && (centre_y - corner.y).abs() <= corner.module
                {
                    let seen = corner.seen as f64;
                    corner.x = (corner.x * seen + centre_x) / (seen + 1.0);
                    corner.y = (corner.y * seen + centre_y) / (seen + 1.0);
                    corner.module = (corner.module * seen + module) / (seen + 1.0);
                    corner.seen += 1;
                    return true;
                }
            }
            found.push(Corner {
                x: centre_x,
                y: centre_y,
                module,
                seen: 1,
            });
            true
        };
        let shift = |runs: &mut [usize; 5]| {
            runs[0] = runs[2];
            runs[1] = runs[3];
            runs[2] = runs[4];
            runs[3] = 1;
            runs[4] = 0;
        };
        for x in 0..bits.width {
            if bits.at(x, y) {
                if state & 1 == 1 {
                    state += 1;
                }
                runs[state] += 1;
            } else if state & 1 == 0 {
                if state == 4 {
                    if consider(&runs, x, &mut found) {
                        state = 0;
                        runs = [0; 5];
                    } else {
                        shift(&mut runs);
                        state = 3;
                    }
                } else {
                    state += 1;
                    runs[state] += 1;
                }
            } else {
                runs[state] += 1;
            }
        }
        if state == 4 {
            consider(&runs, bits.width, &mut found);
        }
    }
    found
}

fn distance(a: (f64, f64), b: (f64, f64)) -> f64 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt()
}

/// Three corners in the order a code has them: top-left, top-right, bottom-left.
#[derive(Clone, Copy)]
struct Three {
    top_left: Corner,
    top_right: Corner,
    bottom_left: Corner,
    /// How far from a right angle with equal arms, as a fraction; smaller is better.
    off: f64,
    members: [usize; 3],
}

/// Every three corners that could be one code's, best first.
fn threes(corners: &[Corner]) -> Vec<Three> {
    let mut all = Vec::new();
    for i in 0..corners.len() {
        for j in i + 1..corners.len() {
            for k in j + 1..corners.len() {
                let picked = [corners[i], corners[j], corners[k]];
                let (smallest, largest) = picked.iter().fold((f64::MAX, 0f64), |(low, high), c| {
                    (low.min(c.module), high.max(c.module))
                });
                // Corner squares of one code are much the same size; a slant makes the far ones smaller.
                if largest > smallest * 1.8 {
                    continue;
                }
                let point = |c: &Corner| (c.x, c.y);
                // Squared lengths of the sides opposite each corner.
                let opposite = [
                    distance(point(&picked[1]), point(&picked[2])).powi(2),
                    distance(point(&picked[0]), point(&picked[2])).powi(2),
                    distance(point(&picked[0]), point(&picked[1])).powi(2),
                ];
                // The top-left corner faces the longest side.
                let at = (0..3)
                    .max_by(|&a, &b| opposite[a].total_cmp(&opposite[b]))
                    .unwrap();
                let (longest, a, b) =
                    (opposite[at], opposite[(at + 1) % 3], opposite[(at + 2) % 3]);
                if longest < 1.0 {
                    continue;
                }
                let off = ((longest - 2.0 * a).abs() + (longest - 2.0 * b).abs()) / longest;
                if off > 0.9 {
                    continue;
                }
                let top_left = picked[at];
                let (mut first, mut second) = (picked[(at + 1) % 3], picked[(at + 2) % 3]);
                // Top-right is clockwise from top-left as the picture is drawn (y grows downward).
                let cross = (first.x - top_left.x) * (second.y - top_left.y)
                    - (first.y - top_left.y) * (second.x - top_left.x);
                if cross < 0.0 {
                    std::mem::swap(&mut first, &mut second);
                }
                all.push(Three {
                    top_left,
                    top_right: first,
                    bottom_left: second,
                    off,
                    members: [i, j, k],
                });
            }
        }
    }
    all.sort_by(|a, b| a.off.total_cmp(&b.off));
    all
}

/// Along the line from one corner's centre toward another: how far until the dark middle, the
/// light ring and the dark edge have been crossed.
fn run_to_edge(bits: &Bits, from: (i64, i64), to: (i64, i64)) -> Option<f64> {
    let (mut from_x, mut from_y, mut to_x, mut to_y) = (from.0, from.1, to.0, to.1);
    let steep = (to_y - from_y).abs() > (to_x - from_x).abs();
    if steep {
        std::mem::swap(&mut from_x, &mut from_y);
        std::mem::swap(&mut to_x, &mut to_y);
    }
    let dx = (to_x - from_x).abs();
    let dy = (to_y - from_y).abs();
    let mut error = -dx / 2;
    let x_step = if from_x < to_x { 1 } else { -1 };
    let y_step = if from_y < to_y { 1 } else { -1 };
    let mut state = 0;
    let limit = to_x + x_step;
    let (mut x, mut y) = (from_x, from_y);
    while x != limit {
        let (real_x, real_y) = if steep { (y, x) } else { (x, y) };
        // Dark is expected in states 0 and 2, light in state 1; the other colour moves on.
        if (state == 1) == bits.get(real_x, real_y) {
            if state == 2 {
                return Some(distance(
                    (x as f64, y as f64),
                    (from_x as f64, from_y as f64),
                ));
            }
            state += 1;
        }
        error += dy;
        if error > 0 {
            if y == to_y {
                break;
            }
            y += y_step;
            error -= dx;
        }
        x += x_step;
    }
    // The line ran out while still on the dark edge: take its end as the edge.
    (state == 2).then(|| {
        distance(
            ((to_x + x_step) as f64, to_y as f64),
            (from_x as f64, from_y as f64),
        )
    })
}

/// The width of a corner square along the line toward another corner, measured both ways from
/// its centre: seven of the code's squares.
fn corner_width(bits: &Bits, from: &Corner, to: &Corner) -> Option<f64> {
    let (from_x, from_y, to_x, to_y) = (from.x as i64, from.y as i64, to.x as i64, to.y as i64);
    let forward = run_to_edge(bits, (from_x, from_y), (to_x, to_y))?;
    // The same line the other way, cut short at the picture's edge.
    let (width, height) = (bits.width as i64, bits.height as i64);
    let mut scale = 1.0f64;
    let mut other_x = from_x - (to_x - from_x);
    if other_x < 0 {
        scale = from_x as f64 / (from_x - other_x) as f64;
        other_x = 0;
    } else if other_x >= width {
        scale = (width - 1 - from_x) as f64 / (other_x - from_x) as f64;
        other_x = width - 1;
    }
    let mut other_y = (from_y as f64 - (to_y - from_y) as f64 * scale) as i64;
    scale = 1.0;
    if other_y < 0 {
        scale = from_y as f64 / (from_y - other_y) as f64;
        other_y = 0;
    } else if other_y >= height {
        scale = (height - 1 - from_y) as f64 / (other_y - from_y) as f64;
        other_y = height - 1;
    }
    let other_x = (from_x as f64 + (other_x - from_x) as f64 * scale) as i64;
    let backward = run_to_edge(bits, (from_x, from_y), (other_x, other_y))?;
    // The centre pixel is counted both ways.
    Some(forward + backward - 1.0)
}

/// How many pixels one square of the code is, between two corners.
fn module_between(bits: &Bits, a: &Corner, b: &Corner) -> Option<f64> {
    match (corner_width(bits, a, b), corner_width(bits, b, a)) {
        (Some(one), Some(other)) => Some((one + other) / 14.0),
        (Some(one), None) | (None, Some(one)) => Some(one / 7.0),
        (None, None) => None,
    }
}

/// The small square (dark edge, light ring, dark middle) near where it is expected: its centre.
/// Looks in a box `reach` squares each way, rows from the middle outward, for light-dark-light
/// runs of one square each, checked downward too. A centre found twice is taken at once.
fn small_square(bits: &Bits, module: f64, expected: (f64, f64), reach: f64) -> Option<(f64, f64)> {
    let allowance = (reach * module) as i64;
    let left = (expected.0 as i64 - allowance).max(0);
    let right = (expected.0 as i64 + allowance).min(bits.width as i64 - 1);
    let top = (expected.1 as i64 - allowance).max(0);
    let bottom = (expected.1 as i64 + allowance).min(bits.height as i64 - 1);
    if ((right - left) as f64) < module * 3.0 || ((bottom - top) as f64) < module * 3.0 {
        return None;
    }
    let fits = |runs: &[i64; 3]| {
        runs.iter()
            .all(|&run| (module - run as f64).abs() < module / 2.0)
    };
    let mut possible: Vec<(f64, f64, f64)> = Vec::new();
    let consider = |runs: &[i64; 3],
                    y: i64,
                    end: i64,
                    possible: &mut Vec<(f64, f64, f64)>|
     -> Option<(f64, f64)> {
        let total = runs[0] + runs[1] + runs[2];
        let centre_x = (end - runs[2]) as f64 - runs[1] as f64 / 2.0;
        // Down through the middle: dark, then light each way.
        let x = centre_x as i64;
        let longest = 2 * runs[1];
        let mut down = [0i64; 3];
        let mut i = y;
        while i >= 0 && bits.get(x, i) && down[1] <= longest {
            down[1] += 1;
            i -= 1;
        }
        if i < 0 || down[1] > longest {
            return None;
        }
        while i >= 0 && !bits.get(x, i) && down[0] <= longest {
            down[0] += 1;
            i -= 1;
        }
        if down[0] > longest {
            return None;
        }
        i = y + 1;
        while i < bits.height as i64 && bits.get(x, i) && down[1] <= longest {
            down[1] += 1;
            i += 1;
        }
        if i == bits.height as i64 || down[1] > longest {
            return None;
        }
        while i < bits.height as i64 && !bits.get(x, i) && down[2] <= longest {
            down[2] += 1;
            i += 1;
        }
        if down[2] > longest {
            return None;
        }
        let down_total = down[0] + down[1] + down[2];
        if 5 * (down_total - total).abs() >= 2 * total || !fits(&down) {
            return None;
        }
        let centre_y = (i - down[2]) as f64 - down[1] as f64 / 2.0;
        let size = total as f64 / 3.0;
        for &(px, py, psize) in possible.iter() {
            if (centre_x - px).abs() <= size
                && (centre_y - py).abs() <= size
                && ((size - psize).abs() <= 1.0 || (size - psize).abs() <= psize)
            {
                return Some(((centre_x + px) / 2.0, (centre_y + py) / 2.0));
            }
        }
        possible.push((centre_x, centre_y, size));
        None
    };
    let rows = bottom - top;
    let middle = top + rows / 2;
    for step in 0..rows {
        let y = middle
            + if step & 1 == 0 {
                (step + 1) / 2
            } else {
                -((step + 1) / 2)
            };
        if y < top || y > bottom {
            continue;
        }
        let mut runs = [0i64; 3];
        let mut x = left;
        // Leading light pixels are not a ring: skip them.
        while x <= right && !bits.get(x, y) {
            x += 1;
        }
        let mut state = 0;
        while x <= right {
            if bits.get(x, y) {
                if state == 1 {
                    runs[1] += 1;
                } else if state == 2 {
                    if fits(&runs) {
                        if let Some(centre) = consider(&runs, y, x, &mut possible) {
                            return Some(centre);
                        }
                    }
                    runs = [runs[2], 1, 0];
                    state = 1;
                } else {
                    state += 1;
                    runs[state] += 1;
                }
            } else {
                if state == 1 {
                    state = 2;
                }
                runs[state] += 1;
            }
            x += 1;
        }
        if fits(&runs) {
            if let Some(centre) = consider(&runs, y, right + 1, &mut possible) {
                return Some(centre);
            }
        }
    }
    possible.first().map(|&(x, y, _)| (x, y))
}

/// The mapping that takes four points of a flat square grid to four points of the picture.
struct Mapping([f64; 9]);

impl Mapping {
    /// Solved from the four pairs: eight equations in the mapping's eight unknowns.
    fn through(from: [(f64, f64); 4], to: [(f64, f64); 4]) -> Option<Self> {
        let mut rows = [[0f64; 9]; 8];
        for i in 0..4 {
            let ((x, y), (u, v)) = (from[i], to[i]);
            rows[2 * i] = [x, y, 1.0, 0.0, 0.0, 0.0, -u * x, -u * y, u];
            rows[2 * i + 1] = [0.0, 0.0, 0.0, x, y, 1.0, -v * x, -v * y, v];
        }
        for column in 0..8 {
            let pivot = (column..8)
                .max_by(|&a, &b| rows[a][column].abs().total_cmp(&rows[b][column].abs()))?;
            if rows[pivot][column].abs() < 1e-9 {
                return None;
            }
            rows.swap(column, pivot);
            for row in 0..8 {
                if row != column {
                    let factor = rows[row][column] / rows[column][column];
                    for k in column..9 {
                        rows[row][k] -= factor * rows[column][k];
                    }
                }
            }
        }
        let mut solved = [0f64; 9];
        for i in 0..8 {
            solved[i] = rows[i][8] / rows[i][i];
        }
        solved[8] = 1.0;
        Some(Mapping(solved))
    }

    fn map(&self, x: f64, y: f64) -> (f64, f64) {
        let m = &self.0;
        let w = m[6] * x + m[7] * y + m[8];
        (
            (m[0] * x + m[1] * y + m[2]) / w,
            (m[3] * x + m[4] * y + m[5]) / w,
        )
    }
}

/// Read the code's squares through a mapping. Each square is read at its centre: the one pixel
/// there where squares are small, and the colour most of the pixels around it have where they
/// are large enough to spare some, which rides over noise and soft edges. A square that falls
/// outside the picture is read as light, for the decoder's error correction to make good; none
/// if more than a twentieth do.
fn read_squares(bits: &Bits, mapping: &Mapping, size: usize) -> Option<Squares> {
    // How many pixels a square is where it is drawn smallest: across each corner square.
    let far = size as f64 - 3.5;
    let smallest = [(3.5, 3.5), (far, 3.5), (3.5, far), (far, far)]
        .iter()
        .map(|&(x, y)| {
            distance(mapping.map(x, y), mapping.map(x + 1.0, y))
                .min(distance(mapping.map(x, y), mapping.map(x, y + 1.0)))
        })
        .fold(f64::MAX, f64::min);
    // The pixels read for one square, as steps from its centre.
    const ONE: &[(i64, i64)] = &[(0, 0)];
    const FIVE: &[(i64, i64)] = &[(0, 0), (-1, 0), (1, 0), (0, -1), (0, 1)];
    const NINE: &[(i64, i64)] = &[
        (0, 0),
        (-1, 0),
        (1, 0),
        (0, -1),
        (0, 1),
        (-1, -1),
        (1, -1),
        (-1, 1),
        (1, 1),
    ];
    let around = if smallest >= 4.5 {
        NINE
    } else if smallest >= 3.0 {
        FIVE
    } else {
        ONE
    };
    let mut dark = Vec::with_capacity(size * size);
    let mut outside = 0;
    for row in 0..size {
        for column in 0..size {
            let (x, y) = mapping.map(column as f64 + 0.5, row as f64 + 0.5);
            if x >= 0.0 && y >= 0.0 && x < bits.width as f64 && y < bits.height as f64 {
                let (x, y) = (x as i64, y as i64);
                let votes = around
                    .iter()
                    .filter(|&&(dx, dy)| bits.get(x + dx, y + dy))
                    .count();
                dark.push(2 * votes > around.len());
            } else {
                outside += 1;
                if outside * 20 > size * size {
                    return None;
                }
                dark.push(false);
            }
        }
    }
    Some(Squares { size, dark })
}

/// The side lengths a code can have are 21, 25, … 177 squares.
const SMALLEST: i64 = 21;
const LARGEST: i64 = 177;

/// Find codes in the picture. Each grid that might be a code is handed to `read`, which says
/// whether it decoded; a code that decoded is not tried again. How many decoded, up to `limit`.
pub(crate) fn find(
    picture: &[u8],
    width: usize,
    height: usize,
    limit: usize,
    mut read: impl FnMut(&Squares) -> bool,
) -> usize {
    let bits = dark_and_light(picture, width, height);
    let mut corners = corners(&bits);
    // The corners seen by the most rows are the surest; a picture gives few real ones.
    corners.sort_by(|a, b| b.seen.cmp(&a.seen));
    corners.truncate(12);
    let mut used = vec![false; corners.len()];
    let mut decoded = 0;
    for three in threes(&corners).into_iter().take(24) {
        if decoded == limit {
            break;
        }
        if three.members.iter().any(|&member| used[member]) {
            continue;
        }
        if read_three(&bits, &three, &mut read) {
            decoded += 1;
            for member in three.members {
                used[member] = true;
            }
        }
    }
    decoded
}

/// Try one set of three corners as a code.
fn read_three(bits: &Bits, three: &Three, read: &mut impl FnMut(&Squares) -> bool) -> bool {
    let (top_left, top_right, bottom_left) =
        (&three.top_left, &three.top_right, &three.bottom_left);
    let point = |c: &Corner| (c.x, c.y);
    let across = distance(point(top_left), point(top_right));
    let down = distance(point(top_left), point(bottom_left));
    // One square of the code in pixels: measured through the corners, or failing that as the rows saw it.
    let module = match (
        module_between(bits, top_left, top_right),
        module_between(bits, top_left, bottom_left),
    ) {
        (Some(one), Some(other)) => (one + other) / 2.0,
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => (top_left.module + top_right.module + bottom_left.module) / 3.0,
    };
    if module < 1.0 {
        return false;
    }
    // Corner centres are seven squares short of the code's side. The nearest sizes, nearest first.
    let estimate = (across + down) / 2.0 / module + 7.0;
    let nearest = (((estimate - 17.0) / 4.0).round() as i64).clamp(1, 40);
    let mut sizes: Vec<i64> = (nearest - 2..=nearest + 2)
        .map(|version| 17 + 4 * version)
        .filter(|size| (SMALLEST..=LARGEST).contains(size))
        .collect();
    sizes.sort_by(|a, b| {
        (*a as f64 - estimate)
            .abs()
            .total_cmp(&(*b as f64 - estimate).abs())
    });
    sizes.truncate(3);
    // Where a fourth corner square would be. Seen square-on the code is a parallelogram. Seen at
    // a slant its far side is drawn smaller, and the corner squares' own sizes say by how much:
    // weighting each corner by how much smaller it is drawn carries the slant to the fourth.
    let flat = (
        top_right.x - top_left.x + bottom_left.x,
        top_right.y - top_left.y + bottom_left.y,
    );
    let (right_weight, down_weight) = (
        top_left.module / top_right.module,
        top_left.module / bottom_left.module,
    );
    let weight = right_weight + down_weight - 1.0;
    let slanted = (weight > 0.2).then(|| {
        (
            (right_weight * top_right.x + down_weight * bottom_left.x - top_left.x) / weight,
            (right_weight * top_right.y + down_weight * bottom_left.y - top_left.y) / weight,
        )
    });
    // Each guess with how large a square of the code is drawn there, against the code as a whole.
    let fourths: Vec<((f64, f64), f64)> = std::iter::once((flat, 1.0))
        .chain(
            slanted
                .filter(|&slanted| distance(slanted, flat) > module)
                .map(|slanted| {
                    (
                        slanted,
                        (1.0 / weight / ((1.0 + 1.0 / right_weight + 1.0 / down_weight) / 3.0))
                            .clamp(0.5, 2.0),
                    )
                }),
        )
        .collect();
    for size in sizes {
        let size = size as usize;
        let between = size as f64 - 7.0;
        let module = (across + down) / 2.0 / between;
        let far = size as f64 - 3.5;
        // The fourth point of the grid: the small square three squares in from the fourth corner, where
        // a code has one and it can be found, and otherwise the fourth corner itself.
        let mut fourth_points: Vec<((f64, f64), (f64, f64))> = Vec::new();
        if size > 21 {
            let toward = 1.0 - 3.0 / between;
            for &(fourth, drawn) in &fourths {
                let expected = (
                    top_left.x + toward * (fourth.0 - top_left.x),
                    top_left.y + toward * (fourth.1 - top_left.y),
                );
                for reach in [4.0, 8.0, 16.0] {
                    if let Some(found) = small_square(bits, module * drawn, expected, reach) {
                        if !fourth_points
                            .iter()
                            .any(|&(_, seen)| distance(seen, found) < module)
                        {
                            fourth_points.push(((far - 3.0, far - 3.0), found));
                        }
                    }
                }
            }
        }
        fourth_points.extend(fourths.iter().map(|&(fourth, _)| ((far, far), fourth)));
        for (from_fourth, to_fourth) in fourth_points {
            let Some(mapping) = Mapping::through(
                [(3.5, 3.5), (far, 3.5), from_fourth, (3.5, far)],
                [
                    point(top_left),
                    point(top_right),
                    to_fourth,
                    point(bottom_left),
                ],
            ) else {
                continue;
            };
            if let Some(squares) = read_squares(bits, &mapping, size) {
                if read(&squares) {
                    return true;
                }
            }
        }
    }
    false
}
