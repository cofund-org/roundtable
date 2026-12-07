/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
//! The reader on pictures of the app's own codes, drawn as a camera might see them.
//!
//! The codes are the encoder's (`tests/*.txt`, kept in step by QrReaderTestCodesTest in
//! apps/roundtable-ui): one invitation frame of an ordinary size, 89 squares a side, and one
//! at its fullest, 109. Each picture is 1280 by 720, a common camera's picture.

use roundtable_qr_reader::{read, MAX_SIDE};

const WIDTH: usize = 1280;
const HEIGHT: usize = 720;

struct Code {
    text: String,
    side: usize,
    dark: Vec<bool>,
}

fn code(name: &str) -> Code {
    let file = std::fs::read_to_string(format!("{}/tests/{name}.txt", env!("CARGO_MANIFEST_DIR")))
        .expect("the test code");
    let mut lines = file.lines();
    let text = lines.next().expect("the frame's text").to_string();
    let rows: Vec<&str> = lines.collect();
    let dark = rows
        .iter()
        .flat_map(|row| row.bytes().map(|square| square == b'1'))
        .collect::<Vec<_>>();
    assert_eq!(dark.len(), rows.len() * rows.len(), "{name} is not square");
    Code {
        text,
        side: rows.len(),
        dark,
    }
}

/// How a picture is drawn.
#[derive(Clone, Copy)]
struct View {
    /// Pixels to one square of the code.
    scale: f64,
    /// Turned clockwise, in degrees.
    turn: f64,
    /// Seen at a slant: how much larger the near side is drawn, as a fraction.
    slant: f64,
    /// The code's centre.
    centre: (f64, f64),
    /// Passes of a 3×3 blur.
    blur: usize,
    /// Each pixel is moved by up to this much either way.
    noise: f64,
    /// The brightness of a dark square, a light one, and the surroundings.
    dark: f64,
    light: f64,
    ground: f64,
}

impl View {
    fn at(scale: f64) -> Self {
        View {
            scale,
            turn: 0.0,
            slant: 0.0,
            centre: (WIDTH as f64 / 2.0, HEIGHT as f64 / 2.0),
            blur: 1,
            noise: 6.0,
            dark: 30.0,
            light: 225.0,
            ground: 90.0,
        }
    }
    fn turned(self, turn: f64) -> Self {
        View { turn, ..self }
    }
    fn blurred(self, blur: usize) -> Self {
        View { blur, ..self }
    }
}

/// The surroundings: uneven light and a chequered pattern, never one flat colour.
fn surroundings(view: &View, x: f64, y: f64) -> f64 {
    let chequer = if ((x / 90.0).floor() + (y / 70.0).floor()) as i64 % 2 == 0 {
        -25.0
    } else {
        25.0
    };
    view.ground + 60.0 * (x / 37.0).sin() * (y / 23.0).cos() + chequer
}

/// One or more codes in one picture, each with its own view; the rest of the picture is the
/// first view's surroundings. Edges are drawn honestly (nine samples a pixel), then blurred
/// and made noisy as the first view says.
fn picture(codes: &[(&Code, View)]) -> Vec<u8> {
    let first = codes[0].1;
    let mut drawn = vec![0f64; WIDTH * HEIGHT];
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            let mut sum = 0.0;
            for sample in 0..9 {
                let (px, py) = (
                    x as f64 + (sample % 3) as f64 / 3.0 + 1.0 / 6.0,
                    y as f64 + (sample / 3) as f64 / 3.0 + 1.0 / 6.0,
                );
                let mut value = surroundings(&first, px, py);
                for (code, view) in codes {
                    let (sin, cos) = view.turn.to_radians().sin_cos();
                    let half = code.side as f64 * view.scale / 2.0;
                    let (dx, dy) = (px - view.centre.0, py - view.centre.1);
                    let (mut u, mut v) = (dx * cos + dy * sin, -dx * sin + dy * cos);
                    if view.slant != 0.0 {
                        let near = 1.0 + view.slant * u / half;
                        u /= near;
                        v /= near;
                    }
                    let (u, v) = (u + half, v + half);
                    let quiet = 4.0 * view.scale;
                    let side = code.side as f64 * view.scale;
                    if u >= 0.0 && v >= 0.0 && u < side && v < side {
                        let square = code.dark
                            [(v / view.scale) as usize * code.side + (u / view.scale) as usize];
                        value = if square { view.dark } else { view.light };
                    } else if u >= -quiet && v >= -quiet && u < side + quiet && v < side + quiet {
                        value = view.light;
                    }
                }
                sum += value;
            }
            drawn[y * WIDTH + x] = sum / 9.0;
        }
    }
    for _ in 0..first.blur {
        let mut next = vec![0f64; WIDTH * HEIGHT];
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let (mut sum, mut count) = (0.0, 0.0);
                for ny in y.saturating_sub(1)..(y + 2).min(HEIGHT) {
                    for nx in x.saturating_sub(1)..(x + 2).min(WIDTH) {
                        sum += drawn[ny * WIDTH + nx];
                        count += 1.0;
                    }
                }
                next[y * WIDTH + x] = sum / count;
            }
        }
        drawn = next;
    }
    let mut seed = 12_345u32;
    drawn
        .iter()
        .map(|&value| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let noise = (seed as f64 / 4_294_967_296.0 - 0.5) * 2.0 * first.noise;
            (value + noise).round().clamp(0.0, 255.0) as u8
        })
        .collect()
}

fn reads(code: &Code, view: View) -> bool {
    read(&picture(&[(code, view)]), WIDTH, HEIGHT) == vec![code.text.clone().into_bytes()]
}

/// The smallest scales tried: about what a camera gives when the code fills a third of the
/// picture's height. Below this the Mac's own reader starts to miss as well.
fn scales(code: &Code) -> [f64; 3] {
    if code.side > 100 {
        [3.6, 4.3, 5.0]
    } else {
        [4.0, 5.0, 6.0]
    }
}

#[test]
fn an_invitation_frame_is_read_however_it_is_turned() {
    for name in ["invitation-frame", "invitation-frame-full"] {
        let code = code(name);
        for scale in scales(&code) {
            for turn in [0.0, 2.0, 7.0, 15.0, 90.0, 180.0, 270.0] {
                assert!(
                    reads(&code, View::at(scale).turned(turn)),
                    "{name} at {scale} pixels a square, turned {turn} degrees"
                );
            }
            // Turned far enough that it only fits the picture drawn small.
            for turn in [30.0, 45.0] {
                assert!(
                    reads(&code, View::at(scale.min(4.3)).turned(turn)),
                    "{name} turned {turn} degrees"
                );
            }
        }
    }
}

#[test]
fn an_invitation_frame_is_read_sharp_or_soft() {
    for name in ["invitation-frame", "invitation-frame-full"] {
        let code = code(name);
        for scale in scales(&code) {
            for blur in [0, 1, 2] {
                assert!(
                    reads(&code, View::at(scale).turned(3.0).blurred(blur)),
                    "{name} at {scale} pixels a square, blurred {blur} times"
                );
            }
        }
    }
}

#[test]
fn an_invitation_frame_is_read_in_poor_light_and_off_centre() {
    for name in ["invitation-frame", "invitation-frame-full"] {
        let code = code(name);
        let view = View::at(scales(&code)[1]).turned(3.0);
        assert!(
            reads(
                &code,
                View {
                    centre: (420.0, 330.0),
                    ..view
                }
            ),
            "{name} off centre"
        );
        assert!(
            reads(
                &code,
                View {
                    dark: 10.0,
                    light: 90.0,
                    ground: 30.0,
                    ..view
                }
            ),
            "{name} in dim light"
        );
        assert!(
            reads(
                &code,
                View {
                    dark: 90.0,
                    light: 160.0,
                    ground: 120.0,
                    ..view
                }
            ),
            "{name} with little contrast"
        );
        assert!(
            reads(
                &code,
                View {
                    noise: 20.0,
                    ..view
                }
            ),
            "{name} with heavy noise"
        );
    }
}

#[test]
fn an_invitation_frame_is_read_at_a_slant() {
    for name in ["invitation-frame", "invitation-frame-full"] {
        let code = code(name);
        for scale in scales(&code) {
            assert!(
                reads(
                    &code,
                    View {
                        slant: 0.1,
                        ..View::at(scale).turned(4.0)
                    }
                ),
                "{name} at {scale} pixels a square, at a slant"
            );
        }
    }
    // A hard slant, one side drawn nearly twice the size of the other, and a corner out of the picture.
    assert!(reads(
        &code("invitation-frame"),
        View {
            slant: 0.2,
            ..View::at(5.0).turned(4.0)
        }
    ));
}

#[test]
fn two_codes_in_one_picture_are_both_read() {
    let (first, second) = (code("invitation-frame"), code("invitation-frame-full"));
    let texts = read(
        &picture(&[
            (
                &first,
                View {
                    centre: (330.0, 360.0),
                    ..View::at(4.0).turned(3.0)
                },
            ),
            (
                &second,
                View {
                    centre: (940.0, 360.0),
                    ..View::at(4.0).turned(-5.0)
                },
            ),
        ]),
        WIDTH,
        HEIGHT,
    );
    assert_eq!(texts.len(), 2);
    assert!(
        texts.contains(&first.text.clone().into_bytes())
            && texts.contains(&second.text.clone().into_bytes())
    );
}

#[test]
fn a_picture_without_a_code_reads_nothing() {
    let code = code("invitation-frame");
    // Surroundings only: the code is drawn outside the picture.
    let empty = picture(&[(
        &code,
        View {
            centre: (-2000.0, -2000.0),
            ..View::at(4.0)
        },
    )]);
    assert!(read(&empty, WIDTH, HEIGHT).is_empty());
    assert!(read(&vec![0; WIDTH * HEIGHT], WIDTH, HEIGHT).is_empty());
    assert!(read(&vec![255; WIDTH * HEIGHT], WIDTH, HEIGHT).is_empty());
    // Noise from end to end, and a picture too small to hold anything.
    let mut seed = 7u32;
    let noise: Vec<u8> = (0..WIDTH * HEIGHT)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        })
        .collect();
    assert!(read(&noise, WIDTH, HEIGHT).is_empty());
    assert!(read(&noise[..12 * 9], 12, 9).is_empty());
}

/// A code the decoder cannot make good must read as nothing, never as some other text: every
/// guess the finder makes is settled by the decoder's error correction.
#[test]
fn a_spoiled_code_is_never_misread() {
    for name in ["invitation-frame", "invitation-frame-full"] {
        let whole = code(name);
        let mut seed = 99u32;
        // From a few squares spoiled to a third of the code, in a block and scattered.
        for spoiled in [20, 200, 1_000, whole.side * whole.side / 3] {
            for scattered in [false, true] {
                let mut dark = whole.dark.clone();
                for n in 0..spoiled {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    // Away from the three corner squares, so that the code is still found.
                    let at = if scattered {
                        (
                            10 + (seed >> 8) as usize % (whole.side - 20),
                            10 + (seed >> 20) as usize % (whole.side - 20),
                        )
                    } else {
                        let across = (spoiled as f64).sqrt().ceil() as usize;
                        (12 + n % across, 12 + n / across)
                    };
                    if at.0 < whole.side && at.1 < whole.side {
                        dark[at.1 * whole.side + at.0] ^= seed & 1 == 0 || !scattered;
                    }
                }
                let spoiled_code = Code {
                    text: whole.text.clone(),
                    side: whole.side,
                    dark,
                };
                let texts = read(
                    &picture(&[(&spoiled_code, View::at(5.0).turned(3.0))]),
                    WIDTH,
                    HEIGHT,
                );
                assert!(
                    texts.is_empty() || texts == vec![whole.text.clone().into_bytes()],
                    "{name} with {spoiled} squares spoiled read as something else"
                );
            }
        }
    }
}

#[test]
fn a_picture_the_reader_does_not_take_reads_nothing() {
    let code = code("invitation-frame");
    let good = picture(&[(&code, View::at(5.0))]);
    assert_eq!(read(&good, WIDTH, HEIGHT).len(), 1);
    // The wrong number of brightness values for the size given, no size, and too large a size.
    assert!(read(&good[1..], WIDTH, HEIGHT).is_empty());
    assert!(read(&good, HEIGHT, WIDTH + 1).is_empty());
    assert!(read(&[], 0, 0).is_empty());
    assert!(read(&vec![0; (MAX_SIDE + 1) * 8], MAX_SIDE + 1, 8).is_empty());
}

/// A floor under the reader as a whole: of 240 pictures across sizes, turns, blur, slants and
/// poor light, including ones no reader manages, how many are read. The Mac's own reader reads
/// 104 of the first 120 and 98 of the second as these were first drawn.
#[test]
fn the_reader_keeps_reading_what_it_read() {
    for (name, scales, floor) in [
        ("invitation-frame", [3.0, 4.0, 5.0, 6.0, 7.0], 99),
        ("invitation-frame-full", [3.0, 3.6, 4.3, 5.0, 6.0], 99),
    ] {
        let code = code(name);
        let mut read = 0;
        for scale in scales {
            let base = View::at(scale);
            let mut views = Vec::new();
            for turn in [0.0, 2.0, 7.0, 15.0] {
                for blur in [0, 1, 2] {
                    views.push(base.turned(turn).blurred(blur));
                }
            }
            for turn in [30.0, 45.0, 90.0, 180.0, 270.0] {
                views.push(View {
                    scale: if turn % 90.0 == 0.0 {
                        scale
                    } else {
                        scale.min(4.6)
                    },
                    ..base.turned(turn)
                });
            }
            for slant in [0.1, 0.2, 0.3] {
                views.push(View {
                    slant,
                    ..base.turned(4.0)
                });
            }
            let lit = base.turned(3.0);
            views.push(View {
                centre: (420.0, 330.0),
                ..lit
            });
            views.push(View {
                dark: 10.0,
                light: 90.0,
                ground: 30.0,
                ..lit
            });
            views.push(View {
                dark: 90.0,
                light: 160.0,
                ground: 120.0,
                ..lit
            });
            views.push(View { noise: 20.0, ..lit });
            read += views.into_iter().filter(|&view| reads(&code, view)).count();
        }
        assert!(
            read >= floor,
            "{name}: {read} of 120 read, fewer than {floor}"
        );
        println!("{name}: {read} of 120 read");
    }
}
