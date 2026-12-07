/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
//! The browser page's QR reader, for scanning an invitation with a camera.
//!
//! A browser has no QR reader an app can count on, so the page brings this one, built from
//! source into a WebAssembly module of its own. The module imports nothing. It is handed a
//! picture, one byte of brightness for each pixel, and gives back the text of the codes it
//! can read there. It cannot reach the wallet's storage, the network, or anything else on the
//! page, whatever a picture contains.
//!
//! Finding a code in the picture is this project's code (`find`); decoding the squares of a
//! code once found is the `rqrr` library. What is read is untrusted text. The invitation's QR
//! transport checks every frame and the finished invitation's digest, and the engine checks
//! the invitation itself.
//!
//! The page's side is `qr-scan.js`: it asks for room with [`qr_picture`], writes the picture
//! there, calls [`qr_read`], and copies each text out with [`qr_text`] and [`qr_text_length`].
#![deny(unsafe_code)]

use std::cell::RefCell;

mod find;

/// The longest side of a picture the reader takes, in pixels.
pub const MAX_SIDE: usize = 1280;
/// How many codes are read from one picture.
pub const MAX_CODES: usize = 4;
/// The longest text kept from one code, in bytes. An invitation frame is 1,090.
pub const MAX_TEXT_BYTES: usize = 8 * 1024;

/// The codes in a picture of `width` by `height` brightness values, row by row from the top:
/// each code's text, as UTF-8. A code that cannot be read, is not text, or is longer than
/// [`MAX_TEXT_BYTES`] is left out.
///
/// A picture that gives nothing as it is gets a second look with each pixel averaged with its
/// neighbours: a noisy picture, as a camera gives in poor light, breaks up the runs of dark
/// and light a code is found by.
pub fn read(picture: &[u8], width: usize, height: usize) -> Vec<Vec<u8>> {
    if width == 0
        || height == 0
        || width > MAX_SIDE
        || height > MAX_SIDE
        || picture.len() != width * height
    {
        return Vec::new();
    }
    let texts = look(picture, width, height);
    if !texts.is_empty() || width < 3 || height < 3 {
        return texts;
    }
    look(&softened(picture, width, height), width, height)
}

fn look(picture: &[u8], width: usize, height: usize) -> Vec<Vec<u8>> {
    let mut texts = Vec::new();
    find::find(picture, width, height, MAX_CODES, |squares| {
        let grid = rqrr::Grid::new(rqrr::SimpleGrid::from_func(squares.size, |x, y| {
            squares.dark[y * squares.size + x]
        }));
        let mut text = Vec::new();
        let read = grid.decode_to(&mut text).is_ok()
            && !text.is_empty()
            && text.len() <= MAX_TEXT_BYTES
            && std::str::from_utf8(&text).is_ok();
        if read {
            texts.push(text);
        }
        read
    });
    texts
}

/// Each pixel as the average of itself and its eight neighbours (the picture's edge repeats).
fn softened(picture: &[u8], width: usize, height: usize) -> Vec<u8> {
    // Across, then down: the sum of three in a row, then of three such sums.
    let mut across = vec![0u16; width * height];
    for y in 0..height {
        let row = &picture[y * width..(y + 1) * width];
        for x in 0..width {
            let (left, right) = (row[x.saturating_sub(1)], row[(x + 1).min(width - 1)]);
            across[y * width + x] = left as u16 + row[x] as u16 + right as u16;
        }
    }
    let mut soft = vec![0u8; width * height];
    for y in 0..height {
        let (above, below) = (y.saturating_sub(1), (y + 1).min(height - 1));
        for x in 0..width {
            let sum = across[above * width + x] + across[y * width + x] + across[below * width + x];
            soft[y * width + x] = ((sum + 4) / 9) as u8;
        }
    }
    soft
}

/// The picture being read and what was read from it. One reader for the module: a page has one
/// thread, and the module has no other state.
#[derive(Default)]
struct Reader {
    picture: Vec<u8>,
    width: usize,
    height: usize,
    texts: Vec<Vec<u8>>,
}

thread_local! {
    static READER: RefCell<Reader> = RefCell::new(Reader::default());
}

/// Room for a picture of this size, zeroed: where the page writes its brightness values. Null
/// if the picture is empty or larger than the reader takes. What was read before is forgotten.
#[allow(unsafe_code)] // an exported name, which is all `no_mangle` asks to be trusted with
#[no_mangle]
pub extern "C" fn qr_picture(width: u32, height: u32) -> *mut u8 {
    READER.with(|reader| {
        let mut reader = reader.borrow_mut();
        reader.texts.clear();
        let (width, height) = (width as usize, height as usize);
        if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
            reader.picture = Vec::new();
            (reader.width, reader.height) = (0, 0);
            return std::ptr::null_mut();
        }
        reader.picture.clear();
        reader.picture.resize(width * height, 0);
        (reader.width, reader.height) = (width, height);
        reader.picture.as_mut_ptr()
    })
}

/// Read the picture written since [`qr_picture`]: how many codes were read, at most [`MAX_CODES`].
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn qr_read() -> u32 {
    READER.with(|reader| {
        let mut reader = reader.borrow_mut();
        let texts = read(&reader.picture, reader.width, reader.height);
        reader.texts = texts;
        reader.texts.len() as u32
    })
}

/// Where the text of code `index` is, or null.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn qr_text(index: u32) -> *const u8 {
    READER.with(|reader| {
        reader
            .borrow()
            .texts
            .get(index as usize)
            .map_or(std::ptr::null(), |text| text.as_ptr())
    })
}

/// How many bytes the text of code `index` is, or zero.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn qr_text_length(index: u32) -> u32 {
    READER.with(|reader| {
        reader
            .borrow()
            .texts
            .get(index as usize)
            .map_or(0, |text| text.len() as u32)
    })
}

/// Forget the picture and everything read from it.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn qr_forget() {
    READER.with(|reader| {
        let mut reader = reader.borrow_mut();
        reader.picture.fill(0);
        for text in &mut reader.texts {
            text.fill(0);
        }
        *reader = Reader::default();
    })
}
