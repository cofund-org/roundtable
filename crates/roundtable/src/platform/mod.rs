//! The operating-system calls Roundtable's browser-bound code makes, in one
//! place: file calls, and background workers.
//!
//! Native builds re-export the standard library and `rustix` unchanged, so
//! native behaviour is exactly theirs. The browser build supplies the same
//! names over the browser's private file storage
//! (`docs/roundtable/BROWSER_FILE_LAYER_DESIGN_2026-11-17.md`), so the code
//! above stays one path on every platform. Browser-bound code imports these
//! names from here, never from `std::fs`, `std::os::unix` or `rustix`; the
//! portability check enforces it for the member's store. The member and the
//! app binding both use this crate.
#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod native {
    /// `std::fs`.
    pub mod fs {
        pub use std::fs::*;
    }

    /// `rustix::fs`: descriptor-relative opens, renames, unlinks, locks and stats.
    pub mod rfs {
        pub use rustix::fs::*;
    }

    /// `std::os::unix::fs`: permission, ownership and open-flag extensions.
    pub mod unix {
        pub use std::os::unix::fs::*;
    }

    pub use rustix::io::Errno;
    pub use rustix::process::geteuid;
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::*;

/// Whether `path` is absolute, as on Unix. `Path::is_absolute` is false for
/// every path on `wasm32-unknown-unknown`, which requires a Windows-style
/// prefix there; the browser's storage paths are Unix-style.
pub fn is_absolute(path: impl AsRef<std::path::Path>) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    return path.as_ref().is_absolute();
    #[cfg(target_arch = "wasm32")]
    return path.as_ref().has_root();
}

/// Whether something is at `path`, following links: `Path::exists`, which
/// reads the file system without going through this module.
pub fn exists(path: impl AsRef<std::path::Path>) -> bool {
    fs::metadata(path).is_ok()
}

pub mod worker;

#[cfg(target_arch = "wasm32")]
mod browser;
#[cfg(target_arch = "wasm32")]
pub use browser::*;
