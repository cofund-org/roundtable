//! Test-only count immediately before an actual public partial verification.
use std::cell::Cell;
thread_local! { static COUNT: Cell<Option<usize>> = const { Cell::new(None) }; }
pub(crate) struct Capture(std::marker::PhantomData<std::rc::Rc<()>>);
impl Capture {
    pub(crate) fn start() -> Self {
        COUNT.with(|v| {
            assert!(v.get().is_none());
            v.set(Some(0));
        });
        Self(std::marker::PhantomData)
    }
    pub(crate) fn count(&self) -> usize {
        COUNT.with(|v| v.get().unwrap())
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        COUNT.with(|v| v.set(None));
    }
}
pub(super) fn partial() {
    COUNT.with(|v| {
        if let Some(n) = v.get() {
            v.set(Some(n + 1));
        }
    });
}
