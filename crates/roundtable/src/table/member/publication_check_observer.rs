//! Test-only counts at actual fresh publication checks and direct seal opens.
use std::{cell::RefCell, collections::BTreeMap};
#[derive(Clone, Default, Debug)]
pub(in crate::table::member) struct Counts {
    pub sends: BTreeMap<[u8; 32], usize>,
    pub inners: BTreeMap<[u8; 32], usize>,
}
thread_local! { static COUNTS: RefCell<Option<Counts>> = const { RefCell::new(None) }; }
pub(in crate::table::member) struct Capture(std::marker::PhantomData<std::rc::Rc<()>>);
impl Capture {
    pub(in crate::table::member) fn start() -> Self {
        COUNTS.with(|v| {
            assert!(v.borrow().is_none());
            *v.borrow_mut() = Some(Counts::default());
        });
        Self(std::marker::PhantomData)
    }
    pub(in crate::table::member) fn counts(&self) -> Counts {
        COUNTS.with(|v| v.borrow().as_ref().unwrap().clone())
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        COUNTS.with(|v| *v.borrow_mut() = None);
    }
}
pub(super) fn send(id: [u8; 32]) {
    COUNTS.with(|v| {
        if let Some(c) = v.borrow_mut().as_mut() {
            *c.sends.entry(id).or_default() += 1;
        }
    });
}
pub(super) fn inner(id: [u8; 32]) {
    COUNTS.with(|v| {
        if let Some(c) = v.borrow_mut().as_mut() {
            *c.inners.entry(id).or_default() += 1;
        }
    });
}
