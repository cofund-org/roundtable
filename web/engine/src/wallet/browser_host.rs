//! What the browser's host calls from its event loop, in place of the native
//! binding's background threads.

/// Run the work handed to workers so far, finish the saved writes of retired
/// sessions, and write queued developer-log records. Natively threads do all
/// three as soon as they can; the browser's host calls this after each binding
/// call and about every 100 ms.
pub fn tick() {
    crate::wallet::native_task::run_ready();

    {
        crate::wallet::session::finish_retired_sessions();
        crate::wallet::session::drain_developer_logs();
    }
}
