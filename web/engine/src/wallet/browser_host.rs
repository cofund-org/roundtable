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
    // A Post-quantum static key is generated a node at a time between calls, so the page's
    // wallet worker keeps answering during its 10 to 30 seconds.
    crate::wallet::signers::p2mr::run_for(P2MR_KEYGEN_BUDGET);
}

/// How long one tick spends generating Post-quantum keys.
const P2MR_KEYGEN_BUDGET: std::time::Duration = std::time::Duration::from_millis(40);
