// The engine's calls, as the Kotlin host in the same worker reaches them: requests in
// the application envelope (app_calls.rs), what the host needs beside them
// (host_calls.rs), and the host's own files. The application worker installs these calls during startup.
export function installEngineCalls(engine) {
  globalThis.roundtableEngine = {
    mintCustody: engine.engine_mint_custody, tick: engine.engine_tick,
    mintCustodyWithWords: engine.engine_mint_custody_with_words, custodyFromWords: engine.engine_custody_from_words,
    frostAvailable: engine.engine_frost_available, tallyPreview: engine.engine_tally_preview, spoolInvitation: engine.engine_spool_invitation,
    recognizeTableHome: engine.engine_recognize_table_home,
    recoveryWalletId: engine.engine_recovery_wallet_id,
    bindWalletRegistry: engine.engine_bind_wallet_registry,
    networkChanged: engine.engine_network_changed,
    mutinynetAirdropRequest: engine.engine_mutinynet_airdrop_request,
    recentRelayMessage: engine.engine_recent_relay_message,
    startLifecycle: engine.app_start_lifecycle, startRestore: engine.app_start_restore, restoreOutcome: engine.app_restore_outcome, start: engine.app_start, startArchive: engine.app_start_archive,
    startInvitationOpen: engine.app_start_invitation_open, startDecisionsOpen: engine.app_start_decisions_open,
    startInvitation: engine.app_start_invitation, invitationNow: engine.app_invitation_now,
    invitation: engine.app_invitation, decisions: engine.app_decisions,
    invitationSetExecution: engine.app_invitation_set_execution, invitationRevokeExecution: engine.app_invitation_revoke_execution,
    invitationPause: engine.app_invitation_pause, invitationCloseReview: engine.app_invitation_close_review,
    closeInvitation: engine.app_close_invitation,
    decisionsSetExecution: engine.app_decisions_set_execution, decisionsRevokeExecution: engine.app_decisions_revoke_execution,
    closeDecisions: engine.app_close_decisions,
    now: engine.app_now, poll: engine.app_poll, refusal: engine.app_refusal,
    session: engine.app_session, review: engine.app_review, words: engine.app_words,
    cancel: engine.app_cancel, close: engine.app_close,
    closeSession: engine.app_close_session, closeReview: engine.app_close_review,
    setExecution: engine.app_session_set_execution, setVisibleExecution: engine.app_session_set_visible_execution,
    revokeExecution: engine.app_session_revoke_execution, revokeVisibleExecution: engine.app_session_revoke_visible_execution,
    depositCustody: engine.host_deposit_custody, depositFile: engine.host_deposit_file, createFile: engine.host_create_file,
    takeFile: engine.host_take_file, release: engine.host_release,
    mkdirs: engine.host_mkdirs, write: engine.host_write, read: engine.host_read, list: engine.host_list,
    sha256: engine.host_sha256,
    logOpen: engine.log_open, logHostEvent: engine.log_host_event, diagnostic: engine.app_diagnostic,
    frames: engine.app_frames, exportPaths: engine.app_export,
    sessionSetDeveloperLog: engine.app_session_set_developer_log, invitationSetDeveloperLog: engine.app_invitation_set_developer_log,
    decisionsSetDeveloperLog: engine.app_decisions_set_developer_log,
  };
  // The host's files: what the browser's versions of the JVM file classes call (web/host).
  globalThis.roundtableHostFs = {
    stat: engine.host_fs_stat, open: engine.host_fs_open, close: engine.host_fs_close,
    read: engine.host_fs_read, write: engine.host_fs_write, size: engine.host_fs_size, flush: engine.host_fs_flush,
    mkdir: engine.host_fs_mkdir, remove: engine.host_fs_remove, rename: engine.host_fs_rename,
    list: engine.host_fs_list, lock: engine.host_fs_lock, unlock: engine.host_fs_unlock,
  };
}
