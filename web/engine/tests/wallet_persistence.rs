//! Exercise the wallet's actual SQLite adapter against the stock BDK changeset.
#[path = "../src/wallet/db.rs"]
mod db;

use bdk_wallet::{ChangeSet, WalletPersister};
use bitcoin::{hashes::Hash, BlockHash, OutPoint, Txid};
use db::{Connection, InTransaction, OpenFlags};

fn open(path: &std::path::Path) -> Connection {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )
    .unwrap()
}

#[test]
fn observation_only_update_and_rollback_survive_reopen() {
    let path = std::env::temp_dir().join(format!(
        "roundtable-observations-{}-{}.sqlite",
        std::process::id(),
        rand::random::<u64>()
    ));
    let id = Txid::from_byte_array([33; 32]);
    let outpoint = OutPoint::new(id, 0);
    let mut db = open(&path);
    Connection::initialize(&mut db).unwrap();
    db.execute_batch("CREATE TABLE wallet_revision (id INTEGER PRIMARY KEY, revision INTEGER NOT NULL); INSERT INTO wallet_revision VALUES(1,0);").unwrap();
    let mut first = ChangeSet::default();
    first.tx_graph.first_seen.insert(id, 100);
    first.tx_graph.last_seen.insert(id, 100);
    first.tx_graph.last_evicted.insert(id, 200);
    first
        .local_chain
        .blocks
        .insert(3, Some(BlockHash::from_byte_array([7; 32])));
    first.locked_outpoints.outpoints.insert(outpoint, true);
    {
        let tx = db.transaction().unwrap();
        InTransaction::persist(&mut InTransaction(&tx), &first).unwrap();
        db::observe_wall(&tx, id, 100).unwrap();
        assert_eq!(
            tx.execute(
                "UPDATE wallet_revision SET revision=1 WHERE id=1 AND revision=0",
                []
            )
            .unwrap(),
            1
        );
        tx.commit().unwrap();
    }
    let mut competitor = open(&path);
    let mut next = ChangeSet::default();
    next.tx_graph.last_seen.insert(id, 201);
    next.local_chain.blocks.insert(3, None);
    next.locked_outpoints.outpoints.insert(outpoint, false);
    for commit in [false, true] {
        let tx = db.transaction().unwrap();
        InTransaction::persist(&mut InTransaction(&tx), &next).unwrap();
        db::observe_wall(&tx, id, 80).unwrap();
        if commit {
            assert_eq!(
                tx.execute(
                    "UPDATE wallet_revision SET revision=2 WHERE id=1 AND revision=1",
                    []
                )
                .unwrap(),
                1
            );
            tx.commit().unwrap();
        } else {
            tx.rollback().unwrap();
            let unchanged = Connection::initialize(&mut competitor).unwrap();
            assert_eq!(db::clock(&competitor).unwrap(), Some(200));
            assert_eq!(unchanged.tx_graph.first_seen[&id], 100);
            assert_eq!(unchanged.locked_outpoints.outpoints[&outpoint], true);
            assert!(unchanged.local_chain.blocks.contains_key(&3));
        }
    }
    let tx = competitor.transaction().unwrap();
    assert_eq!(
        tx.execute(
            "UPDATE wallet_revision SET revision=2 WHERE id=1 AND revision=1",
            []
        )
        .unwrap(),
        0
    );
    tx.rollback().unwrap();
    drop(db);
    drop(competitor);
    let mut reopened = open(&path);
    let actual = Connection::initialize(&mut reopened).unwrap();
    assert_eq!(actual.tx_graph.first_seen[&id], 80);
    assert_eq!(actual.tx_graph.last_seen[&id], 201);
    assert_eq!(actual.tx_graph.last_evicted[&id], 200);
    assert_eq!(db::clock(&reopened).unwrap(), Some(201));
    assert!(!actual.local_chain.blocks.contains_key(&3));
    assert!(!actual.locked_outpoints.outpoints.contains_key(&outpoint));
    for _ in 0..20 {
        Connection::persist(&mut reopened, &next).unwrap();
    }
    let rows: i64 = reopened
        .query_row("SELECT COUNT(*) FROM wallet_observation", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn incomplete_scan_keeps_previous_published_balance_and_activity() {
    let path = std::env::temp_dir().join(format!(
        "roundtable-published-{}-{}.sqlite",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut connection = open(&path);
    Connection::initialize(&mut connection).unwrap();
    connection.execute_batch("CREATE TABLE roundtable_wallet(singleton INTEGER PRIMARY KEY, mutation_revision INTEGER NOT NULL);INSERT INTO roundtable_wallet VALUES(1,0)").unwrap();
    assert_eq!(db::last_published(&connection).unwrap(), None);
    let first = db::Published {
        revision: 0,
        completed: 123,
        confirmed: 10000,
        pending: 200,
        activity: b"[1]".to_vec(),
        scan: db::ScanFacts {
            wallet_id: [9; 32],
            network: "regtest".into(),
            tip_height: 12,
            tip_hash: BlockHash::from_byte_array([12; 32]),
            trusted_pending: 200,
            untrusted_pending: 0,
            immature: 0,
            trusted_spendable: 10200,
            total: 10200,
        },
    };
    assert!(db::publish(&connection, &first).unwrap());
    let range = connection.transaction().unwrap();
    assert!(db::claim_revision(&range, 0, 1).unwrap());
    db::advance_clock(&range, 913).unwrap();
    range.commit().unwrap();
    drop(connection);
    let mut connection = open(&path);
    let mut rejected = first.clone();
    rejected.confirmed = 0;
    assert!(!db::publish(&connection, &rejected).unwrap());
    assert_eq!(
        db::last_published(&connection).unwrap(),
        Some(first.clone())
    );
    let range = connection.transaction().unwrap();
    assert!(!db::claim_revision(&range, 0, 1).unwrap());
    assert!(db::claim_revision(&range, 1, 2).unwrap());
    let complete = db::Published {
        revision: 2,
        completed: 150,
        confirmed: 2048,
        pending: 0,
        activity: b"[2]".to_vec(),
        scan: db::ScanFacts {
            tip_height: 13,
            tip_hash: BlockHash::from_byte_array([13; 32]),
            trusted_pending: 0,
            trusted_spendable: 2048,
            total: 2048,
            ..first.scan.clone()
        },
    };
    assert!(db::publish(&range, &complete).unwrap());
    range.rollback().unwrap();
    assert_eq!(db::last_published(&connection).unwrap(), Some(first));
    let range = connection.transaction().unwrap();
    assert!(db::claim_revision(&range, 1, 2).unwrap());
    assert!(db::publish(&range, &complete).unwrap());
    range.commit().unwrap();
    assert_eq!(db::last_published(&connection).unwrap(), Some(complete));
    drop(connection);
    std::fs::remove_file(path).unwrap();
}
