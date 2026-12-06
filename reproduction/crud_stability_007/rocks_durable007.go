// Added constructor only. Batch integration/ordering/compaction remains upstream.
package rdb

import rocksdb "github.com/facebook/dns/dnsrocks/cgo-rocksdb"

// NewDurableUpdater007 selects synchronous WAL commits for the matched protocol.
// The stock constructor disables WAL for a secondary catch-up limitation; this
// experiment has no secondary catch-up reader and cannot equate that durability.
func NewDurableUpdater007(path string) (*RDB, error) {
    db, err := NewUpdater(path)
    if err != nil { return nil, err }
    db.writeOptions.FreeWriteOptions()
    db.writeOptions = rocksdb.NewWriteOptions(true, false, true, false, false)
    return db, nil
}
