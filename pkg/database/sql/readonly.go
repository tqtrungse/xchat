/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package sql

import (
	"errors"

	"gorm.io/gorm"
)

// resolverReadSetting is the key that dbresolver.Read keeps in
// Statement.Settings. The guard uses it as the mark of a handle of
// TxSourceReplicas, so the mark costs no allocation of its own. GORM copies
// Settings to each handle that a chain method (WithContext, Model, Where, ...)
// makes from the marked handle.
//
// dbresolver does not export this key. TestMySQL_ResolverReadSetting fails if
// a new version of dbresolver changes it.
const resolverReadSetting = "gorm:db_resolver:read"

const readOnlyGuardName = "reject_write_on_replica"

// registerReadOnlyGuard puts rejectWriteOnReplica first in each callback chain
// of GORM that writes. Exec uses the Raw chain.
//
// The guard stops the write before GORM sends it. Without the guard, the
// result of a write on TxSourceReplicas depends on the environment:
//   - A replica with read_only rejects the write with error 1290, after a
//     round trip.
//   - A replica without read_only accepts the write and breaks the
//     replication.
//   - Without replicas, dbresolver sends the statement to the primary, which
//     accepts to write. The bug then shows only in production.
//
// The guard also rejects a write on a handle of TxSourcePrimary after
// Clauses(dbresolver.Read), because that write uses the wrong route.
//
// The guard does not see a handle that loses Settings, for example after
// Session with NewDB. It does not see a handle after Clauses(dbresolver.Write),
// because dbresolver.Write removes the mark. It also does not see raw SQL that
// runs through the read chains (Raw with Scan, Row, or Rows). In Transaction,
// the READ ONLY mode of the server rejects this writes.
func registerReadOnlyGuard(db *gorm.DB) error {
	callbacks := db.Callback()
	return errors.Join(
		callbacks.Create().Before("*").Register(readOnlyGuardName, rejectWriteOnReplica),
		callbacks.Update().Before("*").Register(readOnlyGuardName, rejectWriteOnReplica),
		callbacks.Delete().Before("*").Register(readOnlyGuardName, rejectWriteOnReplica),
		callbacks.Raw().Before("*").Register(readOnlyGuardName, rejectWriteOnReplica),
	)
}

// rejectWriteOnReplica sets ErrWriteOnReplica on a marked handle. Each later
// callback of GORM that runs SQL skips its work when db.Error is set.
func rejectWriteOnReplica(db *gorm.DB) {
	if db.Error != nil {
		return
	}

	if _, exists := db.Get(resolverReadSetting); exists {
		_ = db.AddError(ErrWriteOnReplica)
	}
}
