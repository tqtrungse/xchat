/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package sql

import (
	"errors"
	"fmt"
	"strings"

	gomysql "github.com/go-sql-driver/mysql"
)

// MySQL server error codes (ER_*). Each code shows trouble in the server, the
// network, or the connection. None of them shows a problem in our own code,
// such as a bad query shape, a schema error, or a wrong permission.
//
// For the full list of codes, see
// https://dev.mysql.com/doc/mysql-errors/8.0/en/server-error-reference.html
//
// These codes cover one standalone primary and its read replicas. A cluster
// has more failure modes of its own. Examples are Galera, Group Replication,
// and a ProxySQL failover. Add the codes of that topology to this list.
const (
	mysqlErrConCountError           = 1040 // ER_CON_COUNT_ERROR. The server has too many connections.
	mysqlErrBadHost                 = 1042 // ER_BAD_HOST_ERROR. The server cannot find the client host.
	mysqlErrHandshake               = 1043 // ER_HANDSHAKE_ERROR. The handshake failed.
	mysqlErrServerShutdown          = 1053 // ER_SERVER_SHUTDOWN. The server goes down.
	mysqlErrHostIsBlocked           = 1129 // ER_HOST_IS_BLOCKED. The server blocked the host after many connection errors.
	mysqlErrNetReadError            = 1158 // ER_NET_READ_ERROR
	mysqlErrNetReadInterrupted      = 1159 // ER_NET_READ_INTERRUPTED
	mysqlErrNetErrorOnWrite         = 1160 // ER_NET_ERROR_ON_WRITE
	mysqlErrNetWriteInterrupted     = 1161 // ER_NET_WRITE_INTERRUPTED
	mysqlErrOptionPreventsStatement = 1290 // ER_OPTION_PREVENTS_STATEMENT. The server or the role is read-only.
)

// These codes show lock contention, a duplicate value, or a write in a
// read-only transaction. They are not failures of the server. The caller must
// handle them with a transaction retry, a recovery, a client error, or a fix
// of the route.
const (
	mysqlErrLockWaitTimeout     = 1205 // ER_LOCK_WAIT_TIMEOUT
	mysqlErrDeadlock            = 1213 // ER_LOCK_DEADLOCK
	mysqlErrDuplicateEntry      = 1062 // ER_DUP_ENTRY
	mysqlErrReadOnlyTransaction = 1792 // ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION
)

// translateMySQLError converts an error of the MySQL driver to an error of this
// package that does not depend on the driver:
//
//   - 1205 (lock wait timeout) and 1213 (deadlock) give ErrLockConflict.
//   - 1062 (duplicate entry) gives a *DuplicateKeyError.
//   - 1792 (write in a read-only transaction) gives ErrWriteOnReplica. Only
//     Transaction with TxSourceReplicas starts a read-only transaction.
//
// The result keeps the error of the driver in its chain. Therefore, errors.As
// and IsMySQLInfraError still find the driver error. An error outside the list
// above returns unchanged. A translated error also returns unchanged.
func translateMySQLError(err error) error {
	if err == nil ||
		errors.Is(err, ErrLockConflict) ||
		errors.Is(err, ErrWriteOnReplica) ||
		errors.As(err, new(*DuplicateKeyError)) {
		return err
	}

	myErr, ok := errors.AsType[*gomysql.MySQLError](err)
	if !ok {
		return err
	}

	switch myErr.Number {
	case mysqlErrLockWaitTimeout,
		mysqlErrDeadlock:
		return fmt.Errorf("%w: %w", ErrLockConflict, err)

	case mysqlErrReadOnlyTransaction:
		return fmt.Errorf("%w: %w", ErrWriteOnReplica, err)

	case mysqlErrDuplicateEntry:
		var key string
		key, ok = parseDuplicateKey(myErr.Message)
		if !ok {
			return err
		}
		return &DuplicateKeyError{
			Key: key,
			Err: err,
		}

	default:
		return err
	}
}

// parseDuplicateKey reads the name of the constraint from the message of a
// duplicate entry error, for example "Duplicate entry '1' for key
// 'users.PRIMARY'". MySQL 8.0.19 and later write the key as "<table>.<key>". An
// earlier server writes only the key. The result is the key, in both formats.
// ok is false if the message does not contain the key.
func parseDuplicateKey(message string) (key string, ok bool) {
	const marker = " for key '"

	// The duplicate value can contain the marker. Therefore, the parser reads
	// from the end.
	index := strings.LastIndex(message, marker)
	if index < 0 {
		return "", false
	}

	key, _, ok = strings.Cut(message[index+len(marker):], "'")
	if !ok || key == "" {
		return "", false
	}

	if dot := strings.LastIndexByte(key, '.'); dot >= 0 {
		key = key[dot+1:]
	}
	return key, key != ""
}
