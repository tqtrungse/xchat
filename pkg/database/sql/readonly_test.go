/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package sql

import (
	"context"
	stdsql "database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/plugin/dbresolver"
)

type routingProbe struct {
	ID    int
	Value int
}

func (routingProbe) TableName() string {
	return "routing_probe"
}

func TestMySQL_WriteGuardBySource(t *testing.T) {
	writes := []struct {
		name  string
		query string
		run   func(db *gorm.DB) error
	}{
		{
			name:  "create",
			query: "^INSERT INTO `routing_probe`",
			run: func(db *gorm.DB) error {
				return db.Create(&routingProbe{ID: 1, Value: 2}).Error
			},
		},
		{
			name:  "update",
			query: "^UPDATE `routing_probe` SET `value`=\\? WHERE id = \\?$",
			run: func(db *gorm.DB) error {
				return db.Model(&routingProbe{}).Where("id = ?", 1).Update("value", 3).Error
			},
		},
		{
			name:  "delete",
			query: "^DELETE FROM `routing_probe` WHERE `routing_probe`.`id` = \\?$",
			run: func(db *gorm.DB) error {
				return db.Delete(&routingProbe{}, 1).Error
			},
		},
		{
			name:  "exec",
			query: "^UPDATE routing_probe SET value = \\? WHERE id = \\?$",
			run: func(db *gorm.DB) error {
				return db.Exec("UPDATE routing_probe SET value = ? WHERE id = ?", 3, 1).Error
			},
		},
	}

	for _, route := range []struct {
		name       string
		source     TxSource
		hasReplica bool
	}{
		{
			name:       "primary",
			source:     TxSourcePrimary,
			hasReplica: true,
		},
		{
			name:       "replica",
			source:     TxSourceReplicas,
			hasReplica: true,
		},
		{
			name:       "replica_falls_back_to_primary",
			source:     TxSourceReplicas,
			hasReplica: false,
		},
	} {
		for _, inTx := range []bool{true, false} {
			entry := "with_db"
			if inTx {
				entry = "transaction"
			}

			for _, write := range writes {
				t.Run(
					route.name+"/"+entry+"/"+write.name,
					func(t *testing.T) {
						t.Parallel()

						var (
							f    = newMySQLRoutingFixture(t, route.hasReplica)
							mock = f.primaryMock
							call = f.db.WithDB
						)
						if route.source == TxSourceReplicas && route.hasReplica {
							mock = f.replicaMock
						}
						if inTx {
							call = f.db.Transaction
							mock.ExpectBegin()
						}

						// No statement is expected on the replica route, so
						// sqlmock fails the test if the write reaches the pool.
						if route.source == TxSourcePrimary {
							mock.ExpectExec(write.query).WillReturnResult(sqlmock.NewResult(1, 1))
							if inTx {
								mock.ExpectCommit()
							}
						} else if inTx {
							mock.ExpectRollback()
						}

						err := call(
							t.Context(),
							route.source,
							func(ctx context.Context) error {
								handle, err := ExtractDB(ctx)
								if err != nil {
									return err
								}
								return write.run(handle.(*gorm.DB).WithContext(ctx))
							},
						)
						if route.source == TxSourcePrimary {
							require.NoError(t, err)
						} else {
							require.ErrorIs(t, err, ErrWriteOnReplica)
						}
					},
				)
			}
		}
	}
}

// TestMySQL_ResolverReadSetting checks that resolverReadSetting is the key that
// dbresolver keeps for Read. If dbresolver changes the key, the guard stops
// without an error, so this test must fail first.
func TestMySQL_ResolverReadSetting(t *testing.T) {
	t.Parallel()

	var (
		f      = newMySQLRoutingFixture(t, true)
		rootDB = f.db.(*mysql).db.Load()
	)
	require.NotNil(t, rootDB)

	readDB := rootDB.Clauses(dbresolver.Read)
	_, exists := readDB.Get(resolverReadSetting)
	require.True(t, exists, "dbresolver.Read must keep resolverReadSetting")

	_, exists = readDB.WithContext(t.Context()).Where("id = ?", 1).Get(resolverReadSetting)
	require.True(t, exists, "a chain method must keep the mark")

	_, exists = readDB.Clauses(dbresolver.Write).Get(resolverReadSetting)
	require.False(t, exists, "dbresolver.Write must remove the mark")

	_, exists = rootDB.Clauses(dbresolver.Write).Get(resolverReadSetting)
	require.False(t, exists, "a handle of TxSourcePrimary must not have the mark")
}

// TestMySQL_WriteGuardOnPrimaryWithReadClause checks that the guard rejects a
// write on a handle of TxSourcePrimary after Clauses(dbresolver.Read).
func TestMySQL_WriteGuardOnPrimaryWithReadClause(t *testing.T) {
	t.Parallel()

	for _, inTx := range []bool{true, false} {
		entry := "with_db"
		if inTx {
			entry = "transaction"
		}

		t.Run(entry, func(t *testing.T) {
			t.Parallel()

			var (
				f    = newMySQLRoutingFixture(t, true)
				call = f.db.WithDB
			)
			if inTx {
				call = f.db.Transaction
				// No statement is expected, so sqlmock fails the test if the
				// write reaches the pool.
				f.primaryMock.ExpectBegin()
				f.primaryMock.ExpectRollback()
			}

			err := call(
				t.Context(),
				TxSourcePrimary,
				func(ctx context.Context) error {
					handle, err := ExtractDB(ctx)
					if err != nil {
						return err
					}
					return handle.(*gorm.DB).
						Clauses(dbresolver.Read).
						Exec("UPDATE routing_probe SET value = ? WHERE id = ?", 3, 1).
						Error
				},
			)
			require.ErrorIs(t, err, ErrWriteOnReplica)
		})
	}
}

// TestMySQL_ReplicaTransactionIsReadOnly checks that the READ ONLY option of a
// replica transaction reaches the driver. sqlmock ignores the options of
// BeginTx, so this test uses beginRecorder.
func TestMySQL_ReplicaTransactionIsReadOnly(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name        string
		source      TxSource
		hasReplica  bool
		wantPrimary []bool
		wantReplica []bool
	}{
		{
			name:        "primary",
			source:      TxSourcePrimary,
			hasReplica:  true,
			wantPrimary: []bool{false},
		},
		{
			name:        "replica",
			source:      TxSourceReplicas,
			hasReplica:  true,
			wantReplica: []bool{true},
		},
		{
			name:        "replica_falls_back_to_primary",
			source:      TxSourceReplicas,
			hasReplica:  false,
			wantPrimary: []bool{true},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var (
				primary = &beginRecorder{}
				replica = &beginRecorder{}
				opened  = 0
				db      = NewMySql(nil).(*mysql)
			)
			db.openPool = func(context.Context, string, string, PoolConfig) (*stdsql.DB, error) {
				opened++
				if opened == 1 {
					return stdsql.OpenDB(primary), nil
				}
				return stdsql.OpenDB(replica), nil
			}

			config := Config{PrimaryAddr: "primary:3306"}
			if test.hasReplica {
				config.ReplicaAddrs = []string{"replica:3306"}
			}

			closeDB, err := db.Open(t.Context(), config)
			require.NoError(t, err)
			t.Cleanup(func() {
				require.NoError(t, closeDB())
			})

			err = db.Transaction(t.Context(), test.source, func(context.Context) error {
				return nil
			})
			require.NoError(t, err)
			require.Equal(t, test.wantPrimary, primary.readOnlyFlags())
			require.Equal(t, test.wantReplica, replica.readOnlyFlags())
		})
	}
}

// beginRecorder is a minimal driver. It answers each query with the version of
// the server, and it records the ReadOnly option of each BeginTx call.
type beginRecorder struct {
	mu       sync.Mutex
	readOnly []bool
}

func (r *beginRecorder) Connect(context.Context) (driver.Conn, error) {
	return &beginRecorderConn{recorder: r}, nil
}

func (r *beginRecorder) Driver() driver.Driver {
	return r
}

func (r *beginRecorder) Open(string) (driver.Conn, error) {
	return &beginRecorderConn{recorder: r}, nil
}

func (r *beginRecorder) readOnlyFlags() []bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.readOnly
}

type beginRecorderConn struct {
	recorder *beginRecorder
}

func (c *beginRecorderConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare is not supported")
}

func (c *beginRecorderConn) Close() error {
	return nil
}

func (c *beginRecorderConn) Begin() (driver.Tx, error) {
	return nil, errors.New("use BeginTx")
}

func (c *beginRecorderConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.recorder.mu.Lock()
	defer c.recorder.mu.Unlock()
	c.recorder.readOnly = append(c.recorder.readOnly, opts.ReadOnly)
	return beginRecorderTx{}, nil
}

func (c *beginRecorderConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &versionRows{}, nil
}

type beginRecorderTx struct{}

func (beginRecorderTx) Commit() error {
	return nil
}

func (beginRecorderTx) Rollback() error {
	return nil
}

type versionRows struct {
	done bool
}

func (r *versionRows) Columns() []string {
	return []string{"version"}
}

func (r *versionRows) Close() error {
	return nil
}

func (r *versionRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = "8.0.36"
	return nil
}
