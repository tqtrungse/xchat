/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package revoketoken

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"time"

	"xchat/services/iam/internal/domain/token"

	"xchat/pkg/database/sql"
	"xchat/pkg/database/sql/mocks"

	"github.com/DATA-DOG/go-sqlmock"
	"go.uber.org/mock/gomock"
)

// testTokenID is the UUIDv4 f47ac10b-58cc-4372-a567-0e02b2c3d479. The database
// keeps its 16 bytes in a binary(16) column.
var testTokenID = token.ID{
	0xf4, 0x7a, 0xc1, 0x0b, 0x58, 0xcc, 0x43, 0x72,
	0xa5, 0x67, 0x0e, 0x02, 0xb2, 0xc3, 0xd4, 0x79,
}

func Test_TokenWriter_Upsert(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	type fields struct {
		ctx     context.Context
		sqlMock sqlmock.Sqlmock
	}

	type Args struct {
		id        token.ID
		expiresAt time.Time
	}

	type testcase struct {
		prepare func(f *fields)
		args    Args
		wantErr bool
	}

	expiresAt := time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)

	// DoNothing gives `id`=`id`, so an existing row stays as it is. The SQL has
	// no created_at column, because the database sets it.
	insertQuery := "INSERT INTO `revoked_tokens` (`id`,`expires_at`) VALUES (?,?) ON DUPLICATE KEY UPDATE `id`=`id`"
	query := fmt.Sprintf("^%s$", regexp.QuoteMeta(insertQuery))

	testCases := map[string]testcase{
		"Success (new token)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testTokenID[:],
						expiresAt,
					).
					WillReturnResult(sqlmock.NewResult(0, 1))
			},
			args: Args{
				id:        testTokenID,
				expiresAt: expiresAt,
			},
			wantErr: false,
		},
		"Success (token already revoked)": {
			prepare: func(f *fields) {
				// MySQL reports 0 affected rows when the update does not change
				// the row. A second revoke of the same token is not an error.
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testTokenID[:],
						expiresAt,
					).
					WillReturnResult(sqlmock.NewResult(0, 0))
			},
			args: Args{
				id:        testTokenID,
				expiresAt: expiresAt,
			},
			wantErr: false,
		},
		"Error (insert)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testTokenID[:],
						expiresAt,
					).
					WillReturnError(errors.New("expected error"))
			},
			args: Args{
				id:        testTokenID,
				expiresAt: expiresAt,
			},
			wantErr: true,
		},
	}

	for description, tc := range testCases {
		t.Run(description, func(t *testing.T) {
			db, sqlMock := mocks.NewMysql(t)
			mocks.Setup(t, db)

			f := &fields{
				ctx:     t.Context(),
				sqlMock: sqlMock,
			}

			doneSqlMock := mocks.ExpectTransactionSqlMock(
				t,
				f.sqlMock,
				func() {
					tc.prepare(f)
				},
				tc.wantErr,
			)
			defer doneSqlMock()

			var (
				err    error
				writer = NewWriter()
			)

			err = db.Transaction(f.ctx, sql.TxSourcePrimary, func(dbCtx context.Context) error {
				err = writer.Upsert(dbCtx, tc.args.id, tc.args.expiresAt)
				return err
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("[datastore] tokenWriter.Upsert error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// Test_TokenWriter_Upsert_NoDatabaseInContext checks that Upsert returns
// sql.ErrExtractDB, and does not send a query, when the context has no
// database handle. This is the case when a caller does not use db.Transaction
// or db.WithDB.
func Test_TokenWriter_Upsert_NoDatabaseInContext(t *testing.T) {
	t.Parallel()

	writer := NewWriter()

	err := writer.Upsert(t.Context(), testTokenID, time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC))
	if !errors.Is(err, sql.ErrExtractDB) {
		t.Errorf("[datastore] tokenWriter.Upsert error = %v, want error %v", err, sql.ErrExtractDB)
	}
}
