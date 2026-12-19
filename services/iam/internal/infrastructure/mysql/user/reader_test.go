/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"time"

	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/database/sql"
	"xchat/pkg/database/sql/mocks"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/google/go-cmp/cmp"
	"go.uber.org/mock/gomock"
)

// testUserID is the UUIDv7 0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d. The
// database keeps its 16 bytes in a binary(16) column.
var testUserID = user.ID{
	0x01, 0x93, 0xc8, 0xa0, 0x6f, 0x2e, 0x7a, 0x3b,
	0x9c, 0x4d, 0x5e, 0x6f, 0x7a, 0x8b, 0x9c, 0x0d,
}

func Test_UserReader_Get(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	type fields struct {
		ctx     context.Context
		sqlMock sqlmock.Sqlmock
	}

	type Args struct {
		userID  user.ID
		locking bool
	}

	type testcase struct {
		prepare  func(f *fields)
		args     Args
		expected *user.Info
		wantErr  bool
	}

	passwordHash := make([]byte, 255)
	_, _ = rand.Read(passwordHash)

	phoneHash := make([]byte, 16)
	_, _ = rand.Read(phoneHash)

	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	updatedAt := createdAt.Add(time.Hour)
	retryAfter := createdAt.Add(15 * time.Minute)

	query := fmt.Sprintf("^%s$", regexp.QuoteMeta(
		"SELECT * FROM `users` WHERE id = ? LIMIT ?",
	))
	lockingQuery := fmt.Sprintf("^%s$", regexp.QuoteMeta(
		"SELECT * FROM `users` WHERE id = ? LIMIT ? FOR UPDATE",
	))
	columns := []string{
		"id",
		"external_id",
		"username",
		"password_hash",
		"password_key_version",
		"phone_hash",
		"state",
		"allow_search_phone",
		"failed_attempts",
		"retry_after",
		"created_at",
		"updated_at",
	}

	testCases := map[string]testcase{
		"Success (found + without locking)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						testUserID[:],
						1,
					).
					WillReturnRows(
						sqlmock.NewRows(columns).AddRow(
							testUserID[:],
							"sms|123456789",
							"username",
							passwordHash,
							uint8(2),
							phoneHash,
							user.StateActive,
							true,
							uint8(0),
							nil,
							createdAt,
							updatedAt,
						),
					)
			},
			args: Args{
				userID:  testUserID,
				locking: false,
			},
			expected: &user.Info{
				ID:                 testUserID,
				ExternalID:         "sms|123456789",
				Username:           "username",
				PasswordHash:       passwordHash,
				PasswordKeyVersion: 2,
				PhoneHash:          phoneHash,
				State:              user.StateActive,
				AllowSearchPhone:   true,
				CreatedAt:          createdAt,
				UpdatedAt:          updatedAt,
			},
			wantErr: false,
		},
		"Success (found + with locking + failed attempts)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(lockingQuery).
					WithArgs(
						testUserID[:],
						1,
					).
					WillReturnRows(
						sqlmock.NewRows(columns).AddRow(
							testUserID[:],
							"sms|123456789",
							"username",
							passwordHash,
							uint8(2),
							phoneHash,
							user.StateActive,
							true,
							uint8(5),
							retryAfter,
							createdAt,
							updatedAt,
						),
					)
			},
			args: Args{
				userID:  testUserID,
				locking: true,
			},
			expected: &user.Info{
				ID:                 testUserID,
				ExternalID:         "sms|123456789",
				Username:           "username",
				PasswordHash:       passwordHash,
				PasswordKeyVersion: 2,
				PhoneHash:          phoneHash,
				State:              user.StateActive,
				AllowSearchPhone:   true,
				FailedAttempts:     5,
				RetryAfter:         retryAfter,
				CreatedAt:          createdAt,
				UpdatedAt:          updatedAt,
			},
			wantErr: false,
		},
		"Success (not found)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						testUserID[:],
						1,
					).
					WillReturnRows(sqlmock.NewRows(columns))
			},
			args: Args{
				userID:  testUserID,
				locking: false,
			},
			expected: nil,
			wantErr:  false,
		},
		"Error (user query)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						testUserID[:],
						1,
					).
					WillReturnError(errors.New("expected error"))
			},
			args: Args{
				userID:  testUserID,
				locking: false,
			},
			expected: nil,
			wantErr:  true,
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

			doneSqlMock := mocks.ExpectSqlMock(
				t,
				f.sqlMock,
				func() {
					tc.prepare(f)
				},
			)
			defer doneSqlMock()

			var (
				err    error
				ret    *user.Info
				reader = NewReader()
			)

			err = db.WithDB(f.ctx, sql.TxSourceReplicas, func(dbCtx context.Context) error {
				ret, err = reader.Get(dbCtx, tc.args.userID, tc.args.locking)
				return err
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("[datastore] userReader.Get error = %v, wantErr %v", err, tc.wantErr)
			}

			diff := cmp.Diff(ret, tc.expected)
			if diff != "" {
				t.Errorf("[datastore] userReader.Get value is mismatch (-actual +expected):\n%s", diff)
			}
		})
	}
}

func Test_UserReader_CountDevices(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	type fields struct {
		ctx     context.Context
		sqlMock sqlmock.Sqlmock
	}

	type Args struct {
		userID user.ID
	}

	type testcase struct {
		prepare  func(f *fields)
		args     Args
		expected uint8
		wantErr  bool
	}

	// CountDevices counts only the devices that are not deleted.
	countQuery := fmt.Sprintf("^%s$", regexp.QuoteMeta(
		"SELECT count(*) FROM `devices` WHERE user_id = ? AND `devices`.`deleted_at` IS NULL",
	))
	countColumns := []string{"count(*)"}

	testCases := map[string]testcase{
		"Success": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(countQuery).
					WithArgs(testUserID[:]).
					WillReturnRows(sqlmock.NewRows(countColumns).AddRow(int64(3)))
			},
			args: Args{
				userID: testUserID,
			},
			expected: uint8(3),
			wantErr:  false,
		},
		"Success (device count above uint8)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(countQuery).
					WithArgs(testUserID[:]).
					WillReturnRows(sqlmock.NewRows(countColumns).AddRow(int64(256)))
			},
			args: Args{
				userID: testUserID,
			},
			expected: uint8(255),
			wantErr:  false,
		},
		"Error (device count)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(countQuery).
					WithArgs(testUserID[:]).
					WillReturnError(errors.New("expected error"))
			},
			args: Args{
				userID: testUserID,
			},
			expected: uint8(0),
			wantErr:  true,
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

			doneSqlMock := mocks.ExpectSqlMock(
				t,
				f.sqlMock,
				func() {
					tc.prepare(f)
				},
			)
			defer doneSqlMock()

			var (
				err    error
				ret    uint8
				reader = NewReader()
			)

			err = db.WithDB(f.ctx, sql.TxSourceReplicas, func(dbCtx context.Context) error {
				ret, err = reader.CountDevices(dbCtx, tc.args.userID)
				return err
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("[datastore] userReader.CountDevices error = %v, wantErr %v", err, tc.wantErr)
			}

			diff := cmp.Diff(ret, tc.expected)
			if diff != "" {
				t.Errorf("[datastore] userReader.CountDevices value is mismatch (-actual +expected):\n%s", diff)
			}
		})
	}
}
