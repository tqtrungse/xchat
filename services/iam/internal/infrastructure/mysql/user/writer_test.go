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
	"go.uber.org/mock/gomock"
)

func Test_UserWriter_Create(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	type fields struct {
		ctx     context.Context
		sqlMock sqlmock.Sqlmock
	}

	type testcase struct {
		prepare   func(f *fields)
		args      user.Info
		wantErr   bool
		wantErrIs error
		// wantNotErrIs are the errors that the result must not match.
		wantNotErrIs []error
	}

	passwordHash := make([]byte, 255)
	_, _ = rand.Read(passwordHash)

	passwordKeyVersion := uint8(2)

	phoneHash := make([]byte, 16)
	_, _ = rand.Read(phoneHash)

	insertQuery := "INSERT INTO `users` (`id`,`external_id`,`username`,`password_hash`,`password_key_version`,`phone_hash`,`state`,`allow_search_phone`) VALUES (?,?,?,?,?,?,?,?)"
	query := fmt.Sprintf("^%s$", regexp.QuoteMeta(insertQuery))

	testCases := map[string]testcase{
		"Success": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testUserID[:],
						"sms|123456789",
						"username",
						passwordHash,
						passwordKeyVersion,
						phoneHash,
						user.StateActive,
						true,
					).
					WillReturnResult(sqlmock.NewResult(123, 1))
			},
			args: user.Info{
				ID:                 testUserID,
				Username:           "username",
				ExternalID:         "sms|123456789",
				PasswordHash:       passwordHash,
				PasswordKeyVersion: passwordKeyVersion,
				PhoneHash:          phoneHash,
				State:              user.StateActive,
				AllowSearchPhone:   true,
			},
			wantErr: false,
		},
		"Error": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testUserID[:],
						"sms|123456789",
						"username",
						passwordHash,
						passwordKeyVersion,
						phoneHash,
						user.StateActive,
						false,
					).
					WillReturnError(errors.New("expected error"))
			},
			args: user.Info{
				ID:                 testUserID,
				ExternalID:         "sms|123456789",
				Username:           "username",
				PasswordHash:       passwordHash,
				PasswordKeyVersion: passwordKeyVersion,
				PhoneHash:          phoneHash,
				State:              user.StateActive,
			},
			wantErr: true,
		},
		"Duplicate entry": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testUserID[:],
						"sms|123456789",
						"username",
						passwordHash,
						passwordKeyVersion,
						phoneHash,
						user.StateActive,
						false,
					).
					WillReturnError(&sql.DuplicateKeyError{Key: "PRIMARY"})
			},
			args: user.Info{
				ID:                 testUserID,
				ExternalID:         "sms|123456789",
				Username:           "username",
				PasswordHash:       passwordHash,
				PasswordKeyVersion: passwordKeyVersion,
				PhoneHash:          phoneHash,
				State:              user.StateActive,
			},
			wantErr:   true,
			wantErrIs: user.ErrAlreadyExists,
		},
		"Duplicate username": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testUserID[:],
						"sms|123456789",
						"username",
						passwordHash,
						passwordKeyVersion,
						phoneHash,
						user.StateActive,
						false,
					).
					WillReturnError(&sql.DuplicateKeyError{Key: "unique_index_users_on_username"})
			},
			args: user.Info{
				ID:                 testUserID,
				ExternalID:         "sms|123456789",
				Username:           "username",
				PasswordHash:       passwordHash,
				PasswordKeyVersion: passwordKeyVersion,
				PhoneHash:          phoneHash,
				State:              user.StateActive,
			},
			wantErr:   true,
			wantErrIs: user.ErrUsernameConflict,
		},
		"Duplicate phone hash": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testUserID[:],
						"sms|123456789",
						"username",
						passwordHash,
						passwordKeyVersion,
						phoneHash,
						user.StateActive,
						false,
					).
					WillReturnError(&sql.DuplicateKeyError{Key: "unique_index_users_on_phone_hash"})
			},
			args: user.Info{
				ID:                 testUserID,
				ExternalID:         "sms|123456789",
				Username:           "username",
				PasswordHash:       passwordHash,
				PasswordKeyVersion: passwordKeyVersion,
				PhoneHash:          phoneHash,
				State:              user.StateActive,
			},
			wantErr:   true,
			wantErrIs: user.ErrPhoneConflict,
		},
		"Duplicate unknown unique index": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(query).
					WithArgs(
						testUserID[:],
						"sms|123456789",
						"username",
						passwordHash,
						passwordKeyVersion,
						phoneHash,
						user.StateActive,
						false,
					).
					WillReturnError(&sql.DuplicateKeyError{Key: "unique_index_users_on_other"})
			},
			args: user.Info{
				ID:                 testUserID,
				ExternalID:         "sms|123456789",
				Username:           "username",
				PasswordHash:       passwordHash,
				PasswordKeyVersion: passwordKeyVersion,
				PhoneHash:          phoneHash,
				State:              user.StateActive,
			},
			wantErr: true,
			wantNotErrIs: []error{
				user.ErrAlreadyExists,
				user.ErrUsernameConflict,
				user.ErrPhoneConflict,
			},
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
				err = writer.Create(dbCtx, tc.args)
				return err
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("[datastore] userWriter.Create error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Errorf("[datastore] userWriter.Create error = %v, want error %v", err, tc.wantErrIs)
			}
			for _, notErr := range tc.wantNotErrIs {
				if errors.Is(err, notErr) {
					t.Errorf("[datastore] userWriter.Create error = %v, must not match %v", err, notErr)
				}
			}
		})
	}
}

func Test_UserWriter_UpdateFailedAttempts(t *testing.T) {
	t.Parallel()

	type fields struct {
		ctx     context.Context
		sqlMock sqlmock.Sqlmock
	}

	type Args struct {
		failedAttempts uint8
		retryAfter     time.Time
	}

	type testcase struct {
		prepare func(f *fields)
		args    Args
		wantErr bool
	}

	// The writer stores the retry time in UTC. The argument uses another time
	// zone to check the conversion.
	retryAfter := time.Date(2026, 12, 19, 17, 15, 0, 0, time.FixedZone("ICT", 7*60*60))
	updateQuery := fmt.Sprintf("^%s$", regexp.QuoteMeta(
		"UPDATE `users` SET `failed_attempts`=?,`retry_after`=?,`updated_at`=? WHERE id = ?",
	))

	testCases := map[string]testcase{
		"Success (failure with a wait)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(updateQuery).
					WithArgs(
						uint8(5),
						retryAfter.UTC(),
						sqlmock.AnyArg(),
						testUserID[:],
					).
					WillReturnResult(sqlmock.NewResult(0, 1))
			},
			args: Args{
				failedAttempts: 5,
				retryAfter:     retryAfter,
			},
		},
		"Success (reset writes NULL)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(updateQuery).
					WithArgs(
						uint8(0),
						nil,
						sqlmock.AnyArg(),
						testUserID[:],
					).
					WillReturnResult(sqlmock.NewResult(0, 1))
			},
			args: Args{
				failedAttempts: 0,
			},
		},
		"Error": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectExec(updateQuery).
					WithArgs(
						uint8(1),
						nil,
						sqlmock.AnyArg(),
						testUserID[:],
					).
					WillReturnError(errors.New("expected error"))
			},
			args: Args{
				failedAttempts: 1,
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
				err = writer.UpdateFailedAttempts(dbCtx, testUserID, tc.args.failedAttempts, tc.args.retryAfter)
				return err
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("[datastore] userWriter.UpdateFailedAttempts error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
