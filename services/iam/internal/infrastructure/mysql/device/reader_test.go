/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package device

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"xchat/services/iam/internal/application/device/issueticket"
	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/token"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/database/sql"
	"xchat/pkg/database/sql/mocks"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/google/go-cmp/cmp"
)

// testUserID is the UUIDv7 0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d. The
// database keeps its 16 bytes in a binary(16) column.
var testUserID = user.ID{
	0x01, 0x93, 0xc8, 0xa0, 0x6f, 0x2e, 0x7a, 0x3b,
	0x9c, 0x4d, 0x5e, 0x6f, 0x7a, 0x8b, 0x9c, 0x0d,
}

// testTokenID is the UUIDv4 f47ac10b-58cc-4372-a567-0e02b2c3d479. The
// database keeps its 16 bytes in a binary(16) column.
var testTokenID = token.ID{
	0xf4, 0x7a, 0xc1, 0x0b, 0x58, 0xcc, 0x43, 0x72,
	0xa5, 0x67, 0x0e, 0x02, 0xb2, 0xc3, 0xd4, 0x79,
}

func Test_DeviceReader_GetMeta(t *testing.T) {
	t.Parallel()

	type fields struct {
		ctx     context.Context
		sqlMock sqlmock.Sqlmock
	}

	type testcase struct {
		prepare  func(f *fields)
		deviceID device.ID
		expected *issueticket.DeviceMeta
		wantErr  bool
	}

	identityPub := make([]byte, 32)
	_, _ = rand.Read(identityPub)

	// One query reads the device, the state of its owner, and whether the
	// token is revoked. Each column has its table name, because both tables
	// have the columns id and state. The deleted_at condition excludes a
	// deleted device.
	selectQuery := strings.Join([]string{
		"SELECT EXISTS(SELECT 1 FROM `revoked_tokens` WHERE id = ? AND expires_at > CURRENT_TIMESTAMP(3)) AS token_revoked, users.id AS user_id, users.state AS user_state, devices.state, devices.identity_pub",
		"FROM `devices`",
		"INNER JOIN users ON users.id = devices.user_id",
		"WHERE devices.id = ? AND `devices`.`deleted_at` IS NULL",
		"LIMIT ?",
	}, " ")
	query := fmt.Sprintf("^%s$", regexp.QuoteMeta(selectQuery))
	columns := []string{
		"token_revoked",
		"user_id",
		"user_state",
		"state",
		"identity_pub",
	}

	testCases := map[string]testcase{
		// The user state and the device state have different values. Thus the
		// test finds a swap of the two columns.
		"Success (token revoked)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						testTokenID[:],
						device.ID(21),
						1,
					).
					WillReturnRows(
						sqlmock.NewRows(columns).AddRow(
							true,
							testUserID[:],
							user.StateActive,
							device.StateLocked,
							identityPub,
						),
					)
			},
			deviceID: device.ID(21),
			expected: &issueticket.DeviceMeta{
				TokenRevoked: true,
				UserID:       testUserID,
				UserState:    user.StateActive,
				State:        device.StateLocked,
				IdentityPub:  identityPub,
			},
			wantErr: false,
		},
		"Success (token not revoked)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						testTokenID[:],
						device.ID(21),
						1,
					).
					WillReturnRows(
						sqlmock.NewRows(columns).AddRow(
							false,
							testUserID[:],
							user.StateLocked,
							device.StateActive,
							identityPub,
						),
					)
			},
			deviceID: device.ID(21),
			expected: &issueticket.DeviceMeta{
				TokenRevoked: false,
				UserID:       testUserID,
				UserState:    user.StateLocked,
				State:        device.StateActive,
				IdentityPub:  identityPub,
			},
			wantErr: false,
		},
		"Success (not found)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						testTokenID[:],
						device.ID(21),
						1,
					).
					WillReturnRows(sqlmock.NewRows(columns))
			},
			deviceID: device.ID(21),
			expected: nil,
			wantErr:  false,
		},
		"Error": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						testTokenID[:],
						device.ID(21),
						1,
					).
					WillReturnError(errors.New("expected error"))
			},
			deviceID: device.ID(21),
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
				ret    *issueticket.DeviceMeta
				reader = NewReader()
			)

			err = db.WithDB(f.ctx, sql.TxSourceReplicas, func(dbCtx context.Context) error {
				ret, err = reader.GetMeta(dbCtx, testTokenID, tc.deviceID)
				return err
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("[datastore] deviceReader.GetMeta error = %v, wantErr %v", err, tc.wantErr)
			}

			diff := cmp.Diff(ret, tc.expected)
			if diff != "" {
				t.Errorf("[datastore] deviceReader.GetMeta value is mismatch (-actual +expected):\n%s", diff)
			}
		})
	}
}

func Test_DeviceReader_GetByIdentityPub(t *testing.T) {
	t.Parallel()

	type fields struct {
		ctx     context.Context
		sqlMock sqlmock.Sqlmock
	}

	type testcase struct {
		prepare  func(f *fields)
		expected *device.Info
		wantErr  bool
	}

	identityPub := make([]byte, 32)
	_, _ = rand.Read(identityPub)
	peerPub := make([]byte, 32)
	_, _ = rand.Read(peerPub)
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	// The query finds the device by the identity public key only. The owner
	// and the peer public key are not in the query, so that the caller sees a
	// device of another user. The deleted_at condition makes sure that a
	// deleted device is not found.
	selectQuery := strings.Join([]string{
		"SELECT * FROM `devices`",
		"WHERE identity_pub = ? AND `devices`.`deleted_at` IS NULL",
		"LIMIT ?",
	}, " ")
	query := fmt.Sprintf("^%s$", regexp.QuoteMeta(selectQuery))
	columns := []string{
		"id",
		"user_id",
		"name",
		"state",
		"peer_pub",
		"identity_pub",
		"created_at",
		"updated_at",
		"seen_at",
		"deleted_at",
	}

	testCases := map[string]testcase{
		"Success (found)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						identityPub,
						1,
					).
					WillReturnRows(
						sqlmock.NewRows(columns).AddRow(
							uint64(21),
							testUserID[:],
							"iPhone 15 iOS 18",
							device.StateLocked,
							peerPub,
							identityPub,
							createdAt,
							createdAt,
							createdAt,
							nil,
						),
					)
			},
			expected: &device.Info{
				ID:          device.ID(21),
				UserID:      testUserID,
				Name:        "iPhone 15 iOS 18",
				State:       device.StateLocked,
				PeerPub:     peerPub,
				IdentityPub: identityPub,
				CreatedAt:   createdAt,
				UpdatedAt:   createdAt,
				SeenAt:      createdAt,
			},
			wantErr: false,
		},
		"Success (not found)": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						identityPub,
						1,
					).
					WillReturnRows(sqlmock.NewRows(columns))
			},
			expected: nil,
			wantErr:  false,
		},
		"Error": {
			prepare: func(f *fields) {
				f.sqlMock.
					ExpectQuery(query).
					WithArgs(
						identityPub,
						1,
					).
					WillReturnError(errors.New("expected error"))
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
				ret    *device.Info
				reader = NewReader()
			)

			err = db.WithDB(f.ctx, sql.TxSourcePrimary, func(dbCtx context.Context) error {
				ret, err = reader.GetByIdentityPub(dbCtx, identityPub)
				return err
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("[datastore] deviceReader.GetByIdentityPub error = %v, wantErr %v", err, tc.wantErr)
			}

			diff := cmp.Diff(ret, tc.expected)
			if diff != "" {
				t.Errorf("[datastore] deviceReader.GetByIdentityPub value is mismatch (-actual +expected):\n%s", diff)
			}
		})
	}
}

// Test_DeviceReader_GetByIdentityPub_NoDB checks that GetByIdentityPub returns
// sql.ErrExtractDB when the context has no DB handle.
func Test_DeviceReader_GetByIdentityPub_NoDB(t *testing.T) {
	t.Parallel()

	reader := NewReader()
	ret, err := reader.GetByIdentityPub(t.Context(), nil)
	if !errors.Is(err, sql.ErrExtractDB) {
		t.Errorf("[datastore] deviceReader.GetByIdentityPub error = %v, want %v", err, sql.ErrExtractDB)
	}
	if ret != nil {
		t.Errorf("[datastore] deviceReader.GetByIdentityPub value = %+v, want nil", ret)
	}
}

// Test_DeviceReader_GetMeta_NoDB checks that GetMeta returns sql.ErrExtractDB
// when the context has no DB handle. The context does not come from
// Transaction or WithDB, so no query runs.
func Test_DeviceReader_GetMeta_NoDB(t *testing.T) {
	t.Parallel()

	reader := NewReader()
	ret, err := reader.GetMeta(t.Context(), testTokenID, device.ID(21))
	if !errors.Is(err, sql.ErrExtractDB) {
		t.Errorf("[datastore] deviceReader.GetMeta error = %v, want %v", err, sql.ErrExtractDB)
	}
	if ret != nil {
		t.Errorf("[datastore] deviceReader.GetMeta value = %+v, want nil", ret)
	}
}
