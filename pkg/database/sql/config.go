/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package sql

import (
	"errors"
	"time"

	"xchat/pkg/config"
)

const (
	defaultDialTimeout   = 3 * time.Second
	defaultReadTimeout   = 10 * time.Second
	defaultWriteTimeout  = 5 * time.Second
	defaultSlowThreshold = 200 * time.Millisecond
)

// Config contains the connection, timeout, and log settings of the database.
//
// For DialTimeout, ReadTimeout, WriteTimeout, and SlowThreshold, the value
// zero gets the default. A negative value disables the limit. The MySQL driver
// and the statement logger use no limit for a value that is not positive.
type Config struct {
	// User is the username for authentication.
	//
	// Required.
	User string

	// Password is password of user for authentication.
	Password string

	// DB name is database name.
	//
	// Required.
	DBName string

	// PrimaryAddr is the network address of the primary database server.
	//
	// Required.
	PrimaryAddr string

	// ReplicaAddrs is the list of network addresses of the replica database
	// servers.
	ReplicaAddrs []string

	// DialTimeout is the maximum time to open a TCP connection to a server.
	//
	// Default: 3s
	DialTimeout time.Duration

	// ReadTimeout is the maximum time for one network read from a server.
	//
	// Default: 10s
	ReadTimeout time.Duration

	// WriteTimeout is the maximum time for one network write to a server.
	//
	// Default: 5s
	WriteTimeout time.Duration

	// SlowThreshold is the time limit for a statement.
	// The logger writes a statement to the log as slow if it takes longer
	// than this time. A negative value disables the slow statement log.
	//
	// Default: 200ms
	SlowThreshold time.Duration

	// LogParameters controls the parameters in the logged SQL.
	// If it is true, the logged SQL includes the parameters of each statement.
	// Do not set this field to true in production. The parameters contain
	// user data.
	LogParameters bool

	// InterpolateParams makes the driver put the parameters of a statement
	// into the SQL text. A statement with parameters then needs one round trip
	// to the server. Without it, the driver prepares the statement, executes
	// it, and closes it, which needs two round trips.
	//
	// The driver escapes each parameter, so the server gets the parameters in
	// the SQL text and not apart from it. The escape is safe because each
	// connection uses utf8mb4 and does not allow multiple statements. The driver
	// refuses this setting with a charset that is not safe for the escape. A
	// caller must still give each value as a parameter. Do not put a value in
	// the SQL text.
	//
	// Default: false
	InterpolateParams bool

	// Pool is the configuration of the database connection pool.
	Pool PoolConfig
}

// LoadConfig reads the database settings from loader and applies defaults. A nil
// loader is an empty source. LoadConfig returns an error if a required field is
// empty or a value has a wrong type.
func LoadConfig(loader config.Loader) (Config, error) {
	var (
		c   Config
		err error
	)
	if loader != nil {
		c.User, err = loader.GetStringTrimmed("SQL_DATABASE_USER")
		if err != nil {
			return Config{}, err
		}

		c.Password, err = loader.GetString("SQL_DATABASE_PASSWORD")
		if err != nil {
			return Config{}, err
		}
		c.DBName, err = loader.GetStringTrimmed("SQL_DATABASE_NAME")
		if err != nil {
			return Config{}, err
		}

		c.PrimaryAddr, err = loader.GetStringTrimmed("SQL_DATABASE_PRIMARY_ADDRESS")
		if err != nil {
			return Config{}, err
		}

		c.ReplicaAddrs, err = loader.ListStrings("SQL_DATABASE_REPLICA_ADDRESSES", ",")
		if err != nil {
			return Config{}, err
		}

		c.LogParameters, err = loader.GetBool("SQL_DATABASE_LOG_PARAMETERS")
		if err != nil {
			return Config{}, err
		}

		c.InterpolateParams, err = loader.GetBool("SQL_DATABASE_INTERPOLATE_PARAMS")
		if err != nil {
			return Config{}, err
		}

		c.DialTimeout, err = loader.GetDuration("SQL_DATABASE_DIAL_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.ReadTimeout, err = loader.GetDuration("SQL_DATABASE_READ_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.WriteTimeout, err = loader.GetDuration("SQL_DATABASE_WRITE_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.SlowThreshold, err = loader.GetDuration("SQL_DATABASE_SLOW_THRESHOLD")
		if err != nil {
			return Config{}, err
		}
	}
	c.applyDefault()

	c.Pool, err = loadPoolConfig(loader)
	if err != nil {
		return Config{}, err
	}

	err = c.validate()
	if err != nil {
		return Config{}, err
	}
	return c, nil
}

// applyDefault puts the default value in each limit that is zero. A negative
// limit stays negative, because it disables that limit.
func (c *Config) applyDefault() {
	if c.DialTimeout == 0 {
		c.DialTimeout = defaultDialTimeout
	}
	if c.ReadTimeout == 0 {
		c.ReadTimeout = defaultReadTimeout
	}
	if c.WriteTimeout == 0 {
		c.WriteTimeout = defaultWriteTimeout
	}
	if c.SlowThreshold == 0 {
		c.SlowThreshold = defaultSlowThreshold
	}
}

// validate returns an error if a required field is empty.
func (c *Config) validate() error {
	if len(c.PrimaryAddr) == 0 {
		return errors.New("SQL_DATABASE_PRIMARY_ADDRESS is required")
	}
	if len(c.User) == 0 {
		return errors.New("SQL_DATABASE_USER is required")
	}
	if len(c.DBName) == 0 {
		return errors.New("SQL_DATABASE_NAME is required")
	}
	return nil
}

type PoolConfig struct {
	// MaxOpenConns sets the maximum number of open connections to the database.
	//
	// If MaxIdleConns is greater than 0, and the new MaxOpenConns is less than
	// MaxIdleConns, the pool reduces MaxIdleConns to the limit of the new
	// MaxOpenConns.
	//
	// If n <= 0, the number of open connections has no limit.
	//
	// Default: 0 (unlimited)
	MaxOpenConns int

	// MaxIdleConns sets the maximum number of connections in the idle connection pool.
	//
	// If MaxOpenConns is greater than 0, but less than the new MaxIdleConns,
	// the pool reduces MaxIdleConns to the limit of MaxOpenConns.
	//
	// If n <= 0, the pool keeps no idle connection.
	MaxIdleConns int

	// ConnMaxLifetime sets the maximum time that a connection can stay in use.
	//
	// The pool can close an expired connection later, before the next use.
	//
	// If d <= 0, the age of a connection never closes that connection.
	ConnMaxLifetime time.Duration

	// ConnMaxIdleTime sets the maximum time that a connection can stay idle.
	//
	// The pool can close an expired connection later, before the next use.
	//
	// If d <= 0, the idle time of a connection never closes that connection.
	ConnMaxIdleTime time.Duration
}

// loadPoolConfig reads the pool settings from loader. A nil loader is an empty
// source. The zero value of each field is the default of database/sql.
func loadPoolConfig(loader config.Loader) (PoolConfig, error) {
	var c PoolConfig
	if loader == nil {
		return c, nil
	}

	var err error
	c.MaxOpenConns, err = loader.GetInt("SQL_DATABASE_MAX_OPEN_CONNS")
	if err != nil {
		return PoolConfig{}, err
	}

	c.MaxIdleConns, err = loader.GetInt("SQL_DATABASE_MAX_IDLE_CONNS")
	if err != nil {
		return PoolConfig{}, err
	}

	c.ConnMaxLifetime, err = loader.GetDuration("SQL_DATABASE_CONN_MAX_LIFETIME")
	if err != nil {
		return PoolConfig{}, err
	}

	c.ConnMaxIdleTime, err = loader.GetDuration("SQL_DATABASE_CONN_MAX_IDLE_TIME")
	if err != nil {
		return PoolConfig{}, err
	}

	return c, nil
}
