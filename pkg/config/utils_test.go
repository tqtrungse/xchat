/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ------------
// Test helpers
// ------------

// writeFile creates the parent folders of path and writes content to path.
func writeFile(t *testing.T, path, content string) {
	t.Helper()

	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

// assertSamePath compares two paths after symlink resolution.
// On macOS, the temp folder is a symlink from /var to /private/var.
func assertSamePath(t *testing.T, want, got string) {
	t.Helper()

	wantReal, err := filepath.EvalSymlinks(want)
	require.NoError(t, err)

	gotReal, err := filepath.EvalSymlinks(got)
	require.NoError(t, err)
	assert.Equal(t, wantReal, gotReal)
}

// isolate moves the test into an empty work folder.
func isolate(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	t.Chdir(dir)
	return dir
}

// mustString reads a string and fails the test on a type error.
func mustString(t *testing.T, loader Loader, key string) string {
	t.Helper()

	value, err := loader.GetString(key)
	require.NoError(t, err)
	return value
}

// mustInt reads an int and fails the test on a type error.
func mustInt(t *testing.T, loader Loader, key string) int {
	t.Helper()

	value, err := loader.GetInt(key)
	require.NoError(t, err)
	return value
}

// mustUint16 reads a uint16 and fails the test on a type error.
func mustUint16(t *testing.T, loader Loader, key string) uint16 {
	t.Helper()

	value, err := loader.GetUint16(key)
	require.NoError(t, err)
	return value
}

// mustUint32 reads a uint32 and fails the test on a type error.
func mustUint32(t *testing.T, loader Loader, key string) uint32 {
	t.Helper()

	value, err := loader.GetUint32(key)
	require.NoError(t, err)
	return value
}

// mustUint64 reads a uint64 and fails the test on a type error.
func mustUint64(t *testing.T, loader Loader, key string) uint64 {
	t.Helper()

	value, err := loader.GetUint64(key)
	require.NoError(t, err)
	return value
}

// mustFloat64 reads a float64 and fails the test on a type error.
func mustFloat64(t *testing.T, loader Loader, key string) float64 {
	t.Helper()

	value, err := loader.GetFloat64(key)
	require.NoError(t, err)
	return value
}

// mustBool reads a bool and fails the test on a type error.
func mustBool(t *testing.T, loader Loader, key string) bool {
	t.Helper()

	value, err := loader.GetBool(key)
	require.NoError(t, err)
	return value
}

// mustTime reads a time.Time and fails the test on a type error.
func mustTime(t *testing.T, loader Loader, key string) time.Time {
	t.Helper()

	value, err := loader.GetTime(key)
	require.NoError(t, err)
	return value
}

// mustDuration reads a time.Duration and fails the test on a type error.
func mustDuration(t *testing.T, loader Loader, key string) time.Duration {
	t.Helper()

	value, err := loader.GetDuration(key)
	require.NoError(t, err)
	return value
}

// -----------
// ListStrings
// -----------

func TestListStrings(t *testing.T) {
	for _, test := range []struct {
		name  string
		sep   string
		value any
		want  []string
	}{
		{
			name:  "empty value",
			sep:   ",",
			value: "",
			want:  nil,
		},
		{
			name:  "only separators and spaces",
			sep:   ",",
			value: " , ,, ",
			want:  nil,
		},
		{
			name:  "single item",
			sep:   ",",
			value: "a",
			want:  []string{"a"},
		},
		{
			name:  "multiple items",
			sep:   ",",
			value: "a,b,c",
			want:  []string{"a", "b", "c"},
		},
		{
			name:  "trims spaces",
			sep:   ",",
			value: "  a , b\t,\nc  ",
			want:  []string{"a", "b", "c"},
		},
		{
			name:  "drops empty items",
			sep:   ",",
			value: "a,,b,",
			want:  []string{"a", "b"},
		},
		{
			name:  "keeps inner spaces",
			sep:   ",",
			value: "a b, c d",
			want:  []string{"a b", "c d"},
		},
		{
			name:  "keeps duplicates and order",
			sep:   ",",
			value: "b,a,b",
			want:  []string{"b", "a", "b"},
		},
		{
			name:  "custom separator",
			sep:   ";",
			value: " a ; b ;; c ",
			want:  []string{"a", "b", "c"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			v := viper.New()
			v.Set("list", test.value)

			got, err := NewViperLoader(v).ListStrings("list", test.sep)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}

	t.Run("absent key", func(t *testing.T) {
		got, err := NewViperLoader(viper.New()).ListStrings("list", ",")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("empty separator wins over a value error", func(t *testing.T) {
		v := viper.New()
		// GetString rejects this value. The empty separator must fail first.
		v.Set("list", map[string]any{"a": 1})

		_, err := NewViperLoader(v).ListStrings("list", "")
		require.ErrorContains(t, err, "list: separator must not be empty")
	})

	t.Run("wrong type", func(t *testing.T) {
		v := viper.New()
		v.Set("list", map[string]any{"a": 1})

		_, err := NewViperLoader(v).ListStrings("list", ",")
		require.ErrorContains(t, err, "list:")
	})
}

// --------
// findPath
// --------

// TestFindPath_ConfigEnvIgnored checks that no environment variable changes the
// path search.
func TestFindPath_ConfigEnvIgnored(t *testing.T) {
	isolate(t)
	path := filepath.Join(t.TempDir(), "app.yaml")
	writeFile(t, path, "a: 1\n")
	t.Setenv("SVC_CONFIG_FILE", path)

	got, err := findPath("svc", EnvProd)
	require.Error(t, err)
	assert.Empty(t, got)
}

func TestFindPath_WorkDirFile(t *testing.T) {
	dir := isolate(t)
	writeFile(t, filepath.Join(dir, ".prod.env"), "A=1\n")

	got, err := findPath("svc", EnvProd)
	require.NoError(t, err)
	assertSamePath(t, filepath.Join(dir, ".prod.env"), got)
}

// TestFindPath_CmdServiceFileIgnored checks that the search does not read the cmd/SERVICE folder.
func TestFindPath_CmdServiceFileIgnored(t *testing.T) {
	dir := isolate(t)
	writeFile(t, filepath.Join(dir, "cmd", "svc", ".prod.env"), "A=1\n")

	got, err := findPath("svc", EnvProd)
	require.Error(t, err)
	assert.Empty(t, got)
}

func TestFindPath_NotFound(t *testing.T) {
	isolate(t)

	got, err := findPath("Svc", EnvProd)
	require.Error(t, err)
	assert.Empty(t, got)
	assert.Equal(
		t,
		"svc config not found; provide .prod.env in the working directory or next to the executable",
		err.Error(),
	)
}

// TestFindPath_CandidateIsFolder checks that a folder with the candidate name is a match.
// findPath uses os.Stat only, so it does not check the file type.
func TestFindPath_CandidateIsFolder(t *testing.T) {
	dir := isolate(t)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".prod.env"), 0o755))

	got, err := findPath("svc", EnvProd)
	require.NoError(t, err)
	assertSamePath(t, filepath.Join(dir, ".prod.env"), got)
}

// TestFindPath_StatError checks that a stat error other than ErrNotExist stops the search.
func TestFindPath_StatError(t *testing.T) {
	dir := isolate(t)
	// A link to itself makes os.Stat fail with ELOOP, and not with ErrNotExist.
	require.NoError(t, os.Symlink(".prod.env", filepath.Join(dir, ".prod.env")))

	got, err := findPath("svc", EnvProd)
	require.Error(t, err)
	assert.Empty(t, got)
	assert.NotErrorIs(t, err, os.ErrNotExist)
	assert.Contains(t, err.Error(), "inspect svc config")
}

func TestFindPath_LocalEnv(t *testing.T) {
	dir := isolate(t)
	writeFile(t, filepath.Join(dir, ".local.env"), "A=local\n")
	writeFile(t, filepath.Join(dir, ".prod.env"), "A=prod\n")

	got, err := findPath("svc", EnvLocal)
	require.NoError(t, err)
	assertSamePath(t, filepath.Join(dir, ".local.env"), got)
}

func TestFindPath_LocalEnvIgnoresProdFile(t *testing.T) {
	dir := isolate(t)
	writeFile(t, filepath.Join(dir, ".prod.env"), "A=1\n")

	got, err := findPath("svc", EnvLocal)
	require.Error(t, err)
	assert.Empty(t, got)
	assert.Contains(t, err.Error(), ".local.env")
}

func TestFindPath_UnknownEnv(t *testing.T) {
	isolate(t)

	for _, env := range []Env{"", "staging", "PROD"} {
		got, err := findPath("svc", env)
		require.Error(t, err)
		assert.Empty(t, got)
		assert.Contains(t, err.Error(), "unknown config environment")
		assert.Contains(t, err.Error(), `use "prod" or "local"`)
	}
}

// -------------
// defaultLoader
// -------------

// TestDefaultLoader_EnvOnly checks that an empty path gives a loader that reads only env vars.
func TestDefaultLoader_EnvOnly(t *testing.T) {
	t.Setenv("CONFIG_TEST_ENV_ONLY", "from-env")

	l, err := defaultLoader("")
	require.NoError(t, err)
	require.NotNil(t, l)
	assert.Equal(t, "from-env", mustString(t, l, "config_test_env_only"))
	assert.True(t, l.IsSet("config_test_env_only"))
	assert.False(t, l.IsSet("config_test_absent_key"))
}

func TestDefaultLoader_FileNotFound(t *testing.T) {
	l, err := defaultLoader(filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)
	assert.Nil(t, l)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestDefaultLoader_InvalidContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.yaml")
	writeFile(t, path, "a: [1, 2\n")

	l, err := defaultLoader(path)
	require.Error(t, err)
	assert.Nil(t, l)
}

// TestDefaultLoader_ExactFile checks that the loader reads the file at path.
// It must not read a different file with the same base name in the same folder.
func TestDefaultLoader_ExactFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.json"), `{"k":"json"}`)
	writeFile(t, filepath.Join(dir, "app.toml"), "k = \"toml\"\n")
	writeFile(t, filepath.Join(dir, "app.yaml"), "k: yaml\n")

	for _, ext := range []string{"json", "toml", "yaml"} {
		t.Run(ext, func(t *testing.T) {
			l, err := defaultLoader(filepath.Join(dir, "app."+ext))
			require.NoError(t, err)
			assert.Equal(t, ext, mustString(t, l, "k"))
		})
	}
}

// ----
// Load
// ----

func TestLoad_DotEnvFile(t *testing.T) {
	dir := isolate(t)
	writeFile(t, filepath.Join(dir, ".prod.env"), "APP_NAME=demo\nAPP_PORT=8080\n")

	l, err := Load("svc", EnvProd)
	require.NoError(t, err)
	assert.Equal(t, "demo", mustString(t, l, "app_name"))
	assert.Equal(t, 8080, mustInt(t, l, "app_port"))
}

func TestLoad_LocalEnv(t *testing.T) {
	dir := isolate(t)
	writeFile(t, filepath.Join(dir, ".prod.env"), "APP_NAME=prod\n")
	writeFile(t, filepath.Join(dir, ".local.env"), "APP_NAME=local\n")

	l, err := Load("svc", EnvLocal)
	require.NoError(t, err)
	assert.Equal(t, "local", mustString(t, l, "app_name"))
}

func TestLoad_EnvOverridesFile(t *testing.T) {
	dir := isolate(t)
	writeFile(t, filepath.Join(dir, ".prod.env"), "CONFIG_TEST_NAME=from-file\nCONFIG_TEST_KEEP=kept\n")
	t.Setenv("CONFIG_TEST_NAME", "from-env")

	l, err := Load("svc", EnvProd)
	require.NoError(t, err)
	assert.Equal(t, "from-env", mustString(t, l, "config_test_name"))
	assert.Equal(t, "kept", mustString(t, l, "config_test_keep"))
}

// TestLoad_KeysAreCaseInsensitive checks that a key in upper case in the file is found with a key in any case.
func TestLoad_KeysAreCaseInsensitive(t *testing.T) {
	dir := isolate(t)
	writeFile(t, filepath.Join(dir, ".prod.env"), "APP_NAME=demo\n")

	l, err := Load("svc", EnvProd)
	require.NoError(t, err)
	assert.Equal(t, "demo", mustString(t, l, "app_name"))
	assert.Equal(t, "demo", mustString(t, l, "APP_NAME"))
	assert.Equal(t, "demo", mustString(t, l, "App_Name"))
}

func TestLoad_TypedGetters(t *testing.T) {
	dir := isolate(t)
	path := filepath.Join(dir, ".prod.env")
	// A dotenv file stores each value as a string. The loader converts it.
	writeFile(
		t,
		path,
		strings.Join([]string{
			"STR=hello",
			"INT=-42",
			"U16=60000",
			"U32=4000000000",
			"U64=18000000000000000000",
			"F64=3.5",
			"FLAG=true",
			"AT=2026-01-02T03:04:05Z",
			"TIMEOUT=1500ms",
			"ZERO=0",
			`LIST=" a, b ,,c "`,
		},
			"\n")+"\n",
	)

	l, err := Load("svc", EnvProd)
	require.NoError(t, err)

	assert.Equal(t, "hello", mustString(t, l, "str"))
	assert.Equal(t, -42, mustInt(t, l, "int"))
	assert.Equal(t, uint16(60000), mustUint16(t, l, "u16"))
	assert.Equal(t, uint32(4000000000), mustUint32(t, l, "u32"))
	assert.Equal(t, uint64(18000000000000000000), mustUint64(t, l, "u64"))
	assert.InDelta(t, 3.5, mustFloat64(t, l, "f64"), 1e-9)
	assert.True(t, mustBool(t, l, "flag"))
	assert.True(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Equal(mustTime(t, l, "at")))
	assert.Equal(t, 1500*time.Millisecond, mustDuration(t, l, "timeout"))
	list, err := l.ListStrings("list", ",")
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c"}, list)
}

// TestLoad_TypedGetterErrors checks that each getter reports a value that it
// cannot convert, and names the key.
func TestLoad_TypedGetterErrors(t *testing.T) {
	dir := isolate(t)
	writeFile(
		t,
		filepath.Join(dir, ".prod.env"),
		strings.Join([]string{
			"INT=abc",
			"U16=70000",
			"U32=-1",
			"U64=-1",
			"F64=abc",
			"FLAG=maybe",
			"AT=not-a-time",
			"TIMEOUT=abc",
		},
			"\n")+"\n",
	)

	l, err := Load("svc", EnvProd)
	require.NoError(t, err)

	_, err = l.GetInt("INT")
	require.ErrorContains(t, err, "INT:")

	_, err = l.GetUint16("U16")
	require.ErrorContains(t, err, "U16:")

	_, err = l.GetUint32("U32")
	require.ErrorContains(t, err, "U32:")

	_, err = l.GetUint64("U64")
	require.ErrorContains(t, err, "U64:")

	_, err = l.GetFloat64("F64")
	require.ErrorContains(t, err, "F64:")

	_, err = l.GetBool("FLAG")
	require.ErrorContains(t, err, "FLAG:")

	_, err = l.GetTime("AT")
	require.ErrorContains(t, err, "AT:")

	_, err = l.GetDuration("TIMEOUT")
	require.ErrorContains(t, err, "TIMEOUT:")
}

// TestLoad_EmptyValues checks that a present key with an empty value is an
// error for each getter of a type other than string.
func TestLoad_EmptyValues(t *testing.T) {
	v := viper.New()
	for _, key := range []string{
		"string",
		"int",
		"uint8",
		"uint16",
		"uint32",
		"uint64",
		"float64",
		"bool",
		"time",
		"duration",
		"list",
	} {
		v.Set(key, "")
	}

	l := NewViperLoader(v)

	for _, key := range []string{
		"string",
		"int",
		"uint8",
		"uint16",
		"uint32",
		"uint64",
		"float64",
		"bool",
		"time",
		"duration",
		"list",
	} {
		assert.True(t, l.IsSet(key), key)
	}

	for _, test := range []struct {
		name string
		read func(key string) error
	}{
		{
			name: "int",
			read: func(key string) error {
				_, err := l.GetInt(key)
				return err
			},
		},
		{
			name: "uint8",
			read: func(key string) error {
				_, err := l.GetUint8(key)
				return err
			},
		},
		{
			name: "uint16",
			read: func(key string) error {
				_, err := l.GetUint16(key)
				return err
			},
		},
		{
			name: "uint32",
			read: func(key string) error {
				_, err := l.GetUint32(key)
				return err
			},
		},
		{
			name: "uint64",
			read: func(key string) error {
				_, err := l.GetUint64(key)
				return err
			},
		},
		{
			name: "float64",
			read: func(key string) error {
				_, err := l.GetFloat64(key)
				return err
			},
		},
		{
			name: "bool",
			read: func(key string) error {
				_, err := l.GetBool(key)
				return err
			},
		},
		{
			name: "time",
			read: func(key string) error {
				_, err := l.GetTime(key)
				return err
			},
		},
		{
			name: "duration",
			read: func(key string) error {
				_, err := l.GetDuration(key)
				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.read(test.name)
			require.ErrorContains(t, err, test.name+": value must not be empty")
		})
	}

	t.Run("spaces only", func(t *testing.T) {
		v.Set("spaces", " ")

		_, err := l.GetInt("spaces")
		require.ErrorContains(t, err, "spaces: value must not be empty")
	})

	t.Run("string keeps the empty value", func(t *testing.T) {
		got, err := l.GetString("string")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("list keeps an empty value as no items", func(t *testing.T) {
		items, err := l.ListStrings("list", ",")
		require.NoError(t, err)
		assert.Nil(t, items)
	})
}

// TestLoad_GetStringRejectsNonScalar checks that GetString reports a value that
// is not a scalar.
func TestLoad_GetStringRejectsNonScalar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.yaml")
	writeFile(t, path, "str:\n  nested: 1\n")

	l, err := defaultLoader(path)
	require.NoError(t, err)

	_, err = l.GetString("str")
	require.ErrorContains(t, err, "str:")
}

func TestGetDuration(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		value any
		want  time.Duration
	}{
		{
			name:  "seconds",
			value: "5s",
			want:  5 * time.Second,
		},
		{
			name:  "compound",
			value: "1m30s",
			want:  90 * time.Second,
		},
		{
			name:  "trims spaces",
			value: " 500ms ",
			want:  500 * time.Millisecond,
		},
		{
			name:  "negative",
			value: "-1s",
			want:  -time.Second,
		},
		{
			name:  "zero",
			value: "0",
			want:  0,
		},
		{
			name:  "zero with unit",
			value: "0s",
			want:  0,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			v := viper.New()
			v.Set("duration", test.value)

			got, err := NewViperLoader(v).GetDuration("duration")
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}

	for _, test := range []struct {
		name  string
		value any
	}{
		{
			name:  "bare number",
			value: "5",
		},
		{
			name:  "bare fraction",
			value: "1.5",
		},
		{
			name:  "bare large number",
			value: "3600",
		},
		{
			name:  "no number",
			value: "s",
		},
		{
			name:  "unsupported unit",
			value: "1d",
		},
		{
			name:  "integer value",
			value: 5,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			v := viper.New()
			v.Set("duration", test.value)

			_, err := NewViperLoader(v).GetDuration("duration")
			require.ErrorContains(t, err, "duration: must be a duration with a unit")
		})
	}
}

func TestGetStringTrimmed(t *testing.T) {
	v := viper.New()
	v.Set("name", "  demo \t")
	v.Set("empty", "")
	v.Set("bad", map[string]any{"a": 1})

	l := NewViperLoader(v)

	got, err := l.GetStringTrimmed("name")
	require.NoError(t, err)
	assert.Equal(t, "demo", got)

	got, err = l.GetStringTrimmed("empty")
	require.NoError(t, err)
	assert.Empty(t, got)

	got, err = l.GetStringTrimmed("absent")
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = l.GetStringTrimmed("bad")
	require.ErrorContains(t, err, "bad:")
}

func TestGetUint8(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		value any
		want  uint8
	}{
		{
			name:  "zero",
			value: "0",
			want:  0,
		},
		{
			name:  "trims spaces",
			value: " 42 ",
			want:  42,
		},
		{
			// The base is 10, so the value is 10 and not octal 8.
			name:  "decimal leading zero",
			value: "010",
			want:  10,
		},
		{
			name:  "maximum",
			value: "255",
			want:  255,
		},
		{
			name:  "integer value",
			value: 7,
			want:  7,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			v := viper.New()
			v.Set("uint8", test.value)

			got, err := NewViperLoader(v).GetUint8("uint8")
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}

	for _, test := range []struct {
		name  string
		value any
	}{
		{
			name:  "empty",
			value: "",
		},
		{
			name:  "only space",
			value: " ",
		},
		{
			name:  "negative string",
			value: "-1",
		},
		{
			name:  "plus sign",
			value: "+1",
		},
		{
			name:  "hexadecimal prefix",
			value: "0x02",
		},
		{
			name:  "underscore",
			value: "1_0",
		},
		{
			name:  "fraction",
			value: "1.0",
		},
		{
			name:  "above the maximum string",
			value: "256",
		},
		{
			name:  "above the maximum integer",
			value: 256,
		},
		{
			name:  "negative integer",
			value: -1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			v := viper.New()
			v.Set("uint8", test.value)

			_, err := NewViperLoader(v).GetUint8("uint8")
			assert.Error(t, err)
		})
	}
}

// TestLoad_IsSetZeroValue checks that IsSet tells an explicit zero value from an absent key.
func TestLoad_IsSetZeroValue(t *testing.T) {
	dir := isolate(t)
	path := filepath.Join(dir, ".prod.env")
	writeFile(t, path, "ZERO=0\nEMPTY=\"\"\nOFF=false\n")

	l, err := Load("svc", EnvProd)
	require.NoError(t, err)

	for _, key := range []string{"zero", "empty", "off"} {
		assert.True(t, l.IsSet(key), key)
	}
	assert.False(t, l.IsSet("config_test_absent_key"))

	assert.Zero(t, mustInt(t, l, "zero"))
	assert.Zero(t, mustInt(t, l, "config_test_absent_key"))
	assert.Empty(t, mustString(t, l, "config_test_absent_key"))
	assert.False(t, mustBool(t, l, "config_test_absent_key"))
	assert.Zero(t, mustDuration(t, l, "config_test_absent_key"))
	assert.True(t, mustTime(t, l, "config_test_absent_key").IsZero())
}

func TestLoad_NotFound(t *testing.T) {
	isolate(t)

	l, err := Load("svc", EnvProd)
	require.Error(t, err)
	assert.Nil(t, l)
	assert.Contains(t, err.Error(), "svc config not found")
}
