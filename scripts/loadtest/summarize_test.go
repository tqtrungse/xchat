/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, path string, content string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadResultsJoinsReportsAndCPU(t *testing.T) {
	resultDir := t.TempDir()
	writeTestFile(t, filepath.Join(resultDir, stepsFile), "1000,20000\n40000,600000\n")
	// The attack runs from second 100 to second 120. The CPU window starts 5s
	// later, so the samples at 101 and 130 are outside it.
	writeTestFile(t, filepath.Join(resultDir, "step-1000.json"), `{
		"latencies": {"50th": 2000000, "95th": 5000000, "99th": 9000000},
		"earliest": "1970-01-01T00:01:40Z", "latest": "1970-01-01T00:02:00Z",
		"requests": 20000, "rate": 1000, "throughput": 999, "success": 1,
		"status_codes": {"200": 20000}
	}`)
	writeTestFile(t, filepath.Join(resultDir, "step-40000.json"), `{
		"latencies": {"50th": 1, "95th": 1, "99th": 1},
		"earliest": "1970-01-01T00:03:00Z", "latest": "1970-01-01T00:03:20Z",
		"requests": 600000, "rate": 30000, "throughput": 20000, "success": 0.6,
		"status_codes": {"200": 400000, "503": 200000}
	}`)
	// Only the second step has a 2xx report, as a run before the 2xx reports.
	writeTestFile(t, filepath.Join(resultDir, "step-40000-2xx.json"), `{
		"latencies": {"50th": 3000000, "95th": 7000000, "99th": 12000000},
		"requests": 400000, "success": 1,
		"status_codes": {"200": 400000}
	}`)
	writeTestFile(t, filepath.Join(resultDir, statsFile), strings.Join([]string{
		"101,xchat-loadtest-iam-1,900.00%",
		"106,xchat-loadtest-iam-1,300.00%",
		"110,xchat-loadtest-iam-1,100.00%",
		"110,xchat-loadtest-mysql-1,50.00%",
		"110,loadtest-vegeta,120.00%",
		"110,xchat-loadtest-issuer-1,1.00%",
		"130,xchat-loadtest-iam-1,900.00%",
	}, "\n"))

	results, err := loadResults(resultDir, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("want 2 steps, got %d", len(results))
	}

	first := results[0]
	if math.Abs(first.iamCores-2) > 1e-9 {
		t.Fatalf("IAM must average the samples at 106 and 110 to 2 cores, got %v", first.iamCores)
	}
	if math.Abs(first.mysqlCores-0.5) > 1e-9 || math.Abs(first.vegetaCores-1.2) > 1e-9 {
		t.Fatalf("MySQL or vegeta CPU is wrong: %v %v", first.mysqlCores, first.vegetaCores)
	}
	if math.Abs(first.mysqlQueryRate-1000) > 1e-9 {
		t.Fatalf("want 20000 questions in 20s = 1000 QPS, got %v", first.mysqlQueryRate)
	}
	if first.generatorLimits {
		t.Fatal("the first step reached its rate, so it must be valid")
	}

	// vegeta sent only 30000 of 40000 req/s, so the step does not measure IAM.
	if !results[1].generatorLimits {
		t.Fatal("the second step missed its rate, so it must not be valid")
	}

	var output bytes.Buffer
	writeTable(&output, "SCENARIO=A", results)
	if !strings.Contains(output.String(), "| 1000 | 999 | 100.0% | 2ms | 5ms | 9ms | - | - | 200:20000 | 2.00 | 0.50 | 1.20 | 1000 | yes |") {
		t.Fatalf("table row is wrong:\n%s", output.String())
	}
	if !strings.Contains(output.String(), "| 3ms | 12ms | 200:400000 503:200000 |") || !strings.Contains(output.String(), "no: vegeta limits") {
		t.Fatalf("second row is wrong:\n%s", output.String())
	}
}

func TestLoadResultsRejectsBadSuccessReport(t *testing.T) {
	resultDir := t.TempDir()
	writeTestFile(t, filepath.Join(resultDir, stepsFile), "1000,20000\n")
	writeTestFile(t, filepath.Join(resultDir, statsFile), "")
	writeTestFile(t, filepath.Join(resultDir, "step-1000.json"), `{"requests": 1}`)
	writeTestFile(t, filepath.Join(resultDir, "step-1000-2xx.json"), `{`)

	_, err := loadResults(resultDir, 4)
	if err == nil || !strings.Contains(err.Error(), "read the 2xx report of step 1000") {
		t.Fatalf("want an error for the 2xx report, got %v", err)
	}
}
