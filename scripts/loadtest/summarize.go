/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	stepsFile = "steps.csv"
	statsFile = "stats.csv"

	// The CPU average of a step skips its first seconds, because the
	// connections and the caches are not warm yet.
	statsWarmup = 5 * time.Second

	// A step is valid only if vegeta sends almost the target rate and has
	// free CPU. Otherwise vegeta, not IAM, limits the result.
	minRateRatio   = 0.98
	maxVegetaUsage = 0.8
)

// vegetaReport has the fields of `vegeta report -type=json` that the table
// uses. Durations are in nanoseconds.
type vegetaReport struct {
	Latencies struct {
		P50 int64 `json:"50th"`
		P95 int64 `json:"95th"`
		P99 int64 `json:"99th"`
	} `json:"latencies"`
	Earliest    time.Time      `json:"earliest"`
	Latest      time.Time      `json:"latest"`
	Requests    int64          `json:"requests"`
	Rate        float64        `json:"rate"`
	Throughput  float64        `json:"throughput"`
	Success     float64        `json:"success"`
	StatusCodes map[string]int `json:"status_codes"`
	Errors      []string       `json:"errors"`
}

// cpuSample is one line of stats.csv.
type cpuSample struct {
	at        time.Time
	container string
	cores     float64
}

// stepResult is one row of the table.
type stepResult struct {
	targetRate int
	report     vegetaReport
	// successReport has only the 2xx responses. Above the capacity of IAM, a
	// fast 503 lowers the latency of the full report, so the table shows the
	// latency of the 2xx responses too. It is nil for a run without the file.
	successReport   *vegetaReport
	mysqlQuestions  int64
	iamCores        float64
	mysqlCores      float64
	vegetaCores     float64
	hasCPUSamples   bool
	mysqlQueryRate  float64
	generatorLimits bool
}

// runSummarize prints a Markdown table of one scenario run.
func runSummarize(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("summarize", flag.ContinueOnError)
	resultDir := flags.String("dir", "", "result directory of one scenario run")
	vegetaCPUs := flags.Float64("vegeta-cpus", 4, "CPU limit of the vegeta container")
	err := flags.Parse(args)
	if err != nil {
		return err
	}
	if *resultDir == "" {
		return errors.New("-dir is required")
	}

	results, err := loadResults(*resultDir, *vegetaCPUs)
	if err != nil {
		return err
	}
	scenario, err := os.ReadFile(filepath.Join(*resultDir, "scenario.env"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	writeTable(stdout, strings.TrimSpace(string(scenario)), results)
	return nil
}

// loadResults reads the vegeta report of each step in steps.csv and joins it
// with the CPU samples of the step.
func loadResults(resultDir string, vegetaCPUs float64) ([]stepResult, error) {
	steps, err := readSteps(filepath.Join(resultDir, stepsFile))
	if err != nil {
		return nil, err
	}
	samples, err := readCPUSamples(filepath.Join(resultDir, statsFile))
	if err != nil {
		return nil, err
	}

	results := make([]stepResult, 0, len(steps))
	for _, step := range steps {
		report, err := readReport(filepath.Join(resultDir, fmt.Sprintf("step-%d.json", step.targetRate)))
		if err != nil {
			return nil, fmt.Errorf("read the report of step %d: %w", step.targetRate, err)
		}
		successReport, err := readReport(filepath.Join(resultDir, fmt.Sprintf("step-%d-2xx.json", step.targetRate)))
		switch {
		case err == nil:
			step.successReport = &successReport
		case !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("read the 2xx report of step %d: %w", step.targetRate, err)
		}

		step.report = report
		applyCPUSamples(&step, samples)
		duration := report.Latest.Sub(report.Earliest).Seconds()
		if duration > 0 {
			step.mysqlQueryRate = float64(step.mysqlQuestions) / duration
		}
		step.generatorLimits = report.Rate < minRateRatio*float64(step.targetRate) ||
			(step.hasCPUSamples && step.vegetaCores > maxVegetaUsage*vegetaCPUs)
		results = append(results, step)
	}
	return results, nil
}

// readReport reads one `vegeta report -type=json` file.
func readReport(path string) (vegetaReport, error) {
	var report vegetaReport
	content, err := os.ReadFile(path)
	if err != nil {
		return vegetaReport{}, err
	}
	err = json.Unmarshal(content, &report)
	if err != nil {
		return vegetaReport{}, err
	}
	return report, nil
}

// applyCPUSamples sets the average CPU of each container in the window of the
// step. The window starts statsWarmup after the first request.
func applyCPUSamples(step *stepResult, samples []cpuSample) {
	windowStart := step.report.Earliest.Add(statsWarmup)
	windowEnd := step.report.Latest
	sumByRole := make(map[string]float64)
	countByRole := make(map[string]int)
	for _, sample := range samples {
		if sample.at.Before(windowStart) || sample.at.After(windowEnd) {
			continue
		}
		role := containerRole(sample.container)
		if role == "" {
			continue
		}
		sumByRole[role] += sample.cores
		countByRole[role]++
	}

	average := func(role string) float64 {
		count, exists := countByRole[role]
		if !exists || count == 0 {
			return 0
		}
		return sumByRole[role] / float64(count)
	}
	step.iamCores = average("iam")
	step.mysqlCores = average("mysql")
	step.vegetaCores = average("vegeta")
	step.hasCPUSamples = len(countByRole) > 0
}

// containerRole maps a container name of compose.yaml and run.sh to its role.
func containerRole(name string) string {
	switch {
	case strings.Contains(name, "vegeta"):
		return "vegeta"
	case strings.Contains(name, "-iam-"):
		return "iam"
	case strings.Contains(name, "-mysql-"):
		return "mysql"
	default:
		return ""
	}
}

// readSteps reads steps.csv. Each line is "target rate,MySQL questions".
func readSteps(path string) ([]stepResult, error) {
	records, err := readCSV(path)
	if err != nil {
		return nil, err
	}

	steps := make([]stepResult, 0, len(records))
	for _, record := range records {
		if len(record) != 2 {
			return nil, fmt.Errorf("%s: want 2 fields, got %q", path, record)
		}
		targetRate, err := strconv.Atoi(record[0])
		if err != nil {
			return nil, fmt.Errorf("%s: target rate: %w", path, err)
		}
		questions, err := strconv.ParseInt(record[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s: questions: %w", path, err)
		}
		steps = append(steps, stepResult{
			targetRate:     targetRate,
			mysqlQuestions: questions,
		})
	}
	return steps, nil
}

// readCPUSamples reads stats.csv. Each line is "Unix seconds,container
// name,CPU percent" from docker stats. 100% is one CPU.
func readCPUSamples(path string) ([]cpuSample, error) {
	records, err := readCSV(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	samples := make([]cpuSample, 0, len(records))
	for _, record := range records {
		if len(record) != 3 {
			continue
		}
		seconds, err := strconv.ParseInt(record[0], 10, 64)
		if err != nil {
			continue
		}
		percent, err := strconv.ParseFloat(strings.TrimSuffix(record[2], "%"), 64)
		if err != nil {
			continue
		}
		samples = append(samples, cpuSample{
			at:        time.Unix(seconds, 0),
			container: record[1],
			cores:     percent / 100,
		})
	}
	return samples, nil
}

func readCSV(path string) ([][]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	reader := csv.NewReader(bufio.NewReader(file))
	reader.FieldsPerRecord = -1
	return reader.ReadAll()
}

func writeTable(output io.Writer, scenario string, results []stepResult) {
	if scenario != "" {
		_, _ = fmt.Fprintf(output, "```\n%s\n```\n\n", scenario)
	}
	_, _ = fmt.Fprintln(output, "| Target req/s | 2xx req/s | Success | p50 | p95 | p99 | 2xx p50 | 2xx p99 | Status codes | IAM CPU | MySQL CPU | vegeta CPU | MySQL QPS | Valid |")
	_, _ = fmt.Fprintln(output, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
	for _, result := range results {
		valid := "yes"
		if result.generatorLimits {
			valid = "no: vegeta limits"
		}
		successP50, successP99 := "-", "-"
		if result.successReport != nil {
			successP50 = formatLatency(result.successReport.Latencies.P50)
			successP99 = formatLatency(result.successReport.Latencies.P99)
		}
		_, _ = fmt.Fprintf(output, "| %d | %.0f | %.1f%% | %s | %s | %s | %s | %s | %s | %s | %s | %s | %.0f | %s |\n",
			result.targetRate,
			result.report.Throughput,
			result.report.Success*100,
			formatLatency(result.report.Latencies.P50),
			formatLatency(result.report.Latencies.P95),
			formatLatency(result.report.Latencies.P99),
			successP50,
			successP99,
			formatStatusCodes(result.report.StatusCodes),
			formatCores(result.iamCores, result.hasCPUSamples),
			formatCores(result.mysqlCores, result.hasCPUSamples),
			formatCores(result.vegetaCores, result.hasCPUSamples),
			result.mysqlQueryRate,
			valid,
		)
	}

	for _, result := range results {
		if len(result.report.Errors) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(output, "\nErrors at %d req/s:\n", result.targetRate)
		for _, message := range result.report.Errors[:min(len(result.report.Errors), 5)] {
			_, _ = fmt.Fprintf(output, "- %s\n", message)
		}
	}
}

func formatLatency(nanoseconds int64) string {
	return time.Duration(nanoseconds).Round(10 * time.Microsecond).String()
}

func formatCores(cores float64, hasSamples bool) string {
	if !hasSamples {
		return "-"
	}
	return strconv.FormatFloat(cores, 'f', 2, 64)
}

// formatStatusCodes gives the codes in order, for example "200:9000 429:12".
// vegeta uses code 0 for a request without a response.
func formatStatusCodes(countByCode map[string]int) string {
	codes := make([]string, 0, len(countByCode))
	for code := range countByCode {
		codes = append(codes, code)
	}
	sort.Strings(codes)

	parts := make([]string, 0, len(codes))
	for _, code := range codes {
		parts = append(parts, code+":"+strconv.Itoa(countByCode[code]))
	}
	return strings.Join(parts, " ")
}
