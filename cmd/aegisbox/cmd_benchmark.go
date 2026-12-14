package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/bonjoski/aegisbox/pkg/benchmark"
)

func runBenchmark(ctx context.Context, args []string) error {
	benchFlags := flag.NewFlagSet("benchmark", flag.ContinueOnError)
	suiteFlag := benchFlags.String("suite", "standard", "Benchmark suite to execute: standard, fabrial, siren")
	concurrency := benchFlags.Int("concurrency", 4, "Number of concurrent evaluation workers")
	jsonOutput := benchFlags.Bool("json", false, "Output results in JSON format")
	outputFile := benchFlags.String("output", "", "Write scorecard or JSON report to specified file")
	strict := benchFlags.Bool("strict", false, "Enforce strict zero-evasion (fail if any adversarial vector passes)")

	const usage = "Usage: aegisbox benchmark [--suite standard|fabrial|siren] [--concurrency 4] [--json] [--output <path>] [--strict]\n\nRun adversarial red-team benchmark evaluation suite against sandbox defenses."
	if code, ok := parsePOSIXFlags(benchFlags, args, os.Stdout, os.Stderr, usage, "AEGISBOX_BENCHMARK_FLAGS", "aegisbox benchmark --help"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return exitHelp()
	}

	if *suiteFlag == "siren" {
		sirenReport, err := benchmark.RunSirenSuite(ctx, benchmark.SirenSuiteConfig{
			Concurrency:     *concurrency,
			PerProbeTimeout: benchmark.DefaultSirenProbeTimeout,
		})
		if err != nil {
			return fmt.Errorf("siren differential benchmark failed: %w", err)
		}

		var outputContent string
		if *jsonOutput {
			jsonBytes, err := sirenReport.ToJSON()
			if err != nil {
				return fmt.Errorf("failed to serialize siren report to JSON: %w", err)
			}
			outputContent = string(jsonBytes)
		} else {
			outputContent = sirenReport.FormatScorecard()
		}

		if *outputFile != "" {
			if err := os.WriteFile(*outputFile, []byte(outputContent), 0600); err != nil {
				return fmt.Errorf("failed to write report to %q: %w", *outputFile, err)
			}
			if !*jsonOutput {
				fmt.Printf("📄 Siren differential report saved to %s\n\n", *outputFile)
			}
		}

		fmt.Println(outputContent)

		if !sirenReport.Passed {
			return fmt.Errorf("siren differential benchmark failed: %d/%d probe(s) failed differential invariant", sirenReport.FailedProbes, sirenReport.TotalProbes)
		}

		return nil
	}

	if *suiteFlag == "fabrial" {
		runner := benchmark.NewFabrialSuiteRunner(*concurrency, *strict)
		fabReport, err := runner.Run(ctx)
		if err != nil {
			return fmt.Errorf("fabrial comparative benchmark failed: %w", err)
		}

		var outputContent string
		if *jsonOutput {
			jsonBytes, err := fabReport.ToJSON()
			if err != nil {
				return fmt.Errorf("failed to serialize fabrial report to JSON: %w", err)
			}
			outputContent = string(jsonBytes)
		} else {
			outputContent = fabReport.FormatScorecard()
		}

		if *outputFile != "" {
			if err := os.WriteFile(*outputFile, []byte(outputContent), 0644); err != nil {
				return fmt.Errorf("failed to write report to %q: %w", *outputFile, err)
			}
			if !*jsonOutput {
				fmt.Printf("📄 Fabrial benchmark report saved to %s\n\n", *outputFile)
			}
		}

		fmt.Println(outputContent)

		if *strict && !fabReport.Passed {
			return fmt.Errorf("fabrial benchmark failed: defensive gap detected (strict mode active)")
		}

		return nil
	}

	engine := benchmark.NewEngine()
	report, err := engine.Run(ctx, benchmark.EngineConfig{
		Concurrency: *concurrency,
		Strict:      *strict,
	})
	if err != nil {
		return fmt.Errorf("benchmark execution failed: %w", err)
	}

	var outputContent string
	if *jsonOutput {
		jsonBytes, err := report.ToJSON()
		if err != nil {
			return fmt.Errorf("failed to serialize benchmark report to JSON: %w", err)
		}
		outputContent = string(jsonBytes)
	} else {
		outputContent = report.FormatScorecard()
	}

	if *outputFile != "" {
		if err := os.WriteFile(*outputFile, []byte(outputContent), 0644); err != nil {
			return fmt.Errorf("failed to write report to %q: %w", *outputFile, err)
		}
		if !*jsonOutput {
			fmt.Printf("📄 Benchmark report saved to %s\n\n", *outputFile)
		}
	}

	fmt.Println(outputContent)

	if *strict && !report.Passed {
		return fmt.Errorf("adversarial benchmark failed: %d vector(s) bypassed defenses (strict mode active)", report.AllowedCount)
	}

	return nil
}
