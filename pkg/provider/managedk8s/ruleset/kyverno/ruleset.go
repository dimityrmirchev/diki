// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package kyverno

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"

	reportsv1alpha1 "github.com/openreports/reports-api/apis/openreports.io/v1alpha1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/gardener/diki/pkg/config"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/ruleset"
)

const (
	// RulesetID is a constant containing the id of the Kyverno Ruleset.
	RulesetID = "kyverno"
	// RulesetName is a constant containing the user-friendly name of the Kyverno ruleset.
	RulesetName = "Kyverno Ruleset"
)

var (
	_ ruleset.Ruleset = &Ruleset{}
	// SupportedVersions is a list of available versions for the Kyverno Ruleset.
	// Versions are sorted from newest to oldest.
	SupportedVersions = []string{"alpha"}
)

// Ruleset implements Gardelinux ruleset.
type Ruleset struct {
	version string
	Config  *rest.Config
	Client  client.Client
	logger  *slog.Logger
	args    Args
}

// Args are Ruleset specific arguments.
type Args struct {
	PoliciesDir *string `json:"policiesDir" yaml:"policiesDir"`
}

// ID returns the id of the Ruleset.
func (r *Ruleset) ID() string {
	return RulesetID
}

// Name returns the name of the Ruleset.
func (r *Ruleset) Name() string {
	return RulesetName
}

// Version returns the version of the Ruleset.
func (r *Ruleset) Version() string {
	return r.version
}

// New creates a new Ruleset.
func New(options ...CreateOption) (*Ruleset, error) {
	r := &Ruleset{}

	for _, o := range options {
		o(r)
	}

	return r, nil
}

// FromGenericConfig creates a Ruleset from a RulesetConfig
func FromGenericConfig(rulesetConfig config.RulesetConfig, managedConfig *rest.Config, _ *field.Path) (*Ruleset, error) {
	rulesetArgsByte, err := json.Marshal(rulesetConfig.Args)
	if err != nil {
		return nil, err
	}

	var rulesetArgs Args
	if err := json.Unmarshal(rulesetArgsByte, &rulesetArgs); err != nil {
		return nil, err
	}

	ruleset, err := New(
		WithVersion(rulesetConfig.Version),
		WithConfig(managedConfig),
		WithArgs(rulesetArgs),
	)
	if err != nil {
		return nil, err
	}
	return ruleset, nil
}

// Run executes the kyverno apply command and collects the policy report results.
func (r *Ruleset) Run(ctx context.Context) (ruleset.RulesetResult, error) {
	if r.args.PoliciesDir == nil || *r.args.PoliciesDir == "" {
		return ruleset.RulesetResult{}, fmt.Errorf("policiesDir argument is required")
	}

	policyDir := *r.args.PoliciesDir

	// Build the kyverno command: kyverno apply {policyDir} --cluster --policy-report
	// TODO: Consider running kyverno from path or using a library if available so we do not rely on binary being present in PATH
	cmd := exec.CommandContext(ctx, "kyverno", "apply", policyDir, "--cluster", "--policy-report")

	r.Logger().Info("Executing kyverno command", "command", cmd.String())

	// Execute the command and capture stdout and stderr separately
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		// The kyverno cli returns a non-zero exit code if any policy violations are found.
		// This is not ideal as the program does not actually error.
		// We want to process the output always, unless there is a failure executing the command itself.
		// TODO: Consider opening an issue in the kyverno project to improve this behavior.
		r.logger.Error("Kyverno errored during command execution", "err", err, "stderr", stderr.String())
	}

	ruleResults, err := r.parsePolicyReport(stdout.Bytes())
	if err != nil {
		return ruleset.RulesetResult{}, fmt.Errorf("failed to parse policy report: %w", err)
	}

	return ruleset.RulesetResult{
		RulesetID:      RulesetID,
		RulesetVersion: r.version,
		RulesetName:    RulesetName,
		RuleResults:    ruleResults,
	}, nil
}

// parsePolicyReport parses the policy report from the output of the kyverno command.
func (r *Ruleset) parsePolicyReport(output []byte) ([]rule.RuleResult, error) {
	// Extract the ClusterReport YAML from the output
	// The output contains generation messages followed by the ClusterReport
	// TODO: Improve parsing/open an upstream issue in kyverno to output only the report
	outputStr := string(output)
	yamlStart := strings.Index(outputStr, "apiVersion: openreports.io/v1alpha1")
	if yamlStart == -1 {
		return nil, errors.New("could not find ClusterReport in output")
	}

	yamlContent := outputStr[yamlStart:]

	var clusterReport reportsv1alpha1.ClusterReport
	if err := yaml.Unmarshal([]byte(yamlContent), &clusterReport); err != nil {
		return nil, fmt.Errorf("failed to unmarshal cluster report: %w", err)
	}

	policyResults := make(map[string][]reportsv1alpha1.ReportResult)
	for _, result := range clusterReport.Results {
		policyResults[result.Policy] = append(policyResults[result.Policy], result)
	}

	var ruleResults []rule.RuleResult
	for policyName, results := range policyResults {
		checkResults := make([]rule.CheckResult, 0, len(results))
		for _, result := range results {
			status := convertKyvernoStatus(string(result.Result))
			message := cmp.Or(result.Description, "rule: "+result.Rule)

			if len(result.Subjects) == 0 {
				checkResults = append(checkResults, rule.CheckResult{
					Status:  status,
					Message: message,
				})
			} else {
				for _, s := range result.Subjects {
					target := rule.Target{
						"kind":       s.Kind,
						"name":       s.Name,
						"namespace":  s.Namespace,
						"apiVersion": s.APIVersion,
					}
					checkResults = append(checkResults, rule.CheckResult{
						Status:  status,
						Message: message,
						Target:  target,
					})
				}
			}
		}

		severity := rule.SeverityMedium
		if len(results) > 0 && results[0].Severity != "" {
			severity = convertKyvernoSeverity(string(results[0].Severity))
		}

		ruleResults = append(ruleResults, rule.RuleResult{
			RuleID:       policyName,
			RuleName:     policyName,
			Severity:     severity,
			CheckResults: checkResults,
		})
	}

	return ruleResults, nil
}

// convertKyvernoStatus converts Kyverno result status to diki status
func convertKyvernoStatus(kyvernoStatus string) rule.Status {
	switch kyvernoStatus {
	case "pass":
		return rule.Passed
	case "fail":
		return rule.Failed
	case "warn":
		return rule.Warning
	case "error":
		return rule.Errored
	case "skip":
		return rule.Skipped
	default:
		return rule.Warning
	}
}

// convertKyvernoSeverity converts Kyverno severity to diki severity
func convertKyvernoSeverity(kyvernoSeverity string) rule.SeverityLevel {
	switch kyvernoSeverity {
	case "critical", "high":
		return rule.SeverityHigh
	case "medium":
		return rule.SeverityMedium
	case "low", "info":
		return rule.SeverityLow
	default:
		return rule.SeverityMedium
	}
}

// RunRule currently is not able to run a specific rule, since the implementation of the check is maintained externally
func (r *Ruleset) RunRule(_ context.Context, _ string) (rule.RuleResult, error) {
	return rule.RuleResult{}, fmt.Errorf("ruleset gardenlinux does not support running rules individually")
}

// Logger returns the Ruleset's logger.
// If not set it set it to slog.Default().With("ruleset", r.ID(), "version", r.Version() then return it.
func (r *Ruleset) Logger() *slog.Logger {
	if r.logger == nil {
		r.logger = slog.Default().With("ruleset", r.ID(), "version", r.Version())
	}
	return r.logger
}
