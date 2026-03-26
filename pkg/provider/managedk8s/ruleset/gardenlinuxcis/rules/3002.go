// SPDX-FileCopyrightText: 2025 SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"fmt"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/diki/pkg/kubernetes/pod"
	"github.com/gardener/diki/pkg/rule"
)

var (
	_ rule.Rule     = &Rule3002{}
	_ rule.Severity = &Rule3002{}
)

// Rule3002 checks that the auditd service is active and running.
type Rule3002 struct {
	Client  client.Client
	PodPool pod.PodPool
	Options *Options3002
}

func (r *Rule3002) ID() string {
	return "3002"
}

func (r *Rule3002) Name() string {
	return "Ensure auditd service is enabled and running"
}

func (r *Rule3002) Severity() rule.SeverityLevel {
	return rule.SeverityHigh
}

func (r *Rule3002) Run(ctx context.Context) (rule.RuleResult, error) {
	// Get targeted nodes from the pool
	nodeNames, err := r.PodPool.GetNodeNames(ctx)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(fmt.Sprintf("Failed to get target nodes: %s", err.Error()), rule.NewTarget())), nil
	}

	if len(nodeNames) == 0 {
		return rule.Result(r, rule.ErroredCheckResult("No allocatable nodes could be selected", rule.NewTarget())), nil
	}

	var checkResults []rule.CheckResult

	for _, nodeName := range nodeNames {
		target := rule.NewTarget("kind", "Node", "name", nodeName)

		// Execute command directly on the node via the pool
		output, err := r.PodPool.Execute(ctx, nodeName, "/bin/sh", `systemctl is-active auditd 2>/dev/null || echo "INACTIVE"`)
		if err != nil {
			checkResults = append(checkResults, rule.ErroredCheckResult(
				fmt.Sprintf("Failed to execute command: %s", err.Error()),
				target,
			))
			continue
		}

		output = strings.TrimSpace(output)

		if output == "active" {
			checkResults = append(checkResults, rule.PassedCheckResult(
				"auditd service is active and running",
				target.With("service", "auditd", "status", "active"),
			))
		} else {
			checkResults = append(checkResults, rule.FailedCheckResult(
				fmt.Sprintf("auditd service is not active (status: %s)", output),
				target.With("service", "auditd", "status", output),
			))
		}
	}

	return rule.Result(r, checkResults...), nil
}
