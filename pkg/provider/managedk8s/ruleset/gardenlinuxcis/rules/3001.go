// SPDX-FileCopyrightText: 2025 SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/diki/pkg/kubernetes/pod"
	"github.com/gardener/diki/pkg/rule"
)

var (
	_ rule.Rule     = &Rule3001{}
	_ rule.Severity = &Rule3001{}
)

// Rule3001 checks that SSH daemon configuration file has secure permissions.
type Rule3001 struct {
	Client  client.Client
	PodPool pod.PodPool
	Options *Options3001
}

func (r *Rule3001) ID() string {
	return "3001"
}

func (r *Rule3001) Name() string {
	return "Ensure SSH daemon configuration file permissions are 0600 or more restrictive"
}

func (r *Rule3001) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

func (r *Rule3001) Run(ctx context.Context) (rule.RuleResult, error) {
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
		output, err := r.PodPool.Execute(ctx, nodeName, "/bin/sh", `stat -c %a /etc/ssh/sshd_config 2>/dev/null || echo "FILE_NOT_FOUND"`)
		if err != nil {
			checkResults = append(checkResults, rule.ErroredCheckResult(
				fmt.Sprintf("Failed to execute command: %s", err.Error()),
				target,
			))
			continue
		}

		output = strings.TrimSpace(output)

		if output == "FILE_NOT_FOUND" {
			checkResults = append(checkResults, rule.FailedCheckResult(
				"SSH daemon configuration file not found",
				target.With("file", "/etc/ssh/sshd_config"),
			))
			continue
		}

		// Parse permissions
		perms, err := strconv.ParseInt(output, 8, 32)
		if err != nil {
			checkResults = append(checkResults, rule.ErroredCheckResult(
				fmt.Sprintf("Failed to parse file permissions '%s': %s", output, err.Error()),
				target.With("file", "/etc/ssh/sshd_config"),
			))
			continue
		}

		// Check if permissions are 0600 or more restrictive
		// More restrictive means fewer permission bits set
		if perms <= 0600 {
			checkResults = append(checkResults, rule.PassedCheckResult(
				fmt.Sprintf("SSH daemon configuration file has secure permissions: %04o", perms),
				target.With("file", "/etc/ssh/sshd_config", "permissions", fmt.Sprintf("%04o", perms)),
			))
		} else {
			checkResults = append(checkResults, rule.FailedCheckResult(
				fmt.Sprintf("SSH daemon configuration file has insecure permissions: %04o (expected: 0600 or more restrictive)", perms),
				target.With("file", "/etc/ssh/sshd_config", "permissions", fmt.Sprintf("%04o", perms)),
			))
		}
	}

	return rule.Result(r, checkResults...), nil
}
