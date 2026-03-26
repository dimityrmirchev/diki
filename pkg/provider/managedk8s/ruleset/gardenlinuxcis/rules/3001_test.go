// SPDX-FileCopyrightText: 2025 SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"errors"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/gardener/diki/pkg/provider/managedk8s/ruleset/gardenlinuxcis/rules"
	"github.com/gardener/diki/pkg/rule"
)

var _ = Describe("#3001", func() {
	var (
		fakeClient client.Client
		ctx        = context.TODO()
	)

	BeforeEach(func() {
		fakeClient = fakeclient.NewClientBuilder().Build()
	})

	It("should return error when GetNodeNames fails", func() {
		expectedErr := errors.New("failed to get nodes")
		fakePodPool := NewFakePodPool(nil, nil).WithGetNodeNamesError(expectedErr)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.ErroredCheckResult("Failed to get target nodes: failed to get nodes", rule.NewTarget()),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})

	It("should return error when no nodes are allocatable", func() {
		fakePodPool := NewFakePodPool([]string{}, nil)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.ErroredCheckResult("No allocatable nodes could be selected", rule.NewTarget()),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})

	It("should pass when SSH config has secure permissions (0600)", func() {
		nodeNames := []string{"node1", "node2"}
		executeResponses := map[string][]ExecuteResponse{
			"node1": {
				{Output: "600", Error: nil},
			},
			"node2": {
				{Output: "600", Error: nil},
			},
		}
		fakePodPool := NewFakePodPool(nodeNames, executeResponses)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.PassedCheckResult("SSH daemon configuration file has secure permissions: 0600", rule.NewTarget("kind", "Node", "name", "node1", "file", "/etc/ssh/sshd_config", "permissions", "0600")),
			rule.PassedCheckResult("SSH daemon configuration file has secure permissions: 0600", rule.NewTarget("kind", "Node", "name", "node2", "file", "/etc/ssh/sshd_config", "permissions", "0600")),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})

	It("should pass when SSH config has more restrictive permissions (0400)", func() {
		nodeNames := []string{"node1"}
		executeResponses := map[string][]ExecuteResponse{
			"node1": {
				{Output: "400", Error: nil},
			},
		}
		fakePodPool := NewFakePodPool(nodeNames, executeResponses)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.PassedCheckResult("SSH daemon configuration file has secure permissions: 0400", rule.NewTarget("kind", "Node", "name", "node1", "file", "/etc/ssh/sshd_config", "permissions", "0400")),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})

	It("should fail when SSH config has insecure permissions (0644)", func() {
		nodeNames := []string{"node1", "node2"}
		executeResponses := map[string][]ExecuteResponse{
			"node1": {
				{Output: "644", Error: nil},
			},
			"node2": {
				{Output: "0755", Error: nil},
			},
		}
		fakePodPool := NewFakePodPool(nodeNames, executeResponses)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.FailedCheckResult("SSH daemon configuration file has insecure permissions: 0644 (expected: 0600 or more restrictive)", rule.NewTarget("kind", "Node", "name", "node1", "file", "/etc/ssh/sshd_config", "permissions", "0644")),
			rule.FailedCheckResult("SSH daemon configuration file has insecure permissions: 0755 (expected: 0600 or more restrictive)", rule.NewTarget("kind", "Node", "name", "node2", "file", "/etc/ssh/sshd_config", "permissions", "0755")),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})

	It("should fail when SSH config file is not found", func() {
		nodeNames := []string{"node1"}
		executeResponses := map[string][]ExecuteResponse{
			"node1": {
				{Output: "FILE_NOT_FOUND", Error: nil},
			},
		}
		fakePodPool := NewFakePodPool(nodeNames, executeResponses)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.FailedCheckResult("SSH daemon configuration file not found", rule.NewTarget("kind", "Node", "name", "node1", "file", "/etc/ssh/sshd_config")),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})

	It("should return error when command execution fails", func() {
		nodeNames := []string{"node1"}
		executeResponses := map[string][]ExecuteResponse{
			"node1": {
				{Output: "", Error: errors.New("pod execution failed")},
			},
		}
		fakePodPool := NewFakePodPool(nodeNames, executeResponses)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.ErroredCheckResult("Failed to execute command: pod execution failed", rule.NewTarget("kind", "Node", "name", "node1")),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})

	It("should return error when permissions cannot be parsed", func() {
		nodeNames := []string{"node1"}
		executeResponses := map[string][]ExecuteResponse{
			"node1": {
				{Output: "invalid-perms", Error: nil},
			},
		}
		fakePodPool := NewFakePodPool(nodeNames, executeResponses)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		Expect(ruleResult.CheckResults).To(HaveLen(1))
		Expect(ruleResult.CheckResults[0].Status).To(Equal(rule.Errored))
		Expect(ruleResult.CheckResults[0].Message).To(ContainSubstring("Failed to parse file permissions"))
		Expect(ruleResult.CheckResults[0].Target).To(Equal(rule.NewTarget("kind", "Node", "name", "node1", "file", "/etc/ssh/sshd_config")))
	})

	It("should handle mixed results across multiple nodes", func() {
		nodeNames := []string{"node1", "node2", "node3", "node4"}
		executeResponses := map[string][]ExecuteResponse{
			"node1": {
				{Output: "600", Error: nil}, // Pass
			},
			"node2": {
				{Output: "644", Error: nil}, // Fail
			},
			"node3": {
				{Output: "FILE_NOT_FOUND", Error: nil}, // Fail - not found
			},
			"node4": {
				{Output: "", Error: errors.New("execution error")}, // Error
			},
		}
		fakePodPool := NewFakePodPool(nodeNames, executeResponses)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.PassedCheckResult("SSH daemon configuration file has secure permissions: 0600", rule.NewTarget("kind", "Node", "name", "node1", "file", "/etc/ssh/sshd_config", "permissions", "0600")),
			rule.FailedCheckResult("SSH daemon configuration file has insecure permissions: 0644 (expected: 0600 or more restrictive)", rule.NewTarget("kind", "Node", "name", "node2", "file", "/etc/ssh/sshd_config", "permissions", "0644")),
			rule.FailedCheckResult("SSH daemon configuration file not found", rule.NewTarget("kind", "Node", "name", "node3", "file", "/etc/ssh/sshd_config")),
			rule.ErroredCheckResult("Failed to execute command: execution error", rule.NewTarget("kind", "Node", "name", "node4")),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})

	It("should handle permissions with leading zeros correctly", func() {
		nodeNames := []string{"node1", "node2"}
		executeResponses := map[string][]ExecuteResponse{
			"node1": {
				{Output: "0600", Error: nil}, // Pass
			},
			"node2": {
				{Output: "0400", Error: nil}, // Pass
			},
		}
		fakePodPool := NewFakePodPool(nodeNames, executeResponses)

		r := &rules.Rule3001{
			Client:  fakeClient,
			PodPool: fakePodPool,
			Options: &rules.Options3001{},
		}

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())

		expectedCheckResults := []rule.CheckResult{
			rule.PassedCheckResult("SSH daemon configuration file has secure permissions: 0600", rule.NewTarget("kind", "Node", "name", "node1", "file", "/etc/ssh/sshd_config", "permissions", "0600")),
			rule.PassedCheckResult("SSH daemon configuration file has secure permissions: 0400", rule.NewTarget("kind", "Node", "name", "node2", "file", "/etc/ssh/sshd_config", "permissions", "0400")),
		}

		Expect(ruleResult.CheckResults).To(Equal(expectedCheckResults))
	})
})
