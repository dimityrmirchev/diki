// SPDX-FileCopyrightText: 2025 SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"fmt"
)

// FakePodPool is a fake implementation of pod.PodPool for testing.
type FakePodPool struct {
	nodeNames        []string
	getNodeNamesErr  error
	executeResponses map[string][]ExecuteResponse // map[nodeName][]responses
	executeIndex     map[string]int               // map[nodeName]currentIndex
	cleanupErr       error
}

// ExecuteResponse represents a single Execute call response.
type ExecuteResponse struct {
	Output string
	Error  error
}

// NewFakePodPool creates a new FakePodPool with the given node names.
func NewFakePodPool(nodeNames []string, executeResponses map[string][]ExecuteResponse) *FakePodPool {
	return &FakePodPool{
		nodeNames:        nodeNames,
		executeResponses: executeResponses,
		executeIndex:     make(map[string]int),
	}
}

// Execute returns the next pre-configured response for the given node.
func (f *FakePodPool) Execute(ctx context.Context, nodeName, command, commandArg string) (string, error) {
	responses, ok := f.executeResponses[nodeName]
	if !ok {
		return "", fmt.Errorf("no execute responses configured for node %s", nodeName)
	}

	idx := f.executeIndex[nodeName]
	if idx >= len(responses) {
		return "", fmt.Errorf("no more execute responses available for node %s", nodeName)
	}

	response := responses[idx]
	f.executeIndex[nodeName]++
	return response.Output, response.Error
}

// GetNodeNames returns the pre-configured node names.
func (f *FakePodPool) GetNodeNames(ctx context.Context) ([]string, error) {
	if f.getNodeNamesErr != nil {
		return nil, f.getNodeNamesErr
	}
	return f.nodeNames, nil
}

// Cleanup returns the pre-configured cleanup error.
func (f *FakePodPool) Cleanup(ctx context.Context) error {
	return f.cleanupErr
}

// WithGetNodeNamesError sets an error to be returned by GetNodeNames.
func (f *FakePodPool) WithGetNodeNamesError(err error) *FakePodPool {
	f.getNodeNamesErr = err
	return f
}

// WithCleanupError sets an error to be returned by Cleanup.
func (f *FakePodPool) WithCleanupError(err error) *FakePodPool {
	f.cleanupErr = err
	return f
}
