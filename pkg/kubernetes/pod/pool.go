// SPDX-FileCopyrightText: 2025 SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package pod

import (
	"context"
	"errors"
	"fmt"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/component-base/version"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/diki/imagevector"
	"github.com/gardener/diki/pkg/internal/stringgen"
	"github.com/gardener/diki/pkg/shared/images"
)

// PodPool manages a pool of pods for executing commands across multiple nodes.
type PodPool interface {
	// Execute runs a command on the specified node, creating the pod if necessary.
	// The underlying executor is locked during command execution.
	Execute(ctx context.Context, nodeName, command, commandArg string) (string, error)
	// GetNodeNames returns all node names that are targeted by the pool.
	// Returns an error if node selection fails.
	GetNodeNames(ctx context.Context) ([]string, error)
	// Cleanup deletes all pods managed by this pool.
	Cleanup(ctx context.Context) error
}

// NodeSelectorFunc is a function that selects and returns target nodes.
// It is called lazily on first access to GetNodeNames().
type NodeSelectorFunc func(ctx context.Context) ([]corev1.Node, error)

// NodePodPool implements PodPool for managing one pod per node.
type NodePodPool struct {
	client              client.Client
	config              *rest.Config
	podContext          PodContext
	additionalPodLabels map[string]string
	mu                  sync.Mutex
	executors           map[string]PodExecutor
	executorMutexes     map[string]*sync.Mutex
	createdPods         map[string]podInfo
	targetedNodes       []corev1.Node
	nodeSelector        NodeSelectorFunc
	initNodesOnce       sync.Once
	initNodesErr        error
	namespace           string
	imageName           string
	instanceID          string
}

type podInfo struct {
	name      string
	namespace string
}

// NodePodPoolOption is a function that configures a NodePodPool.
type NodePodPoolOption func(*NodePodPool)

// WithNamespace sets the namespace for pods in the pool.
func WithNamespace(namespace string) NodePodPoolOption {
	return func(p *NodePodPool) {
		p.namespace = namespace
	}
}

// WithInstanceID sets the instance ID label for pods in the pool.
func WithInstanceID(instanceID string) NodePodPoolOption {
	return func(p *NodePodPool) {
		p.instanceID = instanceID
	}
}

// WithNodeSelector sets a custom function for selecting nodes during lazy initialization.
// The function will be called on first access to GetNodeNames().
// If not set, GetNodeNames() will return an empty list.
func WithNodeSelector(selector NodeSelectorFunc) NodePodPoolOption {
	return func(p *NodePodPool) {
		p.nodeSelector = selector
	}
}

// NewNodePodPool creates a new NodePodPool for the given nodes.
func NewNodePodPool(client client.Client, config *rest.Config, additionalPodLabels map[string]string, opts ...NodePodPoolOption) (*NodePodPool, error) {
	podContext, err := NewSimplePodContext(client, config, additionalPodLabels)
	if err != nil {
		return nil, err
	}

	image, err := imagevector.ImageVector().FindImage(images.DikiOpsImageName)
	if err != nil {
		return nil, fmt.Errorf("failed to find image version for %s: %w", images.DikiOpsImageName, err)
	}
	image.WithOptionalTag(version.Get().GitVersion)

	pool := &NodePodPool{
		client:              client,
		config:              config,
		podContext:          podContext,
		additionalPodLabels: additionalPodLabels,
		executors:           make(map[string]PodExecutor),
		executorMutexes:     make(map[string]*sync.Mutex),
		createdPods:         make(map[string]podInfo),
		namespace:           "kube-system",
		imageName:           image.String(),
	}

	for _, opt := range opts {
		opt(pool)
	}

	return pool, nil
}

// Execute runs a command on the specified node, creating the pod if necessary.
// The underlying executor is locked during command execution to ensure thread safety.
func (p *NodePodPool) Execute(ctx context.Context, nodeName, command, commandArg string) (string, error) {
	// Get or create the executor for this node
	executor, err := p.getOrCreateExecutor(ctx, nodeName)
	if err != nil {
		return "", err
	}

	// Get the mutex for this executor
	executorMutex := p.getExecutorMutex(nodeName)

	// Lock the executor during command execution
	executorMutex.Lock()
	defer executorMutex.Unlock()

	// Execute the command
	return executor.Execute(ctx, command, commandArg)
}

// getOrCreateExecutor returns a PodExecutor for the given node, creating it if necessary.
func (p *NodePodPool) getOrCreateExecutor(ctx context.Context, nodeName string) (PodExecutor, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Check if executor already exists
	if executor, exists := p.executors[nodeName]; exists {
		return executor, nil
	}

	// Create new pod for this node
	podName := fmt.Sprintf("diki-pool-%s", stringgen.Default().Generate(10))
	additionalLabels := map[string]string{
		"diki.gardener.cloud/role": "pool-executor",
	}
	if p.instanceID != "" {
		additionalLabels[LabelInstanceID] = p.instanceID
	}

	executor, err := p.podContext.Create(ctx, NewPrivilegedPod(podName, p.namespace, p.imageName, nodeName, additionalLabels))
	if err != nil {
		return nil, fmt.Errorf("failed to create pod for node %s: %w", nodeName, err)
	}

	// Store executor, mutex, and pod info
	p.executors[nodeName] = executor
	p.executorMutexes[nodeName] = &sync.Mutex{}
	p.createdPods[nodeName] = podInfo{
		name:      podName,
		namespace: p.namespace,
	}

	return executor, nil
}

// getExecutorMutex returns the mutex for a given node's executor.
func (p *NodePodPool) getExecutorMutex(nodeName string) *sync.Mutex {
	p.mu.Lock()
	defer p.mu.Unlock()

	if mutex, exists := p.executorMutexes[nodeName]; exists {
		return mutex
	}

	// Create mutex if it doesn't exist (shouldn't happen if getOrCreateExecutor was called first)
	mutex := &sync.Mutex{}
	p.executorMutexes[nodeName] = mutex
	return mutex
}

// GetNodeNames returns all node names that are targeted by the pool.
// On first call, it lazily initializes the target nodes if not already set.
// Returns an error if node selection fails.
func (p *NodePodPool) GetNodeNames(ctx context.Context) ([]string, error) {
	// Lazy initialization: select nodes on first access using sync.Once
	p.initNodesOnce.Do(func() {
		p.initializeTargetNodes(ctx)
	})

	// Return initialization error if it occurred
	if p.initNodesErr != nil {
		return nil, p.initNodesErr
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	nodeNames := make([]string, 0, len(p.targetedNodes))
	for _, node := range p.targetedNodes {
		nodeNames = append(nodeNames, node.Name)
	}
	return nodeNames, nil
}

// initializeTargetNodes selects nodes using the configured selector function.
// This method is called exactly once by sync.Once.
func (p *NodePodPool) initializeTargetNodes(ctx context.Context) {
	// If no selector is provided, leave targetedNodes empty
	if p.nodeSelector == nil {
		return
	}

	nodes, err := p.nodeSelector(ctx)
	if err != nil {
		p.initNodesErr = err
		return
	}

	// Need to lock when setting targetedNodes since GetNodeNames reads it
	p.mu.Lock()
	defer p.mu.Unlock()
	p.targetedNodes = nodes
}

// Cleanup deletes all pods managed by this pool.
// This method is thread-safe.
func (p *NodePodPool) Cleanup(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	var aggregateError error
	for nodeName, info := range p.createdPods {
		if err := p.podContext.Delete(ctx, info.name, info.namespace); err != nil {
			aggregateError = errors.Join(aggregateError, fmt.Errorf("failed to delete pod %s/%s for node %s: %w", info.namespace, info.name, nodeName, err))
		}
	}

	// Clear the maps even if there were errors
	p.executors = make(map[string]PodExecutor)
	p.executorMutexes = make(map[string]*sync.Mutex)
	p.createdPods = make(map[string]podInfo)

	return aggregateError
}
