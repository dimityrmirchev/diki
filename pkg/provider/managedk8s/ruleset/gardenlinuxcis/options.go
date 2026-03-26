// SPDX-FileCopyrightText: 2025 SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package gardenlinuxcis

import (
	"log/slog"

	"k8s.io/client-go/rest"

	"github.com/gardener/diki/pkg/kubernetes/pod"
)

// CreateOption is a function that acts on a Ruleset
// and is used to construct such objects.
type CreateOption func(*Ruleset)

// WithVersion sets the version of the Ruleset.
func WithVersion(version string) CreateOption {
	return func(r *Ruleset) {
		r.version = version
	}
}

// WithConfig sets the config of the Ruleset.
func WithConfig(config *rest.Config) CreateOption {
	return func(r *Ruleset) {
		r.Config = config
	}
}

// WithPodPool sets the pod pool of the Ruleset.
func WithPodPool(podPool *pod.NodePodPool) CreateOption {
	return func(r *Ruleset) {
		r.PodPool = podPool
	}
}

// WithNumWorkers sets the number of workers of the Ruleset.
func WithNumWorkers(numWorkers int) CreateOption {
	return func(r *Ruleset) {
		r.numWorkers = numWorkers
	}
}

// WithLogger sets the logger of the Ruleset.
func WithLogger(logger *slog.Logger) CreateOption {
	return func(r *Ruleset) {
		r.logger = logger
	}
}

// WithArgs sets the args of the Ruleset.
func WithArgs(args Args) CreateOption {
	return func(r *Ruleset) {
		r.args = args
	}
}
