// SPDX-FileCopyrightText: 2025 SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package gardenlinuxcis

import (
	"context"
	"encoding/json"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/diki/pkg/config"
	internalconfig "github.com/gardener/diki/pkg/internal/config"
	"github.com/gardener/diki/pkg/kubernetes/pod"
	kubeutils "github.com/gardener/diki/pkg/kubernetes/utils"
	"github.com/gardener/diki/pkg/provider/managedk8s/ruleset/gardenlinuxcis/rules"
	"github.com/gardener/diki/pkg/rule"
)

func (r *Ruleset) validateV01RuleOptions(ruleOptions map[string]internalconfig.IndexedRuleOptionsConfig, fldPath *field.Path) error {
	allErrs := field.ErrorList{}

	allErrs = append(allErrs, validateV01Options[rules.Options3001](ruleOptions["3001"].Args, fldPath.Index(ruleOptions["3001"].Index).Child("args"))...)
	allErrs = append(allErrs, validateV01Options[rules.Options3002](ruleOptions["3002"].Args, fldPath.Index(ruleOptions["3002"].Index).Child("args"))...)

	return allErrs.ToAggregate()
}

func (r *Ruleset) registerV01Rules(ruleOptions map[string]config.RuleOptionsConfig) error {
	c, err := client.New(r.Config, client.Options{})
	if err != nil {
		return err
	}

	// Define node selector function that handles label selector and node grouping
	// This will be called lazily on first access to GetNodeNames()
	// Use nodeGroupByLabels from ruleset args to distinguish nodes by labels
	nodeSelector := createNodeSelector(c, nil, r.args.NodeGroupByLabels)

	// Create pod pool with lazy node selection
	podPool, err := pod.NewNodePodPool(c, r.Config, nil, pod.WithNodeSelector(nodeSelector))
	if err != nil {
		return fmt.Errorf("failed to create pod pool: %w", err)
	}
	r.PodPool = podPool

	opts3001, err := getV01OptionOrNil[rules.Options3001](ruleOptions["3001"].Args)
	if err != nil {
		return fmt.Errorf("rule option 3001 error: %s", err.Error())
	}
	opts3002, err := getV01OptionOrNil[rules.Options3002](ruleOptions["3002"].Args)
	if err != nil {
		return fmt.Errorf("rule option 3002 error: %s", err.Error())
	}

	rulesList := []rule.Rule{
		&rules.Rule3001{
			Client:  c,
			PodPool: podPool,
			Options: opts3001,
		},
		&rules.Rule3002{
			Client:  c,
			PodPool: podPool,
			Options: opts3002,
		},
	}

	for i, rr := range rulesList {
		var severityLevel rule.SeverityLevel
		if severity, ok := rr.(rule.Severity); !ok {
			return fmt.Errorf("rule %s does not implement rule.Severity", rr.ID())
		} else {
			severityLevel = severity.Severity()
		}

		opt, found := ruleOptions[rr.ID()]
		if found && opt.Skip != nil && opt.Skip.Enabled {
			rulesList[i] = rule.NewSkipRule(rr.ID(), rr.Name(), opt.Skip.Justification, rule.Accepted, rule.SkipRuleWithSeverity(severityLevel))
		}
	}

	// check that the registered rules equal
	// the number of rules in that ruleset version
	if len(rulesList) != 2 {
		return fmt.Errorf("revision expects 2 registered rules, but got: %d", len(rulesList))
	}

	return r.AddRules(rulesList...)
}

func validateV01Options[O rules.RuleOption](options any, fldPath *field.Path) field.ErrorList {
	parsedOptions, err := getV01OptionOrNil[O](options)
	if err != nil {
		return field.ErrorList{
			field.InternalError(fldPath, err),
		}
	}

	if parsedOptions == nil {
		return nil
	}

	return nil
}

func parseV01Options[O rules.RuleOption](options any) (*O, error) {
	optionsByte, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}

	var parsedOptions O
	if err := json.Unmarshal(optionsByte, &parsedOptions); err != nil {
		return nil, err
	}

	return &parsedOptions, nil
}

func getV01OptionOrNil[O rules.RuleOption](options any) (*O, error) {
	if options == nil {
		return nil, nil
	}
	return parseV01Options[O](options)
}

// createNodeSelector creates a node selector function that selects nodes based on
// label selector and optional grouping by labels.
func createNodeSelector(c client.Client, labelSelector *metav1.LabelSelector, groupByLabels []string) pod.NodeSelectorFunc {
	return func(ctx context.Context) ([]corev1.Node, error) {
		// Get all pods to calculate node capacity
		pods, err := kubeutils.GetPods(ctx, c, "", labels.NewSelector(), 300)
		if err != nil {
			return nil, fmt.Errorf("failed to get pods: %w", err)
		}

		// Get all nodes
		allNodes, err := kubeutils.GetNodes(ctx, c, 300)
		if err != nil {
			return nil, fmt.Errorf("failed to get nodes: %w", err)
		}

		// Filter nodes by label selector if provided
		var nodes []corev1.Node
		if labelSelector != nil {
			selector, err := metav1.LabelSelectorAsSelector(labelSelector)
			if err != nil {
				return nil, fmt.Errorf("invalid label selector: %w", err)
			}

			for _, node := range allNodes {
				if selector.Matches(labels.Set(node.Labels)) {
					nodes = append(nodes, node)
				}
			}
		} else {
			nodes = allNodes
		}

		// Calculate allocatable pods per node
		nodesAllocatablePods := kubeutils.GetNodesAllocatablePodsNum(pods, nodes)

		// Select nodes based on capacity and optional label grouping
		selectedNodes, _ := kubeutils.SelectNodes(nodes, nodesAllocatablePods, groupByLabels)
		return selectedNodes, nil
	}
}
