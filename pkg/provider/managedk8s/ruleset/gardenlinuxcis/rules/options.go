// SPDX-FileCopyrightText: 2025 SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package rules

// RuleOption is a constraint for rule options.
type RuleOption interface {
	Options3001 | Options3002
}

// Options3001 are options for rule 3001.
type Options3001 struct {
}

// Options3002 are options for rule 3002.
type Options3002 struct {
}
