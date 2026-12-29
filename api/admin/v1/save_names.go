// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"regexp"
	"strings"
)

// MaxSaveUploadBytes is the largest archive accepted by the save upload API.
const MaxSaveUploadBytes int64 = 250 << 20

var saveNamePattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_. -]{0,122}[.]zip$")

// ValidSaveName reports whether the supplied name is an accepted archive basename.
func ValidSaveName(name string) bool {
	return saveNamePattern.MatchString(name) && !strings.Contains(name, "..")
}
