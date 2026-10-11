package osv

import (
	"strings"

	"golang.org/x/mod/semver"
)

// NormalizeVersion ensures a version string has the leading 'v' required by golang.org/x/mod/semver.
func NormalizeVersion(v string) string {
	if v == "" {
		return ""
	}
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "v") {
		return "v" + v
	}
	return v
}

// IsVersionAffected checks if a given installed version falls within any of the
// vulnerability's affected version ranges.
func IsVersionAffected(installedVersion string, ranges []Range) bool {
	if installedVersion == "" || len(ranges) == 0 {
		return false
	}

	normInstalled := NormalizeVersion(installedVersion)
	if !semver.IsValid(normInstalled) {
		// If the installed version is not a valid semver string (e.g., commit hashes, pseudo-versions),
		// handle safely or return false depending on your policy.
		return false
	}

	for _, r := range ranges {
		// OSV ranges typically use SEMVER or ECOSYSTEM types
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}

		introduced := ""
		fixed := ""
		lastAffected := ""

		// Extract boundary events from the range
		for _, event := range r.Events {
			if event.Introduced != "" {
				introduced = event.Introduced
			}
			if event.Fixed != "" {
				fixed = event.Fixed
			}
			if event.LastAffected != "" {
				lastAffected = event.LastAffected
			}
		}

		// 1. Check lower bound: installed >= introduced (if introduced is specified and not "0")
		meetsLower := true
		if introduced != "" && introduced != "0" {
			normIntro := NormalizeVersion(introduced)
			if semver.IsValid(normIntro) {
				// semver.Compare returns < 0 if v1 < v2, 0 if equal, > 0 if v1 > v2
				// We require installed version to be greater than or equal to introduced (Compare >= 0)
				if semver.Compare(normInstalled, normIntro) < 0 {
					meetsLower = false
				}
			}
		}

		// 2. Check upper bound: installed < fixed (if fixed version is specified)
		meetsUpper := true
		if fixed != "" {
			normFixed := NormalizeVersion(fixed)
			if semver.IsValid(normFixed) {
				// We require installed version to be strictly less than fixed (Compare < 0)
				if semver.Compare(normInstalled, normFixed) >= 0 {
					meetsUpper = false
				}
			}
		} else if lastAffected != "" {
			// Fallback if no fixed version is listed, but a last_affected version is provided
			normLast := NormalizeVersion(lastAffected)
			if semver.IsValid(normLast) {
				// Installed version must be <= last_affected (Compare <= 0)
				if semver.Compare(normInstalled, normLast) > 0 {
					meetsUpper = false
				}
			}
		}

		// If both conditions are satisfied, the installed version is vulnerable in this range
		if meetsLower && meetsUpper {
			return true
		}
	}

	return false
}
