package osv

// OSVulnerability represents the top-level OSV schema structure.
type OSVulnerability struct {
	SchemaVersion string      `json:"schema_version,omitempty"`
	ID            string      `json:"id"`
	Modified      string      `json:"modified"`
	Published     string      `json:"published,omitempty"`
	Summary       string      `json:"summary,omitempty"`
	Details       string      `json:"details,omitempty"`
	Affected      []Affected  `json:"affected"`
	References    []Reference `json:"references,omitempty"`
}

// Affected defines the packages and version ranges impacted by the vulnerability.
type Affected struct {
	Package           Package        `json:"package"`
	Ranges            []Range        `json:"ranges,omitempty"`
	Versions          []string       `json:"versions,omitempty"`
	DatabaseSpecific  map[string]any `json:"database_specific,omitempty"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific,omitempty"`
}

// Package identifies the software ecosystem and package name.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Purl      string `json:"purl,omitempty"`
}

// Range defines version constraints (e.g., SEMVER) for affected versions.
type Range struct {
	Type   string  `json:"type"`
	Repo   string  `json:"repo,omitempty"`
	Events []Event `json:"events"`
}

// Event marks boundaries like introduction and fix versions.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Reference provides advisory links or commit details.
type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}
