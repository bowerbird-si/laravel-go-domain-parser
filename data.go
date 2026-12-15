package domainparser

import (
	_ "embed"
	"encoding/json"
	"sync"
)

//go:embed data/public_suffix_list.dat
var bundledPSLData []byte

//go:embed data/tlds-alpha-by-domain.txt
var bundledIANAData []byte

//go:embed data/MANIFEST.json
var bundledManifestData []byte

// SnapshotEntry describes a bundled list snapshot recorded in data/MANIFEST.json.
type SnapshotEntry struct {
	File        string `json:"file"`
	SourceURL   string `json:"source_url"`
	License     string `json:"license"`
	Version     string `json:"version"`
	Commit      string `json:"commit,omitempty"`
	LastUpdated string `json:"last_updated,omitempty"`
	Bytes       int    `json:"bytes"`
	SHA256      string `json:"sha256"`
}

// SnapshotMetadata records the provenance and checksums of the bundled PSL and IANA snapshots.
type SnapshotMetadata struct {
	SyncedAt         string        `json:"synced_at"`
	PublicSuffixList SnapshotEntry `json:"public_suffix_list"`
	IANATLDs         SnapshotEntry `json:"iana_tlds"`
}

var (
	bundledRulesOnce sync.Once
	bundledRulesVal  *Rules
	bundledRulesErr  error

	bundledTLDsOnce sync.Once
	bundledTLDsVal  *TopLevelDomains
	bundledTLDsErr  error

	bundledMetaOnce sync.Once
	bundledMetaVal  SnapshotMetadata
)

// BundledRules returns the immutable Public Suffix List parsed from the bundled MPL-2.0 snapshot
// (data/public_suffix_list.dat). The snapshot is parsed once and shared safely across goroutines.
func BundledRules() (*Rules, error) {
	bundledRulesOnce.Do(func() {
		bundledRulesVal, bundledRulesErr = parseRulesBytes(bundledPSLData)
	})
	return bundledRulesVal, bundledRulesErr
}

// BundledTopLevelDomains returns the immutable IANA Root Zone TLD list parsed from the bundled
// snapshot (data/tlds-alpha-by-domain.txt). The snapshot is parsed once and shared safely.
func BundledTopLevelDomains() (*TopLevelDomains, error) {
	bundledTLDsOnce.Do(func() {
		bundledTLDsVal, bundledTLDsErr = parseTopLevelDomainsBytes(bundledIANAData)
	})
	return bundledTLDsVal, bundledTLDsErr
}

// BundledMetadata returns the provenance metadata (source URLs, commit/version, SHA-256)
// of the bundled PSL and IANA snapshots.
func BundledMetadata() SnapshotMetadata {
	bundledMetaOnce.Do(func() {
		_ = json.Unmarshal(bundledManifestData, &bundledMetaVal)
	})
	return bundledMetaVal
}
