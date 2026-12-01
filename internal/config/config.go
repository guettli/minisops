// Package config is a stand-in for github.com/getsops/sops/v3/config, which
// imports every key backend. The YAML store only needs this type.
package config

// YAMLStoreConfig mirrors the upstream type.
type YAMLStoreConfig struct {
	Indent int
}
